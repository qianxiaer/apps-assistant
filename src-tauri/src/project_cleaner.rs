use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Instant, SystemTime};

use chrono::{DateTime, Local};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use walkdir::{DirEntry, WalkDir};

use crate::disk_cleaner::config::{expand_config_path, local_app_data_dir, user_home_dir};
use crate::disk_cleaner::process_guard::{find_running_exe_inside, get_running_process_exes};
use crate::path_guard::{
    default_vault_root, is_protected_path, is_reparse_point, lexical_reject_reason, normalize_win_path,
};
use crate::persist;
use crate::single_flight::SingleFlight;

const CONFIG_FILE_NAME: &str = "project_cleaner_config.json";
const DEFAULT_ANTIGRAVITY_ROOT: &str = r"%USERPROFILE%\Documents\antigravity";

static CONFIG_LOCK: Mutex<()> = Mutex::new(());
static PROJECT_CACHE: OnceLock<Mutex<HashMap<String, ProjectItem>>> = OnceLock::new();
static PROJECT_SCAN_FLIGHT: SingleFlight = SingleFlight::new("搁置项目扫描");

fn project_cache() -> &'static Mutex<HashMap<String, ProjectItem>> {
    PROJECT_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn lock_config() -> std::sync::MutexGuard<'static, ()> {
    CONFIG_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn config_file_path() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            let p = PathBuf::from(appdata);
            if !p.as_os_str().is_empty() {
                return p.join("AppsAssistant").join(CONFIG_FILE_NAME);
            }
        }
    }
    std::env::temp_dir()
        .join("AppsAssistant")
        .join(CONFIG_FILE_NAME)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectCleanerConfig {
    #[serde(default = "default_project_roots")]
    pub project_roots: Vec<String>,
}

fn default_project_roots() -> Vec<String> {
    vec![DEFAULT_ANTIGRAVITY_ROOT.to_string()]
}

impl Default for ProjectCleanerConfig {
    fn default() -> Self {
        Self {
            project_roots: default_project_roots(),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum ProjectDeleteMode {
    Recycle,
    Permanent,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectItem {
    pub id: String,
    pub name: String,
    pub version_tag: Option<String>,
    pub root_dir: String,
    pub path: String,
    pub size_bytes: u64,
    pub file_count: u64,
    pub last_modified: String,
    pub idle_days: u64,
    pub tech_tags: Vec<String>,
    pub has_git: bool,
    pub locked: bool,
    pub lock_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectScanReport {
    pub roots: Vec<String>,
    pub items: Vec<ProjectItem>,
    pub total_bytes: u64,
    pub scanned_at: String,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectDeleteItemResult {
    pub id: String,
    pub name: String,
    pub path: String,
    pub success: bool,
    pub freed_bytes: u64,
    pub removed_empty_parent: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectDeleteSummary {
    pub mode: ProjectDeleteMode,
    pub succeeded: usize,
    pub failed: usize,
    pub total_freed_bytes: u64,
    pub results: Vec<ProjectDeleteItemResult>,
}

fn forbidden_project_root_norms() -> Vec<String> {
    let home = user_home_dir();
    let local = local_app_data_dir();
    let mut list = vec![
        normalize_win_path(&home),
        normalize_win_path(&home.join("Documents")),
        normalize_win_path(&home.join("Desktop")),
        normalize_win_path(&home.join("Downloads")),
        normalize_win_path(&home.join("Pictures")),
        normalize_win_path(&home.join("Music")),
        normalize_win_path(&home.join("Videos")),
        normalize_win_path(&home.join("AppData")),
        normalize_win_path(&local),
        normalize_win_path(&home.join("AppData").join("Roaming")),
        normalize_win_path(Path::new(r"C:\workspace")),
        normalize_win_path(Path::new(r"C:\workspace\Dev")),
        normalize_win_path(&default_vault_root()),
    ];
    list.retain(|p| !p.is_empty());
    list
}

fn check_not_forbidden_root_norm(norm: &str) -> Result<(), String> {
    if norm.is_empty() {
        return Err("目录路径为空".to_string());
    }
    if is_protected_path(Path::new(norm)) {
        return Err("该路径属于系统受保护路径，禁止作为项目清理根目录".to_string());
    }
    let norm_prefix = format!(r"{norm}\");
    for forbidden in forbidden_project_root_norms() {
        if norm == forbidden {
            return Err("安全守卫：禁止将用户核心目录或主工作区根设为整项目清理根目录".to_string());
        }
        // 目标是受保护根的祖先（例如 C:\Users\Alex 或 C:\）
        if forbidden.starts_with(&norm_prefix) {
            return Err("安全守卫：目录范围过大，包含核心系统或个人目录，已拒绝".to_string());
        }
    }
    let vault_norm = normalize_win_path(&default_vault_root());
    if !vault_norm.is_empty() && norm.starts_with(&format!(r"{vault_norm}\")) {
        return Err("安全守卫：禁止将隔离备份仓内部设为项目清理目录".to_string());
    }
    Ok(())
}

/// 校验允许作为项目扫描根的目录。
pub fn validate_project_root(path: &Path) -> Result<(), String> {
    if let Some(reason) = lexical_reject_reason(path) {
        return Err(format!("安全守卫：{reason}"));
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if is_reparse_point(&meta) {
            return Err("安全守卫：项目根目录不能是链接（symlink/junction）".to_string());
        }
        if !meta.is_dir() {
            return Err("所选路径不是有效文件夹".to_string());
        }
    }
    check_not_forbidden_root_norm(&normalize_win_path(path))?;
    if let Ok(canon) = fs::canonicalize(path) {
        check_not_forbidden_root_norm(&normalize_win_path(&canon))?;
    }
    Ok(())
}

/// 校验待删除项目路径：必须严格位于某个已配置允许根目录 1~2 层子目录内，不能等于根本身或链接。
pub fn validate_project_target(target: &Path, allowed_roots: &[PathBuf]) -> Result<PathBuf, String> {
    if let Some(reason) = lexical_reject_reason(target) {
        return Err(format!("安全守卫：{reason}"));
    }
    if is_protected_path(target) {
        return Err("安全守卫：命中系统保护路径，已拒绝删除".to_string());
    }
    let meta = fs::symlink_metadata(target).map_err(|_| "项目目录已不存在".to_string())?;
    if is_reparse_point(&meta) {
        return Err("安全守卫：项目目录是链接（symlink/junction），拒绝跟随删除".to_string());
    }
    if !meta.is_dir() {
        return Err("安全守卫：目标不是目录".to_string());
    }

    let target_norm = normalize_win_path(target);
    let target_canon = fs::canonicalize(target)
        .map(|p| normalize_win_path(&p))
        .unwrap_or_else(|_| target_norm.clone());

    for root in allowed_roots {
        if validate_project_root(root).is_err() {
            continue;
        }
        let root_norm = normalize_win_path(root);
        let root_canon = fs::canonicalize(root)
            .map(|p| normalize_win_path(&p))
            .unwrap_or_else(|_| root_norm.clone());

        let prefix_lex = format!(r"{root_norm}\");
        let prefix_canon = format!(r"{root_canon}\");
        if let (Some(rel_lex), Some(rel_canon)) = (
            target_norm.strip_prefix(&prefix_lex),
            target_canon.strip_prefix(&prefix_canon),
        ) {
            let depth_lex = rel_lex.split('\\').filter(|s| !s.is_empty()).count();
            let depth_canon = rel_canon.split('\\').filter(|s| !s.is_empty()).count();
            if (1..=2).contains(&depth_lex) && (1..=2).contains(&depth_canon) {
                return Ok(root.clone());
            }
        }
    }

    Err("安全守卫：目标路径不在已配置的项目根目录安全深度内，已拒绝删除".to_string())
}

/// 严格校验全局规则时间戳目录名：`yyyyMMdd_HHmmss`（15 字符）。
pub fn is_datetime_dir_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.len() != 15 || bytes[8] != b'_' {
        return false;
    }
    if !bytes[..8].iter().all(|b| b.is_ascii_digit())
        || !bytes[9..].iter().all(|b| b.is_ascii_digit())
    {
        return false;
    }
    let month: u32 = name[4..6].parse().unwrap_or(0);
    let day: u32 = name[6..8].parse().unwrap_or(0);
    let hour: u32 = name[9..11].parse().unwrap_or(99);
    let min: u32 = name[11..13].parse().unwrap_or(99);
    let sec: u32 = name[13..15].parse().unwrap_or(99);
    (1..=12).contains(&month)
        && (1..=31).contains(&day)
        && hour <= 23
        && min <= 59
        && sec <= 59
}

fn load_config_from(path: &Path) -> Result<ProjectCleanerConfig, String> {
    match persist::read_json::<ProjectCleanerConfig>(path)? {
        Some(mut cfg) => {
            cfg.project_roots = dedup_roots(&cfg.project_roots);
            if cfg.project_roots.is_empty() {
                cfg.project_roots = default_project_roots();
            }
            Ok(cfg)
        }
        None => {
            let cfg = ProjectCleanerConfig::default();
            save_config_to(path, &cfg)?;
            Ok(cfg)
        }
    }
}

fn save_config_to(path: &Path, cfg: &ProjectCleanerConfig) -> Result<(), String> {
    let json = serde_json::to_string_pretty(cfg)
        .map_err(|e| format!("序列化项目清理配置失败: {e}"))?;
    persist::atomic_write(path, &json)
}

fn dedup_roots(raw: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = Vec::new();
    for r in raw {
        let trimmed = r.trim();
        if trimmed.is_empty() {
            continue;
        }
        let norm = normalize_win_path(&expand_config_path(trimmed));
        if !norm.is_empty() && !seen.contains(&norm) {
            seen.push(norm);
            out.push(trimmed.to_string());
        }
    }
    out
}

pub fn load_config() -> Result<ProjectCleanerConfig, String> {
    let _guard = lock_config();
    load_config_from(&config_file_path())
}

pub fn update_config(mut new_cfg: ProjectCleanerConfig) -> Result<ProjectCleanerConfig, String> {
    let _guard = lock_config();
    new_cfg.project_roots = dedup_roots(&new_cfg.project_roots);
    if new_cfg.project_roots.is_empty() {
        return Err("至少保留一个项目扫描根目录".to_string());
    }
    for raw_root in &new_cfg.project_roots {
        let expanded = expand_config_path(raw_root);
        validate_project_root(&expanded)?;
    }
    save_config_to(&config_file_path(), &new_cfg)?;
    Ok(new_cfg)
}

fn is_cache_noise_dir(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "target"
            | "node_modules"
            | "dist"
            | "build"
            | ".next"
            | ".nuxt"
            | "__pycache__"
            | ".venv"
            | "venv"
            | ".gradle"
    )
}

fn detect_tech_tags(dir: &Path) -> (Vec<String>, bool) {
    let mut tags = Vec::new();
    let mut add_tag = |tag: &str| {
        if !tags.iter().any(|t| t == tag) {
            tags.push(tag.to_string());
        }
    };

    let has_git = dir.join(".git").exists();
    if dir.join("src-tauri").join("Cargo.toml").is_file() {
        add_tag("Tauri");
        add_tag("Rust");
    } else if dir.join("Cargo.toml").is_file() {
        add_tag("Rust");
    }
    if dir.join("package.json").is_file() {
        add_tag("Node / 前端");
    }
    if dir.join("pyproject.toml").is_file() || dir.join("requirements.txt").is_file() {
        add_tag("Python");
    }
    if dir.join("pom.xml").is_file()
        || dir.join("build.gradle").is_file()
        || dir.join("build.gradle.kts").is_file()
    {
        add_tag("Java / Gradle");
    }
    if dir.join("go.mod").is_file() {
        add_tag("Go");
    }
    drop(add_tag);
    if tags.is_empty() && dir.join("index.html").is_file() {
        tags.push("HTML 原型".to_string());
    }
    if tags.is_empty() {
        tags.push("通用目录".to_string());
    }
    (tags, has_git)
}

fn should_follow_entry(entry: &DirEntry) -> bool {
    if entry.depth() == 0 {
        return true;
    }
    fs::symlink_metadata(entry.path())
        .map(|m| !is_reparse_point(&m))
        .unwrap_or(false)
}

fn measure_project_tree(dir: &Path) -> (u64, u64, Option<SystemTime>) {
    let mut total_bytes = 0u64;
    let mut file_count = 0u64;
    let mut latest_source_mtime: Option<SystemTime> = None;
    let mut latest_any_mtime: Option<SystemTime> = fs::symlink_metadata(dir)
        .ok()
        .and_then(|m| m.modified().ok());

    for entry in WalkDir::new(dir)
        .follow_links(false)
        .into_iter()
        .filter_entry(should_follow_entry)
        .filter_map(|e| e.ok())
    {
        if entry.depth() == 0 {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if is_reparse_point(&meta) {
            continue;
        }
        if meta.is_file() {
            total_bytes += meta.len();
            file_count += 1;
            if let Ok(mtime) = meta.modified() {
                latest_any_mtime = Some(latest_any_mtime.map_or(mtime, |cur| cur.max(mtime)));
                // 构建缓存/依赖内的文件变动不作为“最近人工改过”的依据，除非整个项目都在其中
                let in_cache_or_git = entry.path().components().any(|c| {
                    let s = c.as_os_str().to_string_lossy();
                    is_cache_noise_dir(&s) || s.eq_ignore_ascii_case(".git")
                });
                if !in_cache_or_git {
                    latest_source_mtime =
                        Some(latest_source_mtime.map_or(mtime, |cur| cur.max(mtime)));
                }
            }
        }
    }

    (
        total_bytes,
        file_count,
        latest_source_mtime.or(latest_any_mtime),
    )
}

struct DiscoveredCandidate {
    name: String,
    version_tag: Option<String>,
    root_dir: PathBuf,
    path: PathBuf,
    is_reparse: bool,
}

/// 从单个项目根目录发现全部项目条目（支持 `<root>\<name>\<yyyyMMdd_HHmmss>` 与 `<root>\<name>`）。
pub fn discover_projects_in_root(root: &Path) -> Vec<ProjectItem> {
    discover_projects_in_root_with_procs(root, &[], SystemTime::now())
}

fn discover_projects_in_root_with_procs(
    root: &Path,
    running_exes: &[String],
    now: SystemTime,
) -> Vec<ProjectItem> {
    if !root.is_dir() || validate_project_root(root).is_err() {
        return Vec::new();
    }
    let Ok(rd) = fs::read_dir(root) else {
        return Vec::new();
    };

    let mut candidates = Vec::new();
    for entry in rd.flatten() {
        let proj_dir = entry.path();
        let proj_name = entry.file_name().to_string_lossy().to_string();
        if proj_name.starts_with('.') {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&proj_dir) else {
            continue;
        };
        if is_reparse_point(&meta) {
            candidates.push(DiscoveredCandidate {
                name: proj_name,
                version_tag: None,
                root_dir: root.to_path_buf(),
                path: proj_dir,
                is_reparse: true,
            });
            continue;
        }
        if !meta.is_dir() {
            continue;
        }

        let mut datetime_subs = Vec::new();
        if let Ok(sub_rd) = fs::read_dir(&proj_dir) {
            for sub in sub_rd.flatten() {
                let sub_path = sub.path();
                let sub_name = sub.file_name().to_string_lossy().to_string();
                if is_datetime_dir_name(&sub_name) {
                    if let Ok(sub_meta) = fs::symlink_metadata(&sub_path) {
                        if sub_meta.is_dir() {
                            datetime_subs.push((sub_name, sub_path, is_reparse_point(&sub_meta)));
                        }
                    }
                }
            }
        }

        if datetime_subs.is_empty() {
            candidates.push(DiscoveredCandidate {
                name: proj_name,
                version_tag: None,
                root_dir: root.to_path_buf(),
                path: proj_dir,
                is_reparse: false,
            });
        } else {
            for (ver_tag, sub_path, sub_reparse) in datetime_subs {
                candidates.push(DiscoveredCandidate {
                    name: proj_name.clone(),
                    version_tag: Some(ver_tag),
                    root_dir: root.to_path_buf(),
                    path: sub_path,
                    is_reparse: sub_reparse,
                });
            }
        }
    }

    candidates
        .into_par_iter()
        .map(|cand| {
            let norm = normalize_win_path(&cand.path);
            let id = format!("proj::{norm}");
            if cand.is_reparse {
                return ProjectItem {
                    id,
                    name: cand.name,
                    version_tag: cand.version_tag,
                    root_dir: cand.root_dir.to_string_lossy().to_string(),
                    path: cand.path.to_string_lossy().to_string(),
                    size_bytes: 0,
                    file_count: 0,
                    last_modified: "—".to_string(),
                    idle_days: 0,
                    tech_tags: vec!["链接目录".to_string()],
                    has_git: false,
                    locked: true,
                    lock_reason: Some("该目录是链接（symlink/junction），已锁定不删".to_string()),
                };
            }

            let (size_bytes, file_count, latest_mtime) = measure_project_tree(&cand.path);
            let (tech_tags, has_git) = detect_tech_tags(&cand.path);

            let (last_modified, idle_days) = match latest_mtime {
                Some(t) => {
                    let dt: DateTime<Local> = t.into();
                    let days = now
                        .duration_since(t)
                        .map(|d| d.as_secs() / 86_400)
                        .unwrap_or(0);
                    (dt.format("%Y-%m-%d %H:%M:%S").to_string(), days)
                }
                None => ("—".to_string(), 0),
            };

            let lock_reason = find_running_exe_inside(&cand.path, running_exes).map(|exe| {
                let exe_name = Path::new(&exe)
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or(exe);
                format!("检测到程序正在运行中（{exe_name}），已锁定保护")
            });

            ProjectItem {
                id,
                name: cand.name,
                version_tag: cand.version_tag,
                root_dir: cand.root_dir.to_string_lossy().to_string(),
                path: cand.path.to_string_lossy().to_string(),
                size_bytes,
                file_count,
                last_modified,
                idle_days,
                tech_tags,
                has_git,
                locked: lock_reason.is_some(),
                lock_reason,
            }
        })
        .collect()
}

pub fn scan_all_projects() -> Result<ProjectScanReport, String> {
    let start = Instant::now();
    let cfg = load_config()?;
    let running_exes = get_running_process_exes();
    let now = SystemTime::now();

    let mut expanded_roots = Vec::new();
    let mut items = Vec::new();
    for raw_root in &cfg.project_roots {
        let root_path = expand_config_path(raw_root);
        let root_str = root_path.to_string_lossy().to_string();
        if !expanded_roots.contains(&root_str) {
            expanded_roots.push(root_str);
        }
        if root_path.is_dir() && validate_project_root(&root_path).is_ok() {
            items.extend(discover_projects_in_root_with_procs(
                &root_path,
                &running_exes,
                now,
            ));
        }
    }

    items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| b.idle_days.cmp(&a.idle_days))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    let total_bytes: u64 = items.iter().filter(|i| !i.locked).map(|i| i.size_bytes).sum();

    {
        let mut cache = project_cache().lock().unwrap_or_else(|e| e.into_inner());
        cache.clear();
        for item in &items {
            cache.insert(item.id.clone(), item.clone());
        }
    }

    Ok(ProjectScanReport {
        roots: expanded_roots,
        items,
        total_bytes,
        scanned_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        duration_ms: start.elapsed().as_millis() as u64,
    })
}

fn clear_readonly(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
    }
}

/// 永久递归删除项目目录：清除 `.git/objects` 等只读属性，遇内部 symlink 只删链接本身绝不跟随。
fn remove_project_dir_permanent(dir: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(dir).map_err(|e| format!("读取目录失败: {e}"))?;
    if is_reparse_point(&meta) {
        return fs::remove_dir(dir)
            .or_else(|_| fs::remove_file(dir))
            .map_err(|e| format!("删除链接失败: {e}"));
    }
    if !meta.is_dir() {
        clear_readonly(dir);
        return fs::remove_file(dir).map_err(|e| format!("删除文件失败: {e}"));
    }

    for entry in fs::read_dir(dir).map_err(|e| format!("读取子目录失败: {e}"))? {
        let entry = entry.map_err(|e| format!("遍历目录项失败: {e}"))?;
        let child = entry.path();
        let child_meta = fs::symlink_metadata(&child).map_err(|e| format!("读取属性失败: {e}"))?;
        if is_reparse_point(&child_meta) {
            fs::remove_dir(&child)
                .or_else(|_| fs::remove_file(&child))
                .map_err(|e| format!("删除内部链接失败 {}: {e}", child.display()))?;
        } else if child_meta.is_dir() {
            remove_project_dir_permanent(&child)?;
        } else {
            clear_readonly(&child);
            fs::remove_file(&child)
                .map_err(|e| format!("删除文件失败 {}: {e}", child.display()))?;
        }
    }

    clear_readonly(dir);
    fs::remove_dir(dir).map_err(|e| format!("移除目录失败 {}: {e}", dir.display()))
}

fn try_remove_empty_parent(target: &Path, matched_root: &Path) -> bool {
    let Some(parent) = target.parent() else {
        return false;
    };
    let parent_norm = normalize_win_path(parent);
    let root_norm = normalize_win_path(matched_root);
    if parent_norm == root_norm || !parent_norm.starts_with(&format!(r"{root_norm}\")) {
        return false;
    }
    let Ok(meta) = fs::symlink_metadata(parent) else {
        return false;
    };
    if is_reparse_point(&meta) || !meta.is_dir() {
        return false;
    }
    let Ok(mut rd) = fs::read_dir(parent) else {
        return false;
    };
    if rd.next().is_none() {
        drop(rd);
        return fs::remove_dir(parent).is_ok();
    }
    false
}

pub fn delete_projects_with_roots(
    items: &[ProjectItem],
    mode: ProjectDeleteMode,
    allowed_roots: &[PathBuf],
    running_exes: &[String],
) -> ProjectDeleteSummary {
    let mut results = Vec::with_capacity(items.len());
    let mut succeeded = 0usize;
    let mut failed = 0usize;
    let mut total_freed_bytes = 0u64;

    for item in items {
        let target = Path::new(&item.path);
        let outcome: Result<(u64, bool), String> = (|| {
            let matched_root = validate_project_target(target, allowed_roots)?;
            if let Some(running) = find_running_exe_inside(target, running_exes) {
                return Err(format!("项目内存在运行中进程（{running}），已拒绝删除"));
            }
            let (measured_bytes, _, _) = measure_project_tree(target);
            let freed = if measured_bytes > 0 {
                measured_bytes
            } else {
                item.size_bytes
            };

            match mode {
                ProjectDeleteMode::Recycle => {
                    trash::delete(target).map_err(|e| format!("移入回收站失败: {e}"))?;
                }
                ProjectDeleteMode::Permanent => {
                    remove_project_dir_permanent(target)?;
                }
            }

            let removed_empty_parent = if item.version_tag.is_some() {
                try_remove_empty_parent(target, &matched_root)
            } else {
                false
            };

            Ok((freed, removed_empty_parent))
        })();

        match outcome {
            Ok((freed, removed_empty_parent)) => {
                succeeded += 1;
                total_freed_bytes += freed;
                crate::audit_log::audit(
                    "project-cleanup",
                    &format!(
                        "mode={:?} path={} freed={} empty_parent={removed_empty_parent}",
                        mode, item.path, freed
                    ),
                );
                results.push(ProjectDeleteItemResult {
                    id: item.id.clone(),
                    name: item.name.clone(),
                    path: item.path.clone(),
                    success: true,
                    freed_bytes: freed,
                    removed_empty_parent,
                    error: None,
                });
            }
            Err(err) => {
                failed += 1;
                let _ = crate::audit_log::audit_failure(
                    "project-cleanup",
                    &format!("mode={:?} path={} err={err}", mode, item.path),
                );
                results.push(ProjectDeleteItemResult {
                    id: item.id.clone(),
                    name: item.name.clone(),
                    path: item.path.clone(),
                    success: false,
                    freed_bytes: 0,
                    removed_empty_parent: false,
                    error: Some(err),
                });
            }
        }
    }

    ProjectDeleteSummary {
        mode,
        succeeded,
        failed,
        total_freed_bytes,
        results,
    }
}

pub fn delete_projects(
    project_ids: &[String],
    mode: ProjectDeleteMode,
) -> Result<ProjectDeleteSummary, String> {
    let cfg = load_config()?;
    let allowed_roots: Vec<PathBuf> = cfg
        .project_roots
        .iter()
        .map(|r| expand_config_path(r))
        .collect();
    let running_exes = get_running_process_exes();

    let mut target_items = Vec::with_capacity(project_ids.len());
    {
        let cache = project_cache().lock().unwrap_or_else(|e| e.into_inner());
        for id in project_ids {
            if let Some(item) = cache.get(id) {
                target_items.push(item.clone());
            } else {
                return Err("存在未在缓存中的项目条目，请刷新列表后重试".to_string());
            }
        }
    }

    let summary = delete_projects_with_roots(&target_items, mode, &allowed_roots, &running_exes);
    {
        let mut cache = project_cache().lock().unwrap_or_else(|e| e.into_inner());
        for res in &summary.results {
            if res.success {
                cache.remove(&res.id);
            }
        }
    }
    Ok(summary)
}

#[tauri::command]
pub async fn project_scan() -> Result<ProjectScanReport, String> {
    let guard = PROJECT_SCAN_FLIGHT.try_acquire()?;
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = guard;
        scan_all_projects()
    })
    .await
    .map_err(|e| format!("项目扫描线程异常: {e}"))?
}

#[tauri::command]
pub async fn project_delete(
    project_ids: Vec<String>,
    mode: ProjectDeleteMode,
) -> Result<ProjectDeleteSummary, String> {
    if project_ids.is_empty() {
        return Err("未选择任何待清理项目".to_string());
    }
    tauri::async_runtime::spawn_blocking(move || delete_projects(&project_ids, mode))
        .await
        .map_err(|e| format!("删除项目线程异常: {e}"))?
}

#[tauri::command]
pub fn project_get_config() -> Result<ProjectCleanerConfig, String> {
    load_config()
}

#[tauri::command]
pub fn project_update_config(
    new_config: ProjectCleanerConfig,
) -> Result<ProjectCleanerConfig, String> {
    update_config(new_config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn datetime_dir_name_validation() {
        assert!(is_datetime_dir_name("20261230_090500"));
        assert!(is_datetime_dir_name("20250101_235959"));
        assert!(!is_datetime_dir_name("20261330_090500")); // 月份 13
        assert!(!is_datetime_dir_name("20261230_240000")); // 小时 24
        assert!(!is_datetime_dir_name("20261230-090500"));
        assert!(!is_datetime_dir_name("src-tauri"));
    }

    #[test]
    fn root_guard_blocks_user_and_workspace_roots() {
        assert!(validate_project_root(Path::new(r"C:\")).is_err());
        assert!(validate_project_root(Path::new(r"C:\Windows")).is_err());
        assert!(validate_project_root(&user_home_dir()).is_err());
        assert!(validate_project_root(&user_home_dir().join("Documents")).is_err());
        assert!(validate_project_root(Path::new(r"C:\workspace")).is_err());
        assert!(validate_project_root(Path::new(r"C:\workspace\Dev")).is_err());
        assert!(validate_project_root(&user_home_dir().join("Documents").join("antigravity")).is_ok());
    }

    #[test]
    fn discovers_nested_and_flat_projects_and_cleans_readonly_git_and_empty_parent() {
        let sandbox = std::env::temp_dir().join(format!("proj_clean_test_{}", Uuid::new_v4()));
        let root = sandbox.join("antigravity-sandbox");
        let nested_v1 = root.join("order-demo").join("20261201_100000");
        let flat_proj = root.join("legacy-html-proto");

        fs::create_dir_all(nested_v1.join(".git").join("objects")).unwrap();
        fs::write(nested_v1.join("Cargo.toml"), "[package]\nname=\"demo\"\n").unwrap();
        let ro_git = nested_v1.join(".git").join("objects").join("pack.idx");
        fs::write(&ro_git, b"gitobj").unwrap();
        let mut perms = fs::metadata(&ro_git).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&ro_git, perms).unwrap();

        fs::create_dir_all(&flat_proj).unwrap();
        fs::write(flat_proj.join("index.html"), "<h1>hi</h1>").unwrap();

        let items = discover_projects_in_root(&root);
        assert_eq!(items.len(), 2);

        let nested_item = items.iter().find(|i| i.name == "order-demo").unwrap();
        assert_eq!(nested_item.version_tag.as_deref(), Some("20261201_100000"));
        assert!(nested_item.has_git);
        assert!(nested_item.tech_tags.contains(&"Rust".to_string()));

        let flat_item = items.iter().find(|i| i.name == "legacy-html-proto").unwrap();
        assert_eq!(flat_item.version_tag, None);
        assert!(!flat_item.has_git);
        assert!(flat_item.tech_tags.contains(&"HTML 原型".to_string()));

        // 拒绝直接把根目录本身当成删除目标
        assert!(validate_project_target(&root, &[root.clone()]).is_err());

        // 永久删除嵌套时间戳项目：应清掉只读 .git 文件并清理空壳父目录 order-demo
        let summary = delete_projects_with_roots(
            &[nested_item.clone()],
            ProjectDeleteMode::Permanent,
            &[root.clone()],
            &[],
        );
        assert_eq!(summary.succeeded, 1);
        assert_eq!(summary.failed, 0);
        assert!(summary.results[0].removed_empty_parent);
        assert!(!nested_v1.exists());
        assert!(!root.join("order-demo").exists());
        assert!(flat_proj.exists());

        let _ = fs::remove_dir_all(&sandbox);
    }
}
