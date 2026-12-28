use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use rayon::prelude::*;
use walkdir::WalkDir;

use crate::disk_cleaner::config::{
    default_config, load_config, local_app_data_dir, user_home_dir,
};
use crate::disk_cleaner::models::{AppConfig, DeleteStrategy, RiskLevel, ScanCategory, ScanItem};
use crate::disk_cleaner::process_guard::{
    find_running_exe_inside, get_running_process_exes, is_reparse_path, is_reparse_point,
    normalize_win_path,
};
use crate::disk_cleaner::scanner::{
    get_path_mtime_string, is_aged_at, is_project_active, measure_dir,
    measure_dir_contents_aged_at, measure_dir_with_latest,
};

const MIN_BUILD_BYTES: u64 = 5 * 1024 * 1024; // 5 MB
const MIN_UPDATER_BYTES: u64 = 1024 * 1024; // 1 MB
const MIN_CACHE_BYTES: u64 = 5 * 1024 * 1024; // 5 MB
const MIN_DOWNLOAD_FILE_BYTES: u64 = 5 * 1024 * 1024; // 5 MB

/// 候选目录分批大小：流式处理时每攒满一批就并行检查并释放，
/// 内存里同时只留一批候选目录（外加去重用的路径集合与最终结果）。
const CANDIDATE_BATCH_SIZE: usize = 256;

/// pending 目录最新改动在 1 天内视为可能正在下载/等待安装，
/// 锁定不删（与 updater 年龄门槛相互独立，门槛调小也不放行）。
const PENDING_ACTIVE_DAYS: u64 = 1;

/// 体积文案：预计释放与目录总量分开写，避免把总量当可释放量。
pub fn format_bytes_zh(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// 预计释放 vs 总量的统一文案片段；两者相等时只报预计释放。
fn estimated_vs_total_note(estimated: u64, total: u64) -> String {
    if estimated >= total {
        format!("预计释放 {}", format_bytes_zh(estimated))
    } else {
        format!(
            "预计释放 {}（目录总量 {}，其余 {} 因未达门槛保留）",
            format_bytes_zh(estimated),
            format_bytes_zh(total),
            format_bytes_zh(total - estimated)
        )
    }
}

/// 构建产物分级纯判定：活跃项目、或仅靠标记文件
/// （Cargo.toml / package.json）判定而无典型构建结构佐证的
/// dist/target，都降为 Caution 且默认不勾选。
fn build_artifact_verdict(active: bool, corroborated: bool) -> (RiskLevel, bool) {
    if active || !corroborated {
        (RiskLevel::Caution, false)
    } else {
        (RiskLevel::Safe, true)
    }
}

/// target 是否有 Cargo 构建结构的佐证（而非仅凭 Cargo.toml
/// 标记文件就把一个同名数据目录当编译缓存）。
fn has_target_build_structure(target_dir: &Path) -> bool {
    ["debug", "release", "doc", "incremental", ".fingerprint"]
        .iter()
        .any(|sub| target_dir.join(sub).is_dir())
        || target_dir.join("CACHEDIR.TAG").is_file()
        || target_dir.join(".rustc_info.json").is_file()
}

/// dist 是否有前端打包输出的佐证（入口页 / 静态资源目录 /
/// 顶层脚本样式文件），而非仅凭 package.json 标记文件。
fn has_dist_build_structure(dist_dir: &Path) -> bool {
    if dist_dir.join("index.html").is_file()
        || ["assets", "static", "js", "css"]
            .iter()
            .any(|sub| dist_dir.join(sub).is_dir())
    {
        return true;
    }
    let Ok(rd) = fs::read_dir(dist_dir) else {
        return false;
    };
    rd.flatten().any(|entry| {
        entry.path().is_file()
            && entry
                .path()
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| {
                    matches!(
                        ext.to_lowercase().as_str(),
                        "js" | "mjs" | "css" | "map" | "html" | "wasm"
                    )
                })
    })
}

/// junction/symlink 扫描项锁定：不计可回收、默认不勾选，
/// 删除侧同样拒绝跟随（断链只删链接是删除侧的单独路径）。
fn lock_reparse_item(item: &mut ScanItem) {
    item.locked = true;
    item.default_selected = false;
    item.size_bytes = 0;
    item.estimated_releasable_bytes = 0;
    item.lock_reason = Some("该目录是链接（junction/symlink），已锁定不删、不计可回收".to_string());
    if !item.badges.iter().any(|b| b == "链接目录") {
        item.badges.push("链接目录".to_string());
    }
    item.detail = format!("{}；链接目录已锁定，目标体积不计入可回收", item.detail);
}

fn push_build_item(results: &mut Vec<ScanItem>, mut item: ScanItem) {
    if is_reparse_path(Path::new(&item.path)) {
        lock_reparse_item(&mut item);
    }
    results.push(item);
}

pub fn scan_build_artifacts(config: &AppConfig, running_exes: &[String]) -> Vec<ScanItem> {
    scan_build_artifacts_batched(config, running_exes, CANDIDATE_BATCH_SIZE)
}

/// 流式扫描构建产物：边走目录树边分批检查，不再先把全部候选目录
/// 收集成一个大 Vec 再处理。去重口径不变（候选目录、结果路径均按
/// 规范化路径先到先得），最终仍按体积降序。
fn scan_build_artifacts_batched(
    config: &AppConfig,
    running_exes: &[String],
    batch_size: usize,
) -> Vec<ScanItem> {
    let skip_walk = [
        "target",
        "node_modules",
        ".git",
        ".gemini",
        "dist",
        "build",
        ".next",
        ".nuxt",
        "brain",
        "scratch",
    ];

    let mut seen = HashSet::new();
    let mut dedup_paths = HashSet::new();
    let mut out: Vec<ScanItem> = Vec::new();
    let mut batch: Vec<PathBuf> = Vec::with_capacity(batch_size.max(1));

    // 检查一批候选目录并把去重后的结果并入 out，随后清空 batch 复用容量
    fn flush_batch(
        batch: &mut Vec<PathBuf>,
        config: &AppConfig,
        running_exes: &[String],
        dedup_paths: &mut HashSet<String>,
        out: &mut Vec<ScanItem>,
    ) {
        if batch.is_empty() {
            return;
        }
        let items: Vec<ScanItem> = batch
            .par_iter()
            .flat_map_iter(|proj_dir| inspect_project_dir(proj_dir, config, running_exes))
            .collect();
        for item in items {
            if dedup_paths.insert(normalize_win_path(Path::new(&item.path))) {
                out.push(item);
            }
        }
        batch.clear();
    }

    for root_str in &config.scan_roots {
        let root = PathBuf::from(root_str);
        if !root.exists() {
            continue;
        }
        let walker = WalkDir::new(&root)
            .max_depth(5)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| {
                if e.depth() == 0 {
                    return true;
                }
                if let Ok(meta) = e.metadata() {
                    if is_reparse_point(&meta) {
                        return false;
                    }
                }
                if !e.file_type().is_dir() {
                    return false;
                }
                let name = e.file_name().to_string_lossy();
                !skip_walk.iter().any(|s| name.eq_ignore_ascii_case(s))
            });

        for entry in walker.flatten() {
            if entry.file_type().is_dir() {
                let path = entry.path().to_path_buf();
                if seen.insert(normalize_win_path(&path)) {
                    batch.push(path);
                    if batch.len() >= batch_size.max(1) {
                        flush_batch(&mut batch, config, running_exes, &mut dedup_paths, &mut out);
                    }
                }
            }
        }
    }
    flush_batch(&mut batch, config, running_exes, &mut dedup_paths, &mut out);

    out.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
    out
}

fn inspect_project_dir(
    proj_dir: &Path,
    config: &AppConfig,
    running_exes: &[String],
) -> Vec<ScanItem> {
    let mut results = Vec::new();
    // 同一项目目录的活跃判定只算一次（Gradle/前端多子目录共用），
    // 且 is_project_active 命中窗口内 mtime 即提前退出，不走完整棵树。
    let mut active_cache: Vec<(PathBuf, bool)> = Vec::new();
    let mut is_active = |dir: &Path| -> bool {
        if let Some((_, v)) = active_cache.iter().find(|(p, _)| p == dir) {
            return *v;
        }
        let v = is_project_active(dir, config.active_days);
        active_cache.push((dir.to_path_buf(), v));
        v
    };
    let proj_name = proj_dir
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| proj_dir.to_string_lossy().to_string());

    // 1) Rust / Cargo / Tauri 项目
    let cargo_toml = proj_dir.join("Cargo.toml");
    let target_dir = proj_dir.join("target");
    if cargo_toml.is_file() && target_dir.is_dir() {
        let project_root = proj_dir
            .file_name()
            .is_some_and(|n| n.eq_ignore_ascii_case("src-tauri"))
            .then(|| proj_dir.parent())
            .flatten()
            .unwrap_or(proj_dir);
        let display_name = project_root
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| proj_name.clone());

        if is_reparse_path(&target_dir) {
            push_build_item(&mut results, make_build_item(
                &format!("{display_name} · Rust/Tauri target 缓存"),
                &target_dir,
                0,
                0,
                RiskLevel::Caution,
                false,
                vec!["链接目录".to_string()],
                "target 是链接目录，已锁定不删",
            ));
        } else if let Some(running_exe) = find_running_exe_inside(&target_dir, running_exes) {
            // 命中运行中进程：只列纯中间构建子目录，绝不列整个 target 和 release 顶层 exe
            let exe_name = Path::new(&running_exe)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "运行程序".to_string());

            let debug_dir = target_dir.join("debug");
            if debug_dir.is_dir() && find_running_exe_inside(&debug_dir, running_exes).is_none() {
                let (bytes, files, latest) = measure_dir_with_latest(&debug_dir, &[]);
                if bytes >= MIN_BUILD_BYTES || is_reparse_path(&debug_dir) {
                    // 中间目录活跃判定：项目活跃或 debug 深层最新改动
                    // 在活跃窗口内（可能正在构建），降 Caution 不默认勾选
                    let active = is_active(project_root)
                        || latest
                            .map(|t| !is_aged_at(t, SystemTime::now(), config.active_days))
                            .unwrap_or(true);
                    let (risk, default_sel) = build_artifact_verdict(active, true);
                    push_build_item(&mut results, make_build_item(
                        &format!("{display_name} · Rust Debug 构建缓存"),
                        &debug_dir,
                        bytes,
                        files,
                        risk,
                        default_sel,
                        if active {
                            vec!["进程保护".to_string(), "活跃开发中".to_string()]
                        } else {
                            vec!["进程保护".to_string(), "安全建议".to_string()]
                        },
                        &format!(
                            "已跳过正在运行的 {exe_name}，仅清理 debug 中间编译缓存{}",
                            if active { "（近期有改动，默认不勾选）" } else { "" }
                        ),
                    ));
                }
            }

            let release_dir = target_dir.join("release");
            for sub_name in ["deps", "build", "incremental", ".fingerprint", "examples"] {
                let sub = release_dir.join(sub_name);
                if sub.is_dir() && find_running_exe_inside(&sub, running_exes).is_none() {
                    let (bytes, files, latest) = measure_dir_with_latest(&sub, &[]);
                    if bytes >= MIN_BUILD_BYTES || is_reparse_path(&sub) {
                        let active = is_active(project_root)
                            || latest
                                .map(|t| !is_aged_at(t, SystemTime::now(), config.active_days))
                                .unwrap_or(true);
                        let (risk, default_sel) = build_artifact_verdict(active, true);
                        push_build_item(&mut results, make_build_item(
                            &format!("{display_name} · Release 中间产物 ({sub_name})"),
                            &sub,
                            bytes,
                            files,
                            risk,
                            default_sel,
                            if active {
                                vec!["进程保护".to_string(), "活跃开发中".to_string()]
                            } else {
                                vec!["进程保护".to_string(), "安全建议".to_string()]
                            },
                            &format!(
                                "已完整保留运行中的 {exe_name}，仅清理 release\\{sub_name} 中间构建文件{}",
                                if active { "（近期有改动，默认不勾选）" } else { "" }
                            ),
                        ));
                    }
                }
            }
        } else {
            let (bytes, files) = measure_dir(&target_dir, &[]);
            if bytes >= MIN_BUILD_BYTES || is_reparse_path(&target_dir) {
                let active = is_active(project_root);
                // 仅有 Cargo.toml 标记、无 debug/release 等构建结构
                // 佐证的 target 可能是同名数据目录，降 Caution。
                let corroborated = has_target_build_structure(&target_dir);
                let (risk, default_sel) = build_artifact_verdict(active, corroborated);
                let (badges, detail) = if active {
                    (
                        vec!["活跃开发中".to_string()],
                        format!(
                            "最近 {} 天内有文件改动（活跃项目），默认不勾选以保留增量编译缓存",
                            config.active_days
                        ),
                    )
                } else if !corroborated {
                    (
                        vec!["仅标记文件判定".to_string(), "请确认后勾选".to_string()],
                        "仅凭 Cargo.toml 标记文件判定，未见 debug/release 等典型构建结构，\
                         可能是同名数据目录，默认不勾选，请确认后再清理"
                            .to_string(),
                    )
                } else {
                    (
                        vec!["安全建议".to_string()],
                        "历史 Rust/Cargo 编译缓存，删除不影响源码，需要时可执行 cargo build 重建"
                            .to_string(),
                    )
                };
                push_build_item(&mut results, make_build_item(
                    &format!("{display_name} · Rust/Tauri target 缓存"),
                    &target_dir,
                    bytes,
                    files,
                    risk,
                    default_sel,
                    badges,
                    &detail,
                ));
            }
        }
    }

    // 2) Gradle / Android 构建缓存
    let has_gradle = proj_dir.join("build.gradle").is_file()
        || proj_dir.join("build.gradle.kts").is_file()
        || proj_dir.join("settings.gradle").is_file()
        || proj_dir.join("settings.gradle.kts").is_file();
    if has_gradle {
        for sub_rel in ["build", r"app\build"] {
            let build_dir = proj_dir.join(sub_rel);
            if build_dir.is_dir() && find_running_exe_inside(&build_dir, running_exes).is_none() {
                let (bytes, files) = measure_dir(&build_dir, &[]);
                if bytes >= MIN_BUILD_BYTES || is_reparse_path(&build_dir) {
                    let active = is_active(proj_dir);
                    push_build_item(&mut results, make_build_item(
                        &format!("{proj_name} · Gradle 构建目录 ({sub_rel})"),
                        &build_dir,
                        bytes,
                        files,
                        if active { RiskLevel::Caution } else { RiskLevel::Safe },
                        !active,
                        vec![if active {
                            "活跃开发中".to_string()
                        } else {
                            "安全建议".to_string()
                        }],
                        "Gradle/Android 编译中间产物，可随时通过 Gradle 重新生成",
                    ));
                }
            }
        }
    }

    // 3) 前端构建产物 (dist / .next / .nuxt) 与可选 node_modules
    if proj_dir.join("package.json").is_file() {
        for sub_name in ["dist", ".next", ".nuxt"] {
            let out_dir = proj_dir.join(sub_name);
            if out_dir.is_dir() && find_running_exe_inside(&out_dir, running_exes).is_none() {
                let (bytes, files) = measure_dir(&out_dir, &[]);
                if bytes >= MIN_BUILD_BYTES || is_reparse_path(&out_dir) {
                    let active = is_active(proj_dir);
                    // dist 仅凭 package.json 标记、无入口页/资源
                    // 结构佐证时降 Caution；.next/.nuxt 目录名本身
                    // 即框架专属，不在此列。
                    let corroborated =
                        sub_name != "dist" || has_dist_build_structure(&out_dir);
                    let (risk, default_sel) = build_artifact_verdict(active, corroborated);
                    let (badges, detail) = if active {
                        (
                            vec!["活跃开发中".to_string()],
                            "前端打包输出或框架编译缓存目录（活跃项目，默认不勾选）",
                        )
                    } else if !corroborated {
                        (
                            vec![
                                "仅标记文件判定".to_string(),
                                "请确认后勾选".to_string(),
                            ],
                            "仅凭 package.json 标记文件判定，未见 index.html/assets 等\
                             典型打包结构，可能是同名数据目录，默认不勾选，请确认后再清理",
                        )
                    } else {
                        (
                            vec!["安全建议".to_string()],
                            "前端打包输出或框架编译缓存目录",
                        )
                    };
                    push_build_item(&mut results, make_build_item(
                        &format!("{proj_name} · 前端产物 ({sub_name})"),
                        &out_dir,
                        bytes,
                        files,
                        risk,
                        default_sel,
                        badges,
                        detail,
                    ));
                }
            }
        }

        if config.include_node_modules {
            let nm_dir = proj_dir.join("node_modules");
            if nm_dir.is_dir() && find_running_exe_inside(&nm_dir, running_exes).is_none() {
                let (bytes, files) = measure_dir(&nm_dir, &[]);
                if bytes >= MIN_BUILD_BYTES || is_reparse_path(&nm_dir) {
                    push_build_item(&mut results, make_build_item(
                        &format!("{proj_name} · node_modules 依赖"),
                        &nm_dir,
                        bytes,
                        files,
                        RiskLevel::Caution,
                        false,
                        vec!["需重装依赖".to_string()],
                        "删除后需在该项目重新执行 npm/pnpm install 才能运行或构建",
                    ));
                }
            }
        }
    }

    results
}

#[allow(clippy::too_many_arguments)]
fn make_build_item(
    title: &str,
    path: &Path,
    size_bytes: u64,
    file_count: u64,
    risk_level: RiskLevel,
    default_selected: bool,
    badges: Vec<String>,
    detail: &str,
) -> ScanItem {
    ScanItem {
        id: format!("build::{}", normalize_win_path(path)),
        category: ScanCategory::BuildArtifacts,
        category_label: "构建产物清理".to_string(),
        title: title.to_string(),
        path: path.to_string_lossy().to_string(),
        size_bytes,
        total_bytes: size_bytes,
        estimated_releasable_bytes: size_bytes,
        file_count,
        risk_level,
        default_selected,
        locked: false,
        lock_reason: None,
        badges,
        detail: format!("{}；{}", detail, estimated_vs_total_note(size_bytes, size_bytes)),
        last_modified: get_path_mtime_string(path),
        delete_strategy: DeleteStrategy::Dir,
        min_age_days: 0,
    }
}

pub fn scan_app_updaters() -> Vec<ScanItem> {
    // mod 层签名不变（不传 config/进程表），在此自行读配置与
    // 进程表；配置损坏时回退默认值做只读扫描，删除侧仍会
    // 因配置损坏中止，不会带默认白名单盲清。
    let cfg = load_config().unwrap_or_else(|_| default_config());
    let running_exes = get_running_process_exes();
    scan_app_updaters_in(
        &local_app_data_dir(),
        &cfg,
        &running_exes,
        SystemTime::now(),
    )
}

fn scan_app_updaters_in(
    local: &Path,
    config: &AppConfig,
    running_exes: &[String],
    now: SystemTime,
) -> Vec<ScanItem> {
    let Ok(rd) = fs::read_dir(local) else {
        return Vec::new();
    };
    let mut dirs = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            let name = entry.file_name().to_string_lossy().to_lowercase();
            if name.ends_with("-updater") {
                dirs.push(p);
            }
        }
    }

    let min_age_days = config.effective_updater_min_age_days();
    let mut out: Vec<ScanItem> = dirs
        .par_iter()
        .filter_map(|dir| {
            build_updater_item(dir, min_age_days, running_exes, now)
        })
        .collect();

    out.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
    out
}

/// updater 分账统计：预计释放只含超过年龄门槛的安装包与
/// pending；pending 活跃（未完成下载文件 / 进程占用 /
/// 1 天内有改动）单独标记，扫描层据此锁定不删。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UpdaterMeasure {
    pub eligible_bytes: u64,
    pub eligible_files: u64,
    pub total_bytes: u64,
    pub total_files: u64,
    pub pending_bytes: u64,
    pub pending_active: bool,
    pub pending_occupied: bool,
    /// pending 里只有超过年龄门槛的陈旧未完成下载文件
    /// （如陈旧 .tmp）：不再锁定，降 Caution 不默认勾选。
    pub pending_stale_partial: bool,
    /// pending 本身是链接：锁定不删、不计可回收。
    pub pending_is_link: bool,
}

/// updater 分级纯判定：pending 活跃锁定不删；有未达年龄
/// 门槛的近期内容时降 Caution 不默认勾选；全部达标才 Safe
/// 默认勾选。返回 (risk, default_selected, locked)。
fn updater_verdict(
    pending_active: bool,
    has_recent: bool,
    stale_partial: bool,
) -> (RiskLevel, bool, bool) {
    if pending_active {
        (RiskLevel::Caution, false, true)
    } else if has_recent || stale_partial {
        (RiskLevel::Caution, false, false)
    } else {
        (RiskLevel::Safe, true, false)
    }
}

fn build_updater_item(
    dir: &Path,
    min_age_days: u64,
    running_exes: &[String],
    now: SystemTime,
) -> Option<ScanItem> {
    if is_reparse_path(dir) {
        let folder_name = dir
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let mut item = ScanItem {
            id: format!("updater::{}", normalize_win_path(dir)),
            category: ScanCategory::AppUpdaters,
            category_label: "客户端更新器残留".to_string(),
            title: format!("{folder_name} 安装包缓存"),
            path: dir.to_string_lossy().to_string(),
            size_bytes: 0,
            total_bytes: 0,
            estimated_releasable_bytes: 0,
            file_count: 0,
            risk_level: RiskLevel::Caution,
            default_selected: false,
            locked: false,
            lock_reason: None,
            badges: vec!["链接目录".to_string()],
            detail: "updater 目录是链接，已锁定不删".to_string(),
            last_modified: get_path_mtime_string(dir),
            delete_strategy: DeleteStrategy::UpdaterCache,
            min_age_days,
        };
        lock_reparse_item(&mut item);
        return Some(item);
    }
    let measure = measure_updater_cache_aged_at(dir, min_age_days, running_exes, now);
    if (measure.total_bytes < MIN_UPDATER_BYTES || measure.total_files == 0)
        && !measure.pending_is_link
    {
        return None;
    }
    let folder_name = dir
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let has_recent = measure.eligible_bytes < measure.total_bytes;
    let (risk, default_sel, locked) = updater_verdict(
        measure.pending_active,
        has_recent,
        measure.pending_stale_partial,
    );
    let (badges, lock_reason, detail) = if measure.pending_active {
        let reason = if measure.pending_is_link {
            "pending 是链接目录，已锁定不删、不计可回收"
        } else if measure.pending_occupied {
            "pending 内有正在运行的进程，可能正在下载/安装更新，已锁定不删"
        } else {
            "pending 近 1 天内有改动或含未完成下载文件，可能正在下载/等待安装，已锁定不删"
        };
        (
            vec!["正在下载/更新中".to_string(), "已锁定保护".to_string()],
            Some(reason.to_string()),
            format!(
                "{reason}；{}",
                estimated_vs_total_note(measure.eligible_bytes, measure.total_bytes)
            ),
        )
    } else if measure.pending_stale_partial {
        (
            vec!["陈旧未完成下载".to_string(), "请确认后勾选".to_string()],
            None,
            format!(
                "pending 含超过 {min_age_days} 天的陈旧未完成下载文件（如 .tmp），\
                 已降为谨慎、默认不勾选，确认不再下载后可手动勾选清理；{}",
                estimated_vs_total_note(measure.eligible_bytes, measure.total_bytes)
            ),
        )
    } else if has_recent {
        (
            vec![
                format!("未达 {min_age_days} 天门槛"),
                "请确认后勾选".to_string(),
            ],
            None,
            format!(
                "仅超过 {min_age_days} 天的 pending 与 .exe/.msi/.nupkg 计入预计释放，\
                 近期更新包默认不勾选；{}",
                estimated_vs_total_note(measure.eligible_bytes, measure.total_bytes)
            ),
        )
    } else {
        (
            vec!["安全建议".to_string()],
            None,
            format!(
                "仅清理超过 {min_age_days} 天的 pending 目录与 .exe/.msi/.nupkg \
                 旧安装包缓存，不影响应用运行；{}",
                estimated_vs_total_note(measure.eligible_bytes, measure.total_bytes)
            ),
        )
    };
    Some(ScanItem {
        id: format!("updater::{}", normalize_win_path(dir)),
        category: ScanCategory::AppUpdaters,
        category_label: "客户端更新器残留".to_string(),
        title: format!("{folder_name} 安装包缓存"),
        path: dir.to_string_lossy().to_string(),
        // size_bytes = 预计释放（达标部分），总量另见 total_bytes
        size_bytes: measure.eligible_bytes,
        total_bytes: measure.total_bytes,
        estimated_releasable_bytes: measure.eligible_bytes,
        file_count: measure.eligible_files,
        risk_level: risk,
        default_selected: default_sel,
        locked,
        lock_reason,
        badges,
        detail,
        last_modified: get_path_mtime_string(dir),
        delete_strategy: DeleteStrategy::UpdaterCache,
        // 仅供展示参考：删除侧按后端配置年龄复检，不信任前端回传值
        min_age_days,
    })
}

/// 精确统计 updater 目录中待清理的 pending 子目录与
/// .exe/.msi/.nupkg 文件体积（总量口径，兼容旧调用）。
pub fn measure_updater_cache(updater_dir: &Path) -> (u64, u64) {
    let m = measure_updater_cache_aged_at(updater_dir, 0, &[], SystemTime::now());
    (m.total_bytes, m.total_files)
}

/// 按年龄门槛分账统计 updater 缓存。pending 整目录按其
/// 最新 mtime 判定（里面只要有新文件就整目录保留）；
/// pending 外的安装包逐文件判定。
pub fn measure_updater_cache_aged_at(
    updater_dir: &Path,
    min_age_days: u64,
    running_exes: &[String],
    now: SystemTime,
) -> UpdaterMeasure {
    let mut out = UpdaterMeasure::default();

    let pending = updater_dir.join("pending");
    if is_reparse_path(&pending) {
        out.pending_is_link = true;
        out.pending_active = true;
    } else if pending.is_dir() {
        let (b, c, latest) = measure_dir_with_latest(&pending, &[]);
        out.pending_bytes = b;
        out.total_bytes += b;
        out.total_files += c;
        out.pending_occupied = find_running_exe_inside(&pending, running_exes).is_some()
            || find_running_exe_inside(updater_dir, running_exes).is_some();
        let partial_state = pending_partial_state(&pending, now, min_age_days);
        out.pending_stale_partial = partial_state == PendingPartialState::Stale;
        let has_partial = partial_state == PendingPartialState::Active;
        let recently_touched = latest
            .map(|t| !is_aged_at(t, now, PENDING_ACTIVE_DAYS))
            .unwrap_or(true);
        out.pending_active = b > 0 && (out.pending_occupied || has_partial || recently_touched);
        let pending_aged = latest
            .map(|t| is_aged_at(t, now, min_age_days))
            .unwrap_or(false);
        if pending_aged && !out.pending_active {
            out.eligible_bytes += b;
            out.eligible_files += c;
        }
    }

    for entry in WalkDir::new(updater_dir)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            if let Ok(meta) = e.metadata() {
                if is_reparse_point(&meta) {
                    return false;
                }
            }
            // pending 已单独统计，这里跳过避免重复累计；
            // .git/.gemini 子树不统计、不删除
            let name = e.file_name().to_string_lossy();
            !(e.depth() == 1
                && e.file_type().is_dir()
                && name.eq_ignore_ascii_case("pending"))
                && !(e.file_type().is_dir()
                    && (name.eq_ignore_ascii_case(".git")
                        || name.eq_ignore_ascii_case(".gemini")))
        })
        .flatten()
    {
        if entry.file_type().is_file() && is_updater_installer_ext(entry.path()) {
            if let Ok(meta) = entry.metadata() {
                out.total_bytes += meta.len();
                out.total_files += 1;
                let aged = meta
                    .modified()
                    .map(|t| is_aged_at(t, now, min_age_days))
                    .unwrap_or(false);
                if aged {
                    out.eligible_bytes += meta.len();
                    out.eligible_files += 1;
                }
            }
        }
    }
    out
}

/// pending 内未完成下载文件的状态。陈旧（超过年龄门槛）的
/// .tmp/.crdownload 等不再永久锁定 pending，降为谨慎；
/// 近期/未来 mtime/读不到 mtime 的未完成文件仍视为正在下载。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingPartialState {
    None,
    Active,
    Stale,
}

pub fn pending_partial_state(
    pending: &Path,
    now: SystemTime,
    min_age_days: u64,
) -> PendingPartialState {
    let mut saw_stale = false;
    for entry in WalkDir::new(pending)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            e.depth() == 0
                || e.metadata().map(|m| !is_reparse_point(&m)).unwrap_or(false)
        })
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let is_partial = entry
            .path()
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| {
                matches!(
                    ext.to_lowercase().as_str(),
                    "crdownload" | "part" | "partial" | "tmp" | "download"
                )
            });
        if !is_partial {
            continue;
        }
        let aged = entry
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .map(|t| is_aged_at(t, now, min_age_days))
            .unwrap_or(false);
        if aged {
            saw_stale = true;
        } else {
            return PendingPartialState::Active;
        }
    }
    if saw_stale {
        PendingPartialState::Stale
    } else {
        PendingPartialState::None
    }
}

pub fn is_updater_installer_ext(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| matches!(ext.to_lowercase().as_str(), "exe" | "msi" | "nupkg"))
}

pub fn scan_temp_files(config: &AppConfig) -> Vec<ScanItem> {
    // 与删除护栏共用精确 Temp 清单（path_guard::exact_temp_dirs），
    // 不再写死 C:\\Windows\\Temp / LOCALAPPDATA\\Temp 两处口径。
    let dirs = crate::path_guard::exact_temp_dirs();
    let windows_temp = dirs.first().cloned();
    let now = SystemTime::now();
    dirs.into_iter()
        .filter_map(|path| {
            let (title, detail) = if Some(&path) == windows_temp.as_ref() {
                (
                    "Windows 系统临时目录",
                    "部分系统文件需管理员权限，无权限或占用文件将自动跳过",
                )
            } else {
                (
                    "用户临时目录",
                    "正在被程序占用的临时文件会自动跳过",
                )
            };
            build_temp_item(title, &path, detail, config, now)
        })
        .collect()
}

/// Temp 分级纯判定：有超过门槛的可清部分才 Safe 默认勾选；
/// 只有今天/近期文件时降 Caution 不默认勾选（手动勾选删除侧
/// 仍按 min_age_days 跳过未达门槛子项）。
fn temp_verdict(eligible_bytes: u64) -> (RiskLevel, bool) {
    if eligible_bytes > 0 {
        (RiskLevel::Safe, true)
    } else {
        (RiskLevel::Caution, false)
    }
}

fn build_temp_item(
    title: &str,
    path: &Path,
    detail: &str,
    config: &AppConfig,
    now: SystemTime,
) -> Option<ScanItem> {
    if is_reparse_path(path) {
        let mut item = ScanItem {
            id: format!("temp::{}", normalize_win_path(path)),
            category: ScanCategory::TempFiles,
            category_label: "系统/用户临时文件".to_string(),
            title: title.to_string(),
            path: path.to_string_lossy().to_string(),
            size_bytes: 0,
            total_bytes: 0,
            estimated_releasable_bytes: 0,
            file_count: 0,
            risk_level: RiskLevel::Caution,
            default_selected: false,
            locked: false,
            lock_reason: None,
            badges: vec!["链接目录".to_string()],
            detail: "Temp 目录是链接，已锁定不删".to_string(),
            last_modified: get_path_mtime_string(path),
            delete_strategy: DeleteStrategy::DirContents,
            min_age_days: config.effective_temp_min_age_days(),
        };
        lock_reparse_item(&mut item);
        return Some(item);
    }
    if !path.is_dir() {
        return None;
    }
    // 有效门槛下限 1 天（旧配置 0 也抬升）：今天的文件
    // 不计入预计释放、不默认勾选；配置可调大。
    let min_age_days = config.effective_temp_min_age_days();
    let measure = measure_dir_contents_aged_at(path, min_age_days, now);
    if measure.total_bytes < MIN_CACHE_BYTES && measure.total_files == 0 {
        return None;
    }
    if measure.total_bytes == 0 && measure.reparse_children == 0 {
        return None;
    }
    let (risk, default_sel) = temp_verdict(measure.eligible_bytes);
    let mut badges = if measure.eligible_bytes > 0 {
        vec![
            "安全建议".to_string(),
            format!("仅清 {min_age_days} 天前"),
            "锁文件自动跳过".to_string(),
        ]
    } else {
        vec![
            "今日文件保留".to_string(),
            format!("未达 {min_age_days} 天门槛"),
        ]
    };
    if measure.reparse_children > 0 {
        badges.push(format!("{} 个链接子项跳过", measure.reparse_children));
    }
    Some(ScanItem {
        id: format!("temp::{}", normalize_win_path(path)),
        category: ScanCategory::TempFiles,
        category_label: "系统/用户临时文件".to_string(),
        title: format!("{title}（仅清理 {min_age_days} 天前文件）"),
        path: path.to_string_lossy().to_string(),
        // size_bytes = 预计释放（达标部分），总量另见 total_bytes
        size_bytes: measure.eligible_bytes,
        total_bytes: measure.total_bytes,
        estimated_releasable_bytes: measure.eligible_bytes,
        file_count: measure.eligible_files,
        risk_level: risk,
        default_selected: default_sel,
        locked: false,
        lock_reason: None,
        badges,
        detail: format!(
            "{detail}；{}",
            estimated_vs_total_note(measure.eligible_bytes, measure.total_bytes)
        ),
        last_modified: get_path_mtime_string(path),
        delete_strategy: DeleteStrategy::DirContents,
        min_age_days,
    })
}

pub fn scan_pkg_caches() -> Vec<ScanItem> {
    let local = local_app_data_dir();
    let home = user_home_dir();

    struct CacheSpec {
        title: &'static str,
        path: PathBuf,
        risk: RiskLevel,
        default_sel: bool,
        badge: &'static str,
        detail: &'static str,
    }

    let specs = vec![
        CacheSpec {
            title: "npm 缓存 (npm-cache)",
            path: local.join("npm-cache"),
            risk: RiskLevel::Safe,
            default_sel: true,
            badge: "安全建议",
            detail: "npm 下载缓存，清理后需要时会自动按需拉取",
        },
        CacheSpec {
            title: "pnpm HTTP 缓存 (pnpm-cache)",
            path: local.join("pnpm-cache"),
            risk: RiskLevel::Safe,
            default_sel: true,
            badge: "安全建议",
            detail: "pnpm 元数据与临时缓存",
        },
        CacheSpec {
            title: "pip 缓存 (pip\\cache)",
            path: local.join("pip").join("cache"),
            risk: RiskLevel::Safe,
            default_sel: true,
            badge: "安全建议",
            detail: "Python pip 安装包本地下载缓存",
        },
        CacheSpec {
            title: "uv 缓存 (uv\\cache)",
            path: local.join("uv").join("cache"),
            risk: RiskLevel::Safe,
            default_sel: true,
            badge: "安全建议",
            detail: "Python uv 包管理器缓存",
        },
        CacheSpec {
            title: "pnpm 全局内容寻址仓库 (pnpm\\store)",
            path: local.join("pnpm").join("store"),
            risk: RiskLevel::Advanced,
            default_sel: false,
            badge: "进阶谨慎",
            detail: "被项目硬链接引用的全局仓库，清理前请确认无需离线重装依赖",
        },
        CacheSpec {
            title: "Maven 本地仓库 (.m2\\repository)",
            path: home.join(".m2").join("repository"),
            risk: RiskLevel::Advanced,
            default_sel: false,
            badge: "进阶谨慎",
            detail: "Java 项目所有本地 jar 依赖包，清理后下次 Maven 构建需联网重下",
        },
        CacheSpec {
            title: "Gradle 依赖缓存 (.gradle\\caches)",
            path: home.join(".gradle").join("caches"),
            risk: RiskLevel::Advanced,
            default_sel: false,
            badge: "进阶谨慎",
            detail: "Android/Gradle 全局依赖与构建缓存，清理后需联网重新下载",
        },
        CacheSpec {
            title: "Cargo Crate 压缩包缓存 (.cargo\\registry\\cache)",
            path: home.join(".cargo").join("registry").join("cache"),
            risk: RiskLevel::Advanced,
            default_sel: false,
            badge: "进阶谨慎",
            detail: "Rust crate .crate 压缩包缓存，删除后离线构建可能需联网拉取",
        },
    ];

    let mut out: Vec<ScanItem> = specs
        .into_par_iter()
        .filter_map(|spec| {
            if !spec.path.is_dir() {
                return None;
            }
            let is_link = is_reparse_path(&spec.path);
            let (bytes, files) = measure_dir(&spec.path, &[]);
            if bytes < MIN_CACHE_BYTES && !is_link {
                return None;
            }
            let mut item = ScanItem {
                id: format!("pkg::{}", normalize_win_path(&spec.path)),
                category: ScanCategory::PkgCaches,
                category_label: "包管理器缓存".to_string(),
                title: spec.title.to_string(),
                path: spec.path.to_string_lossy().to_string(),
                size_bytes: bytes,
                total_bytes: bytes,
                estimated_releasable_bytes: bytes,
                file_count: files,
                risk_level: spec.risk,
                default_selected: spec.default_sel,
                locked: false,
                lock_reason: None,
                badges: vec![spec.badge.to_string()],
                detail: format!(
                    "{}；{}",
                    spec.detail,
                    estimated_vs_total_note(bytes, bytes)
                ),
                last_modified: get_path_mtime_string(&spec.path),
                delete_strategy: DeleteStrategy::Dir,
                min_age_days: 0,
            };
            if is_link {
                lock_reparse_item(&mut item);
            }
            Some(item)
        })
        .collect();

    out.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
    out
}

/// 解析 IDE 目录名中的产品前缀与版本号段（例如 IntelliJIdea2026.1 -> ("IntelliJIdea", [2026, 1])）
pub fn parse_ide_version_dir(name: &str) -> Option<(String, Vec<u32>)> {
    let idx = name.find(|c: char| c.is_ascii_digit())?;
    if idx == 0 {
        return None;
    }
    let prefix = name[..idx].to_string();
    let ver_str = &name[idx..];
    let nums: Vec<u32> = ver_str
        .split('.')
        .filter_map(|part| part.parse::<u32>().ok())
        .collect();
    if nums.is_empty() {
        return None;
    }
    Some((prefix, nums))
}

pub fn scan_ide_caches() -> Vec<ScanItem> {
    // mod 层签名不变（不传 config/进程表），在此自行读配置与
    // 进程表；配置损坏回退默认值做只读扫描（删除侧另行中止）。
    let cfg = load_config().unwrap_or_else(|_| default_config());
    let running_exes = get_running_process_exes();
    let local = local_app_data_dir();
    let now = SystemTime::now();
    let mut items = Vec::new();
    for parent in [local.join("JetBrains"), local.join("Google")] {
        items.extend(scan_ide_parent_dir_at(
            &parent,
            &cfg,
            &running_exes,
            now,
        ));
    }
    items.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
    items
}

pub fn scan_ide_parent_dir(parent: &Path) -> Vec<ScanItem> {
    let cfg = load_config().unwrap_or_else(|_| default_config());
    let running_exes = get_running_process_exes();
    scan_ide_parent_dir_at(parent, &cfg, &running_exes, SystemTime::now())
}

/// IDE 旧版本缓存分级纯判定：最新版锁定保护；旧版若最近
/// 使用过（窗口内有改动）或有进程占用，降 Caution 且默认
/// 不勾选；久未使用且无占用才 Safe 默认勾选。
/// 返回 (risk, default_selected, locked)。
fn ide_verdict(is_latest: bool, recently_used: bool, occupied: bool) -> (RiskLevel, bool, bool) {
    if is_latest {
        (RiskLevel::Safe, false, true)
    } else if recently_used || occupied {
        (RiskLevel::Caution, false, false)
    } else {
        (RiskLevel::Safe, true, false)
    }
}

fn scan_ide_parent_dir_at(
    parent: &Path,
    config: &AppConfig,
    running_exes: &[String],
    now: SystemTime,
) -> Vec<ScanItem> {
    if !parent.is_dir() {
        return Vec::new();
    }
    let Ok(rd) = fs::read_dir(parent) else {
        return Vec::new();
    };

    let mut grouped: HashMap<String, Vec<(Vec<u32>, PathBuf, String)>> = HashMap::new();
    for entry in rd.flatten() {
        let p = entry.path();
        if !p.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if let Some((product, ver)) = parse_ide_version_dir(&name) {
            // Google 目录下只匹配 AndroidStudio
            if parent
                .file_name()
                .is_some_and(|n| n.eq_ignore_ascii_case("Google"))
                && !product.to_lowercase().starts_with("androidstudio")
            {
                continue;
            }
            grouped.entry(product).or_default().push((ver, p, name));
        }
    }

    let recent_days = config.effective_ide_recent_days();
    let mut out = Vec::new();
    for (_product, mut versions) in grouped {
        versions.sort_by(|a, b| b.0.cmp(&a.0));
        for (idx, (_ver, path, name)) in versions.into_iter().enumerate() {
            let is_latest = idx == 0;
            let is_link = is_reparse_path(&path);
            let (bytes, files, latest_mtime) = measure_dir_with_latest(&path, &[]);
            if bytes < MIN_CACHE_BYTES && !is_latest && !is_link {
                continue;
            }
            if bytes == 0 && !is_link {
                continue;
            }
            // 最近使用：窗口内有文件改动；mtime 读不到按近期保护
            let recently_used = latest_mtime
                .map(|t| !is_aged_at(t, now, recent_days))
                .unwrap_or(true);
            let occupied = find_running_exe_inside(&path, running_exes).is_some();
            let (risk, default_sel, locked) = ide_verdict(is_latest, recently_used, occupied);
            // 锁定项预计释放为 0，size_bytes 保留总量供展示且
            // 不计入可回收汇总；未锁定项预计释放即目录总量。
            let estimated = if locked { 0 } else { bytes };
            let (badges, detail) = if is_latest {
                (
                    vec!["已锁定保护".to_string()],
                    format!(
                        "同产品最新版本索引与插件缓存，强制保护不参与清理；\
                         目录总量 {}，预计释放 0 B",
                        format_bytes_zh(bytes)
                    ),
                )
            } else if occupied {
                (
                    vec!["进程占用".to_string(), "请确认后勾选".to_string()],
                    format!(
                        "旧版本缓存内有正在运行的进程，默认不勾选，关闭该 IDE 后再清理；{}",
                        estimated_vs_total_note(estimated, bytes)
                    ),
                )
            } else if recently_used {
                (
                    vec![
                        format!("近 {recent_days} 天使用过"),
                        "请确认后勾选".to_string(),
                    ],
                    format!(
                        "旧版本缓存近 {recent_days} 天内仍有文件改动，可能还在使用，\
                         默认不勾选；清理不影响 AppData\\Roaming 下的个人配置与密钥；{}",
                        estimated_vs_total_note(estimated, bytes)
                    ),
                )
            } else {
                (
                    vec!["安全建议".to_string()],
                    format!(
                        "旧版本索引与本地缓存，超过 {recent_days} 天未使用，\
                         清理不影响 AppData\\Roaming 下的个人配置与密钥；{}",
                        estimated_vs_total_note(estimated, bytes)
                    ),
                )
            };
            let mut item = ScanItem {
                id: format!("ide::{}", normalize_win_path(&path)),
                category: ScanCategory::IdeCaches,
                category_label: "IDE 多版本旧缓存".to_string(),
                title: if is_latest {
                    format!("{name} (当前最新版)")
                } else {
                    format!("{name} (历史旧版本缓存)")
                },
                path: path.to_string_lossy().to_string(),
                size_bytes: bytes,
                total_bytes: bytes,
                estimated_releasable_bytes: estimated,
                file_count: files,
                risk_level: risk,
                default_selected: default_sel,
                locked,
                lock_reason: if is_latest {
                    Some("当前最新版本缓存已锁定保护，仅释放历史旧版本".to_string())
                } else {
                    None
                },
                badges,
                detail,
                last_modified: get_path_mtime_string(&path),
                delete_strategy: DeleteStrategy::Dir,
                min_age_days: 0,
            };
            if is_link {
                lock_reparse_item(&mut item);
            }
            out.push(item);
        }
    }
    out
}

pub fn is_allowed_download_installer(file_name: &str) -> bool {
    let low = file_name.to_lowercase();
    low.ends_with(".exe") || low.ends_with(".msi") || low.ends_with(".crdownload")
}

pub fn scan_downloads_installers() -> Vec<ScanItem> {
    let downloads = user_home_dir().join("Downloads");
    scan_downloads_dir(&downloads)
}

pub fn scan_downloads_dir(downloads: &Path) -> Vec<ScanItem> {
    if !downloads.is_dir() {
        return Vec::new();
    }
    let Ok(rd) = fs::read_dir(downloads) else {
        return Vec::new();
    };

    let known_installer_dirs = ["autodesk"];
    let mut out = Vec::new();

    for entry in rd.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        let name = entry.file_name().to_string_lossy().to_string();
        if is_reparse_point(&meta) {
            // 链接形式的安装包/autodesk 目录：锁定列出、不计可回收
            let is_installer_link = is_allowed_download_installer(&name);
            let is_autodesk_link =
                known_installer_dirs.contains(&name.to_lowercase().as_str());
            if is_installer_link || is_autodesk_link {
                let mut item = ScanItem {
                    id: format!("dl::{}", normalize_win_path(&p)),
                    category: ScanCategory::DownloadsInstallers,
                    category_label: "Downloads 安装残留".to_string(),
                    title: name.clone(),
                    path: p.to_string_lossy().to_string(),
                    size_bytes: 0,
                    total_bytes: 0,
                    estimated_releasable_bytes: 0,
                    file_count: 0,
                    risk_level: RiskLevel::Caution,
                    default_selected: false,
                    locked: false,
                    lock_reason: None,
                    badges: vec!["链接目录".to_string()],
                    detail: "该项是链接，已锁定不删".to_string(),
                    last_modified: get_path_mtime_string(&p),
                    delete_strategy: if is_autodesk_link {
                        DeleteStrategy::Dir
                    } else {
                        DeleteStrategy::File
                    },
                    min_age_days: 0,
                };
                lock_reparse_item(&mut item);
                out.push(item);
            }
            continue;
        }
        if meta.is_file() && is_allowed_download_installer(&name) {
            if meta.len() >= MIN_DOWNLOAD_FILE_BYTES {
                out.push(ScanItem {
                    id: format!("dl::{}", normalize_win_path(&p)),
                    category: ScanCategory::DownloadsInstallers,
                    category_label: "Downloads 安装残留".to_string(),
                    title: name,
                    path: p.to_string_lossy().to_string(),
                    size_bytes: meta.len(),
                    total_bytes: meta.len(),
                    estimated_releasable_bytes: meta.len(),
                    file_count: 1,
                    risk_level: RiskLevel::Caution,
                    default_selected: false,
                    locked: false,
                    lock_reason: None,
                    badges: vec!["安装包/未完成下载".to_string(), "请确认后勾选".to_string()],
                    detail: format!(
                        "仅扫描 .exe / .msi / .crdownload，已自动隔离文档、压缩包与通讯录；{}",
                        estimated_vs_total_note(meta.len(), meta.len())
                    ),
                    last_modified: meta.modified().ok().map(crate::disk_cleaner::scanner::format_system_time),
                    delete_strategy: DeleteStrategy::File,
                    min_age_days: 0,
                });
            }
        } else if meta.is_dir() && known_installer_dirs.contains(&name.to_lowercase().as_str()) {
            let (bytes, files) = measure_dir(&p, &[]);
            if bytes >= MIN_DOWNLOAD_FILE_BYTES {
                out.push(ScanItem {
                    id: format!("dl::{}", normalize_win_path(&p)),
                    category: ScanCategory::DownloadsInstallers,
                    category_label: "Downloads 安装残留".to_string(),
                    title: format!("{name} 解压安装残留目录"),
                    path: p.to_string_lossy().to_string(),
                    size_bytes: bytes,
                    total_bytes: bytes,
                    estimated_releasable_bytes: bytes,
                    file_count: files,
                    risk_level: RiskLevel::Caution,
                    default_selected: false,
                    locked: false,
                    lock_reason: None,
                    badges: vec!["安装解压残留".to_string(), "请确认后勾选".to_string()],
                    detail: format!(
                        "大型软件安装解压目录，软件装好后通常可安全删除；{}",
                        estimated_vs_total_note(bytes, bytes)
                    ),
                    last_modified: get_path_mtime_string(&p),
                    delete_strategy: DeleteStrategy::Dir,
                    min_age_days: 0,
                });
            }
        }
    }

    out.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn days(n: u64) -> Duration {
        Duration::from_secs(n * 86400)
    }

    fn make_ide_sandbox(tag: &str) -> PathBuf {
        let sandbox = std::env::temp_dir().join(format!(
            "devclean_test_{tag}_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&sandbox);
        for name in ["IntelliJIdea2021.1", "IntelliJIdea2025.2", "IntelliJIdea2026.1"] {
            let dir = sandbox.join(name);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("cache.bin"), vec![0u8; 6 * 1024 * 1024]).unwrap();
        }
        sandbox
    }

    #[test]
    fn jetbrains_version_sorting_locks_latest() {
        let sandbox = make_ide_sandbox("jb");
        let cfg = AppConfig::default();
        // 文件刚写、把「现在」推后 40 天：旧版本超过 30 天
        // 未使用窗口，Safe 默认勾选；最新版始终锁定。
        let items = scan_ide_parent_dir_at(
            &sandbox,
            &cfg,
            &[],
            SystemTime::now() + days(40),
        );
        assert_eq!(items.len(), 3);
        let latest = items
            .iter()
            .find(|i| i.path.ends_with("IntelliJIdea2026.1"))
            .unwrap();
        assert!(latest.locked);
        assert!(!latest.default_selected);
        assert_eq!(latest.estimated_releasable_bytes, 0);
        assert_eq!(latest.total_bytes, latest.size_bytes);

        let old1 = items
            .iter()
            .find(|i| i.path.ends_with("IntelliJIdea2021.1"))
            .unwrap();
        assert!(!old1.locked);
        assert!(old1.default_selected);
        assert_eq!(old1.risk_level, RiskLevel::Safe);

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn ide_old_version_recently_used_or_occupied_not_default_selected() {
        let sandbox = make_ide_sandbox("jb_recent");
        let cfg = AppConfig::default();
        // 刚写过文件 = 最近使用：旧版本降 Caution 不默认勾选
        let items = scan_ide_parent_dir_at(&sandbox, &cfg, &[], SystemTime::now());
        let old = items
            .iter()
            .find(|i| i.path.ends_with("IntelliJIdea2021.1"))
            .unwrap();
        assert_eq!(old.risk_level, RiskLevel::Caution);
        assert!(!old.default_selected);
        assert!(!old.locked);
        assert!(old.badges.iter().any(|b| b.contains("使用过")));

        // 久未使用但进程占用：同样不默认勾选
        let occupied_exe = normalize_win_path(
            &sandbox
                .join("IntelliJIdea2021.1")
                .join("bin")
                .join("idea64.exe"),
        );
        let items = scan_ide_parent_dir_at(
            &sandbox,
            &cfg,
            &[occupied_exe],
            SystemTime::now() + days(40),
        );
        let old = items
            .iter()
            .find(|i| i.path.ends_with("IntelliJIdea2021.1"))
            .unwrap();
        assert_eq!(old.risk_level, RiskLevel::Caution);
        assert!(!old.default_selected);
        assert!(old.badges.iter().any(|b| b == "进程占用"));
        // 未占用的另一个旧版本仍默认勾选
        let other = items
            .iter()
            .find(|i| i.path.ends_with("IntelliJIdea2025.2"))
            .unwrap();
        assert!(other.default_selected);

        // 纯判定对照
        assert_eq!(ide_verdict(true, false, false), (RiskLevel::Safe, false, true));
        assert_eq!(ide_verdict(false, true, false), (RiskLevel::Caution, false, false));
        assert_eq!(ide_verdict(false, false, true), (RiskLevel::Caution, false, false));
        assert_eq!(ide_verdict(false, false, false), (RiskLevel::Safe, true, false));

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn build_artifacts_streaming_batches_and_dedups_roots() {
        let sandbox = std::env::temp_dir().join(format!(
            "devclean_test_stream_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&sandbox);
        // 3 个前端项目，各带 >5MB 的 dist
        for name in ["proj_a", "proj_b", "proj_c"] {
            let proj = sandbox.join(name);
            let dist = proj.join("dist");
            fs::create_dir_all(&dist).unwrap();
            fs::write(proj.join("package.json"), b"{}").unwrap();
            fs::write(dist.join("bundle.js"), vec![0u8; 6 * 1024 * 1024]).unwrap();
        }
        let root = sandbox.to_string_lossy().to_string();
        let config = AppConfig {
            // 同一扫描根重复出现：候选与结果都应去重
            scan_roots: vec![root.clone(), root],
            ..AppConfig::default()
        };
        // batch_size=2 强制多批流式处理（候选目录数 > 2）
        let items = scan_build_artifacts_batched(&config, &[], 2);
        assert_eq!(items.len(), 3, "items: {:?}", items.iter().map(|i| &i.path).collect::<Vec<_>>());
        let mut paths: Vec<&str> = items.iter().map(|i| i.path.as_str()).collect();
        paths.sort_unstable();
        paths.dedup();
        assert_eq!(paths.len(), 3);
        assert!(items.iter().all(|i| i.path.ends_with("dist")));

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn marker_only_dist_and_target_downgraded_to_caution() {
        // 纯判定
        assert_eq!(build_artifact_verdict(false, false), (RiskLevel::Caution, false));
        assert_eq!(build_artifact_verdict(false, true), (RiskLevel::Safe, true));
        assert_eq!(build_artifact_verdict(true, true), (RiskLevel::Caution, false));

        let sandbox = std::env::temp_dir().join(format!(
            "devclean_test_marker_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&sandbox);
        // dist 里只有数据文件、无打包结构；target 里只有数据文件
        let dist = sandbox.join("dist");
        fs::create_dir_all(&dist).unwrap();
        fs::write(dist.join("data.bin"), vec![0u8; 1024]).unwrap();
        assert!(!has_dist_build_structure(&dist));
        fs::write(dist.join("index.html"), b"<html></html>").unwrap();
        assert!(has_dist_build_structure(&dist));

        let target = sandbox.join("target");
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("data.bin"), vec![0u8; 1024]).unwrap();
        assert!(!has_target_build_structure(&target));
        fs::create_dir_all(target.join("release")).unwrap();
        assert!(has_target_build_structure(&target));

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn temp_today_files_not_default_selected_and_estimated_split() {
        let sandbox = std::env::temp_dir().join(format!(
            "devclean_test_temp_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&sandbox);
        fs::create_dir_all(&sandbox).unwrap();
        fs::write(sandbox.join("today.bin"), vec![0u8; 6 * 1024 * 1024]).unwrap();

        // 旧配置 temp_min_age_days=0 也抬升到 1 天门槛
        let cfg = AppConfig {
            temp_min_age_days: 0,
            ..AppConfig::default()
        };
        let item = build_temp_item("Temp", &sandbox, "detail", &cfg, SystemTime::now())
            .expect("temp item listed");
        assert_eq!(item.min_age_days, 1);
        assert!(!item.default_selected);
        assert_eq!(item.risk_level, RiskLevel::Caution);
        assert_eq!(item.estimated_releasable_bytes, 0);
        assert_eq!(item.size_bytes, 0);
        assert_eq!(item.total_bytes, 6 * 1024 * 1024);
        assert!(item.detail.contains("预计释放 0 B"));
        assert!(item.detail.contains("目录总量"));

        // 2 天后同一文件超过门槛：Safe 默认勾选，预计=总量
        let item = build_temp_item(
            "Temp",
            &sandbox,
            "detail",
            &cfg,
            SystemTime::now() + days(2),
        )
        .unwrap();
        assert!(item.default_selected);
        assert_eq!(item.risk_level, RiskLevel::Safe);
        assert_eq!(item.estimated_releasable_bytes, item.total_bytes);

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn updater_age_gate_and_pending_active_lock() {
        let sandbox = std::env::temp_dir().join(format!(
            "devclean_test_updater_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&sandbox);
        let updater = sandbox.join("someapp-updater");
        let pending = updater.join("pending");
        fs::create_dir_all(&pending).unwrap();
        fs::write(updater.join("setup.exe"), vec![0u8; 2 * 1024 * 1024]).unwrap();
        fs::write(pending.join("update.exe"), vec![0u8; 2 * 1024 * 1024]).unwrap();
        let now = SystemTime::now();

        // 刚下载：pending 活跃锁定不删，默认不勾选，预计释放 0
        let item = build_updater_item(&updater, 7, &[], now).unwrap();
        assert!(item.locked);
        assert!(!item.default_selected);
        assert_eq!(item.risk_level, RiskLevel::Caution);
        assert_eq!(item.estimated_releasable_bytes, 0);
        assert_eq!(item.total_bytes, 4 * 1024 * 1024);
        assert_eq!(item.min_age_days, 7);

        // 3 天后：pending 不再活跃，但未达 7 天门槛，不默认勾选
        let item = build_updater_item(&updater, 7, &[], now + days(3)).unwrap();
        assert!(!item.locked);
        assert!(!item.default_selected);
        assert_eq!(item.risk_level, RiskLevel::Caution);
        assert_eq!(item.estimated_releasable_bytes, 0);

        // 8 天后：全部达标，Safe 默认勾选，预计=总量
        let item = build_updater_item(&updater, 7, &[], now + days(8)).unwrap();
        assert!(!item.locked);
        assert!(item.default_selected);
        assert_eq!(item.risk_level, RiskLevel::Safe);
        assert_eq!(item.estimated_releasable_bytes, item.total_bytes);

        // pending 含近期未完成下载文件：锁定不删，
        // pending 不计入预计释放，达标安装包仍单独计
        fs::write(pending.join("update.exe.crdownload"), vec![0u8; 1024]).unwrap();
        let item = build_updater_item(&updater, 7, &[], now + days(3)).unwrap();
        assert!(item.locked);
        assert!(!item.default_selected);
        assert_eq!(item.estimated_releasable_bytes, 0);
        // 陈旧未完成下载（超过 7 天门槛）：降 Caution 不锁定、
        // 不默认勾选，预计释放含 pending
        let item = build_updater_item(&updater, 7, &[], now + days(30)).unwrap();
        assert!(!item.locked);
        assert!(!item.default_selected);
        assert_eq!(item.risk_level, RiskLevel::Caution);
        assert!(item.badges.iter().any(|b| b.contains("陈旧")));
        assert_eq!(item.estimated_releasable_bytes, item.total_bytes);

        // 纯判定对照
        assert_eq!(
            updater_verdict(true, false, false),
            (RiskLevel::Caution, false, true)
        );
        assert_eq!(
            updater_verdict(false, true, false),
            (RiskLevel::Caution, false, false)
        );
        assert_eq!(
            updater_verdict(false, false, true),
            (RiskLevel::Caution, false, false)
        );
        assert_eq!(
            updater_verdict(false, false, false),
            (RiskLevel::Safe, true, false)
        );

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn running_target_intermediate_dirs_active_not_default_selected() {
        let sandbox = std::env::temp_dir().join(format!(
            "devclean_test_running_target_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&sandbox);
        let proj = sandbox.join("proj");
        let debug = proj.join("target").join("debug");
        let deps = proj.join("target").join("release").join("deps");
        fs::create_dir_all(&debug).unwrap();
        fs::create_dir_all(&deps).unwrap();
        fs::write(proj.join("Cargo.toml"), b"[package]").unwrap();
        fs::write(debug.join("cache.bin"), vec![0u8; 6 * 1024 * 1024]).unwrap();
        fs::write(deps.join("cache.bin"), vec![0u8; 6 * 1024 * 1024]).unwrap();
        let running = vec![normalize_win_path(
            &proj.join("target").join("release").join("app.exe"),
        )];
        // 文件刚写、活跃窗口 7 天：中间目录降 Caution 不默认勾选
        let cfg = AppConfig {
            active_days: 7,
            ..AppConfig::default()
        };
        let items = inspect_project_dir(&proj, &cfg, &running);
        assert_eq!(items.len(), 2, "items: {:?}", items.iter().map(|i| &i.title).collect::<Vec<_>>());
        assert!(items.iter().all(|i| !i.default_selected));
        assert!(items.iter().all(|i| i.risk_level == RiskLevel::Caution));
        assert!(items
            .iter()
            .all(|i| i.badges.iter().any(|b| b == "活跃开发中")));
        let _ = fs::remove_dir_all(&sandbox);
    }

    #[cfg(unix)]
    #[test]
    fn junction_scan_items_locked_and_not_reclaimable() {
        let sandbox = std::env::temp_dir().join(format!(
            "devclean_test_junction_scan_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&sandbox);
        fs::create_dir_all(sandbox.join("real")).unwrap();
        fs::write(sandbox.join("real").join("big.bin"), vec![0u8; 6 * 1024 * 1024]).unwrap();

        // updater 根是链接
        std::os::unix::fs::symlink(sandbox.join("real"), sandbox.join("someapp-updater"))
            .unwrap();
        let item = build_updater_item(
            &sandbox.join("someapp-updater"),
            7,
            &[],
            SystemTime::now(),
        )
        .unwrap();
        assert!(item.locked);
        assert_eq!(item.estimated_releasable_bytes, 0);
        assert_eq!(item.size_bytes, 0);

        // Temp 根是链接
        std::os::unix::fs::symlink(sandbox.join("real"), sandbox.join("Temp")).unwrap();
        let item = build_temp_item(
            "Temp",
            &sandbox.join("Temp"),
            "detail",
            &AppConfig::default(),
            SystemTime::now(),
        )
        .unwrap();
        assert!(item.locked);
        assert_eq!(item.estimated_releasable_bytes, 0);

        // Downloads 里链接形式的安装包
        let downloads = sandbox.join("Downloads");
        fs::create_dir_all(&downloads).unwrap();
        std::os::unix::fs::symlink(
            sandbox.join("real").join("big.bin"),
            downloads.join("setup.exe"),
        )
        .unwrap();
        let items = scan_downloads_dir(&downloads);
        assert_eq!(items.len(), 1);
        assert!(items[0].locked);
        assert_eq!(items[0].estimated_releasable_bytes, 0);
        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn downloads_filter_protects_office_documents_and_archives() {
        assert!(is_allowed_download_installer("Setup.exe"));
        assert!(is_allowed_download_installer("driver.MSI"));
        assert!(is_allowed_download_installer("未确认 548366.crdownload"));

        assert!(!is_allowed_download_installer("汇报.pptx"));
        assert!(!is_allowed_download_installer("合同.docx"));
        assert!(!is_allowed_download_installer("发票.pdf"));
        assert!(!is_allowed_download_installer("库存表.xlsx"));
        assert!(!is_allowed_download_installer("selenium-java.zip"));
    }
}
