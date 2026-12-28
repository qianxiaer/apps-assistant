use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::disk_cleaner::models::{AppConfig, CleanSummary};

fn app_data_dir() -> PathBuf {
    if let Ok(appdata) = std::env::var("APPDATA") {
        if !appdata.trim().is_empty() {
            return PathBuf::from(appdata).join("DevDiskCleaner");
        }
    }
    std::env::temp_dir().join("DevDiskCleaner")
}

fn config_file_path() -> PathBuf {
    app_data_dir().join("config.json")
}

fn history_file_path() -> PathBuf {
    app_data_dir().join("history.json")
}

pub fn user_home_dir() -> PathBuf {
    if let Ok(profile) = std::env::var("USERPROFILE") {
        if !profile.trim().is_empty() {
            return PathBuf::from(profile);
        }
    }
    PathBuf::from(r"C:\Users\Administrator")
}

pub fn local_app_data_dir() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        if !local.trim().is_empty() {
            return PathBuf::from(local);
        }
    }
    user_home_dir().join("AppData").join("Local")
}

/// 展开配置路径里的 `%VAR%` 环境变量占位（如
/// `%USERPROFILE%\Documents\antigravity`）。未知变量原样保留，
/// 不猜测；纯字符串处理，不访问文件系统。
pub fn expand_config_path(raw: &str) -> PathBuf {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) if end > 0 => {
                let name = &after[..end];
                // USERPROFILE 缺失时回退到 user_home_dir 的口径
                let value = std::env::var(name).ok().filter(|v| !v.trim().is_empty()).or_else(|| {
                    name.eq_ignore_ascii_case("USERPROFILE")
                        .then(|| user_home_dir().to_string_lossy().to_string())
                });
                match value {
                    Some(v) => out.push_str(&v),
                    None => {
                        out.push('%');
                        out.push_str(name);
                        out.push('%');
                    }
                }
                rest = &after[end + 1..];
            }
            _ => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    PathBuf::from(out)
}

/// 个人保护根的配置化入口（展开后路径）。process_guard /
/// diagnostics 迁到读配置时从这里取，个人硬编码只剩
/// models 里的配置默认值。
pub fn personal_protected_paths(cfg: &AppConfig) -> Vec<PathBuf> {
    cfg.personal_protected_paths
        .iter()
        .map(|p| expand_config_path(p))
        .collect()
}

pub fn personal_diagnostic_paths(cfg: &AppConfig) -> Vec<PathBuf> {
    cfg.personal_diagnostic_paths
        .iter()
        .map(|p| expand_config_path(p))
        .collect()
}

pub fn default_config() -> AppConfig {
    // 个人目录不再硬编码在逻辑里：候选来自配置默认值
    // （personal_scan_root_candidates），存在才进默认扫描根。
    let mut cfg = AppConfig::default();
    cfg.scan_roots = cfg
        .personal_scan_root_candidates
        .iter()
        .map(|p| expand_config_path(p))
        .filter(|p| p.exists())
        .map(|p| p.to_string_lossy().to_string())
        .collect();
    cfg
}

/// config/history 读写串行化，防并发丢更新。
static CONFIG_LOCK: Mutex<()> = Mutex::new(());

fn lock_config() -> std::sync::MutexGuard<'static, ()> {
    CONFIG_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn sanitize_config(cfg: &mut AppConfig) {
    cfg.active_days = cfg.active_days.clamp(1, 365);
    // Temp 门槛下限 1 天：旧配置默认写入的 0 在此迁移抬升，
    // 今天的文件不再被默认勾选；用户可调大，不可调到 0。
    cfg.temp_min_age_days = cfg
        .temp_min_age_days
        .clamp(crate::disk_cleaner::models::DEFAULT_TEMP_MIN_AGE_DAYS, 365);
    cfg.updater_min_age_days = cfg.updater_min_age_days.clamp(1, 365);
    cfg.ide_recent_days = cfg.ide_recent_days.clamp(1, 365);
    cfg.scan_roots = dedup_non_empty(&cfg.scan_roots);
    cfg.exclude_paths = dedup_non_empty(&cfg.exclude_paths);
    cfg.personal_scan_root_candidates = dedup_non_empty(&cfg.personal_scan_root_candidates);
    cfg.personal_protected_paths = dedup_non_empty(&cfg.personal_protected_paths);
    cfg.personal_diagnostic_paths = dedup_non_empty(&cfg.personal_diagnostic_paths);
}

/// 把已存在的个人扫描根候选合并进 scan_roots：旧版 config.json
/// 的 scan_roots 里没有后来新增的候选（如 antigravity 目录），
/// 只靠默认配置生成时合并一次永远补不进来。用户已有的根保留，
/// 候选不存在不加；想彻底去掉某个候选需同时从
/// personal_scan_root_candidates 里删掉。
fn merge_scan_root_candidates(cfg: &mut AppConfig) {
    let mut merged = cfg.scan_roots.clone();
    for candidate in &cfg.personal_scan_root_candidates {
        let expanded = expand_config_path(candidate);
        if expanded.exists() {
            merged.push(expanded.to_string_lossy().to_string());
        }
    }
    cfg.scan_roots = dedup_non_empty(&merged);
}

fn load_config_from(path: &Path) -> Result<AppConfig, String> {
    match crate::persist::read_json::<AppConfig>(path)? {
        Some(mut cfg) => {
            sanitize_config(&mut cfg);
            merge_scan_root_candidates(&mut cfg);
            Ok(cfg)
        }
        None => {
            // 首次运行：写默认配置。损坏文件走上面的 Err 分支备份报错，
            // 绝不用默认覆盖用户白名单。
            let cfg = default_config();
            save_config_to(path, &cfg)?;
            Ok(cfg)
        }
    }
}

pub fn load_config() -> Result<AppConfig, String> {
    let _guard = lock_config();
    load_config_from(&config_file_path())
}

fn save_config_to(path: &Path, cfg: &AppConfig) -> Result<AppConfig, String> {
    let mut sanitized = cfg.clone();
    sanitize_config(&mut sanitized);
    let json = serde_json::to_string_pretty(&sanitized)
        .map_err(|e| format!("序列化配置失败: {e}"))?;
    crate::persist::atomic_write(path, &json)?;
    Ok(sanitized)
}

pub fn save_config(cfg: &AppConfig) -> Result<AppConfig, String> {
    let _guard = lock_config();
    save_config_to(&config_file_path(), cfg)
}

fn load_history_from(path: &Path) -> Result<Vec<CleanSummary>, String> {
    Ok(crate::persist::read_json(path)?.unwrap_or_default())
}

pub fn load_history() -> Result<Vec<CleanSummary>, String> {
    let _guard = lock_config();
    load_history_from(&history_file_path())
}

fn append_history_to(path: &Path, entry: CleanSummary) -> Result<(), String> {
    let mut items = load_history_from(path)?;
    items.insert(0, entry);
    if items.len() > 50 {
        items.truncate(50);
    }
    let json = serde_json::to_string_pretty(&items)
        .map_err(|e| format!("序列化历史记录失败: {e}"))?;
    crate::persist::atomic_write(path, &json)
}

pub fn append_history(entry: CleanSummary) -> Result<(), String> {
    let _guard = lock_config();
    append_history_to(&history_file_path(), entry)
}

pub fn clear_history() -> Result<(), String> {
    let _guard = lock_config();
    let path = history_file_path();
    if path.exists() {
        std::fs::remove_file(path).map_err(|e| format!("清空历史记录失败: {e}"))?;
    }
    Ok(())
}

fn dedup_non_empty(list: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for item in list {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        let key = trimmed.trim_end_matches(['\\', '/']);
        if !out.iter().any(|existing: &String| {
            existing
                .trim_end_matches(['\\', '/'])
                .eq_ignore_ascii_case(key)
        }) {
            out.push(trimmed.to_string());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn corrupt_config_and_history_not_silently_cleared() {
        let dir = std::env::temp_dir().join(format!("disk_cfg_test_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        std::fs::write(&cfg_path, "{broken").unwrap();
        let err = load_config_from(&cfg_path).unwrap_err();
        assert!(err.contains(".bak"), "err={err}");
        assert!(dir.join("config.json.bak").exists());
        assert_eq!(std::fs::read_to_string(&cfg_path).unwrap(), "{broken");

        let hist_path = dir.join("history.json");
        std::fs::write(&hist_path, "not-json").unwrap();
        assert!(load_history_from(&hist_path).is_err());
        assert!(dir.join("history.json.bak").exists());
        assert_eq!(std::fs::read_to_string(&hist_path).unwrap(), "not-json");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_roundtrip_atomic() {
        let dir = std::env::temp_dir().join(format!("disk_cfg_rt_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        // 不存在 → 默认并落盘
        let cfg = load_config_from(&cfg_path).unwrap();
        assert!(cfg_path.exists());
        let mut modified = cfg.clone();
        modified.exclude_paths = vec![r"C:\KeepMe".to_string()];
        save_config_to(&cfg_path, &modified).unwrap();
        let loaded = load_config_from(&cfg_path).unwrap();
        assert_eq!(loaded.exclude_paths, vec![r"C:\KeepMe".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn old_config_missing_new_fields_loads_with_defaults() {
        // 旧版 config.json：没有 updater/ide/个人路径字段，
        // 且 temp_min_age_days 是旧默认 0。
        let old_json = r#"{
            "scan_roots": ["C:\\workspace"],
            "active_days": 7,
            "temp_min_age_days": 0,
            "include_node_modules": false,
            "exclude_paths": []
        }"#;
        let mut cfg: AppConfig = serde_json::from_str(old_json).unwrap();
        sanitize_config(&mut cfg);
        // 旧 0 迁移抬升到 1：今天的文件不默认勾选
        assert_eq!(cfg.temp_min_age_days, 1);
        assert_eq!(cfg.effective_temp_min_age_days(), 1);
        assert_eq!(
            cfg.updater_min_age_days,
            crate::disk_cleaner::models::DEFAULT_UPDATER_MIN_AGE_DAYS
        );
        assert_eq!(
            cfg.ide_recent_days,
            crate::disk_cleaner::models::DEFAULT_IDE_RECENT_DAYS
        );
        // 个人硬编码已移入配置默认值
        assert!(cfg
            .personal_scan_root_candidates
            .iter()
            .any(|p| p.ends_with(r"Documents\antigravity")));
        assert!(cfg
            .personal_scan_root_candidates
            .iter()
            .any(|p| p == r"C:\workspace"));
        assert!(cfg.personal_protected_paths.iter().any(|p| p == r"C:\leidian"));
        assert!(cfg
            .personal_diagnostic_paths
            .iter()
            .any(|p| p == r"C:\leidian"));
        // 用户原有字段不被默认值覆盖
        assert_eq!(cfg.scan_roots, vec![r"C:\workspace".to_string()]);
    }

    #[test]
    fn explicit_age_thresholds_preserved_but_floored() {
        let mut cfg = AppConfig {
            temp_min_age_days: 3,
            updater_min_age_days: 14,
            ide_recent_days: 60,
            ..AppConfig::default()
        };
        sanitize_config(&mut cfg);
        assert_eq!(cfg.temp_min_age_days, 3);
        assert_eq!(cfg.updater_min_age_days, 14);
        assert_eq!(cfg.ide_recent_days, 60);

        let mut zeroed = AppConfig {
            temp_min_age_days: 0,
            updater_min_age_days: 0,
            ide_recent_days: 0,
            ..AppConfig::default()
        };
        sanitize_config(&mut zeroed);
        assert_eq!(zeroed.effective_temp_min_age_days(), 1);
        assert_eq!(zeroed.effective_updater_min_age_days(), 1);
        assert_eq!(zeroed.effective_ide_recent_days(), 1);
    }

    #[test]
    fn scan_root_candidates_merged_into_existing_config() {
        let dir = std::env::temp_dir().join(format!("disk_cfg_merge_{}", uuid::Uuid::new_v4()));
        let existing_root = dir.join("root_a");
        let candidate_root = dir.join("root_b");
        std::fs::create_dir_all(&existing_root).unwrap();
        std::fs::create_dir_all(&candidate_root).unwrap();
        // 旧配置：scan_roots 只有 root_a，候选里有 root_b（存在）
        // 与一个不存在的目录；加载后 root_b 应合并进来、不存在的不加、
        // root_a 不重复。
        let cfg = AppConfig {
            scan_roots: vec![existing_root.to_string_lossy().to_string()],
            personal_scan_root_candidates: vec![
                existing_root.to_string_lossy().to_string(),
                candidate_root.to_string_lossy().to_string(),
                dir.join("missing").to_string_lossy().to_string(),
            ],
            ..AppConfig::default()
        };
        let cfg_path = dir.join("config.json");
        save_config_to(&cfg_path, &cfg).unwrap();
        let loaded = load_config_from(&cfg_path).unwrap();
        assert_eq!(loaded.scan_roots.len(), 2, "roots={:?}", loaded.scan_roots);
        assert!(loaded
            .scan_roots
            .iter()
            .any(|r| r == &candidate_root.to_string_lossy().to_string()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn expand_config_path_expands_userprofile_and_keeps_unknown() {
        let expanded = expand_config_path(r"%USERPROFILE%\Documents\antigravity");
        assert!(expanded.to_string_lossy().ends_with(r"Documents\antigravity"));
        assert!(!expanded.to_string_lossy().contains('%'));
        // 未知变量不猜测、原样保留；无占位路径不变
        assert_eq!(
            expand_config_path(r"%NO_SUCH_VAR_XYZ%\foo").to_string_lossy(),
            r"%NO_SUCH_VAR_XYZ%\foo"
        );
        assert_eq!(expand_config_path(r"C:\leidian").to_string_lossy(), r"C:\leidian");
    }
}
