use std::path::PathBuf;

use chrono::Local;
use rayon::prelude::*;

use crate::disk_cleaner::config::{
    load_config, local_app_data_dir, personal_diagnostic_paths, user_home_dir,
};
use crate::disk_cleaner::models::{AppConfig, DiagnosticsReport, EnvCheckItem, LargeDirItem};
use crate::disk_cleaner::process_guard::normalize_win_path;
use crate::disk_cleaner::scanner::{list_disks, measure_dir};

const RADAR_MIN_BYTES: u64 = 1500 * 1024 * 1024; // 1.5 GB

pub fn run_readonly_diagnostics() -> DiagnosticsReport {
    // 个人大目录候选读配置；配置损坏时不猜个人目录，只做通用体检
    let cfg = load_config().unwrap_or_else(|_| AppConfig {
        personal_diagnostic_paths: Vec::new(),
        ..AppConfig::default()
    });
    run_diagnostics_with_config(&cfg)
}

pub fn run_diagnostics_with_config(cfg: &AppConfig) -> DiagnosticsReport {
    let disks = list_disks();
    let has_d_drive = disks
        .iter()
        .any(|d| d.mount_point.to_uppercase().starts_with("D:"));
    let target_drive = if has_d_drive { "D:" } else { "其他非C盘" };

    let env_checks = vec![
        check_env_var(
            "CARGO_TARGET_DIR",
            "Rust Cargo 全局编译输出目录",
            &format!(r"{target_drive}\cargo-target"),
            "未配置时每个 Rust/Tauri 项目的 target 都会在 C 盘重复生成（单项目常占 10~30 GB）；配置到其他盘还可共享依赖缓存。",
        ),
        check_env_var(
            "npm_config_cache",
            "npm 全局缓存目录",
            &format!(r"{target_drive}\npm-cache"),
            "默认落在 AppData\\Local\\npm-cache，长期使用可膨胀至 5~10 GB。",
        ),
        check_env_var(
            "GRADLE_USER_HOME",
            "Gradle 全局依赖仓库目录",
            &format!(r"{target_drive}\.gradle"),
            "默认落在用户目录 .gradle，Android/Java 构建依赖会持续占用 C 盘。",
        ),
    ];

    let radar_candidates = radar_candidates(cfg);

    let mut large_dirs: Vec<LargeDirItem> = radar_candidates
        .into_par_iter()
        .filter_map(|(name, path, advice)| {
            if !path.is_dir() {
                return None;
            }
            let (bytes, _) = measure_dir(&path, &[]);
            if bytes < RADAR_MIN_BYTES {
                return None;
            }
            Some(LargeDirItem {
                name: name.to_string(),
                path: path.to_string_lossy().to_string(),
                size_bytes: bytes,
                advice: advice.to_string(),
            })
        })
        .collect();

    large_dirs.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));

    DiagnosticsReport {
        checked_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        disks,
        env_checks,
        large_dirs,
    }
}

/// 大目录雷达候选：个人候选来自配置 personal_diagnostic_paths
/// （逻辑里不再硬编码个人目录），通用候选为音乐/微信/Android/
/// Docker/Lingma，与个人候选重合时去重。
fn radar_candidates(cfg: &AppConfig) -> Vec<(String, PathBuf, String)> {
    let home = user_home_dir();
    let local = local_app_data_dir();
    // 个人大目录候选来自配置 personal_diagnostic_paths，
    // 逻辑里不再硬编码个人目录；与通用候选重合时去重。
    let mut radar_candidates: Vec<(String, PathBuf, String)> = personal_diagnostic_paths(cfg)
        .into_iter()
        .map(|path| {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| path.to_string_lossy().to_string());
            (
                format!("个人大目录（{name}）"),
                path,
                "个人配置的大目录候选，只建议迁移或清理无用数据，严禁直接删除".to_string(),
            )
        })
        .collect();
    let generic_candidates: Vec<(&str, PathBuf, &str)> = vec![
        (
            "个人音乐库",
            home.join("Music"),
            "静态媒体文件建议整体剪切迁移至 D/E/F/G 盘以释放系统盘空间",
        ),
        (
            "微信本地记录",
            home.join("Documents").join("WeChat Files"),
            "可在微信客户端「设置 -> 文件管理」中一键变更文件存储位置到其他盘",
        ),
        (
            "Android SDK",
            local.join("Android").join("Sdk"),
            "可在 Android Studio Settings -> Android SDK 中将 SDK 位置迁移到非 C 盘",
        ),
        (
            "Docker WSL 虚拟磁盘",
            local.join("Docker"),
            "可在 Docker Desktop Settings -> Resources -> Disk image location 迁移路径",
        ),
        (
            "Lingma 本地数据",
            home.join(".lingma"),
            "AI 编程插件本地索引与缓存，如不需要旧工程索引可在插件内清理",
        ),
    ];
    for (name, path, advice) in generic_candidates {
        let norm = normalize_win_path(&path);
        if !radar_candidates
            .iter()
            .any(|(_, existing, _)| normalize_win_path(existing) == norm)
        {
            radar_candidates.push((name.to_string(), path, advice.to_string()));
        }
    }

    radar_candidates
}

fn check_env_var(
    var_name: &str,
    label: &str,
    suggested_path: &str,
    desc: &str,
) -> EnvCheckItem {
    let val = std::env::var(var_name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let is_on_c = val
        .as_ref()
        .is_some_and(|v| v.to_uppercase().starts_with("C:"));

    match val {
        Some(v) if !is_on_c => EnvCheckItem {
            name: var_name.to_string(),
            label: label.to_string(),
            current_value: Some(v),
            status: "ok".to_string(),
            recommendation: "已配置到非 C 盘，可有效避免 C 盘空间持续膨胀。".to_string(),
            suggested_command: None,
        },
        other => {
            let cmd = format!(
                "[Environment]::SetEnvironmentVariable('{var_name}', '{suggested_path}', 'User')"
            );
            let msg = if other.is_some() {
                format!("当前仍指向 C 盘，建议改至 {suggested_path}。{desc}")
            } else {
                format!("当前未配置，{desc}")
            };
            EnvCheckItem {
                name: var_name.to_string(),
                label: label.to_string(),
                current_value: other,
                status: "warning".to_string(),
                recommendation: msg,
                suggested_command: Some(cmd),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn personal_diagnostic_paths_come_from_config() {
        // 配置里写什么就体检什么
        let cfg = AppConfig {
            personal_diagnostic_paths: vec![r"D:\MyBigDir".to_string()],
            ..AppConfig::default()
        };
        let candidates = radar_candidates(&cfg);
        assert!(candidates
            .iter()
            .any(|(_, p, _)| p.to_string_lossy() == r"D:\MyBigDir"));
        // 配置清空后不再出现硬编码的个人目录
        let cfg = AppConfig {
            personal_diagnostic_paths: Vec::new(),
            ..AppConfig::default()
        };
        let candidates = radar_candidates(&cfg);
        assert!(!candidates.iter().any(|(_, p, _)| {
            let s = p.to_string_lossy().to_lowercase();
            s.contains("leidian") || s.contains(r"workspace\app\mysql")
        }));
        // 默认配置仍带个人候选（默认值在 models）
        let candidates = radar_candidates(&AppConfig::default());
        assert!(candidates
            .iter()
            .any(|(_, p, _)| p.to_string_lossy() == r"C:\leidian"));
    }
}
