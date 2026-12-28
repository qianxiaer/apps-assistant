//! 垃圾/缓存清理模块，移植自 personal/dev-disk-cleaner。
//! 命令统一加 `disk_` 前缀，避免与软件卸载模块的
//! `get_history` / `open_in_explorer` 等命令重名；
//! 打开资源管理器复用卸载模块已有的 `open_in_explorer`。
//! 配置与历史仍存放在 %APPDATA%\DevDiskCleaner，延续旧版数据。

pub mod cleaner;
pub mod config;
pub mod diagnostics;
pub mod models;
pub mod process_guard;
pub mod rules;
pub mod scanner;

use std::path::Path;
use std::time::Instant;

use chrono::Local;
use tauri::{AppHandle, Emitter};

use self::models::{
    AppConfig, CleanRequest, CleanSummary, DiagnosticsReport, RiskLevel, ScanProgressEvent,
    ScanReport,
};
use self::process_guard::get_running_process_exes;
use self::scanner::{get_c_drive_info, list_disks};
use crate::single_flight::SingleFlight;

/// 单飞护栏：磁盘清理扫描不并发重复跑，重复触发立即报错。
static DISK_SCAN_FLIGHT: SingleFlight = SingleFlight::new("磁盘清理扫描");

fn emit_scan_progress(app: &AppHandle, stage: &str, message: &str, progress: u8) {
    let _ = app.emit(
        "disk-scan-progress",
        ScanProgressEvent {
            stage: stage.to_string(),
            message: message.to_string(),
            progress,
        },
    );
}

#[tauri::command]
pub async fn disk_scan_system(app: AppHandle) -> Result<ScanReport, String> {
    let guard = DISK_SCAN_FLIGHT.try_acquire()?;
    let handle = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = guard;
        let start = Instant::now();
        let cfg = config::load_config()?;

        emit_scan_progress(&handle, "init", "正在采集运行中进程与磁盘水位...", 8);
        let disks = list_disks();
        let c_drive = get_c_drive_info(&disks);
        let running_exes = get_running_process_exes();

        emit_scan_progress(
            &handle,
            "build_artifacts",
            "正在扫描开发工作区 Rust/Gradle/前端构建产物...",
            22,
        );
        let mut items = rules::scan_build_artifacts(&cfg, &running_exes);

        emit_scan_progress(
            &handle,
            "app_updaters",
            "正在扫描客户端自动更新器安装包残留...",
            42,
        );
        items.extend(rules::scan_app_updaters());

        emit_scan_progress(&handle, "temp_files", "正在扫描系统与用户 Temp 临时目录...", 58);
        items.extend(rules::scan_temp_files(&cfg));

        emit_scan_progress(&handle, "pkg_caches", "正在统计包管理器与工具链缓存...", 72);
        items.extend(rules::scan_pkg_caches());

        emit_scan_progress(&handle, "ide_caches", "正在分析 JetBrains / IDE 多版本缓存...", 85);
        items.extend(rules::scan_ide_caches());

        emit_scan_progress(
            &handle,
            "downloads",
            "正在核查 Downloads 安装包与安装解压残留...",
            94,
        );
        items.extend(rules::scan_downloads_installers());

        // 过滤用户自定义白名单路径并标记/排除
        let excl_norms: Vec<String> = cfg
            .exclude_paths
            .iter()
            .map(|p| process_guard::normalize_win_path(Path::new(p)))
            .filter(|s| !s.is_empty())
            .collect();

        for item in &mut items {
            let item_norm = process_guard::normalize_win_path(Path::new(&item.path));
            let hit = excl_norms.iter().any(|ex| {
                item_norm == *ex
                    || item_norm.starts_with(&format!(r"{ex}\"))
                    || ex.starts_with(&format!(r"{item_norm}\"))
            });
            if hit {
                item.locked = true;
                item.default_selected = false;
                item.lock_reason = Some("命中自定义白名单排除路径".to_string());
                if !item.badges.iter().any(|b| b == "白名单保护") {
                    item.badges.push("白名单保护".to_string());
                }
            }
        }

        // 个人保护根（配置）与链接目录：扫描侧同样锁定、不计可回收，
        // 与删除护栏口径一致
        for item in &mut items {
            let item_path = Path::new(&item.path);
            if process_guard::hits_personal_protected(item_path, &cfg) {
                item.locked = true;
                item.default_selected = false;
                item.estimated_releasable_bytes = 0;
                item.lock_reason = Some("命中个人保护根目录（配置）".to_string());
                if !item.badges.iter().any(|b| b == "个人保护") {
                    item.badges.push("个人保护".to_string());
                }
            }
            if process_guard::is_reparse_path(item_path) {
                item.locked = true;
                item.default_selected = false;
                item.size_bytes = 0;
                item.estimated_releasable_bytes = 0;
                item.lock_reason =
                    Some("该目录是链接（junction/symlink），已锁定不删、不计可回收".to_string());
                if !item.badges.iter().any(|b| b == "链接目录") {
                    item.badges.push("链接目录".to_string());
                }
            }
        }

        let total_reclaimable_bytes: u64 = items
            .iter()
            .filter(|i| !i.locked)
            .map(|i| i.size_bytes)
            .sum();

        let safe_reclaimable_bytes: u64 = items
            .iter()
            .filter(|i| !i.locked && i.risk_level == RiskLevel::Safe)
            .map(|i| i.size_bytes)
            .sum();

        let running_protected_count = items
            .iter()
            .filter(|i| i.badges.iter().any(|b| b == "进程保护"))
            .count();

        emit_scan_progress(&handle, "done", "扫描完成", 100);

        Ok(ScanReport {
            scanned_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            duration_ms: start.elapsed().as_millis() as u64,
            c_drive,
            disks,
            items,
            total_reclaimable_bytes,
            safe_reclaimable_bytes,
            running_protected_count,
        })
    })
    .await
    .map_err(|e| format!("扫描任务异常: {e}"))?
}

#[tauri::command]
pub async fn disk_execute_clean(
    app: AppHandle,
    request: CleanRequest,
) -> Result<CleanSummary, String> {
    if request.targets.is_empty() {
        return Err("未选择任何待清理项".to_string());
    }
    let handle = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        // 配置损坏先报错中止，不带默认白名单盲清；失败同样审计
        let cfg = match config::load_config() {
            Ok(cfg) => cfg,
            Err(e) => {
                let _ = crate::audit_log::audit_failure(
                    "disk-cleanup-config",
                    &format!("配置加载失败，清理中止: {e}"),
                );
                return Err(e);
            }
        };
        let summary = cleaner::execute_clean_targets(&request, &cfg, |evt| {
            let _ = handle.emit("disk-clean-progress", evt);
        });
        if let Err(e) = crate::audit_log::try_audit(
            "disk-cleanup",
            &format!(
                "mode={:?} items={} estimated_freed={} net_freed={} skipped_files={}",
                summary.mode,
                summary.items.len(),
                summary.estimated_freed_bytes,
                summary.net_freed_bytes,
                summary.total_skipped_files
            ),
        ) {
            eprintln!("审计日志写入失败: {e}");
        }
        if let Err(e) = config::append_history(summary.clone()) {
            let _ = crate::audit_log::audit_failure(
                "disk-cleanup-history",
                &format!("清理已执行，但保存历史记录失败: {e}"),
            );
            return Err(format!("清理已执行，但保存历史记录失败: {e}"));
        }
        Ok(summary)
    })
    .await
    .map_err(|e| format!("清理任务异常: {e}"))?
}

#[tauri::command]
pub async fn disk_run_diagnostics() -> Result<DiagnosticsReport, String> {
    tauri::async_runtime::spawn_blocking(diagnostics::run_readonly_diagnostics)
        .await
        .map_err(|e| format!("体检任务异常: {e}"))
}

#[tauri::command]
pub fn disk_get_config() -> Result<AppConfig, String> {
    config::load_config()
}

#[tauri::command]
pub fn disk_update_config(new_config: AppConfig) -> Result<AppConfig, String> {
    config::save_config(&new_config)
}

#[tauri::command]
pub fn disk_get_history() -> Result<Vec<CleanSummary>, String> {
    config::load_history()
}

#[tauri::command]
pub fn disk_clear_history() -> Result<(), String> {
    config::clear_history()
}
