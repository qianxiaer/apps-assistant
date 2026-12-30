use crate::cleaner_vault;
use crate::elevation;
use crate::leftover_scanner;
use crate::models::{
    CleanupReport, CleanupRequest, HistoryRecord, InstalledApp, LeftoverItem, LeftoverScanTarget,
    LockingProcess, PrivilegeStatus, RestoreResult, UninstallMode, UninstallResult,
};
use crate::process_lock;
use crate::safety::default_vault_root;
use crate::scanner_apps;
use crate::single_flight::SingleFlight;

/// 单飞护栏：同一扫描不并发重复跑，重复触发立即报错。
static SCAN_INSTALLED_FLIGHT: SingleFlight = SingleFlight::new("已装应用扫描");
static SCAN_LEFTOVERS_FLIGHT: SingleFlight = SingleFlight::new("残留扫描");
static UPDATE_CHECK_FLIGHT: SingleFlight = SingleFlight::new("检查更新");
static UPDATE_DOWNLOAD_FLIGHT: SingleFlight = SingleFlight::new("下载更新");
use std::path::Path;
use std::process::Command;
use tauri::AppHandle;
use winreg::enums::HKEY_CURRENT_USER;
use winreg::RegKey;

#[tauri::command]
pub fn get_privilege_status() -> PrivilegeStatus {
    let vault_root = default_vault_root();
    let vault_total_bytes = scanner_apps::calc_dir_size_bounded(&vault_root.join("quarantine"), 30_000)
        + scanner_apps::calc_dir_size_bounded(&vault_root.join("reg_backups"), 5_000);
    PrivilegeStatus {
        is_elevated: elevation::is_process_elevated(),
        username: std::env::var("USERNAME").unwrap_or_else(|_| "用户".to_string()),
        vault_root_dir: vault_root.to_string_lossy().to_string(),
        vault_total_bytes,
    }
}

#[tauri::command]
pub fn relaunch_as_admin(app_handle: AppHandle) -> Result<(), String> {
    elevation::relaunch_as_admin()?;
    app_handle.exit(0);
    Ok(())
}

#[tauri::command]
pub async fn scan_installed_apps(
    include_store: bool,
    include_system_components: bool,
) -> Result<Vec<InstalledApp>, String> {
    let guard = SCAN_INSTALLED_FLIGHT.try_acquire()?;
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = guard;
        scanner_apps::scan_all_installed_apps(include_store, include_system_components)
    })
    .await
    .map_err(|e| format!("扫描线程异常: {e}"))?
}

#[tauri::command]
pub async fn inspect_custom_target(path: String) -> Result<InstalledApp, String> {
    tauri::async_runtime::spawn_blocking(move || scanner_apps::inspect_custom_target(&path))
        .await
        .map_err(|e| format!("检测目标异常: {e}"))?
}

#[tauri::command]
pub async fn find_locking_processes(path: String) -> Result<Vec<LockingProcess>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        process_lock::find_locking_processes(Path::new(&path))
    })
    .await
    .map_err(|e| format!("检测占用进程异常: {e}"))
}

#[tauri::command]
pub async fn terminate_processes(
    processes: Vec<LockingProcess>,
) -> Result<(Vec<u32>, Vec<String>), String> {
    tauri::async_runtime::spawn_blocking(move || {
        process_lock::terminate_locking_processes(&processes)
    })
        .await
        .map_err(|e| format!("终止进程异常: {e}"))
}

/// 执行卸载。前端只传 app_id（后端扫描签发）+ 模式 + 可选超时秒数
/// （None/0 = 默认 30 分钟，钳制 10 秒~2 小时）；卸载命令由后端
/// 按 id 从注册表/Appx 重解析，不接受前端传来的卸载字符串。
#[tauri::command]
pub async fn run_uninstall(
    app_handle: AppHandle,
    app_id: String,
    mode: UninstallMode,
    timeout_secs: Option<u64>,
) -> Result<UninstallResult, String> {
    let audit_id = app_id.clone();
    let result = tauri::async_runtime::spawn_blocking(move || {
        crate::uninstaller::run_uninstall(&app_handle, &app_id, mode, timeout_secs)
    })
    .await
    .map_err(|e| format!("卸载线程异常: {e}"))?;
    crate::audit_log::audit(
        "uninstall",
        &format!("app_id={audit_id} success={} {}", result.success, result.message),
    );
    Ok(result)
}

/// 请求取消正在进行的卸载（置取消标志，等待循环终止其进程树）。
/// 返回 false 表示该 app 当前不在卸载中。run_uninstall 本身仍会
/// 以 success=false 的结果返回，取消不是把命令 future 丢弃。
#[tauri::command]
pub fn cancel_uninstall(app_id: String) -> bool {
    let hit = crate::uninstaller::request_cancel(&app_id);
    crate::audit_log::audit("uninstall-cancel", &format!("app_id={app_id} hit={hit}"));
    hit
}

#[tauri::command]
pub async fn scan_leftovers(target: LeftoverScanTarget) -> Result<Vec<LeftoverItem>, String> {
    let guard = SCAN_LEFTOVERS_FLIGHT.try_acquire()?;
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = guard;
        leftover_scanner::scan_leftovers(&target)
    })
    .await
    .map_err(|e| format!("残留扫描线程异常: {e}"))?
}

#[tauri::command]
pub async fn execute_cleanup(request: CleanupRequest) -> Result<CleanupReport, String> {
    let audit_app = request.app_name.clone();
    let audit_items = request.items.len();
    let report = tauri::async_runtime::spawn_blocking(move || {
        cleaner_vault::execute_cleanup(&request)
    })
    .await
    .map_err(|e| format!("清理线程异常: {e}"))??;
    crate::audit_log::audit(
        "leftover-cleanup",
        &format!(
            "app={audit_app} items={audit_items} ok={} failed={} skipped={} freed={}",
            report.succeeded_count, report.failed_count, report.skipped_count,
            report.total_freed_bytes
        ),
    );
    // 残留清理可能删掉注册表卸载条目：失效已装/Store 缓存，
    // 防后续扫描在 TTL 内拿到旧列表（卸载路径由卸载执行器失效）
    scanner_apps::invalidate_installed_caches();
    // 护栏拦截单独记一条，便于事后核对误拦
    for outcome in &report.outcomes {
        if matches!(outcome.status, crate::models::CleanupStatus::SkippedProtected) {
            crate::audit_log::audit(
                "guard-block",
                &format!("app={audit_app} path={} {}", outcome.original_path, outcome.error.as_deref().unwrap_or("")),
            );
        }
    }
    Ok(report)
}

#[tauri::command]
pub fn get_history() -> Result<Vec<HistoryRecord>, String> {
    cleaner_vault::load_history(&default_vault_root())
}

#[tauri::command]
pub async fn restore_from_vault(history_id: String) -> Result<RestoreResult, String> {
    let audit_id = history_id.clone();
    let result = tauri::async_runtime::spawn_blocking(move || {
        cleaner_vault::restore_from_vault(&history_id)
    })
    .await
    .map_err(|e| format!("还原线程异常: {e}"))??;
    crate::audit_log::audit("vault-restore", &format!("history_id={audit_id}"));
    Ok(result)
}

#[tauri::command]
pub async fn purge_vault_entry(history_id: String) -> Result<(), String> {
    let audit_id = history_id.clone();
    tauri::async_runtime::spawn_blocking(move || cleaner_vault::purge_vault_entry(&history_id))
        .await
        .map_err(|e| format!("清空隔离区线程异常: {e}"))??;
    crate::audit_log::audit("vault-purge", &format!("history_id={audit_id}"));
    Ok(())
}

#[tauri::command]
pub fn open_in_explorer(path: String) -> Result<(), String> {
    let p = Path::new(&path);
    if !p.exists() {
        return Err("目标路径已不存在".to_string());
    }
    // 系统工具用绝对路径，不靠 PATH/当前目录搜索同名程序
    let explorer = elevation::system_tool_path("explorer.exe")
        .ok_or_else(|| "无法定位 explorer.exe".to_string())?;
    if p.is_file() {
        Command::new(&explorer)
            .args(["/select,", &path])
            .spawn()
            .map_err(|e| format!("打开资源管理器失败: {e}"))?;
    } else {
        Command::new(&explorer)
            .arg(&path)
            .spawn()
            .map_err(|e| format!("打开资源管理器失败: {e}"))?;
    }
    Ok(())
}

#[tauri::command]
pub fn open_in_regedit(full_key: String) -> Result<(), String> {
    let trimmed = full_key.trim().trim_matches('\\');
    if trimmed.is_empty() {
        return Err("注册表路径为空".to_string());
    }
    let expanded = if let Some(rest) = trimmed.strip_prefix("HKLM\\") {
        format!(r"计算机\HKEY_LOCAL_MACHINE\{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("HKCU\\") {
        format!(r"计算机\HKEY_CURRENT_USER\{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("HKCR\\") {
        format!(r"计算机\HKEY_CLASSES_ROOT\{rest}")
    } else {
        format!(r"计算机\{trimmed}")
    };

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let (applets, _) = hkcu
        .create_subkey(r"Software\Microsoft\Windows\CurrentVersion\Applets\Regedit")
        .map_err(|e| format!("无法写入注册表编辑器定位项: {e}"))?;
    applets
        .set_value("LastKey", &expanded)
        .map_err(|e| format!("无法设置 LastKey: {e}"))?;

    let regedit = elevation::system_tool_path("regedit.exe")
        .ok_or_else(|| "无法定位 regedit.exe".to_string())?;
    Command::new(&regedit)
        .spawn()
        .map_err(|e| format!("启动 regedit 失败: {e}"))?;
    Ok(())
}

#[tauri::command]
pub fn get_app_version() -> crate::updater::AppVersionInfo {
    crate::updater::get_app_version_info()
}

#[tauri::command]
pub async fn check_for_updates() -> Result<crate::updater::UpdateCheckResult, String> {
    let _guard = UPDATE_CHECK_FLIGHT.try_acquire()?;
    let result = crate::updater::check_for_updates().await;
    match &result {
        Ok(info) => crate::audit_log::audit(
            "update-check",
            &format!(
                "current={} latest={} has_update={} can_install={}",
                info.current_version, info.latest_version, info.has_update, info.can_install
            ),
        ),
        Err(err) => crate::audit_log::audit("update-check-failed", err),
    }
    result
}

#[tauri::command]
pub async fn download_and_install_update(
    app_handle: AppHandle,
) -> Result<crate::updater::UpdateApplyResult, String> {
    let _guard = UPDATE_DOWNLOAD_FLIGHT.try_acquire()?;
    let result = crate::updater::download_and_install_update(&app_handle).await;
    if let Err(err) = &result {
        crate::audit_log::audit("update-install-failed", err);
    }
    result
}

#[tauri::command]
pub fn cancel_update_download() -> bool {
    let hit = crate::updater::cancel_update_download();
    crate::audit_log::audit("update-cancel", &format!("requested={hit}"));
    hit
}

#[tauri::command]
pub fn open_release_page(url: String) -> Result<(), String> {
    crate::updater::open_release_url(&url)
}
