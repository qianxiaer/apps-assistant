pub mod actions;
pub mod backup;
pub mod guard;
pub mod models;
pub mod scanner;

use crate::context_menu::models::{
    ContextMenuBackupRecord, ContextMenuBatchDeleteResult, ContextMenuRestoreResult,
    ContextMenuScanReport, ContextMenuToggleResult, SelfIntegrationStatus, Win11MenuStyle,
};
use crate::single_flight::SingleFlight;

pub use actions::init_launch_args;

pub fn parse_current_shred_target() -> Option<String> {
    actions::parse_shred_target_args(std::env::args().skip(1))
}

static CTXMENU_SCAN_FLIGHT: SingleFlight = SingleFlight::new("右键菜单扫描");

#[tauri::command]
pub async fn ctxmenu_scan() -> Result<ContextMenuScanReport, String> {
    let guard = CTXMENU_SCAN_FLIGHT.try_acquire()?;
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = guard;
        actions::scan_and_cache()
    })
    .await
    .map_err(|e| format!("右键菜单扫描线程异常: {e}"))
}

#[tauri::command]
pub async fn ctxmenu_set_enabled(
    item_id: String,
    enabled: bool,
) -> Result<ContextMenuToggleResult, String> {
    tauri::async_runtime::spawn_blocking(move || actions::set_item_enabled(&item_id, enabled))
        .await
        .map_err(|e| format!("切换右键菜单状态异常: {e}"))?
}

#[tauri::command]
pub async fn ctxmenu_delete_items(
    item_ids: Vec<String>,
) -> Result<ContextMenuBatchDeleteResult, String> {
    if item_ids.is_empty() {
        return Err("未选择任何待删除项".to_string());
    }
    tauri::async_runtime::spawn_blocking(move || actions::delete_items(&item_ids))
        .await
        .map_err(|e| format!("删除右键菜单项线程异常: {e}"))
}

#[tauri::command]
pub fn ctxmenu_get_backups() -> Result<Vec<ContextMenuBackupRecord>, String> {
    backup::load_backups()
}

#[tauri::command]
pub async fn ctxmenu_restore_backup(
    backup_id: String,
) -> Result<ContextMenuRestoreResult, String> {
    tauri::async_runtime::spawn_blocking(move || backup::restore_backup(&backup_id))
        .await
        .map_err(|e| format!("还原右键备份线程异常: {e}"))?
}

#[tauri::command]
pub async fn ctxmenu_purge_backup(backup_id: String) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || backup::purge_backup(&backup_id))
        .await
        .map_err(|e| format!("清理右键备份线程异常: {e}"))?
}

#[tauri::command]
pub async fn ctxmenu_set_win11_classic(classic: bool) -> Result<Win11MenuStyle, String> {
    tauri::async_runtime::spawn_blocking(move || actions::set_win11_classic(classic))
        .await
        .map_err(|e| format!("切换 Win11 右键样式异常: {e}"))?
}

#[tauri::command]
pub async fn ctxmenu_restart_explorer() -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(actions::restart_explorer)
        .await
        .map_err(|e| format!("重启资源管理器线程异常: {e}"))?
}

#[tauri::command]
pub async fn ctxmenu_set_self_integration(
    enabled: bool,
) -> Result<SelfIntegrationStatus, String> {
    tauri::async_runtime::spawn_blocking(move || actions::set_self_integration(enabled))
        .await
        .map_err(|e| format!("设置系统右键集成异常: {e}"))?
}

#[tauri::command]
pub fn consume_launch_shred_target() -> Option<String> {
    actions::consume_launch_shred_target()
}
