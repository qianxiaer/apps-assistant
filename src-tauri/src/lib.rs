pub mod audit_log;
pub mod cleaner_vault;
pub mod commands;
pub mod context_menu;
pub mod disk_cleaner;
pub mod elevation;
pub mod knowledge;
pub mod leftover_scanner;
pub mod models;
pub mod path_guard;
pub mod persist;
pub mod process_lock;
pub mod project_cleaner;
pub mod safety;
pub mod scanner_apps;
pub mod single_flight;
pub mod single_instance;
pub mod uninstaller;
pub mod updater;
pub mod winutil;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            single_instance::start_wakeup_listener(app.handle().clone());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_privilege_status,
            commands::relaunch_as_admin,
            commands::scan_installed_apps,
            commands::inspect_custom_target,
            commands::find_locking_processes,
            commands::terminate_processes,
            commands::run_uninstall,
            commands::cancel_uninstall,
            commands::scan_leftovers,
            commands::execute_cleanup,
            commands::get_history,
            commands::restore_from_vault,
            commands::purge_vault_entry,
            commands::open_in_explorer,
            commands::open_in_regedit,
            disk_cleaner::disk_scan_system,
            disk_cleaner::disk_execute_clean,
            disk_cleaner::disk_run_diagnostics,
            disk_cleaner::disk_get_config,
            disk_cleaner::disk_update_config,
            disk_cleaner::disk_get_history,
            disk_cleaner::disk_clear_history,
            commands::get_app_version,
            commands::check_for_updates,
            commands::download_and_install_update,
            commands::cancel_update_download,
            commands::open_release_page,
            context_menu::ctxmenu_scan,
            context_menu::ctxmenu_set_enabled,
            context_menu::ctxmenu_delete_items,
            context_menu::ctxmenu_get_backups,
            context_menu::ctxmenu_restore_backup,
            context_menu::ctxmenu_purge_backup,
            context_menu::ctxmenu_set_win11_classic,
            context_menu::ctxmenu_restart_explorer,
            context_menu::ctxmenu_set_self_integration,
            context_menu::consume_launch_shred_target,
            project_cleaner::project_scan,
            project_cleaner::project_delete,
            project_cleaner::project_get_config,
            project_cleaner::project_update_config,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
