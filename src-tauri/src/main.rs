// Prevents additional console window on Windows in release, DO NOT REMOVE!!
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    apps_assistant_lib::updater::spawn_post_update_cleanup();
    apps_assistant_lib::run()
}
