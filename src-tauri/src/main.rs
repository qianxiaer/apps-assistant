// Prevents additional console window on Windows in release, DO NOT REMOVE!!
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    // 1. 若由热更新或管理员重启拉起，先在主线程同步等待旧进程退出，避免撞单实例互斥锁
    apps_assistant_lib::updater::wait_for_previous_pid_blocking();

    // 2. 抢占单实例互斥锁；若已有实例运行，唤醒主窗口并转发 --shred 目标后静默退出
    let shred_target = apps_assistant_lib::context_menu::parse_current_shred_target();
    let _single_instance_guard =
        match apps_assistant_lib::single_instance::acquire_or_notify_existing(shred_target) {
            Some(guard) => Some(guard),
            None => return,
        };

    // 3. 后台清理更新残留，不阻塞首屏
    apps_assistant_lib::updater::spawn_post_update_cleanup();

    // 4. 记录启动参数并启动应用
    apps_assistant_lib::context_menu::init_launch_args();
    apps_assistant_lib::run()
}
