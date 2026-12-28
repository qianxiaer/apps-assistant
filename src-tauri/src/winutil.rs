//! 跨模块共享的 Windows 小工具（原先 to_wide 有三份、浏览器名单两份、
//! 进程快照两份，现收敛到这里）。

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;

/// OsStr -> NUL 结尾的 UTF-16 宽字符串，供 Win32 API 使用。
pub fn to_wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// 浏览器厂商名单（小写匹配）：判断 PWA 卸载命令是否指向共享浏览器
/// 本体、分类知识库识别浏览器时共用同一份，避免两处口径漂移。
pub const BROWSER_PWA_PUBLISHERS: &[&str] = &[
    r"google\chrome",
    r"microsoft\edge",
    r"bravesoftware\brave-browser",
    "chromium",
    "vivaldi",
    "opera",
];

/// publisher 是否属于已知浏览器厂商（大小写不敏感，允许
/// `bravesoftware\brave-browser ...` 这类带后缀写法）。
fn publisher_in(publisher: &str, list: &[&str]) -> bool {
    let p = publisher.trim().to_lowercase();
    list.iter()
        .any(|b| p == *b || p.starts_with(&format!("{b} ")))
}

pub fn is_browser_pwa_publisher(publisher: &str) -> bool {
    publisher_in(publisher, BROWSER_PWA_PUBLISHERS)
}

/// Chromium 系 PWA 的 publisher 子集（知识库判定「浏览器安装的网页
/// 应用」用；Opera/Vivaldi/Chromium 本体不能误判成 PWA）。
pub fn is_chromium_pwa_publisher(publisher: &str) -> bool {
    publisher_in(publisher, &BROWSER_PWA_PUBLISHERS[..3])
}

/// 一次进程快照：(pid, exe 路径小写, 进程名小写)。
/// 卸载侧占用检测与清理侧进程保护共用，避免各自全量刷新 sysinfo。
pub struct ProcessSnapshotEntry {
    pub pid: u32,
    pub exe_path: String,
    pub exe_lower: String,
    pub name: String,
    pub name_lower: String,
    pub start_time: u64,
}

pub fn process_snapshot() -> Vec<ProcessSnapshotEntry> {
    use sysinfo::{ProcessRefreshKind, RefreshKind, System, UpdateKind};
    let mut sys = System::new_with_specifics(
        RefreshKind::nothing().with_processes(
            ProcessRefreshKind::nothing().with_exe(UpdateKind::OnlyIfNotSet),
        ),
    );
    sys.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing().with_exe(UpdateKind::OnlyIfNotSet),
    );
    sys.processes()
        .values()
        .map(|p| ProcessSnapshotEntry {
            pid: p.pid().as_u32(),
            exe_path: p
                .exe()
                .map(|e| e.to_string_lossy().to_string())
                .unwrap_or_default(),
            exe_lower: p
                .exe()
                .map(|e| e.to_string_lossy().to_lowercase())
                .unwrap_or_default(),
            name: p.name().to_string_lossy().to_string(),
            name_lower: p.name().to_string_lossy().to_lowercase(),
            start_time: p.start_time(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_pwa_publisher_matching() {
        assert!(is_browser_pwa_publisher(r"Google\Chrome"));
        assert!(is_browser_pwa_publisher(r"BraveSoftware\Brave-Browser"));
        assert!(is_browser_pwa_publisher("Opera"));
        assert!(!is_browser_pwa_publisher("Google"));
        assert!(!is_browser_pwa_publisher("Mozilla"));
        assert!(!is_browser_pwa_publisher(""));
    }
}
