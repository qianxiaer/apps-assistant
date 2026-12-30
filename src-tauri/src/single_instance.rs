use std::ffi::OsStr;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::ptr::null;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager};
use uuid::Uuid;

use crate::persist;
use crate::safety::default_vault_root;
use crate::winutil::to_wide;

pub const SINGLE_INSTANCE_MUTEX_NAME: &str = r"Local\AppsAssistant_SingleInstance_v1";
const IPC_FILE_NAME: &str = "instance.ipc";
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_ALREADY_EXISTS: u32 = 183;
const MAX_IPC_PAYLOAD_BYTES: usize = 8192;

#[cfg(target_os = "windows")]
#[link(name = "kernel32")]
extern "system" {
    fn CreateMutexW(
        lp_mutex_attributes: *const core::ffi::c_void,
        b_initial_owner: i32,
        lp_name: *const u16,
    ) -> isize;
    fn GetLastError() -> u32;
    fn CloseHandle(h_object: isize) -> i32;
}

pub struct SingleInstanceGuard {
    handle: isize,
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if self.handle != 0 {
            #[cfg(target_os = "windows")]
            unsafe {
                let _ = CloseHandle(self.handle);
            }
            self.handle = 0;
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InstanceEndpoint {
    port: u16,
    token: String,
    pid: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WakeupPayload {
    token: String,
    shred_path: Option<String>,
}

fn ipc_file_path() -> PathBuf {
    default_vault_root().join(IPC_FILE_NAME)
}

/// 尝试抢占 Windows 命名互斥锁；返回 `Ok(None)` 表示同用户下已有实例正在运行。
pub fn try_acquire_named_mutex(name: &str) -> Result<Option<SingleInstanceGuard>, String> {
    #[cfg(target_os = "windows")]
    {
        let wide = to_wide(OsStr::new(name));
        let handle = unsafe { CreateMutexW(null(), 0, wide.as_ptr()) };
        let err = unsafe { GetLastError() };
        if handle == 0 {
            if err == ERROR_ACCESS_DENIED {
                return Ok(None);
            }
            return Err(format!("创建单实例互斥锁失败 (Win32 error {err})"));
        }
        if err == ERROR_ALREADY_EXISTS {
            unsafe {
                let _ = CloseHandle(handle);
            }
            return Ok(None);
        }
        Ok(Some(SingleInstanceGuard { handle }))
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = name;
        Ok(Some(SingleInstanceGuard { handle: 1 }))
    }
}

/// 解析并校验本地回环唤醒请求；令牌不匹配直接拒绝。
pub fn parse_and_verify_wakeup(raw: &str, expected_token: &str) -> Result<Option<String>, String> {
    let payload: WakeupPayload =
        serde_json::from_str(raw.trim()).map_err(|e| format!("无效的唤醒报文: {e}"))?;
    if payload.token != expected_token {
        return Err("唤醒令牌校验失败".to_string());
    }
    let shred = payload
        .shred_path
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    Ok(shred)
}

pub fn notify_existing_instance_at(ipc_file: &Path, shred_path: Option<String>) -> bool {
    let Ok(Some(ep)) = persist::read_json::<InstanceEndpoint>(ipc_file) else {
        return false;
    };
    if ep.port == 0 || ep.token.is_empty() {
        return false;
    }
    let addr = SocketAddr::from(([127, 0, 0, 1], ep.port));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(500)) else {
        return false;
    };
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    let payload = WakeupPayload {
        token: ep.token,
        shred_path,
    };
    let Ok(json) = serde_json::to_string(&payload) else {
        return false;
    };
    stream.write_all(json.as_bytes()).is_ok() && stream.flush().is_ok()
}

/// 抢占单实例互斥锁；若已有实例运行，则通过本地回环通道唤醒已有窗口并退出。
pub fn acquire_or_notify_existing(shred_path: Option<String>) -> Option<SingleInstanceGuard> {
    match try_acquire_named_mutex(SINGLE_INSTANCE_MUTEX_NAME) {
        Ok(Some(guard)) => Some(guard),
        Ok(None) => {
            let ipc = ipc_file_path();
            for attempt in 0..3 {
                if notify_existing_instance_at(&ipc, shred_path.clone()) {
                    break;
                }
                if attempt < 2 {
                    std::thread::sleep(Duration::from_millis(120));
                }
            }
            None
        }
        Err(err) => {
            eprintln!("单实例锁初始化异常，按兜底继续启动: {err}");
            Some(SingleInstanceGuard { handle: 0 })
        }
    }
}

fn focus_main_window(app_handle: &AppHandle) {
    if let Some(win) = app_handle.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_always_on_top(true);
        let _ = win.set_always_on_top(false);
        let _ = win.set_focus();
    }
}

/// 主实例启动本地回环监听，接收二次启动的窗口置顶与 `--shred` 唤醒转发。
pub fn start_wakeup_listener(app_handle: AppHandle) {
    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(l) => l,
        Err(e) => {
            eprintln!("单实例唤醒监听绑定失败: {e}");
            return;
        }
    };
    let Ok(addr) = listener.local_addr() else {
        return;
    };
    let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let ep = InstanceEndpoint {
        port: addr.port(),
        token: token.clone(),
        pid: std::process::id(),
    };
    if let Ok(json) = serde_json::to_string_pretty(&ep) {
        if let Err(e) = persist::atomic_write(&ipc_file_path(), &json) {
            eprintln!("写入单实例唤醒端点失败: {e}");
            return;
        }
    }

    std::thread::spawn(move || {
        for incoming in listener.incoming() {
            let Ok(stream) = incoming else {
                continue;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
            let mut buf = Vec::with_capacity(1024);
            let mut limited = stream.take(MAX_IPC_PAYLOAD_BYTES as u64);
            if limited.read_to_end(&mut buf).is_err() {
                continue;
            }
            let raw = String::from_utf8_lossy(&buf);
            match parse_and_verify_wakeup(&raw, &token) {
                Ok(shred_opt) => {
                    focus_main_window(&app_handle);
                    if let Some(target_path) = shred_opt {
                        let _ = app_handle.emit("app-launch-shred", target_path);
                    }
                }
                Err(_) => {
                    // 忽略非法或旧令牌连接
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn named_mutex_allows_only_one_owner_until_dropped() {
        let name = format!(r"Local\AppsAssistant_Test_{}", Uuid::new_v4().simple());
        let first = try_acquire_named_mutex(&name).unwrap();
        assert!(first.is_some());

        let second = try_acquire_named_mutex(&name).unwrap();
        assert!(second.is_none());

        drop(first);

        let third = try_acquire_named_mutex(&name).unwrap();
        assert!(third.is_some());
    }

    #[test]
    fn wakeup_token_verification_and_loopback_roundtrip() {
        let dir = std::env::temp_dir().join(format!("si_ipc_test_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let ipc_file = dir.join("instance.ipc");

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let token = "secret-test-token-123".to_string();

        let ep = InstanceEndpoint {
            port,
            token: token.clone(),
            pid: std::process::id(),
        };
        persist::atomic_write(&ipc_file, &serde_json::to_string(&ep).unwrap()).unwrap();

        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = String::new();
            stream.read_to_string(&mut buf).unwrap();
            buf
        });

        assert!(notify_existing_instance_at(
            &ipc_file,
            Some(r"C:\Temp\DemoApp".to_string())
        ));

        let received = handle.join().unwrap();
        assert_eq!(
            parse_and_verify_wakeup(&received, &token).unwrap(),
            Some(r"C:\Temp\DemoApp".to_string())
        );
        assert!(parse_and_verify_wakeup(&received, "wrong-token").is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
