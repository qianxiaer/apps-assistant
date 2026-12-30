use std::ffi::OsStr;
use crate::winutil::to_wide;
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

// GetWindowsDirectoryW / GetSystemDirectoryW 位于 kernel32。直接声明
// FFI，避免为这两个函数新增 windows-sys feature（Cargo.toml 不在
// 本次可改范围内）。系统目录只认 API 返回值，绝不读 SystemRoot /
// WINDIR 环境变量——环境变量可被父进程改写，拿它拼系统工具路径
// 等于让启动环境决定执行哪个 msiexec / powershell。
#[link(name = "kernel32")]
extern "system" {
    fn GetWindowsDirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
    fn GetSystemDirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
}

pub fn is_process_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut _,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

pub fn relaunch_as_admin() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("无法获取当前程序路径: {e}"))?;
    let verb = to_wide(OsStr::new("runas"));
    let file = to_wide(exe.as_os_str());
    let wait_args = format!("--wait-pid {}", std::process::id());
    let params = to_wide(OsStr::new(&wait_args));
    let res = unsafe {
        ShellExecuteW(
            null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            params.as_ptr(),
            null(),
            SW_SHOWNORMAL,
        )
    };
    if (res as isize) <= 32 {
        return Err("已取消提权或管理员启动失败".to_string());
    }
    Ok(())
}

/// 调用 GetWindowsDirectoryW / GetSystemDirectoryW 这类「写缓冲 +
/// 返回所需长度」的 API：缓冲不够时按返回值扩容重试，上限防异常
/// 返回值把内存撑爆。返回值 0 = 失败。
fn query_system_directory(
    api: unsafe extern "system" fn(*mut u16, u32) -> u32,
) -> Option<PathBuf> {
    let mut buf = vec![0u16; 260];
    loop {
        let written = unsafe { api(buf.as_mut_ptr(), buf.len() as u32) };
        if written == 0 {
            return None;
        }
        if (written as usize) < buf.len() {
            // written 不含结尾 NUL
            let text = String::from_utf16_lossy(&buf[..written as usize]);
            let text = text.trim().trim_end_matches(['\\', '/']).to_string();
            if is_drive_absolute(&text) && !has_dotdot_segment(&text) {
                return Some(PathBuf::from(text));
            }
            return None;
        }
        // written >= 缓冲长度：written 是所需长度（含 NUL），扩容重试
        let needed = written as usize;
        if needed > 32_768 {
            return None;
        }
        buf = vec![0u16; needed + 1];
    }
}

/// Windows 目录（如 `C:\Windows`），来自 GetWindowsDirectoryW，
/// 不读环境变量。API 失败时回退 `C:\Windows`（仅作最后兜底，
/// 正常 Windows 上该 API 不会失败）。
pub fn windows_directory() -> PathBuf {
    query_system_directory(GetWindowsDirectoryW)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}

/// System32 目录（如 `C:\Windows\System32`），来自
/// GetSystemDirectoryW，不读环境变量。API 失败时按 Windows
/// 目录拼 System32 兜底。
pub fn system_directory() -> PathBuf {
    query_system_directory(GetSystemDirectoryW)
        .unwrap_or_else(|| windows_directory().join("System32"))
}

fn is_drive_absolute(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

fn has_dotdot_segment(path: &str) -> bool {
    path.split(['\\', '/']).any(|seg| seg == "..")
}

/// 系统工具一律用绝对路径启动，绝不靠 PATH / 当前目录搜索：
/// 否则卸载器所在目录（或当前工作目录）里放一个同名 msiexec.exe /
/// powershell.exe 就能被优先执行（DLL/EXE 种植）。已知系统工具清单
/// （小写文件名 -> 相对 Windows 目录的路径）；不在清单里的裸文件名
/// 不是系统工具，返回 None，由调用方按其它规则处理。
const SYSTEM_TOOLS: &[(&str, &str)] = &[
    ("msiexec.exe", r"System32\msiexec.exe"),
    ("msiexec", r"System32\msiexec.exe"),
    (
        "powershell.exe",
        r"System32\WindowsPowerShell\v1.0\powershell.exe",
    ),
    ("powershell", r"System32\WindowsPowerShell\v1.0\powershell.exe"),
    ("rundll32.exe", r"System32\rundll32.exe"),
    ("rundll32", r"System32\rundll32.exe"),
    ("cmd.exe", r"System32\cmd.exe"),
    ("cmd", r"System32\cmd.exe"),
    ("wscript.exe", r"System32\wscript.exe"),
    ("cscript.exe", r"System32\cscript.exe"),
    ("taskkill.exe", r"System32\taskkill.exe"),
    ("reg.exe", r"System32\reg.exe"),
    ("reg", r"System32\reg.exe"),
    ("regedit.exe", r"regedit.exe"),
    ("explorer.exe", r"explorer.exe"),
];

/// Windows 目录是否可信：必须是盘符绝对路径（如 `C:\Windows`），
/// 不含 `..` 段。纯逻辑入口（resolve_system_tool 的 windows_root
/// 参数）仍做此校验；生产路径的根来自 GetWindowsDirectoryW，
/// 不再来自可被改写的环境变量。不合格时回退到 `C:\Windows`，
/// 而不是拿着可疑根去拼系统工具路径。
pub(crate) fn trusted_windows_root(raw: Option<&str>) -> PathBuf {
    if let Some(root) = raw {
        let root = root.trim().trim_end_matches(['\\', '/']);
        if is_drive_absolute(root) && !has_dotdot_segment(root) {
            return PathBuf::from(root);
        }
    }
    PathBuf::from(r"C:\Windows")
}

fn system_tool_rel(tool: &str) -> Option<&'static str> {
    let name = tool.trim().to_lowercase();
    // 只接受裸文件名，带目录分隔符的一律不当系统工具处理，
    // 防止 `..\..\powershell.exe` 这类路径混进来借道。
    if name.is_empty() || name.contains('\\') || name.contains('/') || name.contains(':') {
        return None;
    }
    SYSTEM_TOOLS
        .iter()
        .find(|(known, _)| *known == name)
        .map(|(_, rel)| *rel)
}

/// 纯逻辑：给定 Windows 根目录与工具名，拼出绝对路径。
/// 工具名大小写不敏感、可带 `.exe`；未知工具返回 None。
pub fn resolve_system_tool(windows_root: Option<&str>, tool: &str) -> Option<PathBuf> {
    system_tool_rel(tool).map(|rel| trusted_windows_root(windows_root).join(rel))
}

/// 纯逻辑：SysWOW64 版系统工具路径。32 位卸载器写的是
/// `C:\Windows\SysWOW64\rundll32.exe` 时必须保留 SysWOW64——
/// 换成 System32 的 64 位 rundll32 去加载 32 位 DLL 会直接失败。
/// 只有 System32 下的工具才有 SysWOW64 对应版；explorer/regedit
/// 在 Windows 根目录，没有 wow64 版，返回 None。
pub fn resolve_system_tool_wow64(windows_root: Option<&str>, tool: &str) -> Option<PathBuf> {
    let rel = system_tool_rel(tool)?;
    let suffix = rel.strip_prefix(r"System32\")?;
    Some(trusted_windows_root(windows_root).join("SysWOW64").join(suffix))
}

/// 规范化比较用：统一分隔符为 `\`、小写、去尾部分隔符。
fn normalize_for_compare(path: &str) -> String {
    path.trim()
        .trim_matches('"')
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase()
}

/// 纯逻辑：按卸载字符串里写明的原始路径定版系统工具。
/// - 原始路径确实位于 `<Windows>\SysWOW64\` 之下：保留 SysWOW64
///   （规范化到清单里的相对后缀，防 `SysWOW64\evil\powershell.exe`
///   借道）；
/// - 其余情况（裸名、System32、应用目录里种植的同名文件、
///   别处伪造的 SysWOW64 目录）：一律 System32 规范路径。
/// 文件名不是已知系统工具时返回 None。
pub fn resolve_system_tool_for_original(
    windows_root: Option<&str>,
    original_path: &str,
) -> Option<PathBuf> {
    let original = original_path.trim().trim_matches('"');
    let file_name = original
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(original)
        .to_string();
    let rel = system_tool_rel(&file_name)?;
    let root = trusted_windows_root(windows_root);
    let root_norm = normalize_for_compare(&root.to_string_lossy());
    let original_norm = normalize_for_compare(original);
    let wow64_prefix = format!(r"{root_norm}\syswow64\");
    if original_norm.starts_with(&wow64_prefix) {
        if let Some(wow64) = resolve_system_tool_wow64(Some(&root.to_string_lossy()), &file_name) {
            return Some(wow64);
        }
    }
    Some(root.join(rel))
}

/// 是否已知系统工具（裸文件名）。
pub fn is_system_tool(tool: &str) -> bool {
    resolve_system_tool(None, tool).is_some()
}

/// 当前机器上某系统工具的绝对路径。Windows/System32 目录来自
/// GetWindowsDirectoryW / GetSystemDirectoryW，不读环境变量。
/// 未知工具返回 None。
pub fn system_tool_path(tool: &str) -> Option<PathBuf> {
    let rel = system_tool_rel(tool)?;
    if let Some(suffix) = rel.strip_prefix(r"System32\") {
        Some(system_directory().join(suffix))
    } else {
        Some(windows_directory().join(rel))
    }
}

/// PowerShell 绝对路径（System32\WindowsPowerShell\v1.0\powershell.exe）。
pub fn powershell_path() -> PathBuf {
    system_tool_path("powershell.exe").expect("powershell.exe 在系统工具清单内")
}

/// msiexec 绝对路径（System32\msiexec.exe）。
pub fn msiexec_path() -> PathBuf {
    system_tool_path("msiexec.exe").expect("msiexec.exe 在系统工具清单内")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_tools_resolve_to_system32_absolute_paths() {
        assert_eq!(
            resolve_system_tool(Some(r"D:\WinNT"), "msiexec.exe"),
            Some(PathBuf::from(r"D:\WinNT\System32\msiexec.exe"))
        );
        assert_eq!(
            resolve_system_tool(Some(r"C:\Windows\"), "PowerShell"),
            Some(PathBuf::from(
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
            ))
        );
        assert_eq!(
            resolve_system_tool(Some(r"C:\Windows"), "rundll32.exe"),
            Some(PathBuf::from(r"C:\Windows\System32\rundll32.exe"))
        );
        assert_eq!(
            resolve_system_tool(Some(r"C:\Windows"), "taskkill.exe"),
            Some(PathBuf::from(r"C:\Windows\System32\taskkill.exe"))
        );
        // explorer/regedit 在 Windows 目录根，不在 System32
        assert_eq!(
            resolve_system_tool(Some(r"C:\Windows"), "explorer.exe"),
            Some(PathBuf::from(r"C:\Windows\explorer.exe"))
        );
    }

    #[test]
    fn untrusted_windows_root_falls_back() {
        for bad in [None, Some(""), Some(r"Windows"), Some(r"..\Windows"), Some(r"C:Windows"), Some(r"\\evil\share")] {
            assert_eq!(
                resolve_system_tool(bad, "msiexec.exe"),
                Some(PathBuf::from(r"C:\Windows\System32\msiexec.exe")),
                "root={bad:?}"
            );
        }
        assert_eq!(
            resolve_system_tool(Some(r"C:\Windows\..\evil"), "msiexec.exe"),
            Some(PathBuf::from(r"C:\Windows\System32\msiexec.exe"))
        );
    }

    #[test]
    fn unknown_or_pathed_tools_are_not_system_tools() {
        assert_eq!(resolve_system_tool(None, "unins000.exe"), None);
        assert_eq!(resolve_system_tool(None, r"C:\Temp\powershell.exe"), None);
        assert_eq!(resolve_system_tool(None, r"..\powershell.exe"), None);
        assert!(!is_system_tool("setup.exe"));
        assert!(is_system_tool("MSIEXEC"));
    }

    #[test]
    fn syswow64_originals_are_preserved_planted_ones_are_not() {
        let root = Some(r"C:\Windows");
        // 真 SysWOW64 下的 32 位工具保留 SysWOW64（含 PowerShell 子目录）
        assert_eq!(
            resolve_system_tool_for_original(root, r"C:\Windows\SysWOW64\rundll32.exe"),
            Some(PathBuf::from(r"C:\Windows\SysWOW64\rundll32.exe"))
        );
        assert_eq!(
            resolve_system_tool_for_original(
                root,
                r"c:/windows/syswow64/WindowsPowerShell/v1.0/powershell.exe"
            ),
            Some(PathBuf::from(
                r"C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe"
            ))
        );
        // SysWOW64 下借道子目录：规范化回清单后缀，仍在 SysWOW64
        assert_eq!(
            resolve_system_tool_for_original(root, r"C:\Windows\SysWOW64\evil\powershell.exe"),
            Some(PathBuf::from(
                r"C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe"
            ))
        );
        // 应用目录里伪造的 SysWOW64 / 种植的同名文件：换回真 System32
        assert_eq!(
            resolve_system_tool_for_original(
                root,
                r"C:\Program Files\Demo\SysWOW64\powershell.exe"
            ),
            Some(PathBuf::from(
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
            ))
        );
        assert_eq!(
            resolve_system_tool_for_original(root, r"C:\Program Files\Demo\rundll32.exe"),
            Some(PathBuf::from(r"C:\Windows\System32\rundll32.exe"))
        );
        // 裸名与 System32 原样规范化；非系统工具返回 None
        assert_eq!(
            resolve_system_tool_for_original(root, "msiexec.exe"),
            Some(PathBuf::from(r"C:\Windows\System32\msiexec.exe"))
        );
        assert_eq!(
            resolve_system_tool_for_original(root, r"C:\Windows\System32\cmd.exe"),
            Some(PathBuf::from(r"C:\Windows\System32\cmd.exe"))
        );
        assert_eq!(
            resolve_system_tool_for_original(root, r"C:\Apps\Demo\unins000.exe"),
            None
        );
        // explorer 没有 SysWOW64 版：即使写在 SysWOW64 下也回 Windows 根
        assert_eq!(
            resolve_system_tool_wow64(root, "explorer.exe"),
            None
        );
        assert_eq!(
            resolve_system_tool_for_original(root, r"C:\Windows\SysWOW64\explorer.exe"),
            Some(PathBuf::from(r"C:\Windows\explorer.exe"))
        );
    }

    #[test]
    fn live_system_directories_come_from_api_not_env() {
        // 生产路径只调用 GetWindowsDirectoryW/GetSystemDirectoryW，
        // 不读 SystemRoot/WINDIR（见 query_system_directory）。
        let win = windows_directory();
        let sys = system_directory();
        assert!(is_drive_absolute(&win.to_string_lossy()));
        assert!(
            sys.to_string_lossy()
                .to_lowercase()
                .ends_with(r"\system32"),
            "sys={sys:?}"
        );
        assert_eq!(
            system_tool_path("msiexec.exe"),
            Some(sys.join("msiexec.exe"))
        );
    }
}
