//! 卸载执行器。
//!
//! 安全口径（审查 15/17）：
//! - 前端只传 app id + 模式 + 可选超时，卸载命令一律由后端按 id
//!   从注册表 / Appx 重新解析（scanner_apps::resolve_installed_app_by_id），
//!   绝不执行前端回传的卸载字符串。
//! - msiexec / powershell / rundll32 等系统工具一律 System32 绝对路径
//!   （elevation::system_tool_path），不靠 PATH / 当前目录搜索。
//! - 子进程以 CREATE_SUSPENDED 启动、挂入 Job Object 后才 Resume，
//!   子卸载器（NSIS/Inno 临时副本等）从出生起就在 Job 内可跟踪/可终止。
//!   提权回退（ShellExecute runas）无法挂 Job，是唯一例外，见该函数注释。
//! - 超时（默认 30 分钟，可传参钳制）与取消（cancel_uninstall 命令
//!   置标志）都会 TerminateJobObject 终止整棵进程树并报失败。
//! - 进度事件节流：同阶段至多 1 条/秒，阶段变化与终态立即发。
//! - 未知/缺失退出码不报成功：仅 0（MSI 另含 3010/1641 重启码）算成功。

use crate::models::{AppSource, UninstallMode, UninstallProgressEvent, UninstallResult};
use crate::winutil::to_wide;
use crate::scanner_apps::{self, AppIdRef};
use std::collections::HashSet;
use std::ffi::OsStr;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr::null;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, SetHandleInformation, ERROR_ELEVATION_REQUIRED, HANDLE,
    HANDLE_FLAG_INHERIT, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicProcessIdList,
    JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
    TerminateJobObject, JOBOBJECT_BASIC_PROCESS_ID_LIST, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, GetExitCodeProcess, ResumeThread, TerminateProcess, WaitForSingleObject,
    CREATE_NO_WINDOW, CREATE_SUSPENDED, PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOW,
};
use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

/// 卸载默认超时：交互式卸载器可能等用户点下一步，给足 30 分钟；
/// 超过则终止进程树并报失败，避免无限挂起。
pub const DEFAULT_UNINSTALL_TIMEOUT_SECS: u64 = 30 * 60;
/// 前端可传的超时钳制范围（秒）。
pub const MIN_UNINSTALL_TIMEOUT_SECS: u64 = 10;
pub const MAX_UNINSTALL_TIMEOUT_SECS: u64 = 2 * 60 * 60;
/// 进度事件同阶段最小间隔。
const PROGRESS_MIN_INTERVAL: Duration = Duration::from_millis(1000);
/// 等待循环轮询间隔（取消/超时响应粒度）。
const POLL_INTERVAL: Duration = Duration::from_millis(200);
/// 超时/取消终止进程树后等待其退出的宽限。
const TERMINATE_GRACE: Duration = Duration::from_secs(10);

/// 纯逻辑：超时参数解析。None/0 用默认，其余钳制到 [10s, 2h]。
pub fn resolve_timeout(timeout_secs: Option<u64>) -> Duration {
    match timeout_secs {
        None | Some(0) => Duration::from_secs(DEFAULT_UNINSTALL_TIMEOUT_SECS),
        Some(s) => Duration::from_secs(
            s.clamp(MIN_UNINSTALL_TIMEOUT_SECS, MAX_UNINSTALL_TIMEOUT_SECS),
        ),
    }
}


/// Split an argument tail respecting double quotes.
/// - 空参数保留：`""` 是一个空字符串参数，不能像旧逻辑那样丢掉
///   （有些卸载器靠参数个数/位置判断，丢空参会错位）；
/// - 反斜杠按 CommandLineToArgvW 规则处理（引号前的反斜杠折半，
///   奇数个时引号为字面量）；
/// - NSIS 的 `/D=<目录>` 必须是最后一个参数且值不加引号、可以
///   含空格（`/D=C:\Program Files\Demo`），故一旦在引号外遇到
///   token 边界的 `/D=`，其后整段都算它的值，不再按空格切分。
fn split_args(tail: &str) -> Vec<String> {
    // 先剥离 NSIS /D= 尾段（引号外、token 边界处）
    let (head, nsis_d) = split_nsis_d(tail);
    let mut args = split_args_plain(head);
    if let Some(value) = nsis_d {
        args.push(format!("/D={value}"));
    }
    args
}

fn split_nsis_d(tail: &str) -> (&str, Option<String>) {
    let bytes = tail.as_bytes();
    let mut in_quotes = false;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => in_quotes = !in_quotes,
            b'/' if !in_quotes => {
                let at_boundary = i == 0 || matches!(bytes[i - 1], b' ' | b'\t');
                if at_boundary
                    && i + 2 < bytes.len()
                    && (bytes[i + 1] == b'D' || bytes[i + 1] == b'd')
                    && bytes[i + 2] == b'='
                {
                    let value = tail[i + 3..].trim();
                    // 值若被引号包裹则剥掉外层引号；内部空格原样保留
                    let value = value
                        .strip_prefix('"')
                        .and_then(|v| v.strip_suffix('"'))
                        .unwrap_or(value);
                    return (&tail[..i], Some(value.to_string()));
                }
            }
            _ => {}
        }
        i += 1;
    }
    (tail, None)
}

fn split_args_plain(tail: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut token_started = false;
    let mut in_quotes = false;
    let mut chars = tail.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => {
                // 数连续反斜杠，看后面是不是引号
                let mut count = 1usize;
                while chars.peek() == Some(&'\\') {
                    chars.next();
                    count += 1;
                }
                if chars.peek() == Some(&'"') {
                    chars.next();
                    token_started = true;
                    for _ in 0..count / 2 {
                        cur.push('\\');
                    }
                    if count % 2 == 1 {
                        cur.push('"');
                    } else {
                        in_quotes = !in_quotes;
                    }
                } else {
                    token_started = true;
                    for _ in 0..count {
                        cur.push('\\');
                    }
                }
            }
            '"' => {
                token_started = true;
                in_quotes = !in_quotes;
            }
            ' ' | '\t' if !in_quotes => {
                if token_started {
                    args.push(std::mem::take(&mut cur));
                    token_started = false;
                }
            }
            _ => {
                token_started = true;
                cur.push(ch);
            }
        }
    }
    if token_started {
        args.push(cur);
    }
    args
}

/// 展开 `%VAR%` 环境变量（注册表卸载字符串常见 %SystemRoot%、
/// %ProgramFiles% 等）。未知变量原样保留，后续路径校验会拒绝
/// 仍含未展开变量的 exe 路径。展开结果里再含变量时迭代展开
/// （上限 4 轮防自引用死循环）。
fn expand_env_vars(raw: &str, lookup: &impl Fn(&str) -> Option<String>) -> String {
    let mut current = raw.to_string();
    for _ in 0..4 {
        let expanded = expand_env_vars_once(&current, lookup);
        if expanded == current {
            break;
        }
        current = expanded;
    }
    current
}

fn expand_env_vars_once(raw: &str, lookup: &impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) if end > 0 => {
                let name = &after[..end];
                match lookup(name) {
                    Some(val) => out.push_str(&val),
                    None => {
                        out.push('%');
                        out.push_str(name);
                        out.push('%');
                    }
                }
                rest = &after[end + 1..];
            }
            _ => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// 是否仍含未展开的 `%VAR%`（未知变量）。
fn contains_unexpanded_env_var(text: &str) -> bool {
    let mut rest = text;
    while let Some(start) = rest.find('%') {
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) if end > 0 => return true,
            _ => rest = after,
        }
    }
    false
}

/// 生产环境变量查询：系统目录类变量（SystemRoot/WINDIR/SystemDrive）
/// 一律用 GetWindowsDirectoryW 的结果覆盖，不信可被父进程改写的
/// 环境变量；其余变量（ProgramFiles 等）读进程环境。
fn env_lookup_real(name: &str) -> Option<String> {
    match name.to_ascii_uppercase().as_str() {
        "SYSTEMROOT" | "WINDIR" => Some(
            crate::elevation::windows_directory()
                .to_string_lossy()
                .to_string(),
        ),
        "SYSTEMDRIVE" => {
            let root = crate::elevation::windows_directory();
            let text = root.to_string_lossy();
            Some(text.chars().take(2).collect())
        }
        _ => std::env::var(name).ok(),
    }
}

fn exe_file_name_lower(exe: &str) -> String {
    exe.trim()
        .trim_matches('"')
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or("")
        .trim()
        .to_lowercase()
}

/// 未引用卸载命令里 exe 段的候选结尾位置：扩展名
/// (.exe/.bat/.cmd/.msi/.com) 后跟空白/引号/结尾处。
/// 目录名里的 `.exe`（如 `Demo.exe\uninstall.exe`）后跟反斜杠，
/// 不是候选；`C:\Program Files\...` 这类未引用含空格路径靠此定位。
fn unquoted_exe_candidates(raw: &str) -> Vec<usize> {
    const EXTS: &[&str] = &[".exe", ".bat", ".cmd", ".msi", ".com"];
    let lower = raw.to_lowercase();
    let mut candidates = Vec::new();
    for ext in EXTS {
        let mut from = 0usize;
        while let Some(rel) = lower[from..].find(ext) {
            let end = from + rel + ext.len();
            if end >= raw.len() || matches!(raw.as_bytes()[end], b' ' | b'\t' | b'"') {
                candidates.push(end);
            }
            from = from + rel + ext.len();
        }
    }
    candidates.sort_unstable();
    candidates.dedup();
    candidates
}

/// Parse Windows UninstallString into (executable, args).
/// - 未引用含空格路径（`C:\Program Files\Demo\uninstall.exe /S`）
///   按扩展名边界定位 exe；多个候选时优先第一个真实存在的文件，
///   都不存在时取第一个候选；
/// - exe 与每个参数都展开 `%VAR%` 环境变量（参数如
///   `/D=%ProgramFiles%\Demo` 旧逻辑不展开）；
/// - MSI 归一化只在 exe 确为 msiexec 时做：注册表 WindowsInstaller
///   标记（is_msi_hint）不可信，标了 MSI 但卸载命令是自有
///   setup.exe 时绝不把 exe 换成 msiexec；
/// - 直接指向 .msi 文件的命令转成 `msiexec /X <文件>`；
/// - .bat/.cmd 不能被 CreateProcess 直接启动，转成 System32
///   cmd.exe /C <脚本>（命令行引用见 build_command_line）。
pub fn parse_uninstall_command(
    raw: &str,
    is_msi_hint: bool,
    quiet: bool,
) -> Result<(String, Vec<String>), String> {
    parse_uninstall_command_with_env(raw, is_msi_hint, quiet, &env_lookup_real)
}

pub fn parse_uninstall_command_with_env(
    raw: &str,
    _is_msi_hint: bool,
    quiet: bool,
    env_lookup: &impl Fn(&str) -> Option<String>,
) -> Result<(String, Vec<String>), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("卸载命令为空".to_string());
    }

    let (exe_raw, tail) = if let Some(rest) = trimmed.strip_prefix('"') {
        let end = rest
            .find('"')
            .ok_or_else(|| "卸载命令引号不匹配".to_string())?;
        (rest[..end].trim().to_string(), rest[end + 1..].trim())
    } else {
        let candidates = unquoted_exe_candidates(trimmed);
        if candidates.is_empty() {
            match trimmed.find([' ', '\t']) {
                Some(pos) => (trimmed[..pos].trim().to_string(), trimmed[pos + 1..].trim()),
                None => (trimmed.to_string(), ""),
            }
        } else {
            // 优先第一个展开后真实存在的候选（消歧 `My.exe App\`
            // 这类目录名带 .exe+空格的情况），否则取第一个
            let chosen = candidates
                .iter()
                .copied()
                .find(|&end| {
                    let candidate = expand_env_vars(trimmed[..end].trim(), env_lookup);
                    Path::new(&candidate).is_file()
                })
                .unwrap_or(candidates[0]);
            (
                trimmed[..chosen].trim().to_string(),
                trimmed[chosen..].trim(),
            )
        }
    };

    let exe = expand_env_vars(&exe_raw, env_lookup);
    let mut args: Vec<String> = split_args(tail)
        .into_iter()
        .map(|a| expand_env_vars(&a, env_lookup))
        .collect();
    let file_name = exe_file_name_lower(&exe);

    // MSI：只认 exe 确为 msiexec，标记位不作数
    if file_name == "msiexec.exe" || file_name == "msiexec" {
        let mut converted = Vec::with_capacity(args.len() + 2);
        let mut has_quiet = false;
        let mut has_norestart = false;
        for a in args {
            let al = a.to_lowercase();
            if al.starts_with("/i{") || al.starts_with("-i{") {
                converted.push(format!("/X{}", &a[2..]));
            } else if al == "/i" || al == "-i" {
                converted.push("/X".to_string());
            } else {
                if al.starts_with("/q") || al.starts_with("-q") {
                    has_quiet = true;
                }
                if al == "/norestart" || al == "-norestart" {
                    has_norestart = true;
                }
                converted.push(a);
            }
        }
        if quiet {
            if !has_quiet {
                converted.push("/qn".to_string());
            }
            if !has_norestart {
                converted.push("/norestart".to_string());
            }
        }
        // 原始路径在 SysWOW64 下的 32 位 msiexec 保留 SysWOW64，
        // 其余（裸名/种植路径）归一化到 System32
        let root = crate::elevation::windows_directory();
        let msiexec = crate::elevation::resolve_system_tool_for_original(
            Some(&root.to_string_lossy()),
            &exe,
        )
        .unwrap_or_else(crate::elevation::msiexec_path);
        return Ok((msiexec.to_string_lossy().to_string(), converted));
    }

    // 直接指向 .msi 安装包：用 msiexec /X 卸载该包
    if file_name.ends_with(".msi") {
        let mut converted: Vec<String> = vec!["/X".to_string(), exe.clone()];
        let mut has_quiet = false;
        let mut has_norestart = false;
        for a in args {
            let al = a.to_lowercase();
            if matches!(al.as_str(), "/i" | "-i" | "/x" | "-x" | "/uninstall") {
                continue;
            }
            if al.starts_with("/q") || al.starts_with("-q") {
                has_quiet = true;
            }
            if al == "/norestart" || al == "-norestart" {
                has_norestart = true;
            }
            converted.push(a);
        }
        if quiet {
            if !has_quiet {
                converted.push("/qn".to_string());
            }
            if !has_norestart {
                converted.push("/norestart".to_string());
            }
        }
        return Ok((
            crate::elevation::msiexec_path()
                .to_string_lossy()
                .to_string(),
            converted,
        ));
    }

    // .bat/.cmd 脚本：CreateProcess 不能直接启动，经 System32
    // cmd.exe /C 执行（脚本路径作为单个参数，引用规则特殊处理）
    if file_name.ends_with(".bat") || file_name.ends_with(".cmd") {
        // 脚本位于 SysWOW64 下时用 32 位 cmd（注册表/文件系统
        // 重定向视图与脚本预期一致），其余用 System32 cmd
        let root = crate::elevation::windows_directory();
        let root_text = root.to_string_lossy().to_string();
        let exe_norm = exe.replace('/', "\\").to_lowercase();
        let wow64_prefix = format!(
            "{}\\syswow64\\",
            root_text.trim_end_matches('\\').to_lowercase()
        );
        let cmd = if exe_norm.starts_with(&wow64_prefix) {
            crate::elevation::resolve_system_tool_wow64(Some(&root_text), "cmd.exe")
        } else {
            crate::elevation::system_tool_path("cmd.exe")
        }
        .ok_or_else(|| "无法定位 cmd.exe".to_string())?;
        let mut converted: Vec<String> = vec!["/C".to_string(), exe];
        converted.append(&mut args);
        return Ok((cmd.to_string_lossy().to_string(), converted));
    }

    Ok((exe, args))
}

fn is_absolute_windows_path(p: &str) -> bool {
    let b = p.as_bytes();
    (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/'))
        || p.starts_with(r"\\")
}

/// 纯逻辑：把解析出的卸载器 exe 定版为可执行路径。
/// - 文件名是已知系统工具（msiexec/powershell/rundll32/...）：
///   裸名或应用目录种植的同名文件一律换 System32 绝对路径；
///   原始路径确在 `<Windows>\SysWOW64\` 下的保留 SysWOW64
///   （32 位工具不能换成 64 位版）；
/// - 绝对路径：展开环境变量后原样用；仍含未展开变量的拒绝；
/// - 相对路径/裸文件名：只能相对后端解析出的 install_location
///   拼接；没有 install_location 则拒绝，绝不靠当前目录/PATH 搜索。
pub fn resolve_exe_path_with(
    exe: &str,
    install_location: &str,
    windows_root: Option<&str>,
    env_lookup: impl Fn(&str) -> Option<String>,
) -> Result<String, String> {
    let expanded = expand_env_vars(exe.trim().trim_matches('"'), &env_lookup);
    if expanded.is_empty() {
        return Err("卸载命令为空".to_string());
    }
    if contains_unexpanded_env_var(&expanded) {
        return Err(format!(
            "卸载器路径 {expanded} 含无法展开的环境变量，已拒绝执行"
        ));
    }
    if let Some(system_path) =
        crate::elevation::resolve_system_tool_for_original(windows_root, &expanded)
    {
        return Ok(system_path.to_string_lossy().to_string());
    }
    if is_absolute_windows_path(&expanded) {
        return Ok(expanded);
    }
    let base = expand_env_vars(install_location.trim().trim_matches('"'), &env_lookup);
    if contains_unexpanded_env_var(&base) {
        return Err("安装目录含无法展开的环境变量，已拒绝执行".to_string());
    }
    if is_absolute_windows_path(&base) {
        // 拒绝相对段跳出 install_location（..\ 等）
        if expanded.split(['\\', '/']).any(|seg| seg == "..") {
            return Err(format!(
                "卸载器路径 {expanded} 含 .. 跳转，已拒绝执行"
            ));
        }
        return Ok(PathBuf::from(base)
            .join(&expanded)
            .to_string_lossy()
            .to_string());
    }
    Err(format!(
        "卸载器路径 {expanded} 不是绝对路径且无可信安装目录，已拒绝靠搜索路径执行"
    ))
}

fn resolve_exe_path(exe: &str, install_location: &str) -> Result<String, String> {
    // Windows 根来自 GetWindowsDirectoryW，不读 SystemRoot/WINDIR
    let root = crate::elevation::windows_directory();
    resolve_exe_path_with(
        exe,
        install_location,
        Some(&root.to_string_lossy()),
        env_lookup_real,
    )
}

fn validate_package_full_name(name: &str) -> Result<&str, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err("商店应用包名为空".to_string());
    }
    if !scanner_apps::is_valid_package_full_name(trimmed) {
        return Err("商店应用包名包含非法字符，已拒绝执行".to_string());
    }
    Ok(trimmed)
}

/// 退出码判读。未知退出码（非 0、非 MSI 重启码）与缺失退出码
/// 一律不报成功——旧逻辑 `unwrap_or(true)` 会把「没拿到结果」
/// 当成功，前端据此继续扫残留、误报卸载完成。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitVerdict {
    Success,
    SuccessRebootRecommended,
    Failure,
    Unknown,
}

pub fn classify_exit_code(exit_code: Option<i32>, is_msi: bool) -> ExitVerdict {
    match exit_code {
        Some(0) => ExitVerdict::Success,
        // 3010 = 成功需重启，1641 = 成功且已发起重启，仅 MSI 语义
        Some(3010) | Some(1641) if is_msi => ExitVerdict::SuccessRebootRecommended,
        Some(_) => ExitVerdict::Failure,
        None => ExitVerdict::Unknown,
    }
}

/// 进度事件节流器（纯逻辑）：同阶段事件至多每 min_interval 发一条；
/// 阶段变化或 force（终态/提权等）立即发。elapsed 由调用方传入
/// （自卸载开始的时长），便于单测。
#[derive(Debug)]
pub struct ProgressThrottle {
    min_interval: Duration,
    last_phase: Option<String>,
    last_emit_elapsed: Option<Duration>,
}

impl ProgressThrottle {
    pub fn new(min_interval: Duration) -> Self {
        Self {
            min_interval,
            last_phase: None,
            last_emit_elapsed: None,
        }
    }

    pub fn should_emit(&mut self, elapsed: Duration, phase: &str, force: bool) -> bool {
        let phase_changed = self.last_phase.as_deref() != Some(phase);
        let interval_ok = match self.last_emit_elapsed {
            None => true,
            Some(last) => elapsed.saturating_sub(last) >= self.min_interval,
        };
        if force || phase_changed || interval_ok {
            self.last_phase = Some(phase.to_string());
            self.last_emit_elapsed = Some(elapsed);
            true
        } else {
            false
        }
    }
}

struct ProgressEmitter<'a> {
    app: &'a AppHandle,
    app_id: String,
    started: Instant,
    throttle: ProgressThrottle,
}

impl<'a> ProgressEmitter<'a> {
    fn new(app: &'a AppHandle, app_id: &str) -> Self {
        Self {
            app,
            app_id: app_id.to_string(),
            started: Instant::now(),
            throttle: ProgressThrottle::new(PROGRESS_MIN_INTERVAL),
        }
    }

    fn emit(&mut self, phase: &str, message: &str, active_pids: Vec<u32>, force: bool) {
        if !self
            .throttle
            .should_emit(self.started.elapsed(), phase, force)
        {
            return;
        }
        let _ = self.app.emit(
            "uninstall-progress",
            UninstallProgressEvent {
                app_id: self.app_id.clone(),
                phase: phase.to_string(),
                message: message.to_string(),
                active_pids,
            },
        );
    }
}

/// 取消登记表：同一时刻只允许一个卸载在跑（防并发卸载互相踩
/// 注册表/文件锁，也让 cancel_uninstall 的目标无歧义）。
/// 前端调 cancel_uninstall(app_id) 置标志，等待循环轮询到后
/// 终止 Job 进程树。纯逻辑可单测，static 实例供命令层用。
pub struct CancelRegistry {
    inner: Mutex<Option<(String, Arc<AtomicBool>)>>,
}

impl CancelRegistry {
    pub const fn new() -> Self {
        Self {
            inner: Mutex::new(None),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<(String, Arc<AtomicBool>)>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 登记一个进行中的卸载；已有卸载在跑时返回 None。
    pub fn try_register(&self, app_id: &str) -> Option<Arc<AtomicBool>> {
        let mut guard = self.lock();
        if guard.is_some() {
            return None;
        }
        let flag = Arc::new(AtomicBool::new(false));
        *guard = Some((app_id.to_string(), Arc::clone(&flag)));
        Some(flag)
    }

    /// 请求取消指定 app 的卸载；该 app 不在卸载中返回 false。
    pub fn request_cancel(&self, app_id: &str) -> bool {
        let guard = self.lock();
        match guard.as_ref() {
            Some((id, flag)) if id == app_id => {
                flag.store(true, Ordering::SeqCst);
                true
            }
            _ => false,
        }
    }

    /// 注销（仅当登记的仍是自己这一轮，防误清后来者）。
    pub fn finish(&self, app_id: &str, flag: &Arc<AtomicBool>) {
        let mut guard = self.lock();
        if let Some((id, current)) = guard.as_ref() {
            if id == app_id && Arc::ptr_eq(current, flag) {
                *guard = None;
            }
        }
    }
}

static ACTIVE_UNINSTALL: CancelRegistry = CancelRegistry::new();

/// 命令层入口：请求取消正在进行的卸载。
pub fn request_cancel(app_id: &str) -> bool {
    ACTIVE_UNINSTALL.request_cancel(app_id)
}

struct ActiveGuard {
    app_id: String,
    flag: Arc<AtomicBool>,
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        ACTIVE_UNINSTALL.finish(&self.app_id, &self.flag);
    }
}

/// 按 CommandLineToArgvW 规则引用单个参数（纯逻辑）。
pub fn quote_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                // 引号前的反斜杠翻倍，再转义引号本身
                for _ in 0..backslashes * 2 {
                    out.push('\\');
                }
                backslashes = 0;
                out.push('\\');
                out.push('"');
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    // 结尾反斜杠在闭合引号前翻倍
    for _ in 0..backslashes * 2 {
        out.push('\\');
    }
    out.push('"');
    out
}

/// 是否 cmd.exe /C 形态（.bat/.cmd 卸载脚本的定版结果）。
fn is_cmd_c_invocation(exe: &str, args: &[String]) -> bool {
    exe_file_name_lower(exe) == "cmd.exe"
        && args
            .first()
            .map(|a| a.eq_ignore_ascii_case("/C"))
            .unwrap_or(false)
        && args.len() >= 2
}

/// 拼参数串（ShellExecuteEx 的 lpParameters 用，纯逻辑）。
/// cmd /C 的引用规则与普通程序不同：必须 `/S /C "<脚本> <参数>"`
/// 外层再包一对引号，cmd 剥掉外层后剩下的才是带引号的脚本路径；
/// 按普通逐参引用拼会让含空格的脚本路径被 cmd 截断。
pub fn build_params(exe: &str, args: &[String]) -> String {
    if is_cmd_c_invocation(exe, args) {
        let inner = args[1..]
            .iter()
            .map(|a| quote_arg(a))
            .collect::<Vec<_>>()
            .join(" ");
        return format!("/S /C \"{inner}\"");
    }
    args.iter()
        .map(|a| quote_arg(a))
        .collect::<Vec<_>>()
        .join(" ")
}

/// 拼 CreateProcessW 命令行：exe 恒引用，参数逐个引用（纯逻辑）；
/// cmd /C 形态走 build_params 的特殊引用。
pub fn build_command_line(exe: &str, args: &[String]) -> String {
    let params = build_params(exe, args);
    if params.is_empty() {
        quote_arg(exe)
    } else {
        format!("{} {params}", quote_arg(exe))
    }
}

/// Job Object 句柄封装：Drop 时关闭；已设 KILL_ON_JOB_CLOSE，
/// 本进程异常退出/句柄关闭时残余子进程会被系统一并终止，
/// 不留孤儿卸载器。
struct JobHandle(HANDLE);

impl JobHandle {
    fn create() -> Result<Self, String> {
        let job = unsafe { CreateJobObjectW(null(), null()) };
        if job.is_null() {
            return Err(format!(
                "创建 Job Object 失败（错误码 {}）",
                unsafe { GetLastError() }
            ));
        }
        let job = JobHandle(job);
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = unsafe {
            SetInformationJobObject(
                job.0,
                JobObjectExtendedLimitInformation,
                &limits as *const _ as *const _,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == 0 {
            // KILL_ON_JOB_CLOSE 是防孤儿卸载器的最后防线，设置失败
            // 说明 Job 状态不可信，宁可不启动也不放行无兜底的进程树
            return Err(format!(
                "Job Object 设置 KILL_ON_JOB_CLOSE 失败（错误码 {}）",
                unsafe { GetLastError() }
            ));
        }
        Ok(job)
    }

    fn assign(&self, process: HANDLE) -> bool {
        unsafe { AssignProcessToJobObject(self.0, process) != 0 }
    }

    fn pids(&self) -> JobPids {
        query_job_pids(self.0)
    }

    fn terminate(&self) -> bool {
        unsafe { TerminateJobObject(self.0, 1) != 0 }
    }
}

impl Drop for JobHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseHandle(self.0) };
        }
    }
}

/// Job 内进程查询结果。查询失败是「非空未知」，绝不能当空集
/// 处理——旧逻辑失败返回空 Vec，等待循环会误判进程树已结束、
/// 在子卸载器还活着时报卸载完成。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobPids {
    Known(Vec<u32>),
    Unknown,
}

impl JobPids {
    fn is_known_empty(&self) -> bool {
        matches!(self, JobPids::Known(pids) if pids.is_empty())
    }
    fn as_slice(&self) -> &[u32] {
        match self {
            JobPids::Known(pids) => pids,
            JobPids::Unknown => &[],
        }
    }
    fn to_vec(&self) -> Vec<u32> {
        self.as_slice().to_vec()
    }
}

/// Job 查询缓冲扩容上限（条目数）：卸载进程树正常远小于此，
/// 超限按未知处理而不是无限扩容。
const JOB_PIDS_MAX: usize = 8192;

/// 纯逻辑：Job 查询下一次的缓冲容量。assigned 为 API 报告的
/// Job 内进程总数；缓冲装不下时扩到能装下（至少翻倍），超上限
/// 返回 None。
fn next_job_capacity(current_capacity: usize, assigned: usize) -> Option<usize> {
    if assigned <= current_capacity {
        return Some(current_capacity);
    }
    let next = assigned.max(current_capacity.saturating_mul(2)).max(64);
    if next > JOB_PIDS_MAX {
        None
    } else {
        Some(next)
    }
}

fn query_job_pids(job: HANDLE) -> JobPids {
    // 缓冲从 64 条起步，按 NumberOfAssignedProcesses 扩容重试：
    // 固定 64 条时进程树超过 64 个进程，名单会被截断、误判为空/已结束
    let mut capacity: usize = 64;
    loop {
        let header_bytes = std::mem::size_of::<JOBOBJECT_BASIC_PROCESS_ID_LIST>();
        // JOBOBJECT_BASIC_PROCESS_ID_LIST 尾部自带 1 个 ProcessIdList
        // 槽位，缓冲需容纳 header + (capacity-1) 个额外槽位；多给
        // 一个槽位无妨，按 header + capacity*usize 分配更简单安全
        let buf_bytes = header_bytes + capacity * std::mem::size_of::<usize>();
        let mut raw = vec![0u64; buf_bytes.div_ceil(8)];
        let mut returned: u32 = 0;
        let ok = unsafe {
            QueryInformationJobObject(
                job,
                JobObjectBasicProcessIdList,
                raw.as_mut_ptr() as *mut _,
                (raw.len() * 8) as u32,
                &mut returned,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            // ERROR_MORE_DATA(234)：缓冲不够，扩容重试；其余失败
            // 一律未知（非空），不许当空集
            if err == 234 {
                match next_job_capacity(capacity, capacity.saturating_mul(2)) {
                    Some(next) if next > capacity => {
                        capacity = next;
                        continue;
                    }
                    _ => return JobPids::Unknown,
                }
            }
            return JobPids::Unknown;
        }
        let (assigned, in_list, pids) = unsafe {
            let header = &*(raw.as_ptr() as *const JOBOBJECT_BASIC_PROCESS_ID_LIST);
            let assigned = header.NumberOfAssignedProcesses as usize;
            let in_list = header.NumberOfProcessIdsInList as usize;
            let list_ptr = header.ProcessIdList.as_ptr();
            let mut pids = Vec::with_capacity(in_list.min(capacity));
            for i in 0..in_list.min(capacity) {
                let pid = *list_ptr.add(i) as u32;
                if pid != 0 {
                    pids.push(pid);
                }
            }
            (assigned, in_list, pids)
        };
        if assigned > in_list {
            // 名单被截断：按 assigned 扩容重查，拿全名单再判空
            match next_job_capacity(capacity, assigned) {
                Some(next) if next > capacity => {
                    capacity = next;
                    continue;
                }
                _ => return JobPids::Unknown,
            }
        }
        return JobPids::Known(pids);
    }
}

/// 已挂 Job 并 Resume 的子进程。Drop 只关句柄不杀进程
/// （终止走 Job，保证整棵树一起停）。
struct JobChild {
    process: HANDLE,
    pid: u32,
}

impl JobChild {
    /// 根进程是否已退出；已退出返回退出码。
    fn try_exit_code(&self) -> Option<i32> {
        let wait = unsafe { WaitForSingleObject(self.process, 0) };
        if wait != WAIT_OBJECT_0 {
            return None;
        }
        let mut code: u32 = 0;
        if unsafe { GetExitCodeProcess(self.process, &mut code) } == 0 {
            return None;
        }
        Some(code as i32)
    }
}

impl Drop for JobChild {
    fn drop(&mut self) {
        if !self.process.is_null() {
            unsafe { CloseHandle(self.process) };
        }
    }
}

struct SpawnError {
    message: String,
    elevation_required: bool,
}

/// CREATE_SUSPENDED 启动 -> 挂入 Job -> ResumeThread。
/// 挂 Job 或 Resume 失败时直接终止这个还没跑起来的进程并报错，
/// 绝不放行一个跟踪不到的卸载器（旧逻辑先 spawn 再挂 Job，
/// 子卸载器可能在挂载前就已派生、脱离跟踪）。
/// capture_to 给定文件路径时 stdout/stderr 合并重定向到该文件
/// （商店应用 PowerShell 输出），stdin 接 NUL。
fn spawn_suspended_in_job(
    exe: &str,
    args: &[String],
    no_window: bool,
    capture_to: Option<&Path>,
) -> Result<(JobChild, JobHandle), SpawnError> {
    let job = JobHandle::create().map_err(|message| SpawnError {
        message,
        elevation_required: false,
    })?;

    // 捕获输出：父进程侧句柄在 spawn 后即可关闭，子进程持有继承副本；
    // 调用方事后按路径读文件。
    let mut capture_file: Option<std::fs::File> = None;
    let mut nul_file: Option<std::fs::File> = None;
    if let Some(path) = capture_to {
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
            .map_err(|e| SpawnError {
                message: format!("创建卸载输出捕获文件失败: {e}"),
                elevation_required: false,
            })?;
        let nul = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("NUL")
            .map_err(|e| SpawnError {
                message: format!("打开 NUL 设备失败: {e}"),
                elevation_required: false,
            })?;
        for f in [&file, &nul] {
            unsafe {
                SetHandleInformation(
                    f.as_raw_handle() as HANDLE,
                    HANDLE_FLAG_INHERIT,
                    HANDLE_FLAG_INHERIT,
                );
            }
        }
        capture_file = Some(file);
        nul_file = Some(nul);
    }

    let app_name = to_wide(OsStr::new(exe));
    let mut command_line = to_wide(OsStr::new(&build_command_line(exe, args)));
    // 工作目录设为卸载器所在目录（其相对资源/配置的惯常预期），
    // 目录不存在则不指定、继承本进程目录。
    let cwd: Option<Vec<u16>> = Path::new(exe)
        .parent()
        .filter(|p| p.is_dir())
        .map(|p| to_wide(p.as_os_str()));

    let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
    startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    if let (Some(out), Some(nul)) = (&capture_file, &nul_file) {
        startup.dwFlags = STARTF_USESTDHANDLES;
        startup.hStdInput = nul.as_raw_handle() as HANDLE;
        startup.hStdOutput = out.as_raw_handle() as HANDLE;
        startup.hStdError = out.as_raw_handle() as HANDLE;
    }

    let mut flags = CREATE_SUSPENDED;
    if no_window {
        flags |= CREATE_NO_WINDOW;
    }
    let mut process_info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        CreateProcessW(
            app_name.as_ptr(),
            command_line.as_mut_ptr(),
            null(),
            null(),
            if capture_to.is_some() { 1 } else { 0 },
            flags,
            null(),
            cwd.as_ref().map_or(null(), |c| c.as_ptr()),
            &startup,
            &mut process_info,
        )
    };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        return Err(SpawnError {
            message: format!("启动卸载程序失败（错误码 {err}）"),
            elevation_required: err == ERROR_ELEVATION_REQUIRED,
        });
    }

    // 进程仍挂起：先挂 Job，成功后才 Resume
    if !job.assign(process_info.hProcess) {
        let err = unsafe { GetLastError() };
        let confirmed = unsafe {
            let term_ok = TerminateProcess(process_info.hProcess, 1) != 0;
            let waited = WaitForSingleObject(process_info.hProcess, 5000);
            CloseHandle(process_info.hThread);
            CloseHandle(process_info.hProcess);
            term_ok && waited == WAIT_OBJECT_0
        };
        return Err(SpawnError {
            message: if confirmed {
                format!(
                    "卸载进程挂入 Job Object 失败（错误码 {err}），已终止该进程以免脱离跟踪"
                )
            } else {
                format!(
                    "卸载进程挂入 Job Object 失败（错误码 {err}），且未能确认终止该进程，它可能仍在运行，请手动检查"
                )
            },
            elevation_required: false,
        });
    }
    if unsafe { ResumeThread(process_info.hThread) } == u32::MAX {
        let err = unsafe { GetLastError() };
        let confirmed = unsafe {
            let term_ok = TerminateProcess(process_info.hProcess, 1) != 0;
            let waited = WaitForSingleObject(process_info.hProcess, 5000);
            CloseHandle(process_info.hThread);
            CloseHandle(process_info.hProcess);
            term_ok && waited == WAIT_OBJECT_0
        };
        return Err(SpawnError {
            message: if confirmed {
                format!("恢复卸载进程线程失败（错误码 {err}），已终止该进程")
            } else {
                format!(
                    "恢复卸载进程线程失败（错误码 {err}），且未能确认终止该进程，它可能仍在运行，请手动检查"
                )
            },
            elevation_required: false,
        });
    }
    unsafe { CloseHandle(process_info.hThread) };

    Ok((
        JobChild {
            process: process_info.hProcess,
            pid: process_info.dwProcessId,
        },
        job,
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WaitOutcome {
    Completed,
    TimedOut,
    Cancelled,
    /// 捕获输出超限（商店应用 PowerShell 写爆临时文件）被终止
    OutputLimitExceeded,
}

struct TreeWaitResult {
    outcome: WaitOutcome,
    exit_code: Option<i32>,
    tracked_pids: Vec<u32>,
    /// 超时/取消终止后进程树是否确认已空；Completed 时恒 true。
    /// false = 未确认终止，消息里必须如实说明，不能报「已终止」。
    termination_confirmed: bool,
    /// TerminateJobObject 本身失败时的说明。
    terminate_error: Option<String>,
}

/// 商店应用输出捕获文件上限：Remove-AppxPackage 正常输出极小，
/// 超限说明进程异常（刷屏），终止进程树防写爆磁盘。
const STORE_CAPTURE_MAX_BYTES: u64 = 1024 * 1024;
/// 后置复核轮询：卸载器退出后登记消失可能有延迟（PWA 转交
/// 浏览器、服务异步清理），给一段宽限再判未确认。
const POST_VERIFY_TIMEOUT: Duration = Duration::from_secs(10);
const POST_VERIFY_TIMEOUT_PWA: Duration = Duration::from_secs(30);
const POST_VERIFY_POLL: Duration = Duration::from_millis(500);
/// UAC 提示等待上限：ShellExecuteEx 会阻塞等用户点 UAC，
/// 超过此限（或取消/总超时先到）就放弃等待；若用户事后仍批准，
/// 后台线程会立即终止那个迟到的提权进程。
const UAC_PROMPT_TIMEOUT: Duration = Duration::from_secs(180);

/// 等待根进程 + Job 内全部子进程结束；轮询取消标志与截止时间，
/// 触发时 TerminateJobObject 终止整棵树并等宽限期收尾。
/// Job 查询失败视为非空未知：不判完成，继续等到超时/取消。
/// capture_limit 给定 (文件, 上限) 时监控捕获文件大小，超限终止。
fn wait_for_tree(
    child: &JobChild,
    job: &JobHandle,
    emitter: &mut ProgressEmitter,
    timeout: Duration,
    cancel_flag: &AtomicBool,
    capture_limit: Option<(&Path, u64)>,
) -> TreeWaitResult {
    let started = Instant::now();
    let deadline = started + timeout;
    let mut tracked: HashSet<u32> = HashSet::from([child.pid]);
    let mut exit_code: Option<i32> = None;
    let mut outcome = WaitOutcome::Completed;

    loop {
        if exit_code.is_none() {
            exit_code = child.try_exit_code();
        }
        let active = job.pids();
        tracked.extend(active.as_slice().iter().copied());

        if exit_code.is_some() && active.is_known_empty() {
            break;
        }
        if cancel_flag.load(Ordering::SeqCst) {
            outcome = WaitOutcome::Cancelled;
            break;
        }
        if let Some((path, max_bytes)) = capture_limit {
            if std::fs::metadata(path).map(|m| m.len()).unwrap_or(0) > max_bytes {
                outcome = WaitOutcome::OutputLimitExceeded;
                break;
            }
        }
        if Instant::now() >= deadline {
            outcome = WaitOutcome::TimedOut;
            break;
        }

        let active_count = match &active {
            JobPids::Known(pids) => pids
                .len()
                .max(if exit_code.is_none() { 1 } else { 0 })
                .to_string(),
            JobPids::Unknown => "未知".to_string(),
        };
        emitter.emit(
            "tracking-tree",
            &format!(
                "正在跟踪卸载进程树（活跃 {} 个，已用 {} 秒）...",
                active_count,
                started.elapsed().as_secs()
            ),
            active.to_vec(),
            false,
        );
        std::thread::sleep(POLL_INTERVAL);
    }

    let mut termination_confirmed = outcome == WaitOutcome::Completed;
    let mut terminate_error: Option<String> = None;
    if outcome != WaitOutcome::Completed {
        emitter.emit(
            match outcome {
                WaitOutcome::TimedOut => "timeout",
                WaitOutcome::OutputLimitExceeded => "output-limit",
                _ => "cancelling",
            },
            match outcome {
                WaitOutcome::TimedOut => "卸载超时，正在终止卸载进程树...",
                WaitOutcome::OutputLimitExceeded => {
                    "卸载输出异常膨胀，正在终止卸载进程树..."
                }
                _ => "已请求取消，正在终止卸载进程树...",
            },
            job.pids().to_vec(),
            true,
        );
        if !job.terminate() {
            let err = unsafe { GetLastError() };
            terminate_error = Some(format!(
                "TerminateJobObject 失败（错误码 {err}）"
            ));
            // Job 终止失败时至少尝试杀根进程，子进程靠 Job 关闭
            // 时的 KILL_ON_JOB_CLOSE 兜底
            unsafe { TerminateProcess(child.process, 1) };
        }
        // 宽限内等整棵树真正退出；查询未知同样不算确认终止。
        // 仍有残余时靠 Job 关闭时的 KILL_ON_JOB_CLOSE 收尾
        // （job 在调用方作用域结束时 Drop），但结果报未确认。
        let grace_deadline = Instant::now() + TERMINATE_GRACE;
        loop {
            if exit_code.is_none() {
                exit_code = child.try_exit_code();
            }
            let active = job.pids();
            tracked.extend(active.as_slice().iter().copied());
            if exit_code.is_some() && active.is_known_empty() {
                termination_confirmed = true;
                break;
            }
            if Instant::now() >= grace_deadline {
                termination_confirmed = false;
                break;
            }
            std::thread::sleep(POLL_INTERVAL);
        }
    }

    let mut tracked_pids: Vec<u32> = tracked.into_iter().collect();
    tracked_pids.sort_unstable();
    TreeWaitResult {
        outcome,
        exit_code,
        tracked_pids,
        termination_confirmed,
        terminate_error,
    }
}

/// 纯逻辑：UAC 提示的等待截止 = 总超时与 UAC 上限取早者。
fn uac_deadline(started: Instant, timeout: Duration) -> Instant {
    let overall = started + timeout;
    let uac = started + UAC_PROMPT_TIMEOUT;
    overall.min(uac)
}

/// 提权启动的后台线程结果。进程句柄以 usize 跨线程传递，
/// 接收方负责 CloseHandle。
enum ElevatedLaunch {
    Started(usize),
    /// ShellExecuteEx 失败/用户拒绝 UAC
    Failed,
    /// 启动成功但拿不到进程句柄，结果无法确认
    NoHandle,
    /// 等待方已放弃（超时/取消）后用户才批准：线程已尝试终止
    /// 该迟到进程，bool = 是否确认终止
    AbandonedTerminated(bool),
}

/// 提权回退：ShellExecuteEx runas。提权进程与本进程不在同一
/// 完整性级别，无法挂入本进程 Job（Assign 会失败），故无进程树
/// 跟踪；但仍轮询等待、受同一总超时/取消约束，终止时尝试
/// TerminateProcess（可能因权限失败，消息里如实说明）。
///
/// UAC deadline：ShellExecuteEx 本身会阻塞等用户点 UAC，旧逻辑
/// 在它返回前超时/取消都不生效。现在它在后台线程跑，等待方
/// 按 uac_deadline（总超时与 180 秒取早）与取消标志轮询；
/// 放弃等待后置 abandoned 标志，用户事后批准启动的进程会被
/// 后台线程立即终止，不留无人跟踪的提权卸载器。
/// 总超时从提权尝试开始计时（UAC 等待也算在内）。
/// 返回 (退出码, 结果类别, 终止是否确认)。
fn run_elevated_shell_execute(
    exe: &str,
    args: &[String],
    timeout: Duration,
    cancel_flag: &AtomicBool,
) -> Result<(Option<i32>, WaitOutcome, bool), String> {
    let started = Instant::now();
    let overall_deadline = started + timeout;
    let prompt_deadline = uac_deadline(started, timeout);

    let abandoned = Arc::new(AtomicBool::new(false));
    // rendezvous channel：Started 必须被等待方真正接收才算交接；
    // 等待方已放弃（rx 已 drop）时 send 失败，线程转而终止进程，
    // 杜绝「检查 abandoned 后、send 前」窗口里迟到启动无人跟踪
    let (tx, rx) = std::sync::mpsc::sync_channel::<ElevatedLaunch>(0);
    {
        let exe_owned = exe.to_string();
        let args_owned: Vec<String> = args.to_vec();
        let abandoned = Arc::clone(&abandoned);
        std::thread::spawn(move || {
            let verb = to_wide(OsStr::new("runas"));
            let file = to_wide(OsStr::new(&exe_owned));
            let joined = build_params(&exe_owned, &args_owned);
            let params = to_wide(OsStr::new(&joined));

            let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
            sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
            sei.fMask = SEE_MASK_NOCLOSEPROCESS;
            sei.lpVerb = verb.as_ptr();
            sei.lpFile = file.as_ptr();
            sei.lpParameters = if joined.is_empty() {
                null()
            } else {
                params.as_ptr()
            };
            sei.nShow = SW_SHOWNORMAL;

            let ok = unsafe { ShellExecuteExW(&mut sei) };
            if ok == 0 {
                let _ = tx.send(ElevatedLaunch::Failed);
                return;
            }
            if sei.hProcess.is_null() {
                let _ = tx.send(ElevatedLaunch::NoHandle);
                return;
            }
            if abandoned.load(Ordering::SeqCst) {
                // 等待方已超时/取消放弃：立即终止这个迟到的提权
                // 进程并确认其退出，绝不放行无人跟踪的卸载器
                let term_ok = unsafe { TerminateProcess(sei.hProcess, 1) } != 0;
                let wait = unsafe {
                    WaitForSingleObject(
                        sei.hProcess,
                        TERMINATE_GRACE.as_millis() as u32,
                    )
                };
                unsafe { CloseHandle(sei.hProcess) };
                let _ = tx.send(ElevatedLaunch::AbandonedTerminated(
                    term_ok && wait == WAIT_OBJECT_0,
                ));
                return;
            }
            if tx
                .send(ElevatedLaunch::Started(sei.hProcess as usize))
                .is_err()
            {
                // 等待方已放弃且不再接收：终止这个迟到的提权进程
                unsafe {
                    TerminateProcess(sei.hProcess, 1);
                    WaitForSingleObject(
                        sei.hProcess,
                        TERMINATE_GRACE.as_millis() as u32,
                    );
                    CloseHandle(sei.hProcess);
                }
            }
        });
    }

    // 等待 UAC 结果，受 prompt_deadline 与取消约束
    let process: HANDLE = loop {
        match rx.recv_timeout(POLL_INTERVAL) {
            Ok(ElevatedLaunch::Started(handle)) => break handle as HANDLE,
            Ok(ElevatedLaunch::Failed) => {
                return Err("管理员提权启动卸载程序失败或被用户取消".to_string());
            }
            Ok(ElevatedLaunch::NoHandle) => {
                // 拿不到进程句柄 = 无法确认结果，按 Unknown 处理（不报成功）
                return Ok((None, WaitOutcome::Completed, false));
            }
            Ok(ElevatedLaunch::AbandonedTerminated(confirmed)) => {
                // 不应发生（abandoned 只由本函数置位），按取消处理，
                // 终止确认状态以线程报告为准
                return Ok((None, WaitOutcome::Cancelled, confirmed));
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if cancel_flag.load(Ordering::SeqCst) {
                    abandoned.store(true, Ordering::SeqCst);
                    return Ok((None, WaitOutcome::Cancelled, false));
                }
                if Instant::now() >= prompt_deadline {
                    abandoned.store(true, Ordering::SeqCst);
                    return Ok((None, WaitOutcome::TimedOut, false));
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return Err("管理员提权启动卸载程序失败".to_string());
            }
        }
    };

    // 进程已启动：剩余总超时内轮询等待
    let mut outcome = WaitOutcome::Completed;
    let mut process_exited = false;
    loop {
        let wait = unsafe { WaitForSingleObject(process, POLL_INTERVAL.as_millis() as u32) };
        if wait == WAIT_OBJECT_0 {
            process_exited = true;
            break;
        }
        if wait == WAIT_FAILED {
            break;
        }
        debug_assert_eq!(wait, WAIT_TIMEOUT);
        if cancel_flag.load(Ordering::SeqCst) {
            outcome = WaitOutcome::Cancelled;
            break;
        }
        if Instant::now() >= overall_deadline {
            outcome = WaitOutcome::TimedOut;
            break;
        }
    }

    let mut terminated_confirmed = outcome == WaitOutcome::Completed && process_exited;
    if outcome != WaitOutcome::Completed {
        let term_ok = unsafe { TerminateProcess(process, 1) } != 0;
        let wait = unsafe {
            WaitForSingleObject(process, TERMINATE_GRACE.as_millis() as u32)
        };
        terminated_confirmed = term_ok && wait == WAIT_OBJECT_0;
        process_exited = wait == WAIT_OBJECT_0;
    }

    let mut exit_code: u32 = 0;
    let code = if process_exited
        && unsafe { GetExitCodeProcess(process, &mut exit_code) } != 0
    {
        Some(exit_code as i32)
    } else {
        None
    };
    unsafe { CloseHandle(process) };
    Ok((code, outcome, terminated_confirmed))
}

fn failure(message: String) -> UninstallResult {
    UninstallResult {
        success: false,
        exit_code: None,
        message,
        tracked_pids: Vec::new(),
        needs_elevation: false,
        used_fallback: false,
    }
}

fn outcome_failure_message(
    outcome: WaitOutcome,
    timeout: Duration,
    termination_confirmed: bool,
    terminate_error: Option<&str>,
) -> Option<String> {
    let termination_note = if termination_confirmed {
        "卸载进程树已终止"
    } else {
        "已尝试终止卸载进程树但未确认终止（进程可能仍在运行，请手动检查）"
    };
    let mut message = match outcome {
        WaitOutcome::Completed => return None,
        WaitOutcome::TimedOut => format!(
            "卸载超时（超过 {} 秒），{termination_note}，卸载可能未完成，请检查后重试或改用强制删除。",
            timeout.as_secs()
        ),
        WaitOutcome::Cancelled => {
            format!("卸载已取消，{termination_note}，卸载可能未完成。")
        }
        WaitOutcome::OutputLimitExceeded => format!(
            "卸载输出异常膨胀，已终止卸载进程树以防写爆磁盘（{termination_note}），卸载可能未完成。"
        ),
    };
    if let Some(err) = terminate_error {
        message.push_str(&format!("（{err}）"));
    }
    Some(message)
}

/// 成功退出后的后置复核：轮询登记是否消失（宽限内）。
/// PWA 卸载常转交已在运行的浏览器进程异步完成（逃逸出 Job
/// 跟踪），宽限给得更长；宽限后仍在或复核失败都返回非 Removed，
/// 调用方据此报未知/失败，绝不凭退出码 0 就报成功。
fn verify_removal_with_grace(
    app_id: &str,
    is_pwa: bool,
    emitter: &mut ProgressEmitter,
) -> scanner_apps::RemovalVerification {
    emitter.emit(
        "verifying",
        "卸载程序已退出，正在复核应用登记是否已消失...",
        Vec::new(),
        true,
    );
    let grace = if is_pwa {
        POST_VERIFY_TIMEOUT_PWA
    } else {
        POST_VERIFY_TIMEOUT
    };
    let deadline = Instant::now() + grace;
    loop {
        let verification = scanner_apps::verify_app_removed(app_id);
        if verification == scanner_apps::RemovalVerification::Removed {
            return verification;
        }
        if Instant::now() >= deadline {
            return verification;
        }
        std::thread::sleep(POST_VERIFY_POLL);
    }
}

/// 把后置复核结果并入成功判定：Removed 才保留成功；
/// StillPresent / Unknown 一律降为未确认（success=false）。
fn apply_post_verify(
    success_message: String,
    verification: scanner_apps::RemovalVerification,
    registry_label: &str,
) -> (bool, String) {
    match verification {
        scanner_apps::RemovalVerification::Removed => (
            true,
            format!("{success_message}已复核{registry_label}登记消失。"),
        ),
        scanner_apps::RemovalVerification::StillPresent => (
            false,
            format!(
                "卸载程序已退出，但{registry_label}登记仍存在，未确认卸载成功（可能已转交其它进程异步处理，或卸载未真正完成），请刷新列表确认，必要时改用强制删除。"
            ),
        ),
        scanner_apps::RemovalVerification::Unknown(detail) => (
            false,
            format!(
                "卸载程序已退出，但无法复核{registry_label}登记是否消失，结果未知，未报成功：{detail}"
            ),
        ),
    }
}

/// 商店应用卸载脚本：ErrorAction Stop + try/catch exit 1，
/// Remove-AppxPackage 失败必须以非零退出码暴露（旧脚本无
/// ErrorAction，失败打印错误后仍 exit 0，会误报成功）。
fn build_remove_appx_script(package_full_name: &str) -> String {
    format!(
        "$ErrorActionPreference = 'Stop'; try {{ Remove-AppxPackage -Package '{package_full_name}' -ErrorAction Stop; exit 0 }} catch {{ [Console]::Error.WriteLine($_.Exception.Message); exit 1 }}"
    )
}

/// 执行卸载。前端只传 app_id / mode / 可选超时秒数；目标一律
/// 后端按 id 重解析。Force 与 Portable 不执行任何命令（跳过
/// 自带卸载器进残留扫描），故不要求后端有登记——孤儿条目
/// 注册表已被删时仍可强制清理。
pub fn run_uninstall(
    app_handle: &AppHandle,
    app_id: &str,
    mode: UninstallMode,
    timeout_secs: Option<u64>,
) -> UninstallResult {
    let result = run_uninstall_inner(app_handle, app_id, mode, timeout_secs);
    // 无论成功失败，卸载尝试都可能已改变登记：失效已装/Store
    // 缓存，防后续扫描在 TTL 内拿到含已卸载应用的旧列表
    scanner_apps::invalidate_installed_caches();
    result
}

fn run_uninstall_inner(
    app_handle: &AppHandle,
    app_id: &str,
    mode: UninstallMode,
    timeout_secs: Option<u64>,
) -> UninstallResult {
    let timeout = resolve_timeout(timeout_secs);
    let id_ref = match scanner_apps::parse_app_id(app_id) {
        Ok(r) => r,
        Err(e) => return failure(e),
    };
    let mut emitter = ProgressEmitter::new(app_handle, app_id);

    if mode == UninstallMode::Force {
        emitter.emit(
            "force-skip-uninstaller",
            "已启用强制删除模式，跳过自带卸载程序，准备扫描关联残留。",
            Vec::new(),
            true,
        );
        return UninstallResult {
            success: true,
            exit_code: Some(0),
            message: "已跳过自带卸载器，请核查残留项后执行安全清理。".to_string(),
            tracked_pids: Vec::new(),
            needs_elevation: false,
            used_fallback: false,
        };
    }

    if matches!(id_ref, AppIdRef::Portable { .. }) {
        return UninstallResult {
            success: true,
            exit_code: Some(0),
            message: "绿色/手动目标无自带卸载器，已直接进入残留扫描。".to_string(),
            tracked_pids: Vec::new(),
            needs_elevation: false,
            used_fallback: false,
        };
    }

    // 单飞 + 取消登记：已有卸载在跑时拒绝并发执行
    let Some(cancel_flag) = ACTIVE_UNINSTALL.try_register(app_id) else {
        return failure("已有卸载正在进行，请等待其完成或先取消后再试。".to_string());
    };
    let _guard = ActiveGuard {
        app_id: app_id.to_string(),
        flag: Arc::clone(&cancel_flag),
    };

    // 后端按 id 重解析：卸载字符串/包名只来自注册表或 Appx 枚举
    let target = match scanner_apps::resolve_installed_app_by_id(app_id) {
        Ok(t) => t,
        Err(e) => return failure(e),
    };

    // 解析期间（商店应用查询可能数秒）已请求取消：不再启动卸载器
    if cancel_flag.load(Ordering::SeqCst) {
        let msg = "卸载已取消（卸载器尚未启动）。".to_string();
        emitter.emit("finished", &msg, Vec::new(), true);
        return failure(msg);
    }

    if target.source == AppSource::Store {
        return run_store_uninstall(&target, &mut emitter, timeout, &cancel_flag);
    }

    // Win32 卸载器
    let prefer_quiet = mode == UninstallMode::Quiet && !target.quiet_uninstall_string.is_empty();
    let raw_cmd = if prefer_quiet {
        &target.quiet_uninstall_string
    } else if !target.uninstall_string.is_empty() {
        &target.uninstall_string
    } else {
        &target.quiet_uninstall_string
    };

    let (parsed_exe, args) = match parse_uninstall_command(
        raw_cmd,
        target.is_windows_installer,
        mode == UninstallMode::Quiet,
    ) {
        Ok(pair) => pair,
        Err(e) => return failure(e),
    };
    let exe = match resolve_exe_path(&parsed_exe, &target.install_location) {
        Ok(p) => p,
        Err(e) => return failure(e),
    };
    // MSI 退出码语义（3010/1641）只认最终 exe 确为 msiexec，
    // 注册表标记位不可信
    let is_msi = exe_file_name_lower(&exe) == "msiexec.exe";
    let is_pwa = scanner_apps::is_browser_pwa(&target.publisher, raw_cmd);

    emitter.emit(
        "launching",
        &format!("正在启动卸载程序: {exe}"),
        Vec::new(),
        true,
    );

    match spawn_suspended_in_job(&exe, &args, false, None) {
        Ok((child, job)) => {
            emitter.emit(
                "running",
                "正在等待卸载程序及其子进程树完成...",
                vec![child.pid],
                true,
            );
            let result = wait_for_tree(&child, &job, &mut emitter, timeout, &cancel_flag, None);
            // 给文件句柄一点释放时间（job/child 在此后 Drop，
            // KILL_ON_JOB_CLOSE 只影响仍残留的进程）
            std::thread::sleep(Duration::from_millis(350));

            if let Some(msg) = outcome_failure_message(
                result.outcome,
                timeout,
                result.termination_confirmed,
                result.terminate_error.as_deref(),
            ) {
                emitter.emit("finished", &msg, Vec::new(), true);
                return UninstallResult {
                    success: false,
                    exit_code: result.exit_code,
                    message: msg,
                    tracked_pids: result.tracked_pids,
                    needs_elevation: false,
                    used_fallback: false,
                };
            }

            let verdict = classify_exit_code(result.exit_code, is_msi);
            let (success, msg) = match verdict {
                ExitVerdict::Success | ExitVerdict::SuccessRebootRecommended => {
                    let base = if verdict == ExitVerdict::Success {
                        "卸载程序已正常退出。".to_string()
                    } else {
                        "卸载程序已完成（建议稍后重启系统完成收尾）。".to_string()
                    };
                    // 后置复核：登记仍在/无法复核（逃逸、PWA 转交
                    // 浏览器等）不报成功
                    let verification =
                        verify_removal_with_grace(&target.id, is_pwa, &mut emitter);
                    apply_post_verify(base, verification, "注册表卸载")
                }
                ExitVerdict::Failure => (
                    false,
                    format!(
                        "卸载程序退出码异常（{}），未确认卸载成功，请继续扫描残留确认或改用强制删除。",
                        result.exit_code.unwrap_or_default()
                    ),
                ),
                ExitVerdict::Unknown => (
                    false,
                    "未能获取卸载程序退出码，未确认卸载成功，请继续扫描残留确认。".to_string(),
                ),
            };
            emitter.emit("finished", &msg, Vec::new(), true);
            UninstallResult {
                success,
                exit_code: result.exit_code,
                message: msg,
                tracked_pids: result.tracked_pids,
                needs_elevation: false,
                used_fallback: false,
            }
        }
        Err(e) if e.elevation_required => {
            emitter.emit(
                "elevating",
                "卸载程序请求管理员权限，正在等待 UAC 确认与执行...",
                Vec::new(),
                true,
            );
            match run_elevated_shell_execute(&exe, &args, timeout, &cancel_flag) {
                Ok((code, outcome, terminated_confirmed)) => {
                    if let Some(msg) =
                        outcome_failure_message(outcome, timeout, terminated_confirmed, None)
                    {
                        emitter.emit("finished", &msg, Vec::new(), true);
                        return UninstallResult {
                            success: false,
                            exit_code: code,
                            message: msg,
                            tracked_pids: Vec::new(),
                            needs_elevation: true,
                            used_fallback: true,
                        };
                    }
                    let verdict = classify_exit_code(code, is_msi);
                    let (success, msg) = match verdict {
                        ExitVerdict::Success | ExitVerdict::SuccessRebootRecommended => {
                            let base = if verdict == ExitVerdict::Success {
                                "提权卸载程序已正常完成。".to_string()
                            } else {
                                "提权卸载程序已完成（建议稍后重启系统完成收尾）。".to_string()
                            };
                            // 提权进程无法挂 Job 跟踪（逃逸面最大），
                            // 更必须后置复核登记是否消失
                            let verification =
                                verify_removal_with_grace(&target.id, is_pwa, &mut emitter);
                            apply_post_verify(base, verification, "注册表卸载")
                        }
                        ExitVerdict::Failure => (
                            false,
                            format!(
                                "提权卸载程序退出码异常（{}），未确认卸载成功。",
                                code.unwrap_or_default()
                            ),
                        ),
                        ExitVerdict::Unknown => (
                            false,
                            "已启动提权卸载程序，但未能确认其结果，未报成功，请扫描残留确认。"
                                .to_string(),
                        ),
                    };
                    emitter.emit("finished", &msg, Vec::new(), true);
                    UninstallResult {
                        success,
                        exit_code: code,
                        message: msg,
                        tracked_pids: Vec::new(),
                        needs_elevation: true,
                        used_fallback: true,
                    }
                }
                Err(err_msg) => UninstallResult {
                    success: false,
                    exit_code: None,
                    message: err_msg,
                    tracked_pids: Vec::new(),
                    needs_elevation: true,
                    used_fallback: true,
                },
            }
        }
        Err(e) => failure(format!(
            "{}，卸载器可能已损坏，建议切换为「强制删除」。",
            e.message
        )),
    }
}

fn run_store_uninstall(
    target: &crate::models::InstalledApp,
    emitter: &mut ProgressEmitter,
    timeout: Duration,
    cancel_flag: &AtomicBool,
) -> UninstallResult {
    let pkg = match validate_package_full_name(&target.package_full_name) {
        Ok(p) => p.to_string(),
        Err(e) => return failure(e),
    };
    emitter.emit(
        "running",
        &format!("正在卸载 Microsoft Store 应用: {pkg}"),
        Vec::new(),
        true,
    );

    // 包名已过字符集校验；PowerShell 用 System32 绝对路径，
    // 同样 CREATE_SUSPENDED + Job + 超时/取消
    let powershell = crate::elevation::powershell_path()
        .to_string_lossy()
        .to_string();
    let script = build_remove_appx_script(&pkg);
    let args: Vec<String> = [
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        &script,
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();

    let capture_path = std::env::temp_dir().join(format!(
        "apps-assistant-uninstall-{}.log",
        uuid::Uuid::new_v4()
    ));
    let spawn_result = spawn_suspended_in_job(&powershell, &args, true, Some(&capture_path));
    let (child, job) = match spawn_result {
        Ok(pair) => pair,
        Err(e) => {
            let _ = std::fs::remove_file(&capture_path);
            return failure(format!("启动 PowerShell 失败: {}", e.message));
        }
    };
    let result = wait_for_tree(
        &child,
        &job,
        emitter,
        timeout,
        cancel_flag,
        Some((&capture_path, STORE_CAPTURE_MAX_BYTES)),
    );
    drop(job);
    drop(child);

    // 限长读取捕获输出（文件本身已被 wait_for_tree 的上限监控
    // 约束，这里再兜底只读前 64 KiB）
    let output_text = {
        use std::io::Read;
        let mut text = String::new();
        if let Ok(file) = std::fs::File::open(&capture_path) {
            let _ = file.take(64 * 1024).read_to_string(&mut text);
        }
        text
    };
    let _ = std::fs::remove_file(&capture_path);

    if let Some(msg) = outcome_failure_message(
        result.outcome,
        timeout,
        result.termination_confirmed,
        result.terminate_error.as_deref(),
    ) {
        emitter.emit("finished", &msg, Vec::new(), true);
        return UninstallResult {
            success: false,
            exit_code: result.exit_code,
            message: msg,
            tracked_pids: result.tracked_pids,
            needs_elevation: false,
            used_fallback: false,
        };
    }

    // PowerShell 退出码 0 且后置复核 Appx 包确已消失才算成功；
    // 未知/非 0、包仍在、复核失败一律不报成功
    match classify_exit_code(result.exit_code, false) {
        ExitVerdict::Success => {
            let verification = verify_removal_with_grace(&target.id, false, emitter);
            let (success, msg) =
                apply_post_verify("商店应用已卸载。".to_string(), verification, "Appx 包");
            emitter.emit("finished", &msg, Vec::new(), true);
            UninstallResult {
                success,
                exit_code: result.exit_code,
                message: msg,
                tracked_pids: result.tracked_pids,
                needs_elevation: false,
                used_fallback: false,
            }
        }
        _ => {
            let detail: String = output_text.trim().chars().take(500).collect();
            let msg = if detail.is_empty() {
                format!(
                    "商店应用卸载失败（退出码 {:?}），可能受系统保护或需要管理员权限。",
                    result.exit_code
                )
            } else {
                detail
            };
            emitter.emit("finished", &msg, Vec::new(), true);
            UninstallResult {
                success: false,
                exit_code: result.exit_code,
                message: msg,
                tracked_pids: result.tracked_pids,
                needs_elevation: false,
                used_fallback: false,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_quoted_and_space_paths() {
        let (exe, args) =
            parse_uninstall_command(r#""C:\Program Files\Demo App\unins000.exe" /SILENT /NORESTART"#, false, false)
                .unwrap();
        assert_eq!(exe, r"C:\Program Files\Demo App\unins000.exe");
        assert_eq!(args, vec!["/SILENT", "/NORESTART"]);

        let (exe2, args2) =
            parse_uninstall_command(r"C:\My Apps\Tool\uninstall.exe /S", false, false).unwrap();
        assert_eq!(exe2, r"C:\My Apps\Tool\uninstall.exe");
        assert_eq!(args2, vec!["/S"]);
    }

    #[test]
    fn normalizes_msiexec_to_system32_absolute_path() {
        let (exe, args) =
            parse_uninstall_command("MsiExec.exe /I{12345678-1234-1234-1234-1234567890AB}", true, true)
                .unwrap();
        // 不再是裸名 msiexec.exe，而是 System32 绝对路径
        assert!(exe.to_lowercase().ends_with(r"\system32\msiexec.exe"), "exe={exe}");
        assert_eq!(args[0], "/X{12345678-1234-1234-1234-1234567890AB}");
        assert!(args.contains(&"/qn".to_string()));
        assert!(args.contains(&"/norestart".to_string()));

        // 注册表里写了应用目录下的同名 msiexec 也归一化到真 System32
        let (exe2, _) =
            parse_uninstall_command(r#""C:\Program Files\Demo\msiexec.exe" /X{ABC}"#, false, false)
                .unwrap();
        assert!(exe2.to_lowercase().ends_with(r"\system32\msiexec.exe"), "exe={exe2}");
    }

    #[test]
    fn resolve_exe_path_system_tools_and_relative_rules() {
        let no_env = |_: &str| None;
        // 系统工具：裸名与种植路径都换 System32 绝对路径
        assert_eq!(
            resolve_exe_path_with("rundll32.exe", "", Some(r"C:\Windows"), no_env).unwrap(),
            r"C:\Windows\System32\rundll32.exe"
        );
        assert_eq!(
            resolve_exe_path_with(
                r"C:\Program Files\Demo\powershell.exe",
                r"C:\Program Files\Demo",
                Some(r"C:\Windows"),
                no_env
            )
            .unwrap(),
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        );
        // 普通绝对路径原样；环境变量展开
        assert_eq!(
            resolve_exe_path_with(r"C:\Apps\Demo\unins000.exe", "", Some(r"C:\Windows"), no_env)
                .unwrap(),
            r"C:\Apps\Demo\unins000.exe"
        );
        let env = |name: &str| match name {
            "ProgramFiles" => Some(r"C:\Program Files".to_string()),
            _ => None,
        };
        assert_eq!(
            resolve_exe_path_with(r"%ProgramFiles%\Demo\uninstall.exe", "", Some(r"C:\Windows"), env)
                .unwrap(),
            r"C:\Program Files\Demo\uninstall.exe"
        );
        // 裸名/相对路径只能拼 install_location
        assert_eq!(
            resolve_exe_path_with("unins000.exe", r"C:\Apps\Demo", Some(r"C:\Windows"), no_env)
                .unwrap(),
            r"C:\Apps\Demo\unins000.exe"
        );
        assert!(resolve_exe_path_with("unins000.exe", "", Some(r"C:\Windows"), no_env).is_err());
        assert!(resolve_exe_path_with(
            r"..\evil.exe",
            r"C:\Apps\Demo",
            Some(r"C:\Windows"),
            no_env
        )
        .is_err());
    }

    #[test]
    fn timeout_resolution_defaults_and_clamps() {
        assert_eq!(resolve_timeout(None), Duration::from_secs(1800));
        assert_eq!(resolve_timeout(Some(0)), Duration::from_secs(1800));
        assert_eq!(resolve_timeout(Some(60)), Duration::from_secs(60));
        assert_eq!(resolve_timeout(Some(1)), Duration::from_secs(10));
        assert_eq!(resolve_timeout(Some(999_999)), Duration::from_secs(7200));
    }

    #[test]
    fn unknown_exit_codes_are_not_success() {
        assert_eq!(classify_exit_code(Some(0), false), ExitVerdict::Success);
        assert_eq!(classify_exit_code(Some(0), true), ExitVerdict::Success);
        assert_eq!(
            classify_exit_code(Some(3010), true),
            ExitVerdict::SuccessRebootRecommended
        );
        assert_eq!(
            classify_exit_code(Some(1641), true),
            ExitVerdict::SuccessRebootRecommended
        );
        // 非 MSI 的 3010 不是已知成功码
        assert_eq!(classify_exit_code(Some(3010), false), ExitVerdict::Failure);
        assert_eq!(classify_exit_code(Some(1), false), ExitVerdict::Failure);
        assert_eq!(classify_exit_code(Some(1603), true), ExitVerdict::Failure);
        assert_eq!(classify_exit_code(Some(-1), false), ExitVerdict::Failure);
        // 缺失退出码（旧逻辑报成功）现在是 Unknown
        assert_eq!(classify_exit_code(None, false), ExitVerdict::Unknown);
        assert_eq!(classify_exit_code(None, true), ExitVerdict::Unknown);
    }

    #[test]
    fn progress_throttle_limits_same_phase() {
        let mut t = ProgressThrottle::new(Duration::from_millis(1000));
        let ms = Duration::from_millis;
        assert!(t.should_emit(ms(0), "tracking-tree", false));
        assert!(!t.should_emit(ms(400), "tracking-tree", false));
        assert!(!t.should_emit(ms(999), "tracking-tree", false));
        assert!(t.should_emit(ms(1000), "tracking-tree", false));
        // 阶段变化立即发
        assert!(t.should_emit(ms(1100), "timeout", false));
        assert!(!t.should_emit(ms(1200), "timeout", false));
        // force（终态）立即发
        assert!(t.should_emit(ms(1250), "finished", true));
    }

    #[test]
    fn cancel_registry_single_flight_and_targeted_cancel() {
        let reg = CancelRegistry::new();
        let flag = reg.try_register("win32:HKLM:64:App").unwrap();
        assert!(!flag.load(Ordering::SeqCst));
        // 并发登记被拒
        assert!(reg.try_register("win32:HKLM:64:Other").is_none());
        // 取消错 id 不生效
        assert!(!reg.request_cancel("win32:HKLM:64:Other"));
        assert!(!flag.load(Ordering::SeqCst));
        // 取消对 id 置标志
        assert!(reg.request_cancel("win32:HKLM:64:App"));
        assert!(flag.load(Ordering::SeqCst));
        // 注销后可再登记，且旧标志不影响新一轮
        reg.finish("win32:HKLM:64:App", &flag);
        let flag2 = reg.try_register("win32:HKLM:64:App").unwrap();
        assert!(!flag2.load(Ordering::SeqCst));
        // 旧轮 finish 不误清新登记
        reg.finish("win32:HKLM:64:App", &flag);
        assert!(reg.request_cancel("win32:HKLM:64:App"));
        assert!(flag2.load(Ordering::SeqCst));
    }

    #[test]
    fn command_line_quoting() {
        assert_eq!(quote_arg(r"C:\Apps\unins000.exe"), r"C:\Apps\unins000.exe");
        assert_eq!(
            quote_arg(r"C:\Program Files\Demo\unins000.exe"),
            r#""C:\Program Files\Demo\unins000.exe""#
        );
        assert_eq!(quote_arg(""), r#""""#);
        assert_eq!(quote_arg(r#"a"b"#), r#""a\"b""#);
        // 结尾反斜杠翻倍，避免吃掉闭合引号
        assert_eq!(quote_arg(r"C:\My Apps\"), r#""C:\My Apps\\""#);
        assert_eq!(
            build_command_line(
                r"C:\Windows\System32\msiexec.exe",
                &["/X{ABC}".to_string(), "/qn".to_string()]
            ),
            r"C:\Windows\System32\msiexec.exe /X{ABC} /qn"
        );
    }
    #[test]
    fn msi_normalization_only_when_exe_is_msiexec() {
        // 标了 WindowsInstaller 但卸载命令是自有 setup.exe：
        // 绝不换成 msiexec、不改 /I、不加 /qn
        let (exe, args) = parse_uninstall_command(
            r#""C:\Program Files\Demo\setup.exe" /I{ABC} /S"#,
            true,
            true,
        )
        .unwrap();
        assert_eq!(exe, r"C:\Program Files\Demo\setup.exe");
        assert_eq!(args, vec!["/I{ABC}", "/S"]);

        // 参数里提到 msiexec 也不算 MSI
        let (exe2, _) = parse_uninstall_command(
            r#""C:\Apps\Demo\setup.exe" --note=msiexec.exe"#,
            true,
            false,
        )
        .unwrap();
        assert_eq!(exe2, r"C:\Apps\Demo\setup.exe");

        // exe 确为 msiexec（无标记）才归一化
        let (exe3, args3) =
            parse_uninstall_command(r"C:\Windows\System32\msiexec.exe /i {ABC}", false, false)
                .unwrap();
        assert!(exe3.to_lowercase().ends_with(r"\system32\msiexec.exe"));
        assert_eq!(args3, vec!["/X", "{ABC}"]);
    }

    #[test]
    fn parses_unquoted_program_files_and_exe_in_dir_name() {
        // 未引用 Program Files 路径
        let (exe, args) = parse_uninstall_command(
            r"C:\Program Files (x86)\Demo App\unins000.exe /SILENT",
            false,
            false,
        )
        .unwrap();
        assert_eq!(exe, r"C:\Program Files (x86)\Demo App\unins000.exe");
        assert_eq!(args, vec!["/SILENT"]);

        // 目录名带 .exe：第一个 .exe 后跟反斜杠，不是 exe 结尾
        let (exe2, args2) = parse_uninstall_command(
            r"C:\Program Files\Demo.exe\uninstall.exe /S",
            false,
            false,
        )
        .unwrap();
        assert_eq!(exe2, r"C:\Program Files\Demo.exe\uninstall.exe");
        assert_eq!(args2, vec!["/S"]);
    }

    #[test]
    fn parses_bat_cmd_and_msi_uninstallers() {
        // .bat 经 System32 cmd.exe /C 执行，含空格路径保持单个参数
        let (exe, args) = parse_uninstall_command(
            r"C:\Program Files\Demo\uninstall.bat /quiet",
            false,
            false,
        )
        .unwrap();
        assert!(exe.to_lowercase().ends_with(r"\system32\cmd.exe"), "exe={exe}");
        assert_eq!(
            args,
            vec!["/C", r"C:\Program Files\Demo\uninstall.bat", "/quiet"]
        );
        // cmd /C 命令行外层引号引用
        assert_eq!(
            build_command_line(&exe, &args),
            format!(
                r#"{} /S /C ""C:\Program Files\Demo\uninstall.bat" /quiet""#,
                exe
            )
        );

        let (exe2, args2) =
            parse_uninstall_command(r#""C:\Apps\Demo\remove.cmd" /S"#, false, false).unwrap();
        assert!(exe2.to_lowercase().ends_with(r"\system32\cmd.exe"));
        assert_eq!(args2, vec!["/C", r"C:\Apps\Demo\remove.cmd", "/S"]);

        // .msi 文件转 msiexec /X：已自带 /quiet 时不重复追加 /qn；无静默参数时补齐 /qn /norestart
        let (exe3, args3) = parse_uninstall_command(
            r"C:\Program Files\Demo\setup.msi /quiet",
            false,
            true,
        )
        .unwrap();
        assert!(exe3.to_lowercase().ends_with(r"\system32\msiexec.exe"));
        assert_eq!(
            args3,
            vec!["/X", r"C:\Program Files\Demo\setup.msi", "/quiet", "/norestart"]
        );

        let (exe4, args4) = parse_uninstall_command(
            r"C:\Program Files\Demo\setup.msi",
            false,
            true,
        )
        .unwrap();
        assert!(exe4.to_lowercase().ends_with(r"\system32\msiexec.exe"));
        assert_eq!(
            args4,
            vec!["/X", r"C:\Program Files\Demo\setup.msi", "/qn", "/norestart"]
        );
    }

    #[test]
    fn expands_env_vars_in_exe_and_args() {
        let env = |name: &str| match name {
            "ProgramFiles" => Some(r"C:\Program Files".to_string()),
            "SystemRoot" => Some(r"C:\Windows".to_string()),
            _ => None,
        };
        // exe 与参数（NSIS /D）都展开
        let (exe, args) = parse_uninstall_command_with_env(
            r"%ProgramFiles%\Demo\unins000.exe /S /D=%ProgramFiles%\Demo",
            false,
            false,
            &env,
        )
        .unwrap();
        assert_eq!(exe, r"C:\Program Files\Demo\unins000.exe");
        assert_eq!(args, vec!["/S", r"/D=C:\Program Files\Demo"]);

        // %SystemRoot% 下的 msiexec 仍识别为 MSI 并归一化
        let (exe2, args2) = parse_uninstall_command_with_env(
            r"%SystemRoot%\System32\msiexec.exe /I{ABC}",
            false,
            false,
            &env,
        )
        .unwrap();
        assert!(exe2.to_lowercase().ends_with(r"\system32\msiexec.exe"));
        assert_eq!(args2, vec!["/X{ABC}"]);

        // 未知变量保留在 exe 里，随后 resolve 明确拒绝
        let (exe3, _) = parse_uninstall_command_with_env(
            r"%NoSuchVar%\Demo\uninstall.exe /S",
            false,
            false,
            &env,
        )
        .unwrap();
        assert!(contains_unexpanded_env_var(&exe3));
        assert!(resolve_exe_path_with(&exe3, r"C:\Apps\Demo", Some(r"C:\Windows"), env).is_err());
    }

    #[test]
    fn split_args_preserves_empty_and_nsis_d() {
        // 空参数保留，不错位
        assert_eq!(split_args(r#""" /S"#), vec!["", "/S"]);
        assert_eq!(split_args(r#"/S "" /Q"#), vec!["/S", "", "/Q"]);
        assert_eq!(split_args(r#""""#), vec![""]);
        // NSIS /D= 值含空格且不加引号：整段是一个参数
        assert_eq!(
            split_args(r"/S /D=C:\Program Files\Demo App"),
            vec!["/S", r"/D=C:\Program Files\Demo App"]
        );
        assert_eq!(
            split_args(r#"/D="C:\Program Files\Demo""#),
            vec![r"/D=C:\Program Files\Demo"]
        );
        // 普通参数不受 /D 逻辑影响；引号内 /D= 不触发
        assert_eq!(split_args(r"/SILENT /NORESTART"), vec!["/SILENT", "/NORESTART"]);
        assert_eq!(
            split_args(r#"--opt=" /D=x" /S"#),
            vec!["--opt= /D=x", "/S"]
        );
    }

    #[test]
    fn resolve_exe_path_preserves_syswow64() {
        let no_env = |_: &str| None;
        // 真 SysWOW64 32 位工具保留，不换 64 位 System32
        assert_eq!(
            resolve_exe_path_with(
                r"C:\Windows\SysWOW64\rundll32.exe",
                "",
                Some(r"C:\Windows"),
                no_env
            )
            .unwrap(),
            r"C:\Windows\SysWOW64\rundll32.exe"
        );
        assert_eq!(
            resolve_exe_path_with(
                r"C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe",
                "",
                Some(r"C:\Windows"),
                no_env
            )
            .unwrap(),
            r"C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe"
        );
        // 伪造 SysWOW64（不在 Windows 目录下）仍换真 System32
        assert_eq!(
            resolve_exe_path_with(
                r"C:\Program Files\Demo\SysWOW64\rundll32.exe",
                r"C:\Program Files\Demo",
                Some(r"C:\Windows"),
                no_env
            )
            .unwrap(),
            r"C:\Windows\System32\rundll32.exe"
        );
    }

    #[test]
    fn parse_preserves_syswow64_msiexec() {
        let root = crate::elevation::windows_directory();
        let raw = format!(
            r"{}\SysWOW64\msiexec.exe /I{{ABC}}",
            root.to_string_lossy()
        );
        let (exe, args) = parse_uninstall_command(&raw, false, false).unwrap();
        assert!(
            exe.to_lowercase().ends_with(r"\syswow64\msiexec.exe"),
            "exe={exe}"
        );
        assert_eq!(args, vec!["/X{ABC}"]);
    }

    #[test]
    fn job_query_capacity_expands_with_limit() {
        assert_eq!(next_job_capacity(64, 10), Some(64));
        assert_eq!(next_job_capacity(64, 100), Some(128));
        assert_eq!(next_job_capacity(64, 500), Some(500));
        assert_eq!(next_job_capacity(4096, JOB_PIDS_MAX + 1), None);
        // 查询失败 = 非空未知，等待循环不会误判进程树结束
        assert!(!JobPids::Unknown.is_known_empty());
        assert!(JobPids::Known(Vec::new()).is_known_empty());
        assert!(!JobPids::Known(vec![123]).is_known_empty());
    }

    #[test]
    fn post_verify_still_present_or_unknown_is_not_success() {
        let (ok, msg) = apply_post_verify(
            "卸载程序已正常退出。".to_string(),
            scanner_apps::RemovalVerification::Removed,
            "注册表卸载",
        );
        assert!(ok);
        assert!(msg.contains("已复核"));

        // 逃逸/PWA：登记仍在 -> 未确认，不报成功
        let (ok2, msg2) = apply_post_verify(
            "卸载程序已正常退出。".to_string(),
            scanner_apps::RemovalVerification::StillPresent,
            "注册表卸载",
        );
        assert!(!ok2);
        assert!(msg2.contains("未确认卸载成功"));

        // 无法复核 -> 未知，不报成功
        let (ok3, msg3) = apply_post_verify(
            "商店应用已卸载。".to_string(),
            scanner_apps::RemovalVerification::Unknown("查询失败".to_string()),
            "Appx 包",
        );
        assert!(!ok3);
        assert!(msg3.contains("结果未知"));
    }

    #[test]
    fn remove_appx_script_uses_error_action_stop() {
        let script = build_remove_appx_script("Microsoft.Demo_1.0_x64__abc");
        assert!(script.contains("$ErrorActionPreference = 'Stop'"), "{script}");
        assert!(script.contains("-ErrorAction Stop"), "{script}");
        assert!(script.contains("exit 1"), "{script}");
    }

    #[test]
    fn outcome_message_distinguishes_unconfirmed_termination() {
        let confirmed =
            outcome_failure_message(WaitOutcome::TimedOut, Duration::from_secs(60), true, None)
                .unwrap();
        assert!(confirmed.contains("已终止"));
        assert!(!confirmed.contains("未确认终止"));

        let unconfirmed = outcome_failure_message(
            WaitOutcome::Cancelled,
            Duration::from_secs(60),
            false,
            Some("TerminateJobObject 失败（错误码 5）"),
        )
        .unwrap();
        assert!(unconfirmed.contains("未确认终止"));
        assert!(unconfirmed.contains("TerminateJobObject 失败"));

        assert!(
            outcome_failure_message(WaitOutcome::Completed, Duration::from_secs(60), true, None)
                .is_none()
        );
    }

    #[test]
    fn uac_deadline_is_earlier_of_timeout_and_prompt_cap() {
        let started = Instant::now();
        // 总超时短于 UAC 上限：以总超时为准
        assert_eq!(
            uac_deadline(started, Duration::from_secs(60)),
            started + Duration::from_secs(60)
        );
        // 总超时很长：UAC 等待封顶 180 秒，不无限等用户点确认
        assert_eq!(
            uac_deadline(started, Duration::from_secs(1800)),
            started + UAC_PROMPT_TIMEOUT
        );
    }
}
