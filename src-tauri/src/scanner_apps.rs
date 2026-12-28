use crate::knowledge::classify_app;
use crate::models::{AppArch, AppSource, InstalledApp};
use crate::safety::is_protected_path;
use serde::Deserialize;
use std::collections::HashSet;
use std::io::Read;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use uuid::Uuid;
use walkdir::WalkDir;
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY};
use winreg::RegKey;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Store 应用 PowerShell 枚举的超时上限。Get-AppxPackage 首次运行偏慢，
/// 给足 60s；超过则杀掉子进程并报错，不再无限挂起扫描线程。
const STORE_SCAN_TIMEOUT: Duration = Duration::from_secs(60);
/// Store 枚举结果缓存时长：短时间内重复扫描（如刷新列表后立刻扫残留）
/// 直接复用，不再重复拉起 PowerShell。失败结果不缓存，下次可重试。
const STORE_CACHE_TTL: Duration = Duration::from_secs(60);
/// 已装应用列表缓存时长（供残留扫描复用，见 scan_all_installed_apps_cached）。
const INSTALLED_CACHE_TTL: Duration = Duration::from_secs(60);
/// PowerShell 管道捕获上限：stdout 是 Store 应用 JSON，8 MiB 足够
/// 数千个包；超限说明输出异常，报错而不是无限吃内存。stderr 只留
/// 诊断摘要，64 KiB 足够。超限后继续排空管道（防子进程堵在写端），
/// 但不再累积。
const POWERSHELL_STDOUT_CAP: usize = 8 * 1024 * 1024;
const POWERSHELL_STDERR_CAP: usize = 64 * 1024;
/// PowerShell 退出后等管道排空的上限：孙进程若继承并攥着管道不放，
/// 不能让 join 无限挂住扫描线程。
const POWERSHELL_PIPE_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
/// 超时杀树后等 PowerShell 本体退出的上限。
const POWERSHELL_KILL_WAIT: Duration = Duration::from_secs(2);

fn lock_unpoisoned<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn read_str(key: &RegKey, name: &str) -> String {
    key.get_value::<String, _>(name)
        .map(|s| s.trim().trim_end_matches('\0').to_string())
        .unwrap_or_default()
}

fn read_u32(key: &RegKey, name: &str) -> u32 {
    key.get_value::<u32, _>(name).unwrap_or(0)
}

/// Chromium 系浏览器安装 PWA 时写进注册表的 publisher 精确值
/// （小写）。注意只认这三个带反斜杠的精确值：旧逻辑用 winutil 的
/// 宽名单（含 "opera"/"vivaldi"/"chromium" 且允许带后缀），
/// Opera/Vivaldi/Chromium 浏览器本体的 publisher 一旦精确命中就被
/// 误判成 PWA、安装目录被清空。浏览器本体的 publisher 是厂商名
/// （Google LLC / Microsoft Corporation / Vivaldi Technologies 等），
/// 与 PWA 条目的 `厂商\\浏览器` 写法不同，必须精确区分。
const PWA_PUBLISHERS_EXACT: &[&str] = &[
    r"google\chrome",
    r"microsoft\edge",
    r"bravesoftware\brave-browser",
];

/// 浏览器本体/proxy 的 exe 文件名（小写）：PWA 卸载命令指向共享
/// 浏览器二进制，而不是应用自己的卸载器。
const BROWSER_HOST_EXES: &[&str] = &[
    "chrome.exe",
    "chrome_proxy.exe",
    "msedge.exe",
    "msedge_proxy.exe",
    "brave.exe",
    "firefox.exe",
    "opera.exe",
    "vivaldi.exe",
    "arc.exe",
];

/// 从卸载字符串里提取 exe 文件名（小写）。处理引号路径与未引用
/// 的含空格路径（取第一个后跟空白/结尾的 `.exe`）；提取不到
/// 返回空串。供 PWA / MSI 判定共用，避免 `contains("msiexec")`
/// 这类把参数里出现的词误认成宿主程序。
pub fn uninstall_exe_file_name(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let exe_part: &str = if let Some(rest) = trimmed.strip_prefix('"') {
        match rest.find('"') {
            Some(end) => &rest[..end],
            None => rest,
        }
    } else {
        let lower = trimmed.to_lowercase();
        let mut found: Option<usize> = None;
        let mut search_from = 0usize;
        while let Some(rel) = lower[search_from..].find(".exe") {
            let pos = search_from + rel;
            let after = pos + 4;
            // .exe 必须位于路径结尾或后跟空白/引号，目录名里的
            // `Demo.exe\uninstall.exe` 第一个 .exe 后跟反斜杠，不算。
            if after >= trimmed.len()
                || matches!(trimmed.as_bytes()[after], b' ' | b'\t' | b'"')
            {
                found = Some(after);
                break;
            }
            search_from = pos + 4;
        }
        match found {
            Some(end) => &trimmed[..end],
            None => trimmed.split([' ', '\t']).next().unwrap_or(trimmed),
        }
    };
    exe_part
        .trim()
        .trim_matches('"')
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or("")
        .trim()
        .to_lowercase()
}

/// Detect browser-installed web apps (PWA) whose uninstall command
/// targets a shared browser binary.
/// 判定（精确化后）：
/// - 命令含 PWA 标记（--uninstall-app-id / --app-id= / *_proxy.exe）
///   => PWA（与 publisher 无关）；
/// - 或 publisher 精确等于已知 PWA publisher 且卸载 exe 确为
///   浏览器本体/proxy => PWA；
/// - publisher 仅宽泛命中（Opera/Vivaldi/Chromium 等）或卸载 exe
///   是 setup.exe 等自有卸载器 => 不是 PWA（浏览器本体不误判）。
pub fn is_browser_pwa(publisher: &str, uninstall_string: &str) -> bool {
    let u = uninstall_string.trim().to_lowercase();
    let cmd_match = u.contains("--uninstall-app-id")
        || u.contains("--app-id=")
        || u.contains("chrome_proxy.exe")
        || u.contains("msedge_proxy.exe");
    if cmd_match {
        return true;
    }
    let publisher_norm = publisher.trim().to_lowercase();
    if !PWA_PUBLISHERS_EXACT.contains(&publisher_norm.as_str()) {
        return false;
    }
    BROWSER_HOST_EXES.contains(&uninstall_exe_file_name(uninstall_string).as_str())
}

fn is_shared_host_exe(exe_path: &Path) -> bool {
    let Some(file_name) = exe_path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    matches!(
        file_name.to_lowercase().as_str(),
        "msiexec.exe"
            | "msiexec"
            | "rundll32.exe"
            | "rundll32"
            | "cmd.exe"
            | "chrome.exe"
            | "chrome_proxy.exe"
            | "msedge.exe"
            | "msedge_proxy.exe"
            | "firefox.exe"
            | "brave.exe"
            | "opera.exe"
            | "vivaldi.exe"
            | "arc.exe"
            | "powershell.exe"
            | "pwsh.exe"
            | "wscript.exe"
            | "cscript.exe"
            | "javaw.exe"
            | "java.exe"
            | "python.exe"
            | "pythonw.exe"
            | "node.exe"
            | "dotnet.exe"
            | "steam.exe"
            | "explorer.exe"
            | "control.exe"
    )
}

/// Extract an executable path from DisplayIcon or UninstallString (handling quotes & icons like ",0").
pub fn extract_exe_parent_dir(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let raw_low = trimmed.to_lowercase();
    if raw_low.contains("--uninstall-app-id") || raw_low.contains("--app-id=") {
        return None;
    }
    let path_str = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next().unwrap_or("").trim().to_string()
    } else {
        // Strip trailing icon index ",0" or arguments after ".exe"
        let no_icon = trimmed.split(',').next().unwrap_or(trimmed).trim();
        let lower = no_icon.to_lowercase();
        if let Some(idx) = lower.find(".exe") {
            no_icon[..idx + 4].trim().to_string()
        } else {
            return None;
        }
    };

    let p = PathBuf::from(&path_str);
    if is_shared_host_exe(&p) {
        return None;
    }
    let parent = p.parent()?;
    if parent.as_os_str().is_empty() || is_protected_path(parent) {
        return None;
    }
    if parent.exists() {
        Some(parent.to_path_buf())
    } else {
        None
    }
}

pub fn format_install_date(raw: &str) -> String {
    let s = raw.trim();
    if s.len() == 8 && s.chars().all(|c| c.is_ascii_digit()) {
        format!("{}-{}-{}", &s[0..4], &s[4..6], &s[6..8])
    } else {
        s.to_string()
    }
}

fn scan_win32_hive(
    hive_label: &str,
    hkey_root: winreg::HKEY,
    subkey_base: &str,
    flags: u32,
    view_label: &str,
    default_arch: AppArch,
    include_system_components: bool,
    out: &mut Vec<InstalledApp>,
) {
    let root = RegKey::predef(hkey_root);
    let Ok(uninstall_key) = root.open_subkey_with_flags(subkey_base, flags) else {
        return;
    };

    for sub_name in uninstall_key.enum_keys().filter_map(|k| k.ok()) {
        let Ok(entry) = uninstall_key.open_subkey_with_flags(&sub_name, flags) else {
            continue;
        };
        if let Some(app) = read_win32_entry(
            hive_label,
            &entry,
            &sub_name,
            subkey_base,
            view_label,
            default_arch.clone(),
            include_system_components,
        ) {
            out.push(app);
        }
    }
}

/// 读取单个 Uninstall 注册表条目。扫描与「按 id 重解析卸载目标」
/// 共用同一份读取逻辑，保证重解析拿到的卸载字符串与扫描时口径一致；
/// 重解析时传 include_system_components=true，避免列表里能看到、
/// 卸载时却因过滤条件找不到。补丁条目（ParentKeyName）两种场景都跳过。
fn read_win32_entry(
    hive_label: &str,
    entry: &RegKey,
    sub_name: &str,
    subkey_base: &str,
    view_label: &str,
    default_arch: AppArch,
    include_system_components: bool,
) -> Option<InstalledApp> {
    let display_name = read_str(entry, "DisplayName");
    if display_name.is_empty() {
        return None;
    }

    // Skip update patches that belong to a parent product
    let parent_key = read_str(entry, "ParentKeyName");
    if !parent_key.is_empty() {
        return None;
    }

    let is_system_component = read_u32(entry, "SystemComponent") == 1;
    if is_system_component && !include_system_components {
        return None;
    }

    let uninstall_string = read_str(entry, "UninstallString");
    let quiet_uninstall_string = read_str(entry, "QuietUninstallString");
    if uninstall_string.is_empty() && quiet_uninstall_string.is_empty() && !include_system_components {
        return None;
    }

    let publisher = read_str(entry, "Publisher");
    let display_icon = read_str(entry, "DisplayIcon");
    let pwa = is_browser_pwa(&publisher, &uninstall_string)
        || is_browser_pwa(&publisher, &quiet_uninstall_string);
    let mut install_location = read_str(entry, "InstallLocation")
        .trim_matches('"')
        .trim()
        .to_string();

    if pwa {
        let loc_low = install_location.to_lowercase();
        if loc_low.contains(r"\google\chrome\application")
            || loc_low.contains(r"\microsoft\edge\application")
            || loc_low.contains(r"\brave-browser\application")
        {
            install_location.clear();
        }
    } else if install_location.is_empty() || !Path::new(&install_location).exists() {
        if let Some(inferred) = extract_exe_parent_dir(&display_icon)
            .or_else(|| extract_exe_parent_dir(&uninstall_string))
        {
            install_location = inferred.to_string_lossy().to_string();
        }
    }

    let version = read_str(entry, "DisplayVersion");
    let install_date = format_install_date(&read_str(entry, "InstallDate"));
    let estimated_size_kb = read_u32(entry, "EstimatedSize") as u64;
    // MSI 判定只认卸载 exe 确为 msiexec：WindowsInstaller=1 但卸载
    // 命令是自有 setup.exe 的条目（或参数里提到 msiexec 的条目）
    // 不能当 MSI 处理，否则执行器会把 exe 换成 msiexec 跑错命令。
    let is_windows_installer = uninstall_exe_file_name(&uninstall_string) == "msiexec.exe"
        || uninstall_exe_file_name(&uninstall_string) == "msiexec"
        || uninstall_exe_file_name(&quiet_uninstall_string) == "msiexec.exe"
        || uninstall_exe_file_name(&quiet_uninstall_string) == "msiexec";
    let url_info_about = read_str(entry, "URLInfoAbout");
    let full_subkey = format!(r"{subkey_base}\{sub_name}");
    let full_path = format!(r"{hive_label}\{full_subkey}");

    let id = format!(
        "win32:{hive_label}:{view_label}:{}",
        encode_app_id_subkey(sub_name)
    );
    let cls = classify_app(&display_name, &publisher, "", is_system_component);

    Some(InstalledApp {
        id,
        name: display_name,
        version,
        publisher,
        install_location,
        install_date,
        estimated_size_bytes: estimated_size_kb.saturating_mul(1024),
        uninstall_string,
        quiet_uninstall_string,
        display_icon,
        source: AppSource::Win32,
        arch: default_arch.clone(),
        is_system_component,
        is_windows_installer,
        registry_hive: hive_label.to_string(),
        registry_subkey: full_subkey,
        registry_view: view_label.to_string(),
        registry_full_path: full_path,
        package_full_name: String::new(),
        package_family_name: String::new(),
        url_info_about,
        category: cls.category,
        summary: cls.summary,
        keep_recommended: cls.keep_recommended,
    })
}

#[derive(Debug, Deserialize)]
struct PsAppxItem {
    #[serde(rename = "Name")]
    name: Option<String>,
    #[serde(rename = "PackageFullName")]
    package_full_name: Option<String>,
    #[serde(rename = "PackageFamilyName")]
    package_family_name: Option<String>,
    #[serde(rename = "Publisher")]
    publisher: Option<String>,
    #[serde(rename = "Version")]
    version: Option<String>,
    #[serde(rename = "InstallLocation")]
    install_location: Option<String>,
    #[serde(rename = "Architecture")]
    architecture: Option<String>,
    #[serde(rename = "NonRemovable")]
    non_removable: Option<bool>,
}

fn parse_publisher_cn(raw: &str) -> String {
    for part in raw.split(',') {
        let p = part.trim();
        if let Some(val) = p.strip_prefix("CN=") {
            return val.trim_matches('"').trim().to_string();
        }
    }
    raw.trim().to_string()
}

/// 管道捕获结果：字节（已按上限截断）+ 是否超限。
#[derive(Debug)]
struct PipeCapture {
    bytes: Vec<u8>,
    truncated: bool,
}

/// 限长读取管道：最多保留 cap 字节，超限后继续排空丢弃（防子进程
/// 堵在写端），内存占用恒有界。
fn read_capped<R: Read>(mut pipe: R, cap: usize) -> PipeCapture {
    let mut bytes = Vec::new();
    let mut truncated = false;
    let mut chunk = [0u8; 8192];
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if bytes.len() < cap {
                    let keep = (cap - bytes.len()).min(n);
                    bytes.extend_from_slice(&chunk[..keep]);
                    if keep < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(_) => break,
        }
    }
    PipeCapture { bytes, truncated }
}

fn spawn_pipe_reader<R: Read + Send + 'static>(
    pipe: R,
    cap: usize,
) -> mpsc::Receiver<PipeCapture> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(read_capped(pipe, cap));
    });
    rx
}

/// 限时收取管道结果：超时返回 None，读线程就此脱离（它攥着的管道
/// 随孙进程退出自然关闭），绝不 join 无限等待。
fn recv_pipe(rx: &mpsc::Receiver<PipeCapture>, timeout: Duration) -> Option<PipeCapture> {
    rx.recv_timeout(timeout).ok()
}

/// 杀掉 PowerShell 进程树：System32 taskkill /T /F（绝对路径），
/// 失败再退回只杀本体。只杀本体不够——PowerShell 拉起的孙进程
/// 可能继续攥着管道/占用包管理器。
fn kill_process_tree(child: &mut std::process::Child) {
    let pid = child.id();
    if let Some(taskkill) = crate::elevation::system_tool_path("taskkill.exe") {
        if let Ok(mut killer) = Command::new(&taskkill)
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            let deadline = Instant::now() + POWERSHELL_KILL_WAIT;
            loop {
                match killer.try_wait() {
                    Ok(Some(_)) => break,
                    Ok(None) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(25));
                    }
                    _ => {
                        let _ = killer.kill();
                        let _ = killer.wait();
                        break;
                    }
                }
            }
        }
    }
    let _ = child.kill();
}

/// 限时等待子进程退出；超时返回 None（不无限 wait）。
fn wait_child_bounded(
    child: &mut std::process::Child,
    timeout: Duration,
) -> Option<std::process::ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => return None,
        }
    }
}

/// 带超时运行 PowerShell 脚本：stdout/stderr 各用一个限长读线程
/// 排空管道防死锁与内存膨胀；超时杀整棵进程树并限时收尾，
/// 管道收取同样限时。成功/失败都原样带回退出状态与输出，
/// 由调用方判读；stdout 超限直接报错（截断的 JSON 不能当结果用）。
fn run_powershell_with_timeout(script: &str, timeout: Duration) -> Result<Output, String> {
    run_powershell_with_limits(
        script,
        timeout,
        POWERSHELL_STDOUT_CAP,
        POWERSHELL_STDERR_CAP,
    )
}

fn run_powershell_with_limits(
    script: &str,
    timeout: Duration,
    stdout_cap: usize,
    stderr_cap: usize,
) -> Result<Output, String> {
    // 绝对路径启动，避免 PATH/当前目录里的同名 powershell.exe 被优先执行
    let mut child = Command::new(crate::elevation::powershell_path())
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("启动 PowerShell 枚举 Store 应用失败: {e}"))?;

    let stdout_pipe = child.stdout.take().expect("stdout piped");
    let stderr_pipe = child.stderr.take().expect("stderr piped");
    let stdout_rx = spawn_pipe_reader(stdout_pipe, stdout_cap);
    let stderr_rx = spawn_pipe_reader(stderr_pipe, stderr_cap);

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    kill_process_tree(&mut child);
                    let _ = wait_child_bounded(&mut child, POWERSHELL_KILL_WAIT);
                    // 限时收取残余输出后即返回，不等攥管道的孙进程
                    let _ = recv_pipe(&stdout_rx, Duration::from_millis(200));
                    let _ = recv_pipe(&stderr_rx, Duration::from_millis(200));
                    return Err(format!(
                        "Store 应用枚举超时（超过 {} 秒），已终止 PowerShell 进程树",
                        timeout.as_secs()
                    ));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                kill_process_tree(&mut child);
                let _ = wait_child_bounded(&mut child, POWERSHELL_KILL_WAIT);
                return Err(format!("等待 PowerShell 枚举 Store 应用失败: {e}"));
            }
        }
    };

    let stdout = recv_pipe(&stdout_rx, POWERSHELL_PIPE_DRAIN_TIMEOUT).ok_or_else(|| {
        "PowerShell 已退出但输出管道未在限时内关闭（可能有孙进程攥着管道），枚举结果未知"
            .to_string()
    })?;
    if stdout.truncated {
        return Err(format!(
            "Store 应用枚举输出超过上限（{} 字节），已拒绝使用截断结果",
            stdout_cap
        ));
    }
    let stderr = recv_pipe(&stderr_rx, POWERSHELL_PIPE_DRAIN_TIMEOUT)
        .map(|c| c.bytes)
        .unwrap_or_default();

    Ok(Output {
        status,
        stdout: stdout.bytes,
        stderr,
    })
}

/// 构造 Store 应用查询脚本。关键口径：
/// - `$ErrorActionPreference='Stop'` + try/catch exit 1：Get-AppxPackage
///   失败（权限/服务异常）必须以非零退出码暴露，不能像旧脚本那样
///   打印错误后仍 exit 0、被当成「没有 Store 应用」；
/// - 结果先收进数组再 `ConvertTo-Json -InputObject`：空结果输出
///   `[]`，与失败时的空 stdout 明确区分（旧脚本空结果与失败都
///   是空输出，无法分辨）。
fn store_query_script(where_clause: &str) -> String {
    format!(
        r#"[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $ErrorActionPreference = 'Stop'; try {{ $items = @(Get-AppxPackage -ErrorAction Stop | Where-Object {{ {where_clause} }} | Select-Object Name, PackageFullName, PackageFamilyName, Publisher, Version, InstallLocation, @{{N='Architecture';E={{$_.Architecture.ToString()}}}}, NonRemovable); ConvertTo-Json -InputObject $items -Compress -Depth 2; exit 0 }} catch {{ [Console]::Error.WriteLine($_.Exception.Message); exit 1 }}"#
    )
}

/// 判读 Store 查询的 PowerShell 输出：退出码非零 = 失败（带 stderr
/// 摘要）；成功但 stdout 为空 = 异常（脚本保证空结果输出 `[]`，
/// 空 stdout 只可能是脚本没跑完），同样报错而非当空列表。
fn interpret_store_query_output(out: &Output) -> Result<Vec<InstalledApp>, String> {
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let detail: String = stderr.trim().chars().take(500).collect();
        return Err(if detail.is_empty() {
            format!("Store 应用查询失败（PowerShell 退出码 {:?}）", out.status.code())
        } else {
            format!(
                "Store 应用查询失败（PowerShell 退出码 {:?}）: {detail}",
                out.status.code()
            )
        });
    }
    let text = String::from_utf8_lossy(&out.stdout);
    if text.trim().is_empty() {
        return Err(
            "Store 应用查询无输出（脚本应输出 JSON 数组），结果未知，已拒绝当作空列表"
                .to_string(),
        );
    }
    parse_store_apps_json(&text)
}

/// 解析 Get-AppxPackage 的 JSON 输出。脚本保证空结果输出 `[]`，
/// 故空输出只可能是脚本未正常跑完，报错而非静默当空列表；
/// 非合法 JSON 同样报错。
fn parse_store_apps_json(text: &str) -> Result<Vec<InstalledApp>, String> {
    let text = text.trim();
    if text.is_empty() {
        return Err("Store 应用枚举输出为空，结果未知".to_string());
    }
    let items: Vec<PsAppxItem> = if text.starts_with('[') {
        serde_json::from_str(text)
            .map_err(|e| format!("解析 Store 应用枚举结果失败: {e}"))?
    } else if text.starts_with('{') {
        vec![serde_json::from_str::<PsAppxItem>(text)
            .map_err(|e| format!("解析 Store 应用枚举结果失败: {e}"))?]
    } else {
        return Err(format!(
            "Store 应用枚举输出无法识别（前 120 字符）: {}",
            text.chars().take(120).collect::<String>()
        ));
    };

    Ok(items
        .into_iter()
        .filter_map(|item| {
            let full_name = item.package_full_name?;
            let raw_name = item.name.unwrap_or_else(|| full_name.clone());
            // Humanize reverse-DNS names slightly if needed
            let display_name = if let Some(stripped) = raw_name.strip_prefix("Microsoft.") {
                format!("Microsoft {stripped}")
            } else {
                raw_name
            };
            let arch = match item.architecture.unwrap_or_default().to_lowercase().as_str() {
                "x64" => AppArch::X64,
                "x86" => AppArch::X86,
                "arm64" => AppArch::Arm64,
                _ => AppArch::Neutral,
            };
            let publisher = parse_publisher_cn(&item.publisher.unwrap_or_default());
            let family = item.package_family_name.unwrap_or_default();
            let is_sys = item.non_removable.unwrap_or(false);
            let cls = classify_app(&display_name, &publisher, &full_name, is_sys);
            Some(InstalledApp {
                id: format!("store:{full_name}"),
                name: display_name,
                version: item.version.unwrap_or_default(),
                publisher,
                install_location: item.install_location.unwrap_or_default(),
                install_date: String::new(),
                estimated_size_bytes: 0,
                uninstall_string: format!("Remove-AppxPackage -Package '{full_name}'"),
                quiet_uninstall_string: format!("Remove-AppxPackage -Package '{full_name}'"),
                display_icon: String::new(),
                source: AppSource::Store,
                arch,
                is_system_component: is_sys,
                is_windows_installer: false,
                registry_hive: String::new(),
                registry_subkey: String::new(),
                registry_view: String::new(),
                registry_full_path: String::new(),
                package_full_name: full_name,
                package_family_name: family,
                url_info_about: String::new(),
                category: cls.category,
                summary: cls.summary,
                keep_recommended: cls.keep_recommended,
            })
        })
        .collect())
}

/// 缓存代次：卸载/清理后由 invalidate_installed_caches 递增。
/// 扫描开始时捕获代次，写缓存前复核——扫描途中发生过失效的，
/// 其结果（可能含刚卸载的应用）不得再写入缓存；读缓存时也复核
/// 代次，失效前写入的旧条目即使 try_lock 清理没抢到锁也不会命中。
static CACHE_GENERATION: AtomicU64 = AtomicU64::new(1);
/// 扫描序号：每次扫描开始时取号，写缓存时只允许序号不小于现有
/// 条目的扫描写入——先启动、后完成的旧扫描不得覆盖后启动的新扫描。
static SCAN_SEQUENCE: AtomicU64 = AtomicU64::new(1);

fn cache_generation() -> u64 {
    CACHE_GENERATION.load(Ordering::SeqCst)
}

fn next_scan_sequence() -> u64 {
    SCAN_SEQUENCE.fetch_add(1, Ordering::SeqCst)
}

/// 纯逻辑：本次扫描结果是否可写入缓存。
/// - 捕获代次与当前代次不一致（扫描途中被失效）=> 不写；
/// - 现有条目序号更大（已有更新的扫描写入）=> 不写，防旧覆盖新。
fn should_write_cache(
    captured_generation: u64,
    current_generation: u64,
    sequence: u64,
    existing_sequence: Option<u64>,
) -> bool {
    captured_generation == current_generation
        && existing_sequence.map_or(true, |existing| sequence >= existing)
}

/// 卸载（或残留清理）后失效已装应用与 Store 应用缓存：递增代次
/// 使在途扫描的写入与旧条目的命中全部作废，并尽力立即清空。
/// 非阻塞：抢不到锁（扫描正持锁）时靠代次复核兜底，不卡调用方。
pub fn invalidate_installed_caches() {
    CACHE_GENERATION.fetch_add(1, Ordering::SeqCst);
    if let Ok(mut cache) = STORE_APPS_CACHE.try_lock() {
        *cache = None;
    }
    if let Ok(mut cache) = INSTALLED_APPS_CACHE.try_lock() {
        *cache = None;
    }
}

struct CachedStoreApps {
    include_system_components: bool,
    generation: u64,
    sequence: u64,
    captured_at: Instant,
    apps: Vec<InstalledApp>,
}

static STORE_APPS_CACHE: Mutex<Option<CachedStoreApps>> = Mutex::new(None);

/// 枚举 Store 应用：带超时、失败报错、成功结果缓存 STORE_CACHE_TTL。
/// 缓存锁在枚举期间全程持有，并发调用会等首个枚举完成并复用其结果
/// （单飞），不会同时拉起多个 PowerShell。include_system_components
/// 不同则缓存不命中、重新枚举。
fn scan_store_apps(include_system_components: bool) -> Result<Vec<InstalledApp>, String> {
    let generation = cache_generation();
    let sequence = next_scan_sequence();
    let mut cache = lock_unpoisoned(&STORE_APPS_CACHE);
    if let Some(cached) = cache.as_ref() {
        if cached.generation == generation
            && cached.include_system_components == include_system_components
            && cached.captured_at.elapsed() < STORE_CACHE_TTL
        {
            return Ok(cached.apps.clone());
        }
    }

    let filter_non_removable = if include_system_components {
        "$true"
    } else {
        "-not $_.NonRemovable"
    };
    let script = store_query_script(&format!(
        "-not $_.IsFramework -and ({filter_non_removable})"
    ));

    let out = run_powershell_with_timeout(&script, STORE_SCAN_TIMEOUT)?;
    let apps = interpret_store_query_output(&out)?;
    // 枚举期间若发生过缓存失效（刚卸载完），结果可能已过期，不写入
    if should_write_cache(
        generation,
        cache_generation(),
        sequence,
        cache.as_ref().map(|c| c.sequence),
    ) {
        *cache = Some(CachedStoreApps {
            include_system_components,
            generation,
            sequence,
            captured_at: Instant::now(),
            apps: apps.clone(),
        });
    }
    Ok(apps)
}

/// 去重键：除名称/版本/hive/卸载串外，必须含注册表视图、完整
/// 子键、静默卸载串与安装目录——同名同版本但 64/32 位视图不同、
/// 子键不同或装在不同目录的条目是不同安装，旧键会把它们误并
/// 成一条，卸载时可能卸错对象。
fn dedup_key(app: &InstalledApp) -> String {
    format!(
        "{}|{}|{}|{}|{}|{}|{}|{}",
        app.name.to_lowercase(),
        app.version.to_lowercase(),
        app.registry_hive.to_lowercase(),
        app.registry_view.to_lowercase(),
        app.registry_subkey.to_lowercase(),
        app.uninstall_string.to_lowercase(),
        app.quiet_uninstall_string.to_lowercase(),
        app.install_location.to_lowercase()
    )
}

fn dedup_installed_apps(apps: &mut Vec<InstalledApp>) {
    let mut seen = HashSet::new();
    apps.retain(|a| seen.insert(dedup_key(a)));
}

/// 扫描全部已装应用。Win32 注册表扫描不会失败；include_store 时 Store
/// 枚举失败（超时/PowerShell 报错/输出无法解析）整体返回 Err，不再
/// 静默当作「没有 Store 应用」。
pub fn scan_all_installed_apps(
    include_store: bool,
    include_system_components: bool,
) -> Result<Vec<InstalledApp>, String> {
    let generation = cache_generation();
    let sequence = next_scan_sequence();
    let mut apps = Vec::new();
    let base = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    let wow_base = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";

    scan_win32_hive(
        "HKLM",
        HKEY_LOCAL_MACHINE,
        base,
        KEY_READ | KEY_WOW64_64KEY,
        "64",
        AppArch::X64,
        include_system_components,
        &mut apps,
    );
    scan_win32_hive(
        "HKLM",
        HKEY_LOCAL_MACHINE,
        wow_base,
        KEY_READ | KEY_WOW64_32KEY,
        "32",
        AppArch::X86,
        include_system_components,
        &mut apps,
    );
    scan_win32_hive(
        "HKCU",
        HKEY_CURRENT_USER,
        base,
        KEY_READ | KEY_WOW64_64KEY,
        "64",
        AppArch::X64,
        include_system_components,
        &mut apps,
    );
    scan_win32_hive(
        "HKCU",
        HKEY_CURRENT_USER,
        wow_base,
        KEY_READ | KEY_WOW64_32KEY,
        "32",
        AppArch::X86,
        include_system_components,
        &mut apps,
    );

    dedup_installed_apps(&mut apps);

    if include_store {
        apps.extend(scan_store_apps(include_system_components)?);
    }

    apps.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    // 顺手刷新已装列表缓存，供残留扫描在 TTL 内复用；缓存正被占用时
    // 跳过更新（try_lock），不阻塞本次新鲜扫描的返回。写入前复核
    // 代次与序号：扫描途中被失效、或已有更新扫描写入时不覆盖。
    if let Ok(mut cache) = INSTALLED_APPS_CACHE.try_lock() {
        if should_write_cache(
            generation,
            cache_generation(),
            sequence,
            cache.as_ref().map(|c| c.sequence),
        ) {
            *cache = Some(CachedInstalledApps {
                include_store,
                include_system_components,
                generation,
                sequence,
                captured_at: Instant::now(),
                apps: apps.clone(),
            });
        }
    }
    Ok(apps)
}

struct CachedInstalledApps {
    include_store: bool,
    include_system_components: bool,
    generation: u64,
    sequence: u64,
    captured_at: Instant,
    apps: Vec<InstalledApp>,
}

static INSTALLED_APPS_CACHE: Mutex<Option<CachedInstalledApps>> = Mutex::new(None);

/// 带缓存的已装应用列表：残留扫描每轮都要拿全量列表判断安装目录是否
/// 与其它应用共享，短时间内对多个应用连续扫残留时复用同一份列表，
/// 不再每轮重扫注册表。参数组合不同或超过 INSTALLED_CACHE_TTL 则重扫。
/// 缓存锁在重扫期间全程持有，并发调用等首个扫完后复用（单飞）。
/// 注意：卸载后调用方须调 invalidate_installed_caches 失效缓存
/// （卸载执行器已自动做），否则 TTL 内列表仍含刚卸载的应用。
pub fn scan_all_installed_apps_cached(
    include_store: bool,
    include_system_components: bool,
) -> Result<Vec<InstalledApp>, String> {
    let generation = cache_generation();
    let sequence = next_scan_sequence();
    let mut cache = lock_unpoisoned(&INSTALLED_APPS_CACHE);
    if let Some(cached) = cache.as_ref() {
        if cached.generation == generation
            && cached.include_store == include_store
            && cached.include_system_components == include_system_components
            && cached.captured_at.elapsed() < INSTALLED_CACHE_TTL
        {
            return Ok(cached.apps.clone());
        }
    }
    // 持锁重扫；scan_all_installed_apps 内部用 try_lock 更新缓存，
    // 此时锁在我们手里会跳过更新，由这里统一写入，避免自死锁。
    // 写入同样复核代次/序号：重扫途中卸载失效过则不写旧结果，
    // 已有更新序号条目时不覆盖（防旧扫描覆盖新扫描）。
    let apps = scan_all_installed_apps(include_store, include_system_components)?;
    if should_write_cache(
        generation,
        cache_generation(),
        sequence,
        cache.as_ref().map(|c| c.sequence),
    ) {
        *cache = Some(CachedInstalledApps {
            include_store,
            include_system_components,
            generation,
            sequence,
            captured_at: Instant::now(),
            apps: apps.clone(),
        });
    }
    Ok(apps)
}

/// app id 的结构化解析结果。id 由后端扫描时签发，前端只回传 id；
/// 卸载执行前后端按 id 重新从注册表 / Appx 枚举解析目标，
/// 不再信任前端回传的 InstalledApp 里的卸载字符串等字段。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppIdRef {
    Win32 {
        hive: String,
        view: String,
        subkey_name: String,
    },
    Store {
        package_full_name: String,
    },
    Portable {
        token: String,
    },
}

/// app id 中注册表子键名的百分号编码。注册表键名可以含 `/`
/// （分隔符只有 `\`）与 `%`，旧 id 直接拼原名、解析时又拒绝
/// `/`，导致子键名带斜杠的应用扫描得到、卸载时 id 解析失败。
/// 现在签发 id 时把 `%`、`/`、控制字符与首尾空格编码为 %XX
/// （UTF-8 字节），其余字符（含中间空格、冒号、中文）原样保留，
/// 常见应用的 id 与旧格式完全一致。
pub fn encode_app_id_subkey(subkey_name: &str) -> String {
    let chars: Vec<char> = subkey_name.chars().collect();
    let mut out = String::with_capacity(subkey_name.len());
    for (i, ch) in chars.iter().enumerate() {
        let needs_escape = *ch == '%'
            || *ch == '/'
            || ch.is_control()
            // 首尾空格会被 id 的 trim 吃掉，必须编码
            || (*ch == ' ' && (i == 0 || i + 1 == chars.len()));
        if needs_escape {
            let mut buf = [0u8; 4];
            for &b in ch.encode_utf8(&mut buf).as_bytes() {
                out.push_str(&format!("%{b:02X}"));
            }
        } else {
            out.push(*ch);
        }
    }
    out
}

/// 解码 encode_app_id_subkey 的产物；同时兼容旧格式 id 里未编码的
/// 字面 `/`（斜杠不是注册表分隔符，本身安全）。非法 % 编码、
/// 解码后含 `\`（真分隔符，可借此跳出 Uninstall 基键）或控制
/// 字符一律拒绝。
pub fn decode_app_id_subkey(encoded: &str) -> Result<String, String> {
    let bytes = encoded.as_bytes();
    let mut decoded: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = encoded
                .get(i + 1..i + 3)
                .ok_or_else(|| "应用 id 的子键编码不合法".to_string())?;
            let byte = u8::from_str_radix(hex, 16)
                .map_err(|_| "应用 id 的子键编码不合法".to_string())?;
            decoded.push(byte);
            i += 3;
        } else {
            decoded.push(bytes[i]);
            i += 1;
        }
    }
    let name = String::from_utf8(decoded)
        .map_err(|_| "应用 id 的子键编码不合法".to_string())?;
    if name.is_empty() || name.contains('\\') || name.chars().any(|c| c.is_control()) {
        return Err("应用 id 的注册表子键名不合法".to_string());
    }
    Ok(name)
}

/// 纯逻辑：解析并校验 app id。Win32 的 subkey_name 经百分号解码
/// 后只允许单段键名（拒绝 `\` 与控制字符；`/` 是合法键名字符，
/// 编码与字面两种写法都接受），防止借 id 把注册表读取跳出
/// Uninstall 基键、指向任意其它键。
pub fn parse_app_id(app_id: &str) -> Result<AppIdRef, String> {
    let id = app_id.trim();
    if let Some(rest) = id.strip_prefix("win32:") {
        // 形如 win32:HKLM:64:{encoded_subkey_name}，子键名本身可含 ':'
        let mut parts = rest.splitn(3, ':');
        let hive = parts.next().unwrap_or_default();
        let view = parts.next().unwrap_or_default();
        let encoded_subkey = parts.next().unwrap_or_default();
        if !matches!(hive, "HKLM" | "HKCU") {
            return Err(format!("应用 id 的注册表 hive 不合法: {hive}"));
        }
        if !matches!(view, "64" | "32") {
            return Err(format!("应用 id 的注册表视图不合法: {view}"));
        }
        let subkey_name = decode_app_id_subkey(encoded_subkey)?;
        Ok(AppIdRef::Win32 {
            hive: hive.to_string(),
            view: view.to_string(),
            subkey_name,
        })
    } else if let Some(full_name) = id.strip_prefix("store:") {
        let full_name = full_name.trim();
        if !is_valid_package_full_name(full_name) {
            return Err("商店应用包名包含非法字符，已拒绝".to_string());
        }
        Ok(AppIdRef::Store {
            package_full_name: full_name.to_string(),
        })
    } else if let Some(token) = id.strip_prefix("portable:") {
        let token = token.trim();
        if token.is_empty() || token.chars().any(|c| c.is_control() || c == '\\' || c == '/') {
            return Err("便携目标 id 不合法".to_string());
        }
        Ok(AppIdRef::Portable {
            token: token.to_string(),
        })
    } else {
        Err("无法识别的应用 id，请刷新应用列表后重试".to_string())
    }
}

/// Appx PackageFullName 字符集校验（与卸载执行前校验同一口径）：
/// 只允许字母数字与 `. _ - + ~`，杜绝拼进 PowerShell 脚本时注入。
pub fn is_valid_package_full_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | '~'))
}

/// 按 id 从后端数据源重新解析已装应用（卸载执行前的唯一可信来源）。
/// - Win32：直读对应 hive/视图下 Uninstall 基键的该子键，不做全量扫描；
/// - Store：按 PackageFullName 精确查询单个 Appx 包（带超时）；
/// - Portable：后端无登记（用户手选目录），返回 Err，调用方按
///   「无自带卸载器」处理，绝不执行任何前端传来的命令。
/// 条目已不存在（已被卸载/注册表被改）同样返回 Err。
pub fn resolve_installed_app_by_id(app_id: &str) -> Result<InstalledApp, String> {
    match parse_app_id(app_id)? {
        AppIdRef::Win32 {
            hive,
            view,
            subkey_name,
        } => {
            let (hkey_root, subkey_base, flags, arch) = match (hive.as_str(), view.as_str()) {
                ("HKLM", "64") => (
                    HKEY_LOCAL_MACHINE,
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                    KEY_READ | KEY_WOW64_64KEY,
                    AppArch::X64,
                ),
                ("HKLM", "32") => (
                    HKEY_LOCAL_MACHINE,
                    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
                    KEY_READ | KEY_WOW64_32KEY,
                    AppArch::X86,
                ),
                ("HKCU", "64") => (
                    HKEY_CURRENT_USER,
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                    KEY_READ | KEY_WOW64_64KEY,
                    AppArch::X64,
                ),
                ("HKCU", "32") => (
                    HKEY_CURRENT_USER,
                    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
                    KEY_READ | KEY_WOW64_32KEY,
                    AppArch::X86,
                ),
                _ => return Err("应用 id 的注册表位置不合法".to_string()),
            };
            let root = RegKey::predef(hkey_root);
            let entry = root
                .open_subkey_with_flags(format!(r"{subkey_base}\{subkey_name}"), flags)
                .map_err(|_| {
                    "该应用的注册表卸载条目已不存在（可能已被卸载），请刷新列表后重试"
                        .to_string()
                })?;
            // include_system_components=true：列表里能点到的条目这里都要能解析；
            // 卸载字符串为空时由卸载器明确报错，不在这里静默放行。
            let app = read_win32_entry(&hive, &entry, &subkey_name, subkey_base, &view, arch, true)
                .ok_or_else(|| {
                    "该应用的注册表卸载条目已失效（无显示名或是补丁条目），请刷新列表后重试"
                        .to_string()
                })?;
            // 解析结果必须与请求的 id 指向同一条目（按解码后的
            // 结构比较，兼容旧格式字面斜杠 id 与新编码 id），
            // 防子键名大小写/别名漂移。
            if parse_app_id(&app.id).ok().as_ref() != Some(&parse_app_id(app_id)?) {
                return Err("应用 id 与注册表条目不一致，请刷新列表后重试".to_string());
            }
            Ok(app)
        }
        AppIdRef::Store { package_full_name } => {
            // package_full_name 已过字符集校验，可安全拼入脚本；
            // 脚本带 ErrorAction Stop，空结果输出 [] 与失败明确区分
            let script = store_query_script(&format!(
                "$_.PackageFullName -eq '{package_full_name}'"
            ));
            let out = run_powershell_with_timeout(&script, STORE_SCAN_TIMEOUT)?;
            let apps = interpret_store_query_output(&out)?;
            apps.into_iter()
                .find(|a| a.package_full_name == package_full_name)
                .ok_or_else(|| {
                    "该商店应用已不存在（可能已被卸载），请刷新列表后重试".to_string()
                })
        }
        AppIdRef::Portable { .. } => Err(
            "便携/手动目标在后端无卸载登记，无自带卸载器可执行".to_string(),
        ),
    }
}

/// 卸载后置复核结果。退出码为 0 不等于真卸掉了：卸载器可能把
/// 工作转交已在运行的宿主进程（PWA 交给浏览器）、服务或计划任务
/// 后立即退出（逃逸出 Job 跟踪），也可能干脆没删注册表条目。
/// 故成功退出后必须回查登记是否真的消失。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemovalVerification {
    /// 登记已消失，确认卸载完成。
    Removed,
    /// 登记仍在：未确认卸载完成（可能仍在异步进行或已失败）。
    StillPresent,
    /// 复核本身失败（权限/查询报错）：结果未知，不能报成功。
    Unknown(String),
}

/// 按 id 复核应用登记是否已消失（卸载成功后的后置复核）。
/// - Win32：直查 Uninstall 子键；键不存在 = Removed，键在但已无
///   DisplayName/变成补丁条目 = Removed（条目已失效），其它打开
///   错误（权限等）= Unknown；
/// - Store：按 PackageFullName 精确查询；查无 = Removed，查到 =
///   StillPresent，查询失败 = Unknown；
/// - Portable：后端无登记可复核，返回 Unknown，由调用方按
///   「无法复核」处理（便携目标本就不执行卸载器，不走此路）。
pub fn verify_app_removed(app_id: &str) -> RemovalVerification {
    let id_ref = match parse_app_id(app_id) {
        Ok(r) => r,
        Err(e) => return RemovalVerification::Unknown(e),
    };
    match id_ref {
        AppIdRef::Win32 {
            hive,
            view,
            subkey_name,
        } => {
            let (hkey_root, subkey_base, flags, arch) = match (hive.as_str(), view.as_str()) {
                ("HKLM", "64") => (
                    HKEY_LOCAL_MACHINE,
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                    KEY_READ | KEY_WOW64_64KEY,
                    AppArch::X64,
                ),
                ("HKLM", "32") => (
                    HKEY_LOCAL_MACHINE,
                    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
                    KEY_READ | KEY_WOW64_32KEY,
                    AppArch::X86,
                ),
                ("HKCU", "64") => (
                    HKEY_CURRENT_USER,
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                    KEY_READ | KEY_WOW64_64KEY,
                    AppArch::X64,
                ),
                ("HKCU", "32") => (
                    HKEY_CURRENT_USER,
                    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
                    KEY_READ | KEY_WOW64_32KEY,
                    AppArch::X86,
                ),
                _ => {
                    return RemovalVerification::Unknown(
                        "应用 id 的注册表位置不合法".to_string(),
                    )
                }
            };
            let root = RegKey::predef(hkey_root);
            match root.open_subkey_with_flags(format!(r"{subkey_base}\{subkey_name}"), flags) {
                Ok(entry) => {
                    match read_win32_entry(
                        &hive,
                        &entry,
                        &subkey_name,
                        subkey_base,
                        &view,
                        arch,
                        true,
                    ) {
                        Some(_) => RemovalVerification::StillPresent,
                        // 键还在但条目已失效（DisplayName 被删等）：
                        // 卸载器已动手清理，视为已移除
                        None => RemovalVerification::Removed,
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    RemovalVerification::Removed
                }
                Err(e) => RemovalVerification::Unknown(format!(
                    "复核注册表卸载条目失败: {e}"
                )),
            }
        }
        AppIdRef::Store { package_full_name } => {
            let script = store_query_script(&format!(
                "$_.PackageFullName -eq '{package_full_name}'"
            ));
            match run_powershell_with_timeout(&script, STORE_SCAN_TIMEOUT)
                .and_then(|out| interpret_store_query_output(&out))
            {
                Ok(apps) => {
                    if apps
                        .iter()
                        .any(|a| a.package_full_name == package_full_name)
                    {
                        RemovalVerification::StillPresent
                    } else {
                        RemovalVerification::Removed
                    }
                }
                Err(e) => RemovalVerification::Unknown(e),
            }
        }
        AppIdRef::Portable { .. } => RemovalVerification::Unknown(
            "便携/手动目标在后端无登记，无法复核卸载结果".to_string(),
        ),
    }
}

/// Fast bounded directory size calculation (caps file count to prevent freezing on huge folders).
pub fn calc_dir_size_bounded(path: &Path, max_files: usize) -> u64 {
    if path.is_file() {
        return std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    }
    if !path.is_dir() {
        return 0;
    }
    let mut total = 0u64;
    let mut count = 0usize;
    for entry in WalkDir::new(path).into_iter().filter_map(|e| e.ok()) {
        if entry.file_type().is_file() {
            if let Ok(meta) = entry.metadata() {
                total = total.saturating_add(meta.len());
            }
            count += 1;
            if count >= max_files {
                break;
            }
        }
    }
    total
}

/// Inspect a user-picked folder or executable as a Portable/Orphaned target.
pub fn inspect_custom_target(raw_path: &str) -> Result<InstalledApp, String> {
    let trimmed = raw_path.trim().trim_matches('"');
    let p = PathBuf::from(trimmed);
    if !p.exists() {
        return Err("指定的路径不存在".to_string());
    }
    let target_dir = if p.is_file() {
        p.parent()
            .ok_or_else(|| "无法解析文件所在目录".to_string())?
            .to_path_buf()
    } else {
        p
    };

    if is_protected_path(&target_dir) {
        return Err(format!(
            "安全护栏已拦截：{} 属于受保护的系统或公共目录，禁止作为强制删除目标。",
            target_dir.display()
        ));
    }

    let name = target_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("自定义目标")
        .to_string();
    let size = calc_dir_size_bounded(&target_dir, 20_000);
    let cls = classify_app(&name, "", "", false);

    Ok(InstalledApp {
        id: format!("portable:{}", Uuid::new_v4()),
        name,
        version: "便携 / 手动指定".to_string(),
        publisher: String::new(),
        install_location: target_dir.to_string_lossy().to_string(),
        install_date: String::new(),
        estimated_size_bytes: size,
        uninstall_string: String::new(),
        quiet_uninstall_string: String::new(),
        display_icon: trimmed.to_string(),
        source: AppSource::Portable,
        arch: AppArch::Neutral,
        is_system_component: false,
        is_windows_installer: false,
        registry_hive: String::new(),
        registry_subkey: String::new(),
        registry_view: String::new(),
        registry_full_path: String::new(),
        package_full_name: String::new(),
        package_family_name: String::new(),
        url_info_about: String::new(),
        category: cls.category,
        summary: cls.summary,
        keep_recommended: cls.keep_recommended,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smoke_scan_win32_apps() {
        let apps = scan_all_installed_apps(false, false).expect("win32 scan");
        assert!(!apps.is_empty(), "Expected at least one installed Win32 app");
    }

    #[test]
    fn store_json_parse_empty_single_and_array() {
        // 脚本保证空结果输出 []；空 stdout 是失败/未知，必须报错，
        // 不能与「没有 Store 应用」混为一谈
        assert!(parse_store_apps_json("").is_err());
        assert!(parse_store_apps_json("  \n").is_err());
        assert!(parse_store_apps_json("[]").unwrap().is_empty());

        let single = r#"{"Name":"Microsoft.WindowsCalculator","PackageFullName":"Microsoft.WindowsCalculator_11.0_x64__8wekyb3d8bbwe","PackageFamilyName":"Microsoft.WindowsCalculator_8wekyb3d8bbwe","Publisher":"CN=Microsoft Corporation","Version":"11.0","InstallLocation":"C:\\Program Files\\WindowsApps\\calc","Architecture":"X64","NonRemovable":false}"#;
        let apps = parse_store_apps_json(single).unwrap();
        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0].name, "Microsoft WindowsCalculator");
        assert_eq!(apps[0].publisher, "Microsoft Corporation");
        assert_eq!(apps[0].arch, AppArch::X64);

        let array = format!("[{single},{single}]");
        assert_eq!(parse_store_apps_json(&array).unwrap().len(), 2);
    }

    #[test]
    fn store_json_parse_failure_is_error_not_empty() {
        // 坏 JSON / 非 JSON 输出必须报错，不能静默当作没有 Store 应用
        assert!(parse_store_apps_json("{not json").is_err());
        assert!(parse_store_apps_json("[{\"Name\":}]").is_err());
        assert!(parse_store_apps_json("Get-AppxPackage : 拒绝访问").is_err());
    }

    #[test]
    fn parse_app_id_accepts_issued_ids() {
        assert_eq!(
            parse_app_id(r"win32:HKLM:64:{12345678-1234-1234-1234-1234567890AB}").unwrap(),
            AppIdRef::Win32 {
                hive: "HKLM".to_string(),
                view: "64".to_string(),
                subkey_name: "{12345678-1234-1234-1234-1234567890AB}".to_string(),
            }
        );
        // 子键名本身含 ':' 时只切前两段
        assert_eq!(
            parse_app_id("win32:HKCU:32:My App: v2").unwrap(),
            AppIdRef::Win32 {
                hive: "HKCU".to_string(),
                view: "32".to_string(),
                subkey_name: "My App: v2".to_string(),
            }
        );
        assert_eq!(
            parse_app_id("store:Microsoft.WindowsCalculator_11.0_x64__8wekyb3d8bbwe").unwrap(),
            AppIdRef::Store {
                package_full_name:
                    "Microsoft.WindowsCalculator_11.0_x64__8wekyb3d8bbwe".to_string(),
            }
        );
        assert!(matches!(
            parse_app_id("portable:550e8400-e29b-41d4-a716-446655440000").unwrap(),
            AppIdRef::Portable { .. }
        ));
    }

    #[test]
    fn app_id_subkey_encoding_roundtrips_slash_and_percent() {
        // 子键名含斜杠：签发时编码、解析时还原（旧逻辑直接拒绝，
        // 这类应用扫描得到却卸不了）
        for name in [
            "Foo/Bar",
            "100% Coverage",
            "A/B%C",
            " leading",
            "trailing ",
            "中文/应用",
            "My App: v2",
            "{12345678-1234-1234-1234-1234567890AB}",
        ] {
            let id = format!("win32:HKLM:64:{}", encode_app_id_subkey(name));
            match parse_app_id(&id).unwrap() {
                AppIdRef::Win32 { subkey_name, .. } => assert_eq!(subkey_name, name, "id={id}"),
                other => panic!("unexpected {other:?}"),
            }
        }
        // 常见名字编码后与旧格式一致；斜杠/百分号确实被编码
        assert_eq!(encode_app_id_subkey("My App"), "My App");
        assert_eq!(encode_app_id_subkey("Foo/Bar"), "Foo%2FBar");
        assert_eq!(encode_app_id_subkey("100%"), "100%25");
        // 旧格式字面斜杠 id 仍可解析（兼容已签发的旧 id）
        match parse_app_id("win32:HKLM:64:Foo/Bar").unwrap() {
            AppIdRef::Win32 { subkey_name, .. } => assert_eq!(subkey_name, "Foo/Bar"),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn parse_app_id_rejects_traversal_and_injection() {
        // 借 id 跳出 Uninstall 基键 / 指向任意注册表键
        assert!(parse_app_id(r"win32:HKLM:64:..\..\Run").is_err());
        assert!(parse_app_id(r"win32:HKLM:64:Sub\Key").is_err());
        // 编码形态的反斜杠同样拒绝（解码后校验，防 %5C 跳出基键）
        assert!(parse_app_id("win32:HKLM:64:..%5C..%5CRun").is_err());
        assert!(parse_app_id("win32:HKLM:64:Sub%5CKey").is_err());
        // 非法百分号编码
        assert!(parse_app_id("win32:HKLM:64:Bad%ZZ").is_err());
        assert!(parse_app_id("win32:HKLM:64:Bad%").is_err());
        assert!(parse_app_id("win32:HKLM:64:Bad%2").is_err());
        assert!(parse_app_id("win32:HKXX:64:App").is_err());
        assert!(parse_app_id("win32:HKLM:16:App").is_err());
        assert!(parse_app_id("win32:HKLM:64:").is_err());
        // 商店包名拼 PowerShell 前的注入面
        assert!(parse_app_id("store:Bad'; Remove-AppxPackage -Package 'x").is_err());
        assert!(parse_app_id("store:").is_err());
        assert!(parse_app_id("").is_err());
        assert!(parse_app_id("C:\\evil\\uninstall.exe").is_err());
        assert!(!is_valid_package_full_name("a b"));
        assert!(is_valid_package_full_name("A.B_c-1+~"));
    }

    #[test]
    fn rejects_protected_custom_target() {
        assert!(inspect_custom_target(r"C:\Windows").is_err());
        assert!(inspect_custom_target(r"C:\Program Files").is_err());
    }

    #[test]
    fn blocks_browser_pwa_and_shared_host_inference() {
        assert!(is_browser_pwa(
            r"Google\Chrome",
            r#""C:\Program Files\Google\Chrome\Application\chrome.exe" --uninstall-app-id=abc"#
        ));
        assert!(is_browser_pwa(
            "SomeWebApp",
            r#""C:\Program Files (x86)\Microsoft\Edge\Application\msedge_proxy.exe" --app-id=xyz"#
        ));
        assert!(!is_browser_pwa(
            "Google LLC",
            r#""C:\Program Files\Google\Chrome\Application\159\Installer\setup.exe" --uninstall"#
        ));

        assert!(extract_exe_parent_dir(
            r#""C:\Program Files\Google\Chrome\Application\chrome.exe" --profile-directory=Default --uninstall-app-id=abc"#
        ).is_none());
        assert!(extract_exe_parent_dir(r#"C:\Program Files\Google\Chrome\Application\chrome.exe,0"#).is_none());
        assert!(extract_exe_parent_dir(r#""C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe""#).is_none());
    }
    #[test]
    fn pwa_publisher_matching_is_exact() {
        // PWA 条目：精确 publisher + 浏览器本体 exe（即使无 app-id 标记）
        assert!(is_browser_pwa(
            r"Google\Chrome",
            r#""C:\Program Files\Google\Chrome\Application\chrome.exe" --profile-directory=Default"#
        ));
        assert!(is_browser_pwa(
            r"Microsoft\Edge",
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe --uninstall"
        ));
        // 浏览器本体：publisher 是厂商名或宽泛名单词，不误判为 PWA
        assert!(!is_browser_pwa(
            "Google LLC",
            r#""C:\Program Files\Google\Chrome\Application\159\Installer\setup.exe" --uninstall --system-level"#
        ));
        assert!(!is_browser_pwa(
            "Opera",
            r#""C:\Program Files\Opera\launcher.exe" /uninstall"#
        ));
        assert!(!is_browser_pwa(
            "Vivaldi",
            r#""C:\Users\u\AppData\Local\Vivaldi\Application\vivaldi.exe" --uninstall"#
        ));
        assert!(!is_browser_pwa(
            "Chromium",
            r#""C:\Program Files\Chromium\Application\chrome.exe" --uninstall"#
        ));
        // 精确 publisher 但卸载 exe 是自有 setup.exe：不是 PWA
        assert!(!is_browser_pwa(
            r"Google\Chrome",
            r#""C:\Program Files\Google\Chrome\Application\159\Installer\setup.exe" --uninstall"#
        ));
        // 带后缀的 publisher 不再宽泛命中（无 app-id 标记时）
        assert!(!is_browser_pwa(
            r"Google\Chrome Beta",
            r#""C:\Program Files\Google\Chrome\Application\chrome.exe" --uninstall"#
        ));
        // app-id 标记与 publisher 无关，仍判 PWA
        assert!(is_browser_pwa(
            "Some Publisher",
            r#""C:\Program Files\Vivaldi\Application\vivaldi.exe" --uninstall-app-id=abc"#
        ));
    }

    #[test]
    fn uninstall_exe_file_name_extraction() {
        assert_eq!(
            uninstall_exe_file_name(r"MsiExec.exe /X{ABC}"),
            "msiexec.exe"
        );
        assert_eq!(
            uninstall_exe_file_name(r#""C:\Program Files\Demo\setup.exe" /S"#),
            "setup.exe"
        );
        // 未引用含空格路径；目录名里的 .exe 不算 exe 结尾
        assert_eq!(
            uninstall_exe_file_name(r"C:\Program Files\Demo.exe\uninstall.exe /S"),
            "uninstall.exe"
        );
        // 参数里提到 msiexec 不等于宿主是 msiexec
        assert_eq!(
            uninstall_exe_file_name(r#""C:\Apps\Demo\setup.exe" --note=msiexec"#),
            "setup.exe"
        );
        assert_eq!(uninstall_exe_file_name(""), "");
    }

    fn mk_app(name: &str, view: &str, subkey: &str, quiet: &str, location: &str) -> InstalledApp {
        InstalledApp {
            id: format!("win32:HKLM:{view}:{subkey}"),
            name: name.to_string(),
            version: "1.0".to_string(),
            publisher: "Demo".to_string(),
            install_location: location.to_string(),
            install_date: String::new(),
            estimated_size_bytes: 0,
            uninstall_string: r"C:\Apps\Demo\uninstall.exe /S".to_string(),
            quiet_uninstall_string: quiet.to_string(),
            display_icon: String::new(),
            source: AppSource::Win32,
            arch: AppArch::X64,
            is_system_component: false,
            is_windows_installer: false,
            registry_hive: "HKLM".to_string(),
            registry_subkey: format!(
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{subkey}"
            ),
            registry_view: view.to_string(),
            registry_full_path: String::new(),
            package_full_name: String::new(),
            package_family_name: String::new(),
            url_info_about: String::new(),
            category: crate::models::AppCategory::Other,
            summary: String::new(),
            keep_recommended: false,
        }
    }

    #[test]
    fn dedup_key_distinguishes_view_subkey_quiet_and_location() {
        let base = mk_app("Demo", "64", "Demo", "", r"C:\Apps\Demo");
        let mut apps = vec![
            base.clone(),
            base.clone(), // 完全相同：去重
            mk_app("Demo", "32", "Demo", "", r"C:\Apps\Demo"), // 视图不同
            mk_app("Demo", "64", "Demo2", "", r"C:\Apps\Demo"), // 子键不同
            mk_app("Demo", "64", "Demo", r"C:\Apps\Demo\uninstall.exe /Q", r"C:\Apps\Demo"), // 静默串不同
            mk_app("Demo", "64", "Demo", "", r"D:\Apps\Demo"), // 安装目录不同
        ];
        dedup_installed_apps(&mut apps);
        assert_eq!(apps.len(), 5);
    }

    #[test]
    fn cache_write_guard_blocks_stale_and_invalidated_scans() {
        // 代次一致、无现有条目或序号更新：可写
        assert!(should_write_cache(3, 3, 10, None));
        assert!(should_write_cache(3, 3, 10, Some(9)));
        assert!(should_write_cache(3, 3, 10, Some(10)));
        // 旧扫描后完成：序号更小，不得覆盖新条目
        assert!(!should_write_cache(3, 3, 9, Some(10)));
        // 扫描途中被失效（卸载后）：代次变化，不得写入
        assert!(!should_write_cache(3, 4, 99, None));
        assert!(!should_write_cache(3, 4, 99, Some(1)));
    }

    #[test]
    fn store_query_script_uses_error_action_stop_and_array_json() {
        let script = store_query_script("$true");
        assert!(script.contains("$ErrorActionPreference = 'Stop'"), "{script}");
        assert!(script.contains("Get-AppxPackage -ErrorAction Stop"), "{script}");
        assert!(script.contains("ConvertTo-Json -InputObject $items"), "{script}");
        assert!(script.contains("exit 1"), "{script}");
    }

    #[test]
    fn read_capped_limits_memory_and_marks_truncation() {
        let data = vec![b'x'; 100_000];
        let capture = read_capped(std::io::Cursor::new(data), 1024);
        assert_eq!(capture.bytes.len(), 1024);
        assert!(capture.truncated);
        let small = read_capped(std::io::Cursor::new(b"hello".to_vec()), 1024);
        assert_eq!(small.bytes, b"hello");
        assert!(!small.truncated);
    }

    #[test]
    fn powershell_timeout_kills_tree_and_returns_promptly() {
        let started = Instant::now();
        let result = run_powershell_with_limits(
            "Start-Sleep -Seconds 30",
            Duration::from_secs(1),
            POWERSHELL_STDOUT_CAP,
            POWERSHELL_STDERR_CAP,
        );
        assert!(result.is_err());
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "超时后应杀树并限时返回，实际 {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn powershell_stdout_over_cap_is_error_not_truncated_result() {
        let result = run_powershell_with_limits(
            "[Console]::Out.Write('x' * 100000)",
            Duration::from_secs(30),
            1024,
            POWERSHELL_STDERR_CAP,
        );
        let err = result.expect_err("stdout 超限应报错");
        assert!(err.contains("超过上限"), "{err}");
    }
}
