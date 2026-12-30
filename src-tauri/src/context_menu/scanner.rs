use std::collections::{HashMap, HashSet};
use std::ffi::{c_void, OsStr};
use std::fs;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Instant;

use chrono::Local;
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY};
use winreg::RegKey;

use crate::context_menu::guard::is_system_and_protected;
use crate::context_menu::models::{
    ContextMenuItem, ContextMenuKind, ContextMenuScanReport, ContextMenuScope,
    RegistryHiveScope, SelfIntegrationStatus, Win11MenuStyle,
};
use crate::elevation;
use crate::safety::expand_env_vars;
use crate::winutil::to_wide;

const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;

#[link(name = "shlwapi")]
extern "system" {
    fn SHLoadIndirectString(
        psz_source: *const u16,
        psz_out_buf: *mut u16,
        cch_out_buf: u32,
        ppv_reserved: *mut c_void,
    ) -> i32;
}

#[link(name = "version")]
extern "system" {
    fn GetFileVersionInfoSizeW(lptstr_filename: *const u16, lpdw_handle: *mut u32) -> u32;
    fn GetFileVersionInfoW(
        lptstr_filename: *const u16,
        dw_handle: u32,
        dw_len: u32,
        lp_data: *mut c_void,
    ) -> i32;
    fn VerQueryValueW(
        p_block: *const c_void,
        lp_sub_block: *const u16,
        lplp_buffer: *mut *mut c_void,
        pu_len: *mut u32,
    ) -> i32;
}

const REG_SCOPES: &[(&str, ContextMenuScope)] = &[
    ("*", ContextMenuScope::File),
    ("AllFilesystemObjects", ContextMenuScope::File),
    ("Directory", ContextMenuScope::Folder),
    ("Folder", ContextMenuScope::Folder),
    (r"Directory\Background", ContextMenuScope::DirectoryBackground),
    ("DesktopBackground", ContextMenuScope::DesktopBackground),
    ("Drive", ContextMenuScope::Drive),
    ("lnkfile", ContextMenuScope::Shortcut),
];

/// 解析 `@dll,-id` 形式本地化资源字符串，失败时原样回退。
pub fn resolve_indirect_string(raw: &str) -> String {
    let trimmed = raw.trim();
    if !trimmed.starts_with('@') {
        return trimmed.to_string();
    }
    let src = to_wide(OsStr::new(trimmed));
    let mut buf = vec![0u16; 512];
    let hr = unsafe {
        SHLoadIndirectString(
            src.as_ptr(),
            buf.as_mut_ptr(),
            buf.len() as u32,
            std::ptr::null_mut(),
        )
    };
    if hr == 0 {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        let resolved = String::from_utf16_lossy(&buf[..len]).trim().to_string();
        if !resolved.is_empty() {
            return resolved;
        }
    }
    trimmed.to_string()
}

/// 读取 PE 文件（EXE / DLL）的 CompanyName（带路径缓存）。
fn query_company_name_cached(path: &str, cache: &mut HashMap<String, String>) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let key = trimmed.to_ascii_lowercase();
    if let Some(hit) = cache.get(&key) {
        return hit.clone();
    }
    let resolved = query_company_name(trimmed);
    cache.insert(key, resolved.clone());
    resolved
}

fn query_company_name(path: &str) -> String {
    let p = Path::new(path);
    if !p.exists() {
        return String::new();
    }
    let wide_path = to_wide(OsStr::new(path));
    let mut handle = 0u32;
    let size = unsafe { GetFileVersionInfoSizeW(wide_path.as_ptr(), &mut handle) };
    if size == 0 || size > 4 * 1024 * 1024 {
        return String::new();
    }
    let mut data = vec![0u8; size as usize];
    let ok = unsafe {
        GetFileVersionInfoW(
            wide_path.as_ptr(),
            0,
            size,
            data.as_mut_ptr() as *mut c_void,
        )
    };
    if ok == 0 {
        return String::new();
    }

    let mut sub_blocks = Vec::<String>::new();
    let trans_key = to_wide(OsStr::new(r"\VarFileInfo\Translation"));
    let mut trans_ptr: *mut c_void = std::ptr::null_mut();
    let mut trans_len = 0u32;
    let got_trans = unsafe {
        VerQueryValueW(
            data.as_ptr() as *const c_void,
            trans_key.as_ptr(),
            &mut trans_ptr,
            &mut trans_len,
        )
    };
    if got_trans != 0 && !trans_ptr.is_null() && trans_len >= 4 {
        let count = (trans_len as usize) / 4;
        let pairs = unsafe { std::slice::from_raw_parts(trans_ptr as *const u16, count * 2) };
        for chunk in pairs.chunks_exact(2) {
            sub_blocks.push(format!(
                r"\StringFileInfo\{:04x}{:04x}\CompanyName",
                chunk[0], chunk[1]
            ));
        }
    }
    for fallback in [
        r"\StringFileInfo\040904b0\CompanyName",
        r"\StringFileInfo\080404b0\CompanyName",
        r"\StringFileInfo\040904e4\CompanyName",
    ] {
        if !sub_blocks.iter().any(|s| s.eq_ignore_ascii_case(fallback)) {
            sub_blocks.push(fallback.to_string());
        }
    }

    for sub in sub_blocks {
        let sub_wide = to_wide(OsStr::new(&sub));
        let mut val_ptr: *mut c_void = std::ptr::null_mut();
        let mut val_len = 0u32;
        let ok_val = unsafe {
            VerQueryValueW(
                data.as_ptr() as *const c_void,
                sub_wide.as_ptr(),
                &mut val_ptr,
                &mut val_len,
            )
        };
        if ok_val != 0 && !val_ptr.is_null() && val_len > 0 {
            let slice = unsafe { std::slice::from_raw_parts(val_ptr as *const u16, val_len as usize) };
            let nul_pos = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
            let company = String::from_utf16_lossy(&slice[..nul_pos]).trim().to_string();
            if !company.is_empty() {
                return company;
            }
        }
    }
    String::new()
}

/// 剥离图标或命令行尾部的资源索引（如 `C:\App\foo.exe,0` 或 `foo.dll,-101`）。
pub fn strip_resource_index(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"').trim();
    if let Some((head, tail)) = trimmed.rsplit_once(',') {
        let tail_trimmed = tail.trim();
        let digits = tail_trimmed.strip_prefix('-').unwrap_or(tail_trimmed);
        if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) {
            return head.trim().trim_matches('"').to_string();
        }
    }
    trimmed.to_string()
}

/// 提取命令行首个 token 与剩余参数部分（支持带双引号与无引号路径）。
fn split_first_token(cmd: &str) -> (String, String) {
    let trimmed = cmd.trim();
    if let Some(after_open) = trimmed.strip_prefix('"') {
        if let Some(end_quote) = after_open.find('"') {
            let exe = after_open[..end_quote].trim().to_string();
            let rest = after_open[end_quote + 1..].trim().to_string();
            return (exe, rest);
        }
    }
    // 无引号：优先按 .exe / .bat / .cmd / .com / .msc 边界切分，防止带空格路径（如 C:\Program Files\Foo\app.exe %1）被空格截断
    let lower = trimmed.to_ascii_lowercase();
    for ext in [".exe", ".bat", ".cmd", ".com", ".msc", ".dll"] {
        let mut search_from = 0usize;
        while let Some(pos) = lower[search_from..].find(ext) {
            let end = search_from + pos + ext.len();
            let next_ok = trimmed[end..]
                .chars()
                .next()
                .map(|c| c.is_whitespace())
                .unwrap_or(true);
            if next_ok {
                let exe = trimmed[..end].trim().to_string();
                let rest = trimmed[end..].trim().to_string();
                return (exe, rest);
            }
            search_from = end;
        }
    }
    match trimmed.split_once(char::is_whitespace) {
        Some((exe, rest)) => (exe.trim().to_string(), rest.trim().to_string()),
        None => (trimmed.to_string(), String::new()),
    }
}

/// 从命令行提取真实目标可执行文件 / DLL / 脚本路径，并展开环境变量。
pub fn extract_command_target(raw_cmd: &str) -> Option<String> {
    let trimmed = raw_cmd.trim();
    if trimmed.is_empty() {
        return None;
    }
    let expanded = expand_env_vars(trimmed);
    let (exe_raw, rest) = split_first_token(&expanded);
    let exe_clean = strip_resource_index(&exe_raw);
    if exe_clean.is_empty() {
        return None;
    }

    let exe_name = Path::new(&exe_clean)
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    if exe_name == "rundll32.exe" || exe_name == "rundll32" {
        let rest_trimmed = rest.trim();
        let dll_raw = if let Some(after_q) = rest_trimmed.strip_prefix('"') {
            after_q
                .split('"')
                .next()
                .unwrap_or("")
                .trim()
                .to_string()
        } else {
            // rundll32 参数形式常为 `C:\Path With Space\foo.dll,EntryPoint ...` 或 `shell32.dll,Control_RunDLL`
            let before_comma = rest_trimmed
                .split(',')
                .next()
                .unwrap_or(rest_trimmed)
                .trim();
            if before_comma.to_ascii_lowercase().ends_with(".dll") {
                before_comma.to_string()
            } else {
                split_first_token(rest_trimmed).0
            }
        };
        let dll_clean = strip_resource_index(&dll_raw);
        if !dll_clean.is_empty() {
            return Some(dll_clean);
        }
    }

    if matches!(exe_name.as_str(), "wscript.exe" | "wscript" | "cscript.exe" | "cscript") {
        let (arg, _) = split_first_token(rest.trim_start_matches(|c| c == '/' || c == '-'));
        // 仅当不是开关参数时作为脚本路径
        let (first_arg, _) = split_first_token(&rest);
        let candidate = if first_arg.starts_with('/') || first_arg.starts_with('-') {
            arg
        } else {
            first_arg
        };
        let candidate_clean = candidate.trim_matches('"').trim();
        if !candidate_clean.is_empty()
            && !candidate_clean.starts_with('%')
            && !candidate_clean.starts_with('"')
        {
            return Some(candidate_clean.to_string());
        }
    }

    Some(exe_clean)
}

fn looks_like_protocol_or_shell_uri(target: &str) -> bool {
    let lower = target.trim().to_ascii_lowercase();
    lower.starts_with("ms-settings:")
        || lower.starts_with("shell:")
        || lower.starts_with("http://")
        || lower.starts_with("https://")
}

fn resolve_bare_command_exists(name: &str) -> bool {
    if let Some(p) = elevation::system_tool_path(name) {
        if p.exists() {
            return true;
        }
    }
    let sys_dir = elevation::system_directory();
    if sys_dir.join(name).exists() || sys_dir.join(format!("{name}.exe")).exists() {
        return true;
    }
    let win_dir = elevation::windows_directory();
    if win_dir.join(name).exists() || win_dir.join(format!("{name}.exe")).exists() {
        return true;
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if dir.join(name).exists() || dir.join(format!("{name}.exe")).exists() {
                return true;
            }
        }
    }
    false
}

/// 核查提取出的目标文件在磁盘上是否存在，绝不将系统内置裸命令误判为失效。
pub fn check_target_exists(target: &str) -> (bool, Option<String>) {
    let trimmed = target.trim().trim_matches('"').trim();
    if trimmed.is_empty() || looks_like_protocol_or_shell_uri(trimmed) {
        return (true, None);
    }
    if trimmed.contains('%') {
        // 含未展开环境变量（如特定会话/运行时变量），不贸然误判失效
        return (true, None);
    }

    if !trimmed.contains('\\') && !trimmed.contains('/') {
        return if resolve_bare_command_exists(trimmed) {
            (true, None)
        } else {
            (false, Some(format!("命令目标文件未找到: {trimmed}")))
        };
    }

    let p = Path::new(trimmed);
    if p.exists() {
        return (true, None);
    }

    // 兼容 WOW6432Node / Sysnative 重定向路径
    let lower = trimmed.to_ascii_lowercase();
    let win_lower = elevation::windows_directory().to_string_lossy().to_ascii_lowercase();
    if lower.starts_with(&format!("{win_lower}\\system32\\")) {
        let suffix = &trimmed[win_lower.len() + "\\system32\\".len()..];
        let alt_sysnative = elevation::windows_directory().join("Sysnative").join(suffix);
        let alt_wow = elevation::windows_directory().join("SysWOW64").join(suffix);
        if alt_sysnative.exists() || alt_wow.exists() {
            return (true, None);
        }
    }

    (false, Some(format!("目标文件不存在: {trimmed}")))
}

/// 纯 Rust 解析 `.lnk` 二进制流中的本地目标路径（`LinkInfo` -> `LocalBasePath` / `LocalBasePathUnicode`）。
pub fn parse_lnk_local_target(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 76 {
        return None;
    }
    // HeaderSize == 0x4C (76)
    let header_size = u32::from_le_bytes(bytes[0..4].try_into().ok()?);
    if header_size != 0x4C {
        return None;
    }
    let flags = u32::from_le_bytes(bytes[20..24].try_into().ok()?);
    let has_id_list = (flags & 0x01) != 0;
    let has_link_info = (flags & 0x02) != 0;
    if !has_link_info {
        return None;
    }

    let mut offset = 76usize;
    if has_id_list {
        if offset + 2 > bytes.len() {
            return None;
        }
        let id_list_size = u16::from_le_bytes(bytes[offset..offset + 2].try_into().ok()?) as usize;
        offset = offset.checked_add(2 + id_list_size)?;
    }

    if offset + 28 > bytes.len() {
        return None;
    }
    let link_info_size = u32::from_le_bytes(bytes[offset..offset + 4].try_into().ok()?) as usize;
    let link_info_header_size =
        u32::from_le_bytes(bytes[offset + 4..offset + 8].try_into().ok()?) as usize;
    if link_info_size < 28 || offset + link_info_size > bytes.len() {
        return None;
    }
    let link_info_flags = u32::from_le_bytes(bytes[offset + 8..offset + 12].try_into().ok()?);
    if (link_info_flags & 0x01) == 0 {
        return None;
    }

    // 优先读取 Unicode 路径（header_size >= 0x24 时偏移 +0x1C 为 LocalBasePathOffsetUnicode）
    if link_info_header_size >= 0x24 && offset + 32 <= bytes.len() {
        let unicode_off =
            u32::from_le_bytes(bytes[offset + 28..offset + 32].try_into().ok()?) as usize;
        if unicode_off > 0 && unicode_off < link_info_size {
            let start = offset + unicode_off;
            let end = offset + link_info_size;
            let mut units = Vec::new();
            let mut pos = start;
            while pos + 2 <= end {
                let u = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]);
                if u == 0 {
                    break;
                }
                units.push(u);
                pos += 2;
            }
            if !units.is_empty() {
                let path = String::from_utf16_lossy(&units).trim().to_string();
                if !path.is_empty() {
                    return Some(path);
                }
            }
        }
    }

    let local_base_off =
        u32::from_le_bytes(bytes[offset + 16..offset + 20].try_into().ok()?) as usize;
    if local_base_off > 0 && local_base_off < link_info_size {
        let start = offset + local_base_off;
        let slice = &bytes[start..offset + link_info_size];
        let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
        let text = String::from_utf8_lossy(&slice[..end]).trim().to_string();
        if !text.is_empty() {
            return Some(text);
        }
    }
    None
}

fn read_reg_string(key: &RegKey, name: &str) -> Option<String> {
    key.get_value::<String, _>(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn hive_root_and_label(hive: RegistryHiveScope) -> (winreg::HKEY, &'static str) {
    match hive {
        RegistryHiveScope::Hkcu => (HKEY_CURRENT_USER, "HKCU"),
        RegistryHiveScope::Hklm => (HKEY_LOCAL_MACHINE, "HKLM"),
        RegistryHiveScope::UserDir => (HKEY_CURRENT_USER, "USER"),
    }
}

fn normalize_clsid(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let unprefixed = trimmed.strip_prefix('-').unwrap_or(trimmed).trim();
    if unprefixed.starts_with('{') && unprefixed.ends_with('}') && unprefixed.len() >= 38 {
        Some(unprefixed.to_ascii_uppercase())
    } else {
        None
    }
}

fn lookup_clsid_info(clsid: &str) -> (Option<String>, Option<String>) {
    let subkey = format!(r"Software\Classes\CLSID\{clsid}");
    let wow_subkey = format!(r"Software\Classes\WOW6432Node\CLSID\{clsid}");
    let candidates: &[(winreg::HKEY, &str, u32)] = &[
        (HKEY_CURRENT_USER, &subkey, KEY_READ | KEY_WOW64_64KEY),
        (HKEY_LOCAL_MACHINE, &subkey, KEY_READ | KEY_WOW64_64KEY),
        (HKEY_LOCAL_MACHINE, &wow_subkey, KEY_READ | KEY_WOW64_32KEY),
        (HKEY_CURRENT_USER, &wow_subkey, KEY_READ | KEY_WOW64_32KEY),
    ];

    let mut friendly_name: Option<String> = None;
    let mut dll_path: Option<String> = None;

    for &(root_hkey, path, flags) in candidates {
        let root = RegKey::predef(root_hkey);
        let Ok(clsid_key) = root.open_subkey_with_flags(path, flags) else {
            continue;
        };
        if friendly_name.is_none() {
            friendly_name = read_reg_string(&clsid_key, "")
                .map(|s| resolve_indirect_string(&s))
                .filter(|s| !s.is_empty());
        }
        if dll_path.is_none() {
            if let Ok(inproc) = clsid_key.open_subkey_with_flags("InprocServer32", flags) {
                if let Some(raw_dll) = read_reg_string(&inproc, "") {
                    let expanded = expand_env_vars(&raw_dll);
                    let clean = expanded.trim_matches('"').trim().to_string();
                    if !clean.is_empty() {
                        dll_path = Some(clean);
                    }
                }
            } else if let Ok(local_srv) = clsid_key.open_subkey_with_flags("LocalServer32", flags) {
                if let Some(raw_srv) = read_reg_string(&local_srv, "") {
                    if let Some(target) = extract_command_target(&raw_srv) {
                        dll_path = Some(target);
                    }
                }
            }
        }
        if friendly_name.is_some() && dll_path.is_some() {
            break;
        }
    }

    (friendly_name, dll_path)
}

fn read_blocked_clsids(hive: winreg::HKEY) -> HashSet<String> {
    let mut blocked = HashSet::new();
    let root = RegKey::predef(hive);
    let path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked";
    for view in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
        if let Ok(key) = root.open_subkey_with_flags(path, KEY_READ | view) {
            for (name, _) in key.enum_values().filter_map(|v| v.ok()) {
                if let Some(clsid) = normalize_clsid(&name) {
                    blocked.insert(clsid);
                }
            }
        }
    }
    blocked
}

fn scan_shell_and_shellex(
    hive: RegistryHiveScope,
    blocked_clsids: &HashSet<String>,
    company_cache: &mut HashMap<String, String>,
) -> Vec<ContextMenuItem> {
    let mut items = Vec::new();
    let (root_hkey, hive_label) = hive_root_and_label(hive);
    let hive_lower = hive_label.to_ascii_lowercase();
    let root = RegKey::predef(root_hkey);
    let needs_elevation = hive == RegistryHiveScope::Hklm;

    for &(scope_key, scope_enum) in REG_SCOPES {
        // 1. 静态命令 shell
        let shell_subkey = format!(r"Software\Classes\{scope_key}\shell");
        if let Ok(shell_root) = root.open_subkey_with_flags(&shell_subkey, KEY_READ | KEY_WOW64_64KEY)
        {
            for verb in shell_root.enum_keys().filter_map(|k| k.ok()) {
                let Ok(verb_key) = shell_root.open_subkey_with_flags(&verb, KEY_READ | KEY_WOW64_64KEY)
                else {
                    continue;
                };
                let full_subkey = format!(r"{shell_subkey}\{verb}");
                let full_reg_path = format!(r"{hive_label}\{full_subkey}");

                let cmd_raw = verb_key
                    .open_subkey_with_flags("command", KEY_READ | KEY_WOW64_64KEY)
                    .ok()
                    .and_then(|ck| read_reg_string(&ck, ""));

                let delegate_clsid = verb_key
                    .open_subkey_with_flags("command", KEY_READ | KEY_WOW64_64KEY)
                    .ok()
                    .and_then(|ck| read_reg_string(&ck, "DelegateExecute"))
                    .or_else(|| read_reg_string(&verb_key, "ExplorerCommandHandler"))
                    .and_then(|s| normalize_clsid(&s));

                let has_subcommands = verb_key.get_raw_value("SubCommands").is_ok()
                    || verb_key
                        .open_subkey_with_flags("shell", KEY_READ | KEY_WOW64_64KEY)
                        .is_ok();

                if cmd_raw.is_none() && delegate_clsid.is_none() && !has_subcommands {
                    continue;
                }

                let mut file_path = String::new();
                let mut command_display = cmd_raw.clone().unwrap_or_default();
                let mut is_broken = false;
                let mut broken_reason = None;

                if let Some(ref raw_c) = cmd_raw {
                    if let Some(target) = extract_command_target(raw_c) {
                        file_path = target.clone();
                        let (exists, reason) = check_target_exists(&target);
                        if !exists {
                            is_broken = true;
                            broken_reason = reason;
                        }
                    }
                } else if let Some(ref clsid) = delegate_clsid {
                    let (_, dll) = lookup_clsid_info(clsid);
                    if let Some(d) = dll {
                        file_path = d.clone();
                        let (exists, reason) = check_target_exists(&d);
                        if !exists {
                            is_broken = true;
                            broken_reason = reason;
                        }
                    }
                    if command_display.is_empty() {
                        command_display = format!("COM Delegate: {clsid}");
                    }
                } else if let Some(icon_raw) = read_reg_string(&verb_key, "Icon") {
                    let icon_expanded = strip_resource_index(&expand_env_vars(&icon_raw));
                    if !icon_expanded.is_empty() {
                        file_path = icon_expanded;
                    }
                }

                let name = read_reg_string(&verb_key, "MUIVerb")
                    .map(|s| resolve_indirect_string(&s))
                    .or_else(|| {
                        read_reg_string(&verb_key, "").map(|s| resolve_indirect_string(&s))
                    })
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| verb.clone());

                let disabled_by = if verb_key.get_raw_value("LegacyDisable").is_ok() {
                    Some("legacyDisable".to_string())
                } else {
                    None
                };
                let enabled = disabled_by.is_none();
                let requires_shift = verb_key.get_raw_value("Extended").is_ok();

                let publisher = query_company_name_cached(&file_path, company_cache);
                let (is_system, delete_protected) = is_system_and_protected(
                    &ContextMenuKind::Shell,
                    &verb,
                    &file_path,
                    &publisher,
                    delegate_clsid.as_deref(),
                );

                items.push(ContextMenuItem {
                    id: format!("shell:{hive_lower}:{scope_key}:{verb}"),
                    name,
                    raw_key_name: verb,
                    scope: scope_enum,
                    kind: ContextMenuKind::Shell,
                    hive,
                    registry_path: full_reg_path,
                    file_path,
                    command: command_display,
                    clsid: delegate_clsid,
                    shared_clsid_count: 1,
                    publisher,
                    enabled,
                    disabled_by,
                    is_system,
                    delete_protected,
                    is_broken,
                    broken_reason,
                    requires_shift,
                    needs_elevation,
                });
            }
        }

        // 2. COM 扩展 shellex\ContextMenuHandlers
        let shellex_subkey = format!(r"Software\Classes\{scope_key}\shellex\ContextMenuHandlers");
        if let Ok(shellex_root) =
            root.open_subkey_with_flags(&shellex_subkey, KEY_READ | KEY_WOW64_64KEY)
        {
            for handler_name in shellex_root.enum_keys().filter_map(|k| k.ok()) {
                let Ok(handler_key) =
                    shellex_root.open_subkey_with_flags(&handler_name, KEY_READ | KEY_WOW64_64KEY)
                else {
                    continue;
                };
                let full_reg_path = format!(r"{hive_label}\{shellex_subkey}\{handler_name}");
                let default_val = read_reg_string(&handler_key, "").unwrap_or_default();

                let raw_clsid_candidate = if !default_val.is_empty() {
                    default_val.clone()
                } else {
                    handler_name.clone()
                };

                let disabled_by_dash = raw_clsid_candidate.trim().starts_with('-');
                let clsid = normalize_clsid(&raw_clsid_candidate);
                let Some(clsid_str) = clsid else {
                    // 部分占位空键既没有默认值，键名也不是 CLSID，不纳入（除非默认值像坏掉的 CLSID）
                    if default_val.contains('{') {
                        items.push(ContextMenuItem {
                            id: format!("shellex:{hive_lower}:{scope_key}:{handler_name}"),
                            name: handler_name.clone(),
                            raw_key_name: handler_name,
                            scope: scope_enum,
                            kind: ContextMenuKind::ShellEx,
                            hive,
                            registry_path: full_reg_path,
                            file_path: String::new(),
                            command: default_val,
                            clsid: None,
                            shared_clsid_count: 1,
                            publisher: String::new(),
                            enabled: !disabled_by_dash,
                            disabled_by: if disabled_by_dash {
                                Some("otherTool".to_string())
                            } else {
                                None
                            },
                            is_system: false,
                            delete_protected: false,
                            is_broken: true,
                            broken_reason: Some("无效的 COM CLSID 格式".to_string()),
                            requires_shift: false,
                            needs_elevation,
                        });
                    }
                    continue;
                };

                let (clsid_friendly, dll_opt) = lookup_clsid_info(&clsid_str);
                let file_path = dll_opt.unwrap_or_default();
                let (is_broken, broken_reason) = if file_path.is_empty() {
                    (true, Some(format!("未找到 CLSID {clsid_str} 对应的组件路径")))
                } else {
                    let (exists, reason) = check_target_exists(&file_path);
                    (!exists, reason)
                };

                let is_blocked = blocked_clsids.contains(&clsid_str);
                let disabled_by = if is_blocked {
                    Some("blocked".to_string())
                } else if disabled_by_dash {
                    Some("otherTool".to_string())
                } else {
                    None
                };
                let enabled = disabled_by.is_none();

                let friendly_name = if handler_name.starts_with('{') {
                    clsid_friendly.unwrap_or_else(|| handler_name.clone())
                } else if let Some(cf) = clsid_friendly {
                    if cf.len() > 2 && !cf.starts_with('{') {
                        format!("{handler_name} ({cf})")
                    } else {
                        handler_name.clone()
                    }
                } else {
                    handler_name.clone()
                };

                let publisher = query_company_name_cached(&file_path, company_cache);
                let (is_system, delete_protected) = is_system_and_protected(
                    &ContextMenuKind::ShellEx,
                    &handler_name,
                    &file_path,
                    &publisher,
                    Some(&clsid_str),
                );

                items.push(ContextMenuItem {
                    id: format!("shellex:{hive_lower}:{scope_key}:{handler_name}"),
                    name: friendly_name,
                    raw_key_name: handler_name,
                    scope: scope_enum,
                    kind: ContextMenuKind::ShellEx,
                    hive,
                    registry_path: full_reg_path,
                    file_path,
                    command: clsid_str.clone(),
                    clsid: Some(clsid_str),
                    shared_clsid_count: 1,
                    publisher,
                    enabled,
                    disabled_by,
                    is_system,
                    delete_protected,
                    is_broken,
                    broken_reason,
                    requires_shift: false,
                    needs_elevation,
                });
            }
        }
    }

    items
}

pub fn sendto_directory() -> Option<PathBuf> {
    std::env::var_os("APPDATA")
        .map(|a| PathBuf::from(a).join(r"Microsoft\Windows\SendTo"))
        .filter(|p| p.is_dir())
}

fn scan_sendto(company_cache: &mut HashMap<String, String>) -> Vec<ContextMenuItem> {
    let mut items = Vec::new();
    let Some(dir) = sendto_directory() else {
        return items;
    };
    let Ok(rd) = fs::read_dir(&dir) else {
        return items;
    };

    for entry in rd.flatten() {
        let path = entry.path();
        let file_name = entry.file_name().to_string_lossy().to_string();
        if file_name.eq_ignore_ascii_case("desktop.ini") {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_dir() {
            continue;
        }

        let enabled = (meta.file_attributes() & FILE_ATTRIBUTE_HIDDEN) == 0;
        let disabled_by = if enabled {
            None
        } else {
            Some("hiddenAttr".to_string())
        };

        let mut target_path = String::new();
        let mut is_broken = false;
        let mut broken_reason = None;

        if file_name.to_ascii_lowercase().ends_with(".lnk") {
            if let Ok(bytes) = fs::read(&path) {
                if let Some(target) = parse_lnk_local_target(&bytes) {
                    target_path = target.clone();
                    let (exists, reason) = check_target_exists(&target);
                    if !exists {
                        is_broken = true;
                        broken_reason = reason;
                    }
                }
            }
        }

        let display_name = path
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| file_name.clone());

        let publisher = query_company_name_cached(&target_path, company_cache);
        let (is_system, delete_protected) = is_system_and_protected(
            &ContextMenuKind::SendTo,
            &file_name,
            &target_path,
            &publisher,
            None,
        );

        let full_file_str = path.to_string_lossy().to_string();
        items.push(ContextMenuItem {
            id: format!("sendto:{}", file_name.to_ascii_lowercase()),
            name: display_name,
            raw_key_name: file_name,
            scope: ContextMenuScope::SendTo,
            kind: ContextMenuKind::SendTo,
            hive: RegistryHiveScope::UserDir,
            registry_path: String::new(),
            file_path: if target_path.is_empty() {
                full_file_str.clone()
            } else {
                target_path.clone()
            },
            command: full_file_str,
            clsid: None,
            shared_clsid_count: 1,
            publisher,
            enabled,
            disabled_by,
            is_system,
            delete_protected,
            is_broken,
            broken_reason,
            requires_shift: false,
            needs_elevation: false,
        });
    }
    items
}

pub const SHELLNEW_TRIGGERS: &[&str] = &["NullFile", "FileName", "Data", "Command"];
pub const SHELLNEW_DISABLED_PREFIX: &str = "_AppsAssistantDisabled_";

fn inspect_shellnew_key(
    classes_root: &RegKey,
    hive: RegistryHiveScope,
    ext: &str,
    progid: Option<&str>,
    shellnew_rel_subkey: &str,
    shellnew_key: &RegKey,
    company_cache: &mut HashMap<String, String>,
) -> Option<ContextMenuItem> {
    let mut active_triggers = Vec::new();
    let mut disabled_triggers = Vec::new();
    let mut trigger_detail = String::new();
    let mut template_file = String::new();

    for (val_name, val) in shellnew_key.enum_values().filter_map(|v| v.ok()) {
        if SHELLNEW_TRIGGERS
            .iter()
            .any(|t| t.eq_ignore_ascii_case(&val_name))
        {
            active_triggers.push(val_name.clone());
            if val_name.eq_ignore_ascii_case("FileName") || val_name.eq_ignore_ascii_case("Command")
            {
                let text = String::from_utf8_lossy(&val.bytes)
                    .trim_matches('\0')
                    .to_string();
                if !text.is_empty() && trigger_detail.is_empty() {
                    trigger_detail = format!("{val_name}: {text}");
                }
                if val_name.eq_ignore_ascii_case("Command") {
                    if let Some(t) = extract_command_target(&text) {
                        template_file = t;
                    }
                }
            } else if trigger_detail.is_empty() {
                trigger_detail = val_name.clone();
            }
        } else if let Some(orig) = val_name.strip_prefix(SHELLNEW_DISABLED_PREFIX) {
            if SHELLNEW_TRIGGERS.iter().any(|t| t.eq_ignore_ascii_case(orig)) {
                disabled_triggers.push(orig.to_string());
                if trigger_detail.is_empty() {
                    trigger_detail = format!("{orig} (已禁用)");
                }
            }
        }
    }

    if active_triggers.is_empty() && disabled_triggers.is_empty() {
        return None;
    }

    let enabled = !active_triggers.is_empty();
    let disabled_by = if enabled {
        None
    } else {
        Some("shellNewRenamed".to_string())
    };

    let (_, hive_label) = hive_root_and_label(hive);
    let hive_lower = hive_label.to_ascii_lowercase();
    let full_reg_path = format!(r"{hive_label}\Software\Classes\{shellnew_rel_subkey}");

    let type_friendly = progid
        .and_then(|pid| classes_root.open_subkey_with_flags(pid, KEY_READ | KEY_WOW64_64KEY).ok())
        .and_then(|pk| {
            read_reg_string(&pk, "FriendlyTypeName")
                .map(|s| resolve_indirect_string(&s))
                .or_else(|| read_reg_string(&pk, ""))
        })
        .filter(|s| !s.is_empty());

    let display_name = match type_friendly {
        Some(label) => format!("{label} ({ext})"),
        None => format!("新建 {ext} 文件"),
    };

    let mut is_broken = false;
    let mut broken_reason = None;
    if !template_file.is_empty() {
        let (exists, reason) = check_target_exists(&template_file);
        if !exists {
            is_broken = true;
            broken_reason = reason;
        }
    }

    let publisher = query_company_name_cached(&template_file, company_cache);
    let (is_system, _) = is_system_and_protected(
        &ContextMenuKind::ShellNew,
        ext,
        &template_file,
        &publisher,
        None,
    );

    Some(ContextMenuItem {
        id: format!("shellnew:{hive_lower}:{shellnew_rel_subkey}"),
        name: display_name,
        raw_key_name: ext.to_string(),
        scope: ContextMenuScope::ShellNew,
        kind: ContextMenuKind::ShellNew,
        hive,
        registry_path: full_reg_path,
        file_path: template_file,
        command: if trigger_detail.is_empty() {
            "ShellNew".to_string()
        } else {
            trigger_detail
        },
        clsid: None,
        shared_clsid_count: 1,
        publisher,
        enabled,
        disabled_by,
        is_system,
        delete_protected: matches!(ext.to_ascii_lowercase().as_str(), ".txt" | ".lnk"),
        is_broken,
        broken_reason,
        requires_shift: false,
        needs_elevation: hive == RegistryHiveScope::Hklm,
    })
}

fn scan_shellnew(
    hive: RegistryHiveScope,
    company_cache: &mut HashMap<String, String>,
) -> Vec<ContextMenuItem> {
    let mut items = Vec::new();
    let (root_hkey, _) = hive_root_and_label(hive);
    let root = RegKey::predef(root_hkey);
    let Ok(classes_root) = root.open_subkey_with_flags(r"Software\Classes", KEY_READ | KEY_WOW64_64KEY)
    else {
        return items;
    };

    for ext in classes_root.enum_keys().filter_map(|k| k.ok()) {
        if !ext.starts_with('.') || ext.len() <= 1 {
            continue;
        }
        let Ok(ext_key) = classes_root.open_subkey_with_flags(&ext, KEY_READ | KEY_WOW64_64KEY)
        else {
            continue;
        };
        let progid = read_reg_string(&ext_key, "");

        if let Ok(sn_key) = ext_key.open_subkey_with_flags("ShellNew", KEY_READ | KEY_WOW64_64KEY) {
            let rel = format!(r"{ext}\ShellNew");
            if let Some(item) = inspect_shellnew_key(
                &classes_root,
                hive,
                &ext,
                progid.as_deref(),
                &rel,
                &sn_key,
                company_cache,
            ) {
                items.push(item);
            }
        }

        if let Some(ref pid) = progid {
            if !pid.contains('\\') && !pid.is_empty() {
                if let Ok(pid_sub) = ext_key.open_subkey_with_flags(pid, KEY_READ | KEY_WOW64_64KEY)
                {
                    if let Ok(sn_key) =
                        pid_sub.open_subkey_with_flags("ShellNew", KEY_READ | KEY_WOW64_64KEY)
                    {
                        let rel = format!(r"{ext}\{pid}\ShellNew");
                        if let Some(item) = inspect_shellnew_key(
                            &classes_root,
                            hive,
                            &ext,
                            Some(pid),
                            &rel,
                            &sn_key,
                            company_cache,
                        ) {
                            items.push(item);
                        }
                    }
                }
            }
        }
    }

    items
}

pub fn get_win11_menu_style() -> Win11MenuStyle {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let build_number = hklm
        .open_subkey_with_flags(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            KEY_READ | KEY_WOW64_64KEY,
        )
        .ok()
        .and_then(|k| k.get_value::<String, _>("CurrentBuildNumber").ok())
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0);

    let is_windows11 = build_number >= 22000;
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let is_classic = hkcu
        .open_subkey_with_flags(
            r"Software\Classes\CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}\InprocServer32",
            KEY_READ | KEY_WOW64_64KEY,
        )
        .ok()
        .and_then(|k| k.get_value::<String, _>("").ok())
        .map(|v| v.is_empty())
        .unwrap_or(false);

    Win11MenuStyle {
        is_windows11,
        build_number,
        is_classic,
    }
}

pub fn get_self_integration_status() -> SelfIntegrationStatus {
    let current_exe_path = std::env::current_exe()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let reg_cmd = hkcu
        .open_subkey_with_flags(
            r"Software\Classes\*\shell\AppsAssistantShred\command",
            KEY_READ | KEY_WOW64_64KEY,
        )
        .ok()
        .and_then(|k| read_reg_string(&k, ""))
        .unwrap_or_default();

    let registered_exe_path = extract_command_target(&reg_cmd).unwrap_or_default();
    let dir_registered = hkcu
        .open_subkey_with_flags(
            r"Software\Classes\Directory\shell\AppsAssistantShred\command",
            KEY_READ | KEY_WOW64_64KEY,
        )
        .is_ok();

    let enabled = !registered_exe_path.is_empty() && dir_registered;
    let path_mismatch = enabled
        && !current_exe_path.is_empty()
        && !registered_exe_path.eq_ignore_ascii_case(&current_exe_path);

    SelfIntegrationStatus {
        enabled,
        registered_exe_path,
        current_exe_path,
        path_mismatch,
    }
}

pub fn scan_all_context_menus() -> ContextMenuScanReport {
    let start = Instant::now();
    let mut blocked_clsids = read_blocked_clsids(HKEY_CURRENT_USER);
    blocked_clsids.extend(read_blocked_clsids(HKEY_LOCAL_MACHINE));

    let mut company_cache = HashMap::new();
    let mut items = Vec::new();
    items.extend(scan_shell_and_shellex(
        RegistryHiveScope::Hkcu,
        &blocked_clsids,
        &mut company_cache,
    ));
    items.extend(scan_shell_and_shellex(
        RegistryHiveScope::Hklm,
        &blocked_clsids,
        &mut company_cache,
    ));
    items.extend(scan_sendto(&mut company_cache));
    items.extend(scan_shellnew(RegistryHiveScope::Hkcu, &mut company_cache));
    items.extend(scan_shellnew(RegistryHiveScope::Hklm, &mut company_cache));

    // 回填同 CLSID 挂载次数
    let mut clsid_counts: HashMap<String, usize> = HashMap::new();
    for item in &items {
        if let Some(ref c) = item.clsid {
            *clsid_counts.entry(c.clone()).or_insert(0) += 1;
        }
    }
    for item in &mut items {
        if let Some(ref c) = item.clsid {
            item.shared_clsid_count = *clsid_counts.get(c).unwrap_or(&1);
        }
    }

    // 失效置顶 -> 第三方优先 -> 名称排序
    items.sort_by(|a, b| {
        b.is_broken
            .cmp(&a.is_broken)
            .then_with(|| a.is_system.cmp(&b.is_system))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then_with(|| a.id.cmp(&b.id))
    });

    ContextMenuScanReport {
        items,
        win11_style: get_win11_menu_style(),
        self_integration: get_self_integration_status(),
        is_elevated: elevation::is_process_elevated(),
        scanned_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        duration_ms: start.elapsed().as_millis() as u64,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_command_targets_accurately() {
        assert_eq!(
            extract_command_target(r#""C:\Program Files\7-Zip\7zFM.exe" "%1""#),
            Some(r"C:\Program Files\7-Zip\7zFM.exe".to_string())
        );
        assert_eq!(
            extract_command_target(r#"C:\Program Files\Foo App\foo.exe "%1""#),
            Some(r"C:\Program Files\Foo App\foo.exe".to_string())
        );
        assert_eq!(
            extract_command_target(r#"rundll32.exe "C:\Tools\myext.dll",OpenMenu %1"#),
            Some(r"C:\Tools\myext.dll".to_string())
        );
        assert_eq!(
            extract_command_target(r"notepad.exe %1"),
            Some("notepad.exe".to_string())
        );
        assert_eq!(
            strip_resource_index(r#""C:\Windows\System32\shell32.dll",-31233"#),
            r"C:\Windows\System32\shell32.dll".to_string()
        );
    }

    #[test]
    fn bare_system_commands_are_not_marked_broken() {
        let (exists, reason) = check_target_exists("notepad.exe");
        assert!(exists, "notepad.exe should resolve: {reason:?}");
        let (exists2, reason2) = check_target_exists("cmd.exe");
        assert!(exists2, "cmd.exe should resolve: {reason2:?}");
        let (missing, _) = check_target_exists(r"C:\__NonExistent_Test_Dir_9876__\ghost.exe");
        assert!(!missing);
    }

    #[test]
    fn parses_minimal_lnk_local_base_path() {
        // 构造最小合法 Shell Link 二进制流：Header(76) + LinkInfo
        let mut data = vec![0u8; 76];
        data[0..4].copy_from_slice(&76u32.to_le_bytes()); // HeaderSize
        data[20..24].copy_from_slice(&0x02u32.to_le_bytes()); // HasLinkInfo

        let target = b"C:\\Tools\\Demo.exe\0";
        let link_info_header_size = 28u32;
        let local_base_offset = link_info_header_size;
        let link_info_size = link_info_header_size + target.len() as u32;

        let mut li = vec![0u8; link_info_size as usize];
        li[0..4].copy_from_slice(&link_info_size.to_le_bytes());
        li[4..8].copy_from_slice(&link_info_header_size.to_le_bytes());
        li[8..12].copy_from_slice(&0x01u32.to_le_bytes()); // VolumeIDAndLocalBasePath
        li[16..20].copy_from_slice(&local_base_offset.to_le_bytes());
        li[local_base_offset as usize..].copy_from_slice(target);
        data.extend_from_slice(&li);

        assert_eq!(
            parse_lnk_local_target(&data),
            Some(r"C:\Tools\Demo.exe".to_string())
        );

        // 畸形短数据安全返回 None，不 panic
        assert_eq!(parse_lnk_local_target(&[0x4C, 0x00, 0x00]), None);
    }
}
