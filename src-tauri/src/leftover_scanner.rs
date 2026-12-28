use crate::models::{ConfidenceLevel, InstalledApp, LeftoverItem, LeftoverKind, LeftoverScanTarget};
use crate::process_lock::{find_locking_processes_with_snapshot, ProcessSnapshot};
use crate::safety::{
    clean_app_display_name, expand_env_vars, extract_search_tokens, is_protected_path,
    is_protected_registry_path, normalize_win_path,
};
use crate::scanner_apps::calc_dir_size_bounded;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;
use walkdir::WalkDir;
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY};
use winreg::RegKey;

/// 整轮残留扫描共用的进程表快照，首次真正需要查占用时才采集
/// （无命中目录时不白刷一遍进程表），之后所有命中目录复用同一份，
/// 不再逐目录全量刷新。
struct LazyProcessSnapshot {
    snapshot: Option<ProcessSnapshot>,
}

impl LazyProcessSnapshot {
    fn new() -> Self {
        Self { snapshot: None }
    }

    fn locking_processes(&mut self, path: &Path) -> Vec<crate::models::LockingProcess> {
        let snapshot = self.snapshot.get_or_insert_with(ProcessSnapshot::capture);
        find_locking_processes_with_snapshot(path, snapshot)
    }
}

fn matches_exact_token(candidate: &str, token: &str) -> bool {
    let c = candidate.trim().to_lowercase();
    let t = token.trim().to_lowercase();
    if t.is_empty() {
        return false;
    }
    c == t || c.replace(' ', "") == t.replace(' ', "")
}

fn matches_fuzzy_token(candidate: &str, token: &str) -> bool {
    let c = candidate.trim().to_lowercase();
    let t = token.trim().to_lowercase();
    t.chars().count() >= 5 && c.contains(&t)
}

/// A character that would extend the final path component of a match:
/// `Foo` followed by one of these is really `FooBar` / `Foo-1` / `Foo.bak`
/// / `Foo Bar`, a different directory. Space counts as a continuation,
/// NOT a boundary: directory names contain spaces, so `...\Foo Bar\app.exe`
/// must not match install dir `...\Foo`. Only characters that cannot
/// appear in a Windows file name (`\ / : * ? " < > |`), the PATH-list
/// separator `;`, control chars and end-of-string are boundaries.
fn is_path_component_continuation(c: char) -> bool {
    !matches!(c, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | ';')
        && !c.is_control()
}

/// 前置边界：命中点之前若紧贴着能延长路径分量的字符，说明 needle
/// 只是更长分量/路径的后缀（如相对 needle `foo` 命中 `my foo`、
/// 盘符 needle 命中 `xc:\foo`），不是对该安装目录的引用。
/// 盘符/UNC 形式的 needle 前面空格是命令行分隔符，放行；
/// 相对 needle 前面空格可能是 `My Foo` 分量的一部分，不放行。
fn prev_char_is_boundary(prev: Option<char>, needle_is_absolute: bool) -> bool {
    match prev {
        None => true,
        Some(c) => {
            if needle_is_absolute {
                // `xc:\foo` / `x-c:\foo` 是另一个盘符/分量；
                // 空格、引号、`=`、`;`、`(` 等是分隔符。
                !(c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '+'))
            } else {
                !is_path_component_continuation(c)
            }
        }
    }
}

fn needle_is_absolute(needle: &str) -> bool {
    let b = needle.as_bytes();
    (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\')
        || needle.starts_with(r"\\")
}

/// Does `haystack` reference the install directory `install_norm` itself or
/// something under it? Plain substring search is not enough: an entry
/// pointing at `...\FooBar\app.exe` contains `...\Foo` as a substring but
/// belongs to a different app, so every hit needs a path boundary on
/// BOTH sides (see `is_path_component_continuation` /
/// `prev_char_is_boundary`), and a following space is not a boundary
/// (`Foo Bar` is a different directory). Both sides are env-expanded
/// first so `%ProgramFiles%\Foo` matches `C:\Program Files\Foo` and
/// vice versa. Used for startup entries, App Paths and scheduled tasks.
fn contains_install_path(haystack: &str, install_norm: &str) -> bool {
    let needle = expand_env_vars(install_norm.trim())
        .trim()
        .trim_matches('"')
        .trim_end_matches(['\\', '/'])
        .to_lowercase()
        .replace('/', "\\");
    if needle.is_empty() {
        return false;
    }
    let hay = expand_env_vars(haystack).to_lowercase().replace('/', "\\");
    let absolute = needle_is_absolute(&needle);
    hay.match_indices(&needle).any(|(idx, _)| {
        let prev_ok = prev_char_is_boundary(hay[..idx].chars().next_back(), absolute);
        let next_ok = hay[idx + needle.len()..]
            .chars()
            .next()
            .map_or(true, |c| !is_path_component_continuation(c));
        prev_ok && next_ok
    })
}

fn contains_bytes_case_insensitive(haystack: &[u8], needle_lower_ascii: &[u8]) -> bool {
    if needle_lower_ascii.is_empty() || haystack.len() < needle_lower_ascii.len() {
        return false;
    }
    haystack.windows(needle_lower_ascii.len()).enumerate().any(|(i, w)| {
        if !w
            .iter()
            .zip(needle_lower_ascii.iter())
            .all(|(a, b)| a.to_ascii_lowercase() == *b)
        {
            return false;
        }
        // Path boundary after the hit: Foo must not match FooBar or
        // "Foo Bar" (space is a component continuation, not a boundary).
        // No prev-side check here: in the .lnk binary layout the bytes
        // before a path string are length/offset fields, not path text,
        // so a prev-boundary test would reject real shortcuts. The
        // prev-boundary rule applies to text matching
        // (contains_install_path) where the preceding char is real text.
        match haystack.get(i + needle_lower_ascii.len()) {
            None => true,
            Some(&next) => {
                !(next == b' '
                    || next.is_ascii_alphanumeric()
                    || matches!(
                        next,
                        b'_' | b'-' | b'.' | b'+' | b'!' | b'#' | b'$' | b'%' | b'&'
                            | b'\'' | b'(' | b')' | b',' | b'@' | b'^' | b'`' | b'~'
                            | b'{' | b'}' | b'[' | b']' | b'='
                    )
                    || next >= 0x80)
            }
        }
    })
}

/// Best-effort check whether a Windows .lnk shortcut references the target install path.
fn lnk_points_to_dir(lnk_path: &Path, install_norm: &str) -> bool {
    if install_norm.is_empty() {
        return false;
    }
    let Ok(bytes) = fs::read(lnk_path) else {
        return false;
    };
    if bytes.len() > 512 * 1024 {
        return false;
    }
    let ascii_needle = install_norm.as_bytes();
    if contains_bytes_case_insensitive(&bytes, ascii_needle) {
        return true;
    }
    // Check UTF-16LE encoding inside .lnk
    let utf16_needle: Vec<u8> = install_norm
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    if utf16_needle.len() <= bytes.len() {
        let needle_lower: Vec<u16> = install_norm
            .to_lowercase()
            .encode_utf16()
            .collect();
        // Fast scan aligned by 1 byte
        let nbytes = needle_lower.len() * 2;
        if bytes.len() >= nbytes {
            let max_i = bytes.len() - nbytes;
            for i in 0..=max_i {
                let mut ok = true;
                for (k, &ch) in needle_lower.iter().enumerate() {
                    let lo = bytes[i + k * 2];
                    let hi = bytes[i + k * 2 + 1];
                    let val = u16::from_le_bytes([lo, hi]);
                    let val_low = if val < 128 {
                        (val as u8).to_ascii_lowercase() as u16
                    } else {
                        val
                    };
                    if val_low != ch {
                        ok = false;
                        break;
                    }
                }
                if ok {
                    // Path boundary after the hit: Foo must not match FooBar.
                    let next_idx = i + nbytes;
                    if next_idx + 1 >= bytes.len() {
                        return true;
                    }
                    let next_val =
                        u16::from_le_bytes([bytes[next_idx], bytes[next_idx + 1]]);
                    let boundary = match char::from_u32(next_val as u32) {
                        Some(c) => !is_path_component_continuation(c),
                        // Surrogate half etc.: treat as component continuation.
                        None => false,
                    };
                    if boundary {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn scan_data_root(
    root: &Path,
    label: &str,
    is_temp: bool,
    app_tokens: &[String],
    publisher_tokens: &[String],
    seen: &mut HashSet<String>,
    out: &mut Vec<LeftoverItem>,
    processes: &mut LazyProcessSnapshot,
) {
    if !root.is_dir() || app_tokens.is_empty() {
        return;
    }
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };

    for entry in entries.filter_map(|e| e.ok()) {
        let path = entry.path();
        let Ok(file_name) = entry.file_name().into_string() else {
            continue;
        };
        if is_protected_path(&path) {
            continue;
        }
        let norm = normalize_win_path(&path);

        // Level 1 match: direct child matches app token
        let mut matched = false;
        for tok in app_tokens {
            if matches_exact_token(&file_name, tok) {
                if seen.insert(norm.clone()) {
                    let is_dir = path.is_dir();
                    let size = calc_dir_size_bounded(&path, 10_000);
                    let conf = if is_temp {
                        ConfidenceLevel::Medium
                    } else {
                        ConfidenceLevel::High
                    };
                    out.push(LeftoverItem {
                        id: Uuid::new_v4().to_string(),
                        kind: if is_dir {
                            LeftoverKind::Directory
                        } else {
                            LeftoverKind::File
                        },
                        path: path.to_string_lossy().to_string(),
                        registry_value_name: None,
                        size_bytes: size,
                        confidence: conf.clone(),
                        reason: format!("在 {label} 中精确匹配应用名「{tok}」"),
                        selected_by_default: conf == ConfidenceLevel::High,
                        locked_by: processes.locking_processes(&path),
                    });
                }
                matched = true;
                break;
            }
        }
        if matched {
            continue;
        }

        // Level 2 match: <Publisher>\<AppToken>
        if path.is_dir() && publisher_tokens.iter().any(|p| matches_exact_token(&file_name, p)) {
            if let Ok(sub_entries) = fs::read_dir(&path) {
                for sub in sub_entries.filter_map(|e| e.ok()) {
                    let sub_path = sub.path();
                    if is_protected_path(&sub_path) {
                        continue;
                    }
                    let Ok(sub_name) = sub.file_name().into_string() else {
                        continue;
                    };
                    if let Some(tok) = app_tokens.iter().find(|t| matches_exact_token(&sub_name, t)) {
                        let sub_norm = normalize_win_path(&sub_path);
                        if seen.insert(sub_norm) {
                            let is_dir = sub_path.is_dir();
                            let size = calc_dir_size_bounded(&sub_path, 10_000);
                            out.push(LeftoverItem {
                                id: Uuid::new_v4().to_string(),
                                kind: if is_dir {
                                    LeftoverKind::Directory
                                } else {
                                    LeftoverKind::File
                                },
                                path: sub_path.to_string_lossy().to_string(),
                                registry_value_name: None,
                                size_bytes: size,
                                confidence: ConfidenceLevel::High,
                                reason: format!(
                                    "在 {label} 厂商目录「{file_name}」下精确匹配应用名「{tok}」"
                                ),
                                selected_by_default: true,
                                locked_by: processes.locking_processes(&sub_path),
                            });
                        }
                    }
                }
            }
            continue;
        }

        // Fuzzy match (Medium confidence, unchecked by default)
        if let Some(tok) = app_tokens.iter().find(|t| matches_fuzzy_token(&file_name, t)) {
            if seen.insert(norm) {
                let is_dir = path.is_dir();
                let size = calc_dir_size_bounded(&path, 5_000);
                out.push(LeftoverItem {
                    id: Uuid::new_v4().to_string(),
                    kind: if is_dir {
                        LeftoverKind::Directory
                    } else {
                        LeftoverKind::File
                    },
                    path: path.to_string_lossy().to_string(),
                    registry_value_name: None,
                    size_bytes: size,
                    confidence: ConfidenceLevel::Medium,
                    reason: format!("在 {label} 中模糊包含关键字「{tok}」，请人工确认"),
                    selected_by_default: false,
                    locked_by: processes.locking_processes(&path),
                });
            }
        }
    }
}

fn scan_shortcuts(
    dir: &Path,
    label: &str,
    install_norm: &str,
    app_tokens: &[String],
    seen: &mut HashSet<String>,
    out: &mut Vec<LeftoverItem>,
    processes: &mut LazyProcessSnapshot,
) {
    if !dir.is_dir() {
        return;
    }
    for entry in WalkDir::new(dir)
        .max_depth(4)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
    {
        let p = entry.path();
        if p.extension().and_then(|s| s.to_str()).map(|s| s.eq_ignore_ascii_case("lnk")) != Some(true) {
            continue;
        }
        let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        let norm = normalize_win_path(p);
        let points_to_install = lnk_points_to_dir(p, install_norm);
        let name_hit = app_tokens
            .iter()
            .find(|t| matches_exact_token(stem, t) || matches_fuzzy_token(stem, t));

        if points_to_install || name_hit.is_some() {
            if seen.insert(norm) {
                let conf = if points_to_install {
                    ConfidenceLevel::High
                } else {
                    ConfidenceLevel::Medium
                };
                let reason = if points_to_install {
                    format!("{label}快捷方式指向已卸载软件的安装目录")
                } else {
                    format!("{label}快捷方式名称匹配「{}」", name_hit.unwrap())
                };
                let size = fs::metadata(p).map(|m| m.len()).unwrap_or(0);
                out.push(LeftoverItem {
                    id: Uuid::new_v4().to_string(),
                    kind: LeftoverKind::Shortcut,
                    path: p.to_string_lossy().to_string(),
                    registry_value_name: None,
                    size_bytes: size,
                    confidence: conf.clone(),
                    reason,
                    selected_by_default: conf == ConfidenceLevel::High,
                    locked_by: processes.locking_processes(p),
                });
            }
        }
    }
}

fn scan_registry_software_node(
    hive_label: &str,
    hkey_root: winreg::HKEY,
    base: &str,
    flags: u32,
    app_tokens: &[String],
    publisher_tokens: &[String],
    seen: &mut HashSet<String>,
    out: &mut Vec<LeftoverItem>,
) {
    let root = RegKey::predef(hkey_root);
    let Ok(sw) = root.open_subkey_with_flags(base, flags) else {
        return;
    };
    for name in sw.enum_keys().filter_map(|k| k.ok()) {
        let subkey = format!(r"{base}\{name}");
        let full = format!(r"{hive_label}\{subkey}");
        let norm = full.to_lowercase();

        if let Some(tok) = app_tokens.iter().find(|t| matches_exact_token(&name, t)) {
            if !is_protected_registry_path(hive_label, &subkey) && seen.insert(norm) {
                out.push(LeftoverItem {
                    id: Uuid::new_v4().to_string(),
                    kind: LeftoverKind::RegistryKey,
                    path: full,
                    registry_value_name: None,
                    size_bytes: 0,
                    confidence: ConfidenceLevel::High,
                    reason: format!("注册表项名称精确匹配应用名「{tok}」"),
                    selected_by_default: true,
                    locked_by: Vec::new(),
                });
            }
            continue;
        }

        // Publisher\AppName level 2
        if publisher_tokens.iter().any(|p| matches_exact_token(&name, p)) {
            if let Ok(pub_key) = sw.open_subkey_with_flags(&name, flags) {
                for sub_name in pub_key.enum_keys().filter_map(|k| k.ok()) {
                    if let Some(tok) = app_tokens.iter().find(|t| matches_exact_token(&sub_name, t)) {
                        let deep_sub = format!(r"{base}\{name}\{sub_name}");
                        let deep_full = format!(r"{hive_label}\{deep_sub}");
                        let deep_norm = deep_full.to_lowercase();
                        if !is_protected_registry_path(hive_label, &deep_sub) && seen.insert(deep_norm) {
                            out.push(LeftoverItem {
                                id: Uuid::new_v4().to_string(),
                                kind: LeftoverKind::RegistryKey,
                                path: deep_full,
                                registry_value_name: None,
                                size_bytes: 0,
                                confidence: ConfidenceLevel::High,
                                reason: format!("厂商注册表项「{name}」下精确匹配应用名「{tok}」"),
                                selected_by_default: true,
                                locked_by: Vec::new(),
                            });
                        }
                    }
                }
            }
        }
    }
}

fn scan_run_startup_entries(
    hive_label: &str,
    hkey_root: winreg::HKEY,
    subkey: &str,
    flags: u32,
    install_norm: &str,
    seen: &mut HashSet<String>,
    out: &mut Vec<LeftoverItem>,
) {
    // Run 与 RunOnce 共用同一扫描：RunOnce 是一次性启动项，
    // 卸载残留同样要清（旧版只扫 Run，RunOnce 残留漏报）。
    let is_run_once = subkey.to_lowercase().ends_with("runonce");
    if install_norm.is_empty() {
        return;
    }
    let root = RegKey::predef(hkey_root);
    let Ok(key) = root.open_subkey_with_flags(subkey, flags) else {
        return;
    };
    for (val_name, val) in key.enum_values().filter_map(|r| r.ok()) {
        let data = String::from_utf8_lossy(&val.bytes).replace('\0', "").to_lowercase();
        let data_utf16: String = {
            if val.bytes.len() >= 2 && val.bytes.len() % 2 == 0 {
                let u16s: Vec<u16> = val
                    .bytes
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                String::from_utf16_lossy(&u16s).trim_end_matches('\0').to_lowercase()
            } else {
                String::new()
            }
        };
        if contains_install_path(&data, install_norm)
            || contains_install_path(&data_utf16, install_norm)
        {
            let full = format!(r"{hive_label}\{subkey}");
            let dedup = format!("{}::{}", full.to_lowercase(), val_name.to_lowercase());
            if seen.insert(dedup) {
                out.push(LeftoverItem {
                    id: Uuid::new_v4().to_string(),
                    kind: LeftoverKind::StartupEntry,
                    path: full,
                    registry_value_name: Some(val_name.clone()),
                    size_bytes: 0,
                    confidence: ConfidenceLevel::High,
                    reason: if is_run_once {
                        format!("一次性启动项（RunOnce）「{val_name}」指向原安装目录")
                    } else {
                        format!("开机自启项「{val_name}」指向原安装目录")
                    },
                    selected_by_default: true,
                    locked_by: Vec::new(),
                });
            }
        }
    }
}

fn scan_app_paths(
    install_norm: &str,
    seen: &mut HashSet<String>,
    out: &mut Vec<LeftoverItem>,
) {
    if install_norm.is_empty() {
        return;
    }
    // App Paths 三处都要扫：HKCU（每用户安装）、HKLM 64 位视图、
    // HKLM WOW6432Node（32 位应用）。旧版只扫 HKLM 64 位，
    // 每用户/32 位应用的 App Paths 残留漏报。
    let locations: [(&str, winreg::HKEY, &str, u32); 3] = [
        (
            "HKCU",
            HKEY_CURRENT_USER,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
            KEY_READ | KEY_WOW64_64KEY,
        ),
        (
            "HKLM",
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
            KEY_READ | KEY_WOW64_64KEY,
        ),
        (
            "HKLM",
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths",
            KEY_READ | KEY_WOW64_32KEY,
        ),
    ];
    for (hive_label, hkey_root, base, flags) in locations {
        let root = RegKey::predef(hkey_root);
        let Ok(app_paths) = root.open_subkey_with_flags(base, flags) else {
            continue;
        };
        for name in app_paths.enum_keys().filter_map(|k| k.ok()) {
            if let Ok(k) = app_paths.open_subkey_with_flags(&name, flags) {
                // 值可能是 REG_EXPAND_SZ（%ProgramFiles%\...），
                // contains_install_path 内部统一展开后再比。
                let default_val = k.get_value::<String, _>("").unwrap_or_default();
                let path_val = k.get_value::<String, _>("Path").unwrap_or_default();
                if contains_install_path(&default_val, install_norm)
                    || contains_install_path(&path_val, install_norm)
                {
                    let subkey = format!(r"{base}\{name}");
                    let full = format!(r"{hive_label}\{subkey}");
                    if !is_protected_registry_path(hive_label, &subkey)
                        && seen.insert(full.to_lowercase())
                    {
                        out.push(LeftoverItem {
                            id: Uuid::new_v4().to_string(),
                            kind: LeftoverKind::RegistryKey,
                            path: full,
                            registry_value_name: None,
                            size_bytes: 0,
                            confidence: ConfidenceLevel::High,
                            reason: format!("App Paths 注册项「{name}」指向原安装目录"),
                            selected_by_default: true,
                            locked_by: Vec::new(),
                        });
                    }
                }
            }
        }
    }
}

fn scan_scheduled_tasks(
    install_norm: &str,
    seen: &mut HashSet<String>,
    out: &mut Vec<LeftoverItem>,
) {
    if install_norm.is_empty() {
        return;
    }
    // 系统目录不写死 C:\Windows：按 %SystemRoot%/%WINDIR% 解析
    // （系统装在其它盘时旧版整段漏扫），都缺失才回退默认位置。
    let system_root = std::env::var("SystemRoot")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| std::env::var("WINDIR").ok().filter(|v| !v.trim().is_empty()))
        .map(|v| expand_env_vars(v.trim()))
        .unwrap_or_else(|| r"C:\Windows".to_string());
    let tasks_dir = PathBuf::from(system_root).join(r"System32\Tasks");
    if !tasks_dir.is_dir() {
        return;
    }
    // 深度放宽：厂商任务常嵌在 \厂商\产品\子目录\任务（深度 4+），
    // 旧版 max_depth(3) 漏报。Microsoft 系统子树仍整棵跳过；
    // 总量设上限防异常目录拖死扫描。
    let mut scanned_files = 0usize;
    for entry in WalkDir::new(&tasks_dir)
        .max_depth(10)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            !(e.depth() == 1 && name.eq_ignore_ascii_case("Microsoft"))
        })
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
    {
        scanned_files += 1;
        if scanned_files > 10_000 {
            break;
        }
        let p = entry.path();
        let Ok(bytes) = fs::read(p) else {
            continue;
        };
        if bytes.len() > 256 * 1024 {
            continue;
        }
        let xml_lower = if bytes.starts_with(&[0xFF, 0xFE]) {
            let u16s: Vec<u16> = bytes[2..]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&u16s).to_lowercase()
        } else {
            String::from_utf8_lossy(&bytes).to_lowercase()
        };
        // XML 实体还原后再匹配，否则 &quot; 的 & 会被当成分量延续
        let xml_unescaped = xml_lower
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&amp;", "&");
        if contains_install_path(&xml_unescaped, install_norm) {
            let rel = p
                .strip_prefix(&tasks_dir)
                .map(|r| format!(r"\{}", r.to_string_lossy()))
                .unwrap_or_default();
            if !rel.is_empty() && seen.insert(format!("task:{}", rel.to_lowercase())) {
                out.push(LeftoverItem {
                    id: Uuid::new_v4().to_string(),
                    kind: LeftoverKind::ScheduledTask,
                    path: rel,
                    registry_value_name: None,
                    size_bytes: bytes.len() as u64,
                    confidence: ConfidenceLevel::High,
                    reason: "计划任务 XML 的执行命令引用了原安装目录".to_string(),
                    selected_by_default: true,
                    locked_by: Vec::new(),
                });
            }
        }
    }
}

/// 从 LeftoverScanTarget 重建后端签发的 app id（与 scanner_apps
/// 的 id 格式约定一致：win32:{hive}:{view}:{卸载子键名}）。
/// 目标结构本身不带 id 字段，共享判断排除自身只能靠这个重建 id
/// + 注册表全路径，二者都是身份标识；绝不能按名称排除——
/// 同名多版本（Python 3.11/3.12、VC++ x86/x64）正是要识别的
/// 共享方，按名排除会把它们全跳过、误判为不共享。
fn target_app_id(target: &LeftoverScanTarget) -> Option<String> {
    let hive = target.registry_hive.trim().to_uppercase();
    let subkey = target.registry_subkey.trim().trim_matches('\\');
    if hive.is_empty() || subkey.is_empty() {
        return None;
    }
    let view = target.registry_view.trim();
    let view = if view.is_empty() {
        // view 缺失时按子键路径推断：含 WOW6432Node 为 32 位视图
        if subkey.to_lowercase().contains("wow6432node") {
            "32"
        } else {
            "64"
        }
    } else {
        view
    };
    let sub_name = subkey.rsplit('\\').next().unwrap_or(subkey);
    Some(format!("win32:{hive}:{view}:{sub_name}"))
}

/// 某条已装记录是否就是目标自身（按 id / 注册表全路径判定，
/// 不按名称）。Store 应用目标只有 package_family_name，
/// 同 family 可能有多个版本共存，不能凭 family 认自身，
/// 由 shared_sibling 的计数逻辑单独处理。
fn is_self_record(target: &LeftoverScanTarget, app: &InstalledApp) -> bool {
    if let Some(id) = target_app_id(target) {
        if app.id.eq_ignore_ascii_case(&id) {
            return true;
        }
    }
    let tgt_reg = target.registry_full_path.trim().to_lowercase();
    if !tgt_reg.is_empty()
        && !app.registry_full_path.trim().is_empty()
        && app.registry_full_path.trim().to_lowercase() == tgt_reg
    {
        return true;
    }
    false
}

fn expanded_install_norm(raw: &str) -> String {
    let expanded = expand_env_vars(raw.trim().trim_matches('"'));
    if expanded.trim().is_empty() {
        return String::new();
    }
    normalize_win_path(Path::new(expanded.trim()))
}

/// 同名多版本/同产品兄弟判定：仍有另一个版本/副本装着时，
/// AppData、厂商注册表键、快捷方式等按名匹配的残留很可能与
/// 兄弟版本共享，删除会伤到还在用的版本，必须降级默认不勾。
/// 返回兄弟的展示名（用于 reason 标注），无兄弟返回 None。
///
/// 兄弟认定（排除自身按 id，不按名）：
/// - 清洗后应用名相同（版本号/架构后缀已剥离），或
/// - app token 有交集（同产品不同命名），或
/// - Store 同 package_family_name 且记录数 >1（多版本共存）。
/// 完全同名+同安装目录的重复注册记录视为同一安装，不算兄弟。
pub fn shared_sibling(
    target: &LeftoverScanTarget,
    other_apps: &[InstalledApp],
) -> Option<String> {
    let target_cleaned = clean_app_display_name(&target.app_name).to_lowercase();
    let target_tokens: HashSet<String> = extract_search_tokens(
        &target.app_name,
        &target.publisher,
        &target.install_location,
        &target.extra_keywords,
    )
    .app_tokens
    .iter()
    .map(|t| t.to_lowercase())
    .collect();
    let target_install_norm = expanded_install_norm(&target.install_location);
    let target_family = target.package_family_name.trim().to_lowercase();
    let family_count = if target_family.is_empty() {
        0
    } else {
        other_apps
            .iter()
            .filter(|a| a.package_family_name.trim().to_lowercase() == target_family)
            .count()
    };

    for app in other_apps {
        if is_self_record(target, app) {
            continue;
        }
        // Store 多版本：同 family 记录超过 1 条说明除自身外还有版本
        if !target_family.is_empty()
            && family_count > 1
            && app.package_family_name.trim().to_lowercase() == target_family
        {
            return Some(format!("{} {}", app.name.trim(), app.version.trim()).trim().to_string());
        }
        let same_cleaned_name = !target_cleaned.is_empty()
            && clean_app_display_name(&app.name).to_lowercase() == target_cleaned;
        let app_tokens: HashSet<String> = extract_search_tokens(
            &app.name,
            &app.publisher,
            &app.install_location,
            &[],
        )
        .app_tokens
        .iter()
        .map(|t| t.to_lowercase())
        .collect();
        let token_overlap = !target_tokens.is_empty()
            && target_tokens.intersection(&app_tokens).next().is_some();
        if !same_cleaned_name && !token_overlap {
            continue;
        }
        // 重复注册（同名同目录，如 HKLM/HKCU 双登记）是同一安装，
        // 不是兄弟版本；同名但目录不同/版本不同才是共享方。
        let other_install_norm = expanded_install_norm(&app.install_location);
        let duplicate_registration = app.name.trim().eq_ignore_ascii_case(target.app_name.trim())
            && !target_install_norm.is_empty()
            && other_install_norm == target_install_norm;
        if duplicate_registration {
            continue;
        }
        let label = format!("{} {}", app.name.trim(), app.version.trim())
            .trim()
            .to_string();
        return Some(label);
    }
    None
}

/// Prevent treating a directory still owned by another installed app as a leftover.
/// 排除自身按 id（见 target_app_id），同名多版本不再被跳过：
/// 兄弟版本装在同一/父子目录时该目录仍归兄弟所有，整目录不报残留。
pub fn is_install_dir_shared(
    install_norm: &str,
    target: &LeftoverScanTarget,
    other_apps: &[InstalledApp],
) -> bool {
    if install_norm.is_empty() {
        return false;
    }
    for app in other_apps {
        if is_self_record(target, app) {
            continue;
        }
        if app.install_location.trim().is_empty() {
            continue;
        }
        let other_norm = expanded_install_norm(&app.install_location);
        if other_norm.is_empty() {
            continue;
        }
        // 重复注册（同名同目录）是同一安装，不构成共享
        if other_norm == install_norm
            && app.name.trim().eq_ignore_ascii_case(target.app_name.trim())
        {
            continue;
        }
        if other_norm == install_norm
            || other_norm.starts_with(&(install_norm.to_string() + "\\"))
            || install_norm.starts_with(&(other_norm.clone() + "\\"))
        {
            return true;
        }
    }
    false
}

/// 绿色单 exe / 共享容器目录评估：返回 Some(原因) 表示安装目录
/// 疑似不是该软件专属目录，整目录只能降级默认不勾。
///
/// 背景：绿色软件用户选单个 exe 时 scanner 把父目录当
/// install_location（如 D:\Tools\Foo.exe -> D:\Tools），
/// 若按整目录默认勾选删除，会连带删掉同目录其它软件/文件。
/// leftover 侧无法确知来源，用启发式降级并标注：
/// - 目录名是通用容器名（Tools/Downloads/软件…）；
/// - 顶层有多个与该应用无关的 exe（共享容器）；
/// - 无注册表/Store 登记（绿色/手动目标）且只有一个顶层 exe，
///   且 exe 名与目录名/应用名对不上（单 exe 借住在别人目录）。
fn assess_shared_container_dir(
    install_path: &Path,
    target: &LeftoverScanTarget,
    name_tokens: &[String],
) -> Option<String> {
    if !install_path.is_dir() {
        return None;
    }
    let leaf = install_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string();
    let leaf_low = leaf.trim().to_lowercase();
    let generic_leaf = matches!(
        leaf_low.as_str(),
        "tools" | "tool" | "downloads" | "download" | "desktop" | "documents"
            | "programs" | "apps" | "app" | "applications" | "application"
            | "software" | "bin" | "portable" | "green" | "utilities"
            | "utils" | "common" | "shared" | "data" | "temp" | "tmp"
            | "new folder" | "工具" | "软件" | "下载" | "桌面" | "文档"
            | "绿色软件" | "常用软件"
    );

    let compact = |s: &str| {
        s.to_lowercase()
            .chars()
            .filter(|c| c.is_alphanumeric())
            .collect::<String>()
    };
    let leaf_compact = compact(&leaf);
    let token_compacts: Vec<String> = name_tokens.iter().map(|t| compact(t)).collect();
    let stem_related = |stem: &str| -> bool {
        let sc = compact(stem);
        if sc.len() < 3 {
            return true; // 太短无法判定，不据此降级
        }
        if matches!(
            sc.as_str(),
            "app" | "main" | "launcher" | "start" | "run" | "client"
                | "helper" | "updater" | "update" | "setup" | "install"
                | "uninstall" | "unins" | "crashpad" | "crashhandler"
        ) || sc.starts_with("unins")
        {
            return true;
        }
        let related_to = |other: &str| {
            !other.is_empty()
                && (other.contains(&sc) || sc.contains(other))
        };
        related_to(&leaf_compact) || token_compacts.iter().any(|t| related_to(t))
    };

    let mut exe_stems: Vec<String> = Vec::new();
    let mut unrelated_exes: Vec<String> = Vec::new();
    let mut has_uninstaller = false;
    if let Ok(entries) = fs::read_dir(install_path) {
        for entry in entries.filter_map(|e| e.ok()).take(500) {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let is_exe = p
                .extension()
                .and_then(|s| s.to_str())
                .map(|s| s.eq_ignore_ascii_case("exe"))
                .unwrap_or(false);
            if !is_exe {
                continue;
            }
            let stem = p
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            let stem_low = stem.to_lowercase();
            if stem_low.starts_with("unins") || stem_low.contains("uninstall") {
                has_uninstaller = true;
            }
            if !stem_related(&stem) {
                unrelated_exes.push(stem.clone());
            }
            exe_stems.push(stem);
        }
    }

    if generic_leaf {
        return Some(format!(
            "目录名「{leaf}」是通用容器目录，疑似绿色单文件所在共享目录，整目录默认不勾，请确认目录内均为该软件文件"
        ));
    }
    if unrelated_exes.len() >= 2 {
        return Some(format!(
            "目录内还有与该软件无关的程序（{}），疑似共享目录，整目录默认不勾，请确认目录内均为该软件文件",
            unrelated_exes.iter().take(3).cloned().collect::<Vec<_>>().join("、")
        ));
    }
    let no_registration = target.registry_subkey.trim().is_empty()
        && target.package_family_name.trim().is_empty();
    if no_registration
        && !has_uninstaller
        && exe_stems.len() == 1
        && unrelated_exes.len() == 1
    {
        return Some(format!(
            "疑似绿色单文件程序（{}.exe 位于非专属目录「{leaf}」），整目录默认不勾，请确认目录内均为该软件文件",
            exe_stems[0]
        ));
    }
    None
}

/// Hard fallback against mismatched browser installation paths (e.g. PWA named "Muse" pointing to Chrome).
pub fn is_mismatched_browser_dir(install_norm: &str, app_name: &str) -> bool {
    if install_norm.is_empty() {
        return false;
    }
    let name_low = app_name.trim().to_lowercase();
    if install_norm.contains(r"\google\chrome\application") && !name_low.contains("chrome") {
        return true;
    }
    if install_norm.contains(r"\microsoft\edge\application") && !name_low.contains("edge") {
        return true;
    }
    if install_norm.contains(r"\mozilla firefox") && !name_low.contains("firefox") {
        return true;
    }
    false
}

/// Core leftover scan using explicit target roots (testable with a sandbox).
pub fn scan_leftovers_with_roots(
    target: &LeftoverScanTarget,
    data_roots: &[(PathBuf, &str, bool)],
    shortcut_roots: &[(PathBuf, &str)],
    scan_system_registry: bool,
    other_installed: &[InstalledApp],
) -> Vec<LeftoverItem> {
    let mut items = Vec::new();
    let mut seen = HashSet::new();

    // InstallLocation 可能是 REG_EXPAND_SZ（%ProgramFiles%\Foo 等），
    // 先展开再做保护/共享/存在性判断，否则整段漏报且与
    // 快捷方式/启动项里的真实路径对不上。
    let expanded_install = expand_env_vars(target.install_location.trim().trim_matches('"'));
    let raw_install_path = Path::new(expanded_install.trim());
    let candidate_norm = if !expanded_install.trim().is_empty() && !is_protected_path(raw_install_path) {
        normalize_win_path(raw_install_path)
    } else {
        String::new()
    };

    let install_is_unsafe = !candidate_norm.is_empty()
        && (is_install_dir_shared(&candidate_norm, target, other_installed)
            || is_mismatched_browser_dir(&candidate_norm, &target.app_name));

    let install_norm = if install_is_unsafe {
        String::new()
    } else {
        candidate_norm
    };
    let effective_install_location = if install_is_unsafe {
        String::new()
    } else {
        expanded_install.trim().to_string()
    };
    let install_path = Path::new(&effective_install_location);

    // 同名多版本兄弟：按名匹配的残留（AppData/注册表/快捷方式等）
    // 可能与仍在用的兄弟版本共享，收集后统一降级（见下方后处理）。
    let sibling = shared_sibling(target, other_installed);

    let tokens = extract_search_tokens(
        &target.app_name,
        &target.publisher,
        &effective_install_location,
        &target.extra_keywords,
    );
    // 仅由应用名得出的 token（不含 install leaf），供绿色目录评估
    // 判断 exe 名与应用名是否对得上，避免 leaf 自证清白。
    let name_tokens = extract_search_tokens(
        &target.app_name,
        &target.publisher,
        "",
        &target.extra_keywords,
    )
    .app_tokens;

    // 整轮扫描共用一份进程表快照（懒采集，见 LazyProcessSnapshot）
    let mut processes = LazyProcessSnapshot::new();

    // 1. Original install directory
    if !install_norm.is_empty() && install_path.exists() {
        seen.insert(install_norm.clone());
        let size = calc_dir_size_bounded(install_path, 30_000);
        let locked = processes.locking_processes(install_path);
        // 绿色单 exe 父目录/共享容器：整目录降级默认不勾并标注，
        // 不能因为 scanner 把父目录当 install_location 就整目录删。
        let container_reason =
            assess_shared_container_dir(install_path, target, &name_tokens);
        let (confidence, selected_by_default, reason) = match &container_reason {
            Some(r) => (ConfidenceLevel::Medium, false, r.clone()),
            None => (
                ConfidenceLevel::High,
                true,
                "原软件安装目录仍存在残留文件".to_string(),
            ),
        };
        items.push(LeftoverItem {
            id: Uuid::new_v4().to_string(),
            kind: if install_path.is_dir() {
                LeftoverKind::Directory
            } else {
                LeftoverKind::File
            },
            path: install_path.to_string_lossy().to_string(),
            registry_value_name: None,
            size_bytes: size,
            confidence,
            reason,
            selected_by_default,
            locked_by: locked,
        });
    }

    // 2. Original uninstall registry key
    if scan_system_registry
        && !target.registry_hive.is_empty()
        && !target.registry_subkey.is_empty()
        && !is_protected_registry_path(&target.registry_hive, &target.registry_subkey)
    {
        let root_hkey = if target.registry_hive.eq_ignore_ascii_case("HKCU") {
            HKEY_CURRENT_USER
        } else {
            HKEY_LOCAL_MACHINE
        };
        let view_flag = if target.registry_view == "32" {
            KEY_READ | KEY_WOW64_32KEY
        } else {
            KEY_READ | KEY_WOW64_64KEY
        };
        let root = RegKey::predef(root_hkey);
        if root.open_subkey_with_flags(&target.registry_subkey, view_flag).is_ok() {
            let full = if !target.registry_full_path.is_empty() {
                target.registry_full_path.clone()
            } else {
                format!(r"{}\{}", target.registry_hive, target.registry_subkey)
            };
            if seen.insert(full.to_lowercase()) {
                items.push(LeftoverItem {
                    id: Uuid::new_v4().to_string(),
                    kind: LeftoverKind::RegistryKey,
                    path: full,
                    registry_value_name: None,
                    size_bytes: 0,
                    confidence: ConfidenceLevel::High,
                    reason: "原软件卸载注册表项仍然存在".to_string(),
                    selected_by_default: true,
                    locked_by: Vec::new(),
                });
            }
        }
    }

    // 3. Common AppData / ProgramData / Temp directories
    for (root, label, is_temp) in data_roots {
        scan_data_root(
            root,
            label,
            *is_temp,
            &tokens.app_tokens,
            &tokens.publisher_tokens,
            &mut seen,
            &mut items,
            &mut processes,
        );
    }

    // 4. Shortcuts
    for (root, label) in shortcut_roots {
        scan_shortcuts(
            root,
            label,
            &install_norm,
            &tokens.app_tokens,
            &mut seen,
            &mut items,
            &mut processes,
        );
    }

    // 5. System registry leftovers + startup + App Paths + Scheduled Tasks
    if scan_system_registry {
        if !tokens.app_tokens.is_empty() {
            scan_registry_software_node(
                "HKCU",
                HKEY_CURRENT_USER,
                "SOFTWARE",
                KEY_READ | KEY_WOW64_64KEY,
                &tokens.app_tokens,
                &tokens.publisher_tokens,
                &mut seen,
                &mut items,
            );
            scan_registry_software_node(
                "HKLM",
                HKEY_LOCAL_MACHINE,
                "SOFTWARE",
                KEY_READ | KEY_WOW64_64KEY,
                &tokens.app_tokens,
                &tokens.publisher_tokens,
                &mut seen,
                &mut items,
            );
            scan_registry_software_node(
                "HKLM",
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\WOW6432Node",
                KEY_READ | KEY_WOW64_32KEY,
                &tokens.app_tokens,
                &tokens.publisher_tokens,
                &mut seen,
                &mut items,
            );
        }

        // Run + RunOnce，HKCU/HKLM/WOW 三处全扫
        for (hive_label, hkey_root, base, flags) in [
            (
                "HKCU",
                HKEY_CURRENT_USER,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion",
                KEY_READ | KEY_WOW64_64KEY,
            ),
            (
                "HKLM",
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion",
                KEY_READ | KEY_WOW64_64KEY,
            ),
            (
                "HKLM",
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion",
                KEY_READ | KEY_WOW64_32KEY,
            ),
        ] {
            for leaf in ["Run", "RunOnce"] {
                scan_run_startup_entries(
                    hive_label,
                    hkey_root,
                    &format!(r"{base}\{leaf}"),
                    flags,
                    &install_norm,
                    &mut seen,
                    &mut items,
                );
            }
        }

        scan_app_paths(&install_norm, &mut seen, &mut items);
        scan_scheduled_tasks(&install_norm, &mut seen, &mut items);
    }

    // 同名多版本共享降级：仍有兄弟版本装着时，按名/按厂商匹配到的
    // AppData、注册表键、快捷方式、启动项、App Paths、计划任务
    // 都可能与兄弟版本共享，统一降为 Medium 且默认不勾并标注。
    // 豁免两项确属目标自身的：原安装目录（未被共享判断拦下时）
    // 与原卸载注册表键。
    if let Some(sibling_label) = &sibling {
        let own_reg = if !target.registry_full_path.trim().is_empty() {
            target.registry_full_path.trim().to_lowercase()
        } else if !target.registry_hive.trim().is_empty()
            && !target.registry_subkey.trim().is_empty()
        {
            format!(
                r"{}\{}",
                target.registry_hive.trim(),
                target.registry_subkey.trim()
            )
            .to_lowercase()
        } else {
            String::new()
        };
        for item in items.iter_mut() {
            let item_norm = normalize_win_path(Path::new(&item.path));
            let is_own_install_dir = !install_norm.is_empty() && item_norm == install_norm;
            let is_own_uninstall_key =
                !own_reg.is_empty() && item.path.trim().to_lowercase() == own_reg;
            if is_own_install_dir || is_own_uninstall_key {
                continue;
            }
            if item.confidence == ConfidenceLevel::High {
                item.confidence = ConfidenceLevel::Medium;
            }
            item.selected_by_default = false;
            item.reason = format!(
                "{}；仍有同名版本「{sibling_label}」安装中，可能与该版本共享，默认不勾，请人工确认",
                item.reason
            );
        }
    }

    // Sort: High -> Medium -> Low, then by size desc
    items.sort_by(|a, b| {
        a.confidence
            .cmp(&b.confidence)
            .then_with(|| b.size_bytes.cmp(&a.size_bytes))
            .then_with(|| a.path.cmp(&b.path))
    });

    items
}

pub fn scan_leftovers(target: &LeftoverScanTarget) -> Result<Vec<LeftoverItem>, String> {
    let mut data_roots = Vec::new();
    if let Ok(v) = std::env::var("APPDATA") {
        data_roots.push((PathBuf::from(v), "AppData\\Roaming", false));
    }
    if let Ok(v) = std::env::var("LOCALAPPDATA") {
        let local = PathBuf::from(v);
        data_roots.push((local.join("Programs"), "AppData\\Local\\Programs", false));
        data_roots.push((local, "AppData\\Local", false));
    }
    if let Ok(v) = std::env::var("USERPROFILE") {
        data_roots.push((PathBuf::from(v).join(r"AppData\LocalLow"), "AppData\\LocalLow", false));
    }
    if let Ok(v) = std::env::var("PROGRAMDATA") {
        data_roots.push((PathBuf::from(v), "ProgramData", false));
    }
    data_roots.push((std::env::temp_dir(), "Temp 临时目录", true));

    // 已装列表走缓存：连续对多个应用扫残留时不每轮重扫注册表。
    // 提前取，供 Store Packages 目录的共享降级判断复用同一份。
    let other_installed = crate::scanner_apps::scan_all_installed_apps_cached(false, true)?;
    let sibling = shared_sibling(target, &other_installed);

    // Store app packages under %LOCALAPPDATA%\Packages\<PackageFamilyName>
    let mut extra_items = Vec::new();
    let mut processes = LazyProcessSnapshot::new();
    if !target.package_family_name.trim().is_empty() {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            // package_family_name 来自前端，白名单校验防 .. 穿越出 Packages 目录
            let pkg_dir = crate::path_guard::join_under(
                &PathBuf::from(local).join("Packages"),
                target.package_family_name.trim(),
            );
            if let Ok(pkg_dir) = pkg_dir {
                if pkg_dir.exists() && !is_protected_path(&pkg_dir) {
                let size = calc_dir_size_bounded(&pkg_dir, 10_000);
                // 同 family 多版本共存时 Packages 数据目录为共享，
                // 降级默认不勾（与 scan_leftovers_with_roots 口径一致）
                let (confidence, selected_by_default, reason) = match &sibling {
                    Some(label) => (
                        ConfidenceLevel::Medium,
                        false,
                        format!(
                            "Microsoft Store 应用数据目录（PackageFamilyName: {}）；仍有同名版本「{label}」安装中，可能与该版本共享，默认不勾，请人工确认",
                            target.package_family_name.trim()
                        ),
                    ),
                    None => (
                        ConfidenceLevel::High,
                        true,
                        format!(
                            "Microsoft Store 应用数据目录（PackageFamilyName: {}）",
                            target.package_family_name.trim()
                        ),
                    ),
                };
                extra_items.push(LeftoverItem {
                    id: Uuid::new_v4().to_string(),
                    kind: LeftoverKind::Directory,
                    path: pkg_dir.to_string_lossy().to_string(),
                    registry_value_name: None,
                    size_bytes: size,
                    confidence,
                    reason,
                    selected_by_default,
                    locked_by: processes.locking_processes(&pkg_dir),
                });
                }
            }
        }
    }

    let mut shortcut_roots = Vec::new();
    if let Ok(v) = std::env::var("APPDATA") {
        shortcut_roots.push((
            PathBuf::from(v).join(r"Microsoft\Windows\Start Menu\Programs"),
            "用户开始菜单",
        ));
    }
    if let Ok(v) = std::env::var("PROGRAMDATA") {
        shortcut_roots.push((
            PathBuf::from(v).join(r"Microsoft\Windows\Start Menu\Programs"),
            "公共开始菜单",
        ));
    }
    if let Ok(v) = std::env::var("USERPROFILE") {
        shortcut_roots.push((PathBuf::from(v).join("Desktop"), "用户桌面"));
    }
    if let Ok(v) = std::env::var("PUBLIC") {
        shortcut_roots.push((PathBuf::from(v).join("Desktop"), "公共桌面"));
    }

    let mut results = scan_leftovers_with_roots(
        target,
        &data_roots,
        &shortcut_roots,
        true,
        &other_installed,
    );
    results.extend(extra_items);
    results.sort_by(|a, b| {
        a.confidence
            .cmp(&b.confidence)
            .then_with(|| b.size_bytes.cmp(&a.size_bytes))
    });
    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scans_sandbox_leftovers_with_confidence() {
        let sandbox = std::env::temp_dir().join(format!("apps_assistant_scan_{}", Uuid::new_v4()));
        let install_dir = sandbox.join("FakeInstall").join("AcmeWidgetX");
        let appdata = sandbox.join("AppData");
        let exact_dir = appdata.join("AcmeWidgetX");
        let fuzzy_dir = appdata.join("MyAcmeWidgetXCache");
        let shortcuts = sandbox.join("Desktop");
        let lnk_file = shortcuts.join("AcmeWidgetX.lnk");

        fs::create_dir_all(&install_dir).unwrap();
        fs::create_dir_all(&exact_dir).unwrap();
        fs::create_dir_all(&fuzzy_dir).unwrap();
        fs::create_dir_all(&shortcuts).unwrap();
        fs::write(install_dir.join("app.exe"), vec![0u8; 1024]).unwrap();
        fs::write(exact_dir.join("config.json"), b"{}").unwrap();
        fs::write(fuzzy_dir.join("cache.bin"), b"123").unwrap();
        fs::write(&lnk_file, b"shortcut placeholder").unwrap();

        let target = LeftoverScanTarget {
            app_name: "AcmeWidgetX 2.0 (64-bit)".to_string(),
            publisher: "Acme".to_string(),
            install_location: install_dir.to_string_lossy().to_string(),
            registry_full_path: String::new(),
            registry_hive: String::new(),
            registry_subkey: String::new(),
            registry_view: String::new(),
            package_family_name: String::new(),
            extra_keywords: Vec::new(),
        };

        let found = scan_leftovers_with_roots(
            &target,
            &[(appdata.clone(), "SandboxAppData", false)],
            &[(shortcuts.clone(), "SandboxDesktop")],
            false,
            &[],
        );

        assert!(found.iter().any(|i| i.path.contains(r"FakeInstall\AcmeWidgetX") && i.confidence == ConfidenceLevel::High));
        assert!(found.iter().any(|i| i.path.ends_with(r"AppData\AcmeWidgetX") && i.confidence == ConfidenceLevel::High));
        assert!(found.iter().any(|i| i.path.ends_with("MyAcmeWidgetXCache") && i.confidence == ConfidenceLevel::Medium && !i.selected_by_default));
        assert!(found.iter().any(|i| i.path.ends_with("AcmeWidgetX.lnk") && i.kind == LeftoverKind::Shortcut));

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn skips_shared_browser_dir_and_shortcuts_for_pwa() {
        use crate::models::{AppArch, AppCategory, AppSource};

        let sandbox = std::env::temp_dir().join(format!("apps_assistant_pwa_{}", Uuid::new_v4()));
        let fake_chrome_dir = sandbox.join("Google").join("Chrome").join("Application");
        let shortcuts = sandbox.join("Desktop");
        let chrome_lnk = shortcuts.join("Google Chrome.lnk");

        fs::create_dir_all(&fake_chrome_dir).unwrap();
        fs::create_dir_all(&shortcuts).unwrap();
        fs::write(fake_chrome_dir.join("chrome.exe"), b"fake chrome").unwrap();
        // Put the chrome path inside shortcut bytes to simulate lnk target match
        let fake_norm = normalize_win_path(&fake_chrome_dir);
        fs::write(&chrome_lnk, fake_norm.as_bytes()).unwrap();

        let other_apps = vec![InstalledApp {
            id: "win32:chrome".to_string(),
            name: "Google Chrome".to_string(),
            version: "159.0".to_string(),
            publisher: "Google LLC".to_string(),
            install_location: fake_chrome_dir.to_string_lossy().to_string(),
            install_date: String::new(),
            estimated_size_bytes: 0,
            uninstall_string: String::new(),
            quiet_uninstall_string: String::new(),
            display_icon: String::new(),
            source: AppSource::Win32,
            arch: AppArch::X64,
            is_system_component: false,
            is_windows_installer: false,
            registry_hive: "HKLM".to_string(),
            registry_subkey: r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Google Chrome".to_string(),
            registry_view: "32".to_string(),
            registry_full_path: r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Google Chrome".to_string(),
            package_full_name: String::new(),
            package_family_name: String::new(),
            url_info_about: String::new(),
            category: AppCategory::Browser,
            summary: String::new(),
            keep_recommended: false,
        }];

        // Simulate polluted PWA target pointing at Chrome's directory
        let target = LeftoverScanTarget {
            app_name: "Muse".to_string(),
            publisher: r"Google\Chrome".to_string(),
            install_location: fake_chrome_dir.to_string_lossy().to_string(),
            registry_full_path: String::new(),
            registry_hive: String::new(),
            registry_subkey: String::new(),
            registry_view: String::new(),
            package_family_name: String::new(),
            extra_keywords: Vec::new(),
        };

        let found = scan_leftovers_with_roots(
            &target,
            &[],
            &[(shortcuts.clone(), "SandboxDesktop")],
            false,
            &other_apps,
        );

        assert!(
            found.is_empty(),
            "Shared browser dir and its shortcuts MUST NOT be flagged as PWA leftovers, got: {:?}",
            found.iter().map(|i| &i.path).collect::<Vec<_>>()
        );

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn install_path_substring_requires_next_char_boundary() {
        // The shared matcher behind startup entries, App Paths and
        // scheduled tasks: Foo must not match FooBar (or Foo-1/Foo.bak),
        // while Foo itself and anything under Foo\ must match.
        let foo = r"c:\program files\foo";

        // Startup entry command lines
        assert!(contains_install_path(
            r#""c:\program files\foo\foo.exe" --tray"#,
            foo
        ));
        assert!(!contains_install_path(
            r#""c:\program files\foobar\foobar.exe" --tray"#,
            foo
        ));

        // App Paths default / Path values
        assert!(contains_install_path(r"c:\program files\foo\foo.exe", foo));
        assert!(contains_install_path(r"c:\program files\foo", foo));
        assert!(contains_install_path(r"c:\program files\foo;c:\windows", foo));
        assert!(!contains_install_path(r"c:\program files\foobar", foo));
        assert!(!contains_install_path(r"c:\program files\foo-1\foo.exe", foo));
        assert!(!contains_install_path(r"c:\program files\foo_2\foo.exe", foo));
        assert!(!contains_install_path(r"c:\program files\foo.bak\foo.exe", foo));

        // Scheduled-task XML
        assert!(contains_install_path(
            r"<command>c:\program files\foo\foo.exe</command><workingdirectory>c:\program files\foo</workingdirectory>",
            foo
        ));
        assert!(!contains_install_path(
            r"<command>c:\program files\foobar\foobar.exe</command>",
            foo
        ));

        // Forward slashes and case differences still match, with boundary.
        assert!(contains_install_path("C:/Program Files/Foo/foo.exe", foo));
        assert!(!contains_install_path("C:/Program Files/FooBar/foo.exe", foo));

        // A later boundary-valid hit wins over an earlier FooBar hit.
        assert!(contains_install_path(
            r"c:\program files\foobar\a.exe;c:\program files\foo\b.exe",
            foo
        ));
        assert!(!contains_install_path(r"c:\program files\foo", ""));
    }

    #[test]
    fn lnk_target_requires_next_char_boundary_ascii_and_utf16() {
        let sandbox = std::env::temp_dir().join(format!("apps_assistant_lnk_{}", Uuid::new_v4()));
        fs::create_dir_all(&sandbox).unwrap();
        let foo = r"c:\program files\foo";

        let write_lnk = |name: &str, bytes: &[u8]| {
            let p = sandbox.join(name);
            fs::write(&p, bytes).unwrap();
            p
        };

        // ASCII payloads
        let ascii_foo = write_lnk("foo.lnk", format!(r"{foo}\foo.exe").as_bytes());
        let ascii_foobar = write_lnk("foobar.lnk", format!(r"{foo}bar\foobar.exe").as_bytes());
        let ascii_exact = write_lnk("exact.lnk", foo.as_bytes());
        assert!(lnk_points_to_dir(&ascii_foo, foo));
        assert!(!lnk_points_to_dir(&ascii_foobar, foo));
        assert!(lnk_points_to_dir(&ascii_exact, foo));

        // UTF-16LE payloads
        let utf16 = |s: &str| -> Vec<u8> {
            s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
        };
        let u16_foo = write_lnk("u16foo.lnk", &utf16(&format!(r"{foo}\foo.exe")));
        let u16_foobar = write_lnk("u16foobar.lnk", &utf16(&format!(r"{foo}bar\foobar.exe")));
        assert!(lnk_points_to_dir(&u16_foo, foo));
        assert!(!lnk_points_to_dir(&u16_foobar, foo));

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn shortcut_scan_ignores_foobar_target_but_flags_foo_target() {
        let sandbox = std::env::temp_dir().join(format!("apps_assistant_foo_{}", Uuid::new_v4()));
        let install_dir = sandbox.join("Foo");
        let shortcuts = sandbox.join("Desktop");
        fs::create_dir_all(&install_dir).unwrap();
        fs::create_dir_all(&shortcuts).unwrap();
        let install_norm = normalize_win_path(&install_dir);

        // Shortcut names deliberately match no app token; only the embedded
        // target path can flag them.
        fs::write(
            shortcuts.join("OtherApp.lnk"),
            format!(r"{install_norm}bar\other.exe").as_bytes(),
        )
        .unwrap();
        fs::write(
            shortcuts.join("RealApp.lnk"),
            format!(r"{install_norm}\foo.exe").as_bytes(),
        )
        .unwrap();

        let target = LeftoverScanTarget {
            app_name: "FooApp".to_string(),
            publisher: "Acme".to_string(),
            install_location: install_dir.to_string_lossy().to_string(),
            registry_full_path: String::new(),
            registry_hive: String::new(),
            registry_subkey: String::new(),
            registry_view: String::new(),
            package_family_name: String::new(),
            extra_keywords: Vec::new(),
        };

        let found = scan_leftovers_with_roots(
            &target,
            &[],
            &[(shortcuts.clone(), "SandboxDesktop")],
            false,
            &[],
        );
        let shortcut_paths: Vec<&str> = found
            .iter()
            .filter(|i| i.kind == LeftoverKind::Shortcut)
            .map(|i| i.path.as_str())
            .collect();
        assert!(
            shortcut_paths.iter().any(|p| p.ends_with("RealApp.lnk")),
            "Foo shortcut must be flagged, got: {shortcut_paths:?}"
        );
        assert!(
            !shortcut_paths.iter().any(|p| p.ends_with("OtherApp.lnk")),
            "FooBar shortcut must not be flagged as Foo leftover, got: {shortcut_paths:?}"
        );

        let _ = fs::remove_dir_all(&sandbox);
    }

    fn installed_app(
        id: &str,
        name: &str,
        version: &str,
        install_location: &str,
        registry_full_path: &str,
    ) -> InstalledApp {
        use crate::models::{AppArch, AppCategory, AppSource};
        InstalledApp {
            id: id.to_string(),
            name: name.to_string(),
            version: version.to_string(),
            publisher: "Acme".to_string(),
            install_location: install_location.to_string(),
            install_date: String::new(),
            estimated_size_bytes: 0,
            uninstall_string: String::new(),
            quiet_uninstall_string: String::new(),
            display_icon: String::new(),
            source: AppSource::Win32,
            arch: AppArch::X64,
            is_system_component: false,
            is_windows_installer: false,
            registry_hive: "HKLM".to_string(),
            registry_subkey: String::new(),
            registry_view: "64".to_string(),
            registry_full_path: registry_full_path.to_string(),
            package_full_name: String::new(),
            package_family_name: String::new(),
            url_info_about: String::new(),
            category: AppCategory::Other,
            summary: String::new(),
            keep_recommended: false,
        }
    }

    #[test]
    fn space_is_not_a_path_boundary_and_prev_boundary_applies() {
        let foo = r"c:\program files\foo";
        // 空格不是边界：Foo Bar 是另一个目录
        assert!(!contains_install_path(
            r#""c:\program files\foo bar\app.exe""#,
            foo
        ));
        assert!(!contains_install_path(r"c:\program files\foo bar", foo));
        // 真引用仍命中：子路径、引号、分隔符、XML 标签
        assert!(contains_install_path(r#""c:\program files\foo\foo.exe" --tray"#, foo));
        assert!(contains_install_path(r"<workingdirectory>c:\program files\foo</workingdirectory>", foo));
        // 前置边界：盘符被粘连（xc:\）不是对该目录的引用
        assert!(!contains_install_path(r"xc:\program files\foo\foo.exe", foo));
        assert!(contains_install_path(r"cmd /c c:\program files\foo\foo.exe", foo));
        // 相对 needle 的前置空格是分量的一部分（My Foo != Foo）
        assert!(!contains_install_path(r"c:\my foo\app.exe", "foo"));
        assert!(contains_install_path(r"c:\foo\app.exe", "foo"));
        // 环境变量两边展开后匹配
        assert!(contains_install_path(
            r"%ProgramFiles%\Foo\foo.exe",
            r"c:\program files\foo"
        ));
        assert!(contains_install_path(
            r"c:\program files\foo\foo.exe",
            r"%ProgramFiles%\Foo"
        ));
    }

    #[test]
    fn lnk_space_suffix_is_not_a_boundary() {
        let sandbox = std::env::temp_dir().join(format!("apps_assistant_lnksp_{}", Uuid::new_v4()));
        fs::create_dir_all(&sandbox).unwrap();
        let foo = r"c:\program files\foo";
        let spaced = sandbox.join("spaced.lnk");
        fs::write(&spaced, format!(r"{foo} bar\app.exe").as_bytes()).unwrap();
        assert!(!lnk_points_to_dir(&spaced, foo));
        let utf16_spaced = sandbox.join("u16spaced.lnk");
        let bytes: Vec<u8> = format!(r"{foo} bar\app.exe")
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        fs::write(&utf16_spaced, bytes).unwrap();
        assert!(!lnk_points_to_dir(&utf16_spaced, foo));
        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn sibling_version_downgrades_shared_leftovers_by_id_not_name() {
        let sandbox = std::env::temp_dir().join(format!("apps_assistant_sib_{}", Uuid::new_v4()));
        let install_dir = sandbox.join("AcmeWidgetX-1");
        let appdata = sandbox.join("AppData");
        let exact_dir = appdata.join("AcmeWidgetX");
        let shortcuts = sandbox.join("Desktop");
        fs::create_dir_all(&install_dir).unwrap();
        fs::create_dir_all(&exact_dir).unwrap();
        fs::create_dir_all(&shortcuts).unwrap();
        fs::write(install_dir.join("AcmeWidgetX.exe"), b"x").unwrap();
        fs::write(exact_dir.join("config.json"), b"{}").unwrap();
        fs::write(shortcuts.join("AcmeWidgetX.lnk"), b"placeholder").unwrap();

        let target = LeftoverScanTarget {
            app_name: "AcmeWidgetX 1.0".to_string(),
            publisher: "Acme".to_string(),
            install_location: install_dir.to_string_lossy().to_string(),
            registry_full_path: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\AcmeWidgetX1".to_string(),
            registry_hive: "HKLM".to_string(),
            registry_subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\AcmeWidgetX1".to_string(),
            registry_view: "64".to_string(),
            package_family_name: String::new(),
            extra_keywords: Vec::new(),
        };
        // 自身记录（同 id）+ 同名新版本兄弟（不同 id/目录）
        let self_record = installed_app(
            "win32:HKLM:64:AcmeWidgetX1",
            "AcmeWidgetX 1.0",
            "1.0",
            &install_dir.to_string_lossy(),
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\AcmeWidgetX1",
        );
        let sibling = installed_app(
            "win32:HKLM:64:AcmeWidgetX2",
            "AcmeWidgetX 2.0",
            "2.0",
            &sandbox.join("AcmeWidgetX-2").to_string_lossy(),
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\AcmeWidgetX2",
        );

        // 只有自身时：AppData/快捷方式 High 默认勾选
        let found = scan_leftovers_with_roots(
            &target,
            &[(appdata.clone(), "SandboxAppData", false)],
            &[(shortcuts.clone(), "SandboxDesktop")],
            false,
            std::slice::from_ref(&self_record),
        );
        let appdata_item = found
            .iter()
            .find(|i| i.path.ends_with(r"AppData\AcmeWidgetX"))
            .expect("appdata item");
        assert_eq!(appdata_item.confidence, ConfidenceLevel::High);
        assert!(appdata_item.selected_by_default);

        // 有同名兄弟版本时：共享项降级默认不勾，安装目录本身不降级
        let found = scan_leftovers_with_roots(
            &target,
            &[(appdata.clone(), "SandboxAppData", false)],
            &[(shortcuts.clone(), "SandboxDesktop")],
            false,
            &[self_record, sibling],
        );
        let appdata_item = found
            .iter()
            .find(|i| i.path.ends_with(r"AppData\AcmeWidgetX"))
            .expect("appdata item");
        assert_eq!(appdata_item.confidence, ConfidenceLevel::Medium);
        assert!(!appdata_item.selected_by_default);
        assert!(appdata_item.reason.contains("同名版本"), "{}", appdata_item.reason);
        let lnk_item = found
            .iter()
            .find(|i| i.kind == LeftoverKind::Shortcut)
            .expect("shortcut item");
        assert_eq!(lnk_item.confidence, ConfidenceLevel::Medium);
        assert!(!lnk_item.selected_by_default);
        let install_item = found
            .iter()
            .find(|i| i.path.ends_with("AcmeWidgetX-1"))
            .expect("install item");
        assert_eq!(install_item.confidence, ConfidenceLevel::High);
        assert!(install_item.selected_by_default);

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn shared_install_dir_excludes_self_by_id_not_same_name() {
        let target = LeftoverScanTarget {
            app_name: "AcmeWidgetX 1.0".to_string(),
            publisher: "Acme".to_string(),
            install_location: r"C:\Program Files\AcmeWidgetX".to_string(),
            registry_full_path: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\AcmeWidgetX1".to_string(),
            registry_hive: "HKLM".to_string(),
            registry_subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\AcmeWidgetX1".to_string(),
            registry_view: "64".to_string(),
            package_family_name: String::new(),
            extra_keywords: Vec::new(),
        };
        let norm = r"c:\program files\acmewidgetx";
        // 自身同目录：不算共享
        let self_record = installed_app(
            "win32:HKLM:64:AcmeWidgetX1",
            "AcmeWidgetX 1.0",
            "1.0",
            r"C:\Program Files\AcmeWidgetX",
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\AcmeWidgetX1",
        );
        assert!(!is_install_dir_shared(norm, &target, &[self_record]));
        // 同名新版本装在同一目录（就地升级）：目录仍归兄弟所有
        let sibling_same_dir = installed_app(
            "win32:HKLM:64:AcmeWidgetX2",
            "AcmeWidgetX 2.0",
            "2.0",
            r"C:\Program Files\AcmeWidgetX",
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\AcmeWidgetX2",
        );
        assert!(is_install_dir_shared(norm, &target, &[sibling_same_dir]));
        // 环境变量写法的兄弟目录同样识别
        let sibling_env = installed_app(
            "win32:HKLM:64:Other",
            "OtherApp",
            "1.0",
            r"%ProgramFiles%\AcmeWidgetX",
            "",
        );
        assert!(is_install_dir_shared(norm, &target, &[sibling_env]));
    }

    #[test]
    fn green_single_exe_parent_dir_is_downgraded() {
        let sandbox = std::env::temp_dir().join(format!("apps_assistant_green_{}", Uuid::new_v4()));
        // 通用容器目录 + 单 exe
        let tools = sandbox.join("Tools");
        fs::create_dir_all(&tools).unwrap();
        fs::write(tools.join("FooBar.exe"), b"x").unwrap();
        fs::write(tools.join("notes.txt"), b"x").unwrap();
        let target = LeftoverScanTarget {
            app_name: "Tools".to_string(),
            publisher: String::new(),
            install_location: tools.to_string_lossy().to_string(),
            registry_full_path: String::new(),
            registry_hive: String::new(),
            registry_subkey: String::new(),
            registry_view: String::new(),
            package_family_name: String::new(),
            extra_keywords: Vec::new(),
        };
        let found = scan_leftovers_with_roots(&target, &[], &[], false, &[]);
        let item = found.iter().find(|i| i.path.ends_with("Tools")).expect("tools item");
        assert_eq!(item.confidence, ConfidenceLevel::Medium);
        assert!(!item.selected_by_default);
        assert!(item.reason.contains("默认不勾"), "{}", item.reason);

        // 非专属目录里的单 exe（exe 名与目录名对不上）
        let misc = sandbox.join("MyStuff");
        fs::create_dir_all(&misc).unwrap();
        fs::write(misc.join("FooBar.exe"), b"x").unwrap();
        let target2 = LeftoverScanTarget {
            app_name: "MyStuff".to_string(),
            install_location: misc.to_string_lossy().to_string(),
            ..target.clone()
        };
        let found = scan_leftovers_with_roots(&target2, &[], &[], false, &[]);
        let item = found.iter().find(|i| i.path.ends_with("MyStuff")).expect("misc item");
        assert_eq!(item.confidence, ConfidenceLevel::Medium);
        assert!(!item.selected_by_default);

        // 专属目录（目录名=应用名、exe 同名）保持 High 默认勾选
        let dedicated = sandbox.join("FooBar");
        fs::create_dir_all(&dedicated).unwrap();
        fs::write(dedicated.join("FooBar.exe"), b"x").unwrap();
        let target3 = LeftoverScanTarget {
            app_name: "FooBar".to_string(),
            install_location: dedicated.to_string_lossy().to_string(),
            ..target.clone()
        };
        let found = scan_leftovers_with_roots(&target3, &[], &[], false, &[]);
        let item = found.iter().find(|i| i.path.ends_with("FooBar")).expect("dedicated item");
        assert_eq!(item.confidence, ConfidenceLevel::High);
        assert!(item.selected_by_default);

        let _ = fs::remove_dir_all(&sandbox);
    }
}
