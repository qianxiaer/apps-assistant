use std::collections::HashMap;
use std::ffi::c_void;
#[cfg(test)]
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use winreg::enums::{
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_ENUMERATE_SUB_KEYS, KEY_QUERY_VALUE,
    KEY_SET_VALUE, KEY_WOW64_64KEY,
};
use winreg::RegKey;

use crate::context_menu::backup;
use crate::context_menu::guard::{
    validate_context_menu_reg_path, validate_sendto_file, SELF_SHELL_VERB,
};
use crate::context_menu::models::{
    ContextMenuBackupRecord, ContextMenuBatchDeleteResult, ContextMenuDeleteOutcome,
    ContextMenuItem, ContextMenuKind, ContextMenuScanReport, ContextMenuToggleResult,
    RegistryHiveScope, SelfIntegrationStatus, Win11MenuStyle,
};
use crate::context_menu::scanner::{
    get_self_integration_status, get_win11_menu_style, scan_all_context_menus, sendto_directory,
    SHELLNEW_DISABLED_PREFIX, SHELLNEW_TRIGGERS,
};
use crate::elevation;
use crate::winutil::{process_snapshot, to_wide};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const DELETE_ACCESS: u32 = 0x0001_0000;
const FILE_ATTRIBUTE_HIDDEN: u32 = 0x02;
const INVALID_FILE_ATTRIBUTES: u32 = u32::MAX;
const MAX_CTX_REG_SUBKEYS: usize = 50;
const SHCNE_ASSOCCHANGED: i32 = 0x0800_0000;
const SHCNF_IDLIST: u32 = 0x0000;

#[link(name = "kernel32")]
extern "system" {
    fn GetFileAttributesW(lp_file_name: *const u16) -> u32;
    fn SetFileAttributesW(lp_file_name: *const u16, dw_file_attributes: u32) -> i32;
}

#[link(name = "shell32")]
extern "system" {
    fn SHChangeNotify(w_event_id: i32, u_flags: u32, dw_item1: *const c_void, dw_item2: *const c_void);
}

static ITEM_CACHE: OnceLock<Mutex<HashMap<String, ContextMenuItem>>> = OnceLock::new();
static LAUNCH_SHRED_TARGET: OnceLock<Mutex<Option<String>>> = OnceLock::new();

fn item_cache() -> &'static Mutex<HashMap<String, ContextMenuItem>> {
    ITEM_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn launch_target_slot() -> &'static Mutex<Option<String>> {
    LAUNCH_SHRED_TARGET.get_or_init(|| Mutex::new(None))
}

/// 纯逻辑解析 `--shred <path>` 或 `--shred=<path>`。
pub fn parse_shred_target_args<I, S>(args: I) -> Option<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        let s = arg.as_ref().trim();
        if let Some(val) = s.strip_prefix("--shred=") {
            let trimmed = val.trim().trim_matches('"').trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        } else if s == "--shred" {
            if let Some(next) = iter.next() {
                let trimmed = next.as_ref().trim().trim_matches('"').trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
    }
    None
}

pub fn init_launch_args() {
    let target = parse_shred_target_args(std::env::args().skip(1));
    if let Some(t) = target {
        let mut guard = launch_target_slot().lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(t);
    }
}

pub fn consume_launch_shred_target() -> Option<String> {
    let mut guard = launch_target_slot().lock().unwrap_or_else(|e| e.into_inner());
    guard.take()
}

fn notify_shell_assoc_changed() {
    unsafe {
        SHChangeNotify(
            SHCNE_ASSOCCHANGED,
            SHCNF_IDLIST,
            std::ptr::null(),
            std::ptr::null(),
        );
    }
}

fn friendly_reg_err(err: std::io::Error, context: &str) -> String {
    if err.raw_os_error() == Some(5) || err.kind() == std::io::ErrorKind::PermissionDenied {
        return "权限不足：修改系统级（HKLM）右键菜单需要管理员权限，请点击左下角「以管理员重启」后重试".to_string();
    }
    format!("{context}: {err}")
}

fn split_hive_and_subkey(full_path: &str) -> Option<(String, String)> {
    let trimmed = full_path.trim().trim_matches('\\');
    let (hive, sub) = trimmed.split_once('\\')?;
    Some((hive.to_ascii_uppercase(), sub.to_string()))
}

fn hive_hkey(hive: &str) -> Result<winreg::HKEY, String> {
    match hive.to_ascii_uppercase().as_str() {
        "HKCU" | "HKEY_CURRENT_USER" => Ok(HKEY_CURRENT_USER),
        "HKLM" | "HKEY_LOCAL_MACHINE" => Ok(HKEY_LOCAL_MACHINE),
        _ => Err(format!("不支持的注册表根键: {hive}")),
    }
}

/// 纯文件隐藏属性开关（供 SendTo 启用/禁用复用及单元测试）。
pub fn set_file_hidden(path: &Path, hidden: bool) -> Result<(), String> {
    if !path.exists() {
        return Err(format!("目标文件不存在: {}", path.display()));
    }
    let wide = to_wide(path.as_os_str());
    let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        return Err(format!("无法读取文件属性: {}", path.display()));
    }
    let next = if hidden {
        attrs | FILE_ATTRIBUTE_HIDDEN
    } else {
        attrs & !FILE_ATTRIBUTE_HIDDEN
    };
    let ok = unsafe { SetFileAttributesW(wide.as_ptr(), next) };
    if ok == 0 {
        return Err(format!("设置文件隐藏属性失败: {}", path.display()));
    }
    Ok(())
}

pub fn scan_and_cache() -> ContextMenuScanReport {
    let report = scan_all_context_menus();
    let mut map = HashMap::with_capacity(report.items.len());
    for item in &report.items {
        map.insert(item.id.clone(), item.clone());
    }
    let mut guard = item_cache().lock().unwrap_or_else(|e| e.into_inner());
    *guard = map;
    report
}

fn get_cached_item(item_id: &str) -> Result<ContextMenuItem, String> {
    let guard = item_cache().lock().unwrap_or_else(|e| e.into_inner());
    guard
        .get(item_id)
        .cloned()
        .ok_or_else(|| "未找到该右键菜单项（请先刷新扫描列表）".to_string())
}

pub fn set_item_enabled(item_id: &str, enabled: bool) -> Result<ContextMenuToggleResult, String> {
    let item = get_cached_item(item_id)?;
    let mut affected_ids = vec![item.id.clone()];
    let mut needs_restart_explorer = false;

    match item.kind {
        ContextMenuKind::Shell => {
            let (hive, subkey) = split_hive_and_subkey(&item.registry_path)
                .ok_or_else(|| "无效的注册表路径".to_string())?;
            validate_context_menu_reg_path(&hive, &subkey, &ContextMenuKind::Shell)?;
            let root = RegKey::predef(hive_hkey(&hive)?);
            let key = root
                .open_subkey_with_flags(&subkey, KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY)
                .map_err(|e| friendly_reg_err(e, "打开右键项注册表失败"))?;
            if enabled {
                match key.delete_value("LegacyDisable") {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(friendly_reg_err(e, "移除 LegacyDisable 失败")),
                }
            } else {
                key.set_value("LegacyDisable", &"")
                    .map_err(|e| friendly_reg_err(e, "写入 LegacyDisable 失败"))?;
            }
            notify_shell_assoc_changed();
        }
        ContextMenuKind::ShellEx => {
            let (hive, subkey) = split_hive_and_subkey(&item.registry_path)
                .ok_or_else(|| "无效的注册表路径".to_string())?;
            validate_context_menu_reg_path(&hive, &subkey, &ContextMenuKind::ShellEx)?;
            let clsid = item
                .clsid
                .clone()
                .ok_or_else(|| "该 COM 扩展缺少有效 CLSID，无法切换禁用状态".to_string())?;

            let blocked_subkey = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked";
            if enabled {
                // 如果原值使用了 - 前缀禁用，先恢复 (Default)
                if item.disabled_by.as_deref() == Some("otherTool") {
                    let root = RegKey::predef(hive_hkey(&hive)?);
                    if let Ok(key) = root.open_subkey_with_flags(
                        &subkey,
                        KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY,
                    ) {
                        if let Ok(cur) = key.get_value::<String, _>("") {
                            if let Some(restored) = cur.trim().strip_prefix('-') {
                                key.set_value("", &restored.trim())
                                    .map_err(|e| friendly_reg_err(e, "恢复 COM CLSID 失败"))?;
                            }
                        }
                    }
                }
                // 清理 HKCU（始终可写）和 HKLM（有权限或目标在 HKLM 时）的 Blocked 项
                let hkcu = RegKey::predef(HKEY_CURRENT_USER);
                if let Ok(k) = hkcu.open_subkey_with_flags(
                    blocked_subkey,
                    KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY,
                ) {
                    let _ = k.delete_value(&clsid);
                }
                let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
                if let Ok(k) = hklm.open_subkey_with_flags(
                    blocked_subkey,
                    KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY,
                ) {
                    if let Err(e) = k.delete_value(&clsid) {
                        if e.kind() != std::io::ErrorKind::NotFound
                            && item.hive == RegistryHiveScope::Hklm
                        {
                            return Err(friendly_reg_err(e, "解除 Blocked 禁用失败"));
                        }
                    }
                }
            } else {
                let target_root = RegKey::predef(hive_hkey(&hive)?);
                let (blocked_key, _) = target_root
                    .create_subkey_with_flags(
                        blocked_subkey,
                        KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY,
                    )
                    .map_err(|e| friendly_reg_err(e, "打开 Shell Extensions\\Blocked 失败"))?;
                blocked_key
                    .set_value(&clsid, &format!("Disabled by Apps Assistant ({})", item.name))
                    .map_err(|e| friendly_reg_err(e, "写入 Shell Extensions\\Blocked 失败"))?;
            }

            // 同步更新缓存中所有同 CLSID 项状态
            {
                let mut cache = item_cache().lock().unwrap_or_else(|e| e.into_inner());
                for other in cache.values_mut() {
                    if other.clsid.as_deref() == Some(&clsid) {
                        other.enabled = enabled;
                        other.disabled_by = if enabled {
                            None
                        } else {
                            Some("blocked".to_string())
                        };
                        if !affected_ids.contains(&other.id) {
                            affected_ids.push(other.id.clone());
                        }
                    }
                }
            }
            notify_shell_assoc_changed();
            needs_restart_explorer = true;
        }
        ContextMenuKind::SendTo => {
            let dir = sendto_directory()
                .ok_or_else(|| "无法定位系统 SendTo 目录".to_string())?;
            let path = Path::new(&item.command);
            validate_sendto_file(path, &dir)?;
            set_file_hidden(path, !enabled)?;
        }
        ContextMenuKind::ShellNew => {
            let (hive, subkey) = split_hive_and_subkey(&item.registry_path)
                .ok_or_else(|| "无效的 ShellNew 注册表路径".to_string())?;
            validate_context_menu_reg_path(&hive, &subkey, &ContextMenuKind::ShellNew)?;
            let root = RegKey::predef(hive_hkey(&hive)?);
            let key = root
                .open_subkey_with_flags(&subkey, KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY)
                .map_err(|e| friendly_reg_err(e, "打开 ShellNew 注册表键失败"))?;

            let all_vals: Vec<(String, winreg::RegValue)> =
                key.enum_values().filter_map(|v| v.ok()).collect();
            let mut changed = false;

            for (name, val) in all_vals {
                if !enabled {
                    if SHELLNEW_TRIGGERS
                        .iter()
                        .any(|t| t.eq_ignore_ascii_case(&name))
                    {
                        let backup_name = format!("{SHELLNEW_DISABLED_PREFIX}{name}");
                        key.set_raw_value(&backup_name, &val)
                            .map_err(|e| friendly_reg_err(e, "重命名 ShellNew 触发值失败"))?;
                        key.delete_value(&name)
                            .map_err(|e| friendly_reg_err(e, "删除原 ShellNew 触发值失败"))?;
                        changed = true;
                    }
                } else if let Some(orig) = name.strip_prefix(SHELLNEW_DISABLED_PREFIX) {
                    if SHELLNEW_TRIGGERS
                        .iter()
                        .any(|t| t.eq_ignore_ascii_case(orig))
                    {
                        key.set_raw_value(orig, &val)
                            .map_err(|e| friendly_reg_err(e, "还原 ShellNew 触发值失败"))?;
                        key.delete_value(&name)
                            .map_err(|e| friendly_reg_err(e, "清理禁用备份值失败"))?;
                        changed = true;
                    }
                }
            }
            if !changed {
                return Err("未找到可切换的 ShellNew 触发值".to_string());
            }
            notify_shell_assoc_changed();
        }
    }

    {
        let mut cache = item_cache().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = cache.get_mut(item_id) {
            entry.enabled = enabled;
            if enabled {
                entry.disabled_by = None;
            } else if entry.disabled_by.is_none() {
                entry.disabled_by = Some(match entry.kind {
                    ContextMenuKind::Shell => "legacyDisable".to_string(),
                    ContextMenuKind::ShellEx => "blocked".to_string(),
                    ContextMenuKind::SendTo => "hiddenAttr".to_string(),
                    ContextMenuKind::ShellNew => "shellNewRenamed".to_string(),
                });
            }
        }
    }

    crate::audit_log::audit(
        "ctxmenu-toggle",
        &format!("id={item_id} name={} enabled={enabled}", item.name),
    );

    let msg = if needs_restart_explorer {
        format!(
            "已{}「{}」（COM 扩展需重启资源管理器生效）",
            if enabled { "启用" } else { "禁用" },
            item.name
        )
    } else {
        format!("已{}「{}」", if enabled { "启用" } else { "禁用" }, item.name)
    };

    Ok(ContextMenuToggleResult {
        item_id: item.id,
        enabled,
        needs_restart_explorer,
        affected_ids,
        message: msg,
    })
}

fn count_subkeys_bounded(key: &RegKey, cap: usize) -> usize {
    let mut count = 0usize;
    for name in key.enum_keys().filter_map(|k| k.ok()) {
        count += 1;
        if count > cap {
            return count;
        }
        if let Ok(sub) = key.open_subkey_with_flags(&name, KEY_ENUMERATE_SUB_KEYS | KEY_WOW64_64KEY) {
            count += count_subkeys_bounded(&sub, cap - count.min(cap));
            if count > cap {
                return count;
            }
        }
    }
    count
}

fn delete_reg_key_checked(hive: &str, subkey: &str) -> Result<(), String> {
    let root = RegKey::predef(hive_hkey(hive)?);
    let key = root
        .open_subkey_with_flags(
            subkey,
            KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE | DELETE_ACCESS | KEY_WOW64_64KEY,
        )
        .map_err(|e| friendly_reg_err(e, "打开待删除注册表键失败"))?;
    let sub_count = count_subkeys_bounded(&key, MAX_CTX_REG_SUBKEYS);
    drop(key);
    if sub_count > MAX_CTX_REG_SUBKEYS {
        return Err(format!(
            "该注册表项包含超过 {MAX_CTX_REG_SUBKEYS} 个子键，为防误删已拦截"
        ));
    }
    root.delete_subkey_all(subkey)
        .map_err(|e| friendly_reg_err(e, "删除注册表键失败"))
}

pub fn delete_items(item_ids: &[String]) -> ContextMenuBatchDeleteResult {
    let mut outcomes = Vec::with_capacity(item_ids.len());
    let mut succeeded = 0usize;
    let mut failed = 0usize;

    for id in item_ids {
        let item = match get_cached_item(id) {
            Ok(i) => i,
            Err(e) => {
                failed += 1;
                outcomes.push(ContextMenuDeleteOutcome {
                    item_id: id.clone(),
                    item_name: id.clone(),
                    success: false,
                    backup_id: None,
                    error: Some(e),
                });
                continue;
            }
        };

        if item.delete_protected {
            failed += 1;
            outcomes.push(ContextMenuDeleteOutcome {
                item_id: item.id,
                item_name: item.name,
                success: false,
                backup_id: None,
                error: Some("系统核心右键项受保护，禁止删除（可尝试在确认安全的情况下禁用）".to_string()),
            });
            continue;
        }

        let res: Result<String, String> = (|| {
            let (backup_id, backup_file) = backup::allocate_backup_paths(&item.id, &item.kind);
            let original_path;

            match item.kind {
                ContextMenuKind::SendTo => {
                    let dir = sendto_directory()
                        .ok_or_else(|| "无法定位系统 SendTo 目录".to_string())?;
                    let src = Path::new(&item.command);
                    validate_sendto_file(src, &dir)?;
                    backup::backup_and_move_sendto_file(src, &backup_file)?;
                    original_path = item.command.clone();
                }
                _ => {
                    let (hive, subkey) = split_hive_and_subkey(&item.registry_path)
                        .ok_or_else(|| "无效的注册表路径".to_string())?;
                    validate_context_menu_reg_path(&hive, &subkey, &item.kind)?;
                    if item.hive == RegistryHiveScope::Hklm && !elevation::is_process_elevated() {
                        return Err(
                            "权限不足：删除系统级（HKLM）右键项需要管理员权限，请以管理员重启后重试"
                                .to_string(),
                        );
                    }
                    backup::export_registry_key(&item.registry_path, &backup_file)?;
                    delete_reg_key_checked(&hive, &subkey)?;
                    original_path = item.registry_path.clone();
                }
            }

            let rec = ContextMenuBackupRecord {
                id: backup_id.clone(),
                timestamp: backup::now_timestamp(),
                item_name: item.name.clone(),
                scope: item.scope,
                kind: item.kind,
                hive: item.hive,
                original_path,
                backup_path: backup_file.to_string_lossy().to_string(),
                restored: false,
                purged: false,
            };
            backup::append_backup_record(rec)?;
            Ok(backup_id)
        })();

        match res {
            Ok(backup_id) => {
                succeeded += 1;
                {
                    let mut cache = item_cache().lock().unwrap_or_else(|e| e.into_inner());
                    cache.remove(&item.id);
                }
                crate::audit_log::audit(
                    "ctxmenu-delete",
                    &format!("id={} name={} backup_id={backup_id}", item.id, item.name),
                );
                outcomes.push(ContextMenuDeleteOutcome {
                    item_id: item.id,
                    item_name: item.name,
                    success: true,
                    backup_id: Some(backup_id),
                    error: None,
                });
            }
            Err(e) => {
                failed += 1;
                outcomes.push(ContextMenuDeleteOutcome {
                    item_id: item.id,
                    item_name: item.name,
                    success: false,
                    backup_id: None,
                    error: Some(e),
                });
            }
        }
    }

    if succeeded > 0 {
        notify_shell_assoc_changed();
    }

    ContextMenuBatchDeleteResult {
        succeeded,
        failed,
        outcomes,
    }
}

pub fn set_win11_classic(classic: bool) -> Result<Win11MenuStyle, String> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let base_key = r"Software\Classes\CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}";
    if classic {
        let inproc_path = format!(r"{base_key}\InprocServer32");
        let (key, _) = hkcu
            .create_subkey_with_flags(&inproc_path, KEY_SET_VALUE | KEY_WOW64_64KEY)
            .map_err(|e| friendly_reg_err(e, "写入 Win11 经典右键菜单配置失败"))?;
        key.set_value("", &"")
            .map_err(|e| friendly_reg_err(e, "写入 Win11 经典右键默认值失败"))?;
    } else {
        match hkcu.delete_subkey_all(base_key) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(friendly_reg_err(e, "恢复 Win11 默认右键菜单失败")),
        }
    }
    notify_shell_assoc_changed();
    crate::audit_log::audit("ctxmenu-win11-style", &format!("classic={classic}"));
    Ok(get_win11_menu_style())
}

pub fn restart_explorer() -> Result<(), String> {
    notify_shell_assoc_changed();
    let taskkill = elevation::system_tool_path("taskkill.exe")
        .ok_or_else(|| "无法定位 taskkill.exe".to_string())?;
    let explorer = elevation::system_tool_path("explorer.exe")
        .ok_or_else(|| "无法定位 explorer.exe".to_string())?;

    let out = Command::new(&taskkill)
        .args(["/F", "/IM", "explorer.exe"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("结束资源管理器进程失败: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if !stderr.to_lowercase().contains("not found") && !stderr.contains("没有找到") {
            return Err(format!("结束 explorer.exe 失败: {stderr}"));
        }
    }

    std::thread::sleep(Duration::from_millis(380));
    let already_restarted = process_snapshot()
        .into_iter()
        .any(|p| p.name_lower == "explorer.exe");

    if !already_restarted {
        Command::new(&explorer)
            .spawn()
            .map_err(|e| format!("重新启动 explorer.exe 失败: {e}"))?;
    }

    crate::audit_log::audit("ctxmenu-restart-explorer", "restarted=true");
    Ok(())
}

pub fn set_self_integration(enabled: bool) -> Result<SelfIntegrationStatus, String> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let scopes = ["*", "Directory"];

    if enabled {
        let exe = std::env::current_exe().map_err(|e| format!("无法获取当前程序路径: {e}"))?;
        let exe_str = exe.to_string_lossy().to_string();
        let cmd_val = format!("\"{exe_str}\" --shred \"%1\"");
        let icon_val = format!("{exe_str},0");

        for scope in scopes {
            let verb_path = format!(r"Software\Classes\{scope}\shell\{SELF_SHELL_VERB}");
            let (verb_key, _) = hkcu
                .create_subkey_with_flags(&verb_path, KEY_SET_VALUE | KEY_WOW64_64KEY)
                .map_err(|e| friendly_reg_err(e, "创建系统右键集成项失败"))?;
            verb_key
                .set_value("", &"使用软件管家强删/分析")
                .map_err(|e| friendly_reg_err(e, "写入菜单标题失败"))?;
            verb_key
                .set_value("Icon", &icon_val)
                .map_err(|e| friendly_reg_err(e, "写入菜单图标失败"))?;

            let (cmd_key, _) = verb_key
                .create_subkey_with_flags("command", KEY_SET_VALUE | KEY_WOW64_64KEY)
                .map_err(|e| friendly_reg_err(e, "创建右键命令子键失败"))?;
            cmd_key
                .set_value("", &cmd_val)
                .map_err(|e| friendly_reg_err(e, "写入右键启动命令失败"))?;
        }
    } else {
        for scope in scopes {
            let verb_path = format!(r"Software\Classes\{scope}\shell\{SELF_SHELL_VERB}");
            match hkcu.delete_subkey_all(&verb_path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(friendly_reg_err(e, "移除系统右键集成项失败")),
            }
        }
    }

    notify_shell_assoc_changed();
    crate::audit_log::audit("ctxmenu-self-integration", &format!("enabled={enabled}"));
    Ok(get_self_integration_status())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_shred_launch_args_cleanly() {
        assert_eq!(
            parse_shred_target_args(["--foo", "--shred", r"C:\Tools\Demo App"]),
            Some(r"C:\Tools\Demo App".to_string())
        );
        assert_eq!(
            parse_shred_target_args([r#"--shred="D:\Green\App.exe""#]),
            Some(r"D:\Green\App.exe".to_string())
        );
        assert_eq!(
            parse_shred_target_args(["--wait-pid", "1234", "--shred", r"C:\Temp\a"]),
            Some(r"C:\Temp\a".to_string())
        );
        assert_eq!(parse_shred_target_args(["--shred", "   "]), None);
        assert_eq!(parse_shred_target_args(["--wait-pid", "999"]), None);
    }

    #[test]
    fn toggles_hidden_attribute_on_temp_file() {
        let dir = std::env::temp_dir().join(format!("ctxmenu_attr_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("test.lnk");
        fs::write(&file, b"demo").unwrap();

        set_file_hidden(&file, true).unwrap();
        let w = to_wide(file.as_os_str());
        let attrs = unsafe { GetFileAttributesW(w.as_ptr()) };
        assert_ne!(attrs & FILE_ATTRIBUTE_HIDDEN, 0);

        set_file_hidden(&file, false).unwrap();
        let attrs2 = unsafe { GetFileAttributesW(w.as_ptr()) };
        assert_eq!(attrs2 & FILE_ATTRIBUTE_HIDDEN, 0);

        let _ = fs::remove_dir_all(&dir);
    }
}
