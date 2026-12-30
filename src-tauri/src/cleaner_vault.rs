use crate::models::{
    CleanupAction, CleanupReport, CleanupRequest, CleanupStatus, HistoryRecord,
    ItemCleanupOutcome, LeftoverKind, RestoreResult,
};
use crate::process_lock::{find_locking_processes, terminate_locking_processes};
use crate::winutil::to_wide;
use crate::path_guard::{
    find_protected_segment_dirs, is_protected_normalized, is_protected_segment_name,
    is_reparse_point, join_under, lexical_reject_reason, normalize_win_path, validate_delete_path,
    validate_path_identifier,
};
use crate::safety::{default_vault_root, is_protected_registry_path, is_protected_registry_value_path};
use crate::scanner_apps::calc_dir_size_bounded;
use chrono::Local;
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::null;
use std::sync::Mutex;
use uuid::Uuid;
use walkdir::WalkDir;
use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_DELAY_UNTIL_REBOOT};
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY, KEY_WOW64_64KEY};

// 最小权限（替代 KEY_ALL_ACCESS）：删键需枚举+查询+DELETE，删值需查询+设值
const KEY_QUERY_VALUE: u32 = 0x0001;
const KEY_SET_VALUE: u32 = 0x0002;
const KEY_ENUMERATE_SUB_KEYS: u32 = 0x0008;
const DELETE_ACCESS: u32 = 0x0001_0000;
/// 递归删键的子键数上限，超过拒绝（防整棵大子树被误删）
const MAX_REG_SUBKEYS: usize = 500;
use winreg::RegKey;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;


fn history_file(vault_root: &Path) -> PathBuf {
    vault_root.join("history.json")
}

/// history 读写串行化：清理/还原/清空全程持锁，防并发丢更新与孤儿隔离文件。
static HISTORY_LOCK: Mutex<()> = Mutex::new(());

fn lock_history() -> std::sync::MutexGuard<'static, ()> {
    HISTORY_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// 读取历史：文件不存在返回空；损坏则备份 .bak 并报错，绝不静默清零。
fn load_history_locked(vault_root: &Path) -> Result<Vec<HistoryRecord>, String> {
    Ok(crate::persist::read_json(&history_file(vault_root))?.unwrap_or_default())
}

pub fn load_history(vault_root: &Path) -> Result<Vec<HistoryRecord>, String> {
    let _guard = lock_history();
    Ok(load_history_locked(vault_root)?
        .into_iter()
        .filter(|r| !r.purged)
        .collect())
}

fn save_history(vault_root: &Path, records: &[HistoryRecord]) -> Result<(), String> {
    let data =
        serde_json::to_string_pretty(records).map_err(|e| format!("序列化历史记录失败: {e}"))?;
    crate::persist::atomic_write(&history_file(vault_root), &data)
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| format!("创建备份目录失败: {e}"))?;
    for entry in fs::read_dir(src).map_err(|e| format!("读取源目录失败: {e}"))? {
        let entry = entry.map_err(|e| format!("遍历源目录失败: {e}"))?;
        let s_path = entry.path();
        let d_path = dst.join(entry.file_name());
        // 遇 junction/symlink 直接报错中止：跟随复制会把链接目标
        // 内容搬进隔离仓、指向祖先还会无限递归；静默跳过则备份
        // 不完整、随后删源会丢掉链接。报错后源目录保持原样。
        let meta = fs::symlink_metadata(&s_path)
            .map_err(|e| format!("读取源路径属性失败 {}: {e}", s_path.display()))?;
        if is_reparse_point(&meta) {
            return Err(format!(
                "源目录含链接（junction/symlink）{}，跨盘复制已中止，源文件未删除，请手动处理该链接后重试",
                s_path.display()
            ));
        }
        if meta.is_dir() {
            copy_dir_recursive(&s_path, &d_path)?;
        } else if meta.is_file() {
            fs::copy(&s_path, &d_path).map_err(|e| format!("复制文件失败: {e}"))?;
        } else {
            return Err(format!(
                "源目录含非常规文件 {}，跨盘复制已中止，源文件未删除",
                s_path.display()
            ));
        }
    }
    Ok(())
}

fn move_path(src: &Path, dst: &Path) -> Result<(), String> {
    // 根是链接时拒绝移动：rename 会搬链接本身、复制会跟随目标，语义都不对
    if let Ok(meta) = fs::symlink_metadata(src) {
        if is_reparse_point(&meta) {
            return Err("目标根目录是链接（junction/symlink），拒绝跟随移动".to_string());
        }
    }
    // 目标已存在（含断链）即冲突，绝不覆盖
    if fs::symlink_metadata(dst).is_ok() {
        return Err(format!(
            "目标路径已存在同名内容，已拒绝覆盖: {}",
            dst.display()
        ));
    }
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建目标父目录失败: {e}"))?;
    }
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(_) => {
            // Cross-drive fallback: copy then delete。
            // 复制失败（含遇链接）清理半成品目标、源保持原样；
            // 复制成功后源可整棵移除（含 .git，备份已完整）。
            if src.is_dir() {
                if let Err(e) = copy_dir_recursive(src, dst) {
                    let _ = remove_fs_path_allow_protected(dst);
                    return Err(e);
                }
                remove_fs_path_allow_protected(src)
                    .map_err(|e| format!("复制后移除源目录失败: {e}"))?;
            } else {
                fs::copy(src, dst).map_err(|e| format!("跨盘符复制文件失败: {e}"))?;
                fs::remove_file(src).map_err(|e| format!("复制后移除源文件失败: {e}"))?;
            }
            Ok(())
        }
    }
}

/// 递归删除：跳过 .git/.gemini 并在结果里报告（Err 说明未完全
/// 删除、保护内容仍在），链接只删链接本身。
fn remove_fs_path(path: &Path) -> Result<(), String> {
    if path
        .file_name()
        .map(|n| is_protected_segment_name(&n.to_string_lossy()))
        .unwrap_or(false)
    {
        return Err("目标本身是受保护目录（.git/.gemini），已拒绝删除".to_string());
    }
    let mut protected_skipped = 0usize;
    remove_fs_path_inner(path, true, &mut protected_skipped)?;
    if protected_skipped > 0 {
        return Err(format!(
            "已跳过 {protected_skipped} 处受保护目录（.git/.gemini），其余内容已删除，保护内容仍保留在原处"
        ));
    }
    Ok(())
}

/// 整棵删除含保护目录：仅用于清空隔离备份、跨盘复制成功后
/// 移除源（备份已完整）等明确场景。
fn remove_fs_path_allow_protected(path: &Path) -> Result<(), String> {
    let mut ignored = 0usize;
    remove_fs_path_inner(path, false, &mut ignored)
}

fn remove_fs_path_inner(
    path: &Path,
    skip_protected: bool,
    protected_skipped: &mut usize,
) -> Result<(), String> {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return Ok(());
    };
    if is_reparse_point(&meta) {
        // 只删链接本身，绝不跟随到目标。junction 用 remove_dir，文件链接用 remove_file。
        return fs::remove_dir(path)
            .or_else(|_| fs::remove_file(path))
            .map_err(|e| format!("删除链接失败: {e}"));
    }
    if meta.is_dir() {
        let skipped_before = *protected_skipped;
        // 手工递归：子项中的 junction 只删链接，避免 remove_dir_all 行为差异
        for entry in fs::read_dir(path).map_err(|e| format!("读取目录失败: {e}"))? {
            let entry = entry.map_err(|e| format!("遍历目录失败: {e}"))?;
            let child = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            let child_is_dir = fs::symlink_metadata(&child)
                .map(|m| m.is_dir() && !is_reparse_point(&m))
                .unwrap_or(false);
            if skip_protected && child_is_dir && is_protected_segment_name(&name) {
                *protected_skipped += 1;
                continue;
            }
            remove_fs_path_inner(&child, skip_protected, protected_skipped)?;
        }
        if skip_protected && *protected_skipped > skipped_before {
            // 目录壳里还有保护内容，保留壳，不报错中断上层汇总
            return Ok(());
        }
        fs::remove_dir(path).map_err(|e| format!("删除目录失败: {e}"))
    } else {
        fs::remove_file(path).map_err(|e| format!("删除文件失败: {e}"))
    }
}

/// 重启删除登记结果：逐项登记，中途失败也要如实反映已登记数量，
/// 不能报 Failed 却已经把一部分登记成重启永久删除。
struct RebootScheduleOutcome {
    scheduled: usize,
    failed: usize,
    total: usize,
    protected_skipped: usize,
}

fn schedule_reboot_delete(path: &Path) -> RebootScheduleOutcome {
    let mut targets: Vec<PathBuf> = Vec::new();
    let mut protected_skipped = 0usize;
    if path.is_dir() {
        // contents_first 保证子项先登记、父目录后登记；不跟随链接；
        // .git/.gemini 子树不登记重启删除，计数报告
        for entry in WalkDir::new(path)
            .contents_first(true)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| {
                if e.depth() > 0
                    && e.file_type().is_dir()
                    && is_protected_segment_name(&e.file_name().to_string_lossy())
                {
                    protected_skipped += 1;
                    return false;
                }
                true
            })
            .filter_map(|e| e.ok())
        {
            targets.push(entry.into_path());
        }
    } else {
        targets.push(path.to_path_buf());
    }

    let total = targets.len();
    let mut scheduled = 0usize;
    let mut failed = 0usize;
    for t in targets {
        let wide = to_wide(t.as_os_str());
        let ok = unsafe { MoveFileExW(wide.as_ptr(), null(), MOVEFILE_DELAY_UNTIL_REBOOT) };
        if ok == 0 {
            failed += 1;
        } else {
            scheduled += 1;
        }
    }
    RebootScheduleOutcome {
        scheduled,
        failed,
        total,
        protected_skipped,
    }
}

/// 重启兜底只允许永久删除模式：用户选隔离/回收站时，
/// 执行失败绝不偷换成重启永久删除（绕过隔离区、不可恢复）。
fn reboot_fallback_allowed(action: &CleanupAction, fallback_enabled: bool) -> bool {
    fallback_enabled && *action == CleanupAction::PermanentDelete
}

fn split_hive_and_subkey(full_path: &str) -> Option<(String, String)> {
    let trimmed = full_path.trim().trim_matches('\\');
    let (hive, sub) = trimmed.split_once('\\')?;
    Some((hive.to_uppercase(), sub.to_string()))
}

fn export_reg_key(full_key: &str, backup_file: &Path) -> Result<(), String> {
    if let Some(parent) = backup_file.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建注册表备份目录失败: {e}"))?;
    }
    let out = Command::new("reg.exe")
        .args([
            "export",
            full_key,
            &backup_file.to_string_lossy(),
            "/y",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("调用 reg.exe 备份失败: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if err.is_empty() {
            "reg.exe export 返回失败".to_string()
        } else {
            err
        });
    }
    Ok(())
}

fn count_reg_subkeys(key: &RegKey, view: u32, cap: usize) -> usize {
    let mut count = 0usize;
    for name in key.enum_keys().filter_map(|k| k.ok()) {
        count += 1;
        if count > cap {
            return count;
        }
        if let Ok(child) = key.open_subkey_with_flags(&name, KEY_ENUMERATE_SUB_KEYS | view) {
            count += count_reg_subkeys(&child, view, cap - count.min(cap));
            if count > cap {
                return count;
            }
        }
    }
    count
}

fn delete_reg_key(hive: &str, subkey: &str) -> Result<(), String> {
    let root_hkey = match hive {
        "HKCU" | "HKEY_CURRENT_USER" => HKEY_CURRENT_USER,
        "HKLM" | "HKEY_LOCAL_MACHINE" => HKEY_LOCAL_MACHINE,
        _ => return Err("不支持的注册表根键".to_string()),
    };
    let root = RegKey::predef(root_hkey);
    // Try both 64-bit and 32-bit view when appropriate
    let is_wow = subkey.to_lowercase().contains("wow6432node");
    let view = if is_wow { KEY_WOW64_32KEY } else { KEY_WOW64_64KEY };
    // 子键数上限：整棵大子树拒绝递归删
    if let Ok(key) = root.open_subkey_with_flags(subkey, KEY_ENUMERATE_SUB_KEYS | view) {
        if count_reg_subkeys(&key, view, MAX_REG_SUBKEYS) > MAX_REG_SUBKEYS {
            return Err(format!(
                "注册表项子键数超过上限 {MAX_REG_SUBKEYS}，已拒绝递归删除"
            ));
        }
    }
    let flag = KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE | DELETE_ACCESS | view;
    if let Some((parent, leaf)) = subkey.rsplit_once('\\') {
        if let Ok(p) = root.open_subkey_with_flags(parent, flag) {
            if p.delete_subkey_all(leaf).is_ok() {
                return Ok(());
            }
        }
    }
    // Fallback to reg.exe delete
    let full = format!(r"{hive}\{subkey}");
    let out = Command::new("reg.exe")
        .args(["delete", &full, "/f"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("调用 reg.exe 删除失败: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(())
}

fn delete_reg_value(hive: &str, subkey: &str, value_name: &str) -> Result<(), String> {
    let root_hkey = match hive {
        "HKCU" | "HKEY_CURRENT_USER" => HKEY_CURRENT_USER,
        "HKLM" | "HKEY_LOCAL_MACHINE" => HKEY_LOCAL_MACHINE,
        _ => return Err("不支持的注册表根键".to_string()),
    };
    let root = RegKey::predef(root_hkey);
    let is_wow = subkey.to_lowercase().contains("wow6432node");
    let view = if is_wow { KEY_WOW64_32KEY } else { KEY_WOW64_64KEY };
    let flag = KEY_QUERY_VALUE | KEY_SET_VALUE | view;
    let key = root
        .open_subkey_with_flags(subkey, flag)
        .map_err(|e| format!("无法打开注册表键: {e}"))?;
    key.delete_value(value_name)
        .map_err(|e| format!("删除注册表值「{value_name}」失败: {e}"))
}

/// 计划任务护栏：仅系统任务根 \Microsoft\ 开头禁止删除
/// （第三方任务路径里含 Microsoft 段如 \Acme\Microsoft\Updater
/// 不误拦）；同时拒绝空名、.. 组件与非法字符，防拼路径穿越。
fn validate_scheduled_task_name(task_name: &str) -> Result<String, String> {
    let trimmed = task_name.trim();
    if trimmed.is_empty() {
        return Err("计划任务名为空，已拒绝删除".to_string());
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|'))
    {
        return Err(format!("计划任务名含非法字符，已拒绝删除：{trimmed}"));
    }
    let normalized = trimmed.replace('/', "\\");
    let components: Vec<&str> = normalized
        .split('\\')
        .filter(|c| !c.is_empty())
        .collect();
    if components.is_empty() || components.iter().any(|c| *c == ".." || *c == ".") {
        return Err(format!("计划任务名不合法，已拒绝删除：{trimmed}"));
    }
    if components
        .first()
        .map(|c| c.eq_ignore_ascii_case("microsoft"))
        .unwrap_or(false)
    {
        return Err(format!(
            "安全护栏拦截：系统计划任务禁止删除：{trimmed}"
        ));
    }
    Ok(format!("\\{}", components.join("\\")))
}

pub fn execute_cleanup_with_vault(
    req: &CleanupRequest,
    vault_root: &Path,
) -> Result<CleanupReport, String> {
    // 全程持锁串行化；先校验 history 可读（损坏先备份报错），
    // 避免删完才发现存不下记录、隔离文件成孤儿。
    let _history_guard = lock_history();
    let mut history = load_history_locked(vault_root)?;
    let history_id = Uuid::new_v4().to_string();
    let timestamp = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let quarantine_dir = vault_root.join("quarantine").join(&history_id);
    let reg_backup_dir = vault_root.join("reg_backups").join(&history_id);

    let mut outcomes = Vec::new();
    let mut total_freed = 0u64;
    let mut succeeded_count = 0usize;
    let mut scheduled_reboot_count = 0usize;
    let mut failed_count = 0usize;
    let mut skipped_count = 0usize;
    let mut reg_index = 0usize;

    for item in &req.items {
        match item.kind {
            LeftoverKind::Directory | LeftoverKind::File | LeftoverKind::Shortcut => {
                let target_path = PathBuf::from(&item.path);
                if target_path.exists() {
                    // 删除前硬校验：词法拒绝 + canonicalize 真实目标复检 + 根链接拒绝
                    if let Err(reason) = validate_delete_path(&target_path) {
                        skipped_count += 1;
                        outcomes.push(ItemCleanupOutcome {
                            item_id: item.id.clone(),
                            kind: item.kind.clone(),
                            original_path: item.path.clone(),
                            registry_value_name: None,
                            status: CleanupStatus::SkippedProtected,
                            backup_path: None,
                            error: Some(reason),
                            freed_bytes: 0,
                        });
                        continue;
                    }
                }
                if !target_path.exists() {
                    succeeded_count += 1;
                    outcomes.push(ItemCleanupOutcome {
                        item_id: item.id.clone(),
                        kind: item.kind.clone(),
                        original_path: item.path.clone(),
                        registry_value_name: None,
                        status: CleanupStatus::Deleted,
                        backup_path: None,
                        error: Some("目标已不存在".to_string()),
                        freed_bytes: 0,
                    });
                    continue;
                }

                let size_bytes = if item.size_bytes > 0 {
                    item.size_bytes
                } else {
                    calc_dir_size_bounded(&target_path, 20_000)
                };

                let perform = || -> Result<(CleanupStatus, Option<String>), String> {
                    match req.action {
                        CleanupAction::Quarantine => {
                            // item.id 来自前端，白名单校验防路径穿越出隔离仓
                            let dst = join_under(&quarantine_dir, &item.id)?.join("payload");
                            move_path(&target_path, &dst)?;
                            Ok((CleanupStatus::Quarantined, Some(dst.to_string_lossy().to_string())))
                        }
                        CleanupAction::RecycleBin => {
                            // 含 .git/.gemini 时拒绝整棵移入回收站，
                            // 建议改用隔离（完整保留）或永久删除（跳过保护目录）
                            let leaf_protected = target_path
                                .file_name()
                                .map(|n| is_protected_segment_name(&n.to_string_lossy()))
                                .unwrap_or(false);
                            if leaf_protected
                                || (target_path.is_dir()
                                    && !find_protected_segment_dirs(&target_path, 1).is_empty())
                            {
                                return Err(
                                    "目标含受保护目录（.git/.gemini），已拒绝整棵移入回收站，请改用隔离模式"
                                        .to_string(),
                                );
                            }
                            trash::delete(&target_path)
                                .map_err(|e| format!("移入回收站失败: {e}"))?;
                            Ok((CleanupStatus::Recycled, None))
                        }
                        CleanupAction::PermanentDelete => {
                            remove_fs_path(&target_path)?;
                            Ok((CleanupStatus::Deleted, None))
                        }
                    }
                };

                let mut res = perform();
                if res.is_err() && req.terminate_locking_processes {
                    let locks: Vec<_> = find_locking_processes(&target_path)
                        .into_iter()
                        .filter(|p| !p.is_critical_system)
                        .collect();
                    if !locks.is_empty() {
                        terminate_locking_processes(&locks);
                        std::thread::sleep(std::time::Duration::from_millis(250));
                        res = perform();
                    }
                }

                match res {
                    Ok((status, backup_path)) => {
                        succeeded_count += 1;
                        total_freed = total_freed.saturating_add(size_bytes);
                        outcomes.push(ItemCleanupOutcome {
                            item_id: item.id.clone(),
                            kind: item.kind.clone(),
                            original_path: item.path.clone(),
                            registry_value_name: None,
                            status,
                            backup_path,
                            error: None,
                            freed_bytes: size_bytes,
                        });
                    }
                    Err(e) if reboot_fallback_allowed(&req.action, req.schedule_reboot_fallback) => {
                        let outcome = schedule_reboot_delete(&target_path);
                        if outcome.scheduled > 0 {
                            // 含部分登记成功：如实报 ScheduledForReboot 并注明未登记数量
                            scheduled_reboot_count += 1;
                            let protected_note = if outcome.protected_skipped > 0 {
                                format!(
                                    "；另有 {} 处受保护目录（.git/.gemini）未登记重启删除，将保留",
                                    outcome.protected_skipped
                                )
                            } else {
                                String::new()
                            };
                            let note = if outcome.failed > 0 {
                                format!(
                                    "当前被占用（{e}），已计划下次重启时删除 {}/{} 项，另有 {} 项登记失败（可能需要管理员权限），重启后请复查残留",
                                    outcome.scheduled, outcome.total, outcome.failed
                                ) + &protected_note
                            } else {
                                format!("当前被占用（{e}），已计划下次重启时自动删除")
                                    + &protected_note
                            };
                            outcomes.push(ItemCleanupOutcome {
                                item_id: item.id.clone(),
                                kind: item.kind.clone(),
                                original_path: item.path.clone(),
                                registry_value_name: None,
                                status: CleanupStatus::ScheduledForReboot,
                                backup_path: None,
                                error: Some(note),
                                freed_bytes: 0,
                            });
                        } else {
                            failed_count += 1;
                            outcomes.push(ItemCleanupOutcome {
                                item_id: item.id.clone(),
                                kind: item.kind.clone(),
                                original_path: item.path.clone(),
                                registry_value_name: None,
                                status: CleanupStatus::Failed,
                                backup_path: None,
                                error: Some(format!(
                                    "{e}；重启兜底登记全部失败（{} 项），可能需要管理员权限",
                                    outcome.total
                                )),
                                freed_bytes: 0,
                            });
                        }
                    }
                    Err(e) if req.schedule_reboot_fallback => {
                        // 隔离/回收站模式：兜底不得偷换语义，如实失败
                        failed_count += 1;
                        outcomes.push(ItemCleanupOutcome {
                            item_id: item.id.clone(),
                            kind: item.kind.clone(),
                            original_path: item.path.clone(),
                            registry_value_name: None,
                            status: CleanupStatus::Failed,
                            backup_path: None,
                            error: Some(format!(
                                "{e}；当前为隔离/回收站模式，已拒绝改用重启永久删除兜底，文件未被删除"
                            )),
                            freed_bytes: 0,
                        });
                    }
                    Err(e) => {
                        failed_count += 1;
                        outcomes.push(ItemCleanupOutcome {
                            item_id: item.id.clone(),
                            kind: item.kind.clone(),
                            original_path: item.path.clone(),
                            registry_value_name: None,
                            status: CleanupStatus::Failed,
                            backup_path: None,
                            error: Some(e),
                            freed_bytes: 0,
                        });
                    }
                }
            }
            LeftoverKind::RegistryKey | LeftoverKind::RegistryValue | LeftoverKind::StartupEntry => {
                let Some((hive, subkey)) = split_hive_and_subkey(&item.path) else {
                    failed_count += 1;
                    outcomes.push(ItemCleanupOutcome {
                        item_id: item.id.clone(),
                        kind: item.kind.clone(),
                        original_path: item.path.clone(),
                        registry_value_name: item.registry_value_name.clone(),
                        status: CleanupStatus::Failed,
                        backup_path: None,
                        error: Some("无法解析注册表路径".to_string()),
                        freed_bytes: 0,
                    });
                    continue;
                };

                let reg_protected = if item.registry_value_name.is_some() {
                    is_protected_registry_value_path(&hive, &subkey)
                } else {
                    is_protected_registry_path(&hive, &subkey)
                };
                if reg_protected {
                    skipped_count += 1;
                    outcomes.push(ItemCleanupOutcome {
                        item_id: item.id.clone(),
                        kind: item.kind.clone(),
                        original_path: item.path.clone(),
                        registry_value_name: item.registry_value_name.clone(),
                        status: CleanupStatus::SkippedProtected,
                        backup_path: None,
                        error: Some("安全护栏拦截：受保护注册表路径禁止删除".to_string()),
                        freed_bytes: 0,
                    });
                    continue;
                }

                // Always back up registry key to .reg before deleting
                reg_index += 1;
                let backup_file = reg_backup_dir.join(format!("{reg_index:03}.reg"));
                if let Err(e) = export_reg_key(&item.path, &backup_file) {
                    failed_count += 1;
                    outcomes.push(ItemCleanupOutcome {
                        item_id: item.id.clone(),
                        kind: item.kind.clone(),
                        original_path: item.path.clone(),
                        registry_value_name: item.registry_value_name.clone(),
                        status: CleanupStatus::Failed,
                        backup_path: None,
                        error: Some(format!("删除前备份注册表失败，已拒绝盲删：{e}")),
                        freed_bytes: 0,
                    });
                    continue;
                }

                let del_res = if let Some(ref val_name) = item.registry_value_name {
                    delete_reg_value(&hive, &subkey, val_name)
                } else {
                    delete_reg_key(&hive, &subkey)
                };

                match del_res {
                    Ok(()) => {
                        succeeded_count += 1;
                        outcomes.push(ItemCleanupOutcome {
                            item_id: item.id.clone(),
                            kind: item.kind.clone(),
                            original_path: item.path.clone(),
                            registry_value_name: item.registry_value_name.clone(),
                            status: CleanupStatus::Quarantined,
                            backup_path: Some(backup_file.to_string_lossy().to_string()),
                            error: None,
                            freed_bytes: 0,
                        });
                    }
                    Err(e) => {
                        failed_count += 1;
                        outcomes.push(ItemCleanupOutcome {
                            item_id: item.id.clone(),
                            kind: item.kind.clone(),
                            original_path: item.path.clone(),
                            registry_value_name: item.registry_value_name.clone(),
                            status: CleanupStatus::Failed,
                            backup_path: Some(backup_file.to_string_lossy().to_string()),
                            error: Some(e),
                            freed_bytes: 0,
                        });
                    }
                }
            }
            LeftoverKind::ScheduledTask => {
                // 护栏先行：系统任务/非法名直接拦截，不备份不删除
                let task_name = match validate_scheduled_task_name(&item.path) {
                    Ok(n) => n,
                    Err(reason) => {
                        skipped_count += 1;
                        outcomes.push(ItemCleanupOutcome {
                            item_id: item.id.clone(),
                            kind: item.kind.clone(),
                            original_path: item.path.clone(),
                            registry_value_name: None,
                            status: CleanupStatus::SkippedProtected,
                            backup_path: None,
                            error: Some(reason),
                            freed_bytes: 0,
                        });
                        continue;
                    }
                };
                // XML 备份必须成功才删（与注册表口径一致），备份失败拒绝盲删
                let xml_src = PathBuf::from(r"C:\Windows\System32\Tasks")
                    .join(task_name.trim_start_matches('\\'));
                let backup_dst = join_under(
                    &quarantine_dir.join("tasks"),
                    &format!("{}.xml", item.id),
                );
                let backup_res = backup_dst.and_then(|dst| {
                    if !xml_src.is_file() {
                        return Err(format!(
                            "未找到计划任务 XML（{}），无法备份，已拒绝盲删",
                            xml_src.display()
                        ));
                    }
                    if fs::symlink_metadata(&xml_src)
                        .map(|m| is_reparse_point(&m))
                        .unwrap_or(true)
                    {
                        return Err("计划任务 XML 是链接，已拒绝跟随备份与删除".to_string());
                    }
                    if let Some(parent) = dst.parent() {
                        fs::create_dir_all(parent)
                            .map_err(|e| format!("创建计划任务备份目录失败: {e}"))?;
                    }
                    fs::copy(&xml_src, &dst)
                        .map_err(|e| format!("备份计划任务 XML 失败，已拒绝盲删: {e}"))?;
                    Ok(dst)
                });
                let backup_path = match backup_res {
                    Ok(dst) => dst,
                    Err(e) => {
                        failed_count += 1;
                        outcomes.push(ItemCleanupOutcome {
                            item_id: item.id.clone(),
                            kind: item.kind.clone(),
                            original_path: item.path.clone(),
                            registry_value_name: None,
                            status: CleanupStatus::Failed,
                            backup_path: None,
                            error: Some(e),
                            freed_bytes: 0,
                        });
                        continue;
                    }
                };
                let backup_str = Some(backup_path.to_string_lossy().to_string());
                let out = Command::new("schtasks.exe")
                    .args(["/Delete", "/TN", &task_name, "/F"])
                    .creation_flags(CREATE_NO_WINDOW)
                    .output();
                match out {
                    Ok(o) if o.status.success() => {
                        succeeded_count += 1;
                        outcomes.push(ItemCleanupOutcome {
                            item_id: item.id.clone(),
                            kind: item.kind.clone(),
                            // Quarantined 而非 Deleted：XML 已备份，可一键还原
                            status: CleanupStatus::Quarantined,
                            original_path: task_name.clone(),
                            registry_value_name: None,
                            backup_path: backup_str,
                            error: None,
                            freed_bytes: 0,
                        });
                    }
                    Ok(o) => {
                        failed_count += 1;
                        outcomes.push(ItemCleanupOutcome {
                            item_id: item.id.clone(),
                            kind: item.kind.clone(),
                            original_path: item.path.clone(),
                            registry_value_name: None,
                            status: CleanupStatus::Failed,
                            backup_path: backup_str,
                            error: Some(String::from_utf8_lossy(&o.stderr).trim().to_string()),
                            freed_bytes: 0,
                        });
                    }
                    Err(e) => {
                        failed_count += 1;
                        outcomes.push(ItemCleanupOutcome {
                            item_id: item.id.clone(),
                            kind: item.kind.clone(),
                            original_path: item.path.clone(),
                            registry_value_name: None,
                            status: CleanupStatus::Failed,
                            backup_path: backup_str,
                            error: Some(format!("调用 schtasks 失败: {e}")),
                            freed_bytes: 0,
                        });
                    }
                }
            }
        }
    }

    let q_str = if quarantine_dir.exists() {
        quarantine_dir.to_string_lossy().to_string()
    } else {
        String::new()
    };
    let r_str = if reg_backup_dir.exists() {
        reg_backup_dir.to_string_lossy().to_string()
    } else {
        String::new()
    };

    history.insert(
        0,
        HistoryRecord {
            id: history_id.clone(),
            timestamp: timestamp.clone(),
            app_name: req.app_name.clone(),
            app_source: req.app_source.clone(),
            uninstall_mode: req.uninstall_mode.clone(),
            action: req.action.clone(),
            total_freed_bytes: total_freed,
            restored: false,
            purged: false,
            quarantine_dir: q_str.clone(),
            reg_backup_dir: r_str.clone(),
            outcomes: outcomes.clone(),
        },
    );
    save_history(vault_root, &history)?;

    Ok(CleanupReport {
        history_id,
        timestamp,
        total_freed_bytes: total_freed,
        succeeded_count,
        scheduled_reboot_count,
        failed_count,
        skipped_count,
        reg_backup_dir: r_str,
        quarantine_dir: q_str,
        outcomes,
    })
}

pub fn execute_cleanup(req: &CleanupRequest) -> Result<CleanupReport, String> {
    execute_cleanup_with_vault(req, &default_vault_root())
}


/// 注册表键/值当前是否存在（还原冲突检查：已重建则不覆盖导入）。
fn reg_entry_exists(hive: &str, subkey: &str, value_name: Option<&str>) -> bool {
    let root_hkey = match hive {
        "HKCU" | "HKEY_CURRENT_USER" => HKEY_CURRENT_USER,
        "HKLM" | "HKEY_LOCAL_MACHINE" => HKEY_LOCAL_MACHINE,
        _ => return false,
    };
    let root = RegKey::predef(root_hkey);
    let is_wow = subkey.to_lowercase().contains("wow6432node");
    let view = if is_wow { KEY_WOW64_32KEY } else { KEY_WOW64_64KEY };
    let Ok(key) = root.open_subkey_with_flags(subkey, KEY_QUERY_VALUE | view) else {
        return false;
    };
    match value_name {
        Some(name) => key.get_raw_value(name).is_ok(),
        None => true,
    }
}

/// 备份路径必须位于隔离仓内（history 被篡改时不能把任意
/// 文件当备份搬走/导入）。
fn backup_inside_vault(backup: &Path, vault_root: &Path) -> bool {
    let vault_norm = normalize_win_path(vault_root);
    let backup_norm = normalize_win_path(backup);
    if backup_norm.starts_with(&(vault_norm.clone() + "\\")) {
        return true;
    }
    // 词法对不上时再比 canonical（父目录 junction 等）
    if let (Ok(bc), Ok(vc)) = (fs::canonicalize(backup), fs::canonicalize(vault_root)) {
        let bc_norm = normalize_win_path(&bc);
        let vc_norm = normalize_win_path(&vc);
        return bc_norm.starts_with(&(vc_norm + "\\"));
    }
    false
}

pub fn restore_from_vault_with_root(history_id: &str, vault_root: &Path) -> Result<RestoreResult, String> {
    let _history_guard = lock_history();
    let mut history = load_history_locked(vault_root)?;
    let idx = history
        .iter()
        .position(|r| r.id == history_id)
        .ok_or_else(|| "未找到对应的清理记录".to_string())?;
    if history[idx].purged {
        return Err("该记录的隔离区备份已被彻底清空，无法还原".to_string());
    }
    if history[idx].restored {
        return Err("该记录已经还原过，拒绝重复还原覆盖现有内容".to_string());
    }

    let mut restored_files = 0usize;
    let mut restored_reg_files = 0usize;
    let mut restored_tasks = 0usize;
    let mut errors = Vec::new();

    let outcomes = history[idx].outcomes.clone();
    for out in &outcomes {
        if out.status != CleanupStatus::Quarantined {
            continue;
        }
        let Some(ref backup) = out.backup_path else {
            continue;
        };
        let bpath = PathBuf::from(backup);
        if fs::symlink_metadata(&bpath).is_err() {
            // 部分还原后重试：文件类备份已搬回原处属已还原，跳过不报错
            let already_restored = matches!(
                out.kind,
                LeftoverKind::Directory | LeftoverKind::File | LeftoverKind::Shortcut
            ) && fs::symlink_metadata(&out.original_path).is_ok();
            if !already_restored {
                errors.push(format!("备份已不存在，无法还原：{}", bpath.display()));
            }
            continue;
        }
        if !backup_inside_vault(&bpath, vault_root) {
            errors.push(format!(
                "备份路径不在隔离仓内，已拒绝还原：{}",
                bpath.display()
            ));
            continue;
        }

        match out.kind {
            LeftoverKind::Directory | LeftoverKind::File | LeftoverKind::Shortcut => {
                let dst = PathBuf::from(&out.original_path);
                if let Some(reason) = lexical_reject_reason(&dst) {
                    errors.push(format!("原路径不合法，拒绝还原：{}（{reason}）", dst.display()));
                    continue;
                }
                if is_protected_normalized(&normalize_win_path(&dst)) {
                    errors.push(format!(
                        "原路径命中受保护清单，拒绝还原覆盖：{}",
                        dst.display()
                    ));
                    continue;
                }
                // 含断链在内的任何同名存在都算冲突，不覆盖
                if fs::symlink_metadata(&dst).is_ok() {
                    errors.push(format!("原路径已存在同名内容，跳过覆盖：{}", dst.display()));
                    continue;
                }
                match move_path(&bpath, &dst) {
                    Ok(()) => restored_files += 1,
                    Err(e) => errors.push(format!("还原 {} 失败：{e}", dst.display())),
                }
            }
            LeftoverKind::RegistryKey | LeftoverKind::RegistryValue | LeftoverKind::StartupEntry => {
                // 冲突检查：键/值已被应用重建时不覆盖导入
                if let Some((hive, subkey)) = split_hive_and_subkey(&out.original_path) {
                    if reg_entry_exists(&hive, &subkey, out.registry_value_name.as_deref()) {
                        errors.push(format!(
                            "注册表项已存在（可能已被应用重建），跳过覆盖导入：{}",
                            out.original_path
                        ));
                        continue;
                    }
                }
                let res = Command::new("reg.exe")
                    .args(["import", &bpath.to_string_lossy()])
                    .creation_flags(CREATE_NO_WINDOW)
                    .output();
                match res {
                    Ok(o) if o.status.success() => restored_reg_files += 1,
                    Ok(o) => errors.push(format!(
                        "导入注册表备份 {} 失败：{}",
                        bpath.display(),
                        String::from_utf8_lossy(&o.stderr).trim()
                    )),
                    Err(e) => errors.push(format!("调用 reg.exe import 失败：{e}")),
                }
            }
            LeftoverKind::ScheduledTask => {
                // 用备份 XML 重建计划任务；护栏同样校验任务名
                match validate_scheduled_task_name(&out.original_path) {
                    Ok(task_name) => {
                        // 冲突检查：同名任务已存在时不覆盖重建
                        let query = Command::new("schtasks.exe")
                            .args(["/Query", "/TN", &task_name])
                            .creation_flags(CREATE_NO_WINDOW)
                            .output();
                        if matches!(&query, Ok(o) if o.status.success()) {
                            errors.push(format!(
                                "计划任务已存在，跳过覆盖还原：{task_name}"
                            ));
                            continue;
                        }
                        // 不带 /F：竞态下任务被重建时创建失败而非覆盖
                        let res = Command::new("schtasks.exe")
                            .args([
                                "/Create",
                                "/TN",
                                &task_name,
                                "/XML",
                                &bpath.to_string_lossy(),
                            ])
                            .creation_flags(CREATE_NO_WINDOW)
                            .output();
                        match res {
                            Ok(o) if o.status.success() => restored_tasks += 1,
                            Ok(o) => errors.push(format!(
                                "还原计划任务 {task_name} 失败：{}",
                                String::from_utf8_lossy(&o.stderr).trim()
                            )),
                            Err(e) => errors.push(format!("调用 schtasks 还原失败：{e}")),
                        }
                    }
                    Err(reason) => errors.push(format!("拒绝还原计划任务：{reason}")),
                }
            }
        }
    }

    if errors.is_empty() {
        history[idx].restored = true;
    } else {
        let _ = crate::audit_log::audit_failure(
            "vault-restore",
            &format!("history_id={history_id} errors={}", errors.join("; ")),
        );
    }
    save_history(vault_root, &history)?;

    Ok(RestoreResult {
        history_id: history_id.to_string(),
        restored_files,
        restored_reg_files,
        restored_tasks,
        errors,
    })
}

pub fn restore_from_vault(history_id: &str) -> Result<RestoreResult, String> {
    restore_from_vault_with_root(history_id, &default_vault_root())
}

pub fn purge_vault_entry_with_root(history_id: &str, vault_root: &Path) -> Result<(), String> {
    let _history_guard = lock_history();
    let mut history = load_history_locked(vault_root)?;
    let idx = history
        .iter()
        .position(|r| r.id == history_id)
        .ok_or_else(|| "未找到对应的清理记录".to_string())?;

    validate_path_identifier(history_id)?;
    let q_dir = join_under(&vault_root.join("quarantine"), history_id)?;
    if q_dir.exists() {
        remove_fs_path_allow_protected(&q_dir)
            .map_err(|e| format!("清空隔离文件失败: {e}"))?;
    }
    let r_dir = join_under(&vault_root.join("reg_backups"), history_id)?;
    if r_dir.exists() {
        remove_fs_path_allow_protected(&r_dir)
            .map_err(|e| format!("清空注册表备份失败: {e}"))?;
    }
    history.remove(idx);
    save_history(vault_root, &history)?;
    Ok(())
}

pub fn purge_vault_entry(history_id: &str) -> Result<(), String> {
    purge_vault_entry_with_root(history_id, &default_vault_root())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{AppSource, ConfidenceLevel, LeftoverItem, UninstallMode};

    #[test]
    fn quarantine_restore_and_purge_roundtrip() {
        let sandbox = std::env::temp_dir().join(format!("apps_assistant_vault_{}", Uuid::new_v4()));
        let vault_root = sandbox.join("vault");
        let target_dir = sandbox.join("FakeApp");
        let target_file = target_dir.join("hello.txt");
        fs::create_dir_all(&target_dir).unwrap();
        fs::write(&target_file, b"important user data").unwrap();

        let req = CleanupRequest {
            app_name: "FakeApp".to_string(),
            app_source: AppSource::Portable,
            uninstall_mode: UninstallMode::Force,
            action: CleanupAction::Quarantine,
            terminate_locking_processes: false,
            schedule_reboot_fallback: false,
            items: vec![LeftoverItem {
                id: "item-1".to_string(),
                kind: LeftoverKind::Directory,
                path: target_dir.to_string_lossy().to_string(),
                registry_value_name: None,
                size_bytes: 19,
                confidence: ConfidenceLevel::High,
                reason: "test".to_string(),
                selected_by_default: true,
                locked_by: Vec::new(),
            }],
        };

        let report = execute_cleanup_with_vault(&req, &vault_root).unwrap();
        assert_eq!(report.succeeded_count, 1);
        assert_eq!(report.failed_count, 0);
        assert!(!target_dir.exists(), "Original directory should be moved to quarantine");

        let history = load_history(&vault_root).unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].id, report.history_id);

        let restored = restore_from_vault_with_root(&report.history_id, &vault_root).unwrap();
        assert_eq!(restored.restored_files, 1);
        assert!(restored.errors.is_empty());
        assert!(target_file.exists(), "Restored file must exist at original path");
        assert_eq!(fs::read(&target_file).unwrap(), b"important user data");

        purge_vault_entry_with_root(&report.history_id, &vault_root).unwrap();
        let history_after = load_history(&vault_root).unwrap();
        assert!(history_after.is_empty());

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn load_history_filters_legacy_purged_records() {
        let sandbox = std::env::temp_dir().join(format!("apps_assistant_legacy_purge_{}", Uuid::new_v4()));
        fs::create_dir_all(&sandbox).unwrap();
        let records = vec![
            HistoryRecord {
                id: "purged-1".to_string(),
                timestamp: "2026-12-23 16:17:48".to_string(),
                app_name: "LegacyPurged".to_string(),
                app_source: AppSource::Win32,
                uninstall_mode: UninstallMode::Normal,
                action: CleanupAction::Quarantine,
                total_freed_bytes: 100,
                restored: false,
                purged: true,
                quarantine_dir: String::new(),
                reg_backup_dir: String::new(),
                outcomes: Vec::new(),
            },
            HistoryRecord {
                id: "active-1".to_string(),
                timestamp: "2026-12-24 10:00:00".to_string(),
                app_name: "ActiveRecord".to_string(),
                app_source: AppSource::Win32,
                uninstall_mode: UninstallMode::Normal,
                action: CleanupAction::Quarantine,
                total_freed_bytes: 200,
                restored: false,
                purged: false,
                quarantine_dir: String::new(),
                reg_backup_dir: String::new(),
                outcomes: Vec::new(),
            },
        ];
        save_history(&sandbox, &records).unwrap();
        let loaded = load_history(&sandbox).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].id, "active-1");
        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn cleanup_blocks_traversal_id_and_path() {
        let sandbox = std::env::temp_dir().join(format!("apps_assistant_trav_{}", Uuid::new_v4()));
        let target = sandbox.join("FakeApp");
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("a.txt"), b"x").unwrap();
        let mk = |id: &str, path: String| CleanupRequest {
            app_name: "FakeApp".to_string(),
            app_source: AppSource::Portable,
            uninstall_mode: UninstallMode::Force,
            action: CleanupAction::Quarantine,
            terminate_locking_processes: false,
            schedule_reboot_fallback: false,
            items: vec![LeftoverItem {
                id: id.to_string(),
                kind: LeftoverKind::Directory,
                path,
                registry_value_name: None,
                size_bytes: 1,
                confidence: ConfidenceLevel::High,
                reason: "test".to_string(),
                selected_by_default: true,
                locked_by: Vec::new(),
            }],
        };
        // item.id 穿越：隔离目标拼不出来，执行失败且原目录不动
        let report = execute_cleanup_with_vault(
            &mk(r"..\..\evil", target.to_string_lossy().to_string()),
            &sandbox.join("vault"),
        )
        .unwrap();
        assert_eq!(report.succeeded_count, 0);
        assert!(target.exists());
        // 路径含 .. 组件：护栏拦截
        let report2 = execute_cleanup_with_vault(
            &mk("ok-1", format!(r"{}\..\FakeApp", target.to_string_lossy())),
            &sandbox.join("vault"),
        )
        .unwrap();
        assert_eq!(report2.skipped_count, 1);
        assert!(target.exists());
        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn cleanup_blocks_protected_path() {
        let sandbox = std::env::temp_dir().join(format!("apps_assistant_protect_{}", Uuid::new_v4()));
        let req = CleanupRequest {
            app_name: "BadTarget".to_string(),
            app_source: AppSource::Portable,
            uninstall_mode: UninstallMode::Force,
            action: CleanupAction::PermanentDelete,
            terminate_locking_processes: false,
            schedule_reboot_fallback: false,
            items: vec![LeftoverItem {
                id: "bad-1".to_string(),
                kind: LeftoverKind::Directory,
                path: r"C:\Windows\System32".to_string(),
                registry_value_name: None,
                size_bytes: 0,
                confidence: ConfidenceLevel::High,
                reason: "test".to_string(),
                selected_by_default: false,
                locked_by: Vec::new(),
            }],
        };
        let report = execute_cleanup_with_vault(&req, &sandbox).unwrap();
        assert_eq!(report.skipped_count, 1);
        assert_eq!(report.succeeded_count, 0);
        let _ = fs::remove_dir_all(&sandbox);
    }
    #[test]
    fn scheduled_task_guard_blocks_system_tasks() {
        assert!(validate_scheduled_task_name(r"\Microsoft\Windows\Defrag\ScheduledDefrag").is_err());
        assert!(validate_scheduled_task_name(r"Microsoft\Windows\UpdateOrchestrator\Schedule Scan").is_err());
        assert!(validate_scheduled_task_name(r"\..\evil").is_err());
        assert!(validate_scheduled_task_name("").is_err());
        assert!(validate_scheduled_task_name(r"\Bad:Name").is_err());
        assert_eq!(
            validate_scheduled_task_name(r"\Acme\Updater").unwrap(),
            r"\Acme\Updater"
        );
        assert_eq!(
            validate_scheduled_task_name("AcmeUpdater").unwrap(),
            r"\AcmeUpdater"
        );
        // 仅 \Microsoft\ 开头拦截，第三方路径含 Microsoft 段不误拦
        assert_eq!(
            validate_scheduled_task_name(r"\Acme\Microsoft\Updater").unwrap(),
            r"\Acme\Microsoft\Updater"
        );
        assert!(validate_scheduled_task_name(r"\Microsoft").is_err());
    }

    fn make_junction(link: &Path, target: &Path) {
        let out = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &link.to_string_lossy(),
                &target.to_string_lossy(),
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .unwrap();
        assert!(out.status.success(), "mklink failed: {}", String::from_utf8_lossy(&out.stderr));
    }

    #[test]
    fn cross_drive_copy_errors_on_link_instead_of_silent_drop() {
        let sandbox = std::env::temp_dir().join(format!("apps_assistant_copy_{}", Uuid::new_v4()));
        let src = sandbox.join("src");
        let elsewhere = sandbox.join("elsewhere");
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&elsewhere).unwrap();
        fs::write(src.join("a.txt"), b"a").unwrap();
        fs::write(elsewhere.join("secret.txt"), b"s").unwrap();
        make_junction(&src.join("linkdir"), &elsewhere);
        let dst = sandbox.join("dst");
        let err = copy_dir_recursive(&src, &dst).unwrap_err();
        assert!(err.contains("链接"), "err={err}");
        // 源保持原样，链接目标未被搬走
        assert!(src.join("a.txt").exists());
        assert!(elsewhere.join("secret.txt").exists());
        let _ = remove_fs_path_allow_protected(&sandbox);
    }

    #[test]
    fn recursive_delete_skips_protected_and_reports() {
        let sandbox = std::env::temp_dir().join(format!("apps_assistant_rmgit_{}", Uuid::new_v4()));
        let target = sandbox.join("FakeApp");
        fs::create_dir_all(target.join(".git")).unwrap();
        fs::write(target.join(".git").join("config"), b"[core]").unwrap();
        fs::write(target.join("cache.bin"), b"x").unwrap();
        let err = remove_fs_path(&target).unwrap_err();
        assert!(err.contains(".git"), "err={err}");
        assert!(!target.join("cache.bin").exists());
        assert!(target.join(".git").join("config").exists());
        let _ = remove_fs_path_allow_protected(&sandbox);
    }

    #[test]
    fn restore_conflict_does_not_overwrite_and_no_double_restore() {
        let sandbox = std::env::temp_dir().join(format!("apps_assistant_conflict_{}", Uuid::new_v4()));
        let vault_root = sandbox.join("vault");
        let target_dir = sandbox.join("FakeApp");
        fs::create_dir_all(&target_dir).unwrap();
        fs::write(target_dir.join("hello.txt"), b"original").unwrap();
        let req = CleanupRequest {
            app_name: "FakeApp".to_string(),
            app_source: AppSource::Portable,
            uninstall_mode: UninstallMode::Force,
            action: CleanupAction::Quarantine,
            terminate_locking_processes: false,
            schedule_reboot_fallback: false,
            items: vec![LeftoverItem {
                id: "item-1".to_string(),
                kind: LeftoverKind::Directory,
                path: target_dir.to_string_lossy().to_string(),
                registry_value_name: None,
                size_bytes: 8,
                confidence: ConfidenceLevel::High,
                reason: "test".to_string(),
                selected_by_default: true,
                locked_by: Vec::new(),
            }],
        };
        let report = execute_cleanup_with_vault(&req, &vault_root).unwrap();
        // 原路径被重建：还原冲突，不覆盖
        fs::create_dir_all(&target_dir).unwrap();
        fs::write(target_dir.join("hello.txt"), b"rebuilt").unwrap();
        let restored = restore_from_vault_with_root(&report.history_id, &vault_root).unwrap();
        assert_eq!(restored.restored_files, 0);
        assert!(!restored.errors.is_empty());
        assert_eq!(fs::read(target_dir.join("hello.txt")).unwrap(), b"rebuilt");
        // 移走冲突内容后可还原；还原后拒绝重复还原
        fs::remove_dir_all(&target_dir).unwrap();
        let restored = restore_from_vault_with_root(&report.history_id, &vault_root).unwrap();
        assert_eq!(restored.restored_files, 1);
        assert!(restore_from_vault_with_root(&report.history_id, &vault_root).is_err());
        let _ = remove_fs_path_allow_protected(&sandbox);
    }

    #[test]
    fn reboot_fallback_only_for_permanent_delete() {
        assert!(reboot_fallback_allowed(&CleanupAction::PermanentDelete, true));
        assert!(!reboot_fallback_allowed(&CleanupAction::Quarantine, true));
        assert!(!reboot_fallback_allowed(&CleanupAction::RecycleBin, true));
        assert!(!reboot_fallback_allowed(&CleanupAction::PermanentDelete, false));
    }

    #[test]
    fn corrupt_history_backed_up_not_cleared() {
        let sandbox = std::env::temp_dir().join(format!("apps_assistant_hist_{}", Uuid::new_v4()));
        fs::create_dir_all(&sandbox).unwrap();
        fs::write(sandbox.join("history.json"), "{broken").unwrap();
        let err = load_history(&sandbox).unwrap_err();
        assert!(err.contains(".bak"), "err={err}");
        assert!(sandbox.join("history.json.bak").exists());
        assert_eq!(
            fs::read_to_string(sandbox.join("history.json")).unwrap(),
            "{broken",
            "损坏原件不得被静默清零覆盖"
        );
        // 清理执行也应在删除前因 history 损坏而中止
        let req = CleanupRequest {
            app_name: "FakeApp".to_string(),
            app_source: AppSource::Portable,
            uninstall_mode: UninstallMode::Force,
            action: CleanupAction::PermanentDelete,
            terminate_locking_processes: false,
            schedule_reboot_fallback: false,
            items: vec![],
        };
        assert!(execute_cleanup_with_vault(&req, &sandbox).is_err());
        let _ = fs::remove_dir_all(&sandbox);
    }
}
