use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

use chrono::Local;
use uuid::Uuid;

use crate::context_menu::models::{
    ContextMenuBackupRecord, ContextMenuKind, ContextMenuRestoreResult, RegistryHiveScope,
};
use crate::elevation;
use crate::path_guard::{is_reparse_point, normalize_win_path};
use crate::persist;
use crate::safety::default_vault_root;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

static BACKUP_LOCK: Mutex<()> = Mutex::new(());

fn lock_backups() -> std::sync::MutexGuard<'static, ()> {
    BACKUP_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn backup_root() -> PathBuf {
    default_vault_root().join("context_menu_backups")
}

fn history_file(root: &Path) -> PathBuf {
    root.join("history.json")
}

fn load_backups_locked(root: &Path) -> Result<Vec<ContextMenuBackupRecord>, String> {
    Ok(persist::read_json(&history_file(root))?.unwrap_or_default())
}

fn save_backups_locked(root: &Path, records: &[ContextMenuBackupRecord]) -> Result<(), String> {
    let json = serde_json::to_string_pretty(records)
        .map_err(|e| format!("序列化右键备份索引失败: {e}"))?;
    persist::atomic_write(&history_file(root), &json)
}

pub fn backup_inside_root(backup: &Path, root: &Path) -> bool {
    let root_norm = normalize_win_path(root);
    let backup_norm = normalize_win_path(backup);
    if backup_norm.starts_with(&(root_norm.clone() + "\\")) {
        return true;
    }
    if let (Ok(bc), Ok(rc)) = (fs::canonicalize(backup), fs::canonicalize(root)) {
        return normalize_win_path(&bc).starts_with(&(normalize_win_path(&rc) + "\\"));
    }
    false
}

pub fn export_registry_key(full_key: &str, dest_file: &Path) -> Result<(), String> {
    if let Some(parent) = dest_file.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建右键备份目录失败: {e}"))?;
    }
    let reg_exe = elevation::system_tool_path("reg.exe")
        .ok_or_else(|| "无法定位 reg.exe".to_string())?;
    let out = Command::new(&reg_exe)
        .args(["export", full_key, &dest_file.to_string_lossy(), "/y"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("调用 reg.exe 备份失败: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if stderr.is_empty() {
            "reg.exe export 返回失败，已拒绝盲删".to_string()
        } else {
            format!("注册表导出备份失败: {stderr}")
        });
    }
    Ok(())
}

pub fn backup_and_move_sendto_file(src: &Path, dest_file: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(src).map_err(|e| format!("读取源文件失败: {e}"))?;
    if is_reparse_point(&meta) {
        return Err("源文件是链接，拒绝移动备份".to_string());
    }
    if dest_file.exists() {
        return Err("备份目标文件名已存在，拒绝覆盖".to_string());
    }
    if let Some(parent) = dest_file.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建 SendTo 备份目录失败: {e}"))?;
    }
    match fs::rename(src, dest_file) {
        Ok(()) => Ok(()),
        Err(_) => {
            fs::copy(src, dest_file).map_err(|e| format!("复制 SendTo 备份文件失败: {e}"))?;
            fs::remove_file(src).map_err(|e| {
                let _ = fs::remove_file(dest_file);
                format!("移除原 SendTo 文件失败: {e}")
            })?;
            Ok(())
        }
    }
}

pub fn append_backup_record(record: ContextMenuBackupRecord) -> Result<(), String> {
    append_backup_record_with_root(record, &backup_root())
}

pub fn append_backup_record_with_root(
    record: ContextMenuBackupRecord,
    root: &Path,
) -> Result<(), String> {
    let _guard = lock_backups();
    let mut records = load_backups_locked(root)?;
    records.insert(0, record);
    save_backups_locked(root, &records)
}

pub fn allocate_backup_paths(item_id: &str, kind: &ContextMenuKind) -> (String, PathBuf) {
    let id = Uuid::new_v4().simple().to_string();
    let safe_tag: String = item_id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .take(40)
        .collect();
    let entry_dir = backup_root().join(format!("{}_{}", safe_tag, &id[..8]));
    let file_name = match kind {
        ContextMenuKind::SendTo => format!("{safe_tag}.sendto.bak"),
        _ => "backup.reg".to_string(),
    };
    (id, entry_dir.join(file_name))
}

pub fn load_backups() -> Result<Vec<ContextMenuBackupRecord>, String> {
    let _guard = lock_backups();
    load_backups_locked(&backup_root())
}

pub fn restore_backup(backup_id: &str) -> Result<ContextMenuRestoreResult, String> {
    let root = backup_root();
    let _guard = lock_backups();
    let mut records = load_backups_locked(&root)?;
    let idx = records
        .iter()
        .position(|r| r.id == backup_id)
        .ok_or_else(|| "未找到对应的备份记录".to_string())?;

    if records[idx].purged {
        return Err("该备份已被清空，无法还原".to_string());
    }
    if records[idx].restored {
        return Err("该备份此前已还原".to_string());
    }

    let backup_path = PathBuf::from(&records[idx].backup_path);
    if !backup_inside_root(&backup_path, &root) {
        return Err("备份路径不在安全备份目录内，已拒绝还原".to_string());
    }
    if !backup_path.is_file() {
        return Err("备份文件已丢失，无法还原".to_string());
    }

    let item_name = records[idx].item_name.clone();
    match records[idx].kind {
        ContextMenuKind::SendTo => {
            let orig = PathBuf::from(&records[idx].original_path);
            if orig.exists() {
                return Err(format!("原路径已存在同名文件，拒绝覆盖: {}", orig.display()));
            }
            if let Some(parent) = orig.parent() {
                fs::create_dir_all(parent).map_err(|e| format!("创建 SendTo 目录失败: {e}"))?;
            }
            if fs::rename(&backup_path, &orig).is_err() {
                fs::copy(&backup_path, &orig)
                    .map_err(|e| format!("还原 SendTo 文件失败: {e}"))?;
                let _ = fs::remove_file(&backup_path);
            }
        }
        _ => {
            if records[idx].hive == RegistryHiveScope::Hklm && !elevation::is_process_elevated() {
                return Err(
                    "还原系统级（HKLM）右键菜单需要管理员权限，请以管理员重启后重试".to_string(),
                );
            }
            let reg_exe = elevation::system_tool_path("reg.exe")
                .ok_or_else(|| "无法定位 reg.exe".to_string())?;
            let out = Command::new(&reg_exe)
                .args(["import", &backup_path.to_string_lossy()])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("调用 reg.exe import 失败: {e}"))?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                return Err(if stderr.is_empty() {
                    "reg.exe import 执行失败，请检查是否需要管理员权限".to_string()
                } else {
                    format!("注册表还原失败: {stderr}")
                });
            }
        }
    }

    records[idx].restored = true;
    save_backups_locked(&root, &records)?;
    crate::audit_log::audit("ctxmenu-restore", &format!("id={backup_id} name={item_name}"));

    Ok(ContextMenuRestoreResult {
        backup_id: backup_id.to_string(),
        message: format!("已还原「{item_name}」"),
    })
}

pub fn purge_backup(backup_id: &str) -> Result<(), String> {
    let root = backup_root();
    let _guard = lock_backups();
    let mut records = load_backups_locked(&root)?;
    let idx = records
        .iter()
        .position(|r| r.id == backup_id)
        .ok_or_else(|| "未找到对应的备份记录".to_string())?;

    let backup_path = PathBuf::from(&records[idx].backup_path);
    if backup_inside_root(&backup_path, &root) {
        if let Some(entry_dir) = backup_path.parent() {
            if backup_inside_root(entry_dir, &root) && entry_dir.exists() {
                let _ = fs::remove_dir_all(entry_dir);
            } else if backup_path.exists() {
                let _ = fs::remove_file(&backup_path);
            }
        }
    }

    let name = records[idx].item_name.clone();
    records[idx].purged = true;
    save_backups_locked(&root, &records)?;
    crate::audit_log::audit("ctxmenu-purge-backup", &format!("id={backup_id} name={name}"));
    Ok(())
}

pub fn now_timestamp() -> String {
    Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context_menu::models::ContextMenuScope;

    #[test]
    fn backup_record_persists_and_checks_root_boundary() {
        let root = std::env::temp_dir().join(format!("ctxmenu_bak_test_{}", Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();

        let inside = root.join("item_1").join("backup.reg");
        assert!(backup_inside_root(&inside, &root));
        assert!(!backup_inside_root(Path::new(r"C:\Windows\win.ini"), &root));

        let rec = ContextMenuBackupRecord {
            id: "bak-1".to_string(),
            timestamp: "2026-12-30 15:00:00".to_string(),
            item_name: "测试右键".to_string(),
            scope: ContextMenuScope::File,
            kind: ContextMenuKind::Shell,
            hive: RegistryHiveScope::Hkcu,
            original_path: r"HKCU\Software\Classes\*\shell\Test".to_string(),
            backup_path: inside.to_string_lossy().to_string(),
            restored: false,
            purged: false,
        };
        append_backup_record_with_root(rec, &root).unwrap();
        let list = load_backups_locked(&root).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, "bak-1");

        let _ = fs::remove_dir_all(&root);
    }
}
