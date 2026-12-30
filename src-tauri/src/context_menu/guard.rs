use std::fs;
use std::path::Path;

use crate::context_menu::models::ContextMenuKind;
use crate::elevation;
use crate::path_guard::{is_reparse_point, normalize_win_path};

pub const ALLOWED_REG_SCOPES: &[&str] = &[
    "*",
    "allfilesystemobjects",
    "directory",
    "folder",
    "directory\\background",
    "desktopbackground",
    "drive",
    "lnkfile",
];

const CORE_SYSTEM_VERBS: &[&str] = &[
    "open",
    "opennewprocess",
    "opennewwindow",
    "openas",
    "edit",
    "print",
    "printto",
    "runas",
    "runasuser",
    "explore",
    "find",
    "properties",
    "pintohome",
    "pintostartscreen",
    "cmd",
    "powershell",
    "manage",
    "format",
    "eject",
    "mount",
    "copyaspath",
    "rename",
    "delete",
    "cut",
    "copy",
    "paste",
    "play",
    "preview",
];

const CORE_SYSTEM_DLLS: &[&str] = &[
    "shell32.dll",
    "windows.storage.dll",
    "explorerframe.dll",
    "zipfldr.dll",
    "shdocvw.dll",
    "twext.dll",
    "fvecpl.dll",
    "rshx32.dll",
    "workfoldersshell.dll",
];

const BUILTIN_SENDTO_EXTENSIONS: &[&str] = &[".desklink", ".mapimail", ".zfsendtotarget"];

pub const SELF_SHELL_VERB: &str = "AppsAssistantShred";

fn normalize_reg_subkey(subkey: &str) -> Result<String, String> {
    let mut k = subkey
        .trim()
        .trim_matches('\\')
        .to_lowercase()
        .replace('/', "\\");
    while k.contains(r"\\") {
        k = k.replace(r"\\", r"\");
    }
    if k.is_empty() {
        return Err("注册表子键路径为空".to_string());
    }
    if k.split('\\')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err("注册表子键路径包含非法段".to_string());
    }
    Ok(k)
}

fn is_valid_single_segment(seg: &str) -> bool {
    !seg.is_empty() && !seg.contains('\\') && seg != "." && seg != ".."
}

/// 严格校验允许写入/删除的右键菜单注册表路径，严禁触碰容器键或任意注册表路径。
pub fn validate_context_menu_reg_path(
    hive: &str,
    subkey: &str,
    kind: &ContextMenuKind,
) -> Result<(), String> {
    let h = hive.trim().to_ascii_uppercase();
    if !matches!(
        h.as_str(),
        "HKCU" | "HKEY_CURRENT_USER" | "HKLM" | "HKEY_LOCAL_MACHINE"
    ) {
        return Err(format!("不支持或受禁止的注册表根键: {hive}"));
    }

    let k = normalize_reg_subkey(subkey)?;
    let rest = k
        .strip_prefix("software\\classes\\")
        .ok_or_else(|| "仅允许操作 Software\\Classes 下的右键菜单键".to_string())?;

    match kind {
        ContextMenuKind::Shell => {
            for scope in ALLOWED_REG_SCOPES {
                let prefix = format!("{scope}\\shell\\");
                if let Some(leaf) = rest.strip_prefix(&prefix) {
                    if is_valid_single_segment(leaf) {
                        return Ok(());
                    }
                    return Err("仅允许操作 shell 下的单层菜单项叶子键".to_string());
                }
            }
            Err("注册表路径不在允许的 shell 右键菜单作用域白名单内".to_string())
        }
        ContextMenuKind::ShellEx => {
            for scope in ALLOWED_REG_SCOPES {
                let prefix = format!("{scope}\\shellex\\contextmenuhandlers\\");
                if let Some(leaf) = rest.strip_prefix(&prefix) {
                    if is_valid_single_segment(leaf) {
                        return Ok(());
                    }
                    return Err("仅允许操作 ContextMenuHandlers 下的单层处理程序键".to_string());
                }
            }
            Err("注册表路径不在允许的 shellex 右键扩展白名单内".to_string())
        }
        ContextMenuKind::ShellNew => {
            let parts: Vec<&str> = rest.split('\\').collect();
            let valid = match parts.as_slice() {
                [ext, "shellnew"] => ext.starts_with('.') && ext.len() > 1,
                [ext, progid, "shellnew"] => {
                    ext.starts_with('.')
                        && ext.len() > 1
                        && is_valid_single_segment(progid)
                }
                _ => false,
            };
            if valid {
                Ok(())
            } else {
                Err("仅允许操作扩展名关联的 ShellNew 叶子键".to_string())
            }
        }
        ContextMenuKind::SendTo => Err("SendTo 项不支持作为注册表键操作".to_string()),
    }
}

/// 校验 SendTo 目标文件：必须直接位于 SendTo 目录内，拒绝 desktop.ini 及重解析点。
pub fn validate_sendto_file(path: &Path, sendto_dir: &Path) -> Result<(), String> {
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .ok_or_else(|| "无效的 SendTo 文件路径".to_string())?;
    if file_name.eq_ignore_ascii_case("desktop.ini") {
        return Err("不允许操作 desktop.ini".to_string());
    }
    let dir_norm = normalize_win_path(sendto_dir);
    let file_norm = normalize_win_path(path);
    let expected_prefix = format!("{dir_norm}\\");
    let Some(rel) = file_norm.strip_prefix(&expected_prefix) else {
        return Err("目标文件不在 SendTo 目录内".to_string());
    };
    if rel.is_empty() || rel.contains('\\') {
        return Err("仅允许操作 SendTo 目录一级文件".to_string());
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if is_reparse_point(&meta) {
            return Err("目标文件是链接（symlink/reparse point），已拒绝操作".to_string());
        }
        if meta.is_dir() {
            return Err("不允许直接操作 SendTo 子目录".to_string());
        }
    }
    Ok(())
}

/// 判定系统原生属性与是否禁止删除。返回 `(is_system, delete_protected)`。
pub fn is_system_and_protected(
    kind: &ContextMenuKind,
    raw_key_name: &str,
    target_file: &str,
    publisher: &str,
    _clsid: Option<&str>,
) -> (bool, bool) {
    let key_lower = raw_key_name.trim().to_ascii_lowercase();
    if key_lower == SELF_SHELL_VERB.to_ascii_lowercase() {
        return (false, false);
    }

    if *kind == ContextMenuKind::Shell && CORE_SYSTEM_VERBS.contains(&key_lower.as_str()) {
        return (true, true);
    }

    if *kind == ContextMenuKind::SendTo {
        for ext in BUILTIN_SENDTO_EXTENSIONS {
            if key_lower.ends_with(ext) {
                return (true, true);
            }
        }
    }

    let target_norm = normalize_win_path(Path::new(target_file));
    if !target_norm.is_empty() {
        let win_dir = normalize_win_path(&elevation::windows_directory());
        let sys_dir = normalize_win_path(&elevation::system_directory());
        let syswow_dir = format!("{win_dir}\\syswow64");
        let explorer_exe = format!("{win_dir}\\explorer.exe");

        let file_name = Path::new(&target_norm)
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();

        if CORE_SYSTEM_DLLS.contains(&file_name.as_str())
            || target_norm == explorer_exe
            || target_norm.starts_with(&format!("{sys_dir}\\"))
            || target_norm.starts_with(&format!("{syswow_dir}\\"))
        {
            return (true, true);
        }

        let pub_lower = publisher.trim().to_ascii_lowercase();
        if (pub_lower.contains("microsoft corporation") || pub_lower.contains("microsoft windows"))
            && (target_norm.starts_with(&format!("{win_dir}\\"))
                || target_norm.contains("\\windowsapps\\"))
        {
            return (true, true);
        }
    }

    (false, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_registry_paths_strictly() {
        assert!(validate_context_menu_reg_path(
            "HKCU",
            r"Software\Classes\*\shell\MyTool",
            &ContextMenuKind::Shell
        )
        .is_ok());

        assert!(validate_context_menu_reg_path(
            "HKLM",
            r"SOFTWARE\Classes\Directory\Background\shellex\ContextMenuHandlers\MyHandler",
            &ContextMenuKind::ShellEx
        )
        .is_ok());

        assert!(validate_context_menu_reg_path(
            "HKCU",
            r"Software\Classes\.md\ShellNew",
            &ContextMenuKind::ShellNew
        )
        .is_ok());

        assert!(validate_context_menu_reg_path(
            "HKLM",
            r"SOFTWARE\Classes\.txt\txtfile\ShellNew",
            &ContextMenuKind::ShellNew
        )
        .is_ok());

        // 拒绝容器键、穿越与错误 root
        assert!(validate_context_menu_reg_path(
            "HKCU",
            r"Software\Classes\*\shell",
            &ContextMenuKind::Shell
        )
        .is_err());
        assert!(validate_context_menu_reg_path(
            "HKLM",
            r"SOFTWARE\Classes\*\shell\A\command",
            &ContextMenuKind::Shell
        )
        .is_err());
        assert!(validate_context_menu_reg_path(
            "HKCR",
            r"*\shell\Foo",
            &ContextMenuKind::Shell
        )
        .is_err());
        assert!(validate_context_menu_reg_path(
            "HKCU",
            r"Software\Classes\*\shell\..\Other",
            &ContextMenuKind::Shell
        )
        .is_err());
    }

    #[test]
    fn system_protection_blocks_core_verbs_and_dlls() {
        assert_eq!(
            is_system_and_protected(&ContextMenuKind::Shell, "open", "", "", None),
            (true, true)
        );
        assert_eq!(
            is_system_and_protected(
                &ContextMenuKind::ShellEx,
                "Sharing",
                r"C:\Windows\System32\ntshrui.dll",
                "Microsoft Corporation",
                None
            ),
            (true, true)
        );
        assert_eq!(
            is_system_and_protected(
                &ContextMenuKind::Shell,
                SELF_SHELL_VERB,
                r"C:\Tools\apps-assistant.exe",
                "",
                None
            ),
            (false, false)
        );
        assert_eq!(
            is_system_and_protected(
                &ContextMenuKind::Shell,
                "OpenWithCode",
                r"C:\Users\Alex\AppData\Local\Programs\Microsoft VS Code\Code.exe",
                "Microsoft Corporation",
                None
            ),
            (false, false)
        );
    }

    #[test]
    fn sendto_validation_rejects_escape_and_desktop_ini() {
        let dir = std::env::temp_dir().join(format!("sendto_guard_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        assert!(validate_sendto_file(&dir.join("Notepad.lnk"), &dir).is_ok());
        assert!(validate_sendto_file(&dir.join("desktop.ini"), &dir).is_err());
        assert!(validate_sendto_file(&dir.join("sub").join("a.lnk"), &dir).is_err());
        assert!(validate_sendto_file(Path::new(r"C:\Other\a.lnk"), &dir).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
