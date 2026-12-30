use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase")]
pub enum ContextMenuScope {
    File,
    Folder,
    DirectoryBackground,
    DesktopBackground,
    Drive,
    Shortcut,
    SendTo,
    ShellNew,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase")]
pub enum ContextMenuKind {
    Shell,
    ShellEx,
    SendTo,
    ShellNew,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase")]
pub enum RegistryHiveScope {
    Hkcu,
    Hklm,
    UserDir,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContextMenuItem {
    pub id: String,
    pub name: String,
    pub raw_key_name: String,
    pub scope: ContextMenuScope,
    pub kind: ContextMenuKind,
    pub hive: RegistryHiveScope,
    pub registry_path: String,
    pub file_path: String,
    pub command: String,
    pub clsid: Option<String>,
    pub shared_clsid_count: usize,
    pub publisher: String,
    pub enabled: bool,
    pub disabled_by: Option<String>,
    pub is_system: bool,
    pub delete_protected: bool,
    pub is_broken: bool,
    pub broken_reason: Option<String>,
    pub requires_shift: bool,
    pub needs_elevation: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Win11MenuStyle {
    pub is_windows11: bool,
    pub build_number: u32,
    pub is_classic: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SelfIntegrationStatus {
    pub enabled: bool,
    pub registered_exe_path: String,
    pub current_exe_path: String,
    pub path_mismatch: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContextMenuScanReport {
    pub items: Vec<ContextMenuItem>,
    pub win11_style: Win11MenuStyle,
    pub self_integration: SelfIntegrationStatus,
    pub is_elevated: bool,
    pub scanned_at: String,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContextMenuToggleResult {
    pub item_id: String,
    pub enabled: bool,
    pub needs_restart_explorer: bool,
    pub affected_ids: Vec<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContextMenuDeleteOutcome {
    pub item_id: String,
    pub item_name: String,
    pub success: bool,
    pub backup_id: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContextMenuBatchDeleteResult {
    pub succeeded: usize,
    pub failed: usize,
    pub outcomes: Vec<ContextMenuDeleteOutcome>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContextMenuBackupRecord {
    pub id: String,
    pub timestamp: String,
    pub item_name: String,
    pub scope: ContextMenuScope,
    pub kind: ContextMenuKind,
    pub hive: RegistryHiveScope,
    pub original_path: String,
    pub backup_path: String,
    pub restored: bool,
    pub purged: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContextMenuRestoreResult {
    pub backup_id: String,
    pub message: String,
}
