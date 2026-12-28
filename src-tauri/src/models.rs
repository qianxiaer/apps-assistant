use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum AppSource {
    Win32,
    Store,
    Portable,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum AppArch {
    X64,
    X86,
    Arm64,
    Neutral,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum AppCategory {
    System,
    Dev,
    Browser,
    Communication,
    Office,
    Media,
    Network,
    Other,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledApp {
    pub id: String,
    pub name: String,
    pub version: String,
    pub publisher: String,
    pub install_location: String,
    pub install_date: String,
    pub estimated_size_bytes: u64,
    pub uninstall_string: String,
    pub quiet_uninstall_string: String,
    pub display_icon: String,
    pub source: AppSource,
    pub arch: AppArch,
    pub is_system_component: bool,
    pub is_windows_installer: bool,
    pub registry_hive: String,
    pub registry_subkey: String,
    pub registry_view: String,
    pub registry_full_path: String,
    pub package_full_name: String,
    pub package_family_name: String,
    pub url_info_about: String,
    pub category: AppCategory,
    pub summary: String,
    pub keep_recommended: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum UninstallMode {
    Normal,
    Quiet,
    Force,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UninstallResult {
    pub success: bool,
    pub exit_code: Option<i32>,
    pub message: String,
    pub tracked_pids: Vec<u32>,
    pub needs_elevation: bool,
    pub used_fallback: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UninstallProgressEvent {
    pub app_id: String,
    pub phase: String,
    pub message: String,
    pub active_pids: Vec<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum LeftoverKind {
    Directory,
    File,
    RegistryKey,
    RegistryValue,
    Shortcut,
    StartupEntry,
    ScheduledTask,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum ConfidenceLevel {
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LockingProcess {
    pub pid: u32,
    pub name: String,
    pub exe_path: String,
    pub is_critical_system: bool,
    /// 进程启动时间（Unix 秒），与 pid+exe_path 组成三元组，
    /// 终止前复核防 PID 复用误杀；0 表示未知（不可终止）。
    #[serde(default)]
    pub start_time: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LeftoverItem {
    pub id: String,
    pub kind: LeftoverKind,
    pub path: String,
    pub registry_value_name: Option<String>,
    pub size_bytes: u64,
    pub confidence: ConfidenceLevel,
    pub reason: String,
    pub selected_by_default: bool,
    pub locked_by: Vec<LockingProcess>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LeftoverScanTarget {
    pub app_name: String,
    pub publisher: String,
    pub install_location: String,
    pub registry_full_path: String,
    pub registry_hive: String,
    pub registry_subkey: String,
    pub registry_view: String,
    pub package_family_name: String,
    pub extra_keywords: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum CleanupAction {
    Quarantine,
    RecycleBin,
    PermanentDelete,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanupRequest {
    pub app_name: String,
    pub app_source: AppSource,
    pub uninstall_mode: UninstallMode,
    pub action: CleanupAction,
    pub terminate_locking_processes: bool,
    pub schedule_reboot_fallback: bool,
    pub items: Vec<LeftoverItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum CleanupStatus {
    Quarantined,
    Recycled,
    Deleted,
    ScheduledForReboot,
    SkippedProtected,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemCleanupOutcome {
    pub item_id: String,
    pub kind: LeftoverKind,
    pub original_path: String,
    pub registry_value_name: Option<String>,
    pub status: CleanupStatus,
    pub backup_path: Option<String>,
    pub error: Option<String>,
    pub freed_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanupReport {
    pub history_id: String,
    pub timestamp: String,
    pub total_freed_bytes: u64,
    pub succeeded_count: usize,
    pub scheduled_reboot_count: usize,
    pub failed_count: usize,
    pub skipped_count: usize,
    pub reg_backup_dir: String,
    pub quarantine_dir: String,
    pub outcomes: Vec<ItemCleanupOutcome>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryRecord {
    pub id: String,
    pub timestamp: String,
    pub app_name: String,
    pub app_source: AppSource,
    pub uninstall_mode: UninstallMode,
    pub action: CleanupAction,
    pub total_freed_bytes: u64,
    pub restored: bool,
    pub purged: bool,
    pub quarantine_dir: String,
    pub reg_backup_dir: String,
    pub outcomes: Vec<ItemCleanupOutcome>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreResult {
    pub history_id: String,
    pub restored_files: usize,
    pub restored_reg_files: usize,
    #[serde(default)]
    pub restored_tasks: usize,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrivilegeStatus {
    pub is_elevated: bool,
    pub username: String,
    pub vault_root_dir: String,
    pub vault_total_bytes: u64,
}
