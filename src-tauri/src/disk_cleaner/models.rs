use serde::{Deserialize, Serialize};

/// Temp 默认年龄门槛：只把修改时间距今超过 1 天的顶层子项计入
/// 预计释放并默认勾选，今天（24 小时内）的文件保留不默认勾选。
pub const DEFAULT_TEMP_MIN_AGE_DAYS: u64 = 1;
/// `*-updater` 安装包 / pending 缓存的默认年龄门槛（天）。
pub const DEFAULT_UPDATER_MIN_AGE_DAYS: u64 = 7;
/// IDE 旧版本缓存「最近使用过」的判定窗口（天）：窗口内有文件
/// 改动的旧版本缓存降为谨慎、默认不勾选。
pub const DEFAULT_IDE_RECENT_DAYS: u64 = 30;
pub const DEFAULT_ACTIVE_DAYS: u64 = 7;

fn default_active_days() -> u64 {
    DEFAULT_ACTIVE_DAYS
}

fn default_temp_min_age_days() -> u64 {
    DEFAULT_TEMP_MIN_AGE_DAYS
}

fn default_updater_min_age_days() -> u64 {
    DEFAULT_UPDATER_MIN_AGE_DAYS
}

fn default_ide_recent_days() -> u64 {
    DEFAULT_IDE_RECENT_DAYS
}

/// 个人环境扫描根候选（仅当目录存在时才进入默认 scan_roots）。
/// 以前硬编码在 config::default_config 里，现移入配置结构，
/// 用户可在 config.json 里改；`%USERPROFILE%` 由 config 层展开。
fn default_personal_scan_root_candidates() -> Vec<String> {
    vec![
        r"%USERPROFILE%\Documents\antigravity".to_string(),
        r"C:\workspace".to_string(),
    ]
}

/// 个人环境保护根（业务保护清单的配置化来源，process_guard
/// 删除护栏直接读这份配置；逻辑里不再硬编码个人目录）。
/// 语义：等于它、或它是目标的祖先时拦截，目标在其内部放行。
fn default_personal_protected_paths() -> Vec<String> {
    vec![
        r"C:\workspace".to_string(),
        r"C:\workspace\app".to_string(),
        r"C:\workspace\app\mysql".to_string(),
        r"C:\leidian".to_string(),
    ]
}

/// 个人环境大目录体检候选（diagnostics 直接读这份配置）。
fn default_personal_diagnostic_paths() -> Vec<String> {
    vec![
        r"C:\workspace\app\mysql".to_string(),
        r"C:\leidian".to_string(),
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskInfo {
    pub mount_point: String,
    pub name: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub used_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScanCategory {
    BuildArtifacts,
    AppUpdaters,
    TempFiles,
    PkgCaches,
    IdeCaches,
    DownloadsInstallers,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Safe,
    Caution,
    Advanced,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DeleteStrategy {
    Dir,
    DirContents,
    File,
    UpdaterCache,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanItem {
    pub id: String,
    pub category: ScanCategory,
    pub category_label: String,
    pub title: String,
    pub path: String,
    /// 兼容旧前端的体积字段：等于预计释放体积
    /// （estimated_releasable_bytes），锁定保护项除外——
    /// 锁定项 size_bytes 保留目录总量供展示，预计释放为 0
    /// 或仅已达门槛部分，且不计入可回收汇总。
    pub size_bytes: u64,
    /// 目录实测总量（含因年龄门槛/近期使用而保留的部分）。
    #[serde(default)]
    pub total_bytes: u64,
    /// 预计释放体积：按年龄门槛等规则实际可清理的部分，
    /// 与 total_bytes 不同时 detail 文案会写明两者。
    #[serde(default)]
    pub estimated_releasable_bytes: u64,
    pub file_count: u64,
    pub risk_level: RiskLevel,
    pub default_selected: bool,
    pub locked: bool,
    pub lock_reason: Option<String>,
    pub badges: Vec<String>,
    pub detail: String,
    pub last_modified: Option<String>,
    pub delete_strategy: DeleteStrategy,
    pub min_age_days: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanProgressEvent {
    pub stage: String,
    pub message: String,
    pub progress: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub scanned_at: String,
    pub duration_ms: u64,
    pub c_drive: Option<DiskInfo>,
    pub disks: Vec<DiskInfo>,
    pub items: Vec<ScanItem>,
    pub total_reclaimable_bytes: u64,
    pub safe_reclaimable_bytes: u64,
    pub running_protected_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanTarget {
    pub id: String,
    pub title: String,
    pub path: String,
    pub category_label: String,
    pub expected_bytes: u64,
    pub delete_strategy: DeleteStrategy,
    pub min_age_days: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CleanMode {
    Recycle,
    Permanent,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanRequest {
    pub mode: CleanMode,
    pub targets: Vec<CleanTarget>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanProgressEvent {
    pub current_index: usize,
    pub total_count: usize,
    pub current_title: String,
    pub current_path: String,
    pub reclaimed_so_far_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanItemResult {
    pub id: String,
    pub title: String,
    pub path: String,
    pub status: String, // "cleaned" | "partial" | "blocked" | "missing" | "failed"
    pub freed_bytes: u64,
    pub skipped_locked_files: u64,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanSummary {
    pub id: String,
    pub executed_at: String,
    pub mode: CleanMode,
    pub c_drive_free_before: u64,
    pub c_drive_free_after: u64,
    pub net_freed_bytes: u64,
    pub estimated_freed_bytes: u64,
    pub total_skipped_files: u64,
    pub items: Vec<CleanItemResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvCheckItem {
    pub name: String,
    pub label: String,
    pub current_value: Option<String>,
    pub status: String, // "ok" | "warning"
    pub recommendation: String,
    pub suggested_command: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LargeDirItem {
    pub name: String,
    pub path: String,
    pub size_bytes: u64,
    pub advice: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticsReport {
    pub checked_at: String,
    pub disks: Vec<DiskInfo>,
    pub env_checks: Vec<EnvCheckItem>,
    pub large_dirs: Vec<LargeDirItem>,
}

/// 清理配置。所有字段都有 serde 默认值：旧版 config.json
/// 缺任何字段（包括本次新增字段）都能正常读入并补默认值，
/// 不会因结构升级把用户配置判为损坏。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default)]
    pub scan_roots: Vec<String>,
    #[serde(default = "default_active_days")]
    pub active_days: u64,
    /// Temp 年龄门槛（天），可配置；有效值下限为
    /// DEFAULT_TEMP_MIN_AGE_DAYS，旧配置里的 0 会被抬到 1，
    /// 保证今天的文件不被默认勾选。
    #[serde(default = "default_temp_min_age_days")]
    pub temp_min_age_days: u64,
    #[serde(default)]
    pub include_node_modules: bool,
    #[serde(default)]
    pub exclude_paths: Vec<String>,
    /// `*-updater` 缓存年龄门槛（天），有效值下限 1。
    #[serde(default = "default_updater_min_age_days")]
    pub updater_min_age_days: u64,
    /// IDE 旧版本缓存最近使用判定窗口（天），有效值下限 1。
    #[serde(default = "default_ide_recent_days")]
    pub ide_recent_days: u64,
    #[serde(default = "default_personal_scan_root_candidates")]
    pub personal_scan_root_candidates: Vec<String>,
    #[serde(default = "default_personal_protected_paths")]
    pub personal_protected_paths: Vec<String>,
    #[serde(default = "default_personal_diagnostic_paths")]
    pub personal_diagnostic_paths: Vec<String>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            scan_roots: Vec::new(),
            active_days: DEFAULT_ACTIVE_DAYS,
            temp_min_age_days: DEFAULT_TEMP_MIN_AGE_DAYS,
            include_node_modules: false,
            exclude_paths: Vec::new(),
            updater_min_age_days: DEFAULT_UPDATER_MIN_AGE_DAYS,
            ide_recent_days: DEFAULT_IDE_RECENT_DAYS,
            personal_scan_root_candidates: default_personal_scan_root_candidates(),
            personal_protected_paths: default_personal_protected_paths(),
            personal_diagnostic_paths: default_personal_diagnostic_paths(),
        }
    }
}

impl AppConfig {
    /// Temp 有效年龄门槛：配置可调大，但不低于 1 天。
    pub fn effective_temp_min_age_days(&self) -> u64 {
        self.temp_min_age_days.max(DEFAULT_TEMP_MIN_AGE_DAYS)
    }

    /// updater 有效年龄门槛：配置可调大，但不低于 1 天。
    pub fn effective_updater_min_age_days(&self) -> u64 {
        self.updater_min_age_days.max(1)
    }

    /// IDE 最近使用窗口有效值：不低于 1 天。
    pub fn effective_ide_recent_days(&self) -> u64 {
        self.ide_recent_days.max(1)
    }
}
