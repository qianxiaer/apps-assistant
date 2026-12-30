export type AppSource = "win32" | "store" | "portable";
export type AppArch = "x64" | "x86" | "arm64" | "neutral";
export type AppCategory =
  | "system"
  | "dev"
  | "browser"
  | "communication"
  | "office"
  | "media"
  | "network"
  | "other";
export type UninstallMode = "normal" | "quiet" | "force";
export type LeftoverKind =
  | "directory"
  | "file"
  | "registryKey"
  | "registryValue"
  | "shortcut"
  | "startupEntry"
  | "scheduledTask";
export type ConfidenceLevel = "high" | "medium" | "low";
export type CleanupAction = "quarantine" | "recycleBin" | "permanentDelete";
export type CleanupStatus =
  | "quarantined"
  | "recycled"
  | "deleted"
  | "scheduledForReboot"
  | "skippedProtected"
  | "failed";

export interface InstalledApp {
  id: string;
  name: string;
  version: string;
  publisher: string;
  installLocation: string;
  installDate: string;
  estimatedSizeBytes: number;
  uninstallString: string;
  quietUninstallString: string;
  displayIcon: string;
  source: AppSource;
  arch: AppArch;
  isSystemComponent: boolean;
  isWindowsInstaller: boolean;
  registryHive: string;
  registrySubkey: string;
  registryView: string;
  registryFullPath: string;
  packageFullName: string;
  packageFamilyName: string;
  urlInfoAbout: string;
  category: AppCategory;
  summary: string;
  keepRecommended: boolean;
}

export interface UninstallResult {
  success: boolean;
  exitCode: number | null;
  message: string;
  trackedPids: number[];
  needsElevation: boolean;
  usedFallback: boolean;
}

export interface UninstallProgressEvent {
  appId: string;
  phase: string;
  message: string;
  activePids: number[];
}

export interface LockingProcess {
  pid: number;
  name: string;
  exePath: string;
  isCriticalSystem: boolean;
  /** 进程启动时间（Unix 秒），终止前与 pid+exePath 三元组复核防 PID 复用；0=未知不可终止 */
  startTime: number;
}

export interface LeftoverItem {
  id: string;
  kind: LeftoverKind;
  path: string;
  registryValueName: string | null;
  sizeBytes: number;
  confidence: ConfidenceLevel;
  reason: string;
  selectedByDefault: boolean;
  lockedBy: LockingProcess[];
}

export interface LeftoverScanTarget {
  appName: string;
  publisher: string;
  installLocation: string;
  registryFullPath: string;
  registryHive: string;
  registrySubkey: string;
  registryView: string;
  packageFamilyName: string;
  extraKeywords: string[];
}

export interface CleanupRequest {
  appName: string;
  appSource: AppSource;
  uninstallMode: UninstallMode;
  action: CleanupAction;
  terminateLockingProcesses: boolean;
  scheduleRebootFallback: boolean;
  items: LeftoverItem[];
}

export interface ItemCleanupOutcome {
  itemId: string;
  kind: LeftoverKind;
  originalPath: string;
  registryValueName: string | null;
  status: CleanupStatus;
  backupPath: string | null;
  error: string | null;
  freedBytes: number;
}

export interface CleanupReport {
  historyId: string;
  timestamp: string;
  totalFreedBytes: number;
  succeededCount: number;
  scheduledRebootCount: number;
  failedCount: number;
  skippedCount: number;
  regBackupDir: string;
  quarantineDir: string;
  outcomes: ItemCleanupOutcome[];
}

export interface HistoryRecord {
  id: string;
  timestamp: string;
  appName: string;
  appSource: AppSource;
  uninstallMode: UninstallMode;
  action: CleanupAction;
  totalFreedBytes: number;
  restored: boolean;
  purged: boolean;
  quarantineDir: string;
  regBackupDir: string;
  outcomes: ItemCleanupOutcome[];
}

export interface RestoreResult {
  historyId: string;
  restoredFiles: number;
  restoredRegFiles: number;
  restoredTasks: number;
  errors: string[];
}

export interface PrivilegeStatus {
  isElevated: boolean;
  username: string;
  vaultRootDir: string;
  vaultTotalBytes: number;
}

// ---- 垃圾/缓存清理（移植自 dev-disk-cleaner，字段与后端 snake_case 一致）----

export interface DiskInfo {
  mount_point: string;
  name: string;
  total_bytes: number;
  available_bytes: number;
  used_bytes: number;
}

export type ScanCategory =
  | "build_artifacts"
  | "app_updaters"
  | "temp_files"
  | "pkg_caches"
  | "ide_caches"
  | "downloads_installers";

export type RiskLevel = "safe" | "caution" | "advanced";

export type DeleteStrategy = "dir" | "dir_contents" | "file" | "updater_cache";

export interface DiskScanItem {
  id: string;
  category: ScanCategory;
  category_label: string;
  title: string;
  path: string;
  size_bytes: number;
  file_count: number;
  risk_level: RiskLevel;
  default_selected: boolean;
  locked: boolean;
  lock_reason: string | null;
  badges: string[];
  detail: string;
  last_modified: string | null;
  delete_strategy: DeleteStrategy;
  min_age_days: number;
}

export interface DiskScanProgressEvent {
  stage: string;
  message: string;
  progress: number;
}

export interface DiskScanReport {
  scanned_at: string;
  duration_ms: number;
  c_drive: DiskInfo | null;
  disks: DiskInfo[];
  items: DiskScanItem[];
  total_reclaimable_bytes: number;
  safe_reclaimable_bytes: number;
  running_protected_count: number;
}

export interface DiskCleanTarget {
  id: string;
  title: string;
  path: string;
  category_label: string;
  expected_bytes: number;
  delete_strategy: DeleteStrategy;
  min_age_days: number;
}

export type DiskCleanMode = "recycle" | "permanent";

export interface DiskCleanRequest {
  mode: DiskCleanMode;
  targets: DiskCleanTarget[];
}

export interface DiskCleanProgressEvent {
  current_index: number;
  total_count: number;
  current_title: string;
  current_path: string;
  reclaimed_so_far_bytes: number;
}

export interface DiskCleanItemResult {
  id: string;
  title: string;
  path: string;
  status: "cleaned" | "partial" | "blocked" | "missing" | "failed";
  freed_bytes: number;
  skipped_locked_files: number;
  message: string;
}

export interface DiskCleanSummary {
  id: string;
  executed_at: string;
  mode: DiskCleanMode;
  c_drive_free_before: number;
  c_drive_free_after: number;
  net_freed_bytes: number;
  estimated_freed_bytes: number;
  total_skipped_files: number;
  items: DiskCleanItemResult[];
}

export interface DiskEnvCheckItem {
  name: string;
  label: string;
  current_value: string | null;
  status: string;
  recommendation: string;
  suggested_command: string | null;
}

export interface DiskLargeDirItem {
  name: string;
  path: string;
  size_bytes: number;
  advice: string;
}

export interface DiskDiagnosticsReport {
  checked_at: string;
  disks: DiskInfo[];
  env_checks: DiskEnvCheckItem[];
  large_dirs: DiskLargeDirItem[];
}

export interface DiskCleanerConfig {
  scan_roots: string[];
  active_days: number;
  temp_min_age_days: number;
  include_node_modules: boolean;
  exclude_paths: string[];
  updater_min_age_days: number;
  ide_recent_days: number;
  personal_scan_root_candidates: string[];
  personal_protected_paths: string[];
  personal_diagnostic_paths: string[];
}

// ---- 应用内免令牌检查更新与一键重启更新 ----

export type UpdateInstallStrategy = "hotReplace" | "installer";

export interface AppVersionInfo {
  version: string;
  isDebug: boolean;
  dirWritable: boolean;
  latestFeedUrl: string;
}

export interface UpdateCheckResult {
  currentVersion: string;
  latestVersion: string;
  latestTag: string;
  hasUpdate: boolean;
  releaseName: string;
  releaseNotes: string;
  publishedAt: string;
  htmlUrl: string;
  strategy: UpdateInstallStrategy | null;
  assetName: string;
  assetSize: number;
  dirWritable: boolean;
  canInstall: boolean;
  notice: string;
}

export interface UpdateProgressEvent {
  phase: "downloading" | "verifying" | "installing" | "restarting" | "done" | string;
  downloadedBytes: number;
  totalBytes: number;
  percent: number;
  speedBps: number;
  message: string;
}

export interface UpdateApplyResult {
  strategy: UpdateInstallStrategy;
  version: string;
  restarting: boolean;
  message: string;
}

// ---- 系统右键菜单管理 & 自身右键集成 ----

export type ContextMenuScope =
  | "file"
  | "folder"
  | "directoryBackground"
  | "desktopBackground"
  | "drive"
  | "shortcut"
  | "sendTo"
  | "shellNew";

export type ContextMenuKind = "shell" | "shellEx" | "sendTo" | "shellNew";

export type RegistryHiveScope = "hkcu" | "hklm" | "userDir";

export interface ContextMenuItem {
  id: string;
  name: string;
  rawKeyName: string;
  scope: ContextMenuScope;
  kind: ContextMenuKind;
  hive: RegistryHiveScope;
  registryPath: string;
  filePath: string;
  command: string;
  clsid: string | null;
  sharedClsidCount: number;
  publisher: string;
  enabled: boolean;
  disabledBy: string | null;
  isSystem: boolean;
  deleteProtected: boolean;
  isBroken: boolean;
  brokenReason: string | null;
  requiresShift: boolean;
  needsElevation: boolean;
}

export interface Win11MenuStyle {
  isWindows11: boolean;
  buildNumber: number;
  isClassic: boolean;
}

export interface SelfIntegrationStatus {
  enabled: boolean;
  registeredExePath: string;
  currentExePath: string;
  pathMismatch: boolean;
}

export interface ContextMenuScanReport {
  items: ContextMenuItem[];
  win11Style: Win11MenuStyle;
  selfIntegration: SelfIntegrationStatus;
  isElevated: boolean;
  scannedAt: string;
  durationMs: number;
}

export interface ContextMenuToggleResult {
  itemId: string;
  enabled: boolean;
  needsRestartExplorer: boolean;
  affectedIds: string[];
  message: string;
}

export interface ContextMenuDeleteOutcome {
  itemId: string;
  itemName: string;
  success: boolean;
  backupId: string | null;
  error: string | null;
}

export interface ContextMenuBatchDeleteResult {
  succeeded: number;
  failed: number;
  outcomes: ContextMenuDeleteOutcome[];
}

export interface ContextMenuBackupRecord {
  id: string;
  timestamp: string;
  itemName: string;
  scope: ContextMenuScope;
  kind: ContextMenuKind;
  hive: RegistryHiveScope;
  originalPath: string;
  backupPath: string;
  restored: boolean;
  purged: boolean;
}

export interface ContextMenuRestoreResult {
  backupId: string;
  message: string;
}

// ---- 搁置项目清理 ----

export type ProjectDeleteMode = "recycle" | "permanent";

export interface ProjectCleanerConfig {
  projectRoots: string[];
}

export interface ProjectItem {
  id: string;
  name: string;
  versionTag: string | null;
  rootDir: string;
  path: string;
  sizeBytes: number;
  fileCount: number;
  lastModified: string;
  idleDays: number;
  techTags: string[];
  hasGit: boolean;
  locked: boolean;
  lockReason: string | null;
}

export interface ProjectScanReport {
  roots: string[];
  items: ProjectItem[];
  totalBytes: number;
  scannedAt: string;
  durationMs: number;
}

export interface ProjectDeleteItemResult {
  id: string;
  name: string;
  path: string;
  success: boolean;
  freedBytes: number;
  removedEmptyParent: boolean;
  error: string | null;
}

export interface ProjectDeleteSummary {
  mode: ProjectDeleteMode;
  succeeded: number;
  failed: number;
  totalFreedBytes: number;
  results: ProjectDeleteItemResult[];
}
