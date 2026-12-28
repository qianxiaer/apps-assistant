import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  CleanupReport,
  CleanupRequest,
  HistoryRecord,
  InstalledApp,
  LeftoverItem,
  LeftoverScanTarget,
  LockingProcess,
  PrivilegeStatus,
  RestoreResult,
  UninstallMode,
  UninstallResult,
  DiskCleanerConfig,
  DiskCleanProgressEvent,
  DiskCleanRequest,
  DiskCleanSummary,
  DiskDiagnosticsReport,
  DiskScanProgressEvent,
  DiskScanReport,
  AppVersionInfo,
  UpdateApplyResult,
  UpdateCheckResult,
  UpdateProgressEvent,
} from "./types";

export const api = {
  getPrivilegeStatus: () => invoke<PrivilegeStatus>("get_privilege_status"),
  relaunchAsAdmin: () => invoke<void>("relaunch_as_admin"),
  scanInstalledApps: (includeStore: boolean, includeSystemComponents: boolean) =>
    invoke<InstalledApp[]>("scan_installed_apps", {
      includeStore,
      includeSystemComponents,
    }),
  inspectCustomTarget: (path: string) =>
    invoke<InstalledApp>("inspect_custom_target", { path }),
  findLockingProcesses: (path: string) =>
    invoke<LockingProcess[]>("find_locking_processes", { path }),
  terminateProcesses: (processes: LockingProcess[]) =>
    invoke<[number[], string[]]>("terminate_processes", { processes }),
  // 只传 app id：卸载命令由后端按 id 重解析，前端不传卸载字符串
  runUninstall: (target: InstalledApp, mode: UninstallMode) =>
    invoke<UninstallResult>("run_uninstall", { appId: target.id, mode }),
  cancelUninstall: (appId: string) => invoke<boolean>("cancel_uninstall", { appId }),
  scanLeftovers: (target: LeftoverScanTarget) =>
    invoke<LeftoverItem[]>("scan_leftovers", { target }),
  executeCleanup: (request: CleanupRequest) =>
    invoke<CleanupReport>("execute_cleanup", { request }),
  getHistory: () => invoke<HistoryRecord[]>("get_history"),
  restoreFromVault: (historyId: string) =>
    invoke<RestoreResult>("restore_from_vault", { historyId }),
  purgeVaultEntry: (historyId: string) =>
    invoke<void>("purge_vault_entry", { historyId }),
  openInExplorer: (path: string) => invoke<void>("open_in_explorer", { path }),
  openInRegedit: (fullKey: string) => invoke<void>("open_in_regedit", { fullKey }),
  // ---- 垃圾/缓存清理（命令带 disk_ 前缀，与卸载模块区分）----
  diskScanSystem: () => invoke<DiskScanReport>("disk_scan_system"),
  diskExecuteClean: (request: DiskCleanRequest) =>
    invoke<DiskCleanSummary>("disk_execute_clean", { request }),
  diskRunDiagnostics: () => invoke<DiskDiagnosticsReport>("disk_run_diagnostics"),
  diskGetConfig: () => invoke<DiskCleanerConfig>("disk_get_config"),
  diskUpdateConfig: (newConfig: DiskCleanerConfig) =>
    invoke<DiskCleanerConfig>("disk_update_config", { newConfig }),
  diskGetHistory: () => invoke<DiskCleanSummary[]>("disk_get_history"),
  diskClearHistory: () => invoke<void>("disk_clear_history"),
  onDiskScanProgress: (
    handler: (payload: DiskScanProgressEvent) => void,
  ): Promise<UnlistenFn> =>
    listen<DiskScanProgressEvent>("disk-scan-progress", (event) => handler(event.payload)),
  onDiskCleanProgress: (
    handler: (payload: DiskCleanProgressEvent) => void,
  ): Promise<UnlistenFn> =>
    listen<DiskCleanProgressEvent>("disk-clean-progress", (event) => handler(event.payload)),
  // ---- 应用内检查更新与一键重启更新 ----
  getAppVersion: () => invoke<AppVersionInfo>("get_app_version"),
  checkForUpdates: () => invoke<UpdateCheckResult>("check_for_updates"),
  downloadAndInstallUpdate: () => invoke<UpdateApplyResult>("download_and_install_update"),
  cancelUpdateDownload: () => invoke<boolean>("cancel_update_download"),
  openReleasePage: (url: string) => invoke<void>("open_release_page", { url }),
  onUpdateProgress: (
    handler: (payload: UpdateProgressEvent) => void,
  ): Promise<UnlistenFn> =>
    listen<UpdateProgressEvent>("app-update-progress", (event) => handler(event.payload)),
};
