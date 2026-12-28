import type {
  AppCategory,
  AppSource,
  CleanupAction,
  CleanupStatus,
  ConfidenceLevel,
  InstalledApp,
  LeftoverKind,
  LeftoverScanTarget,
  UninstallMode,
} from "./types";

export const categoryOrder: AppCategory[] = [
  "system",
  "dev",
  "browser",
  "communication",
  "office",
  "media",
  "network",
  "other",
];

export const categoryLabel: Record<AppCategory, string> = {
  system: "系统组件/运行库",
  dev: "开发工具",
  browser: "浏览器",
  communication: "通讯",
  office: "办公",
  media: "影音娱乐",
  network: "网络工具",
  other: "其他",
};

export function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return "—";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let val = bytes;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val >= 100 || idx === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[idx]}`;
}

export function buildScanTarget(app: InstalledApp, extraKeywords: string[] = []): LeftoverScanTarget {
  return {
    appName: app.name,
    publisher: app.publisher,
    installLocation: app.installLocation,
    registryFullPath: app.registryFullPath,
    registryHive: app.registryHive,
    registrySubkey: app.registrySubkey,
    registryView: app.registryView,
    packageFamilyName: app.packageFamilyName,
    extraKeywords,
  };
}

export const sourceLabel: Record<AppSource, string> = {
  win32: "Win32 桌面",
  store: "Store 商店",
  portable: "绿色/手动",
};

export const modeLabel: Record<UninstallMode, string> = {
  normal: "标准卸载",
  quiet: "静默卸载",
  force: "强制删除",
};

export const actionLabel: Record<CleanupAction, string> = {
  quarantine: "安全隔离区 + .reg 备份",
  recycleBin: "移入回收站",
  permanentDelete: "永久直接删除",
};

export const kindLabel: Record<LeftoverKind, string> = {
  directory: "残留目录",
  file: "残留文件",
  registryKey: "注册表键",
  registryValue: "注册表值",
  shortcut: "快捷方式",
  startupEntry: "开机自启项",
  scheduledTask: "计划任务",
};

export const confidenceLabel: Record<ConfidenceLevel, string> = {
  high: "高置信",
  medium: "中置信",
  low: "低置信",
};

export const statusLabel: Record<CleanupStatus, string> = {
  quarantined: "已隔离/备份",
  recycled: "已移入回收站",
  deleted: "已删除",
  scheduledForReboot: "重启后删除",
  skippedProtected: "安全拦截",
  failed: "失败",
};

export function avatarColor(name: string): string {
  const palette = [
    "#3b82f6",
    "#6366f1",
    "#8b5cf6",
    "#06b6d4",
    "#10b981",
    "#f59e0b",
    "#ec4899",
    "#14b8a6",
  ];
  let hash = 0;
  for (let i = 0; i < name.length; i += 1) {
    hash = (hash * 31 + name.charCodeAt(i)) >>> 0;
  }
  return palette[hash % palette.length];
}
