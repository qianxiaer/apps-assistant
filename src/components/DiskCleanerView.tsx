import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  CheckSquare,
  ChevronDown,
  ChevronRight,
  Copy,
  FolderOpen,
  HardDrive,
  History,
  Loader2,
  Lock,
  RefreshCw,
  Settings,
  ShieldCheck,
  ShieldPlus,
  Sparkles,
  Stethoscope,
  Trash2,
  X,
} from "lucide-react";
import { api } from "../api";
import { ContextMenu, type ContextMenuEntry } from "./ContextMenu";
import type {
  DiskCleanerConfig,
  DiskCleanMode,
  DiskCleanProgressEvent,
  DiskCleanSummary,
  DiskDiagnosticsReport,
  DiskScanItem,
  DiskScanReport,
  RiskLevel,
  ScanCategory,
} from "../types";
import { formatBytes } from "../utils";

/**
 * 垃圾/缓存清理界面，React 重写自 dev-disk-cleaner 的 Vue 版
 * （ScanView / ConfirmCleanModal / CleanProgressModal / HistoryView /
 *  SettingsView / DiagnosticsView / DiskHeaderBar）。
 * 安全口径与原版一致：锁定项不可选、清理前二次确认核对精确路径、
 * 永久删除模式明确警告不可恢复、后端再次拦截进程占用与白名单。
 */

type SubTab = "scan" | "diagnostics" | "history" | "settings";
type FilterKind = "all" | "safe" | "protected" | "advanced";

const categoryOrder: Array<{ key: ScanCategory; label: string; desc: string }> = [
  {
    key: "build_artifacts",
    label: "构建产物清理",
    desc: "Rust/Tauri target、Gradle build、前端 dist/.next，自动保护运行中进程与近期活跃项目",
  },
  {
    key: "app_updaters",
    label: "客户端自动更新器残留",
    desc: "AppData\\Local\\*-updater 内的 pending 临时包与历史安装包",
  },
  {
    key: "temp_files",
    label: "系统与用户临时目录",
    desc: "Temp 临时文件，清理时自动跳过正在被程序占用的锁文件",
  },
  {
    key: "pkg_caches",
    label: "包管理器缓存",
    desc: "npm-cache / pip / uv 常规缓存与 Maven / Gradle / Cargo 进阶仓库",
  },
  {
    key: "ide_caches",
    label: "IDE 多版本旧缓存",
    desc: "JetBrains / Android Studio 历史版本索引缓存，强制锁定最新版",
  },
  {
    key: "downloads_installers",
    label: "Downloads 安装残留",
    desc: "仅匹配 .exe / .msi / .crdownload 与已知解压残留，隔离全部办公文档",
  },
];

const riskLabel: Record<RiskLevel, string> = {
  safe: "安全",
  caution: "谨慎",
  advanced: "进阶",
};

const riskBadgeClass: Record<RiskLevel, string> = {
  safe: "badge badge-success",
  caution: "badge badge-medium",
  advanced: "badge badge-high",
};

function badgeClass(badge: string): string {
  if (badge.includes("进程保护")) return "badge badge-low";
  if (badge.includes("安全建议") || badge.includes("锁文件自动跳过")) return "badge badge-success";
  if (badge.includes("已锁定") || badge.includes("白名单")) return "badge badge-muted";
  return "badge badge-medium";
}

/**
 * 进度事件节流器：后端逐文件/逐目录发事件时可达每秒数十次，
 * 直接 setState 会让整个清理页（含大列表）全量重渲染。
 * 节流到约 10 次/秒，trailing 保证最后一帧进度不丢。
 */
function createThrottled<T>(intervalMs: number, apply: (value: T) => void) {
  let lastAppliedAt = 0;
  let timer: number | null = null;
  let pending: T | null = null;
  return {
    push(value: T) {
      const wait = intervalMs - (Date.now() - lastAppliedAt);
      if (wait <= 0) {
        lastAppliedAt = Date.now();
        apply(value);
        return;
      }
      pending = value;
      if (timer === null) {
        timer = window.setTimeout(() => {
          timer = null;
          lastAppliedAt = Date.now();
          if (pending !== null) {
            apply(pending);
            pending = null;
          }
        }, wait);
      }
    },
    reset() {
      if (timer !== null) window.clearTimeout(timer);
      timer = null;
      pending = null;
      lastAppliedAt = 0;
    },
  };
}

export function DiskCleanerView({ onToast }: { onToast: (msg: string) => void }) {
  const [subTab, setSubTab] = useState<SubTab>("scan");

  const [report, setReport] = useState<DiskScanReport | null>(null);
  const [scanning, setScanning] = useState(false);
  const [scanProgress, setScanProgress] = useState(0);
  const [scanMessage, setScanMessage] = useState("");
  const [scanError, setScanError] = useState<string | null>(null);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [cleanMode, setCleanMode] = useState<DiskCleanMode>("recycle");
  const [activeFilter, setActiveFilter] = useState<FilterKind>("all");
  const [collapsed, setCollapsed] = useState<Set<ScanCategory>>(new Set());

  const [confirmOpen, setConfirmOpen] = useState(false);
  const [cleaning, setCleaning] = useState(false);
  const [cleanProgress, setCleanProgress] = useState<DiskCleanProgressEvent | null>(null);
  const [cleanSummary, setCleanSummary] = useState<DiskCleanSummary | null>(null);
  const [cleanError, setCleanError] = useState<string | null>(null);
  const [progressOpen, setProgressOpen] = useState(false);
  const [clearHistoryConfirm, setClearHistoryConfirm] = useState(false);

  const [history, setHistory] = useState<DiskCleanSummary[]>([]);
  const [config, setConfig] = useState<DiskCleanerConfig | null>(null);
  const [diagnostics, setDiagnostics] = useState<DiskDiagnosticsReport | null>(null);
  const [diagLoading, setDiagLoading] = useState(false);

  const [menuState, setMenuState] = useState<
    | { kind: "scanItem"; item: DiskScanItem; x: number; y: number }
    | { kind: "pathOnly"; title: string; path: string; x: number; y: number }
    | null
  >(null);

  const scanProgressThrottle = useMemo(
    () =>
      createThrottled<{ progress: number; message: string }>(100, (p) => {
        setScanProgress(p.progress);
        setScanMessage(p.message);
      }),
    [],
  );
  const cleanProgressThrottle = useMemo(
    () => createThrottled<DiskCleanProgressEvent>(100, (p) => setCleanProgress(p)),
    [],
  );

  const unlisteners = useRef<Array<() => void>>([]);
  useEffect(() => {
    if (!confirmOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setConfirmOpen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [confirmOpen]);
  useEffect(() => {
    let cancelled = false;
    void (async () => {
      try {
        const [offScan, offClean] = await Promise.all([
          api.onDiskScanProgress((p) => scanProgressThrottle.push(p)),
          api.onDiskCleanProgress((p) => cleanProgressThrottle.push(p)),
        ]);
        if (cancelled) {
          offScan();
          offClean();
        } else {
          unlisteners.current = [offScan, offClean];
        }
      } catch {
        // 浏览器预览模式下无 Tauri 事件，忽略
      }
    })();
    return () => {
      cancelled = true;
      unlisteners.current.forEach((fn) => fn());
      scanProgressThrottle.reset();
      cleanProgressThrottle.reset();
    };
  }, [scanProgressThrottle, cleanProgressThrottle]);

  const runScan = useCallback(async () => {
    scanProgressThrottle.reset();
    setScanning(true);
    setScanError(null);
    setScanProgress(0);
    setScanMessage("正在启动扫描…");
    try {
      const r = await api.diskScanSystem();
      setReport(r);
      setSelectedIds(
        new Set(r.items.filter((i) => !i.locked && i.default_selected).map((i) => i.id)),
      );
    } catch (e) {
      setScanError(String(e));
    } finally {
      setScanning(false);
    }
  }, [scanProgressThrottle]);

  const loadHistory = useCallback(async () => {
    try {
      setHistory(await api.diskGetHistory());
    } catch (e) {
      onToast(`读取清理历史失败：${String(e)}`);
    }
  }, [onToast]);

  const loadConfig = useCallback(async () => {
    try {
      setConfig(await api.diskGetConfig());
    } catch (e) {
      onToast(`读取清理设置失败：${String(e)}`);
    }
  }, [onToast]);

  useEffect(() => {
    if (subTab === "history") void loadHistory();
    if (subTab === "settings" && !config) void loadConfig();
  }, [subTab, loadHistory, loadConfig, config]);

  const filteredItems = useMemo(() => {
    if (!report) return [];
    return report.items.filter((item) => {
      if (activeFilter === "safe") return !item.locked && item.risk_level === "safe";
      if (activeFilter === "protected") {
        return (
          item.locked ||
          item.badges.some((b) => b === "进程保护" || b === "活跃开发中" || b === "白名单保护")
        );
      }
      if (activeFilter === "advanced") return item.risk_level !== "safe";
      return true;
    });
  }, [report, activeFilter]);

  const sections = useMemo(() => {
    const map = new Map<ScanCategory, DiskScanItem[]>();
    for (const item of filteredItems) {
      const arr = map.get(item.category) ?? [];
      arr.push(item);
      map.set(item.category, arr);
    }
    return categoryOrder
      .map((meta) => {
        const items = map.get(meta.key) ?? [];
        return { ...meta, items, totalBytes: items.reduce((s, i) => s + i.size_bytes, 0) };
      })
      .filter((sec) => sec.items.length > 0);
  }, [filteredItems]);

  const selectedList = useMemo(
    () => (report ? report.items.filter((i) => !i.locked && selectedIds.has(i.id)) : []),
    [report, selectedIds],
  );
  const selectedTotal = useMemo(
    () => selectedList.reduce((s, i) => s + i.size_bytes, 0),
    [selectedList],
  );

  const toggleItem = (item: DiskScanItem) => {
    if (item.locked) return;
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(item.id)) next.delete(item.id);
      else next.add(item.id);
      return next;
    });
  };

  const selectSafe = () => {
    if (!report) return;
    setSelectedIds(
      new Set(
        report.items
          .filter((i) => !i.locked && i.risk_level === "safe" && i.default_selected)
          .map((i) => i.id),
      ),
    );
  };

  const executeClean = async () => {
    cleanProgressThrottle.reset();
    setConfirmOpen(false);
    setCleaning(true);
    setCleanError(null);
    setCleanSummary(null);
    setCleanProgress(null);
    setProgressOpen(true);
    try {
      const summary = await api.diskExecuteClean({
        mode: cleanMode,
        targets: selectedList.map((i) => ({
          id: i.id,
          title: i.title,
          path: i.path,
          category_label: i.category_label,
          expected_bytes: i.size_bytes,
          delete_strategy: i.delete_strategy,
          min_age_days: i.min_age_days,
        })),
      });
      setCleanSummary(summary);
      setSelectedIds(new Set());
      void runScan();
    } catch (e) {
      setCleanError(String(e));
    } finally {
      setCleaning(false);
    }
  };

  const runDiagnostics = async () => {
    setDiagLoading(true);
    try {
      setDiagnostics(await api.diskRunDiagnostics());
    } catch (e) {
      onToast(`体检失败：${String(e)}`);
    } finally {
      setDiagLoading(false);
    }
  };

  const saveConfig = async () => {
    if (!config) return;
    try {
      setConfig(await api.diskUpdateConfig(config));
      onToast("清理设置已保存");
    } catch (e) {
      onToast(`保存设置失败：${String(e)}`);
    }
  };

  const addToWhitelist = useCallback(
    async (item: DiskScanItem) => {
      try {
        const curCfg = config ?? (await api.diskGetConfig());
        const normTarget = item.path.trim().toLowerCase();
        const exists = curCfg.exclude_paths.some(
          (p) => p.trim().toLowerCase() === normTarget,
        );
        if (!exists) {
          const updated = await api.diskUpdateConfig({
            ...curCfg,
            exclude_paths: [...curCfg.exclude_paths, item.path],
          });
          setConfig(updated);
        }
        setSelectedIds((prev) => {
          if (!prev.has(item.id)) return prev;
          const next = new Set(prev);
          next.delete(item.id);
          return next;
        });
        setReport((prev) => {
          if (!prev) return prev;
          return {
            ...prev,
            items: prev.items.map((it) =>
              it.id === item.id
                ? {
                    ...it,
                    locked: true,
                    default_selected: false,
                    lock_reason: "命中自定义白名单排除路径",
                    badges: it.badges.includes("白名单保护")
                      ? it.badges
                      : [...it.badges, "白名单保护"],
                  }
                : it,
            ),
          };
        });
        onToast("已加入白名单保护，后续清理将自动跳过");
      } catch (e) {
        onToast(`加入白名单失败：${String(e)}`);
      }
    },
    [config, onToast],
  );

  const diskMenuItems: ContextMenuEntry[] = useMemo(() => {
    if (!menuState) return [];
    const targetPath = menuState.kind === "scanItem" ? menuState.item.path : menuState.path;
    const copyPath = async () => {
      try {
        await navigator.clipboard.writeText(targetPath);
        onToast("已复制路径");
      } catch {
        onToast("复制路径失败");
      }
    };

    if (menuState.kind === "pathOnly") {
      return [
        {
          id: "open-dir",
          label: "打开所在目录",
          icon: <FolderOpen size={14} />,
          onSelect: () => {
            void api.openInExplorer(targetPath).catch((e) => onToast(String(e)));
          },
        },
        {
          id: "copy-path",
          label: "复制路径",
          icon: <Copy size={14} />,
          onSelect: () => void copyPath(),
        },
      ];
    }

    const item = menuState.item;
    const isChecked = !item.locked && selectedIds.has(item.id);
    return [
      {
        id: "toggle",
        label: isChecked ? "取消勾选" : "勾选此项",
        icon: <CheckSquare size={14} />,
        disabled: item.locked,
        onSelect: () => toggleItem(item),
      },
      {
        id: "open-dir",
        label: "打开所在目录",
        icon: <FolderOpen size={14} />,
        onSelect: () => {
          void api.openInExplorer(item.path).catch((e) => onToast(String(e)));
        },
      },
      {
        id: "copy-path",
        label: "复制路径",
        icon: <Copy size={14} />,
        onSelect: () => void copyPath(),
      },
      { type: "separator", id: "sep-1" },
      {
        id: "whitelist",
        label: "加入白名单排除路径",
        icon: <ShieldPlus size={14} />,
        disabled: item.badges.includes("白名单保护"),
        onSelect: () => void addToWhitelist(item),
      },
    ];
  }, [menuState, selectedIds, toggleItem, addToWhitelist, onToast]);

  const cDrive = report?.c_drive ?? null;
  const usedPct =
    cDrive && cDrive.total_bytes > 0
      ? Math.min(100, Math.round((cDrive.used_bytes / cDrive.total_bytes) * 100))
      : 0;
  const cleanPct =
    cleanProgress && cleanProgress.total_count > 0
      ? Math.round((cleanProgress.current_index / cleanProgress.total_count) * 100)
      : 0;

  return (
    <div className="disk-cleaner">
      <header className="page-header">
        <div>
          <h1 className="page-title">垃圾清理</h1>
          <p className="page-desc">
            构建产物、更新器残留、Temp、包管理器与 IDE 缓存、Downloads 安装残留；
            进程占用与白名单自动保护，清理前逐项核对路径。
          </p>
        </div>
        <div className="filter-pills" role="group" aria-label="清理子页">
          {(
            [
              ["scan", "扫描清理"],
              ["diagnostics", "磁盘体检"],
              ["history", "清理历史"],
              ["settings", "清理设置"],
            ] as [SubTab, string][]
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              className={`pill-btn ${subTab === key ? "active" : ""}`}
              onClick={() => setSubTab(key)}
            >
              {label}
            </button>
          ))}
        </div>
      </header>

      {subTab === "scan" && (
        <div
          className="page-scroll"
          onScroll={() => {
            if (menuState) setMenuState(null);
          }}
        >
          <section className="card disk-header-card">
            <div className="disk-header-main">
              <HardDrive size={20} />
              <div>
                <div>
                  {cDrive
                    ? `C 盘可用 ${formatBytes(cDrive.available_bytes)} / 共 ${formatBytes(cDrive.total_bytes)}（已用 ${usedPct}%）`
                    : "尚未扫描，先扫一遍看看能释放多少空间"}
                </div>
                {report && (
                  <div className="disk-muted">
                    上次扫描 {report.scanned_at}，耗时 {(report.duration_ms / 1000).toFixed(1)} 秒，
                    可回收 {formatBytes(report.total_reclaimable_bytes)}（其中安全项{" "}
                    {formatBytes(report.safe_reclaimable_bytes)}），进程保护{" "}
                    {report.running_protected_count} 项
                  </div>
                )}
              </div>
            </div>
            <button
              type="button"
              className="btn btn-primary"
              disabled={scanning || cleaning}
              onClick={() => void runScan()}
            >
              {scanning ? <Loader2 size={14} className="spin" /> : <RefreshCw size={14} />}
              {scanning ? `扫描中 ${scanProgress}%` : report ? "重新扫描" : "开始扫描"}
            </button>
          </section>

          {scanning && (
            <div className="disk-progress" role="status">
              <div className="disk-progress-bar" style={{ width: `${scanProgress}%` }} />
              <span>{scanMessage}</span>
            </div>
          )}
          {scanError && <div className="callout callout-danger">扫描失败：{scanError}</div>}

          {report && !scanning && (
            <>
              <div className="disk-toolbar">
                <div className="filter-pills" role="group" aria-label="清理筛选">
                  {(
                    [
                      ["all", "全部"],
                      ["safe", "安全项"],
                      ["protected", "受保护"],
                      ["advanced", "谨慎/进阶"],
                    ] as [FilterKind, string][]
                  ).map(([key, label]) => (
                    <button
                      key={key}
                      type="button"
                      className={`pill-btn ${activeFilter === key ? "active" : ""}`}
                      onClick={() => setActiveFilter(key)}
                    >
                      {label}
                    </button>
                  ))}
                </div>
                <div className="disk-toolbar-actions">
                  <button type="button" className="btn btn-sm" onClick={selectSafe}>
                    <ShieldCheck size={13} /> 只选安全项
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => setSelectedIds(new Set())}
                  >
                    清空选择
                  </button>
                  <div className="filter-pills" role="group" aria-label="清理模式">
                    <button
                      type="button"
                      className={`pill-btn ${cleanMode === "recycle" ? "active" : ""}`}
                      onClick={() => setCleanMode("recycle")}
                    >
                      移入回收站
                    </button>
                    <button
                      type="button"
                      className={`pill-btn ${cleanMode === "permanent" ? "active" : ""}`}
                      onClick={() => setCleanMode("permanent")}
                    >
                      永久删除
                    </button>
                  </div>
                  <button
                    type="button"
                    className={`btn ${cleanMode === "permanent" ? "btn-danger" : "btn-primary"}`}
                    disabled={selectedList.length === 0 || cleaning}
                    onClick={() => setConfirmOpen(true)}
                  >
                    <Trash2 size={14} /> 清理已选 {selectedList.length} 项（
                    {formatBytes(selectedTotal)}）
                  </button>
                </div>
              </div>
              <div className="hint-inline">右键点击扫描条目可打开目录、复制路径或加入白名单</div>

              {sections.length === 0 && (
                <div className="empty-state">
                  <Sparkles size={32} />
                  <div>当前筛选下没有可清理项</div>
                </div>
              )}

              {sections.map((sec) => (
                <section key={sec.key} className="card disk-section">
                  <button
                    type="button"
                    className="disk-section-head"
                    onClick={() =>
                      setCollapsed((prev) => {
                        const next = new Set(prev);
                        if (next.has(sec.key)) next.delete(sec.key);
                        else next.add(sec.key);
                        return next;
                      })
                    }
                  >
                    {collapsed.has(sec.key) ? <ChevronRight size={15} /> : <ChevronDown size={15} />}
                    <span className="disk-section-title">{sec.label}</span>
                    <span className="disk-muted">{sec.desc}</span>
                    <span className="disk-section-total">
                      {sec.items.length} 项 · {formatBytes(sec.totalBytes)}
                    </span>
                  </button>
                  {!collapsed.has(sec.key) &&
                    sec.items.map((item) => (
                      <div
                        key={item.id}
                        className={`disk-item disk-item-interactive ${item.locked ? "locked" : ""}`}
                        onContextMenu={(e) => {
                          e.preventDefault();
                          setMenuState({ kind: "scanItem", item, x: e.clientX, y: e.clientY });
                        }}
                      >
                        <input
                          type="checkbox"
                          checked={!item.locked && selectedIds.has(item.id)}
                          disabled={item.locked}
                          onChange={() => toggleItem(item)}
                          aria-label={`选择 ${item.title}`}
                        />
                        <div className="disk-item-main">
                          <div className="disk-item-title">
                            {item.locked && <Lock size={12} />}
                            {item.title}
                            <span className={riskBadgeClass[item.risk_level]}>
                              {riskLabel[item.risk_level]}
                            </span>
                            {item.badges.map((b) => (
                              <span key={b} className={badgeClass(b)}>
                                {b}
                              </span>
                            ))}
                          </div>
                          <div className="disk-item-path" title={item.path}>
                            {item.path}
                          </div>
                          <div className="disk-muted">
                            {item.detail}
                            {item.locked && item.lock_reason ? `；锁定原因：${item.lock_reason}` : ""}
                            {item.last_modified ? `；最后修改 ${item.last_modified}` : ""}
                          </div>
                        </div>
                        <div className="disk-item-size">
                          {formatBytes(item.size_bytes)}
                          <span className="disk-muted">{item.file_count} 个文件</span>
                        </div>
                      </div>
                    ))}
                </section>
              ))}
            </>
          )}
        </div>
      )}

      {subTab === "diagnostics" && (
        <div
          className="page-scroll"
          onScroll={() => {
            if (menuState) setMenuState(null);
          }}
        >
          <div className="disk-toolbar">
            <span className="disk-muted">只读体检：磁盘水位、环境变量建议、大目录雷达，不删任何东西。</span>
            <button
              type="button"
              className="btn btn-primary"
              disabled={diagLoading}
              onClick={() => void runDiagnostics()}
            >
              {diagLoading ? <Loader2 size={14} className="spin" /> : <Stethoscope size={14} />}
              {diagLoading ? "体检中…" : "开始体检"}
            </button>
          </div>
          {diagnostics && (
            <>
              <p className="disk-muted">体检时间 {diagnostics.checked_at}</p>
              <section className="card disk-section">
                <div className="disk-section-title">磁盘</div>
                {diagnostics.disks.map((d) => (
                  <div key={d.mount_point} className="disk-item">
                    <div className="disk-item-main">
                      <div className="disk-item-title">
                        {d.mount_point} {d.name}
                      </div>
                      <div className="disk-muted">
                        可用 {formatBytes(d.available_bytes)} / 共 {formatBytes(d.total_bytes)}
                      </div>
                    </div>
                  </div>
                ))}
              </section>
              <section className="card disk-section">
                <div className="disk-section-title">环境检查</div>
                {diagnostics.env_checks.map((env) => (
                  <div key={env.name} className="disk-item">
                    <div className="disk-item-main">
                      <div className="disk-item-title">
                        {env.label}
                        <span className={env.status === "ok" ? "badge badge-success" : "badge badge-medium"}>
                          {env.status === "ok" ? "正常" : "建议调整"}
                        </span>
                      </div>
                      <div className="disk-muted">
                        当前值：{env.current_value ?? "未设置"}；{env.recommendation}
                        {env.suggested_command ? `；建议命令：${env.suggested_command}` : ""}
                      </div>
                    </div>
                  </div>
                ))}
              </section>
              <section className="card disk-section">
                <div className="disk-section-title">大目录雷达</div>
                {diagnostics.large_dirs.length === 0 && <p className="disk-muted">没有发现异常大目录</p>}
                {diagnostics.large_dirs.map((dir) => (
                  <div
                    key={dir.path}
                    className="disk-item disk-item-interactive"
                    onContextMenu={(e) => {
                      e.preventDefault();
                      setMenuState({
                        kind: "pathOnly",
                        title: dir.name,
                        path: dir.path,
                        x: e.clientX,
                        y: e.clientY,
                      });
                    }}
                  >
                    <div className="disk-item-main">
                      <div className="disk-item-title">{dir.name}</div>
                      <div className="disk-item-path" title={dir.path}>
                        {dir.path}
                      </div>
                      <div className="disk-muted">{dir.advice}</div>
                    </div>
                    <div className="disk-item-size">{formatBytes(dir.size_bytes)}</div>
                  </div>
                ))}
              </section>
            </>
          )}
        </div>
      )}

      {subTab === "history" && (
        <div
          className="page-scroll"
          onScroll={() => {
            if (menuState) setMenuState(null);
          }}
        >
          <div className="disk-toolbar">
            <span className="disk-muted">
              <History size={13} /> 共 {history.length} 次清理记录
            </span>
            <button
              type="button"
              className="btn btn-sm btn-ghost-danger"
              disabled={history.length === 0}
              onClick={() => {
                if (!clearHistoryConfirm) {
                  setClearHistoryConfirm(true);
                  return;
                }
                setClearHistoryConfirm(false);
                api
                  .diskClearHistory()
                  .then(() => setHistory([]))
                  .catch((e) => onToast(String(e)));
              }}
            >
              {clearHistoryConfirm ? "确认清空全部历史？" : "清空历史"}
            </button>
          </div>
          {history.length === 0 && (
            <div className="empty-state">
              <History size={32} />
              <div>还没有清理记录</div>
            </div>
          )}
          {history.map((entry) => (
            <section key={entry.id} className="card disk-section">
              <div className="disk-section-head-static">
                <span className="disk-section-title">
                  {entry.net_freed_bytes > 0 ? "实际净释放" : "预计释放"} {formatBytes(entry.net_freed_bytes || entry.estimated_freed_bytes)}
                </span>
                <span className="badge badge-muted">
                  {entry.mode === "permanent" ? "永久删除" : "回收站"}
                </span>
                <span className="disk-muted">
                  {entry.executed_at} · C 盘可用 {formatBytes(entry.c_drive_free_after)} · 共{" "}
                  {entry.items.length} 项
                  {entry.total_skipped_files > 0
                    ? ` · 跳过占用文件 ${entry.total_skipped_files} 个`
                    : ""}
                </span>
              </div>
              {entry.items.map((it) => (
                <div
                  key={it.id}
                  className="disk-item disk-item-interactive"
                  onContextMenu={(e) => {
                    e.preventDefault();
                    setMenuState({
                      kind: "pathOnly",
                      title: it.title,
                      path: it.path,
                      x: e.clientX,
                      y: e.clientY,
                    });
                  }}
                >
                  <div className="disk-item-main">
                    <div className="disk-item-title">{it.title}</div>
                    <div className="disk-item-path" title={it.path}>
                      {it.path}
                    </div>
                    <div className="disk-muted">
                      {it.message}
                      {it.skipped_locked_files > 0
                        ? `；跳过占用 ${it.skipped_locked_files} 个`
                        : ""}
                    </div>
                  </div>
                  <div className="disk-item-size">{formatBytes(it.freed_bytes)}</div>
                </div>
              ))}
            </section>
          ))}
        </div>
      )}

      {subTab === "settings" && (
        <div className="page-scroll">
          {!config ? (
            <div className="empty-state">
              <Loader2 size={28} className="spin" />
              <div>正在读取设置…</div>
            </div>
          ) : (
            <section className="card disk-section">
              <div className="disk-section-title">
                <Settings size={14} /> 清理设置
              </div>
              <PathListEditor
                label="构建产物扫描目录（每行一个）"
                values={config.scan_roots}
                onChange={(scan_roots) => setConfig({ ...config, scan_roots })}
              />
              <label className="disk-field">
                活跃项目保护天数（默认 7 天，近期改过的项目默认不勾）
                <input
                  type="number"
                  min={1}
                  max={365}
                  value={config.active_days}
                  onChange={(e) =>
                    setConfig({ ...config, active_days: Number(e.target.value) || 7 })
                  }
                />
              </label>
              <label className="disk-field">
                Temp 临时文件最小保留天数（至少 1 天，今天的文件不默认清理）
                <input
                  type="number"
                  min={1}
                  max={365}
                  value={config.temp_min_age_days}
                  onChange={(e) =>
                    setConfig({
                      ...config,
                      temp_min_age_days: Math.max(1, Number(e.target.value) || 1),
                    })
                  }
                />
              </label>
              <label className="disk-field">
                更新缓存最小保留天数（默认 7 天，正在下载的 pending 不清理）
                <input
                  type="number"
                  min={1}
                  max={365}
                  value={config.updater_min_age_days}
                  onChange={(e) =>
                    setConfig({
                      ...config,
                      updater_min_age_days: Math.max(1, Number(e.target.value) || 7),
                    })
                  }
                />
              </label>
              <label className="disk-field">
                IDE 旧版本缓存最近使用判定天数（默认 30 天，近期用过不默认勾）
                <input
                  type="number"
                  min={1}
                  max={365}
                  value={config.ide_recent_days}
                  onChange={(e) =>
                    setConfig({
                      ...config,
                      ide_recent_days: Math.max(1, Number(e.target.value) || 30),
                    })
                  }
                />
              </label>
              <label className="toggle-label">
                <input
                  type="checkbox"
                  checked={config.include_node_modules}
                  onChange={(e) =>
                    setConfig({ ...config, include_node_modules: e.target.checked })
                  }
                />
                扫描时包含 node_modules
              </label>
              <PathListEditor
                label="白名单排除路径（每行一个，命中后强制锁定不清理）"
                values={config.exclude_paths}
                onChange={(exclude_paths) => setConfig({ ...config, exclude_paths })}
              />
              <div>
                <button type="button" className="btn btn-primary" onClick={() => void saveConfig()}>
                  保存设置
                </button>
              </div>
            </section>
          )}
        </div>
      )}

      {confirmOpen && (
        <div className="disk-modal-backdrop" onClick={() => setConfirmOpen(false)}>
          <div
            className="card disk-modal"
            role="dialog"
            aria-modal="true"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="dialog-header">
              <h2 className="dialog-title">
                {cleanMode === "permanent" ? "确认执行高速永久清理" : "确认移入系统回收站"}
              </h2>
              <button
                type="button"
                className="btn btn-sm btn-icon"
                aria-label="关闭"
                onClick={() => setConfirmOpen(false)}
              >
                <X size={15} />
              </button>
            </div>
            <div className="dialog-body">
              <p>
                共选中 <strong>{selectedList.length}</strong> 项，预计释放{" "}
                <strong>{formatBytes(selectedTotal)}</strong>
              </p>
              {cleanMode === "permanent" ? (
                <div className="callout callout-danger">
                  <AlertTriangle size={15} /> 当前为<strong>高速永久删除</strong>
                  模式：文件不会进入回收站且不可恢复。执行前后端仍会再次拦截运行中进程与系统保护黑名单。
                </div>
              ) : (
                <div className="callout callout-info">
                  当前为<strong>移入回收站</strong>
                  模式：海量小文件目录（如 target / Temp）速度会慢于永久删除，且需清空回收站才会真正释放磁盘空间。
                </div>
              )}
              <div>请核对以下待清理精确路径：</div>
              <div className="disk-confirm-list">
                {selectedList.map((item) => (
                  <div key={item.id} className="disk-confirm-row">
                    <div className="disk-confirm-top">
                      <span>{item.title}</span>
                      <span>{formatBytes(item.size_bytes)}</span>
                    </div>
                    <div className="disk-item-path" title={item.path}>
                      {item.path}
                    </div>
                  </div>
                ))}
              </div>
            </div>
            <div className="dialog-footer">
              <button type="button" className="btn" onClick={() => setConfirmOpen(false)}>
                取消返回
              </button>
              <button
                type="button"
                className={`btn ${cleanMode === "permanent" ? "btn-danger" : "btn-primary"}`}
                onClick={() => void executeClean()}
              >
                {cleanMode === "permanent" ? "确认永久清理" : "确认移入回收站"}
              </button>
            </div>
          </div>
        </div>
      )}

      {progressOpen && (
        <div className="disk-modal-backdrop">
          <div className="card disk-modal" role="dialog" aria-modal="true">
            <div className="dialog-header">
              <h2 className="dialog-title">{cleaning ? "正在清理…" : "清理完成"}</h2>
              {!cleaning && (
                <button
                  type="button"
                  className="btn btn-sm btn-icon"
                  aria-label="关闭"
                  onClick={() => setProgressOpen(false)}
                >
                  <X size={15} />
                </button>
              )}
            </div>
            <div className="dialog-body">
              {cleaning && (
                <>
                  <div className="disk-progress">
                    <div className="disk-progress-bar" style={{ width: `${cleanPct}%` }} />
                  </div>
                  <p className="disk-muted">
                    {cleanProgress
                      ? `第 ${cleanProgress.current_index} / ${cleanProgress.total_count} 项：${cleanProgress.current_title}，已释放 ${formatBytes(cleanProgress.reclaimed_so_far_bytes)}`
                      : "正在准备…"}
                  </p>
                  {cleanProgress && (
                    <p className="disk-item-path" title={cleanProgress.current_path}>
                      {cleanProgress.current_path}
                    </p>
                  )}
                </>
              )}
              {cleanError && <div className="callout callout-danger">清理失败：{cleanError}</div>}
              {cleanSummary && (
                <>
                  <p>
                    {cleanSummary.net_freed_bytes > 0 ? "实际净释放" : "预计释放（逻辑大小）"}{" "}
                    <strong>
                      {formatBytes(cleanSummary.net_freed_bytes || cleanSummary.estimated_freed_bytes)}
                    </strong>
                    ，C 盘可用 {formatBytes(cleanSummary.c_drive_free_before)} →{" "}
                    {formatBytes(cleanSummary.c_drive_free_after)}
                    {cleanSummary.total_skipped_files > 0
                      ? `，跳过占用文件 ${cleanSummary.total_skipped_files} 个`
                      : ""}
                  </p>
                  <div className="disk-confirm-list">
                    {cleanSummary.items.map((it) => (
                      <div key={it.id} className="disk-confirm-row">
                        <div className="disk-confirm-top">
                          <span>{it.title}</span>
                          <span>{formatBytes(it.freed_bytes)}</span>
                        </div>
                        <div className="disk-muted">{it.message}</div>
                      </div>
                    ))}
                  </div>
                </>
              )}
            </div>
            <div className="dialog-footer">
              <span className="disk-muted">
                {cleaning ? "清理在后台继续，关闭此窗不中断" : ""}
              </span>
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => setProgressOpen(false)}
              >
                {cleaning ? "后台继续" : "知道了"}
              </button>
            </div>
          </div>
        </div>
      )}

      {menuState && (
        <ContextMenu
          header={menuState.kind === "scanItem" ? menuState.item.title : menuState.title}
          x={menuState.x}
          y={menuState.y}
          items={diskMenuItems}
          onClose={() => setMenuState(null)}
        />
      )}
    </div>
  );
}

function PathListEditor({
  label,
  values,
  onChange,
}: {
  label: string;
  values: string[];
  onChange: (values: string[]) => void;
}) {
  // 编辑期间用本地草稿原文（含空行/行首尾空格），失焦时才解析成路径数组；
  // 若即时 trim+filter，回车产生的空行会被立刻吃掉，无法换行输下一条。
  const [text, setText] = useState(() => values.join("\n"));
  const focusedRef = useRef(false);

  // 外部值变化（如重新读取设置）且不在编辑中时，同步草稿
  useEffect(() => {
    if (!focusedRef.current) setText(values.join("\n"));
  }, [values]);

  const commit = () => {
    focusedRef.current = false;
    const parsed = text
      .split("\n")
      .map((s) => s.trim())
      .filter(Boolean);
    setText(parsed.join("\n"));
    onChange(parsed);
  };

  return (
    <label className="disk-field">
      {label}
      <textarea
        rows={3}
        value={text}
        placeholder={"C:\\workspace"}
        onFocus={() => {
          focusedRef.current = true;
        }}
        onChange={(e) => setText(e.target.value)}
        onBlur={commit}
      />
    </label>
  );
}
