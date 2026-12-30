import { Component, Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import {
  ArrowUpCircle,
  Flame,
  FolderX,
  History,
  LayoutList,
  Layers,
  Loader2,
  Moon,
  MousePointerClick,
  Package,
  RefreshCw,
  Search,
  Shield,
  ShieldCheck,
  Sun,
  Trash2,
} from "lucide-react";
import { api } from "./api";
import { AppDetailPanel } from "./components/AppDetailPanel";
import { AppTable } from "./components/AppTable";
import type { BatchQueueResult } from "./components/BatchQueueView";
import { TitleBar } from "./components/TitleBar";

// 非首屏视图懒加载拆 chunk：垃圾清理/向导等大组件不进首包，
// 首次切 tab 时才加载（已访问 tab 保持挂载的策略不变）。
const BatchQueueView = lazy(() =>
  import("./components/BatchQueueView").then((m) => ({ default: m.BatchQueueView })),
);
const DiskCleanerView = lazy(() =>
  import("./components/DiskCleanerView").then((m) => ({ default: m.DiskCleanerView })),
);
const ForceShredderView = lazy(() =>
  import("./components/ForceShredderView").then((m) => ({ default: m.ForceShredderView })),
);
const UninstallWizardDialog = lazy(() =>
  import("./components/UninstallWizardDialog").then((m) => ({
    default: m.UninstallWizardDialog,
  })),
);
const VaultHistoryView = lazy(() =>
  import("./components/VaultHistoryView").then((m) => ({ default: m.VaultHistoryView })),
);
const ContextMenuView = lazy(() =>
  import("./components/ContextMenuView").then((m) => ({ default: m.ContextMenuView })),
);
const ProjectCleanerView = lazy(() =>
  import("./components/ProjectCleanerView").then((m) => ({ default: m.ProjectCleanerView })),
);
const UpdateModal = lazy(() =>
  import("./components/UpdateModal").then((m) => ({ default: m.UpdateModal })),
);
import type {
  AppCategory,
  AppVersionInfo,
  InstalledApp,
  PrivilegeStatus,
  UninstallMode,
  UpdateCheckResult,
} from "./types";
import { categoryLabel, categoryOrder, formatBytes } from "./utils";

class PaneErrorBoundary extends Component<
  { children: ReactNode },
  { failed: boolean }
> {
  state = { failed: false };
  static getDerivedStateFromError() {
    return { failed: true };
  }
  render() {
    if (this.state.failed) {
      return (
        <div className="empty-state">
          <div>该页面加载失败，可能是程序文件不完整。</div>
          <button
            type="button"
            className="btn"
            onClick={() => this.setState({ failed: false })}
          >
            重试
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}

type NavTab = "apps" | "shredder" | "batch" | "vault" | "disk" | "projects" | "contextMenu";
type SourceFilter = "all" | "win32" | "store";
type CategoryFilter = "all" | AppCategory;

export default function App() {
  const [tab, setTab] = useState<NavTab>("apps");
  // 已访问过的 tab 保持挂载、仅隐藏（见下方 .tab-pane），切 tab 不丢
  // 扫描报告/勾选/排序/滚动等视图状态；未访问过的不提前挂载，
  // 避免启动时就触发隔离区加载、清理事件监听等副作用。
  const [visitedTabs, setVisitedTabs] = useState<ReadonlySet<NavTab>>(
    () => new Set<NavTab>(["apps"]),
  );
  const switchTab = useCallback((next: NavTab) => {
    setVisitedTabs((prev) => (prev.has(next) ? prev : new Set(prev).add(next)));
    setTab(next);
  }, []);
  const [theme, setTheme] = useState<"dark" | "light">(() => {
    try {
      return window.localStorage.getItem("apps-assistant-theme") === "light"
        ? "light"
        : "dark";
    } catch {
      return "dark";
    }
  });

  const [privilege, setPrivilege] = useState<PrivilegeStatus>({
    isElevated: false,
    username: "",
    vaultRootDir: "",
    vaultTotalBytes: 0,
  });

  const [apps, setApps] = useState<InstalledApp[]>([]);
  const [loadingApps, setLoadingApps] = useState(true);
  // 输入框即时回显 searchInput，过滤用的 searchQuery debounce 200ms，
  // 避免每敲一个字就全表过滤+重渲染
  const [searchInput, setSearchInput] = useState("");
  const [searchQuery, setSearchQuery] = useState("");
  useEffect(() => {
    const timer = window.setTimeout(() => setSearchQuery(searchInput), 200);
    return () => window.clearTimeout(timer);
  }, [searchInput]);
  const [sourceFilter, setSourceFilter] = useState<SourceFilter>("all");
  const [categoryFilter, setCategoryFilter] = useState<CategoryFilter>("all");
  const [groupByCategory, setGroupByCategory] = useState(false);
  const [includeSystem, setIncludeSystem] = useState(false);

  const [selectedApp, setSelectedApp] = useState<InstalledApp | null>(null);
  const [checkedIds, setCheckedIds] = useState<Set<string>>(new Set());

  // 批量卸载运行状态上提到 App：切 tab 组件卸载不丢进度、不能重复执行
  const [batchMode, setBatchMode] = useState<UninstallMode>("quiet");
  const [batchRunning, setBatchRunning] = useState(false);
  const [batchCancelling, setBatchCancelling] = useState(false);
  const [batchCurrentId, setBatchCurrentId] = useState<string | null>(null);
  const [batchResults, setBatchResults] = useState<Record<string, BatchQueueResult>>({});
  const batchCancelRef = useRef(false);

  const [wizardOpen, setWizardOpen] = useState(false);
  const [wizardApp, setWizardApp] = useState<InstalledApp | null>(null);
  const [wizardMode, setWizardMode] = useState<UninstallMode>("normal");
  const [wizardScanOnly, setWizardScanOnly] = useState(false);

  const [toast, setToast] = useState<string | null>(null);
  const [launchShredPath, setLaunchShredPath] = useState<string | null>(null);
  const [versionInfo, setVersionInfo] = useState<AppVersionInfo>({
    version: "",
    isDebug: false,
    dirWritable: true,
    latestFeedUrl: "https://github.com/qianxiaer/apps-assistant/releases/latest/download/latest.json",
  });
  const [updateModalOpen, setUpdateModalOpen] = useState(false);
  const [updateResult, setUpdateResult] = useState<UpdateCheckResult | null>(null);
  const [checkingUpdateBg, setCheckingUpdateBg] = useState(false);

  const showToast = useCallback((msg: string) => {
    setToast(msg);
    window.setTimeout(() => {
      setToast((cur) => (cur === msg ? null : cur));
    }, 3200);
  }, []);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    try {
      window.localStorage.setItem("apps-assistant-theme", theme);
    } catch {
      // 存储不可用时仅本次会话生效
    }
  }, [theme]);

  const refreshPrivilege = useCallback(async () => {
    try {
      const st = await api.getPrivilegeStatus();
      setPrivilege(st);
    } catch {
      // ignore in browser preview
    }
  }, []);

  // 序号 token 防竞态：快速切换「显示系统组件」/连点刷新时，
  // 只有最后一次扫描的结果能落 state，旧请求晚回来直接丢弃
  const loadAppsSeqRef = useRef(0);
  const loadApps = useCallback(async () => {
    const seq = ++loadAppsSeqRef.current;
    setLoadingApps(true);
    try {
      const list = await api.scanInstalledApps(true, includeSystem);
      if (seq !== loadAppsSeqRef.current) return;
      setApps(list);
      setSelectedApp((prev) => (prev ? list.find((x) => x.id === prev.id) ?? null : null));
      // 列表变化后剔除已不存在的勾选 id，避免队列计数出现幽灵数
      // （如卸载后刷新、关掉「显示系统组件」后系统项消失）
      setCheckedIds((prev) => {
        if (prev.size === 0) return prev;
        const validIds = new Set(list.map((x) => x.id));
        const next = new Set([...prev].filter((id) => validIds.has(id)));
        return next.size === prev.size ? prev : next;
      });
    } catch (e) {
      if (seq !== loadAppsSeqRef.current) return;
      showToast(`扫描已安装软件失败：${String(e)}`);
    } finally {
      if (seq === loadAppsSeqRef.current) setLoadingApps(false);
    }
  }, [includeSystem, showToast]);

  useEffect(() => {
    void refreshPrivilege();
    void loadApps();
  }, [refreshPrivilege, loadApps]);

  // 监听单实例唤醒事件（已有窗口运行时通过系统右键再次触发 --shred）
  useEffect(() => {
    let unlisten: (() => void) | undefined;
    let disposed = false;
    void api
      .onAppLaunchShred((targetPath) => {
        if (!targetPath) return;
        setLaunchShredPath(targetPath);
        switchTab("shredder");
        showToast("已从系统右键加载目标，正在分析…");
      })
      .then((fn) => {
        if (disposed) fn();
        else unlisten = fn;
      })
      .catch(() => {
        // ignore in browser preview
      });
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, [switchTab, showToast]);

  // 检测是否由系统右键菜单 `--shred <path>` 拉起，直达「强制删除」页并自动分析
  useEffect(() => {
    let active = true;
    void api
      .consumeLaunchShredTarget()
      .then((targetPath) => {
        if (!active || !targetPath) return;
        setLaunchShredPath(targetPath);
        switchTab("shredder");
        showToast("已从系统右键加载目标，正在分析…");
      })
      .catch(() => {
        // ignore in browser preview
      });
    return () => {
      active = false;
    };
  }, [switchTab, showToast]);

  // 启动时读取版本信息，延迟 3 秒静默检查一次更新（失败不打扰用户）
  useEffect(() => {
    let active = true;
    void api
      .getAppVersion()
      .then((info) => {
        if (active) setVersionInfo(info);
      })
      .catch(() => {
        // ignore in browser preview
      });

    const timer = window.setTimeout(() => {
      if (!active) return;
      setCheckingUpdateBg(true);
      void api
        .checkForUpdates()
        .then((res) => {
          if (!active) return;
          setUpdateResult(res);
          if (res.hasUpdate) {
            showToast(`发现新版本 ${res.latestTag}，点击左下角或标题栏可一键更新`);
          }
        })
        .catch(() => {
          // 启动静默检查失败时不弹出打扰提示
        })
        .finally(() => {
          if (active) setCheckingUpdateBg(false);
        });
    }, 3000);

    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [showToast]);

  const baseFilteredApps = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return apps.filter((a) => {
      if (sourceFilter !== "all" && a.source !== sourceFilter) return false;
      if (!q) return true;
      return (
        a.name.toLowerCase().includes(q) ||
        a.publisher.toLowerCase().includes(q) ||
        a.installLocation.toLowerCase().includes(q) ||
        a.summary.toLowerCase().includes(q) ||
        categoryLabel[a.category].toLowerCase().includes(q)
      );
    });
  }, [apps, searchQuery, sourceFilter]);

  const categoryCounts = useMemo(() => {
    const counts: Record<AppCategory, number> = {
      system: 0,
      dev: 0,
      browser: 0,
      communication: 0,
      office: 0,
      media: 0,
      network: 0,
      other: 0,
    };
    for (const a of baseFilteredApps) {
      counts[a.category] += 1;
    }
    return counts;
  }, [baseFilteredApps]);

  const filteredApps = useMemo(() => {
    if (categoryFilter === "all") return baseFilteredApps;
    return baseFilteredApps.filter((a) => a.category === categoryFilter);
  }, [baseFilteredApps, categoryFilter]);

  const totalSize = useMemo(
    () => filteredApps.reduce((acc, a) => acc + a.estimatedSizeBytes, 0),
    [filteredApps],
  );

  const queuedApps = useMemo(
    () => apps.filter((a) => checkedIds.has(a.id)),
    [apps, checkedIds],
  );

  const runBatchQueue = useCallback(async () => {
    if (batchRunning || queuedApps.length === 0) return;
    batchCancelRef.current = false;
    setBatchCancelling(false);
    setBatchResults({});
    setBatchRunning(true);
    let cancelled = false;
    for (const app of queuedApps) {
      if (batchCancelRef.current) {
        cancelled = true;
        break;
      }
      setBatchCurrentId(app.id);
      try {
        const res = await api.runUninstall(app, batchMode);
        setBatchResults((prev) => ({
          ...prev,
          [app.id]: { appId: app.id, success: res.success, message: res.message },
        }));
      } catch (e) {
        setBatchResults((prev) => ({
          ...prev,
          [app.id]: { appId: app.id, success: false, message: String(e) },
        }));
      }
    }
    setBatchCurrentId(null);
    setBatchRunning(false);
    setBatchCancelling(false);
    if (cancelled) showToast("批量卸载已取消，剩余队列未执行");
    void loadApps();
  }, [batchRunning, batchMode, queuedApps, loadApps, showToast]);

  const cancelBatchQueue = useCallback(() => {
    batchCancelRef.current = true;
    setBatchCancelling(true);
    // 同时请求后端取消当前正在卸载的那一款
    if (batchCurrentId) {
      void api.cancelUninstall(batchCurrentId).catch(() => undefined);
    }
  }, [batchCurrentId]);

  // 以下回调保持引用稳定，配合 AppTable/AppRow 的 React.memo 生效
  const openWizard = useCallback(
    (app: InstalledApp, mode: UninstallMode, scanOnly = false) => {
      if (batchRunning) {
        showToast("批量卸载运行中，请先完成或取消队列再单独操作");
        return;
      }
      setWizardApp(app);
      setWizardMode(mode);
      setWizardScanOnly(scanOnly);
      setWizardOpen(true);
    },
    [batchRunning, showToast],
  );
  const handleUninstall = useCallback(
    (app: InstalledApp) => openWizard(app, "normal", false),
    [openWizard],
  );
  const handleQuietUninstall = useCallback(
    (app: InstalledApp) => openWizard(app, "quiet", false),
    [openWizard],
  );
  const handleForceDelete = useCallback(
    (app: InstalledApp) => openWizard(app, "force", false),
    [openWizard],
  );
  const handleScanOnly = useCallback(
    (app: InstalledApp) => openWizard(app, "force", true),
    [openWizard],
  );

  const toggleCheck = useCallback((id: string) => {
    if (batchRunning) {
      showToast("批量卸载运行中，队列已锁定");
      return;
    }
    setCheckedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }, [batchRunning, showToast]);

  const toggleAllVisible = useCallback((ids: string[]) => {
    if (batchRunning) {
      showToast("批量卸载运行中，队列已锁定");
      return;
    }
    setCheckedIds((prev) => {
      const allSelected = ids.length > 0 && ids.every((id) => prev.has(id));
      const next = new Set(prev);
      if (allSelected) {
        ids.forEach((id) => next.delete(id));
      } else {
        ids.forEach((id) => next.add(id));
      }
      return next;
    });
  }, [batchRunning, showToast]);

  const updateBusyReason = batchRunning
    ? "批量卸载队列正在运行中，请先完成或取消队列后再执行更新重启。"
    : wizardOpen
      ? "卸载向导正在打开，请先完成或关闭向导后再执行更新重启。"
      : null;
  const updateBadgeVersion = updateResult?.hasUpdate ? updateResult.latestTag : null;

  return (
    <div className="window-frame">
      <TitleBar
        updateBadgeVersion={updateBadgeVersion}
        onOpenUpdate={() => setUpdateModalOpen(true)}
      />
      <div className="app-shell">
      {/* Sidebar */}
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark" aria-hidden="true">
            <ShieldCheck size={19} />
          </div>
          <div>
            <div className="brand-title">软件管家</div>
            <div className="brand-sub">卸载 · 残留 · 右键 · 清理</div>
          </div>
        </div>

        <nav className="nav-list" aria-label="主导航">
          <button
            type="button"
            className={`nav-item ${tab === "apps" ? "active" : ""}`}
            onClick={() => switchTab("apps")}
          >
            <span className="nav-item-left">
              <Package size={16} /> 已安装软件
            </span>
            <span className="nav-badge">{apps.length}</span>
          </button>

          <button
            type="button"
            className={`nav-item ${tab === "shredder" ? "active" : ""}`}
            onClick={() => switchTab("shredder")}
          >
            <span className="nav-item-left">
              <Flame size={16} /> 强制删除
            </span>
          </button>

          <button
            type="button"
            className={`nav-item ${tab === "batch" ? "active" : ""}`}
            onClick={() => switchTab("batch")}
          >
            <span className="nav-item-left">
              <Layers size={16} /> 批量卸载队列
            </span>
            {checkedIds.size > 0 && <span className="nav-badge">{batchRunning ? "运行中" : checkedIds.size}</span>}
          </button>

          <button
            type="button"
            className={`nav-item ${tab === "vault" ? "active" : ""}`}
            onClick={() => switchTab("vault")}
          >
            <span className="nav-item-left">
              <History size={16} /> 隔离区与回滚
            </span>
          </button>

          <button
            type="button"
            className={`nav-item ${tab === "disk" ? "active" : ""}`}
            onClick={() => switchTab("disk")}
          >
            <span className="nav-item-left">
              <Trash2 size={16} /> 垃圾清理
            </span>
          </button>

          <button
            type="button"
            className={`nav-item ${tab === "projects" ? "active" : ""}`}
            onClick={() => switchTab("projects")}
          >
            <span className="nav-item-left">
              <FolderX size={16} /> 项目清理
            </span>
          </button>

          <button
            type="button"
            className={`nav-item ${tab === "contextMenu" ? "active" : ""}`}
            onClick={() => switchTab("contextMenu")}
          >
            <span className="nav-item-left">
              <MousePointerClick size={16} /> 右键菜单
            </span>
          </button>
        </nav>

        <div className="sidebar-footer">
          <div className="privilege-card">
            <div className="privilege-row">
              {privilege.isElevated ? (
                <>
                  <ShieldCheck size={14} color="var(--success)" />
                  <span style={{ color: "var(--success)" }}>管理员模式</span>
                </>
              ) : (
                <>
                  <Shield size={14} color="var(--warning)" />
                  <span style={{ color: "var(--warning)" }}>普通用户权限</span>
                </>
              )}
            </div>
            <div className="privilege-hint">
              {privilege.isElevated
                ? "已拥有完整注册表、计划任务与锁定解锁权限。"
                : "清理 HKLM 注册表或系统目录时建议切换管理员权限。"}
            </div>
            {!privilege.isElevated && (
              <button
                type="button"
                className="btn btn-sm"
                onClick={() =>
                  api.relaunchAsAdmin().catch((e) => showToast(String(e)))
                }
              >
                以管理员重启
              </button>
            )}
          </div>
          <button
            type="button"
            className={`btn btn-sm update-sidebar-btn ${updateBadgeVersion ? "has-update" : ""}`}
            onClick={() => setUpdateModalOpen(true)}
          >
            {checkingUpdateBg ? (
              <Loader2 size={13} className="spin" />
            ) : (
              <ArrowUpCircle size={13} />
            )}
            <span className="update-sidebar-text">
              {updateBadgeVersion
                ? `发现 ${updateBadgeVersion}`
                : versionInfo.version
                  ? `检查更新 (v${versionInfo.version})`
                  : "检查更新"}
            </span>
            {updateBadgeVersion && <span className="update-dot" aria-hidden="true" />}
          </button>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
          >
            {theme === "dark" ? <Sun size={13} /> : <Moon size={13} />}
            {theme === "dark" ? "切换浅色外观" : "切换深色外观"}
          </button>
        </div>
      </aside>

      {/* Main Content */}
      <main className="main-area">
        {/* 已访问 tab 保持挂载仅隐藏，保留各视图状态与滚动位置 */}
        {visitedTabs.has("apps") && (
          <div className="tab-pane" hidden={tab !== "apps"}>
            <header className="topbar">
              <div className="search-box">
                <Search size={14} className="search-icon" aria-hidden="true" />
                <input
                  type="search"
                  className="search-input"
                  placeholder="搜索软件名、用途说明、分类或路径…"
                  value={searchInput}
                  onChange={(e) => setSearchInput(e.target.value)}
                />
              </div>

              <div className="filter-pills" role="group" aria-label="来源筛选">
                {(
                  [
                    ["all", "全部"],
                    ["win32", "Win32"],
                    ["store", "Store"],
                  ] as [SourceFilter, string][]
                ).map(([key, label]) => (
                  <button
                    key={key}
                    type="button"
                    className={`pill-btn ${sourceFilter === key ? "active" : ""}`}
                    onClick={() => setSourceFilter(key)}
                  >
                    {label}
                  </button>
                ))}
              </div>

              <label className="toggle-label">
                <input
                  type="checkbox"
                  checked={includeSystem}
                  onChange={(e) => setIncludeSystem(e.target.checked)}
                />
                显示系统组件
              </label>

              <div className="topbar-actions">
                <button
                  type="button"
                  className={`btn ${groupByCategory ? "btn-toggle-active" : ""}`}
                  aria-pressed={groupByCategory}
                  onClick={() => setGroupByCategory((v) => !v)}
                >
                  <LayoutList size={13} />
                  {groupByCategory ? "已按分类分组" : "按分类分组"}
                </button>
                {checkedIds.size > 0 && (
                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={() => switchTab("batch")}
                  >
                    <Layers size={13} /> 批量队列 ({checkedIds.size})
                  </button>
                )}
                <button
                  type="button"
                  className="btn"
                  disabled={loadingApps}
                  onClick={() => void loadApps()}
                >
                  <RefreshCw size={13} className={loadingApps ? "spin" : undefined} />
                  刷新
                </button>
              </div>
            </header>

            <div className="category-bar" role="group" aria-label="用途分类筛选">
              <button
                type="button"
                className={`cat-chip ${categoryFilter === "all" ? "active" : ""}`}
                onClick={() => setCategoryFilter("all")}
              >
                全部分类 <span className="cat-count">{baseFilteredApps.length}</span>
              </button>
              {categoryOrder.map((cat) => (
                <button
                  key={cat}
                  type="button"
                  className={`cat-chip ${categoryFilter === cat ? "active" : ""}`}
                  onClick={() => setCategoryFilter(cat)}
                >
                  {categoryLabel[cat]} <span className="cat-count">{categoryCounts[cat]}</span>
                </button>
              ))}
            </div>

            <div className={`workspace-split ${selectedApp ? "" : "no-detail"}`}>
              <section className="table-pane" aria-label="软件列表区域">
                <div className="stats-strip">
                  <div className="stats-group">
                    <span>
                      显示 <strong>{filteredApps.length}</strong> / {apps.length} 款软件
                    </span>
                    <span>预计占用（逻辑大小）：{formatBytes(totalSize)}</span>
                  </div>
                  <span>隔离区：{formatBytes(privilege.vaultTotalBytes)}</span>
                </div>

                {loadingApps && apps.length === 0 ? (
                  <div className="empty-state">
                    <Loader2 size={32} className="spin" style={{ color: "var(--accent)" }} />
                    <div>正在扫描已安装软件，请稍候…</div>
                  </div>
                ) : filteredApps.length === 0 ? (
                  <div className="empty-state">
                    <Package size={36} />
                    <div>没有匹配的软件，换个关键词或清除筛选试试</div>
                  </div>
                ) : (
                  <AppTable
                    apps={filteredApps}
                    selectedAppId={selectedApp?.id ?? null}
                    checkedIds={checkedIds}
                    groupByCategory={groupByCategory}
                    batchRunning={batchRunning}
                    onSelectApp={setSelectedApp}
                    onToggleCheck={toggleCheck}
                    onToggleAllVisible={toggleAllVisible}
                    onUninstall={handleUninstall}
                    onQuietUninstall={handleQuietUninstall}
                    onForceDelete={handleForceDelete}
                    onScanOnly={handleScanOnly}
                    onToast={showToast}
                  />
                )}
              </section>

              {selectedApp && (
                <AppDetailPanel
                  app={selectedApp}
                  onClose={() => setSelectedApp(null)}
                  onUninstall={(app) => openWizard(app, "normal", false)}
                  onForceDelete={(app) => openWizard(app, "force", false)}
                  onScanOnly={(app) => openWizard(app, "force", true)}
                  onToast={showToast}
                />
              )}
            </div>
          </div>
        )}

        {visitedTabs.has("shredder") && (
          <div className="tab-pane" hidden={tab !== "shredder"}>
            <PaneErrorBoundary><Suspense fallback={<div className="empty-state"><Loader2 size={28} className="spin" /></div>}><ForceShredderView
              active={tab === "shredder" && !wizardOpen}
              initialTargetPath={launchShredPath}
              onInitialTargetConsumed={() => setLaunchShredPath(null)}
              onLaunchForceWizard={handleForceDelete}
              onToast={showToast}
            /></Suspense></PaneErrorBoundary>
          </div>
        )}

        {visitedTabs.has("batch") && (
          <div className="tab-pane" hidden={tab !== "batch"}>
          <PaneErrorBoundary><Suspense fallback={<div className="empty-state"><Loader2 size={28} className="spin" /></div>}><BatchQueueView
            queuedApps={queuedApps}
            mode={batchMode}
            running={batchRunning}
            cancelling={batchCancelling}
            currentId={batchCurrentId}
            results={batchResults}
            onModeChange={setBatchMode}
            onRunQueue={() => void runBatchQueue()}
            onCancelQueue={cancelBatchQueue}
            onRemoveFromQueue={toggleCheck}
            onClearQueue={() => {
              setCheckedIds(new Set());
              setBatchResults({});
            }}
            onOpenScanAfter={handleScanOnly}
          /></Suspense></PaneErrorBoundary>
          </div>
        )}

        {visitedTabs.has("disk") && (
          <div className="tab-pane" hidden={tab !== "disk"}>
            <PaneErrorBoundary><Suspense fallback={<div className="empty-state"><Loader2 size={28} className="spin" /></div>}><DiskCleanerView onToast={showToast} /></Suspense></PaneErrorBoundary>
          </div>
        )}

        {visitedTabs.has("projects") && (
          <div className="tab-pane" hidden={tab !== "projects"}>
            <PaneErrorBoundary><Suspense fallback={<div className="empty-state"><Loader2 size={28} className="spin" /></div>}><ProjectCleanerView active={tab === "projects"} onToast={showToast} /></Suspense></PaneErrorBoundary>
          </div>
        )}

        {visitedTabs.has("vault") && (
          <div className="tab-pane" hidden={tab !== "vault"}>
            <PaneErrorBoundary><Suspense fallback={<div className="empty-state"><Loader2 size={28} className="spin" /></div>}><VaultHistoryView
              active={tab === "vault"}
              vaultRootDir={privilege.vaultRootDir}
              vaultTotalBytes={privilege.vaultTotalBytes}
              onRefreshPrivilege={() => void refreshPrivilege()}
              onToast={showToast}
            /></Suspense></PaneErrorBoundary>
          </div>
        )}

        {visitedTabs.has("contextMenu") && (
          <div className="tab-pane" hidden={tab !== "contextMenu"}>
            <PaneErrorBoundary><Suspense fallback={<div className="empty-state"><Loader2 size={28} className="spin" /></div>}><ContextMenuView
              active={tab === "contextMenu"}
              isElevated={privilege.isElevated}
              onRelaunchAsAdmin={() =>
                api.relaunchAsAdmin().catch((e) => showToast(String(e)))
              }
              onToast={showToast}
            /></Suspense></PaneErrorBoundary>
          </div>
        )}
      </main>

      {wizardOpen && (
      <PaneErrorBoundary>
      <Suspense fallback={null}>
      <UninstallWizardDialog
        open={wizardOpen}
        app={wizardApp}
        initialMode={wizardMode}
        scanOnly={wizardScanOnly}
        onClose={() => setWizardOpen(false)}
        onCompleted={(needsRefresh) => {
          void refreshPrivilege();
          if (needsRefresh) void loadApps();
        }}
        onOpenVault={() => switchTab("vault")}
      />
      </Suspense>
      </PaneErrorBoundary>
      )}

      {updateModalOpen && (
        <PaneErrorBoundary>
          <Suspense fallback={null}>
            <UpdateModal
              open={updateModalOpen}
              versionInfo={versionInfo}
              initialResult={updateResult}
              busyReason={updateBusyReason}
              onClose={() => setUpdateModalOpen(false)}
              onResultChange={setUpdateResult}
              onToast={showToast}
            />
          </Suspense>
        </PaneErrorBoundary>
      )}

      {toast && (
        <div className="toast" role="status" aria-live="polite">
          {toast}
        </div>
      )}
      </div>
    </div>
  );
}
