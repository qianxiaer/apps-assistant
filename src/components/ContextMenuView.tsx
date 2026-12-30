import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  ExternalLink,
  FolderOpen,
  History,
  Loader2,
  MousePointerClick,
  RefreshCw,
  RotateCcw,
  Search,
  Shield,
  Sparkles,
  Trash2,
} from "lucide-react";
import { api } from "../api";
import type {
  ContextMenuBackupRecord,
  ContextMenuItem,
  ContextMenuKind,
  ContextMenuScanReport,
  ContextMenuScope,
  RegistryHiveScope,
} from "../types";

interface ContextMenuViewProps {
  active: boolean;
  isElevated: boolean;
  onRelaunchAsAdmin: () => void;
  onToast: (msg: string) => void;
}

type SubTab = "items" | "backups";
type StatusFilter = "all" | "thirdParty" | "broken" | "disabled" | "system";
type ScopeFilter = "all" | ContextMenuScope;

const scopeLabel: Record<ContextMenuScope, string> = {
  file: "文件",
  folder: "文件夹",
  directoryBackground: "文件夹空白处",
  desktopBackground: "桌面空白处",
  drive: "磁盘驱动器",
  shortcut: "快捷方式",
  sendTo: "发送到",
  shellNew: "新建菜单",
};

const scopeOrder: ContextMenuScope[] = [
  "file",
  "folder",
  "directoryBackground",
  "desktopBackground",
  "drive",
  "shortcut",
  "sendTo",
  "shellNew",
];

const kindLabel: Record<ContextMenuKind, string> = {
  shell: "静态命令",
  shellEx: "COM 扩展",
  sendTo: "SendTo",
  shellNew: "ShellNew",
};

const hiveLabel: Record<RegistryHiveScope, string> = {
  hkcu: "当前用户 (HKCU)",
  hklm: "系统级 (HKLM)",
  userDir: "用户目录",
};

export function ContextMenuView({
  active,
  isElevated,
  onRelaunchAsAdmin,
  onToast,
}: ContextMenuViewProps) {
  const [subTab, setSubTab] = useState<SubTab>("items");
  const [report, setReport] = useState<ContextMenuScanReport | null>(null);
  const [loading, setLoading] = useState(false);
  const [backups, setBackups] = useState<ContextMenuBackupRecord[]>([]);
  const [loadingBackups, setLoadingBackups] = useState(false);

  const [searchInput, setSearchInput] = useState("");
  const [searchQuery, setSearchQuery] = useState("");
  useEffect(() => {
    const timer = window.setTimeout(() => setSearchQuery(searchInput), 200);
    return () => window.clearTimeout(timer);
  }, [searchInput]);

  const [statusFilter, setStatusFilter] = useState<StatusFilter>("thirdParty");
  const [scopeFilter, setScopeFilter] = useState<ScopeFilter>("all");

  const [busyIds, setBusyIds] = useState<ReadonlySet<string>>(new Set());
  const [busyWin11, setBusyWin11] = useState(false);
  const [busySelfInt, setBusySelfInt] = useState(false);
  const [busyRestart, setBusyRestart] = useState(false);

  const [needsRestartNotice, setNeedsRestartNotice] = useState(false);
  const [restartConfirmOpen, setRestartConfirmOpen] = useState(false);
  const [deleteConfirmId, setDeleteConfirmId] = useState<string | null>(null);
  const [cleanBrokenConfirmOpen, setCleanBrokenConfirmOpen] = useState(false);
  const [purgeConfirmId, setPurgeConfirmId] = useState<string | null>(null);

  const scanSeqRef = useRef(0);
  const loadScan = useCallback(async () => {
    const seq = ++scanSeqRef.current;
    setLoading(true);
    try {
      const res = await api.ctxmenuScan();
      if (seq !== scanSeqRef.current) return;
      setReport(res);
    } catch (e) {
      if (seq === scanSeqRef.current) onToast(`扫描右键菜单失败：${String(e)}`);
    } finally {
      if (seq === scanSeqRef.current) setLoading(false);
    }
  }, [onToast]);

  const loadBackups = useCallback(async () => {
    setLoadingBackups(true);
    try {
      const list = await api.ctxmenuGetBackups();
      setBackups(list);
    } catch (e) {
      onToast(`读取右键备份失败：${String(e)}`);
    } finally {
      setLoadingBackups(false);
    }
  }, [onToast]);

  useEffect(() => {
    if (!active) return;
    if (!report) void loadScan();
  }, [active, report, loadScan]);

  useEffect(() => {
    if (active && subTab === "backups") {
      void loadBackups();
    }
  }, [active, subTab, loadBackups]);

  const items = report?.items ?? [];

  const statusFilteredItems = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return items.filter((item) => {
      if (statusFilter === "thirdParty" && item.isSystem) return false;
      if (statusFilter === "broken" && !item.isBroken) return false;
      if (statusFilter === "disabled" && item.enabled) return false;
      if (statusFilter === "system" && !item.isSystem) return false;
      if (!q) return true;
      return (
        item.name.toLowerCase().includes(q) ||
        item.rawKeyName.toLowerCase().includes(q) ||
        item.publisher.toLowerCase().includes(q) ||
        item.filePath.toLowerCase().includes(q) ||
        item.command.toLowerCase().includes(q) ||
        item.registryPath.toLowerCase().includes(q) ||
        (item.clsid ?? "").toLowerCase().includes(q)
      );
    });
  }, [items, statusFilter, searchQuery]);

  const scopeCounts = useMemo(() => {
    const counts: Record<ContextMenuScope, number> = {
      file: 0,
      folder: 0,
      directoryBackground: 0,
      desktopBackground: 0,
      drive: 0,
      shortcut: 0,
      sendTo: 0,
      shellNew: 0,
    };
    for (const it of statusFilteredItems) {
      counts[it.scope] += 1;
    }
    return counts;
  }, [statusFilteredItems]);

  const filteredItems = useMemo(() => {
    if (scopeFilter === "all") return statusFilteredItems;
    return statusFilteredItems.filter((it) => it.scope === scopeFilter);
  }, [statusFilteredItems, scopeFilter]);

  const brokenDeletableItems = useMemo(
    () => items.filter((it) => it.isBroken && !it.deleteProtected),
    [items],
  );

  const handleToggleItem = async (item: ContextMenuItem, nextEnabled: boolean) => {
    if (busyIds.has(item.id)) return;
    setBusyIds((prev) => new Set(prev).add(item.id));
    try {
      const res = await api.ctxmenuSetEnabled(item.id, nextEnabled);
      setReport((prev) => {
        if (!prev) return prev;
        const affected = new Set(res.affectedIds);
        return {
          ...prev,
          items: prev.items.map((x) =>
            affected.has(x.id)
              ? {
                  ...x,
                  enabled: res.enabled,
                  disabledBy: res.enabled
                    ? null
                    : x.kind === "shell"
                      ? "legacyDisable"
                      : x.kind === "shellEx"
                        ? "blocked"
                        : x.kind === "sendTo"
                          ? "hiddenAttr"
                          : "shellNewRenamed",
                }
              : x,
          ),
        };
      });
      if (res.needsRestartExplorer) setNeedsRestartNotice(true);
      onToast(res.message);
    } catch (e) {
      onToast(String(e));
    } finally {
      setBusyIds((prev) => {
        const next = new Set(prev);
        next.delete(item.id);
        return next;
      });
    }
  };

  const handleDeleteItems = async (targetIds: string[]) => {
    if (targetIds.length === 0) return;
    setDeleteConfirmId(null);
    setCleanBrokenConfirmOpen(false);
    setBusyIds((prev) => {
      const next = new Set(prev);
      targetIds.forEach((id) => next.add(id));
      return next;
    });
    try {
      const res = await api.ctxmenuDeleteItems(targetIds);
      const deletedSet = new Set(
        res.outcomes.filter((o) => o.success).map((o) => o.itemId),
      );
      if (deletedSet.size > 0) {
        setReport((prev) =>
          prev
            ? { ...prev, items: prev.items.filter((it) => !deletedSet.has(it.id)) }
            : prev,
        );
      }
      if (res.failed === 0) {
        onToast(`已备份并删除 ${res.succeeded} 项，可随时在「备份与回滚」还原`);
      } else {
        const firstErr = res.outcomes.find((o) => !o.success)?.error ?? "部分项目删除失败";
        onToast(`删除完成：成功 ${res.succeeded}，失败 ${res.failed}（${firstErr}）`);
      }
    } catch (e) {
      onToast(`删除失败：${String(e)}`);
    } finally {
      setBusyIds((prev) => {
        const next = new Set(prev);
        targetIds.forEach((id) => next.delete(id));
        return next;
      });
    }
  };

  const handleToggleSelfIntegration = async (enabled: boolean) => {
    if (busySelfInt) return;
    setBusySelfInt(true);
    try {
      const status = await api.ctxmenuSetSelfIntegration(enabled);
      setReport((prev) => (prev ? { ...prev, selfIntegration: status } : prev));
      onToast(
        enabled
          ? "已添加「使用软件管家强删/分析」到文件与文件夹右键菜单"
          : "已移除系统右键集成菜单",
      );
      void loadScan();
    } catch (e) {
      onToast(String(e));
    } finally {
      setBusySelfInt(false);
    }
  };

  const handleToggleWin11Style = async (classic: boolean) => {
    if (busyWin11) return;
    setBusyWin11(true);
    try {
      const style = await api.ctxmenuSetWin11Classic(classic);
      setReport((prev) => (prev ? { ...prev, win11Style: style } : prev));
      setNeedsRestartNotice(true);
      onToast(
        classic
          ? "已切换为 Win11 经典完整右键菜单（重启资源管理器后生效）"
          : "已恢复 Win11 默认现代右键菜单（重启资源管理器后生效）",
      );
    } catch (e) {
      onToast(String(e));
    } finally {
      setBusyWin11(false);
    }
  };

  const handleRestartExplorer = async () => {
    if (busyRestart) return;
    setRestartConfirmOpen(false);
    setBusyRestart(true);
    try {
      await api.ctxmenuRestartExplorer();
      setNeedsRestartNotice(false);
      onToast("资源管理器已重启");
    } catch (e) {
      onToast(String(e));
    } finally {
      setBusyRestart(false);
    }
  };

  const handleRestoreBackup = async (backupId: string) => {
    if (busyIds.has(backupId)) return;
    setBusyIds((prev) => new Set(prev).add(backupId));
    try {
      const res = await api.ctxmenuRestoreBackup(backupId);
      onToast(res.message);
      await loadBackups();
      void loadScan();
    } catch (e) {
      onToast(String(e));
    } finally {
      setBusyIds((prev) => {
        const next = new Set(prev);
        next.delete(backupId);
        return next;
      });
    }
  };

  const handlePurgeBackup = async (backupId: string) => {
    if (busyIds.has(backupId)) return;
    setPurgeConfirmId(null);
    setBusyIds((prev) => new Set(prev).add(backupId));
    try {
      await api.ctxmenuPurgeBackup(backupId);
      onToast("已清理该条右键备份");
      await loadBackups();
    } catch (e) {
      onToast(String(e));
    } finally {
      setBusyIds((prev) => {
        const next = new Set(prev);
        next.delete(backupId);
        return next;
      });
    }
  };

  const brokenCount = items.filter((i) => i.isBroken).length;
  const thirdPartyCount = items.filter((i) => !i.isSystem).length;
  const disabledCount = items.filter((i) => !i.enabled).length;

  return (
    <div className="page-scroll">
      <div className="page-header">
        <div>
          <h1 className="page-title">系统右键菜单管理</h1>
          <p className="page-desc">
            管理文件、文件夹、桌面、发送到与新建菜单项，支持无损禁用、备份后安全删除、Win11 经典菜单切换与自身右键集成。
          </p>
        </div>

        <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
          <div className="filter-pills" role="tablist" aria-label="右键模块视图">
            <button
              type="button"
              role="tab"
              aria-selected={subTab === "items"}
              className={`pill-btn ${subTab === "items" ? "active" : ""}`}
              onClick={() => setSubTab("items")}
            >
              <MousePointerClick size={12} /> 菜单项 ({items.length})
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={subTab === "backups"}
              className={`pill-btn ${subTab === "backups" ? "active" : ""}`}
              onClick={() => setSubTab("backups")}
            >
              <History size={12} /> 备份与回滚
            </button>
          </div>

          {subTab === "items" && brokenDeletableItems.length > 0 && (
            <button
              type="button"
              className="btn btn-ghost-danger"
              onClick={() => setCleanBrokenConfirmOpen((v) => !v)}
            >
              <Sparkles size={13} /> 一键清理失效项 ({brokenDeletableItems.length})
            </button>
          )}

          <button
            type="button"
            className="btn"
            disabled={busyRestart}
            onClick={() => setRestartConfirmOpen((v) => !v)}
          >
            {busyRestart ? <Loader2 size={13} className="spin" /> : <RefreshCw size={13} />}
            重启资源管理器
          </button>

          <button
            type="button"
            className="btn btn-primary"
            disabled={loading}
            onClick={() => void loadScan()}
          >
            {loading ? <Loader2 size={13} className="spin" /> : <RefreshCw size={13} />}
            重新扫描
          </button>
        </div>
      </div>

      {/* 重启资源管理器二次确认条 */}
      {(restartConfirmOpen || needsRestartNotice) && (
        <div className="callout callout-warn" style={{ justifyContent: "space-between", flexWrap: "wrap" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <AlertTriangle size={15} style={{ flexShrink: 0 }} />
            <span>
              {restartConfirmOpen
                ? "确认立即重启资源管理器（explorer.exe）？已打开的文件窗口将短暂关闭，桌面和任务栏会闪烁刷新。"
                : "已修改 COM 扩展或 Win11 菜单样式，重启资源管理器后立即生效。"}
            </span>
          </div>
          <div style={{ display: "flex", gap: 8 }}>
            {restartConfirmOpen ? (
              <>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => setRestartConfirmOpen(false)}
                >
                  取消
                </button>
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  disabled={busyRestart}
                  onClick={() => void handleRestartExplorer()}
                >
                  确认重启 Explorer
                </button>
              </>
            ) : (
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setRestartConfirmOpen(true)}
              >
                立即重启生效
              </button>
            )}
          </div>
        </div>
      )}

      {!isElevated && (
        <div className="callout" style={{ justifyContent: "space-between", flexWrap: "wrap", background: "var(--bg-surface)", border: "1px solid var(--border)" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8, color: "var(--text-secondary)" }}>
            <Shield size={15} style={{ color: "var(--warning)", flexShrink: 0 }} />
            <span>
              当前为普通用户权限：可自由管理 <strong>HKCU（当前用户）</strong>、SendTo 与自身集成；修改/删除 <strong>HKLM（系统级）</strong> 项需要管理员权限。
            </span>
          </div>
          <button type="button" className="btn btn-sm" onClick={onRelaunchAsAdmin}>
            以管理员重启
          </button>
        </div>
      )}

      {subTab === "items" ? (
        <>
          {/* 快捷配置卡片：自身右键集成（扩展 B） + Win11 样式切换 */}
          <div className="cm-quick-grid">
            <div className="card cm-quick-card">
              <div className="cm-quick-head">
                <div>
                  <div className="cm-quick-title">文件/文件夹右键集成强删</div>
                  <div className="cm-quick-desc">
                    在系统右键添加「使用软件管家强删/分析」，点击直接分析并清除顽固软件或残留目录（写入 HKCU，免提权）。
                  </div>
                </div>
                <label className="cm-switch-wrap" title="启用或关闭系统右键集成">
                  <input
                    type="checkbox"
                    role="switch"
                    className="cm-switch"
                    disabled={busySelfInt || !report}
                    checked={report?.selfIntegration.enabled ?? false}
                    onChange={(e) => void handleToggleSelfIntegration(e.target.checked)}
                    aria-label="文件与文件夹右键集成强删"
                  />
                </label>
              </div>
              {report?.selfIntegration.pathMismatch && (
                <div className="callout callout-warn" style={{ padding: "8px 10px", fontSize: 12 }}>
                  <AlertTriangle size={14} style={{ flexShrink: 0 }} />
                  <span style={{ flex: 1 }}>
                    已注册路径与当前程序路径不一致，建议更新：
                    <code style={{ marginLeft: 4 }}>{report.selfIntegration.registeredExePath}</code>
                  </span>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={busySelfInt}
                    onClick={() => void handleToggleSelfIntegration(true)}
                  >
                    更新路径
                  </button>
                </div>
              )}
            </div>

            {report?.win11Style.isWindows11 && (
              <div className="card cm-quick-card">
                <div className="cm-quick-head">
                  <div>
                    <div className="cm-quick-title">Windows 11 经典完整右键菜单</div>
                    <div className="cm-quick-desc">
                      Build {report.win11Style.buildNumber} · 当前为{" "}
                      <strong>{report.win11Style.isClassic ? "经典完整菜单" : "Win11 现代折叠菜单"}</strong>
                      （切换后需重启资源管理器生效）。
                    </div>
                  </div>
                  <label className="cm-switch-wrap" title="切换 Win11 经典完整右键菜单">
                    <input
                      type="checkbox"
                      role="switch"
                      className="cm-switch"
                      disabled={busyWin11}
                      checked={report.win11Style.isClassic}
                      onChange={(e) => void handleToggleWin11Style(e.target.checked)}
                      aria-label="启用 Windows 11 经典完整右键菜单"
                    />
                  </label>
                </div>
              </div>
            )}
          </div>

          {cleanBrokenConfirmOpen && brokenDeletableItems.length > 0 && (
            <div className="callout callout-danger" style={{ alignItems: "flex-start" }}>
              <AlertTriangle size={15} style={{ flexShrink: 0, marginTop: 2 }} />
              <div style={{ flex: 1, minWidth: 0 }}>
                <div>
                  确认清理全部 <strong>{brokenDeletableItems.length}</strong> 条非受保护的失效残留右键项？
                  删除前每条注册表项都会自动通过 <code>reg.exe export</code> 备份，可随时在「备份与回滚」还原。
                </div>
                <div style={{ display: "flex", gap: 8, marginTop: 8, justifyContent: "flex-end" }}>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => setCleanBrokenConfirmOpen(false)}
                  >
                    取消
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm btn-danger"
                    onClick={() =>
                      void handleDeleteItems(brokenDeletableItems.map((it) => it.id))
                    }
                  >
                    <Trash2 size={12} /> 确认备份并清理 {brokenDeletableItems.length} 项
                  </button>
                </div>
              </div>
            </div>
          )}

          {/* 搜索与状态过滤 */}
          <div className="cm-toolbar">
            <div className="search-box" style={{ flex: 1, minWidth: 220 }}>
              <Search size={14} className="search-icon" aria-hidden="true" />
              <input
                type="search"
                className="search-input"
                placeholder="搜索菜单名、程序路径、发布商、注册表键或 CLSID…"
                value={searchInput}
                onChange={(e) => setSearchInput(e.target.value)}
              />
            </div>

            <div className="filter-pills" role="group" aria-label="状态筛选">
              {(
                [
                  ["thirdParty", `第三方 (${thirdPartyCount})`],
                  ["all", `全部 (${items.length})`],
                  ["broken", `失效残留 (${brokenCount})`],
                  ["disabled", `已禁用 (${disabledCount})`],
                  ["system", "系统原生"],
                ] as [StatusFilter, string][]
              ).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  className={`pill-btn ${statusFilter === key ? "active" : ""}`}
                  onClick={() => setStatusFilter(key)}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          {/* 场景分类条 */}
          <div className="category-bar" role="group" aria-label="右键触发场景筛选" style={{ padding: "8px 0", borderBottom: "none", background: "transparent" }}>
            <button
              type="button"
              className={`cat-chip ${scopeFilter === "all" ? "active" : ""}`}
              onClick={() => setScopeFilter("all")}
            >
              全部场景 <span className="cat-count">{statusFilteredItems.length}</span>
            </button>
            {scopeOrder.map((sc) => (
              <button
                key={sc}
                type="button"
                className={`cat-chip ${scopeFilter === sc ? "active" : ""}`}
                onClick={() => setScopeFilter(sc)}
              >
                {scopeLabel[sc]} <span className="cat-count">{scopeCounts[sc]}</span>
              </button>
            ))}
          </div>

          {loading && !report ? (
            <div className="empty-state">
              <Loader2 size={30} className="spin" style={{ color: "var(--accent)" }} />
              <div>正在扫描系统右键菜单注册表与 SendTo 目录…</div>
            </div>
          ) : filteredItems.length === 0 ? (
            <div className="card empty-state">
              <MousePointerClick size={36} />
              <div>当前筛选条件下没有匹配的右键菜单项</div>
            </div>
          ) : (
            <div className="cm-list">
              {filteredItems.map((item) => {
                const busy = busyIds.has(item.id);
                const confirmingDelete = deleteConfirmId === item.id;
                const hasExplorerTarget = Boolean(
                  item.kind === "sendTo" ? item.command : item.filePath,
                );
                return (
                  <div
                    key={item.id}
                    className={`card cm-row ${!item.enabled ? "cm-row-disabled" : ""}`}
                  >
                    <div className="cm-row-main">
                      <label className="cm-switch-wrap" title={item.enabled ? "点击禁用（无损）" : "点击启用"}>
                        <input
                          type="checkbox"
                          role="switch"
                          className="cm-switch"
                          checked={item.enabled}
                          disabled={busy}
                          onChange={(e) => void handleToggleItem(item, e.target.checked)}
                          aria-label={`切换 ${item.name} 启用状态`}
                        />
                      </label>

                      <div className="cm-row-info">
                        <div className="cm-row-title-line">
                          <span className="cm-row-name">{item.name}</span>
                          <span className="badge badge-muted">{scopeLabel[item.scope]}</span>
                          <span className="badge badge-muted">{kindLabel[item.kind]}</span>
                          <span className="badge badge-muted">{hiveLabel[item.hive]}</span>
                          {item.isSystem && <span className="badge badge-keep">系统原生</span>}
                          {!item.enabled && <span className="badge badge-medium">已禁用</span>}
                          {item.isBroken && (
                            <span
                              className="badge badge-high"
                              title={item.brokenReason ?? "目标文件不存在"}
                            >
                              失效残留
                            </span>
                          )}
                          {item.requiresShift && (
                            <span className="badge badge-muted">需按 Shift</span>
                          )}
                          {item.sharedClsidCount > 1 && (
                            <span
                              className="badge badge-low"
                              title={`该 COM CLSID 同时挂载在 ${item.sharedClsidCount} 个右键场景，禁用/启用会联动生效`}
                            >
                              联动 {item.sharedClsidCount} 处
                            </span>
                          )}
                        </div>

                        <div className="cm-row-meta">
                          {item.publisher && <span>{item.publisher}</span>}
                          {item.brokenReason && (
                            <span style={{ color: "var(--danger)" }}>{item.brokenReason}</span>
                          )}
                          {item.filePath && (
                            <span className="cm-mono-inline" title={item.filePath}>
                              {item.filePath}
                            </span>
                          )}
                        </div>

                        <div className="cm-row-subpath" title={item.registryPath || item.command}>
                          {item.registryPath || item.command}
                        </div>
                      </div>

                      <div className="cm-row-actions">
                        {item.registryPath && (
                          <button
                            type="button"
                            className="btn btn-sm"
                            title="在注册表编辑器中定位"
                            onClick={() =>
                              void api
                                .openInRegedit(item.registryPath)
                                .catch((e) => onToast(String(e)))
                            }
                          >
                            <ExternalLink size={12} /> 注册表
                          </button>
                        )}
                        {hasExplorerTarget && (
                          <button
                            type="button"
                            className="btn btn-sm"
                            title="在资源管理器中查看关联文件"
                            onClick={() =>
                              void api
                                .openInExplorer(
                                  item.kind === "sendTo" ? item.command : item.filePath,
                                )
                                .catch((e) => onToast(String(e)))
                            }
                          >
                            <FolderOpen size={12} /> 文件
                          </button>
                        )}
                        <button
                          type="button"
                          className="btn btn-sm btn-ghost-danger"
                          disabled={busy || item.deleteProtected}
                          title={
                            item.deleteProtected
                              ? "系统核心右键项受保护禁止删除（若确认安全可仅使用禁用开关）"
                              : "先备份再安全删除此右键菜单项"
                          }
                          onClick={() =>
                            setDeleteConfirmId(confirmingDelete ? null : item.id)
                          }
                        >
                          {busy ? <Loader2 size={12} className="spin" /> : <Trash2 size={12} />}
                          删除
                        </button>
                      </div>
                    </div>

                    {confirmingDelete && (
                      <div className="callout callout-danger" style={{ alignItems: "flex-start" }}>
                        <AlertTriangle size={15} style={{ flexShrink: 0, marginTop: 1 }} />
                        <div style={{ flex: 1, minWidth: 0 }}>
                          <div>
                            确认删除「<strong>{item.name}</strong>」？删除前会自动备份到隔离备份中心，可随时一键还原。
                            {item.isSystem && (
                              <strong style={{ marginLeft: 4 }}>
                                （注意：此项标记为系统原生项，删除前请确认不需要它）
                              </strong>
                            )}
                          </div>
                          <div style={{ display: "flex", gap: 8, marginTop: 8, justifyContent: "flex-end" }}>
                            <button
                              type="button"
                              className="btn btn-sm"
                              onClick={() => setDeleteConfirmId(null)}
                            >
                              取消
                            </button>
                            <button
                              type="button"
                              className="btn btn-sm btn-danger"
                              disabled={busy}
                              onClick={() => void handleDeleteItems([item.id])}
                            >
                              <Trash2 size={12} /> 确认备份并删除
                            </button>
                          </div>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </>
      ) : (
        /* 备份与回滚子页 */
        <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          {loadingBackups && backups.length === 0 ? (
            <div className="empty-state">
              <Loader2 size={28} className="spin" />
            </div>
          ) : backups.length === 0 ? (
            <div className="card empty-state">
              <History size={38} />
              <div style={{ fontSize: 15, fontWeight: 600 }}>暂无右键菜单删除备份</div>
              <div style={{ fontSize: 12.5 }}>
                删除任意系统右键菜单项时，都会先自动导出 <code>.reg</code> 或隔离 <code>SendTo</code> 文件到这里，支持随时一键还原。
              </div>
            </div>
          ) : (
            backups.map((rec) => {
              const busy = busyIds.has(rec.id);
              const canRestore = !rec.purged && !rec.restored;
              return (
                <div key={rec.id} className="card">
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 12, flexWrap: "wrap" }}>
                    <div>
                      <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                        <strong style={{ fontSize: 14 }}>{rec.itemName}</strong>
                        <span className="badge badge-muted">{scopeLabel[rec.scope]}</span>
                        <span className="badge badge-muted">{kindLabel[rec.kind]}</span>
                        <span className="badge badge-muted">{hiveLabel[rec.hive]}</span>
                        {rec.restored && <span className="badge badge-success">已还原</span>}
                        {rec.purged && <span className="badge badge-muted">备份已清空</span>}
                      </div>
                      <div className="vault-record-meta" style={{ marginTop: 6 }}>
                        <span>{rec.timestamp}</span>
                        <span className="cm-mono-inline">{rec.originalPath}</span>
                      </div>
                    </div>

                    <div style={{ display: "flex", gap: 6 }}>
                      {!rec.purged && rec.backupPath && (
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() =>
                            void api
                              .openInExplorer(rec.backupPath)
                              .catch((e) => onToast(String(e)))
                          }
                        >
                          <FolderOpen size={12} /> 备份文件
                        </button>
                      )}
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={busy || !canRestore}
                        onClick={() => void handleRestoreBackup(rec.id)}
                      >
                        {busy ? <Loader2 size={12} className="spin" /> : <RotateCcw size={12} />}
                        一键还原
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm btn-ghost-danger"
                        disabled={busy || rec.purged}
                        onClick={() =>
                          setPurgeConfirmId(purgeConfirmId === rec.id ? null : rec.id)
                        }
                      >
                        <Trash2 size={12} /> 清空
                      </button>
                    </div>
                  </div>

                  {purgeConfirmId === rec.id && !rec.purged && (
                    <div className="callout callout-danger" style={{ alignItems: "flex-start" }}>
                      <AlertTriangle size={15} style={{ flexShrink: 0, marginTop: 1 }} />
                      <div style={{ flex: 1 }}>
                        <div>
                          确认彻底清空「<strong>{rec.itemName}</strong>」的备份文件？清空后无法再一键还原。
                        </div>
                        <div style={{ display: "flex", gap: 8, marginTop: 8, justifyContent: "flex-end" }}>
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => setPurgeConfirmId(null)}
                          >
                            取消
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm btn-danger"
                            onClick={() => void handlePurgeBackup(rec.id)}
                          >
                            确认清空
                          </button>
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>
      )}
    </div>
  );
}
