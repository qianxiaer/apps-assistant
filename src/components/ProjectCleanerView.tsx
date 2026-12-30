import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import {
  AlertTriangle,
  CheckSquare,
  Clock,
  Copy,
  FolderGit2,
  FolderOpen,
  FolderPlus,
  FolderX,
  Loader2,
  Lock,
  RefreshCw,
  Search,
  Settings,
  Trash2,
  X,
} from "lucide-react";
import { api } from "../api";
import type {
  ProjectCleanerConfig,
  ProjectDeleteMode,
  ProjectItem,
  ProjectScanReport,
} from "../types";
import { formatBytes } from "../utils";
import { ContextMenu, type ContextMenuEntry } from "./ContextMenu";

interface ProjectCleanerViewProps {
  active: boolean;
  onToast: (msg: string) => void;
}

type IdleFilter = "all" | "7" | "30" | "90";
type SortBy = "size" | "idle" | "name";

export function ProjectCleanerView({ active, onToast }: ProjectCleanerViewProps) {
  const [report, setReport] = useState<ProjectScanReport | null>(null);
  const [config, setConfig] = useState<ProjectCleanerConfig | null>(null);
  const [loading, setLoading] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [showConfig, setShowConfig] = useState(false);

  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [deleteMode, setDeleteMode] = useState<ProjectDeleteMode>("recycle");
  const [searchInput, setSearchInput] = useState("");
  const [searchQuery, setSearchQuery] = useState("");
  useEffect(() => {
    const timer = window.setTimeout(() => setSearchQuery(searchInput), 200);
    return () => window.clearTimeout(timer);
  }, [searchInput]);

  const [idleFilter, setIdleFilter] = useState<IdleFilter>("all");
  const [sortBy, setSortBy] = useState<SortBy>("size");
  const [confirmBatchOpen, setConfirmBatchOpen] = useState(false);
  const [confirmSingleId, setConfirmSingleId] = useState<string | null>(null);
  const [menuState, setMenuState] = useState<{ item: ProjectItem; x: number; y: number } | null>(
    null,
  );

  const scanSeqRef = useRef(0);
  const loadScan = useCallback(async () => {
    const seq = ++scanSeqRef.current;
    setLoading(true);
    try {
      const [scanRes, cfgRes] = await Promise.all([
        api.projectScan(),
        api.projectGetConfig(),
      ]);
      if (seq !== scanSeqRef.current) return;
      setReport(scanRes);
      setConfig(cfgRes);
      setSelectedIds(new Set());
      setConfirmBatchOpen(false);
      setConfirmSingleId(null);
    } catch (e) {
      if (seq === scanSeqRef.current) onToast(`扫描项目目录失败：${String(e)}`);
    } finally {
      if (seq === scanSeqRef.current) setLoading(false);
    }
  }, [onToast]);

  useEffect(() => {
    if (!active) return;
    if (!report) void loadScan();
  }, [active, report, loadScan]);

  const items = report?.items ?? [];

  const filteredItems = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const minDays = idleFilter === "all" ? 0 : Number(idleFilter);
    const list = items.filter((item) => {
      if (minDays > 0 && item.idleDays < minDays) return false;
      if (!q) return true;
      return (
        item.name.toLowerCase().includes(q) ||
        (item.versionTag ?? "").toLowerCase().includes(q) ||
        item.path.toLowerCase().includes(q) ||
        item.techTags.some((t) => t.toLowerCase().includes(q))
      );
    });

    return [...list].sort((a, b) => {
      if (sortBy === "size") return b.sizeBytes - a.sizeBytes;
      if (sortBy === "idle") return b.idleDays - a.idleDays;
      return a.name.localeCompare(b.name, "zh-CN", { sensitivity: "base" });
    });
  }, [items, searchQuery, idleFilter, sortBy]);

  const selectedItems = useMemo(
    () => items.filter((it) => selectedIds.has(it.id) && !it.locked),
    [items, selectedIds],
  );
  const selectedTotalBytes = useMemo(
    () => selectedItems.reduce((acc, it) => acc + it.sizeBytes, 0),
    [selectedItems],
  );

  const toggleSelect = useCallback(
    (item: ProjectItem) => {
      if (item.locked || deleting) return;
      setSelectedIds((prev) => {
        const next = new Set(prev);
        if (next.has(item.id)) next.delete(item.id);
        else next.add(item.id);
        return next;
      });
    },
    [deleting],
  );

  const menuItems: ContextMenuEntry[] = useMemo(() => {
    if (!menuState) return [];
    const item = menuState.item;
    const isChecked = selectedIds.has(item.id);
    const copyPath = async () => {
      try {
        await navigator.clipboard.writeText(item.path);
        onToast("已复制项目路径");
      } catch {
        onToast("复制路径失败");
      }
    };

    return [
      {
        id: "toggle",
        label: isChecked ? "取消勾选" : "勾选此项目",
        icon: <CheckSquare size={14} />,
        disabled: item.locked || deleting,
        onSelect: () => toggleSelect(item),
      },
      {
        id: "open-dir",
        label: "打开项目目录",
        icon: <FolderOpen size={14} />,
        onSelect: () => {
          void api.openInExplorer(item.path).catch((e) => onToast(String(e)));
        },
      },
      {
        id: "copy-path",
        label: "复制项目路径",
        icon: <Copy size={14} />,
        onSelect: () => void copyPath(),
      },
      { type: "separator", id: "sep-1" },
      {
        id: "delete",
        label: "删除此项目",
        icon: <Trash2 size={14} />,
        danger: true,
        disabled: item.locked || deleting,
        onSelect: () =>
          setConfirmSingleId((cur) => (cur === item.id ? null : item.id)),
      },
    ];
  }, [menuState, selectedIds, deleting, toggleSelect, onToast]);

  const selectAllVisible = () => {
    const next = new Set(selectedIds);
    for (const item of filteredItems) {
      if (!item.locked) next.add(item.id);
    }
    setSelectedIds(next);
  };

  const executeDelete = async (targetIds: string[]) => {
    if (targetIds.length === 0 || deleting) return;
    setDeleting(true);
    setConfirmBatchOpen(false);
    setConfirmSingleId(null);
    try {
      const summary = await api.projectDelete(targetIds, deleteMode);
      const removedParents = summary.results.filter((r) => r.success && r.removedEmptyParent).length;
      if (summary.failed === 0) {
        onToast(
          `已${summary.mode === "recycle" ? "移入回收站" : "永久删除"} ${summary.succeeded} 个项目，释放 ${formatBytes(summary.totalFreedBytes)}${removedParents > 0 ? `（并清理 ${removedParents} 个空项目父目录）` : ""}`,
        );
      } else {
        const firstErr = summary.results.find((r) => !r.success)?.error ?? "部分项目删除失败";
        onToast(`删除完成：成功 ${summary.succeeded}，失败 ${summary.failed}（${firstErr}）`);
      }
      await loadScan();
    } catch (e) {
      onToast(`删除项目失败：${String(e)}`);
    } finally {
      setDeleting(false);
    }
  };

  const handleAddRoot = async () => {
    if (!config) return;
    try {
      const selected = await open({
        directory: true,
        multiple: false,
        title: "添加项目扫描根目录",
      });
      if (!selected || typeof selected !== "string") return;
      const updated = await api.projectUpdateConfig({
        projectRoots: [...config.projectRoots, selected],
      });
      setConfig(updated);
      onToast(`已添加扫描根目录：${selected}`);
      await loadScan();
    } catch (e) {
      onToast(String(e));
    }
  };

  const handleRemoveRoot = async (rootToRemove: string) => {
    if (!config) return;
    if (config.projectRoots.length <= 1) {
      onToast("至少保留一个项目扫描根目录");
      return;
    }
    try {
      const updated = await api.projectUpdateConfig({
        projectRoots: config.projectRoots.filter((r) => r !== rootToRemove),
      });
      setConfig(updated);
      onToast("已移除扫描根目录");
      await loadScan();
    } catch (e) {
      onToast(String(e));
    }
  };

  return (
    <div
      className="page-scroll"
      onScroll={() => {
        if (menuState) setMenuState(null);
      }}
    >
      <div className="page-header">
        <div>
          <h1 className="page-title">搁置项目清理</h1>
          <p className="page-desc">
            扫描默认工作生成目录（如 <code>C:\Users\Alex\Documents\antigravity</code>）下的历史与搁置项目，支持整项目移入回收站或彻底删除。
          </p>
        </div>
        <div style={{ display: "flex", gap: 8 }}>
          <button
            type="button"
            className={`btn ${showConfig ? "btn-toggle-active" : ""}`}
            onClick={() => setShowConfig((v) => !v)}
          >
            <Settings size={13} /> 扫描目录 ({config?.projectRoots.length ?? 1})
          </button>
          <button
            type="button"
            className="btn btn-primary"
            disabled={loading || deleting}
            onClick={() => void loadScan()}
          >
            {loading ? <Loader2 size={13} className="spin" /> : <RefreshCw size={13} />}
            重新扫描
          </button>
        </div>
      </div>

      {showConfig && config && (
        <div className="card proj-roots-panel">
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 10 }}>
            <div>
              <div style={{ fontWeight: 600, fontSize: 13.5 }}>项目扫描根目录</div>
              <div style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 2 }}>
                为防止误删核心工作区，系统路径、用户目录根（Documents/Desktop）与 <code>C:\workspace</code> 根均受护栏禁止添加。
              </div>
            </div>
            <button type="button" className="btn btn-sm" onClick={() => void handleAddRoot()}>
              <FolderPlus size={13} /> 添加目录
            </button>
          </div>
          <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            {config.projectRoots.map((root, idx) => (
              <div key={root} className="proj-root-row">
                <div style={{ minWidth: 0, flex: 1 }}>
                  <div className="cm-mono-inline">{root}</div>
                  {report?.roots[idx] && report.roots[idx] !== root && (
                    <div style={{ fontSize: 11, color: "var(--text-muted)" }}>
                      展开路径：{report.roots[idx]}
                    </div>
                  )}
                </div>
                <button
                  type="button"
                  className="btn btn-icon btn-sm"
                  disabled={config.projectRoots.length <= 1}
                  title={config.projectRoots.length <= 1 ? "至少保留一个目录" : "移除该扫描目录"}
                  onClick={() => void handleRemoveRoot(root)}
                >
                  <X size={13} />
                </button>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* 汇总与删除策略栏 */}
      <div className="card proj-summary-bar">
        <div className="proj-summary-stats">
          <span>
            共发现 <strong>{items.length}</strong> 个项目，总占用{" "}
            <strong>{formatBytes(report?.totalBytes ?? 0)}</strong>
          </span>
          <span>
            已选 <strong>{selectedItems.length}</strong> 项，预计释放{" "}
            <strong style={{ color: selectedItems.length > 0 ? "var(--accent)" : undefined }}>
              {formatBytes(selectedTotalBytes)}
            </strong>
          </span>
          <span className="hint-inline">右键点击项目可打开目录、复制路径或单独删除</span>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
          <div className="filter-pills" role="group" aria-label="删除方式">
            <button
              type="button"
              className={`pill-btn ${deleteMode === "recycle" ? "active" : ""}`}
              onClick={() => setDeleteMode("recycle")}
            >
              移入回收站（可恢复）
            </button>
            <button
              type="button"
              className={`pill-btn ${deleteMode === "permanent" ? "active" : ""}`}
              onClick={() => setDeleteMode("permanent")}
            >
              彻底永久删除
            </button>
          </div>

          <button
            type="button"
            className="btn btn-danger"
            disabled={selectedItems.length === 0 || deleting}
            onClick={() => setConfirmBatchOpen((v) => !v)}
          >
            {deleting ? <Loader2 size={13} className="spin" /> : <Trash2 size={13} />}
            删除选中项目 ({selectedItems.length})
          </button>
        </div>
      </div>

      {deleteMode === "permanent" && (
        <div className="callout callout-danger">
          <AlertTriangle size={15} style={{ flexShrink: 0 }} />
          <span>
            当前处于<strong>彻底永久删除</strong>模式：将绕过回收站直接擦除项目源码、<code>.git</code> 提交历史及所有文件，无法找回。
          </span>
        </div>
      )}

      {confirmBatchOpen && selectedItems.length > 0 && (
        <div className="callout callout-danger" style={{ alignItems: "flex-start" }}>
          <AlertTriangle size={15} style={{ flexShrink: 0, marginTop: 2 }} />
          <div style={{ flex: 1, minWidth: 0 }}>
            <div>
              确认{deleteMode === "recycle" ? "将以下项目移入系统回收站" : "彻底永久删除以下项目"}？
              共 <strong>{selectedItems.length}</strong> 项，合计{" "}
              <strong>{formatBytes(selectedTotalBytes)}</strong>
              {selectedItems.some((i) => i.hasGit) && "（包含本地 .git 仓库历史）"}：
            </div>
            <div className="proj-confirm-paths">
              {selectedItems.map((it) => (
                <div key={it.id} className="cm-mono-inline">
                  • {it.path} ({formatBytes(it.sizeBytes)})
                </div>
              ))}
            </div>
            <div style={{ display: "flex", gap: 8, marginTop: 8, justifyContent: "flex-end" }}>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setConfirmBatchOpen(false)}
              >
                取消
              </button>
              <button
                type="button"
                className="btn btn-sm btn-danger"
                disabled={deleting}
                onClick={() => void executeDelete(selectedItems.map((i) => i.id))}
              >
                <Trash2 size={12} /> 确认{deleteMode === "recycle" ? "移入回收站" : "永久删除"}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* 搜索、搁置时间与排序 */}
      <div className="cm-toolbar">
        <div className="search-box" style={{ flex: 1, minWidth: 220 }}>
          <Search size={14} className="search-icon" aria-hidden="true" />
          <input
            type="search"
            className="search-input"
            placeholder="搜索项目名、版本时间、路径或技术栈…"
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
          />
        </div>

        <div className="filter-pills" role="group" aria-label="搁置时间筛选">
          {(
            [
              ["all", "全部"],
              ["7", "7 天以上"],
              ["30", "30 天以上"],
              ["90", "90 天以上"],
            ] as [IdleFilter, string][]
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              className={`pill-btn ${idleFilter === key ? "active" : ""}`}
              onClick={() => setIdleFilter(key)}
            >
              {label}
            </button>
          ))}
        </div>

        <div className="filter-pills" role="group" aria-label="排序方式">
          {(
            [
              ["size", "按体积"],
              ["idle", "按搁置天数"],
              ["name", "按名称"],
            ] as [SortBy, string][]
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              className={`pill-btn ${sortBy === key ? "active" : ""}`}
              onClick={() => setSortBy(key)}
            >
              {label}
            </button>
          ))}
        </div>

        {filteredItems.length > 0 && (
          <div style={{ display: "flex", gap: 6 }}>
            <button type="button" className="btn btn-sm" onClick={selectAllVisible}>
              全选当前
            </button>
            {selectedIds.size > 0 && (
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setSelectedIds(new Set())}
              >
                清空勾选
              </button>
            )}
          </div>
        )}
      </div>

      {loading && !report ? (
        <div className="empty-state">
          <Loader2 size={30} className="spin" style={{ color: "var(--accent)" }} />
          <div>正在扫描项目目录体积与搁置时间…</div>
        </div>
      ) : filteredItems.length === 0 ? (
        <div className="card empty-state">
          <FolderX size={38} />
          <div style={{ fontSize: 15, fontWeight: 600 }}>暂无匹配的搁置项目</div>
          <div style={{ fontSize: 12.5 }}>
            {items.length === 0
              ? "当前配置的扫描目录内没有发现可清理项目。"
              : "调整搜索关键词或搁置天数筛选后再试试。"}
          </div>
        </div>
      ) : (
        <div className="cm-list">
          {filteredItems.map((item) => {
            const checked = selectedIds.has(item.id);
            const confirmingSingle = confirmSingleId === item.id;
            return (
              <div
                key={item.id}
                className={`card cm-row cm-row-interactive ${checked ? "proj-row-selected" : ""}`}
                onContextMenu={(e) => {
                  e.preventDefault();
                  setMenuState({ item, x: e.clientX, y: e.clientY });
                }}
              >
                <div className="cm-row-main">
                  <input
                    type="checkbox"
                    checked={checked}
                    disabled={item.locked || deleting}
                    aria-label={`选择项目 ${item.name}`}
                    onChange={() => toggleSelect(item)}
                    style={{ marginTop: 3 }}
                  />

                  <div className="cm-row-info">
                    <div className="cm-row-title-line">
                      <span className="cm-row-name">{item.name}</span>
                      {item.versionTag && (
                        <span className="badge badge-muted">{item.versionTag}</span>
                      )}
                      {item.techTags.map((tag) => (
                        <span key={tag} className="badge badge-cat-dev">
                          {tag}
                        </span>
                      ))}
                      {item.hasGit && (
                        <span
                          className="badge badge-medium"
                          title="项目内含 .git 仓库，删除将一并移除本地提交历史"
                        >
                          <FolderGit2 size={11} /> 含 .git
                        </span>
                      )}
                      {item.locked && (
                        <span
                          className="badge badge-low"
                          title={item.lockReason ?? "已锁定保护"}
                        >
                          <Lock size={11} /> 已锁定
                        </span>
                      )}
                    </div>

                    <div className="cm-row-meta">
                      <span style={{ fontWeight: 600, color: "var(--text-primary)" }}>
                        {formatBytes(item.sizeBytes)}
                      </span>
                      <span>{item.fileCount.toLocaleString()} 个文件</span>
                      <span style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                        <Clock size={12} />
                        {item.idleDays === 0 ? "今天活跃" : `搁置 ${item.idleDays} 天`} · 最后修改{" "}
                        {item.lastModified}
                      </span>
                    </div>

                    {item.lockReason && (
                      <div style={{ fontSize: 12, color: "var(--warning)" }}>
                        {item.lockReason}
                      </div>
                    )}

                    <div className="cm-row-subpath" title={item.path}>
                      {item.path}
                    </div>
                  </div>
                </div>

                {confirmingSingle && (
                  <div className="callout callout-danger" style={{ alignItems: "flex-start" }}>
                    <AlertTriangle size={15} style={{ flexShrink: 0, marginTop: 1 }} />
                    <div style={{ flex: 1, minWidth: 0 }}>
                      <div>
                        确认{deleteMode === "recycle" ? "将项目移入回收站" : "彻底永久删除项目"}「
                        <strong>{item.name}</strong>
                        {item.versionTag ? ` (${item.versionTag})` : ""}」？将删除整个目录{" "}
                        <code>{item.path}</code>（{formatBytes(item.sizeBytes)}
                        {item.hasGit ? "，含 .git 历史" : ""}）。
                      </div>
                      <div style={{ display: "flex", gap: 8, marginTop: 8, justifyContent: "flex-end" }}>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => setConfirmSingleId(null)}
                        >
                          取消
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm btn-danger"
                          disabled={deleting}
                          onClick={() => void executeDelete([item.id])}
                        >
                          <Trash2 size={12} /> 确认{deleteMode === "recycle" ? "移入回收站" : "永久删除"}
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

      {menuState && (
        <ContextMenu
          header={
            menuState.item.versionTag
              ? `${menuState.item.name} (${menuState.item.versionTag})`
              : menuState.item.name
          }
          x={menuState.x}
          y={menuState.y}
          items={menuItems}
          onClose={() => setMenuState(null)}
        />
      )}
    </div>
  );
}
