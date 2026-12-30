import { useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Flame,
  FolderOpen,
  Layers,
  Loader2,
  Play,
  Search,
  Square,
  Trash2,
  XCircle,
} from "lucide-react";
import { api } from "../api";
import type { InstalledApp, UninstallMode } from "../types";
import { formatBytes, sourceLabel } from "../utils";
import { ContextMenu, type ContextMenuEntry } from "./ContextMenu";

export interface BatchQueueResult {
  appId: string;
  success: boolean;
  message: string;
}

interface BatchQueueViewProps {
  queuedApps: InstalledApp[];
  mode: UninstallMode;
  running: boolean;
  cancelling: boolean;
  currentId: string | null;
  results: Record<string, BatchQueueResult>;
  onModeChange: (mode: UninstallMode) => void;
  onRunQueue: () => void;
  onCancelQueue: () => void;
  onRemoveFromQueue: (id: string) => void;
  onClearQueue: () => void;
  onOpenScanAfter: (app: InstalledApp) => void;
  onUninstall: (app: InstalledApp) => void;
  onForceDelete: (app: InstalledApp) => void;
  onToast: (msg: string) => void;
}

export function BatchQueueView({
  queuedApps,
  mode,
  running,
  cancelling,
  currentId,
  results,
  onModeChange,
  onRunQueue,
  onCancelQueue,
  onRemoveFromQueue,
  onClearQueue,
  onOpenScanAfter,
  onUninstall,
  onForceDelete,
  onToast,
}: BatchQueueViewProps) {
  // 执行前确认清单：逐项核对，含「建议保留」标红，未确认不执行
  const [confirming, setConfirming] = useState(false);
  const [menuState, setMenuState] = useState<{ app: InstalledApp; x: number; y: number } | null>(
    null,
  );
  const queueKey = queuedApps.map((a) => a.id).join("|") + mode;
  const lastQueueKeyRef = useRef(queueKey);
  useEffect(() => {
    if (lastQueueKeyRef.current !== queueKey) {
      lastQueueKeyRef.current = queueKey;
      setConfirming(false);
    }
  }, [queueKey]);
  const keepRecommendedApps = queuedApps.filter((a) => a.keepRecommended);

  const menuItems: ContextMenuEntry[] = useMemo(() => {
    if (!menuState) return [];
    const app = menuState.app;
    return [
      {
        id: "scan",
        label: "扫描残留",
        icon: <Search size={14} />,
        onSelect: () => onOpenScanAfter(app),
      },
      {
        id: "uninstall",
        label: "单独卸载并扫残留",
        icon: <Trash2 size={14} />,
        disabled: running,
        onSelect: () => onUninstall(app),
      },
      {
        id: "force",
        label: "强制删除",
        icon: <Flame size={14} />,
        danger: true,
        disabled: running,
        onSelect: () => onForceDelete(app),
      },
      { type: "separator", id: "sep-1" },
      {
        id: "open-dir",
        label: "打开安装目录",
        icon: <FolderOpen size={14} />,
        disabled: !app.installLocation.trim(),
        onSelect: () => {
          void api.openInExplorer(app.installLocation).catch((e) => onToast(String(e)));
        },
      },
      {
        id: "remove",
        label: "移出队列",
        icon: <Layers size={14} />,
        disabled: running,
        onSelect: () => onRemoveFromQueue(app.id),
      },
    ];
  }, [menuState, running, onOpenScanAfter, onUninstall, onForceDelete, onRemoveFromQueue, onToast]);

  return (
    <div
      className="page-scroll"
      onScroll={() => {
        if (menuState) setMenuState(null);
      }}
    >
      <div className="page-header">
        <div>
          <h1 className="page-title">批量卸载队列</h1>
          <p className="page-desc">
            在「已安装软件」列表中勾选多个程序后，在此顺序执行批量卸载。右键点击队列条目可扫描残留、单独操作或移出队列。
          </p>
        </div>
        <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
          <select
            className="btn"
            value={mode}
            disabled={running}
            onChange={(e) => onModeChange(e.target.value as UninstallMode)}
            aria-label="批量卸载模式"
          >
            <option value="quiet">优先静默卸载</option>
            <option value="normal">标准交互卸载</option>
          </select>
          <button
            type="button"
            className="btn"
            disabled={running || queuedApps.length === 0}
            onClick={() => {
              setConfirming(false);
              onClearQueue();
            }}
          >
            <Trash2 size={13} /> 清空队列
          </button>
          {running ? (
            <button
              type="button"
              className="btn btn-danger"
              disabled={cancelling}
              onClick={onCancelQueue}
            >
              <Square size={13} /> {cancelling ? "正在取消…" : "取消队列（含当前项）"}
            </button>
          ) : (
            <button
              type="button"
              className="btn btn-primary"
              disabled={queuedApps.length === 0}
              onClick={() => setConfirming(true)}
            >
              <Play size={13} /> 开始批量执行 ({queuedApps.length})
            </button>
          )}
        </div>
      </div>

      {confirming && !running && queuedApps.length > 0 && (
        <div className="card" style={{ gap: 10, borderColor: "var(--danger)" }}>
          <div className="callout callout-danger">
            <AlertTriangle size={15} style={{ flexShrink: 0, marginTop: 1 }} />
            <span>
              即将按{mode === "quiet" ? "静默" : "标准交互"}模式顺序卸载以下{" "}
              <strong>{queuedApps.length}</strong> 款软件，请逐项核对。
              {keepRecommendedApps.length > 0 && (
                <>
                  {" "}
                  其中 <strong>{keepRecommendedApps.length}</strong> 款标为「建议保留」（红色），
                  卸载可能影响其他软件运行。
                </>
              )}
              执行中可取消剩余队列，也可请求取消当前正在卸载的一款。
            </span>
          </div>
          <div className="leftover-list">
            {queuedApps.map((app) => (
              <div
                key={app.id}
                className="leftover-row"
                style={{
                  gridTemplateColumns: "1fr auto",
                  padding: "7px 10px",
                  ...(app.keepRecommended
                    ? { borderColor: "var(--danger)", background: "rgba(220, 38, 38, 0.08)" }
                    : {}),
                }}
              >
                <div style={{ minWidth: 0 }}>
                  <div style={{ display: "flex", gap: 6, alignItems: "center", flexWrap: "wrap" }}>
                    <strong style={app.keepRecommended ? { color: "var(--danger)" } : undefined}>
                      {app.name}
                    </strong>
                    {app.keepRecommended && <span className="badge badge-high">建议保留</span>}
                    <span className={`badge badge-${app.source}`}>{sourceLabel[app.source]}</span>
                    {mode === "quiet" && (
                      <span className="badge badge-muted">
                        {app.quietUninstallString || app.isWindowsInstaller || app.source === "store"
                          ? "可静默"
                          : "将交互卸载"}
                      </span>
                    )}
                  </div>
                  <div className="leftover-path">{app.installLocation || "（无安装目录记录）"}</div>
                  {app.keepRecommended && <div className="leftover-reason">{app.summary}</div>}
                </div>
                <span style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                  {formatBytes(app.estimatedSizeBytes)}
                </span>
              </div>
            ))}
          </div>
          <div style={{ display: "flex", gap: 8, justifyContent: "flex-end" }}>
            <button type="button" className="btn" onClick={() => setConfirming(false)}>
              返回修改队列
            </button>
            <button
              type="button"
              className="btn btn-danger"
              onClick={() => {
                setConfirming(false);
                onRunQueue();
              }}
            >
              确认批量卸载 {queuedApps.length} 款
            </button>
          </div>
        </div>
      )}

      {queuedApps.length === 0 ? (
        <div className="card empty-state">
          <Layers size={40} />
          <div style={{ fontSize: 15, fontWeight: 600, color: "var(--text-primary)" }}>
            队列为空
          </div>
          <div style={{ fontSize: 12.5 }}>
            返回「已安装软件」视图勾选复选框即可加入批量卸载队列。
          </div>
        </div>
      ) : (
        <div className="card" style={{ gap: 8 }}>
          {queuedApps.map((app) => {
            const res = results[app.id];
            const isCurrent = currentId === app.id;
            return (
              <div
                key={app.id}
                className="batch-row batch-row-interactive"
                onContextMenu={(e) => {
                  e.preventDefault();
                  setMenuState({ app, x: e.clientX, y: e.clientY });
                }}
              >
                <div style={{ minWidth: 0, flex: 1 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <strong style={app.keepRecommended ? { color: "var(--danger)" } : undefined}>
                      {app.name}
                    </strong>
                    {app.keepRecommended && <span className="badge badge-high">建议保留</span>}
                    <span className={`badge badge-${app.source}`}>{sourceLabel[app.source]}</span>
                    <span style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                      {formatBytes(app.estimatedSizeBytes)}
                    </span>
                  </div>
                  {res && (
                    <div
                      style={{
                        fontSize: 11.5,
                        marginTop: 4,
                        color: res.success ? "var(--success)" : "var(--danger)",
                        display: "flex",
                        alignItems: "center",
                        gap: 5,
                      }}
                    >
                      {res.success ? <CheckCircle2 size={12} /> : <XCircle size={12} />}
                      {res.message}
                    </div>
                  )}
                </div>
                {isCurrent && <Loader2 size={15} className="spin" color="var(--accent)" />}
              </div>
            );
          })}
        </div>
      )}

      {menuState && (
        <ContextMenu
          header={menuState.app.name}
          x={menuState.x}
          y={menuState.y}
          items={menuItems}
          onClose={() => setMenuState(null)}
        />
      )}
    </div>
  );
}
