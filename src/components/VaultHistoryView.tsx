import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { AlertTriangle, FolderOpen, History, Loader2, RotateCcw, Trash2 } from "lucide-react";
import { api } from "../api";
import type { HistoryRecord } from "../types";
import { actionLabel, formatBytes, modeLabel, statusLabel } from "../utils";
import { ContextMenu, type ContextMenuEntry } from "./ContextMenu";

interface VaultHistoryViewProps {
  active: boolean;
  vaultRootDir: string;
  vaultTotalBytes: number;
  onRefreshPrivilege: () => void;
  onToast: (msg: string) => void;
}

export function VaultHistoryView({
  active,
  vaultRootDir,
  vaultTotalBytes,
  onRefreshPrivilege,
  onToast,
}: VaultHistoryViewProps) {
  const [records, setRecords] = useState<HistoryRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [busyIds, setBusyIds] = useState<ReadonlySet<string>>(new Set());
  const [purgeConfirmId, setPurgeConfirmId] = useState<string | null>(null);
  const [menuState, setMenuState] = useState<{ rec: HistoryRecord; x: number; y: number } | null>(
    null,
  );

  const loadSeqRef = useRef(0);
  const load = useCallback(async () => {
    const seq = ++loadSeqRef.current;
    setLoading(true);
    try {
      const list = await api.getHistory();
      if (seq !== loadSeqRef.current) return;
      setRecords(list);
    } catch (e) {
      if (seq === loadSeqRef.current) onToast(`读取历史记录失败：${String(e)}`);
    } finally {
      if (seq === loadSeqRef.current) setLoading(false);
    }
  }, [onToast]);

  useEffect(() => {
    if (active) void load();
  }, [active, load]);

  const handleRestore = useCallback(
    async (id: string) => {
      if (busyIds.has(id)) return;
      setBusyIds((prev) => new Set(prev).add(id));
      try {
        const res = await api.restoreFromVault(id);
        if (res.errors.length === 0) {
          onToast(
            `已还原 ${res.restoredFiles} 个文件/目录、${res.restoredRegFiles} 个注册表备份、${res.restoredTasks} 个计划任务`,
          );
        } else {
          onToast(`部分还原完成，存在 ${res.errors.length} 条提示`);
        }
        await load();
        onRefreshPrivilege();
      } catch (e) {
        onToast(`还原失败：${String(e)}`);
      } finally {
        setBusyIds((prev) => {
          const next = new Set(prev);
          next.delete(id);
          return next;
        });
      }
    },
    [busyIds, load, onRefreshPrivilege, onToast],
  );

  const handlePurge = useCallback(
    async (id: string) => {
      if (busyIds.has(id)) return;
      setPurgeConfirmId(null);
      setBusyIds((prev) => new Set(prev).add(id));
      try {
        await api.purgeVaultEntry(id);
        onToast("已彻底清空备份并从列表移除该记录");
        await load();
        onRefreshPrivilege();
      } catch (e) {
        onToast(`清空失败：${String(e)}`);
      } finally {
        setBusyIds((prev) => {
          const next = new Set(prev);
          next.delete(id);
          return next;
        });
      }
    },
    [busyIds, load, onRefreshPrivilege, onToast],
  );

  const menuItems: ContextMenuEntry[] = useMemo(() => {
    if (!menuState) return [];
    const rec = menuState.rec;
    const busy = busyIds.has(rec.id);
    const canRestore = !rec.purged && !rec.restored;

    return [
      {
        id: "restore",
        label: "一键还原",
        icon: <RotateCcw size={14} />,
        disabled: busy || !canRestore,
        onSelect: () => void handleRestore(rec.id),
      },
      {
        id: "open-quarantine",
        label: "打开隔离文件目录",
        icon: <FolderOpen size={14} />,
        disabled: !rec.quarantineDir,
        onSelect: () => {
          void api.openInExplorer(rec.quarantineDir).catch((e) => onToast(String(e)));
        },
      },
      {
        id: "open-reg",
        label: "打开 .reg 备份目录",
        icon: <FolderOpen size={14} />,
        disabled: !rec.regBackupDir,
        onSelect: () => {
          void api.openInExplorer(rec.regBackupDir).catch((e) => onToast(String(e)));
        },
      },
      { type: "separator", id: "sep-1" },
      {
        id: "purge",
        label: "清空备份并移除记录",
        icon: <Trash2 size={14} />,
        danger: true,
        disabled: busy,
        onSelect: () =>
          setPurgeConfirmId((cur) => (cur === rec.id ? null : rec.id)),
      },
    ];
  }, [menuState, busyIds, handleRestore, onToast]);

  return (
    <div
      className="page-scroll"
      onScroll={() => {
        if (menuState) setMenuState(null);
      }}
    >
      <div className="page-header">
        <div>
          <h1 className="page-title">隔离区与回滚中心</h1>
          <p className="page-desc">
            隔离区路径：<code>{vaultRootDir}</code> · 当前占用约{" "}
            <strong>{formatBytes(vaultTotalBytes)}</strong>
            <span className="hint-inline" style={{ marginLeft: 10 }}>
              右键点击记录卡片可一键还原、打开备份或清空移除
            </span>
          </p>
        </div>
        <button
          type="button"
          className="btn"
          onClick={() =>
            api.openInExplorer(vaultRootDir).catch((e) => onToast(String(e)))
          }
        >
          <FolderOpen size={14} /> 打开隔离区目录
        </button>
      </div>

      {loading && records.length === 0 ? (
        <div className="empty-state">
          <Loader2 size={28} className="spin" />
        </div>
      ) : records.length === 0 ? (
        <div className="card empty-state">
          <History size={40} />
          <div style={{ fontSize: 15, fontWeight: 600, color: "var(--text-primary)" }}>
            暂无清理历史记录
          </div>
          <div style={{ fontSize: 12.5 }}>
            卸载或清理残留时选择「安全隔离区」，所有文件与 <code>.reg</code> 备份都会出现在此处，支持随时一键还原。
          </div>
        </div>
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          {records.map((rec) => {
            const busy = busyIds.has(rec.id);
            return (
              <div
                key={rec.id}
                className="card vault-card-interactive"
                onContextMenu={(e) => {
                  e.preventDefault();
                  setMenuState({ rec, x: e.clientX, y: e.clientY });
                }}
              >
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 12, flexWrap: "wrap" }}>
                  <div>
                    <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                      <strong style={{ fontSize: 14.5 }}>{rec.appName}</strong>
                      <span className="badge badge-muted">{modeLabel[rec.uninstallMode]}</span>
                      {rec.restored && <span className="badge badge-success">已还原</span>}
                      {busy && <Loader2 size={13} className="spin" color="var(--accent)" />}
                    </div>
                    <div className="vault-record-meta" style={{ marginTop: 6 }}>
                      <span>{rec.timestamp}</span>
                      <span>策略：{actionLabel[rec.action]}</span>
                      <span>涉及 {rec.outcomes.length} 项</span>
                      <span>预计释放/隔离 {formatBytes(rec.totalFreedBytes)}</span>
                    </div>
                  </div>
                </div>

                {purgeConfirmId === rec.id && (
                  <div className="callout callout-danger" style={{ alignItems: "flex-start" }}>
                    <AlertTriangle size={15} style={{ flexShrink: 0, marginTop: 1 }} />
                    <div style={{ flex: 1, minWidth: 0 }}>
                      <div>
                        确认彻底清空「<strong>{rec.appName}</strong>」的全部备份并从列表移除该记录？
                        涉及 {rec.outcomes.length} 项
                        {rec.quarantineDir ? <>，隔离文件目录 <code>{rec.quarantineDir}</code></> : null}
                        {rec.regBackupDir ? <>，注册表/计划任务备份目录 <code>{rec.regBackupDir}</code></> : null}
                        。<strong>清空后无法再一键还原，此操作不可逆。</strong>
                      </div>
                      <div style={{ display: "flex", gap: 8, marginTop: 8, justifyContent: "flex-end" }}>
                        <button type="button" className="btn btn-sm" disabled={busy} onClick={() => setPurgeConfirmId(null)}>
                          取消
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm btn-danger"
                          disabled={busy}
                          onClick={() => void handlePurge(rec.id)}
                        >
                          <Trash2 size={12} /> 确认清空并移除，不可恢复
                        </button>
                      </div>
                    </div>
                  </div>
                )}

                <div className="leftover-list">
                  {rec.outcomes.slice(0, 6).map((o) => (
                    <div
                      key={o.itemId}
                      className="leftover-row"
                      style={{ gridTemplateColumns: "1fr auto", padding: "7px 10px" }}
                    >
                      <span className="leftover-path">{o.originalPath}</span>
                      <span className="badge badge-muted">{statusLabel[o.status]}</span>
                    </div>
                  ))}
                  {rec.outcomes.length > 6 && (
                    <div style={{ fontSize: 11.5, color: "var(--text-muted)", paddingLeft: 4 }}>
                      ... 另有 {rec.outcomes.length - 6} 项未展开
                    </div>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {menuState && (
        <ContextMenu
          header={menuState.rec.appName}
          x={menuState.x}
          y={menuState.y}
          items={menuItems}
          onClose={() => setMenuState(null)}
        />
      )}
    </div>
  );
}
