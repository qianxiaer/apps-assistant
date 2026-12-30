import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import {
  AlertTriangle,
  CheckCircle2,
  CheckSquare,
  Copy,
  ExternalLink,
  FolderOpen,
  History,
  Loader2,
  Lock,
  ShieldCheck,
  X,
} from "lucide-react";
import { api } from "../api";
import { ContextMenu, type ContextMenuEntry } from "./ContextMenu";
import type {
  CleanupAction,
  CleanupReport,
  InstalledApp,
  LeftoverItem,
  LockingProcess,
  UninstallMode,
  UninstallProgressEvent,
} from "../types";
import {
  buildScanTarget,
  confidenceLabel,
  formatBytes,
  kindLabel,
  modeLabel,
  statusLabel,
} from "../utils";

type WizardPhase = "confirm" | "running" | "failed" | "review" | "report";

interface UninstallWizardDialogProps {
  open: boolean;
  app: InstalledApp | null;
  initialMode: UninstallMode;
  scanOnly?: boolean;
  onClose: () => void;
  onCompleted: (needsRefresh: boolean) => void;
  onOpenVault: () => void;
  onToast?: (msg: string) => void;
}

export function UninstallWizardDialog({
  open,
  app,
  initialMode,
  scanOnly = false,
  onClose,
  onCompleted,
  onOpenVault,
  onToast,
}: UninstallWizardDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const [phase, setPhase] = useState<WizardPhase>("confirm");
  const [mode, setMode] = useState<UninstallMode>(initialMode);
  const [lockingProcesses, setLockingProcesses] = useState<LockingProcess[]>([]);
  const [checkingLocks, setCheckingLocks] = useState(false);

  const [progressText, setProgressText] = useState("");
  const [activePids, setActivePids] = useState<number[]>([]);
  const [uninstallMsg, setUninstallMsg] = useState("");

  const [leftovers, setLeftovers] = useState<LeftoverItem[]>([]);
  const [checkedLeftoverIds, setCheckedLeftoverIds] = useState<Set<string>>(new Set());
  const [scanningLeftovers, setScanningLeftovers] = useState(false);

  const [cleanupAction, setCleanupAction] = useState<CleanupAction>("quarantine");
  const [terminateLocks, setTerminateLocks] = useState(false);
  const [rebootFallback, setRebootFallback] = useState(false);
  const [cleaning, setCleaning] = useState(false);
  const [confirmingCleanup, setConfirmingCleanup] = useState(false);
  const [report, setReport] = useState<CleanupReport | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [cancelling, setCancelling] = useState(false);
  const scanSeqRef = useRef(0);
  const [leftoverMenu, setLeftoverMenu] = useState<{
    item: LeftoverItem;
    x: number;
    y: number;
  } | null>(null);

  // Sync native <dialog> showModal / close
  useEffect(() => {
    const dlg = dialogRef.current;
    if (!dlg) return;
    if (open && app) {
      setMode(initialMode);
      setLockingProcesses([]);
      setLeftovers([]);
      setCheckedLeftoverIds(new Set());
      setReport(null);
      setErrorMsg(null);
      setUninstallMsg("");
      setProgressText("");
      setActivePids([]);
      setCleanupAction("quarantine");
      // 危险选项默认关：自动结束进程、重启删除兜底都需用户主动开启并二次确认
      setTerminateLocks(false);
      setRebootFallback(false);
      setConfirmingCleanup(false);
      setCancelling(false);
      scanSeqRef.current += 1;

      if (!dlg.open) {
        dlg.showModal();
      }

      if (scanOnly) {
        void startLeftoverScan(app);
      } else {
        setPhase("confirm");
        if (app.installLocation) {
          setCheckingLocks(true);
          const seq = scanSeqRef.current;
          api
            .findLockingProcesses(app.installLocation)
            .then((list) => {
              if (seq === scanSeqRef.current) setLockingProcesses(list);
            })
            .catch(() => {
              if (seq === scanSeqRef.current) setLockingProcesses([]);
            })
            .finally(() => {
              if (seq === scanSeqRef.current) setCheckingLocks(false);
            });
        }
      }
    } else if (dlg.open) {
      dlg.close();
      dlg.returnValue = "";
    }
  }, [open, app, initialMode, scanOnly]);

  // Listen to backend Job Object progress events
  useEffect(() => {
    if (!open || !app) return;
    const unlistenPromise = listen<UninstallProgressEvent>("uninstall-progress", (event) => {
      if (event.payload.appId === app.id) {
        setProgressText(event.payload.message);
        setActivePids(event.payload.activePids);
      }
    });
    return () => {
      void unlistenPromise.then((fn) => fn());
    };
  }, [open, app]);

  const startLeftoverScan = async (targetApp: InstalledApp) => {
    const seq = ++scanSeqRef.current;
    setPhase("review");
    setScanningLeftovers(true);
    setErrorMsg(null);
    try {
      const items = await api.scanLeftovers(buildScanTarget(targetApp));
      if (seq !== scanSeqRef.current) return;
      setLeftovers(items);
      setCheckedLeftoverIds(
        new Set(items.filter((i) => i.selectedByDefault).map((i) => i.id)),
      );
    } catch (e) {
      if (seq === scanSeqRef.current) {
        setErrorMsg(`扫描残留项失败：${String(e)}`);
      }
    } finally {
      if (seq === scanSeqRef.current) setScanningLeftovers(false);
    }
  };

  const handleStartUninstall = async () => {
    if (!app) return;
    setErrorMsg(null);
    setPhase("running");
    setProgressText(
      mode === "force"
        ? "已启用强制删除，正在准备扫描关联残留…"
        : "正在启动卸载程序并挂载子进程树监控…",
    );

    try {
      const res = await api.runUninstall(app, mode);
      setUninstallMsg(res.message);
      if (!res.success && mode !== "force") {
        // 卸载未确认完成：停在失败页，不自动把活应用目录当残留扫
        setErrorMsg(res.message);
        setPhase("failed");
        return;
      }
      await startLeftoverScan(app);
    } catch (e) {
      setErrorMsg(`卸载过程异常：${String(e)}`);
      setPhase("failed");
    } finally {
      setCancelling(false);
    }
  };

  const handleExecuteCleanup = async () => {
    if (!app) return;
    const selectedItems = leftovers.filter((i) => checkedLeftoverIds.has(i.id));
    if (selectedItems.length === 0) {
      onCompleted(!scanOnly);
      onClose();
      return;
    }

    setConfirmingCleanup(false);
    setCleaning(true);
    setErrorMsg(null);
    try {
      const rep = await api.executeCleanup({
        appName: app.name,
        appSource: app.source,
        uninstallMode: mode,
        action: cleanupAction,
        terminateLockingProcesses: terminateLocks,
        scheduleRebootFallback: cleanupAction === "permanentDelete" && rebootFallback,
        items: selectedItems,
      });
      setReport(rep);
      setPhase("report");
      onCompleted(true);
    } catch (e) {
      setErrorMsg(`执行清理失败：${String(e)}`);
    } finally {
      setCleaning(false);
    }
  };

  const selectedBytes = useMemo(() => {
    return leftovers
      .filter((i) => checkedLeftoverIds.has(i.id))
      .reduce((acc, i) => acc + i.sizeBytes, 0);
  }, [leftovers, checkedLeftoverIds]);

  const selectedItems = useMemo(
    () => leftovers.filter((i) => checkedLeftoverIds.has(i.id)),
    [leftovers, checkedLeftoverIds],
  );
  // 自动结束进程时将被结束的进程（去重、排除系统关键进程）
  const processesToTerminate = useMemo(() => {
    const byPid = new Map<number, LockingProcess>();
    for (const item of selectedItems) {
      for (const proc of item.lockedBy) {
        if (!proc.isCriticalSystem) byPid.set(proc.pid, proc);
      }
    }
    return [...byPid.values()];
  }, [selectedItems]);
  const needsSecondConfirm = cleanupAction === "permanentDelete" || terminateLocks;

  const toggleItem = useCallback((id: string) => {
    setCheckedLeftoverIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }, []);

  const leftoverMenuItems: ContextMenuEntry[] = useMemo(() => {
    if (!leftoverMenu) return [];
    const item = leftoverMenu.item;
    const isChecked = checkedLeftoverIds.has(item.id);
    const isReg =
      item.kind === "registryKey" ||
      item.kind === "registryValue" ||
      item.kind === "startupEntry";
    const isFs =
      item.kind === "directory" ||
      item.kind === "file" ||
      item.kind === "shortcut";
    const copyPath = async () => {
      const fullText = item.registryValueName
        ? `${item.path}\\${item.registryValueName}`
        : item.path;
      try {
        await navigator.clipboard.writeText(fullText);
        onToast?.("已复制路径");
      } catch {
        onToast?.("复制路径失败");
      }
    };

    const entries: ContextMenuEntry[] = [
      {
        id: "toggle",
        label: isChecked ? "取消勾选" : "勾选此项",
        icon: <CheckSquare size={14} />,
        onSelect: () => toggleItem(item.id),
      },
    ];
    if (isReg) {
      entries.push({
        id: "regedit",
        label: "在注册表编辑器中定位",
        icon: <ExternalLink size={14} />,
        onSelect: () => {
          void api.openInRegedit(item.path).catch((e) => onToast?.(String(e)));
        },
      });
    } else if (isFs) {
      entries.push({
        id: "explorer",
        label: "在资源管理器中查看",
        icon: <FolderOpen size={14} />,
        onSelect: () => {
          void api.openInExplorer(item.path).catch((e) => onToast?.(String(e)));
        },
      });
    }
    entries.push({
      id: "copy-path",
      label: "复制路径",
      icon: <Copy size={14} />,
      onSelect: () => void copyPath(),
    });
    return entries;
  }, [leftoverMenu, checkedLeftoverIds, toggleItem, onToast]);

  const handleDialogClose = () => {
    const dlg = dialogRef.current;
    if (dlg) dlg.returnValue = "";
    onClose();
  };

  const canQuiet =
    !!app &&
    (app.source === "store" ||
      app.isWindowsInstaller ||
      app.quietUninstallString.length > 0);
  const canNormal = !!app && app.source !== "portable";

  return (
    <dialog
      ref={dialogRef}
      className="wizard-dialog"
      aria-labelledby="wizard-dialog-title"
      onClose={handleDialogClose}
      onCancel={(e) => {
        if (phase === "running" || cleaning) {
          e.preventDefault();
        }
      }}
    >
      <div className="dialog-header">
        <div>
          <h1 id="wizard-dialog-title" className="dialog-title">
            {app
              ? `${scanOnly ? "深度残留扫描" : modeLabel[mode]} — ${app.name}`
              : "卸载向导"}
          </h1>
          <div className="step-tabs" style={{ marginTop: 6 }}>
            <span className={`step-dot ${phase === "confirm" ? "active" : "done"}`}>
              1. 确认与锁定检测
            </span>
            <span>›</span>
            <span
              className={`step-dot ${
                phase === "running" ? "active" : phase === "review" || phase === "report" ? "done" : ""
              }`}
            >
              2. 执行卸载
            </span>
            <span>›</span>
            <span
              className={`step-dot ${
                phase === "review" ? "active" : phase === "report" ? "done" : ""
              }`}
            >
              3. 残留审查与安全清理
            </span>
            <span>›</span>
            <span className={`step-dot ${phase === "report" ? "active" : ""}`}>
              4. 结果报告
            </span>
          </div>
        </div>
        <button
          type="button"
          className="btn btn-icon btn-sm"
          aria-label="关闭弹窗"
          disabled={phase === "running" || cleaning}
          onClick={() => dialogRef.current?.close()}
        >
          <X size={15} />
        </button>
      </div>

      <div className="dialog-body">
        {errorMsg && (
          <div className="callout callout-danger">
            <AlertTriangle size={15} style={{ flexShrink: 0, marginTop: 1 }} />
            <span>{errorMsg}</span>
          </div>
        )}

        {/* PHASE 1: Confirm */}
        {phase === "confirm" && app && (
          <>
            <div>
              <div className="detail-label" style={{ marginBottom: 8 }}>
                选择卸载方式
              </div>
              <div className="mode-grid">
                <button
                  type="button"
                  className={`mode-card ${mode === "normal" ? "active" : ""}`}
                  disabled={!canNormal}
                  onClick={() => setMode("normal")}
                >
                  <strong>标准卸载</strong>
                  <span style={{ fontSize: 11.5, color: "var(--text-secondary)" }}>
                    运行软件自带卸载程序，等待子进程树完成后自动扫描残留
                  </span>
                </button>
                <button
                  type="button"
                  className={`mode-card ${mode === "quiet" ? "active" : ""}`}
                  disabled={!canQuiet}
                  onClick={() => setMode("quiet")}
                >
                  <strong>静默卸载</strong>
                  <span style={{ fontSize: 11.5, color: "var(--text-secondary)" }}>
                    优先使用 QuietUninstallString 或 MSI /qn 无界面卸载
                  </span>
                </button>
                <button
                  type="button"
                  className={`mode-card danger ${mode === "force" ? "active" : ""}`}
                  onClick={() => setMode("force")}
                >
                  <strong>强制删除</strong>
                  <span style={{ fontSize: 11.5, color: "var(--text-secondary)" }}>
                    跳过可能损坏的卸载器，直接检测进程并扫描所有关联残留
                  </span>
                </button>
              </div>
            </div>

            {app.keepRecommended && (
              <div className="callout callout-warn">
                <AlertTriangle size={16} style={{ flexShrink: 0, marginTop: 1 }} />
                <span>
                  <strong>建议保留：</strong>{app.summary}
                </span>
              </div>
            )}

            <div className="callout callout-info">
              <ShieldCheck size={16} style={{ flexShrink: 0, marginTop: 1 }} />
              <span>
                默认安全优先策略：所有注册表删除前自动导出 <code>.reg</code> 备份；文件默认移入本地隔离区（支持一键还原），不会直接永久粉碎。
              </span>
            </div>

            <div className="card" style={{ padding: 12 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <span className="detail-label">占用进程预检</span>
                {checkingLocks && <Loader2 size={13} className="spin" />}
              </div>
              {checkingLocks ? (
                <span style={{ color: "var(--text-muted)", fontSize: 12 }}>
                  正在通过 Windows Restart Manager 检测文件锁定…
                </span>
              ) : lockingProcesses.length === 0 ? (
                <span style={{ color: "var(--success)", fontSize: 12 }}>
                  未检测到明显占用该安装目录的运行中进程。
                </span>
              ) : (
                <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                  {lockingProcesses.map((p) => (
                    <div
                      key={p.pid}
                      style={{
                        display: "flex",
                        justifyContent: "space-between",
                        fontSize: 12,
                        padding: "6px 8px",
                        background: "var(--bg-elevated)",
                        borderRadius: 6,
                      }}
                    >
                      <span style={{ display: "flex", alignItems: "center", gap: 6 }}>
                        <Lock size={12} color="var(--warning)" />
                        <strong>{p.name}</strong> (PID {p.pid})
                      </span>
                      <span className={`badge ${p.isCriticalSystem ? "badge-high" : "badge-medium"}`}>
                        {p.isCriticalSystem ? "系统关键进程·保护" : "清理时可结束"}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </>
        )}

        {/* PHASE 2: Running */}
        {phase === "running" && (
          <div className="empty-state" style={{ padding: "48px 24px" }}>
            <Loader2 size={36} className="spin" style={{ color: "var(--accent)" }} />
            <div style={{ fontSize: 15, fontWeight: 600, color: "var(--text-primary)" }}>
              {progressText || "正在执行卸载…"}
            </div>
            <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
              {activePids.length > 0
                ? `正在跟踪进程树 PID: ${activePids.join(", ")}`
                : "请在卸载程序窗口中完成操作，结束后将自动进入残留扫描。"}
            </div>
          </div>
        )}

        {phase === "failed" && (
          <div className="empty-state" style={{ padding: "40px 24px" }}>
            <AlertTriangle size={34} color="var(--danger)" />
            <div style={{ fontSize: 15, fontWeight: 600, color: "var(--text-primary)" }}>
              卸载未确认完成
            </div>
            <div style={{ fontSize: 12, color: "var(--text-secondary)", maxWidth: 520 }}>
              软件可能仍在使用中。默认不扫描残留；如确认已手动卸载完成，
              可继续扫描，但请逐项核对，不要勾选仍在使用的目录与数据。
            </div>
          </div>
        )}

        {/* PHASE 3: Review leftovers */}
        {phase === "review" && (
          <>
            {uninstallMsg && (
              <div className="callout callout-info">
                <CheckCircle2 size={15} style={{ flexShrink: 0, marginTop: 1 }} />
                <span>{uninstallMsg}</span>
              </div>
            )}

            {scanningLeftovers ? (
              <div className="empty-state" style={{ padding: "40px 24px" }}>
                <Loader2 size={30} className="spin" style={{ color: "var(--accent)" }} />
                <div>正在深度扫描安装目录、AppData、快捷方式、注册表与计划任务残留…</div>
              </div>
            ) : leftovers.length === 0 ? (
              <div className="empty-state" style={{ padding: "36px 24px" }}>
                <CheckCircle2 size={36} style={{ color: "var(--success)" }} />
                <div style={{ fontSize: 15, fontWeight: 600, color: "var(--text-primary)" }}>
                  非常干净，未发现关联残留项
                </div>
                <div style={{ fontSize: 12 }}>
                  受保护的系统目录与低风险泛用词已在扫描引擎中自动排除。
                </div>
              </div>
            ) : (
              <>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8 }}>
                  <div style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>
                    共发现 <strong>{leftovers.length}</strong> 项残留 · 已勾选{" "}
                    <strong>{checkedLeftoverIds.size}</strong> 项（约{" "}
                    <strong>{formatBytes(selectedBytes)}</strong>）
                    <span className="hint-inline" style={{ marginLeft: 8 }}>
                      右键单条可定位或复制路径
                    </span>
                  </div>
                  <div style={{ display: "flex", gap: 6 }}>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() =>
                        setCheckedLeftoverIds(
                          new Set(leftovers.filter((i) => i.confidence === "high").map((i) => i.id)),
                        )
                      }
                    >
                      仅选高置信
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => setCheckedLeftoverIds(new Set(leftovers.map((i) => i.id)))}
                    >
                      全选
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => setCheckedLeftoverIds(new Set())}
                    >
                      清空
                    </button>
                  </div>
                </div>

                <div
                  className="leftover-list"
                  onScroll={() => {
                    if (leftoverMenu) setLeftoverMenu(null);
                  }}
                >
                  {leftovers.map((item) => {
                    const checked = checkedLeftoverIds.has(item.id);
                    return (
                      <label
                        key={item.id}
                        className={`leftover-row ${checked ? "checked" : ""}`}
                        style={{ cursor: "pointer" }}
                        onContextMenu={(e) => {
                          e.preventDefault();
                          setLeftoverMenu({ item, x: e.clientX, y: e.clientY });
                        }}
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => toggleItem(item.id)}
                          style={{ marginTop: 3 }}
                        />
                        <div style={{ minWidth: 0 }}>
                          <div style={{ display: "flex", gap: 6, alignItems: "center", flexWrap: "wrap", marginBottom: 3 }}>
                            <span className="badge badge-muted">{kindLabel[item.kind]}</span>
                            <span className={`badge badge-${item.confidence}`}>
                              {confidenceLabel[item.confidence]}
                            </span>
                            {item.lockedBy.length > 0 && (
                              <span className="badge badge-medium">
                                <Lock size={10} /> {item.lockedBy.length} 个进程占用
                              </span>
                            )}
                          </div>
                          <div className="leftover-path">
                            {item.path}
                            {item.registryValueName ? ` → [${item.registryValueName}]` : ""}
                          </div>
                          <div className="leftover-reason">命中原因：{item.reason}</div>
                        </div>
                        <div style={{ fontSize: 12, color: "var(--text-secondary)", fontVariantNumeric: "tabular-nums" }}>
                          {item.sizeBytes > 0 ? formatBytes(item.sizeBytes) : "—"}
                        </div>
                      </label>
                    );
                  })}
                </div>

                <div className="card" style={{ padding: 12, gap: 10 }}>
                  <div className="detail-label">清理安全策略</div>
                  <div style={{ display: "flex", gap: 14, flexWrap: "wrap" }}>
                    <label className="toggle-label">
                      <input
                        type="radio"
                        name="cleanupAction"
                        checked={cleanupAction === "quarantine"}
                        onChange={() => setCleanupAction("quarantine")}
                      />
                      安全移入隔离区 + .reg 备份（推荐）
                    </label>
                    <label className="toggle-label">
                      <input
                        type="radio"
                        name="cleanupAction"
                        checked={cleanupAction === "recycleBin"}
                        onChange={() => setCleanupAction("recycleBin")}
                      />
                      移入系统回收站
                    </label>
                    <label className="toggle-label" style={{ color: "var(--danger)" }}>
                      <input
                        type="radio"
                        name="cleanupAction"
                        checked={cleanupAction === "permanentDelete"}
                        onChange={() => setCleanupAction("permanentDelete")}
                      />
                      永久直接删除
                    </label>
                  </div>
                  <div style={{ display: "flex", gap: 16, flexWrap: "wrap" }}>
                    <label className="toggle-label">
                      <input
                        type="checkbox"
                        checked={terminateLocks}
                        onChange={(e) => setTerminateLocks(e.target.checked)}
                      />
                      遇到占用自动结束非系统进程后重试
                    </label>
                    <label
                      className="toggle-label"
                      style={cleanupAction !== "permanentDelete" ? { opacity: 0.5 } : undefined}
                      title={
                        cleanupAction !== "permanentDelete"
                          ? "仅永久删除模式可用：隔离/回收站模式不会改用重启永久删除"
                          : undefined
                      }
                    >
                      <input
                        type="checkbox"
                        checked={cleanupAction === "permanentDelete" && rebootFallback}
                        disabled={cleanupAction !== "permanentDelete"}
                        onChange={(e) => setRebootFallback(e.target.checked)}
                      />
                      顽固锁定文件计划下次重启后删除（仅永久删除模式）
                    </label>
                  </div>
                </div>

                {confirmingCleanup && needsSecondConfirm && (
                  <div className="card" style={{ padding: 12, gap: 10, borderColor: "var(--danger)" }}>
                    <div className="callout callout-danger">
                      <AlertTriangle size={15} style={{ flexShrink: 0, marginTop: 1 }} />
                      <span>
                        {cleanupAction === "permanentDelete" && (
                          <>
                            即将<strong>永久删除</strong>以下 {selectedItems.length} 项
                            （约 {formatBytes(selectedBytes)}），不进隔离区、不可还原。
                            注册表与计划任务仍会先备份。
                          </>
                        )}
                        {terminateLocks && (
                          <>
                            {" "}遇到占用时将自动结束
                            {processesToTerminate.length > 0
                              ? `以下进程：${processesToTerminate.map((proc) => `${proc.name} (PID ${proc.pid})`).join("、")}`
                              : "占用所选项目的非系统进程（当前未检测到具体进程，执行时按占用情况处理）"}
                            ，未保存的数据可能丢失。
                          </>
                        )}
                        {cleanupAction === "permanentDelete" && rebootFallback && (
                          <> 仍被锁定的文件将计划下次重启时永久删除。</>
                        )}
                      </span>
                    </div>
                    <div className="leftover-list" style={{ maxHeight: 180, overflowY: "auto" }}>
                      {selectedItems.map((item) => (
                        <div
                          key={item.id}
                          className="leftover-row"
                          style={{ gridTemplateColumns: "1fr auto", padding: "7px 10px" }}
                        >
                          <span className="leftover-path">
                            {item.path}
                            {item.registryValueName ? ` → [${item.registryValueName}]` : ""}
                          </span>
                          <span className="badge badge-muted">{kindLabel[item.kind]}</span>
                        </div>
                      ))}
                    </div>
                    <div style={{ display: "flex", gap: 8, justifyContent: "flex-end" }}>
                      <button type="button" className="btn" disabled={cleaning} onClick={() => setConfirmingCleanup(false)}>
                        返回修改
                      </button>
                      <button
                        type="button"
                        className="btn btn-danger"
                        disabled={cleaning}
                        onClick={() => void handleExecuteCleanup()}
                      >
                        {cleaning ? (
                          <>
                            <Loader2 size={13} className="spin" /> 处理中…
                          </>
                        ) : (
                          `确认执行 (${selectedItems.length})`
                        )}
                      </button>
                    </div>
                  </div>
                )}
              </>
            )}
          </>
        )}

        {/* PHASE 4: Report */}
        {phase === "report" && report && (
          <>
            <div className="callout callout-success">
              <CheckCircle2 size={18} style={{ flexShrink: 0, marginTop: 1 }} />
              <div>
                <strong>清理完成</strong>：成功处理 {report.succeededCount} 项
                {report.scheduledRebootCount > 0
                  ? ` · 计划重启删除 ${report.scheduledRebootCount} 项`
                  : ""}
                {report.skippedCount > 0 ? ` · 安全护栏拦截 ${report.skippedCount} 项` : ""}
                {report.failedCount > 0 ? ` · 失败 ${report.failedCount} 项` : ""}
                ，预计释放/隔离约 <strong>{formatBytes(report.totalFreedBytes)}</strong>。
              </div>
            </div>

            {report.quarantineDir && (
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                <span style={{ fontSize: 12, color: "var(--text-secondary)", wordBreak: "break-all" }}>
                  隔离区目录：<code>{report.quarantineDir}</code>
                </span>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => void api.openInExplorer(report.quarantineDir)}
                >
                  <FolderOpen size={12} /> 打开
                </button>
              </div>
            )}
            {report.regBackupDir && (
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                <span style={{ fontSize: 12, color: "var(--text-secondary)", wordBreak: "break-all" }}>
                  注册表备份：<code>{report.regBackupDir}</code>
                </span>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => void api.openInExplorer(report.regBackupDir)}
                >
                  <FolderOpen size={12} /> 打开
                </button>
              </div>
            )}

            <div className="leftover-list">
              {report.outcomes.map((o) => (
                <div
                  key={o.itemId}
                  className="leftover-row"
                  style={{ gridTemplateColumns: "1fr auto" }}
                >
                  <div style={{ minWidth: 0 }}>
                    <div className="leftover-path">{o.originalPath}</div>
                    {o.error && <div className="leftover-reason">{o.error}</div>}
                  </div>
                  <span
                    className={`badge ${
                      o.status === "failed"
                        ? "badge-high"
                        : o.status === "scheduledForReboot" || o.status === "skippedProtected"
                          ? "badge-medium"
                          : "badge-success"
                    }`}
                  >
                    {statusLabel[o.status]}
                  </span>
                </div>
              ))}
            </div>
          </>
        )}
      </div>

      <div className="dialog-footer">
        <div style={{ fontSize: 12, color: "var(--text-muted)" }}>
          {phase === "confirm" && mode === "force" && "强制删除模式不会执行原卸载器，建议核查勾选后再清理。"}
          {phase === "review" && "已勾选项目才会执行处理，未勾选项将保留。"}
          {phase === "report" && "如发生误删，可在「隔离区与回滚中心」一键还原。"}
        </div>
        <div style={{ display: "flex", gap: 8 }}>
          {phase === "confirm" && (
            <>
              <button
                type="button"
                className="btn"
                autoFocus
                onClick={() => dialogRef.current?.close()}
              >
                取消
              </button>
              <button
                type="button"
                className={`btn ${mode === "force" ? "btn-danger" : "btn-primary"}`}
                onClick={() => void handleStartUninstall()}
              >
                {mode === "force" ? "开始强制扫描" : "开始卸载"}
              </button>
            </>
          )}
          {phase === "running" && app && (
            <button
              type="button"
              className="btn btn-danger"
              disabled={cancelling}
              onClick={() => {
                setCancelling(true);
                void api.cancelUninstall(app.id).catch(() => undefined);
              }}
            >
              {cancelling ? "正在取消…" : "取消当前卸载"}
            </button>
          )}
          {phase === "failed" && app && (
            <>
              <button
                type="button"
                className="btn"
                onClick={() => dialogRef.current?.close()}
              >
                关闭
              </button>
              <button
                type="button"
                className="btn btn-ghost-danger"
                onClick={() => void startLeftoverScan(app)}
              >
                已确认卸载完成，继续扫描残留
              </button>
            </>
          )}
          {phase === "review" && (
            <>
              <button
                type="button"
                className="btn"
                disabled={cleaning}
                onClick={() => {
                  onCompleted(!scanOnly);
                  dialogRef.current?.close();
                }}
              >
                暂不清理并关闭
              </button>
              {leftovers.length > 0 && (
                <button
                  type="button"
                  className={`btn ${cleanupAction === "permanentDelete" ? "btn-danger" : "btn-primary"}`}
                  disabled={cleaning || scanningLeftovers || checkedLeftoverIds.size === 0}
                  onClick={() => {
                    if (needsSecondConfirm && !confirmingCleanup) {
                      setConfirmingCleanup(true);
                    } else {
                      void handleExecuteCleanup();
                    }
                  }}
                >
                  {cleaning ? (
                    <>
                      <Loader2 size={13} className="spin" /> 处理中…
                    </>
                  ) : (
                    needsSecondConfirm && !confirmingCleanup
                      ? `核对并清理所选 (${checkedLeftoverIds.size})`
                      : `清理所选 (${checkedLeftoverIds.size})`
                  )}
                </button>
              )}
            </>
          )}
          {phase === "report" && (
            <>
              <button
                type="button"
                className="btn"
                onClick={() => {
                  dialogRef.current?.close();
                  onOpenVault();
                }}
              >
                <History size={13} /> 前往回滚中心
              </button>
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => dialogRef.current?.close()}
              >
                完成
              </button>
            </>
          )}
        </div>
      </div>

      {leftoverMenu && (
        <ContextMenu
          header={kindLabel[leftoverMenu.item.kind]}
          x={leftoverMenu.x}
          y={leftoverMenu.y}
          items={leftoverMenuItems}
          onClose={() => setLeftoverMenu(null)}
        />
      )}
    </dialog>
  );
}
