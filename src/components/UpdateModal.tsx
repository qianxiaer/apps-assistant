import { useCallback, useEffect, useState } from "react";
import {
  AlertCircle,
  ArrowUpCircle,
  CheckCircle2,
  Download,
  ExternalLink,
  Loader2,
  RefreshCw,
  ShieldCheck,
  X,
} from "lucide-react";
import { api } from "../api";
import type {
  AppVersionInfo,
  UpdateCheckResult,
  UpdateProgressEvent,
} from "../types";
import { formatBytes } from "../utils";

interface UpdateModalProps {
  open: boolean;
  versionInfo: AppVersionInfo;
  initialResult: UpdateCheckResult | null;
  busyReason: string | null;
  onClose: () => void;
  onResultChange: (result: UpdateCheckResult | null) => void;
  onToast: (msg: string) => void;
}

function formatPublishedAt(raw: string): string {
  if (!raw) return "";
  const dt = new Date(raw);
  if (Number.isNaN(dt.getTime())) return raw;
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${dt.getFullYear()}-${pad(dt.getMonth() + 1)}-${pad(dt.getDate())} ${pad(dt.getHours())}:${pad(dt.getMinutes())}`;
}

export function UpdateModal({
  open,
  versionInfo,
  initialResult,
  busyReason,
  onClose,
  onResultChange,
  onToast,
}: UpdateModalProps) {
  const [checking, setChecking] = useState(false);
  const [applying, setApplying] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [result, setResult] = useState<UpdateCheckResult | null>(initialResult);
  const [error, setError] = useState<string | null>(null);
  const [applyMessage, setApplyMessage] = useState<string | null>(null);
  const [progress, setProgress] = useState<UpdateProgressEvent | null>(null);

  useEffect(() => {
    setResult(initialResult);
  }, [initialResult]);

  useEffect(() => {
    if (!open) return;
    let active = true;
    const unlistenPromise = api.onUpdateProgress((evt) => {
      if (!active) return;
      setProgress(evt);
    });
    return () => {
      active = false;
      void unlistenPromise.then((fn) => fn());
    };
  }, [open]);

  const runCheck = useCallback(async () => {
    setChecking(true);
    setError(null);
    setApplyMessage(null);
    try {
      const info = await api.checkForUpdates();
      setResult(info);
      onResultChange(info);
    } catch (e) {
      setError(String(e));
    } finally {
      setChecking(false);
    }
  }, [onResultChange]);

  // 每次打开弹窗时，若尚未拿到检查结果且不在下载中，自动触发一次检查
  useEffect(() => {
    if (!open || applying || checking || result) return;
    void runCheck();
  }, [open, applying, checking, result, runCheck]);

  // 支持 ESC 关闭（下载/安装期间拦截）
  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        if (applying) {
          onToast("正在下载或安装更新，请先取消下载后再关闭窗口");
          return;
        }
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, applying, onClose, onToast]);

  const handleApplyUpdate = useCallback(async () => {
    if (applying || busyReason) return;
    setApplying(true);
    setCancelling(false);
    setError(null);
    setApplyMessage(null);
    setProgress({
      phase: "verifying",
      downloadedBytes: 0,
      totalBytes: result?.assetSize ?? 0,
      percent: 0,
      speedBps: 0,
      message: "正在准备更新校验…",
    });
    try {
      const applied = await api.downloadAndInstallUpdate();
      setApplyMessage(applied.message);
      if (!applied.restarting) {
        onToast(applied.message);
      }
    } catch (e) {
      setError(String(e));
      setProgress(null);
    } finally {
      setApplying(false);
      setCancelling(false);
    }
  }, [applying, busyReason, result?.assetSize, onToast]);

  const handleCancel = useCallback(async () => {
    if (!applying || cancelling) return;
    setCancelling(true);
    try {
      await api.cancelUpdateDownload();
    } catch {
      // 忽略取消指令异常，由主流程报错收尾
    }
  }, [applying, cancelling]);

  const handleOpenReleasePage = useCallback(() => {
    if (!result?.htmlUrl) return;
    void api.openReleasePage(result.htmlUrl).catch((e) => onToast(String(e)));
  }, [result?.htmlUrl, onToast]);

  const handleClose = useCallback(() => {
    if (applying) {
      onToast("正在下载或安装更新，请先取消下载后再关闭窗口");
      return;
    }
    onClose();
  }, [applying, onClose, onToast]);

  if (!open) return null;

  const isDownloading = applying && progress?.phase === "downloading";
  const currentDisplayVersion = result?.currentVersion || versionInfo.version;
  const strategyLabel =
    result?.strategy === "hotReplace"
      ? "裸程序热替换"
      : result?.strategy === "installer"
        ? "安装包覆盖升级"
        : null;

  return (
    <div
      className="disk-modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="update-modal-title"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) handleClose();
      }}
    >
      <div className="panel update-modal">
        <div className="update-modal-header">
          <div className="update-modal-title-row">
            <span className="update-modal-icon" aria-hidden="true">
              <ArrowUpCircle size={18} />
            </span>
            <div>
              <h2 id="update-modal-title" className="update-modal-title">
                软件更新
              </h2>
              <div className="update-modal-sub">
                当前版本 v{currentDisplayVersion}
                {versionInfo.isDebug ? "（开发构建）" : ""}
              </div>
            </div>
          </div>
          <button
            type="button"
            className="btn-icon"
            aria-label="关闭更新窗口"
            disabled={applying}
            onClick={handleClose}
          >
            <X size={16} />
          </button>
        </div>

        <div className="update-modal-body">
          {checking && (
            <div className="update-state-card">
              <Loader2 size={18} className="spin" style={{ color: "var(--accent)" }} />
              <span>正在检查最新版本，请稍候…</span>
            </div>
          )}

          {!checking && error && (
            <div className="update-alert update-alert-danger" role="alert">
              <AlertCircle size={16} />
              <div className="update-alert-content">
                <div className="update-alert-title">更新操作失败</div>
                <div className="update-alert-desc">{error}</div>
              </div>
            </div>
          )}

          {!checking && applyMessage && (
            <div className="update-alert update-alert-success" role="status">
              <CheckCircle2 size={16} />
              <div className="update-alert-content">
                <div className="update-alert-title">校验完成</div>
                <div className="update-alert-desc">{applyMessage}</div>
              </div>
            </div>
          )}

          {!checking && result && !result.hasUpdate && (
            <div className="update-alert update-alert-success">
              <CheckCircle2 size={16} />
              <div className="update-alert-content">
                <div className="update-alert-title">当前已是最新版本</div>
                <div className="update-alert-desc">
                  本机版本 v{result.currentVersion}，远端最新发布 {result.latestTag}。
                </div>
              </div>
            </div>
          )}

          {!checking && result && result.hasUpdate && (
            <div className="update-release-card">
              <div className="update-release-top">
                <div className="update-version-badges">
                  <span className="update-badge-ver">v{result.currentVersion}</span>
                  <span className="disk-muted">→</span>
                  <span className="update-badge-ver is-new">{result.latestTag}</span>
                  {strategyLabel && (
                    <span className="update-badge-mode">{strategyLabel}</span>
                  )}
                </div>
                {result.publishedAt && (
                  <span className="disk-muted update-published">
                    {formatPublishedAt(result.publishedAt)}
                  </span>
                )}
              </div>

              <div className="update-release-meta">
                {result.assetName && (
                  <span>
                    更新文件：<code>{result.assetName}</code>
                    {result.assetSize > 0 ? `（${formatBytes(result.assetSize)}）` : ""}
                  </span>
                )}
                <span className="update-security-tag">
                  <ShieldCheck size={13} /> SHA-256 与 PE 版本资源强校验
                </span>
              </div>

              {result.notice && (
                <div className="update-alert update-alert-warning">
                  <AlertCircle size={15} />
                  <div className="update-alert-desc">{result.notice}</div>
                </div>
              )}

              {busyReason && (
                <div className="update-alert update-alert-warning">
                  <AlertCircle size={15} />
                  <div className="update-alert-desc">{busyReason}</div>
                </div>
              )}

              <div className="update-notes-label">
                {result.releaseName ? `${result.releaseName} 更新说明` : "更新说明"}
              </div>
              <pre className="update-notes-box">
                {result.releaseNotes.trim() || "本次发布未填写详细更新说明。"}
              </pre>
            </div>
          )}

          {applying && progress && (
            <div className="update-progress-wrap" aria-live="polite">
              <div className="disk-progress" style={{ marginBottom: 6 }}>
                <div
                  className="disk-progress-bar"
                  style={{ width: `${Math.max(2, progress.percent)}%` }}
                />
                <span>
                  {progress.message}
                  {progress.phase === "downloading" && progress.totalBytes > 0
                    ? `（${formatBytes(progress.downloadedBytes)} / ${formatBytes(progress.totalBytes)}，${progress.percent}%${progress.speedBps > 0 ? ` · ${formatBytes(progress.speedBps)}/s` : ""}）`
                    : progress.phase === "downloading"
                      ? `（${formatBytes(progress.downloadedBytes)}${progress.speedBps > 0 ? ` · ${formatBytes(progress.speedBps)}/s` : ""}）`
                      : ""}
                </span>
              </div>
            </div>
          )}

          <div className="update-source-hint">
            免令牌更新源：{versionInfo.latestFeedUrl}
          </div>
        </div>

        <div className="update-modal-footer">
          <div className="update-footer-left">
            {result?.htmlUrl && (
              <button
                type="button"
                className="btn btn-sm"
                onClick={handleOpenReleasePage}
              >
                <ExternalLink size={13} /> 查看发布页
              </button>
            )}
          </div>
          <div className="update-footer-right">
            {applying && isDownloading ? (
              <button
                type="button"
                className="btn"
                disabled={cancelling}
                onClick={() => void handleCancel()}
              >
                {cancelling ? "正在取消…" : "取消下载"}
              </button>
            ) : (
              <button
                type="button"
                className="btn"
                disabled={checking || applying}
                onClick={() => void runCheck()}
              >
                <RefreshCw size={13} className={checking ? "spin" : undefined} />
                重新检查
              </button>
            )}

            {result?.hasUpdate && result.canInstall && (
              <button
                type="button"
                className="btn btn-primary"
                disabled={checking || applying || Boolean(busyReason)}
                onClick={() => void handleApplyUpdate()}
              >
                {applying ? (
                  <>
                    <Loader2 size={13} className="spin" />
                    {progress?.phase === "verifying"
                      ? "校验中…"
                      : progress?.phase === "installing" || progress?.phase === "restarting"
                        ? "正在重启…"
                        : "下载中…"}
                  </>
                ) : (
                  <>
                    <Download size={13} /> 一键下载并重启更新
                  </>
                )}
              </button>
            )}

            <button
              type="button"
              className="btn"
              disabled={applying}
              onClick={handleClose}
            >
              关闭
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
