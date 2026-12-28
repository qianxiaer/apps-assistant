import { AlertTriangle, Copy, ExternalLink, Flame, FolderOpen, Search, Trash2, X } from "lucide-react";
import { api } from "../api";
import type { InstalledApp } from "../types";
import { avatarColor, categoryLabel, formatBytes, sourceLabel } from "../utils";

interface AppDetailPanelProps {
  app: InstalledApp;
  onClose: () => void;
  onUninstall: (app: InstalledApp) => void;
  onForceDelete: (app: InstalledApp) => void;
  onScanOnly: (app: InstalledApp) => void;
  onToast: (msg: string) => void;
}

export function AppDetailPanel({
  app,
  onClose,
  onUninstall,
  onForceDelete,
  onScanOnly,
  onToast,
}: AppDetailPanelProps) {
  const initial = (app.name.trim()[0] || "A").toUpperCase();

  const copyText = async (text: string, label: string) => {
    try {
      await navigator.clipboard.writeText(text);
      onToast(`已复制${label}`);
    } catch {
      onToast(`复制${label}失败`);
    }
  };

  return (
    <aside className="detail-panel" aria-label="软件详情">
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
        <span className="detail-label">软件详情</span>
        <button
          type="button"
          className="btn btn-icon btn-sm"
          onClick={onClose}
          aria-label="关闭详情面板"
        >
          <X size={14} />
        </button>
      </div>

      <div className="detail-header">
        <div className="detail-avatar" style={{ background: avatarColor(app.name) }}>
          {initial}
        </div>
        <div style={{ minWidth: 0, flex: 1 }}>
          <div className="detail-title">{app.name}</div>
          <div className="detail-sub">{app.publisher || "未知发布商"}</div>
          <div style={{ display: "flex", gap: 6, marginTop: 6, flexWrap: "wrap" }}>
            <span className={`badge badge-cat-${app.category}`}>{categoryLabel[app.category]}</span>
            <span className={`badge badge-${app.source}`}>{sourceLabel[app.source]}</span>
            <span className="badge badge-muted">{app.arch.toUpperCase()}</span>
            {app.keepRecommended && <span className="badge badge-keep">建议保留</span>}
            {app.isWindowsInstaller && <span className="badge badge-muted">MSI</span>}
            {app.quietUninstallString && <span className="badge badge-success">支持静默</span>}
          </div>
        </div>
      </div>

      {app.keepRecommended ? (
        <div className="callout callout-warn">
          <AlertTriangle size={15} style={{ flexShrink: 0, marginTop: 1 }} />
          <span>{app.summary}</span>
        </div>
      ) : (
        <div
          style={{
            fontSize: 12.5,
            lineHeight: 1.5,
            color: app.summary === "暂无说明" ? "var(--text-muted)" : "var(--text-secondary)",
            padding: "8px 10px",
            borderRadius: "var(--radius-sm)",
            background: "var(--bg-elevated)",
            border: "1px solid var(--border)",
          }}
        >
          {app.summary}
        </div>
      )}

      <div className="detail-actions">
        <button
          type="button"
          className="btn btn-primary"
          onClick={() => onUninstall(app)}
        >
          <Trash2 size={14} /> 卸载并扫残留
        </button>
        <button
          type="button"
          className="btn btn-ghost-danger"
          onClick={() => onForceDelete(app)}
        >
          <Flame size={14} /> 强制删除
        </button>
      </div>

      <button type="button" className="btn" onClick={() => onScanOnly(app)}>
        <Search size={14} /> 仅扫描关联残留项
      </button>

      <div className="detail-section">
        <div className="meta-grid">
          <div className="meta-item">
            <span className="detail-label">版本</span>
            <span className="meta-val">{app.version || "—"}</span>
          </div>
          <div className="meta-item">
            <span className="detail-label">估算体积</span>
            <span className="meta-val">{formatBytes(app.estimatedSizeBytes)}</span>
          </div>
          <div className="meta-item">
            <span className="detail-label">安装日期</span>
            <span className="meta-val">{app.installDate || "—"}</span>
          </div>
          <div className="meta-item">
            <span className="detail-label">注册表视图</span>
            <span className="meta-val">
              {app.registryHive ? `${app.registryHive} (${app.registryView || "64"}位)` : "—"}
            </span>
          </div>
        </div>
      </div>

      {app.installLocation && (
        <div className="detail-section">
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <span className="detail-label">安装目录</span>
            <div style={{ display: "flex", gap: 4 }}>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => copyText(app.installLocation, "安装路径")}
                title="复制路径"
              >
                <Copy size={11} />
              </button>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() =>
                  api
                    .openInExplorer(app.installLocation)
                    .catch((e) => onToast(String(e)))
                }
                title="在资源管理器打开"
              >
                <FolderOpen size={11} /> 打开
              </button>
            </div>
          </div>
          <div className="mono-box">{app.installLocation}</div>
        </div>
      )}

      {app.registryFullPath && (
        <div className="detail-section">
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <span className="detail-label">卸载注册表项</span>
            <div style={{ display: "flex", gap: 4 }}>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => copyText(app.registryFullPath, "注册表路径")}
              >
                <Copy size={11} />
              </button>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() =>
                  api
                    .openInRegedit(app.registryFullPath)
                    .catch((e) => onToast(String(e)))
                }
              >
                <ExternalLink size={11} /> 定位
              </button>
            </div>
          </div>
          <div className="mono-box">{app.registryFullPath}</div>
        </div>
      )}

      {app.uninstallString && (
        <div className="detail-section">
          <span className="detail-label">卸载命令</span>
          <div className="mono-box">{app.uninstallString}</div>
        </div>
      )}

      {app.packageFullName && (
        <div className="detail-section">
          <span className="detail-label">Store 应用包名</span>
          <div className="mono-box">{app.packageFullName}</div>
        </div>
      )}
    </aside>
  );
}
