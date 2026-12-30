import { useCallback, useEffect, useRef, useState } from "react";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { open } from "@tauri-apps/plugin-dialog";
import { FileBox, Flame, FolderSearch, Loader2, ShieldAlert } from "lucide-react";
import { api } from "../api";
import type { InstalledApp } from "../types";
import { formatBytes } from "../utils";

interface ForceShredderViewProps {
  active: boolean;
  initialTargetPath?: string | null;
  onInitialTargetConsumed?: () => void;
  onLaunchForceWizard: (app: InstalledApp) => void;
  onToast: (msg: string) => void;
}

export function ForceShredderView({
  active,
  initialTargetPath,
  onInitialTargetConsumed,
  onLaunchForceWizard,
  onToast,
}: ForceShredderViewProps) {
  const [target, setTarget] = useState<InstalledApp | null>(null);
  const [loading, setLoading] = useState(false);
  const [dragging, setDragging] = useState(false);
  const inspectSeqRef = useRef(0);
  const activeRef = useRef(active);
  activeRef.current = active;

  const inspectPath = useCallback(
    async (path: string) => {
      const seq = ++inspectSeqRef.current;
      setLoading(true);
      try {
        const inspected = await api.inspectCustomTarget(path);
        if (seq === inspectSeqRef.current) setTarget(inspected);
      } catch (e) {
        if (seq === inspectSeqRef.current) onToast(String(e));
      } finally {
        if (seq === inspectSeqRef.current) setLoading(false);
      }
    },
    [onToast],
  );

  // 从系统右键（--shred "<path>"）启动直达时自动分析目标
  useEffect(() => {
    if (!initialTargetPath) return;
    onInitialTargetConsumed?.();
    void inspectPath(initialTargetPath);
  }, [initialTargetPath, onInitialTargetConsumed, inspectPath]);

  // Tauri 原生拖放：仅本 tab 激活时响应（组件切 tab 保持挂载，
  // 不加守卫会在其他页面拖文件也误触发）。多文件只取第一个。
  useEffect(() => {
    let unlisten: (() => void) | undefined;
    let disposed = false;
    getCurrentWebview()
      .onDragDropEvent((event) => {
        if (!activeRef.current) return;
        const payload = event.payload;
        if (payload.type === "enter" || payload.type === "over") {
          setDragging(true);
        } else if (payload.type === "leave") {
          setDragging(false);
        } else if (payload.type === "drop") {
          setDragging(false);
          const [first, ...rest] = payload.paths;
          if (!first) return;
          if (rest.length > 0) onToast("一次只能分析一个目标，已取第一个");
          void inspectPath(first);
        }
      })
      .then((fn) => {
        if (disposed) fn();
        else unlisten = fn;
      })
      .catch(() => {
        // 浏览器预览无 Tauri 拖放，按钮选择仍可用
      });
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, [inspectPath, onToast]);

  const pickTarget = async (directory: boolean) => {
    try {
      const selected = await open({
        directory,
        multiple: false,
        title: directory ? "选择绿色软件或残留文件夹" : "选择软件主程序 (.exe)",
        filters: directory ? undefined : [{ name: "可执行文件", extensions: ["exe"] }],
      });
      if (!selected || typeof selected !== "string") return;
      await inspectPath(selected);
    } catch (e) {
      onToast(String(e));
    }
  };

  return (
    <div className="page-scroll">
      <div className="page-header">
        <div>
          <h1 className="page-title">绿色软件 / 残留目录强删</h1>
          <p className="page-desc">
            针对无卸载记录的绿色便携软件、损坏残留目录或遗留程序文件夹，执行占用检测、关联残留扫描与安全隔离清理。
          </p>
        </div>
      </div>

      <div className={`card drop-card${dragging ? " drop-card-active" : ""}`}>
        <FolderSearch size={42} style={{ color: "var(--accent)", opacity: 0.9 }} />
        <div style={{ fontSize: 16, fontWeight: 700 }}>选择或拖入要分析与强删的目标</div>
        <div style={{ color: "var(--text-secondary)", maxWidth: 480, lineHeight: 1.55 }}>
          内置受保护路径护栏，自动拦截 Windows、Program Files 根目录、Users 与 AppData 根路径等系统核心目录，防止误删。
        </div>
        <div style={{ display: "flex", gap: 10, marginTop: 6 }}>
          <button
            type="button"
            className="btn btn-primary"
            disabled={loading}
            onClick={() => void pickTarget(true)}
          >
            {loading ? <Loader2 size={14} className="spin" /> : <FolderSearch size={14} />}
            选择文件夹
          </button>
          <button
            type="button"
            className="btn"
            disabled={loading}
            onClick={() => void pickTarget(false)}
          >
            <FileBox size={14} /> 选择可执行文件 (.exe)
          </button>
        </div>
      </div>

      {target && (
        <div className="card">
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12 }}>
            <div>
              <div style={{ fontSize: 15, fontWeight: 700 }}>{target.name}</div>
              <div style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 2 }}>
                预计体积（逻辑大小）：<strong>{formatBytes(target.estimatedSizeBytes)}</strong>
              </div>
            </div>
            <button
              type="button"
              className="btn btn-danger"
              onClick={() => onLaunchForceWizard(target)}
            >
              <Flame size={14} /> 扫描残留并强制清理
            </button>
          </div>
          <div className="mono-box">{target.installLocation}</div>
          <div className="callout callout-warn">
            <ShieldAlert size={15} style={{ flexShrink: 0, marginTop: 1 }} />
            <span>
              点击后将先扫描该目录本身以及 AppData、快捷方式、注册表中同名高置信残留，并在默认安全隔离模式下执行清理。
            </span>
          </div>
        </div>
      )}
    </div>
  );
}
