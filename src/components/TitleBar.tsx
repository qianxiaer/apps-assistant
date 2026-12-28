import { useEffect, useState } from "react";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { ArrowUpCircle, Copy, Minus, ShieldCheck, Square, X } from "lucide-react";

interface TitleBarProps {
  updateBadgeVersion?: string | null;
  onOpenUpdate?: () => void;
}

export function TitleBar({ updateBadgeVersion, onOpenUpdate }: TitleBarProps) {
  const [maximized, setMaximized] = useState(false);

  useEffect(() => {
    const win = getCurrentWindow();
    let mounted = true;
    win
      .isMaximized()
      .then((val) => {
        if (mounted) setMaximized(val);
      })
      .catch(() => {});

    const unlistenPromise = win.onResized(() => {
      win
        .isMaximized()
        .then((val) => {
          if (mounted) setMaximized(val);
        })
        .catch(() => {});
    });

    return () => {
      mounted = false;
      void unlistenPromise.then((fn) => fn());
    };
  }, []);

  const appWindow = getCurrentWindow();

  return (
    <header
      className="titlebar"
      data-tauri-drag-region
      onDoubleClick={(e) => {
        // Ignore double clicks coming from control buttons
        if ((e.target as HTMLElement).closest(".titlebar-controls")) return;
        void appWindow.toggleMaximize();
      }}
    >
      <div className="titlebar-left" data-tauri-drag-region>
        <span className="titlebar-logo" aria-hidden="true">
          <ShieldCheck size={13} />
        </span>
        <span className="titlebar-title">软件管家</span>
      </div>

      <div className="titlebar-controls">
        {updateBadgeVersion && onOpenUpdate && (
          <button
            type="button"
            className="titlebar-update-pill"
            title={`发现新版本 ${updateBadgeVersion}，点击查看详情并一键更新`}
            onClick={onOpenUpdate}
          >
            <ArrowUpCircle size={12} />
            <span>发现 {updateBadgeVersion}</span>
          </button>
        )}
        <button
          type="button"
          className="titlebar-btn"
          aria-label="最小化窗口"
          title="最小化"
          onClick={() => void appWindow.minimize()}
        >
          <Minus size={14} />
        </button>
        <button
          type="button"
          className="titlebar-btn"
          aria-label={maximized ? "还原窗口" : "最大化窗口"}
          title={maximized ? "还原" : "最大化"}
          onClick={() => void appWindow.toggleMaximize()}
        >
          {maximized ? <Copy size={11} /> : <Square size={11} />}
        </button>
        <button
          type="button"
          className="titlebar-btn close"
          aria-label="关闭窗口"
          title="关闭"
          onClick={() => void appWindow.close()}
        >
          <X size={15} />
        </button>
      </div>
    </header>
  );
}
