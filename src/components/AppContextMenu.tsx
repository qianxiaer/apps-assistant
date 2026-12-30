import { useEffect, useLayoutEffect, useRef, useState } from "react";
import {
  Copy,
  ExternalLink,
  Flame,
  FolderOpen,
  Layers,
  Search,
  Trash2,
  Zap,
} from "lucide-react";
import { api } from "../api";
import type { InstalledApp } from "../types";

export interface AppContextMenuState {
  app: InstalledApp;
  x: number;
  y: number;
  anchorRect?: { left: number; right: number; top: number; bottom: number };
}

interface AppContextMenuProps {
  menu: AppContextMenuState;
  isChecked: boolean;
  batchRunning: boolean;
  onClose: () => void;
  onUninstall: (app: InstalledApp) => void;
  onQuietUninstall: (app: InstalledApp) => void;
  onForceDelete: (app: InstalledApp) => void;
  onScanOnly: (app: InstalledApp) => void;
  onToggleCheck: (id: string) => void;
  onToast: (msg: string) => void;
}

export function AppContextMenu({
  menu,
  isChecked,
  batchRunning,
  onClose,
  onUninstall,
  onQuietUninstall,
  onForceDelete,
  onScanOnly,
  onToggleCheck,
  onToast,
}: AppContextMenuProps) {
  const menuRef = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState<{ left: number; top: number }>({
    left: menu.anchorRect ? menu.anchorRect.right : menu.x,
    top: menu.anchorRect ? menu.anchorRect.bottom + 4 : menu.y,
  });

  // 测量浮层实际尺寸，按视口边界自动翻转，避免超出窗口被裁剪
  useLayoutEffect(() => {
    const el = menuRef.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    const margin = 8;

    let left = menu.anchorRect ? menu.anchorRect.right - rect.width : menu.x;
    let top = menu.anchorRect ? menu.anchorRect.bottom + 4 : menu.y;

    if (left + rect.width > vw - margin) {
      left = Math.max(margin, (menu.anchorRect ? menu.anchorRect.right : menu.x) - rect.width);
    }
    if (left < margin) {
      left = margin;
    }
    if (top + rect.height > vh - margin) {
      const above = menu.anchorRect ? menu.anchorRect.top - rect.height - 4 : menu.y - rect.height;
      top = above >= margin ? above : Math.max(margin, vh - rect.height - margin);
    }
    if (top < margin) {
      top = margin;
    }

    setPos({ left, top });
  }, [menu]);

  // 打开后聚焦首个可用菜单项，支持方向键/Home/End/Escape
  useEffect(() => {
    const el = menuRef.current;
    if (!el) return;
    const items = Array.from(
      el.querySelectorAll<HTMLButtonElement>('button[role="menuitem"]:not(:disabled)'),
    );
    items[0]?.focus();

    const handlePointerDown = (e: PointerEvent) => {
      if (el.contains(e.target as Node)) return;
      onClose();
    };
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
        return;
      }
      if (items.length === 0) return;
      const curIdx = items.indexOf(document.activeElement as HTMLButtonElement);
      if (e.key === "ArrowDown") {
        e.preventDefault();
        items[(curIdx + 1 + items.length) % items.length]?.focus();
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        items[(curIdx - 1 + items.length) % items.length]?.focus();
      } else if (e.key === "Home") {
        e.preventDefault();
        items[0]?.focus();
      } else if (e.key === "End") {
        e.preventDefault();
        items[items.length - 1]?.focus();
      }
    };
    const handleDismiss = () => onClose();

    window.addEventListener("pointerdown", handlePointerDown, true);
    window.addEventListener("keydown", handleKeyDown);
    window.addEventListener("resize", handleDismiss);
    window.addEventListener("blur", handleDismiss);
    return () => {
      window.removeEventListener("pointerdown", handlePointerDown, true);
      window.removeEventListener("keydown", handleKeyDown);
      window.removeEventListener("resize", handleDismiss);
      window.removeEventListener("blur", handleDismiss);
    };
  }, [onClose]);

  const { app } = menu;
  const canQuiet = app.source !== "portable";
  const hasInstallLoc = Boolean(app.installLocation.trim());
  const hasRegistry = Boolean(app.registryFullPath.trim());

  const runAction = (fn: () => void) => {
    onClose();
    fn();
  };

  const copyAppInfo = async () => {
    const lines = [
      `软件名称：${app.name}`,
      app.version ? `版本：${app.version}` : null,
      app.publisher ? `发布商：${app.publisher}` : null,
      app.installLocation ? `安装目录：${app.installLocation}` : null,
      app.registryFullPath ? `注册表项：${app.registryFullPath}` : null,
    ]
      .filter(Boolean)
      .join("\n");
    try {
      await navigator.clipboard.writeText(lines);
      onToast(`已复制「${app.name}」信息`);
    } catch {
      onToast("复制软件信息失败");
    }
  };

  return (
    <div
      ref={menuRef}
      className="ctx-menu"
      role="menu"
      aria-label={`${app.name} 快捷操作`}
      style={{ left: pos.left, top: pos.top }}
      onContextMenu={(e) => e.preventDefault()}
    >
      <div className="ctx-menu-header" title={app.name}>
        {app.name}
      </div>

      <button
        type="button"
        role="menuitem"
        className="ctx-menu-item"
        onClick={() => runAction(() => onUninstall(app))}
      >
        <Trash2 size={14} /> 卸载并扫残留
      </button>

      <button
        type="button"
        role="menuitem"
        className="ctx-menu-item"
        disabled={!canQuiet}
        onClick={() => runAction(() => onQuietUninstall(app))}
      >
        <Zap size={14} /> 静默卸载并扫残留
      </button>

      <button
        type="button"
        role="menuitem"
        className="ctx-menu-item ctx-menu-item-danger"
        onClick={() => runAction(() => onForceDelete(app))}
      >
        <Flame size={14} /> 强制删除
      </button>

      <button
        type="button"
        role="menuitem"
        className="ctx-menu-item"
        onClick={() => runAction(() => onScanOnly(app))}
      >
        <Search size={14} /> 仅扫描关联残留
      </button>

      <div className="ctx-menu-sep" role="separator" />

      <button
        type="button"
        role="menuitem"
        className="ctx-menu-item"
        disabled={batchRunning}
        onClick={() => runAction(() => onToggleCheck(app.id))}
      >
        <Layers size={14} />
        {isChecked ? "移出批量卸载队列" : "加入批量卸载队列"}
      </button>

      <div className="ctx-menu-sep" role="separator" />

      <button
        type="button"
        role="menuitem"
        className="ctx-menu-item"
        disabled={!hasInstallLoc}
        onClick={() =>
          runAction(() => {
            void api.openInExplorer(app.installLocation).catch((e) => onToast(String(e)));
          })
        }
      >
        <FolderOpen size={14} /> 打开安装目录
      </button>

      <button
        type="button"
        role="menuitem"
        className="ctx-menu-item"
        disabled={!hasRegistry}
        onClick={() =>
          runAction(() => {
            void api.openInRegedit(app.registryFullPath).catch((e) => onToast(String(e)));
          })
        }
      >
        <ExternalLink size={14} /> 定位卸载注册表
      </button>

      <button
        type="button"
        role="menuitem"
        className="ctx-menu-item"
        onClick={() => runAction(() => void copyAppInfo())}
      >
        <Copy size={14} /> 复制软件信息
      </button>
    </div>
  );
}
