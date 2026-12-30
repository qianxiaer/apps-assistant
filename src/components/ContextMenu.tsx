import { useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react";

export type ContextMenuEntry =
  | {
      type?: "item";
      id: string;
      label: string;
      icon?: ReactNode;
      danger?: boolean;
      disabled?: boolean;
      onSelect: () => void;
    }
  | { type: "separator"; id: string };

export interface ContextMenuProps {
  header?: string;
  x: number;
  y: number;
  items: ContextMenuEntry[];
  onClose: () => void;
}

export function ContextMenu({ header, x, y, items, onClose }: ContextMenuProps) {
  const menuRef = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState<{ left: number; top: number }>({ left: x, top: y });

  // 测量浮层实际尺寸，按视口边界自动翻转，防止超出窗口被裁剪
  useLayoutEffect(() => {
    const el = menuRef.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    const margin = 8;

    let left = x;
    let top = y;

    if (left + rect.width > vw - margin) {
      left = Math.max(margin, x - rect.width);
    }
    if (left < margin) left = margin;

    if (top + rect.height > vh - margin) {
      const above = y - rect.height;
      top = above >= margin ? above : Math.max(margin, vh - rect.height - margin);
    }
    if (top < margin) top = margin;

    setPos({ left, top });
  }, [x, y, items.length]);

  useEffect(() => {
    const el = menuRef.current;
    if (!el) return;
    const btns = Array.from(
      el.querySelectorAll<HTMLButtonElement>('button[role="menuitem"]:not(:disabled)'),
    );
    btns[0]?.focus();

    const handlePointerDown = (e: PointerEvent) => {
      if (el.contains(e.target as Node)) return;
      onClose();
    };
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        onClose();
        return;
      }
      if (btns.length === 0) return;
      const curIdx = btns.indexOf(document.activeElement as HTMLButtonElement);
      if (e.key === "ArrowDown") {
        e.preventDefault();
        btns[(curIdx + 1 + btns.length) % btns.length]?.focus();
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        btns[(curIdx - 1 + btns.length) % btns.length]?.focus();
      } else if (e.key === "Home") {
        e.preventDefault();
        btns[0]?.focus();
      } else if (e.key === "End") {
        e.preventDefault();
        btns[btns.length - 1]?.focus();
      }
    };
    const handleDismiss = () => onClose();

    window.addEventListener("pointerdown", handlePointerDown, true);
    window.addEventListener("keydown", handleKeyDown, true);
    window.addEventListener("resize", handleDismiss);
    window.addEventListener("blur", handleDismiss);
    return () => {
      window.removeEventListener("pointerdown", handlePointerDown, true);
      window.removeEventListener("keydown", handleKeyDown, true);
      window.removeEventListener("resize", handleDismiss);
      window.removeEventListener("blur", handleDismiss);
    };
  }, [onClose]);

  return (
    <div
      ref={menuRef}
      className="ctx-menu"
      role="menu"
      aria-label={header || "快捷操作菜单"}
      style={{ left: pos.left, top: pos.top }}
      onContextMenu={(e) => e.preventDefault()}
    >
      {header && (
        <div className="ctx-menu-header" title={header}>
          {header}
        </div>
      )}
      {items.map((entry) => {
        if (entry.type === "separator") {
          return <div key={entry.id} className="ctx-menu-sep" role="separator" />;
        }
        return (
          <button
            key={entry.id}
            type="button"
            role="menuitem"
            className={`ctx-menu-item${entry.danger ? " ctx-menu-item-danger" : ""}`}
            disabled={entry.disabled}
            onClick={() => {
              onClose();
              entry.onSelect();
            }}
          >
            {entry.icon}
            <span>{entry.label}</span>
          </button>
        );
      })}
    </div>
  );
}
