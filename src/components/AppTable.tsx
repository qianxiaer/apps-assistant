import { Fragment, memo, useCallback, useMemo, useState, type MouseEvent } from "react";
import {
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  ChevronDown,
  ChevronRight,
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
import type { AppCategory, InstalledApp } from "../types";
import { avatarColor, categoryLabel, categoryOrder, formatBytes, sourceLabel } from "../utils";
import { ContextMenu, type ContextMenuEntry } from "./ContextMenu";

type SortKey = "name" | "category" | "source" | "size";
type SortDir = "ascending" | "descending";

interface AppTableProps {
  apps: InstalledApp[];
  selectedAppId: string | null;
  checkedIds: Set<string>;
  groupByCategory: boolean;
  batchRunning: boolean;
  onSelectApp: (app: InstalledApp) => void;
  onToggleCheck: (id: string) => void;
  onToggleAllVisible: (ids: string[]) => void;
  onUninstall: (app: InstalledApp) => void;
  onQuietUninstall: (app: InstalledApp) => void;
  onForceDelete: (app: InstalledApp) => void;
  onScanOnly: (app: InstalledApp) => void;
  onToast: (msg: string) => void;
}

const collator = new Intl.Collator("zh-CN", { numeric: true, sensitivity: "base" });

interface AppRowProps {
  app: InstalledApp;
  isSelected: boolean;
  isContextTarget: boolean;
  isChecked: boolean;
  onSelectApp: (app: InstalledApp) => void;
  onToggleCheck: (id: string) => void;
  onOpenContextMenu: (app: InstalledApp, e: MouseEvent<HTMLTableRowElement>) => void;
}

const AppRow = memo(function AppRow({
  app,
  isSelected,
  isContextTarget,
  isChecked,
  onSelectApp,
  onToggleCheck,
  onOpenContextMenu,
}: AppRowProps) {
  const initial = (app.name.trim()[0] || "A").toUpperCase();
  const isUnknown = app.summary === "暂无说明";
  const rowClass = [
    isSelected ? "selected" : "",
    isContextTarget ? "context-target" : "",
  ]
    .filter(Boolean)
    .join(" ");

  return (
    <tr
      className={rowClass || undefined}
      onClick={() => onSelectApp(app)}
      onContextMenu={(e) => onOpenContextMenu(app, e)}
    >
      <td onClick={(e) => e.stopPropagation()}>
        <input
          type="checkbox"
          aria-label={`选择 ${app.name}`}
          checked={isChecked}
          onChange={() => onToggleCheck(app.id)}
        />
      </td>
      <td>
        <div className="app-cell">
          <div
            className="app-avatar"
            style={{ background: avatarColor(app.name) }}
            aria-hidden="true"
          >
            {initial}
          </div>
          <div className="app-name-block">
            <div className="app-name-row">
              <span className="app-name" title={app.name}>
                {app.name}
              </span>
              {app.keepRecommended && (
                <span className="badge badge-keep" title="卸载可能影响其他软件或系统功能">
                  建议保留
                </span>
              )}
            </div>
            <div
              className={`app-summary ${isUnknown ? "unknown" : ""}`}
              title={app.summary}
            >
              {app.summary}
            </div>
            <div
              className="app-pub"
              title={`${app.publisher || "未知发布商"}${app.version ? ` · v${app.version}` : ""}${app.installDate ? ` · ${app.installDate}` : ""}`}
            >
              {app.publisher || "未知发布商"}
              {app.version ? ` · v${app.version}` : ""}
              {app.installDate ? ` · ${app.installDate}` : ""}
              {app.isSystemComponent ? " · 系统组件" : ""}
            </div>
          </div>
        </div>
      </td>
      <td>
        <span className={`badge badge-cat-${app.category}`}>
          {categoryLabel[app.category]}
        </span>
      </td>
      <td>
        <span className={`badge badge-${app.source}`}>
          {sourceLabel[app.source]}
        </span>
      </td>
      <td style={{ fontVariantNumeric: "tabular-nums", whiteSpace: "nowrap" }}>
        {formatBytes(app.estimatedSizeBytes)}
      </td>
    </tr>
  );
});

export const AppTable = memo(function AppTable({
  apps,
  selectedAppId,
  checkedIds,
  groupByCategory,
  batchRunning,
  onSelectApp,
  onToggleCheck,
  onToggleAllVisible,
  onUninstall,
  onQuietUninstall,
  onForceDelete,
  onScanOnly,
  onToast,
}: AppTableProps) {
  const [sortKey, setSortKey] = useState<SortKey>("name");
  const [sortDir, setSortDir] = useState<SortDir>("ascending");
  const [sortAnnouncement, setSortAnnouncement] = useState("");
  const [collapsedGroups, setCollapsedGroups] = useState<Set<AppCategory>>(new Set());
  const [menuState, setMenuState] = useState<{ app: InstalledApp; x: number; y: number } | null>(
    null,
  );

  const handleOpenRowContextMenu = useCallback(
    (app: InstalledApp, e: MouseEvent<HTMLTableRowElement>) => {
      e.preventDefault();
      e.stopPropagation();
      setMenuState({ app, x: e.clientX, y: e.clientY });
    },
    [],
  );

  const sortedApps = useMemo(() => {
    const factor = sortDir === "ascending" ? 1 : -1;
    return [...apps].sort((a, b) => {
      switch (sortKey) {
        case "name":
          return factor * collator.compare(a.name, b.name);
        case "category":
          return factor * collator.compare(categoryLabel[a.category], categoryLabel[b.category]);
        case "source":
          return factor * collator.compare(a.source, b.source);
        case "size":
          return factor * (a.estimatedSizeBytes - b.estimatedSizeBytes);
      }
    });
  }, [apps, sortKey, sortDir]);

  const groupedApps = useMemo(() => {
    if (!groupByCategory) return [];
    const buckets = new Map<AppCategory, InstalledApp[]>();
    for (const cat of categoryOrder) {
      buckets.set(cat, []);
    }
    for (const app of sortedApps) {
      const list = buckets.get(app.category) ?? [];
      list.push(app);
      buckets.set(app.category, list);
    }
    return categoryOrder
      .map((cat) => {
        const items = buckets.get(cat) ?? [];
        const totalBytes = items.reduce((acc, a) => acc + a.estimatedSizeBytes, 0);
        return { category: cat, items, totalBytes };
      })
      .filter((g) => g.items.length > 0);
  }, [groupByCategory, sortedApps]);

  const allVisibleChecked =
    sortedApps.length > 0 && sortedApps.every((a) => checkedIds.has(a.id));

  const handleSort = (key: SortKey, label: string) => {
    const nextDir: SortDir =
      sortKey === key && sortDir === "ascending" ? "descending" : "ascending";
    setSortKey(key);
    setSortDir(nextDir);
    setSortAnnouncement(
      `已按${label}${nextDir === "ascending" ? "升序" : "降序"}排列，共 ${sortedApps.length} 项`,
    );
  };

  const toggleGroup = (cat: AppCategory) => {
    setCollapsedGroups((prev) => {
      const next = new Set(prev);
      if (next.has(cat)) next.delete(cat);
      else next.add(cat);
      return next;
    });
  };

  const renderSortIcon = (key: SortKey) => {
    if (sortKey !== key) return <ArrowUpDown size={12} aria-hidden="true" style={{ opacity: 0.4 }} />;
    return sortDir === "ascending" ? (
      <ArrowUp size={12} aria-hidden="true" />
    ) : (
      <ArrowDown size={12} aria-hidden="true" />
    );
  };

  const menuItems: ContextMenuEntry[] = useMemo(() => {
    if (!menuState) return [];
    const app = menuState.app;
    const isChecked = checkedIds.has(app.id);
    const copyInfo = async () => {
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

    return [
      {
        id: "uninstall",
        label: "卸载并扫残留",
        icon: <Trash2 size={14} />,
        onSelect: () => onUninstall(app),
      },
      {
        id: "quiet",
        label: "静默卸载并扫残留",
        icon: <Zap size={14} />,
        disabled: app.source === "portable",
        onSelect: () => onQuietUninstall(app),
      },
      {
        id: "force",
        label: "强制删除",
        icon: <Flame size={14} />,
        danger: true,
        onSelect: () => onForceDelete(app),
      },
      {
        id: "scan",
        label: "仅扫描关联残留",
        icon: <Search size={14} />,
        onSelect: () => onScanOnly(app),
      },
      { type: "separator", id: "sep-1" },
      {
        id: "batch",
        label: isChecked ? "移出批量卸载队列" : "加入批量卸载队列",
        icon: <Layers size={14} />,
        disabled: batchRunning,
        onSelect: () => onToggleCheck(app.id),
      },
      { type: "separator", id: "sep-2" },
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
        id: "open-reg",
        label: "定位卸载注册表",
        icon: <ExternalLink size={14} />,
        disabled: !app.registryFullPath.trim(),
        onSelect: () => {
          void api.openInRegedit(app.registryFullPath).catch((e) => onToast(String(e)));
        },
      },
      {
        id: "copy-info",
        label: "复制软件信息",
        icon: <Copy size={14} />,
        onSelect: () => void copyInfo(),
      },
    ];
  }, [
    menuState,
    checkedIds,
    batchRunning,
    onUninstall,
    onQuietUninstall,
    onForceDelete,
    onScanOnly,
    onToggleCheck,
    onToast,
  ]);

  return (
    <div
      className="table-scroll"
      role="region"
      aria-labelledby="apps-table-caption"
      tabIndex={0}
      onScroll={() => {
        if (menuState) setMenuState(null);
      }}
    >
      <div className="sr-only" role="status">
        {sortAnnouncement}
      </div>
      <table className="apps-table">
        <caption id="apps-table-caption" className="sr-only">
          本机已安装软件列表
        </caption>
        <thead>
          <tr>
            <th scope="col" style={{ width: 36 }}>
              <input
                type="checkbox"
                aria-label="全选当前列表软件"
                checked={allVisibleChecked}
                onChange={() => onToggleAllVisible(sortedApps.map((a) => a.id))}
              />
            </th>
            <th
              scope="col"
              aria-sort={sortKey === "name" ? sortDir : undefined}
            >
              <button
                type="button"
                aria-description="Sortable"
                onClick={() => handleSort("name", "软件名称")}
              >
                软件名称与说明 {renderSortIcon("name")}
              </button>
            </th>
            <th
              scope="col"
              style={{ width: 120 }}
              aria-sort={sortKey === "category" ? sortDir : undefined}
            >
              <button
                type="button"
                aria-description="Sortable"
                onClick={() => handleSort("category", "分类")}
              >
                分类 {renderSortIcon("category")}
              </button>
            </th>
            <th
              scope="col"
              style={{ width: 90 }}
              aria-sort={sortKey === "source" ? sortDir : undefined}
            >
              <button
                type="button"
                aria-description="Sortable"
                onClick={() => handleSort("source", "来源")}
              >
                来源 {renderSortIcon("source")}
              </button>
            </th>
            <th
              scope="col"
              style={{ width: 88 }}
              aria-sort={sortKey === "size" ? sortDir : undefined}
            >
              <button
                type="button"
                aria-description="Sortable"
                onClick={() => handleSort("size", "估算大小")}
              >
                大小 {renderSortIcon("size")}
              </button>
            </th>
          </tr>
        </thead>
        <tbody>
          {!groupByCategory
            ? sortedApps.map((app) => (
                <AppRow
                  key={app.id}
                  app={app}
                  isSelected={selectedAppId === app.id}
                  isContextTarget={menuState?.app.id === app.id}
                  isChecked={checkedIds.has(app.id)}
                  onSelectApp={onSelectApp}
                  onToggleCheck={onToggleCheck}
                  onOpenContextMenu={handleOpenRowContextMenu}
                />
              ))
            : groupedApps.map((group) => {
                const collapsed = collapsedGroups.has(group.category);
                return (
                  <Fragment key={group.category}>
                    <tr className="group-header-row">
                      <td colSpan={5}>
                        <button
                          type="button"
                          className="group-header-btn"
                          aria-expanded={!collapsed}
                          onClick={() => toggleGroup(group.category)}
                        >
                          <span className="group-header-left">
                            {collapsed ? (
                              <ChevronRight size={14} aria-hidden="true" />
                            ) : (
                              <ChevronDown size={14} aria-hidden="true" />
                            )}
                            <span className={`badge badge-cat-${group.category}`}>
                              {categoryLabel[group.category]}
                            </span>
                            <span className="group-header-meta">
                              {group.items.length} 款
                            </span>
                          </span>
                          <span className="group-header-meta">
                            预计占用（逻辑大小）：{formatBytes(group.totalBytes)}
                          </span>
                        </button>
                      </td>
                    </tr>
                    {!collapsed &&
                      group.items.map((app) => (
                        <AppRow
                          key={app.id}
                          app={app}
                          isSelected={selectedAppId === app.id}
                          isContextTarget={menuState?.app.id === app.id}
                          isChecked={checkedIds.has(app.id)}
                          onSelectApp={onSelectApp}
                          onToggleCheck={onToggleCheck}
                          onOpenContextMenu={handleOpenRowContextMenu}
                        />
                      ))}
                  </Fragment>
                );
              })}
        </tbody>
      </table>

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
});
