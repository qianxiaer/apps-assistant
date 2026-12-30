import { Fragment, memo, useCallback, useMemo, useState, type MouseEvent } from "react";
import {
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  ChevronDown,
  ChevronRight,
  Flame,
  MoreVertical,
  Search,
  Trash2,
} from "lucide-react";
import type { AppCategory, InstalledApp } from "../types";
import { avatarColor, categoryLabel, categoryOrder, formatBytes, sourceLabel } from "../utils";
import { AppContextMenu, type AppContextMenuState } from "./AppContextMenu";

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
  isChecked: boolean;
  onSelectApp: (app: InstalledApp) => void;
  onToggleCheck: (id: string) => void;
  onUninstall: (app: InstalledApp) => void;
  onForceDelete: (app: InstalledApp) => void;
  onScanOnly: (app: InstalledApp) => void;
  onOpenContextMenu: (app: InstalledApp, e: MouseEvent<HTMLTableRowElement>) => void;
  onOpenActionButtonMenu: (app: InstalledApp, e: MouseEvent<HTMLButtonElement>) => void;
}

const AppRow = memo(function AppRow({
  app,
  isSelected,
  isChecked,
  onSelectApp,
  onToggleCheck,
  onUninstall,
  onForceDelete,
  onScanOnly,
  onOpenContextMenu,
  onOpenActionButtonMenu,
}: AppRowProps) {
  const initial = (app.name.trim()[0] || "A").toUpperCase();
  const isUnknown = app.summary === "暂无说明";

  return (
    <tr
      className={isSelected ? "selected" : undefined}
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
            <div className="app-pub" title={`${app.publisher || "未知发布商"}${app.version ? ` · v${app.version}` : ""}${app.installDate ? ` · ${app.installDate}` : ""}`}>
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
      <td onClick={(e) => e.stopPropagation()}>
        <div className="row-actions">
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => onUninstall(app)}
            title="运行自带卸载程序并自动扫描残留"
          >
            <Trash2 size={12} /> 卸载
          </button>
          <button
            type="button"
            className="btn btn-sm btn-ghost-danger"
            onClick={() => onForceDelete(app)}
            title="跳过卸载器，直接扫描并强制清理"
          >
            <Flame size={12} /> 强删
          </button>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => onScanOnly(app)}
            title="仅扫描关联的文件、注册表与自启残留"
          >
            <Search size={12} /> 扫残留
          </button>
          <button
            type="button"
            className="btn btn-icon btn-sm"
            aria-haspopup="menu"
            aria-label={`更多操作：${app.name}`}
            title="更多操作（或右键点击此行）"
            onClick={(e) => onOpenActionButtonMenu(app, e)}
          >
            <MoreVertical size={13} />
          </button>
        </div>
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
  const [contextMenu, setContextMenu] = useState<AppContextMenuState | null>(null);

  const handleOpenRowContextMenu = useCallback(
    (app: InstalledApp, e: MouseEvent<HTMLTableRowElement>) => {
      e.preventDefault();
      onSelectApp(app);
      setContextMenu({ app, x: e.clientX, y: e.clientY });
    },
    [onSelectApp],
  );

  const handleOpenButtonMenu = useCallback(
    (app: InstalledApp, e: MouseEvent<HTMLButtonElement>) => {
      e.stopPropagation();
      const rect = e.currentTarget.getBoundingClientRect();
      setContextMenu((prev) =>
        prev?.app.id === app.id && prev.anchorRect
          ? null
          : {
              app,
              x: rect.right,
              y: rect.bottom,
              anchorRect: {
                left: rect.left,
                right: rect.right,
                top: rect.top,
                bottom: rect.bottom,
              },
            },
      );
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

  return (
    <div
      className="table-scroll"
      role="region"
      aria-labelledby="apps-table-caption"
      tabIndex={0}
      onScroll={() => {
        if (contextMenu) setContextMenu(null);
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
              style={{ width: 76 }}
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
            <th scope="col" style={{ width: 256 }}>
              操作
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
                        isChecked={checkedIds.has(app.id)}
                        onSelectApp={onSelectApp}
                        onToggleCheck={onToggleCheck}
                        onUninstall={onUninstall}
                        onForceDelete={onForceDelete}
                        onScanOnly={onScanOnly}
                        onOpenContextMenu={handleOpenRowContextMenu}
                        onOpenActionButtonMenu={handleOpenButtonMenu}
                      />
                    ))
            : groupedApps.map((group) => {
                const collapsed = collapsedGroups.has(group.category);
                return (
                  <Fragment key={group.category}>
                    <tr className="group-header-row">
                      <td colSpan={6}>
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
                          isChecked={checkedIds.has(app.id)}
                          onSelectApp={onSelectApp}
                          onToggleCheck={onToggleCheck}
                          onUninstall={onUninstall}
                          onForceDelete={onForceDelete}
                          onScanOnly={onScanOnly}
                          onOpenContextMenu={handleOpenRowContextMenu}
                          onOpenActionButtonMenu={handleOpenButtonMenu}
                        />
                      ))}
                  </Fragment>
                );
              })}
        </tbody>
      </table>

      {contextMenu && (
        <AppContextMenu
          menu={contextMenu}
          isChecked={checkedIds.has(contextMenu.app.id)}
          batchRunning={batchRunning}
          onClose={() => setContextMenu(null)}
          onUninstall={onUninstall}
          onQuietUninstall={onQuietUninstall}
          onForceDelete={onForceDelete}
          onScanOnly={onScanOnly}
          onToggleCheck={onToggleCheck}
          onToast={onToast}
        />
      )}
    </div>
  );
});
