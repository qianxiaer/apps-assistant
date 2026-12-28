use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime};

use chrono::{DateTime, Local};
use rayon::prelude::*;
use sysinfo::Disks;
use walkdir::{DirEntry, WalkDir};

use crate::disk_cleaner::models::DiskInfo;
use crate::disk_cleaner::process_guard::is_reparse_point;

pub fn list_disks() -> Vec<DiskInfo> {
    let disks = Disks::new_with_refreshed_list();
    let mut out = Vec::new();
    for disk in disks.list() {
        let mount = disk.mount_point().to_string_lossy().to_string();
        let total = disk.total_space();
        let avail = disk.available_space();
        let used = total.saturating_sub(avail);
        if total == 0 {
            continue;
        }
        let label = disk.name().to_string_lossy().to_string();
        out.push(DiskInfo {
            mount_point: mount,
            name: if label.is_empty() {
                "本地磁盘".to_string()
            } else {
                label
            },
            total_bytes: total,
            available_bytes: avail,
            used_bytes: used,
        });
    }
    out.sort_by(|a, b| a.mount_point.cmp(&b.mount_point));
    out
}

pub fn get_c_drive_info(disks: &[DiskInfo]) -> Option<DiskInfo> {
    disks
        .iter()
        .find(|d| d.mount_point.to_uppercase().starts_with("C:"))
        .cloned()
}

fn should_enter(entry: &DirEntry, skip_names: &[&str]) -> bool {
    if entry.depth() == 0 {
        return true;
    }
    if let Ok(meta) = entry.metadata() {
        if is_reparse_point(&meta) {
            return false;
        }
    }
    if entry.file_type().is_dir() {
        let name = entry.file_name().to_string_lossy();
        for skip in skip_names {
            if name.eq_ignore_ascii_case(skip) {
                return false;
            }
        }
    }
    true
}

/// 统计单个目录总字节数与文件数（一级子目录使用 Rayon 并发加速，严格跳过重解析点与保护目录）
pub fn measure_dir(path: &Path, extra_skip_names: &[&str]) -> (u64, u64) {
    let (bytes, files, _) = measure_dir_with_latest(path, extra_skip_names);
    (bytes, files)
}

/// 同 measure_dir，另返回目录内（含根与子目录本身）最新 mtime，
/// 供 IDE 最近使用 / updater pending 活跃判定复用同一次遍历，
/// 不再为取最新时间把整棵树多走一遍。
pub fn measure_dir_with_latest(
    path: &Path,
    extra_skip_names: &[&str],
) -> (u64, u64, Option<SystemTime>) {
    // 根是 junction/symlink 时不跟随计量：链接目标的体积不是
    // 本目录可回收量，扫描侧据此把该项锁定（见 rules/mod）。
    match fs::symlink_metadata(path) {
        Ok(meta) if is_reparse_point(&meta) => return (0, 0, None),
        Ok(_) => {}
        Err(_) => return (0, 0, None),
    }
    let mut skip_list: Vec<&str> = vec![".gemini", ".git"];
    skip_list.extend_from_slice(extra_skip_names);

    let Ok(rd) = fs::read_dir(path) else {
        return (0, 0, None);
    };

    let mut top_dirs = Vec::new();
    let mut root_bytes: u64 = 0;
    let mut root_files: u64 = 0;
    let mut latest: Option<SystemTime> = fs::metadata(path).ok().and_then(|m| m.modified().ok());

    for entry in rd.flatten() {
        let Ok(meta) = fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if is_reparse_point(&meta) {
            continue;
        }
        if meta.is_file() {
            root_bytes += meta.len();
            root_files += 1;
            latest = max_time(latest, meta.modified().ok());
        } else if meta.is_dir() {
            let name = entry.file_name().to_string_lossy().to_string();
            if skip_list.iter().any(|s| name.eq_ignore_ascii_case(s)) {
                continue;
            }
            latest = max_time(latest, meta.modified().ok());
            top_dirs.push(entry.path());
        }
    }

    let (sub_bytes, sub_files, sub_latest) = top_dirs
        .par_iter()
        .map(|dir| measure_dir_serial(dir, &skip_list))
        .reduce(
            || (0, 0, None),
            |a, b| (a.0 + b.0, a.1 + b.1, max_time(a.2, b.2)),
        );

    (
        root_bytes + sub_bytes,
        root_files + sub_files,
        max_time(latest, sub_latest),
    )
}

fn max_time(a: Option<SystemTime>, b: Option<SystemTime>) -> Option<SystemTime> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (Some(x), None) => Some(x),
        (None, y) => y,
    }
}

fn measure_dir_serial(path: &Path, skip_names: &[&str]) -> (u64, u64, Option<SystemTime>) {
    let mut total_bytes: u64 = 0;
    let mut file_count: u64 = 0;
    let mut latest: Option<SystemTime> = None;
    let walker = WalkDir::new(path)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| should_enter(e, skip_names));

    for entry in walker.flatten() {
        if let Ok(meta) = entry.metadata() {
            latest = max_time(latest, meta.modified().ok());
            if entry.file_type().is_file() {
                total_bytes += meta.len();
                file_count += 1;
            }
        }
    }
    (total_bytes, file_count, latest)
}

/// 年龄门槛纯判定：mtime 距 `now` 是否严格超过 `min_age_days`
/// 天。恰好等于门槛不算达标（>1 天才可清）；未来 mtime
/// 一律不达标（按近期文件保护，不因时钟偏差被清掉）。
pub fn is_aged_at(mtime: SystemTime, now: SystemTime, min_age_days: u64) -> bool {
    match now.duration_since(mtime) {
        Ok(elapsed) => elapsed > Duration::from_secs(min_age_days.saturating_mul(86400)),
        Err(_) => false,
    }
}

/// 目录子项按年龄分账的结果（Temp 用）：预计释放只含达标部分，
/// 总量含全部实测部分，两者分开供文案区分。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AgedContentsMeasure {
    pub eligible_bytes: u64,
    pub eligible_files: u64,
    pub total_bytes: u64,
    pub total_files: u64,
    /// 顶层链接子项数：不计入可回收，删除侧跳过（断链只删链接）。
    pub reparse_children: u64,
}

/// 按顶层子项分账统计目录内容，口径与删除侧 DirContents 一致：
/// 顶层子目录按其深层最新 mtime 整体判定（里面只要有近期/
/// 未来 mtime 的文件就整棵保留、不拆旧文件），文件按自身
/// mtime 判定；重解析点与 .git/.gemini 不计入可回收。
/// 预计释放因此不会高估实际可删量。
pub fn measure_dir_contents_aged_at(
    path: &Path,
    min_age_days: u64,
    now: SystemTime,
) -> AgedContentsMeasure {
    let mut out = AgedContentsMeasure::default();
    let Ok(rd) = fs::read_dir(path) else {
        return out;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if is_reparse_point(&meta) {
            out.reparse_children += 1;
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if name.eq_ignore_ascii_case(".git") || name.eq_ignore_ascii_case(".gemini") {
            continue;
        }
        let (bytes, files, latest) = if meta.is_dir() {
            // 深层最新 mtime：子目录自身 mtime 旧、里面有新文件时不达标
            measure_dir_with_latest(&p, &[])
        } else if meta.is_file() {
            (meta.len(), 1, meta.modified().ok())
        } else {
            continue;
        };
        out.total_bytes += bytes;
        out.total_files += files;
        let aged = latest
            .map(|mtime| is_aged_at(mtime, now, min_age_days))
            .unwrap_or(false);
        if aged {
            out.eligible_bytes += bytes;
            out.eligible_files += files;
        }
    }
    out
}

pub fn format_system_time(t: SystemTime) -> String {
    let dt: DateTime<Local> = t.into();
    dt.format("%Y-%m-%d %H:%M").to_string()
}

pub fn get_path_mtime_string(path: &Path) -> Option<String> {
    fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .map(format_system_time)
}

/// 浅层检测项目源码目录是否近期活跃（跳过构建产物与隐藏目录）
pub fn get_project_recent_mtime(project_root: &Path) -> Option<SystemTime> {
    let skip = ["target", "node_modules", ".git", ".gemini", "dist", "build", ".next", ".nuxt"];
    let mut latest: Option<SystemTime> = fs::metadata(project_root)
        .ok()
        .and_then(|m| m.modified().ok());

    let walker = WalkDir::new(project_root)
        .max_depth(4)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| should_enter(e, &skip));

    for entry in walker.flatten() {
        if let Ok(meta) = entry.metadata() {
            if let Ok(mtime) = meta.modified() {
                if latest.map_or(true, |cur| mtime > cur) {
                    latest = Some(mtime);
                }
            }
        }
    }
    latest
}

/// 项目是否在最近 `active_days` 天内活跃：边走边判，撞到第一个窗口内
/// 的 mtime 立即返回 true，不再像 get_project_recent_mtime 那样把整棵
/// 树走完求最大值（调用方只关心活跃与否）。口径与
/// is_within_days(get_project_recent_mtime(..), days) 一致：未来 mtime
/// 算活跃，恰好等于窗口边界不算（elapsed < 窗口才算）。
pub fn is_project_active(project_root: &Path, active_days: u64) -> bool {
    is_project_active_at(project_root, active_days, SystemTime::now())
}

fn is_project_active_at(project_root: &Path, active_days: u64, now: SystemTime) -> bool {
    let cutoff = now
        .checked_sub(Duration::from_secs(active_days.saturating_mul(86400)))
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let is_active_mtime = |t: SystemTime| t > cutoff;

    if let Some(mtime) = fs::metadata(project_root).ok().and_then(|m| m.modified().ok()) {
        if is_active_mtime(mtime) {
            return true;
        }
    }

    let skip = ["target", "node_modules", ".git", ".gemini", "dist", "build", ".next", ".nuxt"];
    let walker = WalkDir::new(project_root)
        .max_depth(4)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| should_enter(e, &skip));

    for entry in walker.flatten() {
        if let Ok(meta) = entry.metadata() {
            if let Ok(mtime) = meta.modified() {
                if is_active_mtime(mtime) {
                    return true;
                }
            }
        }
    }
    false
}

pub fn is_within_days(mtime: Option<SystemTime>, days: u64) -> bool {
    let Some(t) = mtime else {
        return false;
    };
    let Ok(elapsed) = SystemTime::now().duration_since(t) else {
        return true;
    };
    elapsed < Duration::from_secs(days.saturating_mul(86400))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_active_early_exit_matches_within_days_semantics() {
        let sandbox = std::env::temp_dir().join(format!(
            "devclean_test_active_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&sandbox);
        let src = sandbox.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("main.rs"), b"fn main() {}").unwrap();
        // 构建产物目录里的新文件不算源码活跃（skip 名单）
        let target = sandbox.join("target");
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("app.exe"), b"bin").unwrap();

        let now = SystemTime::now();
        // 文件刚写：7 天窗口内活跃
        assert!(is_project_active_at(&sandbox, 7, now));
        // 把「现在」推后 10 天：7 天窗口外不活跃，30 天窗口内仍活跃
        let later = now + Duration::from_secs(10 * 86400);
        assert!(!is_project_active_at(&sandbox, 7, later));
        assert!(is_project_active_at(&sandbox, 30, later));
        // 与旧口径对照：is_within_days(get_project_recent_mtime) 在真实 now 下一致
        assert_eq!(
            is_project_active(&sandbox, 7),
            is_within_days(get_project_recent_mtime(&sandbox), 7)
        );

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn aged_threshold_is_strict_and_future_is_protected() {
        let now = SystemTime::now();
        let day = Duration::from_secs(86400);
        // 今天的文件不达标；恰好 1 天不算超过 1 天；超过才达标
        assert!(!is_aged_at(now, now, 1));
        assert!(!is_aged_at(now - day, now, 1));
        assert!(is_aged_at(now - day - Duration::from_secs(1), now, 1));
        assert!(is_aged_at(now - day * 2, now, 1));
        // 未来 mtime 按近期保护
        assert!(!is_aged_at(now + day, now, 1));
    }

    #[test]
    fn aged_contents_measure_separates_eligible_from_total() {
        let sandbox = std::env::temp_dir().join(format!(
            "devclean_test_aged_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&sandbox);
        fs::create_dir_all(sandbox.join("sub")).unwrap();
        fs::write(sandbox.join("a.bin"), vec![0u8; 1000]).unwrap();
        fs::write(sandbox.join("sub").join("b.bin"), vec![0u8; 2000]).unwrap();

        let now = SystemTime::now();
        // 文件都是刚写的：今天不达标，预计释放为 0，总量照实
        let today = measure_dir_contents_aged_at(&sandbox, 1, now);
        assert_eq!(today.eligible_bytes, 0);
        assert_eq!(today.total_bytes, 3000);
        assert_eq!(today.total_files, 2);
        // 把「现在」推后 2 天：全部超过 1 天门槛
        let later = measure_dir_contents_aged_at(
            &sandbox,
            1,
            now + Duration::from_secs(2 * 86400),
        );
        assert_eq!(later.eligible_bytes, 3000);
        assert_eq!(later.eligible_files, 2);
        assert_eq!(later.total_bytes, 3000);

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[cfg(unix)]
    fn set_mtime(path: &Path, t: SystemTime) {
        let f = fs::OpenOptions::new()
            .write(true)
            .open(path)
            .or_else(|_| fs::File::open(path))
            .unwrap();
        f.set_modified(t).unwrap();
    }

    // 目录 mtime 设置依赖 unix fd 语义；windows 上仅编译不跑此用例
    #[cfg(unix)]
    #[test]
    fn aged_contents_uses_deep_latest_mtime_and_future_protected() {
        let sandbox = std::env::temp_dir().join(format!(
            "devclean_test_deep_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&sandbox);
        let inner = sandbox.join("sub").join("inner");
        fs::create_dir_all(&inner).unwrap();
        let old_file = inner.join("old.bin");
        fs::write(&old_file, vec![0u8; 1000]).unwrap();
        let now = SystemTime::now();
        let long_ago = now - Duration::from_secs(10 * 86400);
        set_mtime(&old_file, long_ago);
        set_mtime(&inner, long_ago);
        set_mtime(&sandbox.join("sub"), long_ago);
        // 深层新文件：顶层子目录自身 mtime 再旧也不达标
        let new_file = inner.join("new.bin");
        fs::write(&new_file, vec![0u8; 500]).unwrap();
        let m = measure_dir_contents_aged_at(&sandbox, 1, now);
        assert_eq!(m.total_bytes, 1500);
        assert_eq!(m.eligible_bytes, 0, "深层有新文件应整棵保留");
        // 深层文件也变旧后才达标
        set_mtime(&new_file, long_ago);
        set_mtime(&inner, long_ago);
        set_mtime(&sandbox.join("sub"), long_ago);
        let m = measure_dir_contents_aged_at(&sandbox, 1, now);
        assert_eq!(m.eligible_bytes, 1500);
        // 未来 mtime 不达标
        set_mtime(&new_file, now + Duration::from_secs(86400));
        let m = measure_dir_contents_aged_at(&sandbox, 1, now);
        assert_eq!(m.eligible_bytes, 0);
        let _ = fs::remove_dir_all(&sandbox);
    }

    #[cfg(unix)]
    #[test]
    fn measure_dir_does_not_follow_reparse_root() {
        let sandbox = std::env::temp_dir().join(format!(
            "devclean_test_linkroot_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&sandbox);
        fs::create_dir_all(sandbox.join("real")).unwrap();
        fs::write(sandbox.join("real").join("x.bin"), vec![0u8; 4096]).unwrap();
        std::os::unix::fs::symlink(sandbox.join("real"), sandbox.join("link")).unwrap();
        assert_eq!(measure_dir(&sandbox.join("link"), &[]), (0, 0));
        assert_eq!(measure_dir(&sandbox.join("real"), &[]), (4096, 1));
        // Temp 分账：链接子项不计可回收、单独计数
        let m = measure_dir_contents_aged_at(&sandbox, 0, SystemTime::now());
        assert_eq!(m.reparse_children, 1);
        assert_eq!(m.total_bytes, 4096);
        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn measure_with_latest_reports_newest_mtime() {
        let sandbox = std::env::temp_dir().join(format!(
            "devclean_test_latest_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&sandbox);
        fs::create_dir_all(sandbox.join("deep")).unwrap();
        fs::write(sandbox.join("deep").join("x.bin"), vec![0u8; 10]).unwrap();
        let before = SystemTime::now() - Duration::from_secs(60);
        let (bytes, files, latest) = measure_dir_with_latest(&sandbox, &[]);
        assert_eq!((bytes, files), (10, 1));
        assert!(latest.is_some_and(|t| t >= before));
        let _ = fs::remove_dir_all(&sandbox);
    }
}
