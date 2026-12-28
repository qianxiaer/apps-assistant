use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use chrono::Local;

use crate::disk_cleaner::models::{
    AppConfig, CleanItemResult, CleanMode, CleanProgressEvent, CleanRequest, CleanSummary,
    CleanTarget, DeleteStrategy,
};
use crate::disk_cleaner::process_guard::{
    find_running_exe_inside, get_running_process_exes, is_broken_link_path, is_reparse_point,
    is_running_exe_file, validate_delete_target,
};
use crate::disk_cleaner::rules::{is_updater_installer_ext, pending_partial_state, PendingPartialState};
use crate::disk_cleaner::scanner::{
    get_c_drive_info, is_aged_at, list_disks, measure_dir, measure_dir_with_latest,
};
use crate::path_guard::{find_protected_segment_dirs, is_protected_segment_name};

/// 单个目标的删除结果：实际释放字节、跳过数、给用户看的
/// 说明（保留/跳过原因汇总）与硬失败原因。
#[derive(Debug, Default)]
struct DeleteOutcome {
    freed: u64,
    skipped: u64,
    notes: Vec<String>,
    failed: Option<String>,
}

impl DeleteOutcome {
    fn merge(&mut self, other: DeleteOutcome) {
        self.freed += other.freed;
        self.skipped += other.skipped;
        self.notes.extend(other.notes);
        if self.failed.is_none() {
            self.failed = other.failed;
        }
    }
}

pub fn execute_clean_targets<F>(
    req: &CleanRequest,
    cfg: &AppConfig,
    mut on_progress: F,
) -> CleanSummary
where
    F: FnMut(CleanProgressEvent),
{
    let c_before = get_c_drive_info(&list_disks())
        .map(|d| d.available_bytes)
        .unwrap_or(0);
    let running_exes = get_running_process_exes();

    let total_count = req.targets.len();
    let mut results = Vec::with_capacity(total_count);
    let mut reclaimed_so_far: u64 = 0;
    let mut total_skipped: u64 = 0;

    for (idx, target) in req.targets.iter().enumerate() {
        on_progress(CleanProgressEvent {
            current_index: idx + 1,
            total_count,
            current_title: target.title.clone(),
            current_path: target.path.clone(),
            reclaimed_so_far_bytes: reclaimed_so_far,
        });

        let item_res = clean_single_target(target, &req.mode, &running_exes, cfg);
        // 失败/拦截逐项审计，不只记汇总
        match item_res.status.as_str() {
            "blocked" | "failed" => {
                let _ = crate::audit_log::audit_failure(
                    "disk-cleanup-item",
                    &format!(
                        "status={} path={} message={}",
                        item_res.status, item_res.path, item_res.message
                    ),
                );
            }
            "partial" => {
                crate::audit_log::audit(
                    "disk-cleanup-item-partial",
                    &format!(
                        "path={} freed={} skipped={} message={}",
                        item_res.path,
                        item_res.freed_bytes,
                        item_res.skipped_locked_files,
                        item_res.message
                    ),
                );
            }
            _ => {}
        }
        reclaimed_so_far += item_res.freed_bytes;
        total_skipped += item_res.skipped_locked_files;
        results.push(item_res);
    }

    let c_after = get_c_drive_info(&list_disks())
        .map(|d| d.available_bytes)
        .unwrap_or(c_before);
    let net_freed = c_after.saturating_sub(c_before);

    CleanSummary {
        id: format!("clean_{}", Local::now().format("%Y%m%d_%H%M%S")),
        executed_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        mode: req.mode.clone(),
        c_drive_free_before: c_before,
        c_drive_free_after: c_after,
        net_freed_bytes: net_freed,
        estimated_freed_bytes: reclaimed_so_far,
        total_skipped_files: total_skipped,
        items: results,
    }
}

pub fn clean_single_target(
    target: &CleanTarget,
    mode: &CleanMode,
    running_exes: &[String],
    cfg: &AppConfig,
) -> CleanItemResult {
    clean_single_target_at(target, mode, running_exes, cfg, SystemTime::now())
}

fn clean_single_target_at(
    target: &CleanTarget,
    mode: &CleanMode,
    running_exes: &[String],
    cfg: &AppConfig,
    now: SystemTime,
) -> CleanItemResult {
    let path = Path::new(&target.path);
    // symlink_metadata 判定存在：断链也算存在（只删链接本身），
    // 不能用 exists() 把断链当 missing 放过。
    if fs::symlink_metadata(path).is_err() {
        return CleanItemResult {
            id: target.id.clone(),
            title: target.title.clone(),
            path: target.path.clone(),
            status: "missing".to_string(),
            freed_bytes: 0,
            skipped_locked_files: 0,
            message: "目录或文件已不存在".to_string(),
        };
    }

    if let Err(reason) = validate_delete_target(path, &target.delete_strategy, running_exes, cfg)
    {
        return CleanItemResult {
            id: target.id.clone(),
            title: target.title.clone(),
            path: target.path.clone(),
            status: "blocked".to_string(),
            freed_bytes: 0,
            skipped_locked_files: 0,
            message: reason,
        };
    }

    // 年龄门槛一律以删除时后端配置为准，不信任前端回传的
    // min_age_days：updater 用配置值；Temp 用配置值作下限
    // （前端只能调大、不能调小到配置以下）。
    let outcome = if is_broken_link_path(path) {
        delete_link_only(path, mode, "已删除断链（只删链接本身，未跟随目标）")
    } else {
        match target.delete_strategy {
            DeleteStrategy::File => delete_single_file(path, mode),
            DeleteStrategy::Dir => delete_directory_safe(path, mode, target.expected_bytes),
            DeleteStrategy::DirContents => delete_dir_contents_safe(
                path,
                mode,
                target
                    .min_age_days
                    .max(cfg.effective_temp_min_age_days()),
                running_exes,
                now,
            ),
            DeleteStrategy::UpdaterCache => delete_updater_cache_safe(
                path,
                mode,
                cfg.effective_updater_min_age_days(),
                running_exes,
                now,
            ),
        }
    };

    let (status, message) = if outcome.failed.is_some() && outcome.freed == 0 {
        (
            "failed".to_string(),
            outcome.failed.clone().unwrap_or_default(),
        )
    } else if outcome.skipped > 0 || !outcome.notes.is_empty() || outcome.failed.is_some() {
        let mut parts = outcome.notes.clone();
        if let Some(err) = &outcome.failed {
            parts.push(err.clone());
        }
        if parts.is_empty() {
            parts.push(format!(
                "已清理，跳过 {} 个被占用/无权限文件",
                outcome.skipped
            ));
        }
        ("partial".to_string(), parts.join("；"))
    } else {
        ("cleaned".to_string(), "清理完成".to_string())
    };

    CleanItemResult {
        id: target.id.clone(),
        title: target.title.clone(),
        path: target.path.clone(),
        status,
        freed_bytes: outcome.freed,
        skipped_locked_files: outcome.skipped,
        message,
    }
}

/// 只删链接本身（断链）：回收站移链接、永久删链接，
/// 绝不跟随到目标。释放字节按 0 计（链接本身不占空间）。
fn delete_link_only(path: &Path, mode: &CleanMode, note: &str) -> DeleteOutcome {
    let res = match mode {
        CleanMode::Recycle => trash::delete(path).map_err(|e| format!("移入回收站失败: {e}")),
        CleanMode::Permanent => fs::remove_dir(path)
            .or_else(|_| fs::remove_file(path))
            .map_err(|e| format!("删除链接失败: {e}")),
    };
    match res {
        Ok(()) => DeleteOutcome {
            notes: vec![note.to_string()],
            ..Default::default()
        },
        Err(e) => DeleteOutcome {
            skipped: 1,
            failed: Some(e),
            ..Default::default()
        },
    }
}

fn delete_single_file(path: &Path, mode: &CleanMode) -> DeleteOutcome {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return DeleteOutcome {
            skipped: 1,
            failed: Some("无法读取文件属性".to_string()),
            ..Default::default()
        };
    };
    if is_reparse_point(&meta) {
        if is_broken_link_path(path) {
            return delete_link_only(path, mode, "已删除断链文件（只删链接本身）");
        }
        return DeleteOutcome {
            skipped: 1,
            notes: vec!["已跳过链接文件，未跟随目标".to_string()],
            ..Default::default()
        };
    }
    let size = meta.len();
    let res = match mode {
        CleanMode::Recycle => trash::delete(path).map_err(|e| format!("移入回收站失败: {e}")),
        CleanMode::Permanent => {
            clear_readonly(path);
            fs::remove_file(path).map_err(|e| format!("文件可能正在被占用: {e}"))
        }
    };
    match res {
        Ok(()) => DeleteOutcome {
            freed: size,
            ..Default::default()
        },
        Err(e) => DeleteOutcome {
            skipped: 1,
            failed: Some(e),
            ..Default::default()
        },
    }
}

/// 删除整个目录。回收站模式用 expected_bytes 记账（扫描时量好），
/// 但目录深层含 .git/.gemini 时绝不整棵移入回收站：逐个子项
/// 处理、跳过保护目录并报告，目录壳留待保护内容处理后再删。
fn delete_directory_safe(dir: &Path, mode: &CleanMode, expected_bytes: u64) -> DeleteOutcome {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if is_reparse_point(&meta) {
            if is_broken_link_path(dir) {
                return delete_link_only(dir, mode, "已删除断链目录（只删链接本身）");
            }
            return DeleteOutcome {
                skipped: 1,
                notes: vec!["已跳过链接目录，拒绝跟随删除".to_string()],
                ..Default::default()
            };
        }
    }
    match mode {
        CleanMode::Recycle => {
            let protected = find_protected_segment_dirs(dir, 16);
            if protected.is_empty() {
                return match trash::delete(dir) {
                    Ok(()) => DeleteOutcome {
                        freed: expected_bytes,
                        ..Default::default()
                    },
                    Err(e) => DeleteOutcome {
                        skipped: 1,
                        failed: Some(format!("移入回收站失败: {e}")),
                        ..Default::default()
                    },
                };
            }
            // 含保护目录：逐子项移入回收站，保护子项跳过并报告
            let mut outcome = DeleteOutcome::default();
            let mut protected_skipped = 0u64;
            if let Ok(rd) = fs::read_dir(dir) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    let name = entry.file_name().to_string_lossy().to_string();
                    let Ok(meta) = fs::symlink_metadata(&p) else {
                        outcome.skipped += 1;
                        continue;
                    };
                    if meta.is_dir() && is_protected_segment_name(&name) {
                        protected_skipped += 1;
                        continue;
                    }
                    if meta.is_dir() && !is_reparse_point(&meta) {
                        let child_expected = measure_dir(&p, &[]).0;
                        outcome.merge(delete_directory_safe(&p, mode, child_expected));
                    } else {
                        outcome.merge(delete_single_file(&p, mode));
                    }
                }
            }
            if protected_skipped > 0 {
                outcome.skipped += protected_skipped;
                outcome.notes.push(format!(
                    "已跳过 {protected_skipped} 处受保护目录（.git/.gemini），未移入回收站"
                ));
            }
            // 壳若已空则顺手删掉（空目录本身不含数据）
            let _ = fs::remove_dir(dir);
            outcome
        }
        CleanMode::Permanent => remove_dir_resilient(dir),
    }
}

/// Temp 子项清理：后端门槛下限、深层最新 mtime 判定、
/// 未来 mtime 不删、占用子项跳过、.git/.gemini 跳过并报告、
/// 断链只删链接。释放字节按实际删除量计，不信任 expected。
fn delete_dir_contents_safe(
    dir: &Path,
    mode: &CleanMode,
    min_age_days: u64,
    running_exes: &[String],
    now: SystemTime,
) -> DeleteOutcome {
    let Ok(rd) = fs::read_dir(dir) else {
        return DeleteOutcome {
            skipped: 1,
            failed: Some("无权限访问该目录".to_string()),
            ..Default::default()
        };
    };
    let mut outcome = DeleteOutcome::default();
    let mut retained_recent = 0u64;
    let mut retained_occupied = 0u64;
    let mut protected_skipped = 0u64;
    let mut link_skipped = 0u64;

    for entry in rd.flatten() {
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            outcome.skipped += 1;
            continue;
        };
        if meta.is_dir() && is_protected_segment_name(&name) {
            protected_skipped += 1;
            continue;
        }
        if is_reparse_point(&meta) {
            if is_broken_link_path(&p) {
                outcome.merge(delete_link_only(&p, mode, "已删除断链子项（只删链接本身）"));
            } else {
                link_skipped += 1;
            }
            continue;
        }
        if find_running_exe_inside(&p, running_exes).is_some() {
            retained_occupied += 1;
            continue;
        }
        // 年龄判定：目录看深层最新 mtime，文件看自身 mtime；
        // 未来 mtime / 读不到 mtime 一律保留
        let (bytes, latest) = if meta.is_dir() {
            let (b, _files, latest) = measure_dir_with_latest(&p, &[]);
            (b, latest)
        } else {
            (meta.len(), meta.modified().ok())
        };
        let aged = latest
            .map(|t| is_aged_at(t, now, min_age_days))
            .unwrap_or(false);
        if !aged {
            retained_recent += 1;
            continue;
        }
        if meta.is_dir() {
            outcome.merge(delete_directory_safe(&p, mode, bytes));
        } else {
            outcome.merge(delete_single_file(&p, mode));
        }
    }

    outcome.skipped += retained_recent + retained_occupied + protected_skipped + link_skipped;
    if retained_recent > 0 {
        outcome.notes.push(format!(
            "保留 {retained_recent} 个未超过 {min_age_days} 天门槛的子项（含深层近期/未来改动）"
        ));
    }
    if retained_occupied > 0 {
        outcome
            .notes
            .push(format!("保留 {retained_occupied} 个有进程占用的子项"));
    }
    if protected_skipped > 0 {
        outcome.notes.push(format!(
            "已跳过 {protected_skipped} 处受保护目录（.git/.gemini）"
        ));
    }
    if link_skipped > 0 {
        outcome
            .notes
            .push(format!("已跳过 {link_skipped} 个链接子项，未跟随目标"));
    }
    outcome
}

/// updater 缓存清理：按后端配置年龄逐个复检安装包；
/// pending 按深层最新 mtime + 未完成下载 + 进程占用复检，
/// 任一不达标整目录保留并报告。不信任前端 min_age/expected。
fn delete_updater_cache_safe(
    updater_dir: &Path,
    mode: &CleanMode,
    min_age_days: u64,
    running_exes: &[String],
    now: SystemTime,
) -> DeleteOutcome {
    let mut outcome = DeleteOutcome::default();
    let mut retained_installers = 0u64;
    let mut protected_skipped = 0u64;
    let mut link_skipped = 0u64;

    // 收集 pending 之外的安装包（跳过链接与 .git/.gemini 子树）
    let mut installer_files: Vec<PathBuf> = Vec::new();
    let mut stack: Vec<PathBuf> = vec![updater_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            outcome.skipped += 1;
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                outcome.skipped += 1;
                continue;
            };
            if is_reparse_point(&meta) {
                if is_broken_link_path(&p) && is_updater_installer_ext(&p) {
                    outcome.merge(delete_link_only(
                        &p,
                        mode,
                        "已删除断链安装包链接（只删链接本身）",
                    ));
                } else {
                    link_skipped += 1;
                }
                continue;
            }
            if meta.is_dir() {
                if dir == updater_dir && name.eq_ignore_ascii_case("pending") {
                    continue; // pending 单独整目录处理
                }
                if is_protected_segment_name(&name) {
                    protected_skipped += 1;
                    continue;
                }
                stack.push(p);
            } else if meta.is_file() && is_updater_installer_ext(&p) {
                installer_files.push(p);
            }
        }
    }

    // pending 复检：链接/占用/未完成下载/深层年龄任一不达标就保留
    let pending = updater_dir.join("pending");
    if let Ok(meta) = fs::symlink_metadata(&pending) {
        if is_reparse_point(&meta) {
            if is_broken_link_path(&pending) {
                outcome.merge(delete_link_only(
                    &pending,
                    mode,
                    "已删除断链 pending 链接（只删链接本身）",
                ));
            } else {
                outcome.skipped += 1;
                outcome
                    .notes
                    .push("pending 是链接目录，已锁定保留、未跟随删除".to_string());
            }
        } else if meta.is_dir() {
            let occupied = find_running_exe_inside(&pending, running_exes).is_some()
                || find_running_exe_inside(updater_dir, running_exes).is_some();
            let partial = pending_partial_state(&pending, now, min_age_days);
            let (pending_bytes, _files, latest) = measure_dir_with_latest(&pending, &[]);
            let aged = latest
                .map(|t| is_aged_at(t, now, min_age_days))
                .unwrap_or(false);
            if occupied {
                outcome.skipped += 1;
                outcome
                    .notes
                    .push("pending 内有正在运行的进程，已保留未删".to_string());
            } else if partial == PendingPartialState::Active {
                outcome.skipped += 1;
                outcome
                    .notes
                    .push("pending 含近期未完成下载文件，已保留未删".to_string());
            } else if !aged {
                outcome.skipped += 1;
                outcome.notes.push(format!(
                    "pending 深层最新改动未超过 {min_age_days} 天门槛，已保留未删"
                ));
            } else {
                if partial == PendingPartialState::Stale {
                    outcome.notes.push(
                        "pending 含陈旧未完成下载文件，已随 pending 一并清理".to_string(),
                    );
                }
                outcome.merge(delete_directory_safe(&pending, mode, pending_bytes));
                // 整目录删除后仍有残留（保护目录/锁定文件）时，
                // 再逐个清理残留的达标安装包
                if pending.is_dir() && !is_broken_link_path(&pending) {
                    let mut residual: Vec<PathBuf> = Vec::new();
                    let mut rstack = vec![pending.clone()];
                    while let Some(dir) = rstack.pop() {
                        let Ok(rd) = fs::read_dir(&dir) else { continue };
                        for entry in rd.flatten() {
                            let p = entry.path();
                            let name = entry.file_name().to_string_lossy().to_string();
                            let Ok(m) = fs::symlink_metadata(&p) else {
                                continue;
                            };
                            if is_reparse_point(&m) {
                                continue;
                            }
                            if m.is_dir() {
                                if !is_protected_segment_name(&name) {
                                    rstack.push(p);
                                }
                            } else if m.is_file() && is_updater_installer_ext(&p) {
                                residual.push(p);
                            }
                        }
                    }
                    for fpath in residual {
                        let aged_file = fs::symlink_metadata(&fpath)
                            .ok()
                            .and_then(|m| m.modified().ok())
                            .map(|t| is_aged_at(t, now, min_age_days))
                            .unwrap_or(false);
                        if aged_file && !is_running_exe_file(&fpath, running_exes) {
                            outcome.merge(delete_single_file(&fpath, mode));
                        }
                    }
                }
            }
        }
    }

    // 安装包逐个按后端年龄复检
    for fpath in installer_files {
        if is_running_exe_file(&fpath, running_exes) {
            retained_installers += 1;
            continue;
        }
        let aged = fs::symlink_metadata(&fpath)
            .ok()
            .and_then(|m| m.modified().ok())
            .map(|t| is_aged_at(t, now, min_age_days))
            .unwrap_or(false);
        if !aged {
            retained_installers += 1;
            continue;
        }
        outcome.merge(delete_single_file(&fpath, mode));
    }

    outcome.skipped += retained_installers + protected_skipped + link_skipped;
    if retained_installers > 0 {
        outcome.notes.push(format!(
            "保留 {retained_installers} 个未超过 {min_age_days} 天门槛或正在运行的安装包"
        ));
    }
    if protected_skipped > 0 {
        outcome.notes.push(format!(
            "已跳过 {protected_skipped} 处受保护目录（.git/.gemini）"
        ));
    }
    if link_skipped > 0 {
        outcome
            .notes
            .push(format!("已跳过 {link_skipped} 个链接，未跟随目标"));
    }
    outcome
}

/// 容错递归删除目录：跳过 .git/.gemini 并报告、链接只删断链
/// 本身、锁定/无权限文件跳过，保留未删除成功的目录壳。
fn remove_dir_resilient(dir: &Path) -> DeleteOutcome {
    let Ok(rd) = fs::read_dir(dir) else {
        return DeleteOutcome {
            skipped: 1,
            notes: vec!["无权限访问目录，已跳过".to_string()],
            ..Default::default()
        };
    };
    let mut outcome = DeleteOutcome::default();
    let mut protected_skipped = 0u64;
    let mut link_skipped = 0u64;

    for entry in rd.flatten() {
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            outcome.skipped += 1;
            continue;
        };
        if meta.is_dir() && is_protected_segment_name(&name) {
            protected_skipped += 1;
            continue;
        }
        if is_reparse_point(&meta) {
            if is_broken_link_path(&p) {
                outcome.merge(delete_link_only(
                    &p,
                    &CleanMode::Permanent,
                    "已删除断链子项（只删链接本身）",
                ));
            } else {
                link_skipped += 1;
            }
            continue;
        }
        if meta.is_dir() {
            outcome.merge(remove_dir_resilient(&p));
        } else {
            let size = meta.len();
            clear_readonly(&p);
            if fs::remove_file(&p).is_ok() {
                outcome.freed += size;
            } else {
                outcome.skipped += 1;
            }
        }
    }

    outcome.skipped += protected_skipped + link_skipped;
    if protected_skipped > 0 {
        outcome.notes.push(format!(
            "已跳过 {protected_skipped} 处受保护目录（.git/.gemini），未删除"
        ));
    }
    if link_skipped > 0 {
        outcome
            .notes
            .push(format!("已跳过 {link_skipped} 个链接，未跟随目标"));
    }
    clear_readonly(dir);
    let _ = fs::remove_dir(dir);
    outcome
}

fn clear_readonly(path: &Path) {
    if let Ok(meta) = fs::metadata(path) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn set_mtime(path: &Path, t: SystemTime) {
        let f = fs::OpenOptions::new()
            .write(true)
            .open(path)
            .or_else(|_| fs::File::open(path))
            .unwrap();
        f.set_modified(t).unwrap();
    }

    fn sandbox(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "devclean_clean_{tag}_{}",
            uuid::Uuid::new_v4()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn updater_delete_rechecks_backend_age_and_pending() {
        let dir = sandbox("updater");
        let updater = dir.join("app-updater");
        let pending = updater.join("pending");
        fs::create_dir_all(&pending).unwrap();
        fs::write(pending.join("setup.exe"), vec![1u8; 4096]).unwrap();
        fs::write(updater.join("old.nupkg"), vec![2u8; 2048]).unwrap();
        fs::write(updater.join("update-info.json"), b"{\"keep\":true}").unwrap();
        let now = SystemTime::now();

        // 后端门槛 7 天、文件刚写：pending 与安装包全部保留
        // （哪怕前端传 min_age=0，删除侧也不看）
        let outcome = delete_updater_cache_safe(&updater, &CleanMode::Permanent, 7, &[], now);
        assert_eq!(outcome.freed, 0);
        assert!(pending.join("setup.exe").exists());
        assert!(updater.join("old.nupkg").exists());
        assert!(outcome.notes.iter().any(|n| n.contains("pending")));

        // 8 天后：达标清理，配置文件保留
        let outcome = delete_updater_cache_safe(
            &updater,
            &CleanMode::Permanent,
            7,
            &[],
            now + Duration::from_secs(8 * 86400),
        );
        assert_eq!(outcome.freed, 6144);
        assert!(!pending.exists());
        assert!(!updater.join("old.nupkg").exists());
        assert!(updater.join("update-info.json").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn updater_pending_partial_and_occupied_retained() {
        let dir = sandbox("pending");
        let updater = dir.join("app-updater");
        let pending = updater.join("pending");
        fs::create_dir_all(&pending).unwrap();
        fs::write(pending.join("update.exe"), vec![1u8; 1024]).unwrap();
        fs::write(pending.join("update.exe.tmp"), vec![1u8; 1024]).unwrap();
        let now = SystemTime::now();
        let later = now + Duration::from_secs(30 * 86400);

        // 陈旧 .tmp（30 天 > 7 天门槛）：降谨慎，达标后可清
        let outcome = delete_updater_cache_safe(&updater, &CleanMode::Permanent, 7, &[], later);
        assert!(!pending.exists(), "陈旧 tmp 不应永久锁定 pending");
        assert!(outcome.notes.iter().any(|n| n.contains("陈旧")));

        // 近期 .tmp：pending 保留
        fs::create_dir_all(&pending).unwrap();
        fs::write(pending.join("update.exe.tmp"), vec![1u8; 1024]).unwrap();
        let outcome = delete_updater_cache_safe(
            &updater,
            &CleanMode::Permanent,
            7,
            &[],
            now + Duration::from_secs(3 * 86400),
        );
        assert!(pending.exists());
        assert_eq!(outcome.freed, 0);

        // 进程占用：即使时间达标也保留
        let running = vec![crate::disk_cleaner::process_guard::normalize_win_path(
            &pending.join("update.exe"),
        )];
        let outcome =
            delete_updater_cache_safe(&updater, &CleanMode::Permanent, 7, &running, later);
        assert!(pending.exists());
        assert!(outcome.notes.iter().any(|n| n.contains("进程")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn temp_contents_deep_mtime_future_and_protected() {
        let dir = sandbox("temp");
        let now = SystemTime::now();
        let long_ago = now - Duration::from_secs(10 * 86400);
        // 旧文件：删
        fs::write(dir.join("old.bin"), vec![0u8; 100]).unwrap();
        set_mtime(&dir.join("old.bin"), long_ago);
        // 近期文件：保留
        fs::write(dir.join("recent.bin"), vec![0u8; 100]).unwrap();
        // 未来 mtime：保留
        fs::write(dir.join("future.bin"), vec![0u8; 100]).unwrap();
        set_mtime(
            &dir.join("future.bin"),
            now + Duration::from_secs(86400),
        );
        // 子目录深层有新文件：整棵保留
        let sub = dir.join("sub").join("inner");
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("new.bin"), vec![0u8; 100]).unwrap();
        // .git：跳过并报告
        fs::create_dir_all(dir.join(".git")).unwrap();
        fs::write(dir.join(".git").join("config"), b"[core]").unwrap();

        let outcome = delete_dir_contents_safe(&dir, &CleanMode::Permanent, 1, &[], now);
        assert!(!dir.join("old.bin").exists());
        assert!(dir.join("recent.bin").exists());
        assert!(dir.join("future.bin").exists());
        assert!(sub.join("new.bin").exists());
        assert!(dir.join(".git").join("config").exists());
        assert!(outcome.notes.iter().any(|n| n.contains(".git")));
        assert!(outcome.notes.iter().any(|n| n.contains("门槛")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recursive_delete_skips_git_and_reports() {
        let dir = sandbox("git");
        let target = dir.join("target");
        fs::create_dir_all(target.join(".git")).unwrap();
        fs::create_dir_all(target.join("debug")).unwrap();
        fs::write(target.join(".git").join("config"), b"[core]").unwrap();
        fs::write(target.join("debug").join("cache.bin"), vec![0u8; 100]).unwrap();
        let outcome = delete_directory_safe(&target, &CleanMode::Permanent, 0);
        assert!(!target.join("debug").exists());
        assert!(target.join(".git").join("config").exists());
        assert!(outcome.skipped >= 1);
        assert!(outcome.notes.iter().any(|n| n.contains(".git")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn broken_link_deleted_valid_link_kept() {
        let dir = sandbox("links");
        fs::create_dir_all(dir.join("real")).unwrap();
        fs::write(dir.join("real").join("keep.bin"), b"x").unwrap();
        std::os::unix::fs::symlink(dir.join("gone"), dir.join("broken")).unwrap();
        std::os::unix::fs::symlink(dir.join("real"), dir.join("valid")).unwrap();
        let now = SystemTime::now();
        let outcome = delete_dir_contents_safe(&dir, &CleanMode::Permanent, 365, &[], now);
        // 断链只删链接；有效链接保留、目标完好
        assert!(fs::symlink_metadata(dir.join("broken")).is_err());
        assert!(fs::symlink_metadata(dir.join("valid")).is_ok());
        assert!(dir.join("real").join("keep.bin").exists());
        assert!(outcome.notes.iter().any(|n| n.contains("断链")));
        let _ = fs::remove_dir_all(&dir);
    }
}
