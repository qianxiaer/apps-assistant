use crate::models::LockingProcess;
use crate::winutil::to_wide;
use crate::safety::{is_critical_process, normalize_win_path};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use sysinfo::{Pid, System};
use walkdir::WalkDir;
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_MORE_DATA, ERROR_SUCCESS, WAIT_OBJECT_0};
use windows_sys::Win32::System::RestartManager::{
    RmEndSession, RmGetList, RmRegisterResources, RmStartSession, CCH_RM_SESSION_KEY,
    RM_PROCESS_INFO,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, TerminateProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{EnumWindows, GetWindowThreadProcessId, PostMessageW, WM_CLOSE};


/// 一次刷新的进程表快照。残留扫描要对多个命中目录逐个查占用，
/// 旧实现每个目录都全量刷新一遍 sysinfo 进程表；现在整轮扫描只刷一次，
/// 各目录复用同一快照（Restart Manager 查询仍按目录逐个做，那是按目标
/// 文件注册的，无法跨目录合并）。快照在首次需要时采集，扫描中途新启动
/// 的进程不会出现在本轮结果里，与扫描开始时刻的进程表一致。
#[derive(Debug, Clone)]
pub struct ProcessSnapshot {
    entries: Vec<ProcessSnapshotEntry>,
}

#[derive(Debug, Clone)]
struct ProcessSnapshotEntry {
    pid: u32,
    name: String,
    exe_path: String,
    start_time: u64,
}

impl ProcessSnapshot {
    /// 全量刷新一次进程表（只取 exe 路径，与旧逐目录刷新口径一致）。
    pub fn capture() -> Self {
        let entries = crate::winutil::process_snapshot()
            .into_iter()
            .map(|e| ProcessSnapshotEntry {
                pid: e.pid,
                name: e.name,
                exe_path: e.exe_path,
                start_time: e.start_time,
            })
            .collect();
        Self { entries }
    }

    fn get(&self, pid: u32) -> Option<&ProcessSnapshotEntry> {
        self.entries.iter().find(|e| e.pid == pid)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// RM 查询最多扩容重试次数与条目上限：进程集合在两次 RmGetList
/// 之间可能变大（新进程打开文件），单次扩容不够；上限防异常
/// needed 把内存撑爆（RM_PROCESS_INFO 每条约数百字节）。
const RM_MAX_ATTEMPTS: usize = 8;
const RM_MAX_PROCESSES: usize = 16_384;
/// 占用候选文件：先收集再排序取前 N。收集上限防巨型目录遍历
/// 无界；注册给 RM 的文件数上限沿用 64。
const LOCK_CANDIDATE_COLLECT_CAP: usize = 4096;
const LOCK_CANDIDATE_WALK_CAP: usize = 20_000;
const LOCK_CANDIDATE_REGISTER_CAP: usize = 64;

/// 候选文件优先级（越小越先注册给 RM）：可执行/库/数据库/日志
/// 最常被占用。旧逻辑边遍历边取前 64 个再过滤，遍历顺序靠后的
/// exe/dll 根本进不了候选；现在先收集、按此排序再截断。
fn lock_candidate_rank(path: &Path) -> u8 {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();
    match ext.as_str() {
        "exe" | "dll" | "sys" => 0,
        "pyd" | "node" => 1,
        "db" | "sqlite" | "sqlite3" | "mdb" => 2,
        "lock" | "log" => 3,
        _ => 4,
    }
}

/// 候选排序：优先级 -> 目录深度（浅层优先）-> 路径小写（确定性）。
fn sort_lock_candidates(candidates: &mut Vec<PathBuf>) {
    candidates.sort_by(|a, b| {
        lock_candidate_rank(a)
            .cmp(&lock_candidate_rank(b))
            .then_with(|| a.components().count().cmp(&b.components().count()))
            .then_with(|| {
                a.to_string_lossy()
                    .to_lowercase()
                    .cmp(&b.to_string_lossy().to_lowercase())
            })
    });
    candidates.dedup();
    candidates.truncate(LOCK_CANDIDATE_REGISTER_CAP);
}

/// 收集占用候选文件：目标是文件则只查它；是目录则有界遍历
/// （深度 4、遍历/收集双上限），收集完统一排序截断。
fn collect_lock_candidates(target: &Path) -> Vec<PathBuf> {
    if target.is_file() {
        return vec![target.to_path_buf()];
    }
    if !target.is_dir() {
        return Vec::new();
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    let mut walked = 0usize;
    for entry in WalkDir::new(target).max_depth(4) {
        walked += 1;
        if walked > LOCK_CANDIDATE_WALK_CAP {
            break;
        }
        let Ok(entry) = entry else { continue };
        if entry.file_type().is_file() {
            candidates.push(entry.path().to_path_buf());
            if candidates.len() >= LOCK_CANDIDATE_COLLECT_CAP {
                break;
            }
        }
    }
    sort_lock_candidates(&mut candidates);
    candidates
}

/// 纯逻辑：RmGetList 返回 ERROR_MORE_DATA 后下一次的缓冲容量。
/// needed 为 API 报告的所需条目数；needed 没变大时至少翻倍，
/// 超过上限或重试次数耗尽返回 None（放弃 RM 结果，不拿残缺
/// 列表冒充完整占用信息）。
fn next_rm_capacity(current_capacity: usize, needed: u32, attempt: usize) -> Option<usize> {
    if attempt >= RM_MAX_ATTEMPTS {
        return None;
    }
    let needed = needed as usize;
    let next = if needed > current_capacity {
        needed
    } else {
        current_capacity.saturating_mul(2).max(16)
    };
    if next > RM_MAX_PROCESSES {
        return None;
    }
    Some(next)
}

/// Detect processes locking a file or residing under a directory using Restart Manager + sysinfo.
/// 单次调用现刷进程表；批量场景请用 [`ProcessSnapshot`] + [`find_locking_processes_with_snapshot`]。
pub fn find_locking_processes(target: &Path) -> Vec<LockingProcess> {
    find_locking_processes_with_snapshot(target, &ProcessSnapshot::capture())
}

/// 同 [`find_locking_processes`]，但复用调用方已采集的进程表快照，不再刷新。
pub fn find_locking_processes_with_snapshot(
    target: &Path,
    snapshot: &ProcessSnapshot,
) -> Vec<LockingProcess> {
    let mut found: HashMap<u32, LockingProcess> = HashMap::new();
    let target_norm = normalize_win_path(target);
    if target_norm.is_empty() {
        return Vec::new();
    }

    // 1. Check running executables located inside target directory / equal to target file
    let dir_prefix = target_norm.clone() + "\\";
    for entry in &snapshot.entries {
        if entry.exe_path.is_empty() {
            continue;
        }
        let exe_norm = normalize_win_path(Path::new(&entry.exe_path));
        if exe_norm == target_norm || exe_norm.starts_with(&dir_prefix) {
            let critical = is_critical_process(&entry.name, entry.pid);
            found.insert(
                entry.pid,
                LockingProcess {
                    pid: entry.pid,
                    name: entry.name.clone(),
                    exe_path: entry.exe_path.clone(),
                    is_critical_system: critical,
                    start_time: entry.start_time,
                },
            );
        }
    }

    // 2. Use Windows Restart Manager on target file or a prioritized
    // sample of files inside the directory (collect first, then sort
    // by lock likelihood and cap at 64 registered files)
    let files_to_check: Vec<Vec<u16>> = collect_lock_candidates(target)
        .iter()
        .map(|p| to_wide(p.as_os_str()))
        .collect();

    if !files_to_check.is_empty() {
        let mut session: u32 = 0;
        let mut session_key = [0u16; (CCH_RM_SESSION_KEY as usize) + 1];
        unsafe {
            if RmStartSession(&mut session, 0, session_key.as_mut_ptr()) == ERROR_SUCCESS {
                let ptrs: Vec<*const u16> = files_to_check.iter().map(|v| v.as_ptr()).collect();
                if RmRegisterResources(
                    session,
                    ptrs.len() as u32,
                    ptrs.as_ptr(),
                    0,
                    null(),
                    0,
                    null(),
                ) == ERROR_SUCCESS
                {
                    // RmGetList 扩容重试：两次调用之间占用进程可能
                    // 变多，第二次仍可能 ERROR_MORE_DATA，必须按
                    // 新 needed 再扩容重试（有次数/容量上限），
                    // 不能像旧逻辑那样一次失败就整段丢弃。
                    let mut capacity: usize = 0;
                    let mut attempt: usize = 0;
                    let rm_infos: Vec<RM_PROCESS_INFO> = loop {
                        let mut needed: u32 = 0;
                        let mut count: u32 = capacity as u32;
                        let mut reasons: u32 = 0;
                        let mut buf: Vec<RM_PROCESS_INFO> =
                            vec![std::mem::zeroed(); capacity];
                        let res = RmGetList(
                            session,
                            &mut needed,
                            &mut count,
                            if capacity == 0 {
                                null_mut()
                            } else {
                                buf.as_mut_ptr()
                            },
                            &mut reasons,
                        );
                        if res == ERROR_SUCCESS {
                            buf.truncate(count as usize);
                            break buf;
                        }
                        if res != ERROR_MORE_DATA {
                            break Vec::new();
                        }
                        match next_rm_capacity(capacity, needed, attempt) {
                            Some(next) => {
                                capacity = next;
                                attempt += 1;
                            }
                            None => break Vec::new(),
                        }
                    };
                    for info in &rm_infos {
                        let pid_u32 = info.Process.dwProcessId;
                        if pid_u32 == 0 || found.contains_key(&pid_u32) {
                            continue;
                        }
                        let app_name_len = info
                            .strAppName
                            .iter()
                            .position(|&c| c == 0)
                            .unwrap_or(info.strAppName.len());
                        let rm_name =
                            String::from_utf16_lossy(&info.strAppName[..app_name_len]);
                        let (name, exe_path, start_time) = if let Some(p) =
                            snapshot.get(pid_u32)
                        {
                            (p.name.clone(), p.exe_path.clone(), p.start_time)
                        } else {
                            // sysinfo 查不到：身份未知，按关键进程保护处理
                            (rm_name, String::new(), 0)
                        };
                        let critical = start_time == 0
                            || exe_path.is_empty()
                            || is_critical_process(&name, pid_u32);
                        found.insert(
                            pid_u32,
                            LockingProcess {
                                pid: pid_u32,
                                name,
                                exe_path,
                                is_critical_system: critical,
                                start_time,
                            },
                        );
                    }
                }
                RmEndSession(session);
            }
        }
    }

    let mut result: Vec<LockingProcess> = found.into_values().collect();
    result.sort_by_key(|p| (p.is_critical_system, p.pid));
    result
}

/// 三元组复核：pid 仍存在、exe 路径一致、启动时间一致、名字非空且非关键进程。
/// 任一不符（PID 已复用、身份未知）都拒绝终止。
fn verify_process_identity(sys: &System, expected: &LockingProcess) -> Result<String, String> {
    if expected.start_time == 0 || expected.exe_path.trim().is_empty() {
        return Err(format!(
            "已跳过身份未知的进程 {} (PID {})：缺少 exe 路径或启动时间，无法确认身份",
            expected.name, expected.pid
        ));
    }
    let Some(proc_info) = sys.process(Pid::from_u32(expected.pid)) else {
        return Err(format!(
            "进程 {} (PID {}) 已退出，无需终止",
            expected.name, expected.pid
        ));
    };
    let name = proc_info.name().to_string_lossy().to_string();
    if name.trim().is_empty() || is_critical_process(&name, expected.pid) {
        return Err(format!(
            "已跳过关键或身份不明的进程 {name} (PID {})",
            expected.pid
        ));
    }
    let exe_now = proc_info
        .exe()
        .map(|e| normalize_win_path(e))
        .unwrap_or_default();
    if exe_now.is_empty() || exe_now != normalize_win_path(Path::new(&expected.exe_path)) {
        return Err(format!(
            "已跳过 PID {}：exe 路径已变化（疑似 PID 复用），拒绝误杀",
            expected.pid
        ));
    }
    if proc_info.start_time() != expected.start_time {
        return Err(format!(
            "已跳过 PID {}：启动时间已变化（疑似 PID 复用），拒绝误杀",
            expected.pid
        ));
    }
    Ok(name)
}

struct CloseWindowsCtx {
    pid: u32,
    posted: usize,
}

unsafe extern "system" fn close_windows_cb(
    hwnd: windows_sys::Win32::Foundation::HWND,
    lparam: windows_sys::Win32::Foundation::LPARAM,
) -> windows_sys::Win32::Foundation::BOOL {
    let ctx = &mut *(lparam as *mut CloseWindowsCtx);
    let mut window_pid: u32 = 0;
    GetWindowThreadProcessId(hwnd, &mut window_pid);
    if window_pid == ctx.pid && PostMessageW(hwnd, WM_CLOSE, 0, 0) != 0 {
        ctx.posted += 1;
    }
    1 // 继续枚举
}

/// 向目标进程的所有顶层窗口投递 WM_CLOSE，请求优雅退出。返回投递成功的窗口数。
fn post_wm_close(pid: u32) -> usize {
    let mut ctx = CloseWindowsCtx { pid, posted: 0 };
    unsafe {
        EnumWindows(
            Some(close_windows_cb),
            &mut ctx as *mut CloseWindowsCtx as windows_sys::Win32::Foundation::LPARAM,
        );
    }
    ctx.posted
}

/// 安全终止占用进程：三元组复核 → WM_CLOSE 优雅关闭（等 3s）→
/// 仍存活则再次复核身份后 TerminateProcess。
/// 返回 (已终止 pid 列表, 跳过/失败原因列表)。
pub fn terminate_locking_processes(targets: &[LockingProcess]) -> (Vec<u32>, Vec<String>) {
    let mut unique = HashSet::new();
    let mut terminated = Vec::new();
    let mut errors = Vec::new();

    for expected in targets {
        let pid = expected.pid;
        if !unique.insert(pid) {
            continue;
        }
        let mut sys = System::new_all();
        sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
        let proc_name = match verify_process_identity(&sys, expected) {
            Ok(n) => n,
            Err(e) => {
                errors.push(e);
                continue;
            }
        };

        unsafe {
            let handle = OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, 0, pid);
            if handle.is_null() {
                errors.push(format!(
                    "无法打开进程 {proc_name} (PID {pid})，可能需要管理员权限"
                ));
                continue;
            }
            // 1) 优雅关闭：WM_CLOSE 后等 3 秒
            let posted = post_wm_close(pid);
            if posted > 0 && WaitForSingleObject(handle, 3000) == WAIT_OBJECT_0 {
                terminated.push(pid);
                CloseHandle(handle);
                continue;
            }
            // 2) 仍存活（或无窗口）：强杀前再次复核三元组，防等待期间 PID 复用
            let mut sys2 = System::new_all();
            sys2.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
            if let Err(e) = verify_process_identity(&sys2, expected) {
                // 已退出也算终止成功；身份变化则如实报告跳过
                if e.contains("已退出") {
                    terminated.push(pid);
                } else {
                    errors.push(e);
                }
                CloseHandle(handle);
                continue;
            }
            if TerminateProcess(handle, 1) != 0 {
                if WaitForSingleObject(handle, 3000) == WAIT_OBJECT_0 {
                    terminated.push(pid);
                } else {
                    // 未确认退出就不能报已终止：调用方会据此以为
                    // 文件已解锁、继续删除而失败或误删。
                    errors.push(format!(
                        "进程 {proc_name} (PID {pid}) 终止信号已发送但未在 3s 内确认退出，未确认终止"
                    ));
                }
            } else {
                errors.push(format!("终止进程 {proc_name} (PID {pid}) 失败"));
            }
            CloseHandle(handle);
        }
    }

    (terminated, errors)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk(pid: u32, exe: &str, start: u64) -> LockingProcess {
        LockingProcess {
            pid,
            name: "fake.exe".to_string(),
            exe_path: exe.to_string(),
            is_critical_system: false,
            start_time: start,
        }
    }

    #[test]
    fn snapshot_captures_current_process_and_is_reusable() {
        let snapshot = ProcessSnapshot::capture();
        assert!(!snapshot.is_empty());
        let me = snapshot
            .get(std::process::id())
            .expect("current process must be in snapshot");
        assert!(!me.exe_path.is_empty());
        // 同一快照可反复用于不同目录查询，不再刷新进程表
        let dir = std::env::temp_dir();
        let _ = find_locking_processes_with_snapshot(&dir, &snapshot);
        let _ = find_locking_processes_with_snapshot(&dir, &snapshot);
    }

    #[test]
    fn terminate_refuses_unknown_identity() {
        // 启动时间未知 / exe 未知：一律跳过，不碰进程
        let (done, errs) = terminate_locking_processes(&[
            mk(999_999, r"C:\Fake\fake.exe", 0),
            mk(999_998, "", 12345),
        ]);
        assert!(done.is_empty());
        assert_eq!(errs.len(), 2);
        assert!(errs.iter().all(|e| e.contains("身份未知")));
    }

    #[test]
    fn terminate_refuses_pid_reuse_mismatch() {
        // 用本进程 pid 但伪造 exe/启动时间：三元组不符必须拒绝（且本进程本就关键）
        let me = std::process::id();
        let (done, errs) =
            terminate_locking_processes(&[mk(me, r"C:\Fake\fake.exe", 1)]);
        assert!(done.is_empty());
        assert_eq!(errs.len(), 1);
    }
    #[test]
    fn lock_candidates_sorted_by_priority_before_truncation() {
        // 先收集后排序：exe/dll 即使在收集顺序靠后也排到前面，
        // 截断保留的是高优先级文件而不是遍历顺序靠前的文件
        let mut candidates: Vec<PathBuf> = (0..100)
            .map(|i| PathBuf::from(format!(r"C:\App\data\file{i:03}.txt")))
            .collect();
        candidates.push(PathBuf::from(r"C:\App\deep\nested\helper.exe"));
        candidates.push(PathBuf::from(r"C:\App\core.dll"));
        candidates.push(PathBuf::from(r"C:\App\app.db"));
        candidates.push(PathBuf::from(r"C:\App\run.log"));
        sort_lock_candidates(&mut candidates);
        assert_eq!(candidates.len(), LOCK_CANDIDATE_REGISTER_CAP);
        assert_eq!(candidates[0], PathBuf::from(r"C:\App\core.dll"));
        assert_eq!(
            candidates[1],
            PathBuf::from(r"C:\App\deep\nested\helper.exe")
        );
        assert!(candidates.contains(&PathBuf::from(r"C:\App\app.db")));
        assert!(candidates.contains(&PathBuf::from(r"C:\App\run.log")));
        // 同优先级浅层优先、路径确定性排序
        let mut same = vec![
            PathBuf::from(r"C:\App\b\x.exe"),
            PathBuf::from(r"C:\App\a.exe"),
            PathBuf::from(r"C:\App\a\y.exe"),
        ];
        sort_lock_candidates(&mut same);
        assert_eq!(same[0], PathBuf::from(r"C:\App\a.exe"));
    }

    #[test]
    fn rm_capacity_expands_and_retries_with_limits() {
        // 首次探测 needed=5 -> 容量 5；集合变大 needed=9 -> 再扩
        assert_eq!(next_rm_capacity(0, 5, 0), Some(5));
        assert_eq!(next_rm_capacity(5, 9, 1), Some(9));
        // needed 没报告变大时至少翻倍，避免原地重试
        assert_eq!(next_rm_capacity(5, 5, 1), Some(16));
        assert_eq!(next_rm_capacity(16, 16, 2), Some(32));
        // 超上限 / 重试耗尽：放弃而非无限扩容
        assert_eq!(next_rm_capacity(0, (RM_MAX_PROCESSES + 1) as u32, 0), None);
        assert_eq!(next_rm_capacity(8, 100, RM_MAX_ATTEMPTS), None);
    }
}
