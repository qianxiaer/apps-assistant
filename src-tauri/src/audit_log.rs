//! 审计日志：删除类工具的操作轨迹。
//!
//! 记录每次清理/卸载/护栏拦截到 `%APPDATA%\AppsAssistant\audit.log`
//! （非 Windows 平台落到临时目录，仅供开发机逻辑测试）。
//! 设计约束：
//! - 绝不让日志失败影响主操作：`audit` 静默吞掉错误（但打到 stderr），
//!   需要感知失败的调用方用 `try_audit`；
//! - 不记录文件内容，只记时间、动作、路径与结果摘要；
//! - detail/action 有长度上限并压平换行，单条记录不能撑爆日志
//!   或伪造多条记录；
//! - 单文件上限 2 MiB，超限轮转为 `audit.log.1`（只留一份旧的），
//!   轮转先把当前日志挪到唯一临时名再替换旧档，任何一步失败
//!   都不先丢掉已有日志；
//! - 进程内 Mutex 串行化，避免并发写交错。

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const MAX_LOG_BYTES: u64 = 2 * 1024 * 1024;
/// 单条 detail 上限（字符数），超限截断并标注省略字符数。
pub const MAX_DETAIL_CHARS: usize = 2000;
const MAX_ACTION_CHARS: usize = 64;

static LOG_LOCK: Mutex<()> = Mutex::new(());

fn log_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            return PathBuf::from(appdata).join("AppsAssistant");
        }
    }
    std::env::temp_dir().join("AppsAssistant")
}

/// 追加一条审计记录。`action` 为稳定短名（如 `cleanup`、`guard-block`），
/// `detail` 为单行摘要（内部换行会被压成空格，防止伪造多条记录）。
/// 失败静默（stderr 留痕），不影响主操作。
pub fn audit(action: &str, detail: &str) {
    if let Err(e) = try_audit(action, detail) {
        eprintln!("审计日志写入失败（action={action}）: {e}");
    }
}

/// 同 `audit`，但把失败返回给调用方（失败审计：主操作失败时
/// 调用方应再记一条失败记录，并能知道连日志都没写进去）。
pub fn try_audit(action: &str, detail: &str) -> Result<(), String> {
    let _guard = match LOG_LOCK.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    write_line_to(&log_dir(), MAX_LOG_BYTES, action, detail)
        .map_err(|e| format!("写入审计日志失败: {e}"))
}

/// 记录一次操作失败：action 自动加 `-failed` 后缀，
/// detail 带上失败原因。返回 Err 表示连失败记录都没写进去。
pub fn audit_failure(action: &str, detail: &str) -> Result<(), String> {
    try_audit(&format!("{action}-failed"), detail)
}

fn sanitize_field(raw: &str, max_chars: usize) -> String {
    let flat: String = raw
        .chars()
        .map(|c| {
            if c == '\n' || c == '\r' || c.is_control() {
                ' '
            } else {
                c
            }
        })
        .collect();
    let total = flat.chars().count();
    if total <= max_chars {
        return flat;
    }
    let kept: String = flat.chars().take(max_chars).collect();
    format!("{kept}…[截断 {} 字符]", total - max_chars)
}

fn format_audit_line(ts: &str, action: &str, detail: &str) -> String {
    format!(
        "[{ts}] {} {}",
        sanitize_field(action, MAX_ACTION_CHARS),
        sanitize_field(detail, MAX_DETAIL_CHARS)
    )
}

/// 轮转：先把当前日志 rename 到唯一临时名（成功才动旧档），
/// 再删旧档、把临时名 rename 成旧档。任一步失败时已有日志
/// 仍在原地或临时名下，不会先删旧档再发现挪不动当前日志。
fn rotate_log(dir: &Path, path: &Path) -> std::io::Result<()> {
    let rotated = dir.join("audit.log.1");
    let staging = dir.join(format!("audit.log.rot-{}", uuid::Uuid::new_v4().simple()));
    fs::rename(path, &staging)?;
    if rotated.exists() {
        if let Err(e) = fs::remove_file(&rotated) {
            // 删不掉旧档：把当前日志挪回去，继续往里追加，不丢任何一份
            let _ = fs::rename(&staging, path);
            return Err(e);
        }
    }
    if let Err(e) = fs::rename(&staging, &rotated) {
        // 替换失败：尽量挪回原名；挪不回也保留 staging 文件不删
        let _ = fs::rename(&staging, path);
        return Err(e);
    }
    Ok(())
}

fn write_line_to(
    dir: &Path,
    max_bytes: u64,
    action: &str,
    detail: &str,
) -> std::io::Result<()> {
    fs::create_dir_all(dir)?;
    let path = dir.join("audit.log");
    if let Ok(meta) = fs::metadata(&path) {
        if meta.len() >= max_bytes {
            // 轮转失败不阻断记录：继续追加到原日志（宁可超限不丢记录）
            let _ = rotate_log(dir, &path);
        }
    }
    let ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let line = format_audit_line(&ts, action, detail);
    let mut file = OpenOptions::new().create(true).append(true).open(&path)?;
    writeln!(file, "{line}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detail_newlines_are_flattened_and_truncated() {
        let line = format_audit_line("2026-01-01 00:00:00", "cleanup", "a\nb\rc");
        assert_eq!(line, "[2026-01-01 00:00:00] cleanup a b c");

        let long = "x".repeat(MAX_DETAIL_CHARS + 500);
        let line = format_audit_line("ts", "cleanup", &long);
        assert!(line.contains("截断 500 字符"), "line tail: {}", &line[line.len() - 40..]);
        assert!(line.chars().count() < MAX_DETAIL_CHARS + 100);

        // action 同样压平+截断，不能靠 action 伪造记录
        let line = format_audit_line("ts", "bad\naction", "detail");
        assert!(!line.contains('\n'));
        assert!(line.contains("bad action"));
    }

    #[test]
    fn rotation_keeps_previous_log_and_appends_fresh() {
        let dir = std::env::temp_dir().join(format!("audit_rot_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        // 上限设小：第一条写满后第二条触发轮转
        write_line_to(&dir, 10, "cleanup", "first-record-padding").unwrap();
        write_line_to(&dir, 10, "cleanup", "second-record").unwrap();
        let current = fs::read_to_string(dir.join("audit.log")).unwrap();
        let rotated = fs::read_to_string(dir.join("audit.log.1")).unwrap();
        assert!(rotated.contains("first-record-padding"), "rotated={rotated}");
        assert!(current.contains("second-record"), "current={current}");
        assert!(!current.contains("first-record-padding"));
        // 再轮转一次：旧档被新一轮替换，不残留 staging 文件
        write_line_to(&dir, 10, "cleanup", "third-record-padding").unwrap();
        let rotated = fs::read_to_string(dir.join("audit.log.1")).unwrap();
        assert!(rotated.contains("second-record"), "rotated={rotated}");
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".rot-"))
            .collect();
        assert!(leftovers.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}
