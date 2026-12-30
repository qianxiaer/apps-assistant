//! JSON 持久化共享工具：原子写 + 损坏文件备份。
//! history/config 损坏时绝不静默清零：原文件复制为 .bak 并把错误抛给调用方，
//! 避免隔离区文件成孤儿、用户白名单静默丢失。

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

/// 原子写：写临时文件并 fsync 后 rename 覆盖目标。
/// 临时文件名带进程号与随机后缀，避免并发写互相踩踏（调用方仍应持锁串行化）。
pub fn atomic_write(path: &Path, data: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建数据目录失败: {e}"))?;
    }
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "data.json".to_string());
    let tmp = path.with_file_name(format!(
        "{file_name}.tmp-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    let write_res = (|| -> Result<(), String> {
        let mut f = fs::File::create(&tmp).map_err(|e| format!("创建临时文件失败: {e}"))?;
        f.write_all(data.as_bytes())
            .map_err(|e| format!("写入临时文件失败: {e}"))?;
        f.sync_all().map_err(|e| format!("同步临时文件失败: {e}"))?;
        drop(f);
        fs::rename(&tmp, path).map_err(|e| format!("原子更新 {} 失败: {e}", path.display()))
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_res
}

/// 每个数据文件最多保留的损坏备份份数，超限删最旧的，
/// 避免反复启动反复备份把目录堆满。
pub const MAX_CORRUPT_BACKUPS: usize = 3;

fn corrupt_backup_names(dir: &Path, file_name: &str) -> Vec<PathBuf> {
    let prefix = format!("{file_name}.");
    let plain = format!("{file_name}.bak");
    let Ok(rd) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .map(|n| {
                    let n = n.to_string_lossy();
                    n == plain || (n.starts_with(&prefix) && n.ends_with(".bak"))
                })
                .unwrap_or(false)
        })
        .collect();
    // 最旧在前：先按修改时间，再按文件名（时间戳命名可比）
    out.sort_by(|a, b| {
        let ma = fs::metadata(a).and_then(|m| m.modified()).ok();
        let mb = fs::metadata(b).and_then(|m| m.modified()).ok();
        ma.cmp(&mb).then_with(|| a.cmp(b))
    });
    out
}

fn prune_corrupt_backups(path: &Path, keep: usize, protect: &Path) {
    let Some(dir) = path.parent() else { return };
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "data.json".to_string());
    let old_keep = keep.saturating_sub(1);
    let others: Vec<PathBuf> = corrupt_backup_names(dir, &file_name)
        .into_iter()
        .filter(|p| p != protect)
        .collect();
    if others.len() > old_keep {
        for old in &others[..others.len() - old_keep] {
            let _ = fs::remove_file(old);
        }
    }
}

/// 把损坏文件复制为 `<原名>.bak`（已存在则加时间戳后缀），返回备份路径。
/// 备份后按 MAX_CORRUPT_BACKUPS 限份，删最旧的（且保护本次刚创建的备份）。
pub fn backup_corrupt_file(path: &Path) -> Result<PathBuf, String> {
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "data.json".to_string());
    let mut bak = path.with_file_name(format!("{file_name}.bak"));
    if bak.exists() {
        let stamp = chrono::Local::now().format("%Y%m%d%H%M%S");
        bak = path.with_file_name(format!("{file_name}.{stamp}.bak"));
        if bak.exists() {
            // 同一秒内重复备份：加随机后缀，不覆盖上一份
            bak = path.with_file_name(format!(
                "{file_name}.{stamp}-{}.bak",
                uuid::Uuid::new_v4().simple()
            ));
        }
    }
    // 读后写入新文件，避免 Windows CopyFileEx 保留原文件旧 LastWriteTime 影响排序
    let data = fs::read(path)
        .map_err(|e| format!("读取损坏文件 {} 失败: {e}", path.display()))?;
    fs::write(&bak, &data)
        .map_err(|e| format!("备份损坏文件 {} 失败: {e}", path.display()))?;
    prune_corrupt_backups(path, MAX_CORRUPT_BACKUPS, &bak);
    Ok(bak)
}

/// 解码 JSON 文件字节：容忍 UTF-8 BOM（记事本另存）与
/// UTF-16 LE/BE BOM（PowerShell Out-File 默认），其余按 UTF-8 严格解码。
fn decode_json_bytes(bytes: &[u8]) -> Result<String, String> {
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8(rest.to_vec())
            .map_err(|e| format!("文件不是合法 UTF-8: {e}"));
    }
    for (bom, little_endian) in [([0xFF, 0xFE], true), ([0xFE, 0xFF], false)] {
        if let Some(rest) = bytes.strip_prefix(&bom) {
            if rest.len() % 2 != 0 {
                return Err("UTF-16 文件长度为奇数，已损坏".to_string());
            }
            let units: Vec<u16> = rest
                .chunks_exact(2)
                .map(|c| {
                    if little_endian {
                        u16::from_le_bytes([c[0], c[1]])
                    } else {
                        u16::from_be_bytes([c[0], c[1]])
                    }
                })
                .collect();
            return String::from_utf16(&units)
                .map_err(|e| format!("文件不是合法 UTF-16: {e}"));
        }
    }
    // 无 BOM 但开头仍可能混入 U+FEFF 字符，一并剥掉
    let text = String::from_utf8(bytes.to_vec())
        .map_err(|e| format!("文件不是合法 UTF-8: {e}"))?;
    Ok(text.strip_prefix('\u{FEFF}').unwrap_or(&text).to_string())
}

/// 读取并解析 JSON 文件：
/// - 文件不存在 → Ok(None)
/// - 解析失败 → 备份 .bak 后 Err（不返回默认值、不覆盖原文件）
/// - 其他 IO 错误 → Err
pub fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>, String> {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("读取 {} 失败: {e}", path.display())),
    };
    let raw = match decode_json_bytes(&bytes) {
        Ok(r) => r,
        Err(e) => {
            let bak = backup_corrupt_file(path)?;
            return Err(format!(
                "{} 已损坏（{e}），原件已备份到 {}，已停止操作以免覆盖丢失数据，请检查后手动处理",
                path.display(),
                bak.display()
            ));
        }
    };
    match serde_json::from_str::<T>(&raw) {
        Ok(v) => Ok(Some(v)),
        Err(e) => {
            let bak = backup_corrupt_file(path)?;
            Err(format!(
                "{} 已损坏（{e}），原件已备份到 {}，已停止操作以免覆盖丢失数据，请检查后手动处理",
                path.display(),
                bak.display()
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_and_corrupt_backup() {
        let dir = std::env::temp_dir().join(format!("persist_test_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("data.json");
        atomic_write(&p, "[1,2,3]").unwrap();
        let v: Option<Vec<i32>> = read_json(&p).unwrap();
        assert_eq!(v, Some(vec![1, 2, 3]));
        // 覆盖写
        atomic_write(&p, "[4]").unwrap();
        let v: Option<Vec<i32>> = read_json(&p).unwrap();
        assert_eq!(v, Some(vec![4]));
        // 损坏：报错 + .bak 备份 + 原文件不被清零
        fs::write(&p, "{not json").unwrap();
        let err = read_json::<Vec<i32>>(&p).unwrap_err();
        assert!(err.contains(".bak"), "err={err}");
        assert!(dir.join("data.json.bak").exists());
        assert_eq!(fs::read_to_string(&p).unwrap(), "{not json");
        // 不存在 → None
        let v: Option<Vec<i32>> = read_json(&dir.join("missing.json")).unwrap();
        assert_eq!(v, None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_json_tolerates_utf8_and_utf16_bom() {
        let dir = std::env::temp_dir().join(format!("persist_bom_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("data.json");
        // UTF-8 BOM（记事本另存）
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend_from_slice(b"[1,2]");
        fs::write(&p, &bytes).unwrap();
        assert_eq!(read_json::<Vec<i32>>(&p).unwrap(), Some(vec![1, 2]));
        // UTF-16 LE BOM（PowerShell Out-File）
        let mut bytes = vec![0xFF, 0xFE];
        for unit in "[3]".encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        fs::write(&p, &bytes).unwrap();
        assert_eq!(read_json::<Vec<i32>>(&p).unwrap(), Some(vec![3]));
        // BOM 后仍是坏 JSON：照常备份报错，不静默
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend_from_slice(b"{broken");
        fs::write(&p, &bytes).unwrap();
        assert!(read_json::<Vec<i32>>(&p).is_err());
        assert!(dir.join("data.json.bak").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_backups_are_pruned_to_limit() {
        let dir = std::env::temp_dir().join(format!("persist_prune_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("data.json");
        fs::write(&p, "{broken").unwrap();
        // 预置多份旧备份（时间戳命名，越小越旧）
        for stamp in ["20200101000000", "20210101000000", "20220101000000", "20230101000000"] {
            fs::write(dir.join(format!("data.json.{stamp}.bak")), "old").unwrap();
        }
        backup_corrupt_file(&p).unwrap();
        let backups = corrupt_backup_names(&dir, "data.json");
        assert_eq!(backups.len(), MAX_CORRUPT_BACKUPS);
        // 最新一份（本次备份）必须保留
        assert!(dir.join("data.json.bak").exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
