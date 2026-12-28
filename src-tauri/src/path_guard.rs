//! 共享路径护栏：卸载侧（safety）与垃圾清理侧（disk_cleaner）共用同一份
//! 保护清单与校验逻辑，避免两套字符串匹配口径不一致被绕过。
//!
//! 防线分三层：
//! 1. 词法拒绝：相对路径、UNC/设备路径、ADS（冒号流）、含 `..`/`.` 组件、
//!    组件尾随点/空格（Windows 会剥掉）一律拒绝，不进入后续判定。
//! 2. 规范化字符串判定：按路径组件边界匹配保护清单（精确根 + 前缀子树）。
//! 3. 删除前 canonicalize 复检：解析 junction/symlink 与 8.3 短名后，
//!    对真实目标再跑一遍第 2 层；根目录本身是重解析点时拒绝跟随。

use std::fs;
use std::path::{Path, PathBuf};

#[cfg(windows)]
use std::os::windows::fs::MetadataExt;

/// Windows 文件重解析点属性标志 (FILE_ATTRIBUTE_REPARSE_POINT)
pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

pub fn is_reparse_point(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// 归一化 Windows 路径：剥离 \\?\ 前缀、统一小写反斜杠、折叠重复分隔符、去尾分隔符。
pub fn normalize_win_path(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('/', "\\");
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    let mut s = stripped.trim().trim_end_matches('\\').to_lowercase();
    while s.contains(r"\\") {
        s = s.replace(r"\\", r"\");
    }
    s
}

/// 词法层拒绝原因。返回 Some 表示该路径形态本身不允许作为删除目标，
/// 无论它指向哪里。注意 `\\?\C:\...`（canonicalize 的产物）是合法的，
/// 但 `\\?\UNC\...` 与普通 UNC `\\server\share` 不允许。
pub fn lexical_reject_reason(path: &Path) -> Option<String> {
    let raw = path.to_string_lossy().replace('/', "\\");
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Some("空路径".to_string());
    }
    // 设备路径与 UNC
    let lower = trimmed.to_lowercase();
    if lower.starts_with(r"\\.\") || lower.starts_with(r"\\?\unc\") {
        return Some("禁止删除 UNC/设备路径".to_string());
    }
    let body = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
    if body.starts_with(r"\\") {
        return Some("禁止删除 UNC 路径".to_string());
    }
    // 必须是盘符绝对路径 X:\...
    let bytes = body.as_bytes();
    let is_drive_abs = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'\\';
    if !is_drive_abs {
        return Some("禁止删除相对路径或无盘符路径".to_string());
    }
    // ADS：盘符冒号之后再出现冒号即为备用数据流
    if body[2..].contains(':') {
        return Some("禁止删除 ADS 备用数据流路径".to_string());
    }
    for comp in body[3..].split('\\') {
        if comp == ".." || comp == "." {
            return Some("禁止删除含 .. 或 . 组件的未规范化路径".to_string());
        }
        // Windows 会剥掉组件尾随的点和空格，"Windows." == "Windows"，可绕过黑名单
        if !comp.is_empty() && comp != comp.trim_end_matches(['.', ' ']) {
            return Some("禁止删除组件尾随点/空格的路径".to_string());
        }
        // 保留设备名
        let stem = comp.split('.').next().unwrap_or("").to_uppercase();
        if matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL"
                | "COM1" | "COM2" | "COM3" | "COM4" | "COM5" | "COM6" | "COM7" | "COM8" | "COM9"
                | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9"
        ) {
            return Some("禁止删除保留设备名路径".to_string());
        }
    }
    None
}

/// 标识符白名单校验（package_family_name、item.id 等前端传入值拼路径前）。
/// 只允许字母、数字、`.`、`_`、`-`，且不允许 `.`/`..`/以点开头。
pub fn validate_path_identifier(id: &str) -> Result<(), String> {
    let s = id.trim();
    if s.is_empty() || s.len() > 128 {
        return Err("标识符为空或过长".to_string());
    }
    if s == "." || s == ".." || s.starts_with('.') {
        return Err(format!("非法标识符: {id}"));
    }
    if !s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(format!("标识符含非法字符: {id}"));
    }
    Ok(())
}

/// join 后校验结果仍在 base 目录之下（词法层，配合标识符校验双保险）。
pub fn join_under(base: &Path, segment: &str) -> Result<PathBuf, String> {
    validate_path_identifier(segment)?;
    let joined = base.join(segment.trim());
    let base_norm = normalize_win_path(base);
    let joined_norm = normalize_win_path(&joined);
    if !joined_norm.starts_with(&(base_norm + "\\")) {
        return Err(format!("路径穿越拦截: {segment}"));
    }
    Ok(joined)
}

/// 隔离仓根目录 %LOCALAPPDATA%\AppsAssistant
pub fn default_vault_root() -> PathBuf {
    let base = std::env::var("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir());
    base.join("AppsAssistant")
}

fn env_norm(var: &str) -> Option<String> {
    std::env::var(var)
        .ok()
        .map(|v| normalize_win_path(Path::new(&v)))
        .filter(|v| !v.is_empty())
}

/// 精确保护根：等于它本身禁止删除，子目录视调用方策略而定。
fn exact_protected_roots() -> Vec<String> {
    let mut list = vec![
        normalize_win_path(&std::env::temp_dir()),
        normalize_win_path(&default_vault_root()),
    ];
    for var in [
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
        "ProgramData",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "PUBLIC",
    ] {
        if let Some(v) = env_norm(var) {
            list.push(v);
        }
    }
    for fixed in [
        r"C:\Program Files",
        r"C:\Program Files (x86)",
        r"C:\Program Files\Common Files",
        r"C:\Program Files (x86)\Common Files",
        r"C:\ProgramData",
        r"C:\Users",
        r"C:\PerfLogs",
        r"C:\Recovery",
        r"C:\System Volume Information",
        r"C:\$Recycle.Bin",
    ] {
        list.push(normalize_win_path(Path::new(fixed)));
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let p = PathBuf::from(profile);
        for sub in [
            "AppData",
            r"AppData\Local",
            r"AppData\Local\Programs",
            r"AppData\Local\Temp",
            r"AppData\Local\Microsoft",
            r"AppData\Roaming",
            r"AppData\Roaming\Microsoft",
            r"AppData\LocalLow",
            r"AppData\LocalLow\Microsoft",
            "Desktop",
            "Documents",
            "Downloads",
            "Pictures",
            "Videos",
            "Music",
            r"AppData\Roaming\Microsoft\Windows\Start Menu",
            r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs",
        ] {
            list.push(normalize_win_path(&p.join(sub)));
        }
    }
    list
}

/// 前缀保护子树：等于或位于其下都禁止删除（卸载侧口径）。
fn prefix_protected_subtrees() -> Vec<String> {
    let mut list: Vec<String> = [
        r"C:\Program Files\Common Files\Microsoft Shared",
        r"C:\Program Files (x86)\Common Files\Microsoft Shared",
        r"C:\Program Files\WindowsApps",
        r"C:\ProgramData\Microsoft",
        r"C:\System Volume Information",
        r"C:\$Recycle.Bin",
        r"C:\Recovery",
    ]
    .iter()
    .map(|p| normalize_win_path(Path::new(p)))
    .collect();
    // 隔离仓内部永不删
    list.push(normalize_win_path(&default_vault_root()));
    list
}

fn windows_dir() -> PathBuf {
    PathBuf::from(
        std::env::var("WINDIR")
            .or_else(|_| std::env::var("SystemRoot"))
            .unwrap_or_else(|_| r"C:\Windows".to_string()),
    )
}

fn windows_dir_norm() -> String {
    normalize_win_path(&windows_dir())
}

/// 精确 Temp 目录清单：扫描侧（rules::scan_temp_files）与删除护栏
/// 共用同一份，不再一处写死 `C:\Windows\Temp` + `LOCALAPPDATA\Temp`、
/// 另一处认 `%TEMP%`。DirContents 只允许恰好等于其中之一，
/// 任意 `*\Temp`（如 `C:\Foo\Temp`）不放行。
pub fn exact_temp_dirs() -> Vec<PathBuf> {
    let mut dirs = vec![windows_dir().join("Temp")];
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        if !local.trim().is_empty() {
            dirs.push(PathBuf::from(local).join("Temp"));
        }
    }
    // %TEMP%/%TMP% 指向别处时同样是系统认定的用户 Temp，一并纳入精确清单
    dirs.push(std::env::temp_dir());
    let mut seen: Vec<String> = Vec::new();
    dirs.retain(|d| {
        let norm = normalize_win_path(d);
        if norm.is_empty() || seen.contains(&norm) {
            false
        } else {
            seen.push(norm);
            true
        }
    });
    dirs
}

/// 精确 Temp 的规范化形态（含 canonicalize 解析后的真实形态，
/// 父目录是 junction/8.3 短名时删除侧拿真实路径也能对上）。
pub fn exact_temp_norms() -> Vec<String> {
    let mut norms: Vec<String> = Vec::new();
    for dir in exact_temp_dirs() {
        let norm = normalize_win_path(&dir);
        if !norms.contains(&norm) {
            norms.push(norm);
        }
        if let Ok(canon) = fs::canonicalize(&dir) {
            let canon_norm = normalize_win_path(&canon);
            if !norms.contains(&canon_norm) {
                norms.push(canon_norm);
            }
        }
    }
    norms
}

pub fn is_exact_temp_norm(norm: &str) -> bool {
    exact_temp_norms().iter().any(|t| t == norm)
}

pub fn is_protected_segment_name(name: &str) -> bool {
    name.eq_ignore_ascii_case(".git") || name.eq_ignore_ascii_case(".gemini")
}

/// 深层查找目录树内的 .git/.gemini（不跟随链接、不进入命中目录），
/// 供递归删除/回收站整目录删除前预检：命中处必须跳过并报告，
/// 不能整棵带走。最多收集 `cap` 处，避免病态大树无限收集。
pub fn find_protected_segment_dirs(root: &Path, cap: usize) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if found.len() >= cap {
            break;
        }
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for entry in rd.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if is_reparse_point(&meta) || !meta.is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if is_protected_segment_name(&name) {
                found.push(p);
                if found.len() >= cap {
                    break;
                }
            } else {
                stack.push(p);
            }
        }
    }
    found
}

/// 是否为断链：自身是重解析点，但跟随目标已不存在。
/// 断链只删链接本身、不跟随目标，是唯一允许删除的重解析点根。
pub fn is_broken_reparse_point(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(meta) => is_reparse_point(&meta) && fs::metadata(path).is_err(),
        Err(_) => false,
    }
}

fn is_under(norm: &str, root: &str) -> bool {
    norm == root || norm.starts_with(&(root.to_string() + "\\"))
}

/// 卸载侧口径：Windows 子树全拦（%TEMP% 子项除外）、精确根、保护子树、
/// C:\Users 直属子目录（用户配置根）。Program Files 下具体应用目录允许
/// （卸载残留的正常目标）。
pub fn is_protected_normalized(norm: &str) -> bool {
    if norm.is_empty() {
        return true;
    }
    // 盘符根 "c:"
    if norm.len() == 2 && norm.as_bytes()[1] == b':' {
        return true;
    }
    let is_drive_abs =
        norm.len() >= 3 && norm.as_bytes()[1] == b':' && norm.as_bytes()[2] == b'\\';
    if !is_drive_abs {
        return true;
    }
    let temp_dir = normalize_win_path(&std::env::temp_dir());
    let in_temp_child = norm.starts_with(&(temp_dir + "\\"));
    let win_norm = windows_dir_norm();
    if is_under(norm, &win_norm) && !in_temp_child {
        return true;
    }
    if exact_protected_roots().iter().any(|p| norm == p) {
        return true;
    }
    if prefix_protected_subtrees()
        .iter()
        .any(|p| is_under(norm, p))
    {
        return true;
    }
    if let Some(rest) = norm.strip_prefix(r"c:\users\") {
        if !rest.contains('\\') {
            return true;
        }
    }
    false
}

/// 清理侧更严口径：除卸载侧规则外，Program Files/(x86)、ProgramData、
/// Windows 内部（含 System32 等）一律拦——垃圾清理的目标只应来自
/// 构建产物/缓存/Temp/下载等类别白名单，不该碰已安装应用目录。
/// 唯一例外：DirContents 清理 Windows\Temp 与用户 Temp 的子项，
/// 由调用方传 allow_temp_contents=true 且目标恰为 Temp 目录本身。
pub fn is_protected_for_cleaner(norm: &str, allow_temp_contents: bool) -> bool {
    if allow_temp_contents {
        // DirContents 例外只认精确 Temp 本身；声称清 Temp 子项却
        // 指向别处（任意 *\Temp、System32 等）一律按受保护处理。
        return !is_exact_temp_norm(norm);
    }
    if is_protected_normalized(norm) {
        return true;
    }
    for root in [
        r"c:\program files",
        r"c:\program files (x86)",
        r"c:\programdata",
    ] {
        if is_under(norm, root) {
            return true;
        }
    }
    // env 指向的 ProgramFiles/ProgramData 可能不在 C 盘，同样拦子树
    for var in ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData"] {
        if let Some(v) = env_norm(var) {
            if is_under(norm, &v) {
                return true;
            }
        }
    }
    false
}

/// 完整判定：词法拒绝 + 规范化判定 + 存在时 canonicalize 后对真实目标复检
/// （解析 junction/symlink/8.3 短名）。扫描阶段用它过滤候选，
/// 删除阶段还应走 validate_delete_path 拿到更明确的拒绝原因。
pub fn is_protected_path(path: &Path) -> bool {
    if lexical_reject_reason(path).is_some() {
        return true;
    }
    if is_protected_normalized(&normalize_win_path(path)) {
        return true;
    }
    // 断链没有真实目标可解析：只删链接本身，按词法/规范化判定即可，
    // 不因 canonicalize 必然失败就把它藏起来。
    if is_broken_reparse_point(path) {
        return false;
    }
    match fs::canonicalize(path) {
        Ok(canon) => {
            if lexical_reject_reason(&canon).is_some() {
                return true;
            }
            if is_protected_normalized(&normalize_win_path(&canon)) {
                return true;
            }
        }
        // 路径存在却解析不出真实目标（权限/竞态损坏）：按受保护处理，
        // 不放行一个看不清指向的目标；不存在的候选由删除侧按 missing 拒绝。
        Err(_) => {
            if fs::symlink_metadata(path).is_ok() {
                return true;
            }
        }
    }
    false
}

/// 删除前硬校验（卸载侧）：词法拒绝、不存在、根为重解析点、canonical
/// 真实目标命中保护清单，任一命中即 Err。返回 canonical 路径供执行删除，
/// 避免校验与执行指向不同目标（junction/短名在校验后被换掉的窗口仍存在，
/// 但至少保证执行的就是校验过的真实路径）。
pub fn validate_delete_path(path: &Path) -> Result<PathBuf, String> {
    if let Some(reason) = lexical_reject_reason(path) {
        return Err(format!("安全护栏拦截：{reason}"));
    }
    if is_protected_normalized(&normalize_win_path(path)) {
        return Err("安全护栏拦截：受保护路径禁止清理".to_string());
    }
    let meta = fs::symlink_metadata(path)
        .map_err(|_| "安全护栏拦截：目标不存在或无法读取属性".to_string())?;
    if is_reparse_point(&meta) {
        // 断链例外：返回链接路径本身，调用方只删链接、不跟随目标
        if is_broken_reparse_point(path) {
            return Ok(path.to_path_buf());
        }
        return Err("安全护栏拦截：目标根目录是链接（junction/symlink），拒绝跟随删除".to_string());
    }
    let canon = fs::canonicalize(path)
        .map_err(|e| format!("安全护栏拦截：无法解析真实路径: {e}"))?;
    if let Some(reason) = lexical_reject_reason(&canon) {
        return Err(format!("安全护栏拦截：真实路径不合法（{reason}）"));
    }
    if is_protected_normalized(&normalize_win_path(&canon)) {
        return Err("安全护栏拦截：真实路径命中受保护清单".to_string());
    }
    Ok(canon)
}

/// 删除前硬校验（清理侧）：在卸载侧基础上叠加清理侧更严口径。
/// allow_temp_contents 仅 DirContents 策略且目标为 Temp 目录时为 true。
pub fn validate_cleaner_delete_path(
    path: &Path,
    allow_temp_contents: bool,
) -> Result<PathBuf, String> {
    if let Some(reason) = lexical_reject_reason(path) {
        return Err(format!("安全守卫拦截：{reason}"));
    }
    if is_protected_for_cleaner(&normalize_win_path(path), allow_temp_contents) {
        return Err("安全守卫拦截：路径命中系统/业务硬保护黑名单".to_string());
    }
    let meta = fs::symlink_metadata(path)
        .map_err(|_| "安全守卫拦截：目标不存在或无法读取属性".to_string())?;
    if is_reparse_point(&meta) {
        if is_broken_reparse_point(path) {
            return Ok(path.to_path_buf());
        }
        return Err(
            "安全守卫拦截：目标根目录是链接（junction/symlink），拒绝跟随删除".to_string(),
        );
    }
    let canon = fs::canonicalize(path)
        .map_err(|e| format!("安全守卫拦截：无法解析真实路径: {e}"))?;
    if let Some(reason) = lexical_reject_reason(&canon) {
        return Err(format!("安全守卫拦截：真实路径不合法（{reason}）"));
    }
    if is_protected_for_cleaner(&normalize_win_path(&canon), allow_temp_contents) {
        return Err("安全守卫拦截：真实路径命中系统/业务硬保护黑名单".to_string());
    }
    Ok(canon)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lexical_rejects_bypasses() {
        for bad in [
            r"C:\Foo\..\..\Windows\System32",
            r"C:\Foo\.\Bar",
            r"relative\path",
            r"\Windows\System32",
            r"\\server\share\file",
            r"\\?\UNC\server\share",
            r"\\.\C:\Windows",
            r"C:\Windows\System32\drivers\etc\hosts:ads",
            r"C:\Windows.\System32",
            r"C:\Program Files \App",
            r"C:\CON",
            "",
        ] {
            assert!(
                lexical_reject_reason(Path::new(bad)).is_some(),
                "应拒绝: {bad}"
            );
            assert!(is_protected_path(Path::new(bad)), "应保护: {bad}");
        }
        for good in [r"C:\Program Files\MyApp", r"D:\workspace\proj\target", r"\\?\C:\Users\a\AppData\Local\Temp\x"] {
            assert!(lexical_reject_reason(Path::new(good)).is_none(), "应放行词法: {good}");
        }
    }

    #[test]
    fn cleaner_blocks_inside_system_dirs() {
        // 清理侧：保护目录内部也拦
        assert!(is_protected_for_cleaner(r"c:\windows\system32\drivers", false));
        assert!(is_protected_for_cleaner(r"c:\program files\someapp", false));
        assert!(is_protected_for_cleaner(r"c:\program files (x86)\someapp\cache", false));
        assert!(is_protected_for_cleaner(r"c:\programdata\someapp", false));
        // 卸载侧：Program Files 下具体应用目录是正常残留目标
        assert!(!is_protected_normalized(r"c:\program files\someapp"));
        // Temp 子项清理例外只认 Temp 本身
        assert!(!is_protected_for_cleaner(r"c:\windows\temp", true));
        assert!(is_protected_for_cleaner(r"c:\windows\temp", false));
        assert!(is_protected_for_cleaner(r"c:\windows\system32", true));
        // 任意 *\Temp 不是精确 Temp，DirContents 例外不放行
        assert!(is_protected_for_cleaner(r"c:\foo\temp", true));
        assert!(is_protected_for_cleaner(r"d:\temp", true));
        assert!(!is_exact_temp_norm(r"c:\foo\temp"));
        // 扫描与护栏共用清单：清单里每个目录都应被护栏认作精确 Temp
        for dir in exact_temp_dirs() {
            assert!(is_exact_temp_norm(&normalize_win_path(&dir)));
        }
    }

    #[cfg(unix)]
    #[test]
    fn broken_symlink_detected_valid_symlink_not_broken() {
        let base = std::env::temp_dir().join(format!("pg_broken_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("real")).unwrap();
        std::os::unix::fs::symlink(base.join("real"), base.join("valid")).unwrap();
        std::os::unix::fs::symlink(base.join("gone"), base.join("broken")).unwrap();
        assert!(is_broken_reparse_point(&base.join("broken")));
        assert!(!is_broken_reparse_point(&base.join("valid")));
        assert!(!is_broken_reparse_point(&base.join("real")));
        assert!(!is_broken_reparse_point(&base.join("missing")));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn identifier_whitelist_blocks_traversal() {
        for bad in [r"..\..\evil", "..", ".", "a/b", r"a\b", "a:b", ".hidden", ""] {
            assert!(validate_path_identifier(bad).is_err(), "应拒绝标识符: {bad}");
        }
        for good in ["Microsoft.WindowsStore_8wekyb3d8bbwe", "item-1", "a_b.c"] {
            assert!(validate_path_identifier(good).is_ok(), "应放行标识符: {good}");
        }
        let base = Path::new(r"C:\Users\a\AppData\Local\Packages");
        assert!(join_under(base, r"..\..\Windows").is_err());
        assert!(join_under(base, "SomeApp_abc123").is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn validate_delete_path_rejects_symlink_root() {
        // Windows 上 junction 走同一 is_reparse_point 判定，真机待验
        let base = std::env::temp_dir().join(format!("pg_link_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("real")).unwrap();
        std::os::unix::fs::symlink(base.join("real"), base.join("link")).unwrap();
        // 词法层要求盘符路径，unix 临时路径会先被词法拒绝；直接验重解析判定
        let meta = fs::symlink_metadata(base.join("link")).unwrap();
        assert!(is_reparse_point(&meta));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn validate_delete_path_rejects_missing_and_traversal() {
        assert!(validate_delete_path(Path::new(r"C:\Foo\..\..\Windows")).is_err());
        assert!(validate_delete_path(Path::new(r"C:\definitely\not\exist\xyz123")).is_err());
        assert!(validate_cleaner_delete_path(Path::new(r"C:\Program Files\SomeApp"), false).is_err());
    }
}
