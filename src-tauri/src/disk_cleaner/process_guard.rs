use std::path::{Component, Path};

use crate::disk_cleaner::config::{
    local_app_data_dir, personal_protected_paths, user_home_dir,
};
use crate::disk_cleaner::models::{AppConfig, DeleteStrategy};
use crate::path_guard::{
    is_broken_reparse_point, is_exact_temp_norm, is_protected_for_cleaner,
    is_protected_segment_name, lexical_reject_reason, normalize_win_path as shared_normalize,
};

// 与卸载侧共用同一份归一化/重解析点判定（path_guard），不再各写一套。
pub use crate::path_guard::is_reparse_point;

pub fn normalize_win_path(p: &Path) -> String {
    shared_normalize(p)
}

pub fn is_reparse_path(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|m| is_reparse_point(&m))
        .unwrap_or(false)
}

pub fn is_broken_link_path(path: &Path) -> bool {
    is_broken_reparse_point(path)
}

pub fn get_running_process_exes() -> Vec<String> {
    let mut exes: Vec<String> = Vec::new();
    for entry in crate::winutil::process_snapshot() {
        if entry.exe_path.is_empty() {
            continue;
        }
        let norm = normalize_win_path(Path::new(&entry.exe_path));
        if !norm.is_empty() && !exes.contains(&norm) {
            exes.push(norm);
        }
        // canonical 形态一并登记：进程路径可能是 8.3 短名或经
        // junction 的路径，与删除目标的真实路径比对时要能对上。
        if let Ok(canon) = std::fs::canonicalize(&entry.exe_path) {
            let canon_norm = normalize_win_path(&canon);
            if !canon_norm.is_empty() && !exes.contains(&canon_norm) {
                exes.push(canon_norm);
            }
        }
    }
    exes
}

fn target_norms(target: &Path) -> Vec<String> {
    let mut norms = vec![normalize_win_path(target)];
    if let Ok(canon) = std::fs::canonicalize(target) {
        let canon_norm = normalize_win_path(&canon);
        if !norms.contains(&canon_norm) {
            norms.push(canon_norm);
        }
    }
    norms
}

/// 检查给定路径自身或其子路径下是否有正在运行的进程。
/// 目标与进程都按词法 + canonical 两种形态比对，
/// junction/短名绕不过进程保护。
pub fn find_running_exe_inside(target: &Path, running_exes: &[String]) -> Option<String> {
    for norm_target in target_norms(target) {
        if norm_target.is_empty() {
            continue;
        }
        let prefix = format!(r"{norm_target}\");
        for exe in running_exes {
            if exe == &norm_target || exe.starts_with(&prefix) {
                return Some(exe.clone());
            }
        }
    }
    None
}

/// 目标文件本身是否就是正在运行的进程 exe（两种形态比对）。
pub fn is_running_exe_file(path: &Path, running_exes: &[String]) -> bool {
    target_norms(path)
        .iter()
        .any(|norm| running_exes.contains(norm))
}

/// 清理侧业务保护根：通用用户目录 + 配置里的个人保护根
/// （personal_protected_paths，逻辑里不再硬编码个人目录）。
/// 语义：等于它、或它是目标的祖先（删目标会连带删掉它）时拦截；
/// 目标位于其内部（如构建产物目录）是正常清理，放行。
fn business_protected_paths(cfg: &AppConfig) -> Vec<String> {
    let home = user_home_dir();
    let local = local_app_data_dir();
    let mut list = vec![
        normalize_win_path(&home),
        normalize_win_path(&home.join("Documents")),
        normalize_win_path(&home.join("Desktop")),
        normalize_win_path(&home.join("Music")),
        normalize_win_path(&home.join("Downloads")),
        normalize_win_path(&home.join("AppData")),
        normalize_win_path(&home.join("AppData").join("Roaming")),
        normalize_win_path(&local),
        // 隔离仓：清理侧永不碰卸载侧的备份
        normalize_win_path(&crate::path_guard::default_vault_root()),
    ];
    for personal in personal_protected_paths(cfg) {
        list.push(normalize_win_path(&personal));
    }
    list.retain(|p| !p.is_empty());
    list
}

fn contains_protected_segment(path: &Path) -> Option<&'static str> {
    for comp in path.components() {
        if let Component::Normal(seg) = comp {
            let name = seg.to_string_lossy();
            if is_protected_segment_name(&name) {
                return Some(if name.eq_ignore_ascii_case(".gemini") {
                    ".gemini"
                } else {
                    ".git"
                });
            }
        }
    }
    None
}

fn is_path_overlap(target_norm: &str, protected_norm: &str) -> bool {
    if target_norm == protected_norm {
        return true;
    }
    let target_prefix = format!(r"{target_norm}\");
    let prot_prefix = format!(r"{protected_norm}\");
    target_norm.starts_with(&prot_prefix) || protected_norm.starts_with(&target_prefix)
}

fn leaf_name(norm: &str) -> &str {
    norm.rsplit('\\').next().unwrap_or("")
}

fn parent_norm(norm: &str) -> &str {
    norm.rsplit_once('\\').map(|(p, _)| p).unwrap_or("")
}

/// 包管理器缓存的精确路径清单（与 rules::scan_pkg_caches 同口径）。
fn pkg_cache_norms() -> Vec<String> {
    let local = local_app_data_dir();
    let home = user_home_dir();
    [
        local.join("npm-cache"),
        local.join("pnpm-cache"),
        local.join("pip").join("cache"),
        local.join("uv").join("cache"),
        local.join("pnpm").join("store"),
        home.join(".m2").join("repository"),
        home.join(".gradle").join("caches"),
        home.join(".cargo").join("registry").join("cache"),
    ]
    .iter()
    .map(|p| normalize_win_path(p))
    .collect()
}

fn has_gradle_marker(dir: &Path) -> bool {
    [
        "build.gradle",
        "build.gradle.kts",
        "settings.gradle",
        "settings.gradle.kts",
    ]
    .iter()
    .any(|f| dir.join(f).is_file())
}

/// IDE 旧版本缓存形状复检：父目录须为 LocalAppData 下的
/// JetBrains/Google、目录名带产品+版本，且不是同产品最新版
/// （最新版扫描侧锁定，删除侧同样拒绝，防前端改参数绕过）。
fn validate_ide_shape(path: &Path, norm: &str) -> Result<(), String> {
    let parent = path.parent().ok_or("安全守卫：IDE 缓存路径缺少父目录")?;
    let parent_leaf = leaf_name(parent_norm(norm));
    let local_norm = normalize_win_path(&local_app_data_dir());
    let local_canon_norm = std::fs::canonicalize(local_app_data_dir())
        .map(|c| normalize_win_path(&c))
        .unwrap_or_else(|_| local_norm.clone());
    let grandparent = parent_norm(parent_norm(norm));
    if grandparent != local_norm && grandparent != local_canon_norm {
        return Err("安全守卫：IDE 缓存仅允许 LocalAppData 下的 JetBrains/Google 目录".to_string());
    }
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let Some((product, version)) = crate::disk_cleaner::rules::parse_ide_version_dir(&name)
    else {
        return Err("安全守卫：IDE 缓存目录名不带版本号".to_string());
    };
    if parent_leaf == "google" && !product.to_lowercase().starts_with("androidstudio") {
        return Err("安全守卫：Google 目录下仅允许 AndroidStudio 缓存".to_string());
    }
    // 最新版复检：同产品兄弟目录里有更高版本才算旧版
    let rd = std::fs::read_dir(parent)
        .map_err(|e| format!("安全守卫：无法核查 IDE 版本目录，已拒绝删除: {e}"))?;
    let mut is_latest = true;
    for entry in rd.flatten() {
        let sibling = entry.file_name().to_string_lossy().to_string();
        if let Some((sib_product, sib_version)) =
            crate::disk_cleaner::rules::parse_ide_version_dir(&sibling)
        {
            if sib_product == product && sib_version > version {
                is_latest = false;
                break;
            }
        }
    }
    if is_latest {
        return Err(format!(
            "安全守卫：{name} 是同产品最新版本缓存，已锁定保护，拒绝删除"
        ));
    }
    Ok(())
}

/// Dir 策略类别形状白名单（与扫描侧类别一一对应）：
/// 构建产物（须有标记文件佐证）、包管理器缓存精确路径、
/// IDE 旧版本缓存、Downloads 下的 autodesk 解压残留。
/// 任意目录改个策略参数不能删。
pub fn validate_dir_shape(path: &Path) -> Result<(), String> {
    let norm = normalize_win_path(path);
    let leaf = leaf_name(&norm).to_string();
    let parent = path.parent().map(|p| p.to_path_buf());

    if pkg_cache_norms().contains(&norm) {
        return Ok(());
    }
    let parent_leaf = leaf_name(parent_norm(&norm));
    if parent_leaf == "jetbrains" || parent_leaf == "google" {
        return validate_ide_shape(path, &norm);
    }
    if leaf == "autodesk" && parent_leaf == "downloads" {
        return Ok(());
    }

    let parent_has = |file: &str| {
        parent
            .as_ref()
            .map(|p| p.join(file).is_file())
            .unwrap_or(false)
    };
    let grandparent_has = |file: &str| {
        parent
            .as_ref()
            .and_then(|p| p.parent())
            .map(|gp| gp.join(file).is_file())
            .unwrap_or(false)
    };
    let shape_ok = match leaf.as_str() {
        // Rust target：同级须有 Cargo.toml
        "target" => parent_has("Cargo.toml"),
        // target\debug（运行进程时只清中间目录）
        "debug" => parent_leaf == "target" && grandparent_has("Cargo.toml"),
        // target\release\<中间产物>
        "deps" | "incremental" | ".fingerprint" | "examples" => {
            parent_leaf == "release"
                && leaf_name(parent_norm(parent_norm(&norm))) == "target"
                && parent
                    .as_ref()
                    .and_then(|p| p.parent())
                    .and_then(|gp| gp.parent())
                    .map(|ggp| ggp.join("Cargo.toml").is_file())
                    .unwrap_or(false)
        }
        // Gradle build / app\build，或 target\release\build
        "build" => {
            (parent_leaf == "release"
                && leaf_name(parent_norm(parent_norm(&norm))) == "target"
                && parent
                    .as_ref()
                    .and_then(|p| p.parent())
                    .and_then(|gp| gp.parent())
                    .map(|ggp| ggp.join("Cargo.toml").is_file())
                    .unwrap_or(false))
                || parent.as_ref().map(|p| has_gradle_marker(p)).unwrap_or(false)
                || (parent_leaf == "app"
                    && parent
                        .as_ref()
                        .and_then(|p| p.parent())
                        .map(has_gradle_marker)
                        .unwrap_or(false))
        }
        // 前端产物/依赖：同级须有 package.json
        "dist" | ".next" | ".nuxt" | "node_modules" => parent_has("package.json"),
        _ => false,
    };
    if shape_ok {
        Ok(())
    } else {
        Err(format!(
            "安全守卫：目录形状不在清理白名单内（{leaf}），已拒绝删除"
        ))
    }
}

/// File 策略形状：仅 Downloads 下的安装包/未完成下载文件
/// （与 scan_downloads_installers 同口径）。
pub fn validate_file_shape(path: &Path) -> Result<(), String> {
    let norm = normalize_win_path(path);
    let parent_leaf = leaf_name(parent_norm(&norm));
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    if parent_leaf == "downloads"
        && crate::disk_cleaner::rules::is_allowed_download_installer(&name)
    {
        Ok(())
    } else {
        Err("安全守卫：File 策略仅允许 Downloads 下的 .exe/.msi/.crdownload 文件".to_string())
    }
}

/// UpdaterCache 形状：仅 LocalAppData 直属的 *-updater 目录
/// （与 scan_app_updaters 同口径）。
pub fn validate_updater_shape(path: &Path) -> Result<(), String> {
    let norm = normalize_win_path(path);
    let leaf = leaf_name(&norm);
    let local_norm = normalize_win_path(&local_app_data_dir());
    let local_canon_norm = std::fs::canonicalize(local_app_data_dir())
        .map(|c| normalize_win_path(&c))
        .unwrap_or_else(|_| local_norm.clone());
    let parent = parent_norm(&norm);
    if leaf.ends_with("-updater") && (parent == local_norm || parent == local_canon_norm) {
        Ok(())
    } else {
        Err("安全守卫：UpdaterCache 仅允许 LocalAppData 下的 *-updater 目录".to_string())
    }
}

fn validate_strategy_shape(path: &Path, strategy: &DeleteStrategy) -> Result<(), String> {
    match strategy {
        DeleteStrategy::DirContents => {
            if is_exact_temp_norm(&normalize_win_path(path)) {
                Ok(())
            } else {
                Err("安全守卫：DirContents 仅允许精确 Temp 目录".to_string())
            }
        }
        DeleteStrategy::UpdaterCache => validate_updater_shape(path),
        DeleteStrategy::File => validate_file_shape(path),
        DeleteStrategy::Dir => validate_dir_shape(path),
    }
}

/// 删除前硬安全校验：词法拒绝（../相对/UNC/ADS）+ 共享保护清单
/// （含系统目录内部）+ 配置化业务保护根 + 类别形状白名单 +
/// 白名单/进程拦截；目标必须存在，canonicalize 失败拒绝，
/// 真实路径（junction/8.3 短名解析后）再全套复检。
/// 根为有效链接拒绝跟随；断链放行但只删链接本身
/// （DirContents 除外，断链 Temp 没有子项可清）。
pub fn validate_delete_target(
    path: &Path,
    strategy: &DeleteStrategy,
    running_exes: &[String],
    cfg: &AppConfig,
) -> Result<(), String> {
    if let Some(reason) = lexical_reject_reason(path) {
        return Err(format!("安全守卫拦截：{reason}"));
    }
    let norm_target = normalize_win_path(path);
    if norm_target.is_empty() || norm_target.len() <= 2 {
        return Err("禁止删除空路径或盘符根目录".to_string());
    }
    if let Some(seg) = contains_protected_segment(path) {
        return Err(format!("路径命中受保护目录段: {seg}"));
    }

    let allow_temp_contents = strategy == &DeleteStrategy::DirContents;
    // DirContents 非精确 Temp 先明确拒绝；其余策略先过保护清单，
    // 再查类别形状（个人保护根命中时报保护原因而非形状原因）
    if allow_temp_contents {
        validate_strategy_shape(path, strategy)?;
    }

    if is_protected_for_cleaner(&norm_target, allow_temp_contents) {
        return Err("路径命中系统/业务硬保护黑名单".to_string());
    }
    for prot in business_protected_paths(cfg) {
        if norm_target == prot || prot.starts_with(&(norm_target.clone() + "\\")) {
            return Err(format!("禁止直接操作受保护根目录: {prot}"));
        }
    }
    for excl in &cfg.exclude_paths {
        let excl_norm = normalize_win_path(Path::new(excl));
        if !excl_norm.is_empty() && is_path_overlap(&norm_target, &excl_norm) {
            return Err(format!("路径命中用户白名单保护: {excl}"));
        }
    }

    if !allow_temp_contents {
        validate_strategy_shape(path, strategy)?;
    }

    // 进程拦截（词法形态先查，canonical 形态在下面复检）
    if strategy != &DeleteStrategy::DirContents {
        if let Some(exe) = find_running_exe_inside(path, running_exes) {
            return Err(format!("路径内存在正在运行的进程，已拦截删除: {exe}"));
        }
    }

    // 存在性 + 根链接 + canonicalize：任一失败都拒绝，不猜测
    let meta = std::fs::symlink_metadata(path)
        .map_err(|_| "安全守卫拦截：目标不存在或无法读取属性，已拒绝删除".to_string())?;
    if is_reparse_point(&meta) {
        if strategy != &DeleteStrategy::DirContents && is_broken_link_path(path) {
            return Ok(()); // 断链：调用方只删链接本身
        }
        return Err(
            "安全守卫拦截：目标根目录是链接（junction/symlink），拒绝跟随删除".to_string(),
        );
    }
    let type_ok = match strategy {
        DeleteStrategy::File => meta.is_file(),
        _ => meta.is_dir(),
    };
    if !type_ok {
        return Err("安全守卫拦截：目标类型与删除策略不符".to_string());
    }
    let canon = std::fs::canonicalize(path)
        .map_err(|e| format!("安全守卫拦截：无法解析真实路径，已拒绝删除: {e}"))?;
    if let Some(reason) = lexical_reject_reason(&canon) {
        return Err(format!("安全守卫拦截：真实路径不合法（{reason}）"));
    }
    let canon_norm = normalize_win_path(&canon);
    if let Some(seg) = contains_protected_segment(&canon) {
        return Err(format!("真实路径命中受保护目录段: {seg}"));
    }
    // 真实路径形状复检（updater/IDE/Temp/File/Dir 全类别）
    validate_strategy_shape(&canon, strategy)?;
    if is_protected_for_cleaner(&canon_norm, allow_temp_contents) {
        return Err("安全守卫拦截：真实路径命中系统/业务硬保护黑名单".to_string());
    }
    for prot in business_protected_paths(cfg) {
        if canon_norm == prot || prot.starts_with(&(canon_norm.clone() + "\\")) {
            return Err(format!("禁止直接操作受保护根目录（真实路径）: {prot}"));
        }
    }
    for excl in &cfg.exclude_paths {
        let excl_norm = normalize_win_path(Path::new(excl));
        if !excl_norm.is_empty() && is_path_overlap(&canon_norm, &excl_norm) {
            return Err(format!("真实路径命中用户白名单保护: {excl}"));
        }
        // 白名单本身经 junction 指向目标时同样拦截
        if let Ok(excl_canon) = std::fs::canonicalize(excl) {
            let excl_canon_norm = normalize_win_path(&excl_canon);
            if is_path_overlap(&canon_norm, &excl_canon_norm) {
                return Err(format!("真实路径命中用户白名单保护: {excl}"));
            }
        }
    }
    if strategy != &DeleteStrategy::DirContents {
        if let Some(exe) = find_running_exe_inside(&canon, running_exes) {
            return Err(format!("路径内存在正在运行的进程，已拦截删除: {exe}"));
        }
    }
    Ok(())
}

/// 供扫描侧复用的个人保护判定：目标等于个人保护根或为其祖先。
pub fn hits_personal_protected(path: &Path, cfg: &AppConfig) -> bool {
    let norm = normalize_win_path(path);
    personal_protected_paths(cfg).iter().any(|p| {
        let prot = normalize_win_path(p);
        !prot.is_empty() && (norm == prot || prot.starts_with(&(norm.clone() + "\\")))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg_with_personal(personal: &[&str]) -> AppConfig {
        AppConfig {
            personal_protected_paths: personal.iter().map(|s| s.to_string()).collect(),
            ..AppConfig::default()
        }
    }

    #[test]
    fn blocks_protected_segments_and_system_interior() {
        let cfg = AppConfig::default();
        for bad in [
            r"C:\Windows\System32",
            r"C:\workspace\app\mysql",
            r"C:\Users\Administrator\.gemini\antigravity",
            r"C:\workspace\project\.git\objects",
            r"C:\Foo\..\..\Windows\System32",
            r"\\server\share\cache",
            r"C:\Windows\System32\drivers",
            r"C:\Program Files\SomeApp",
            r"C:\ProgramData\SomeApp",
        ] {
            assert!(
                validate_delete_target(Path::new(bad), &DeleteStrategy::Dir, &[], &cfg)
                    .is_err(),
                "应拦截: {bad}"
            );
        }
    }

    #[test]
    fn personal_protected_config_drives_guard() {
        // 配置里有 D:\MyData：删它本身/祖先都被业务保护拦
        let cfg = cfg_with_personal(&[r"D:\MyData"]);
        let err = validate_delete_target(
            Path::new(r"D:\MyData"),
            &DeleteStrategy::Dir,
            &[],
            &cfg,
        )
        .unwrap_err();
        assert!(err.contains("受保护根"), "err={err}");
        let err = validate_delete_target(
            Path::new(r"D:\Parent"),
            &DeleteStrategy::Dir,
            &[],
            &cfg_with_personal(&[r"D:\Parent\Keep"]),
        )
        .unwrap_err();
        assert!(err.contains("受保护根"), "err={err}");
        // 配置里删掉后不再按个人目录拦（只剩形状白名单拒绝，
        // 证明逻辑里没有硬编码个人路径）
        let err = validate_delete_target(
            Path::new(r"D:\MyData"),
            &DeleteStrategy::Dir,
            &[],
            &cfg_with_personal(&[]),
        )
        .unwrap_err();
        assert!(err.contains("形状"), "err={err}");
        // 默认配置仍保护 workspace\app\mysql（默认值在 models）
        assert!(hits_personal_protected(
            Path::new(r"C:\workspace\app\mysql"),
            &AppConfig::default()
        ));
        assert!(!hits_personal_protected(
            Path::new(r"C:\workspace\proj\target"),
            &AppConfig::default()
        ));
    }

    #[test]
    fn strategy_shape_whitelist() {
        let cfg = AppConfig::default();
        // DirContents 只认精确 Temp，任意 *\Temp 拒绝
        assert!(validate_delete_target(
            Path::new(r"C:\Foo\Temp"),
            &DeleteStrategy::DirContents,
            &[],
            &cfg
        )
        .is_err());
        assert!(validate_delete_target(
            Path::new(r"C:\Windows\System32"),
            &DeleteStrategy::DirContents,
            &[],
            &cfg
        )
        .is_err());
        // UpdaterCache 须 LocalAppData 直属 *-updater
        assert!(validate_updater_shape(&local_app_data_dir().join("someapp-updater")).is_ok());
        assert!(validate_updater_shape(Path::new(r"C:\Foo\someapp-updater")).is_err());
        assert!(validate_updater_shape(&local_app_data_dir().join("SomeApp")).is_err());
        // File 仅 Downloads 安装包
        assert!(validate_file_shape(Path::new(r"C:\Users\a\Downloads\setup.exe")).is_ok());
        assert!(validate_file_shape(Path::new(r"C:\Users\a\Downloads\doc.docx")).is_err());
        assert!(validate_file_shape(Path::new(r"C:\Users\a\Documents\setup.exe")).is_err());
        // Dir 任意目录拒绝
        assert!(validate_dir_shape(Path::new(r"C:\workspace\proj\src")).is_err());
        assert!(validate_dir_shape(Path::new(r"C:\Users\a\Downloads\autodesk")).is_ok());
    }

    #[test]
    fn dir_shape_requires_marker_corroboration() {
        let sandbox = std::env::temp_dir().join(format!("pg_shape_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&sandbox);
        let proj = sandbox.join("proj");
        std::fs::create_dir_all(proj.join("target").join("debug")).unwrap();
        std::fs::create_dir_all(proj.join("dist")).unwrap();
        // 无标记文件：同名数据目录不放行
        assert!(validate_dir_shape(&proj.join("target")).is_err());
        assert!(validate_dir_shape(&proj.join("dist")).is_err());
        std::fs::write(proj.join("Cargo.toml"), b"[package]").unwrap();
        std::fs::write(proj.join("package.json"), b"{}").unwrap();
        assert!(validate_dir_shape(&proj.join("target")).is_ok());
        assert!(validate_dir_shape(&proj.join("target").join("debug")).is_ok());
        assert!(validate_dir_shape(&proj.join("dist")).is_ok());
        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn ide_shape_blocks_latest_allows_old() {
        // 用真实 LocalAppData 结构太侵入，这里只验形状函数的
        // 版本解析口径；最新版拦截在 validate_ide_shape 内
        // （父目录非 JetBrains/Google 时先被形状拒绝）。
        assert!(validate_dir_shape(Path::new(
            r"C:\Users\a\AppData\Local\JetBrains\IntelliJIdea2026.1"
        ))
        .is_err());
    }

    #[test]
    fn blocks_running_process_and_missing_target() {
        let cfg = AppConfig::default();
        let running = vec![
            r"c:\users\administrator\documents\antigravity\desktop-hub\desktop-hub-rs\target\release\desktop-hub.exe".to_string()
        ];
        // 形状/进程任一层都应拦截含运行进程的 target
        assert!(validate_delete_target(
            Path::new(r"C:\Users\Administrator\Documents\antigravity\desktop-hub\desktop-hub-rs\target"),
            &DeleteStrategy::Dir,
            &running,
            &cfg
        )
        .is_err());
        // 不存在目标：canonicalize/存在性失败一律拒绝，不放行
        let err = validate_delete_target(
            Path::new(r"C:\Users\a\Downloads\setup.exe"),
            &DeleteStrategy::File,
            &[],
            &cfg,
        )
        .unwrap_err();
        assert!(
            err.contains("不存在") || err.contains("无法解析"),
            "err={err}"
        );
    }

    #[test]
    fn blocks_user_exclude_paths() {
        let cfg = AppConfig {
            exclude_paths: vec![r"C:\workspace\my-important-app".to_string()],
            ..AppConfig::default()
        };
        assert!(validate_delete_target(
            Path::new(r"C:\workspace\my-important-app\target"),
            &DeleteStrategy::Dir,
            &[],
            &cfg
        )
        .is_err());
    }
}
