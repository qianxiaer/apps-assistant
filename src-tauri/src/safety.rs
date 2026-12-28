use std::collections::HashSet;
#[cfg(test)]
use std::path::PathBuf;
use std::path::Path;

// 路径护栏已抽到共享模块 path_guard，卸载侧与清理侧共用同一份保护清单。
pub use crate::path_guard::{
    default_vault_root, is_protected_path, normalize_win_path, validate_delete_path,
    validate_path_identifier,
};

/// 注册表删除护栏。区分删键与删值：
/// - 删键：Microsoft 子树默认全挡，只放行 Uninstall\<项>、App Paths\<项>；
///   Run/RunOnce 容器键本身永不删。
/// - 删值（is_value=true）：额外放行 Run/RunOnce 下的具体启动项值
///   （调用方必须先 .reg 备份），修复旧版 Run 既被 protected_exact 挡住、
///   又在 allowed_sub 里放行的自相矛盾死代码——启动项扫得出却永远删不掉。
pub fn is_protected_registry_path(hive: &str, subkey: &str) -> bool {
    is_protected_registry_delete(hive, subkey, false)
}

pub fn is_protected_registry_value_path(hive: &str, subkey: &str) -> bool {
    is_protected_registry_delete(hive, subkey, true)
}

fn is_protected_registry_delete(hive: &str, subkey: &str, is_value: bool) -> bool {
    let h = hive.trim().to_uppercase();
    if !matches!(
        h.as_str(),
        "HKCU" | "HKEY_CURRENT_USER" | "HKLM" | "HKEY_LOCAL_MACHINE"
    ) {
        return true;
    }

    let mut k = subkey
        .trim()
        .trim_matches('\\')
        .to_lowercase()
        .replace('/', "\\");
    while k.contains(r"\\") {
        k = k.replace(r"\\", r"\");
    }
    if k.is_empty() || k.split('\\').any(|c| c.is_empty() || c == ".." || c == ".") {
        return true;
    }
    if !k.starts_with("software\\") {
        return true;
    }

    // 容器键本身永不删（删值时 Run/RunOnce 例外，见下方白名单）
    let protected_exact = [
        "software",
        "software\\microsoft",
        "software\\microsoft\\windows",
        "software\\microsoft\\windows\\currentversion",
        "software\\microsoft\\windows\\currentversion\\uninstall",
        "software\\microsoft\\windows\\currentversion\\app paths",
        "software\\wow6432node",
        "software\\wow6432node\\microsoft",
        "software\\wow6432node\\microsoft\\windows",
        "software\\wow6432node\\microsoft\\windows\\currentversion",
        "software\\wow6432node\\microsoft\\windows\\currentversion\\uninstall",
        "software\\wow6432node\\microsoft\\windows\\currentversion\\app paths",
        "software\\classes",
        "software\\policies",
    ];
    if protected_exact.contains(&k.as_str()) {
        return true;
    }

    for forbidden_prefix in [
        "software\\policies\\",
        "software\\classes\\",
        "software\\wow6432node\\classes\\",
    ] {
        if k.starts_with(forbidden_prefix) {
            return true;
        }
    }

    // Microsoft 子树（含 WOW6432Node 视图）默认全挡，只放行具体白名单子项。
    // 旧版只挡 Windows NT/Explorer，SOFTWARE\Microsoft\Office、
    // \Windows Defender 等整棵子树可被递归删除。
    for base in ["software\\microsoft\\", "software\\wow6432node\\microsoft\\"] {
        if let Some(rest) = k.strip_prefix(base) {
            let allowed_key = rest.starts_with("windows\\currentversion\\uninstall\\")
                || rest.starts_with("windows\\currentversion\\app paths\\");
            let allowed_value = is_value
                && matches!(
                    rest,
                    "windows\\currentversion\\run" | "windows\\currentversion\\runonce"
                );
            return !(allowed_key || allowed_value);
        }
        if k == base.trim_end_matches('\\') {
            return true;
        }
    }

    false
}

/// Protect critical Windows system processes and this application itself from termination.
pub fn is_critical_process(name: &str, pid: u32) -> bool {
    if pid == 0 || pid == 4 || pid == std::process::id() {
        return true;
    }
    let lower = name.trim().to_lowercase();
    // 查不到名字的进程视为关键：看不清的往往是系统/提权进程，绝不照杀
    if lower.is_empty() {
        return true;
    }
    matches!(
        lower.as_str(),
        "system"
            | "idle"
            | "registry"
            | "smss.exe"
            | "csrss.exe"
            | "wininit.exe"
            | "services.exe"
            | "lsass.exe"
            | "lsm.exe"
            | "svchost.exe"
            | "winlogon.exe"
            | "explorer.exe"
            | "dwm.exe"
            | "fontdrvhost.exe"
            | "sihost.exe"
            | "taskhostw.exe"
            | "ctfmon.exe"
            | "conhost.exe"
            | "securityhealthservice.exe"
            | "msmpeng.exe"
            | "apps-assistant.exe"
    )
}

/// 展开 `%VAR%` 环境变量。注册表 InstallLocation / Run / App Paths
/// 常见 REG_EXPAND_SZ 写法（`%ProgramFiles%\Foo`、`%LOCALAPPDATA%\Foo`），
/// 不展开则路径不存在、与快捷方式/启动项里的真实路径也对不上。
/// 未知变量原样保留：调用方对 needle 与 haystack 用同一函数展开，
/// 两边都保留字面量时仍能互相匹配；只展开一边则不会误匹配。
pub fn expand_env_vars(raw: &str) -> String {
    expand_env_vars_with(raw, &|name| {
        std::env::var(name).ok().filter(|v| !v.trim().is_empty())
    })
}

/// 带注入 lookup 的纯逻辑版（可测）。lookup 收到的是原样变量名；
/// 这里先做大小写归一与常用别名互补（WINDIR↔SystemRoot 等），
/// 再交给 lookup，避免每个调用方各写一套。
pub fn expand_env_vars_with(raw: &str, lookup: &dyn Fn(&str) -> Option<String>) -> String {
    let resolve = |name: &str| -> Option<String> {
        let upper = name.trim().to_ascii_uppercase();
        if let Some(v) = lookup(&upper).or_else(|| lookup(name.trim())) {
            return Some(v);
        }
        // 别名互补：只从其它已存在的变量推导，不硬编码盘符猜测。
        let alias = match upper.as_str() {
            "WINDIR" => Some("SYSTEMROOT"),
            "SYSTEMROOT" => Some("WINDIR"),
            "TMP" => Some("TEMP"),
            "TEMP" => Some("TMP"),
            _ => None,
        };
        if let Some(a) = alias {
            if let Some(v) = lookup(a) {
                return Some(v);
            }
        }
        match upper.as_str() {
            "LOCALAPPDATA" => lookup("USERPROFILE").map(|p| format!(r"{}\AppData\Local", p.trim_end_matches('\\'))),
            "APPDATA" => lookup("USERPROFILE").map(|p| format!(r"{}\AppData\Roaming", p.trim_end_matches('\\'))),
            "USERPROFILE" => match (lookup("HOMEDRIVE"), lookup("HOMEPATH")) {
                (Some(d), Some(p)) => Some(format!("{d}{p}")),
                _ => None,
            },
            "PROGRAMFILES(X86)" => lookup("PROGRAMFILES").map(|p| {
                let p = p.trim_end_matches('\\');
                if p.to_lowercase().ends_with(" (x86)") {
                    p.to_string()
                } else {
                    format!("{p} (x86)")
                }
            }),
            "PROGRAMW6432" => lookup("PROGRAMFILES"),
            "SYSTEMDRIVE" => lookup("SYSTEMROOT")
                .or_else(|| lookup("WINDIR"))
                .and_then(|p| {
                    let b = p.as_bytes();
                    if b.len() >= 2 && b[1] == b':' {
                        Some(p[..2].to_string())
                    } else {
                        None
                    }
                }),
            _ => None,
        }
    };

    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) if end > 0 => {
                let name = &after[..end];
                // 变量名只允许字母/数字/下划线/括号/空格（如
                // ProgramFiles(x86)）；含路径分隔符说明这不是变量引用。
                let plausible = name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '(' | ')' | ' '));
                match if plausible { resolve(name) } else { None } {
                    Some(val) => {
                        // 值尾随 `\` 且后面紧跟分隔符时去掉一个，避免 `\\`；
                        // 变量单独作根目录（`C:\`）时保留原样。
                        let next_is_sep = after[end + 1..].starts_with(['\\', '/']);
                        if next_is_sep {
                            out.push_str(val.trim_end_matches('\\'));
                        } else {
                            out.push_str(&val);
                        }
                    }
                    None => {
                        out.push('%');
                        out.push_str(name);
                        out.push('%');
                    }
                }
                rest = &after[end + 1..];
            }
            _ => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

pub fn is_generic_stopword(token: &str) -> bool {
    let t = token.trim().to_lowercase();
    matches!(
        t.as_str(),
        "microsoft"
            | "windows"
            | "software"
            | "common"
            | "program"
            | "programs"
            | "files"
            | "client"
            | "helper"
            | "app"
            | "apps"
            | "application"
            | "tool"
            | "tools"
            | "updater"
            | "update"
            | "launcher"
            | "installer"
            | "setup"
            | "uninstall"
            | "uninstaller"
            | "runtime"
            | "redistributable"
            | "driver"
            | "drivers"
            | "service"
            | "services"
            | "system"
            | "core"
            | "edition"
            | "version"
            | "desktop"
            | "studio"
            | "manager"
            | "assistant"
            | "corp"
            | "corporation"
            | "inc"
            | "ltd"
            | "llc"
            | "gmbh"
            | "technologies"
            | "technology"
            | "adobe"
            | "google"
            | "intel"
            | "nvidia"
            | "amd"
            | "apple"
            | "mozilla"
            | "oracle"
            | "jetbrains"
            | "valve"
            | "tencent"
            | "alibaba"
            | "bytedance"
            | "bin"
            | "lib"
            | "x64"
            | "x86"
            | "win64"
            | "win32"
            | "arm64"
            | "amd64"
            | "beta"
            | "alpha"
            | "nightly"
            | "canary"
            | "lts"
            // 纯描述性通用词：单独或全由这类词组成的短语（如
            // "Video Player"、"Microsoft Office"）不能当应用 token，
            // 否则同名通用目录会被当成该应用残留默认勾选。
            | "pro"
            | "plus"
            | "premium"
            | "free"
            | "player"
            | "browser"
            | "editor"
            | "viewer"
            | "converter"
            | "cleaner"
            | "security"
            | "cloud"
            | "sync"
            | "backup"
            | "note"
            | "notes"
            | "music"
            | "video"
            | "photo"
            | "photos"
            | "image"
            | "images"
            | "center"
            | "centre"
            | "hub"
            | "suite"
            | "pack"
            | "lite"
            | "portable"
            | "release"
            | "stable"
            | "current"
            | "resources"
            | "resource"
            | "utils"
            | "utility"
            | "utilities"
            | "shared"
            | "settings"
            | "config"
            | "cache"
            | "temp"
            | "tmp"
            | "folder"
            | "office"
            | "professional"
            | "standard"
            | "enterprise"
            | "ultimate"
            | "advanced"
            | "express"
            | "personal"
            | "home"
            | "smart"
            | "easy"
            | "fast"
            | "super"
            | "power"
            | "master"
            | "the"
            | "for"
            | "and"
            | "with"
            | "from"
            | "data"
            | "file"
            | "user"
            | "users"
            | "public"
            | "new"
            | "main"
            | "start"
            | "run"
    )
}

/// token 是否全由通用词/版本/架构词组成（如 "Video Player"、
/// "Microsoft Office"、"2024 x64"）。这类 token 精确匹配到的目录
/// 归属无法确定，必须过滤；含任一 distinctive 词则保留整短语。
pub fn is_all_generic_token(token: &str) -> bool {
    let words: Vec<String> = token
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(|w| w.to_lowercase())
        .collect();
    if words.is_empty() {
        return true;
    }
    words.iter().all(|w| {
        is_generic_stopword(w)
            || w.chars().all(|c| c.is_ascii_digit())
            || (w.len() > 1
                && w.starts_with('v')
                && w[1..].chars().all(|c| c.is_ascii_digit()))
    })
}

/// 受控短名白名单：2 字符应用/厂商名只有名单内才允许作 token
/// （QQ、UC 等真实产品），任意 2 字符组合（IT/AI/PC…）不放行。
pub fn is_known_short_name(token: &str) -> bool {
    matches!(
        token.trim().to_lowercase().as_str(),
        "qq" | "uc" | "mi" | "hp" | "ea" | "lg"
    )
}

#[derive(Debug, Clone)]
pub struct SearchTokens {
    /// Cleaned primary app name tokens (for folder/key exact matching)
    pub app_tokens: Vec<String>,
    /// Cleaned publisher names (only used combined with app_tokens, never alone)
    pub publisher_tokens: Vec<String>,
}

/// Remove version suffixes like `(64-bit)`, `x64`, `v1.2.3`, `2024`.
pub fn clean_app_display_name(name: &str) -> String {
    let mut s = name.to_string();
    // Strip parenthetical qualifiers like (64-bit), (x64), (en-US)
    while let (Some(start), Some(end)) = (s.find('('), s.find(')')) {
        if end > start {
            s.replace_range(start..=end, " ");
        } else {
            break;
        }
    }
    let cleaned_parts: Vec<&str> = s
        .split_whitespace()
        .filter(|part| {
            let low = part.to_lowercase();
            let low = low.trim_matches(|c: char| !c.is_alphanumeric() && c != '.' && c != '-' && c != '_');
            if low.is_empty() {
                return false;
            }
            if matches!(
                low,
                "x64" | "x86" | "64-bit" | "32-bit" | "win64" | "win32" | "arm64" | "amd64" | "64bit" | "32bit"
            ) {
                return false;
            }
            // Drop pure version tokens like "1.2.3", "v2.0", "2024"
            let no_v = low.strip_prefix('v').unwrap_or(low);
            let looks_like_version = no_v
                .chars()
                .all(|c| c.is_ascii_digit() || c == '.' || c == '-' || c == '_')
                && no_v.chars().any(|c| c.is_ascii_digit());
            !looks_like_version
        })
        .collect();
    cleaned_parts.join(" ").trim().to_string()
}

/// 厂商名里的纯描述词：全由这类词组成的 publisher（如
/// "Software Technologies Inc"）不能作厂商目录 token，
/// 否则 `Software\<App>` 这类通用目录会被误认。
/// 注意大厂品牌名（Microsoft/Google/Adobe…）不在此列——
/// 它们作 publisher 目录是真实约定，只在 app token 侧算通用。
fn is_publisher_descriptor(word: &str) -> bool {
    matches!(
        word,
        "software"
            | "technologies"
            | "technology"
            | "systems"
            | "system"
            | "solutions"
            | "labs"
            | "lab"
            | "studio"
            | "studios"
            | "group"
            | "global"
            | "international"
            | "digital"
            | "media"
            | "network"
            | "networks"
            | "computer"
            | "computers"
            | "electronics"
            | "information"
            | "service"
            | "services"
            | "consulting"
            | "interactive"
            | "entertainment"
            | "development"
            | "research"
            | "advanced"
            | "china"
            | "beijing"
            | "shanghai"
            | "shenzhen"
            | "asia"
            | "pacific"
            | "europe"
            | "america"
            | "american"
            | "the"
            | "and"
            | "of"
            | "tech"
            | "web"
            | "net"
            | "app"
            | "apps"
            | "pro"
    )
}

/// publisher 是否含某个词（词边界匹配，短名不受子串误伤：
/// "HP" 不在 "PHP Group" 里命中、"EA" 不在 "Team" 里命中）。
/// CJK 词按子串（相邻汉字即边界，与知识库口径一致）。
pub fn publisher_has_word(publisher_lower: &str, word: &str) -> bool {
    if word.is_empty() {
        return false;
    }
    if !word.is_ascii() {
        return publisher_lower.contains(word);
    }
    let is_word_char = |c: char| c.is_ascii_alphanumeric() || c == '_';
    publisher_lower.match_indices(word).any(|(idx, _)| {
        let prev_ok = publisher_lower[..idx]
            .chars()
            .next_back()
            .map_or(true, |c| !is_word_char(c));
        let next_ok = publisher_lower[idx + word.len()..]
            .chars()
            .next()
            .map_or(true, |c| !is_word_char(c));
        prev_ok && next_ok
    })
}

/// 受控厂商别名：publisher 全名/词命中时才补短名目录 token。
/// 不做任意缩写推导（首字母拼凑会把无关厂商撞到一起）。
fn publisher_alias_tokens(publisher_lower: &str) -> Vec<&'static str> {
    let mut out = Vec::new();
    let mut add = |alias: &'static str| {
        if !out.contains(&alias) {
            out.push(alias);
        }
    };
    if publisher_lower.contains("advanced micro devices") || publisher_has_word(publisher_lower, "amd") {
        add("AMD");
    }
    if publisher_lower.contains("hewlett") || publisher_has_word(publisher_lower, "hp") {
        add("HP");
    }
    if publisher_lower.contains("micro-star") || publisher_has_word(publisher_lower, "msi") {
        add("MSI");
    }
    if publisher_lower.contains("asustek") || publisher_has_word(publisher_lower, "asus") {
        add("ASUS");
    }
    if publisher_has_word(publisher_lower, "lg") {
        add("LG");
    }
    if publisher_has_word(publisher_lower, "ea") || publisher_lower.contains("electronic arts") {
        add("EA");
    }
    if publisher_has_word(publisher_lower, "ibm") || publisher_lower.contains("international business machines") {
        add("IBM");
    }
    for brand in [
        "microsoft", "google", "adobe", "intel", "nvidia", "apple", "mozilla",
        "oracle", "jetbrains", "valve", "tencent", "alibaba", "bytedance",
        "samsung", "lenovo", "dell", "acer", "realtek", "logitech", "zoom",
        "discord", "spotify", "netflix", "amazon", "meta", "xiaomi",
    ] {
        if publisher_has_word(publisher_lower, brand) {
            // 品牌 token 用首字母大写形式仅为展示，匹配时大小写不敏感
            add(match brand {
                "microsoft" => "Microsoft",
                "google" => "Google",
                "adobe" => "Adobe",
                "intel" => "Intel",
                "nvidia" => "NVIDIA",
                "apple" => "Apple",
                "mozilla" => "Mozilla",
                "oracle" => "Oracle",
                "jetbrains" => "JetBrains",
                "valve" => "Valve",
                "tencent" => "Tencent",
                "alibaba" => "Alibaba",
                "bytedance" => "ByteDance",
                "samsung" => "Samsung",
                "lenovo" => "Lenovo",
                "dell" => "Dell",
                "acer" => "Acer",
                "realtek" => "Realtek",
                "logitech" => "Logitech",
                "zoom" => "Zoom",
                "discord" => "Discord",
                "spotify" => "Spotify",
                "netflix" => "Netflix",
                "amazon" => "Amazon",
                "meta" => "Meta",
                "xiaomi" => "Xiaomi",
                _ => unreachable!(),
            });
        }
    }
    out
}

pub fn extract_search_tokens(
    app_name: &str,
    publisher: &str,
    install_location: &str,
    extra_keywords: &[String],
) -> SearchTokens {
    let mut seen_app = HashSet::new();
    let mut app_tokens = Vec::new();

    let push_app = |val: String, out: &mut Vec<String>, seen: &mut HashSet<String>| {
        let trimmed = val.trim().trim_matches('"').trim().to_string();
        let low = trimmed.to_lowercase();
        let len = trimmed.chars().count();
        // 长度门槛：>=3 正常放行；2 字符只放行受控短名白名单。
        if len < 3 && !is_known_short_name(&low) {
            return;
        }
        // 必须含字母/汉字：纯数字/符号/版本串不是应用名。
        if !trimmed.chars().any(|c| c.is_alphabetic()) {
            return;
        }
        if is_generic_stopword(&low) || is_all_generic_token(&low) {
            return;
        }
        if seen.insert(low) {
            out.push(trimmed);
        }
    };

    let cleaned = clean_app_display_name(app_name);
    push_app(cleaned.clone(), &mut app_tokens, &mut seen_app);
    // Compact form without spaces (e.g., "Visual Studio Code" -> keep as phrase, and compact "SublimeText")
    // 全通用短语的 compact（如 VideoPlayer）同样过滤：先按原短语判。
    let compact = cleaned.replace(' ', "");
    if compact != cleaned && !is_all_generic_token(&cleaned) {
        push_app(compact, &mut app_tokens, &mut seen_app);
    }

    // Install directory leaf name。InstallLocation 可能含环境变量，
    // 先展开再取 leaf；leaf 为通用容器名（bin/data/current…）时
    // 由通用词过滤挡掉，不拿它去匹配 AppData 同名目录。
    let expanded_loc = expand_env_vars(install_location.trim().trim_matches('"'));
    if !expanded_loc.trim().is_empty() {
        let loc_path = Path::new(expanded_loc.trim());
        if !is_protected_path(loc_path) {
            if let Some(leaf) = loc_path.file_name().and_then(|s| s.to_str()) {
                push_app(leaf.to_string(), &mut app_tokens, &mut seen_app);
            }
        }
    }

    for kw in extra_keywords {
        push_app(kw.clone(), &mut app_tokens, &mut seen_app);
    }

    let mut seen_pub = HashSet::new();
    let mut publisher_tokens = Vec::new();
    let pub_trimmed = publisher.trim().trim_matches('"').trim();
    if !pub_trimmed.is_empty() {
        // 按词剥离公司后缀（旧版子串 replace 会把 "Incorporated"
        // 削成 "Inorated"、"Corporate" 削成 "orate"）。
        let suffixes = [
            "corporation", "corp", "inc", "incorporated", "ltd", "limited",
            "llc", "gmbh", "co", "company", "plc", "pty", "bv", "ag", "sa",
            "sro", "kk", "gk",
        ];
        let words: Vec<&str> = pub_trimmed
            .split(|c: char| c.is_whitespace() || c == ',')
            .filter(|w| !w.is_empty())
            .collect();
        let mut core_words: Vec<&str> = words.clone();
        while core_words.len() > 1 {
            let last = core_words[core_words.len() - 1]
                .trim_matches(|c: char| !c.is_alphanumeric())
                .to_lowercase();
            if suffixes.contains(&last.as_str()) {
                core_words.pop();
            } else {
                break;
            }
        }
        let pub_cleaned = core_words.join(" ");

        let push_pub = |candidate: &str, out: &mut Vec<String>, seen: &mut HashSet<String>| {
            let cand = candidate.trim().trim_matches(',').trim();
            let low = cand.to_lowercase();
            let len = cand.chars().count();
            if len < 3 && !is_known_short_name(&low) {
                return;
            }
            // 全描述词 publisher 不作目录 token（品牌名不在描述词表内，
            // Microsoft/Google 等仍可作厂商目录）。
            let cand_words: Vec<String> = low
                .split(|c: char| !c.is_alphanumeric())
                .filter(|w| !w.is_empty())
                .map(|w| w.to_string())
                .collect();
            if !cand_words.is_empty()
                && cand_words
                    .iter()
                    .all(|w| is_publisher_descriptor(w) || suffixes.contains(&w.as_str()))
            {
                return;
            }
            if seen.insert(low) {
                out.push(cand.to_string());
            }
        };

        push_pub(pub_trimmed, &mut publisher_tokens, &mut seen_pub);
        push_pub(&pub_cleaned, &mut publisher_tokens, &mut seen_pub);
        // 首词 token：厂商目录常只用首词（Tencent/Samsung/Lenovo…），
        // 但首词必须是 distinctive 词（非描述词/地名），长度受控。
        if core_words.len() > 1 {
            let first = core_words[0].trim_matches(|c: char| !c.is_alphanumeric());
            let first_low = first.to_lowercase();
            if !is_publisher_descriptor(&first_low)
                && (first.chars().count() >= 3 || is_known_short_name(&first_low))
            {
                push_pub(first, &mut publisher_tokens, &mut seen_pub);
            }
        }
        // 受控别名（AMD/HP/MSI/ASUS 及大厂品牌短名）
        for alias in publisher_alias_tokens(&pub_trimmed.to_lowercase()) {
            push_pub(alias, &mut publisher_tokens, &mut seen_pub);
        }
    }

    SearchTokens {
        app_tokens,
        publisher_tokens,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protects_critical_paths() {
        assert!(is_protected_path(Path::new(r"C:\")));
        assert!(is_protected_path(Path::new(r"C:\Windows")));
        assert!(is_protected_path(Path::new(r"C:\Windows\System32")));
        assert!(is_protected_path(Path::new(r"C:\Program Files")));
        assert!(is_protected_path(Path::new(r"C:\Program Files (x86)")));
        assert!(is_protected_path(Path::new(r"C:\ProgramData")));
        assert!(is_protected_path(Path::new(r"C:\Users")));
        if let Ok(appdata) = std::env::var("APPDATA") {
            assert!(is_protected_path(Path::new(&appdata)));
            assert!(!is_protected_path(&PathBuf::from(appdata).join("MyUniqueTestAppXYZ")));
        }
        assert!(!is_protected_path(Path::new(r"C:\Program Files\MyTestApp")));
    }

    #[test]
    fn protects_critical_registry_keys() {
        assert!(is_protected_registry_path("HKLM", r"SOFTWARE"));
        assert!(is_protected_registry_path("HKLM", r"SOFTWARE\Microsoft"));
        assert!(is_protected_registry_path(
            "HKLM",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
        ));
        // Run 容器键不可删，但其中的启动项值可删（先备份）
        assert!(is_protected_registry_path("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"));
        assert!(!is_protected_registry_value_path("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"));
        assert!(!is_protected_registry_value_path("HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce"));
        // Microsoft 子树默认全挡
        assert!(is_protected_registry_path("HKLM", r"SOFTWARE\Microsoft\Office"));
        assert!(is_protected_registry_path("HKLM", r"SOFTWARE\Microsoft\Windows Defender"));
        assert!(is_protected_registry_path("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"));
        assert!(is_protected_registry_value_path("HKLM", r"SOFTWARE\Microsoft\Office\16.0"));
        assert!(is_protected_registry_path("HKCR", r"SOFTWARE\Foo"));
        assert!(!is_protected_registry_path("HKCU", r"SOFTWARE\MyUniqueTestApp"));
        assert!(!is_protected_registry_path(
            "HKLM",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{12345678-ABCD}"
        ));
    }

    #[test]
    fn protects_critical_processes() {
        assert!(is_critical_process("explorer.exe", 1234));
        assert!(is_critical_process("svchost.exe", 567));
        assert!(is_critical_process("System", 4));
        assert!(is_critical_process("any.exe", std::process::id()));
        assert!(!is_critical_process("my_test_app.exe", 99999));
    }

    #[test]
    fn cleans_and_filters_tokens() {
        let cleaned = clean_app_display_name("MyApp Pro v2.4.1 (64-bit) 2025");
        assert_eq!(cleaned, "MyApp Pro");

        let tokens = extract_search_tokens("Google", "Google LLC", "", &[]);
        assert!(tokens.app_tokens.is_empty());

        let tokens2 = extract_search_tokens(
            "AcmeWidget 1.0 (64-bit)",
            "Acme Corp.",
            r"C:\Program Files\AcmeWidget",
            &[],
        );
        assert!(tokens2.app_tokens.iter().any(|t| t.eq_ignore_ascii_case("AcmeWidget")));
        assert!(tokens2.publisher_tokens.iter().any(|t| t.eq_ignore_ascii_case("Acme")));
    }

    #[test]
    fn generic_phrase_tokens_are_filtered() {
        // 全通用短语（含 compact 形）不得成为 app token
        for name in ["Video Player", "Microsoft Office", "Photo Editor Pro", "Cloud Sync"] {
            let t = extract_search_tokens(name, "Contoso", "", &[]);
            assert!(t.app_tokens.is_empty(), "{name}: {:?}", t.app_tokens);
        }
        // 含 distinctive 词的短语保留
        let t = extract_search_tokens("Acme Video Player", "Acme", "", &[]);
        assert!(t.app_tokens.iter().any(|x| x == "Acme Video Player"));
        // 通用 install leaf（bin/data/current）不作 token
        let t = extract_search_tokens("AcmeWidget", "Acme", r"C:\Program Files\Acme\bin", &[]);
        assert!(!t.app_tokens.iter().any(|x| x.eq_ignore_ascii_case("bin")));
        let t = extract_search_tokens("AcmeWidget", "Acme", r"D:\Apps\current", &[]);
        assert!(!t.app_tokens.iter().any(|x| x.eq_ignore_ascii_case("current")));
        // 纯版本/数字 leaf 不作 token
        let t = extract_search_tokens("AcmeWidget", "Acme", r"D:\Apps\2024", &[]);
        assert!(!t.app_tokens.iter().any(|x| x == "2024"));
    }

    #[test]
    fn short_names_are_controlled() {
        // 受控短名放行，任意短组合不放行
        let t = extract_search_tokens("QQ", "Tencent", r"C:\Program Files\Tencent\QQ", &[]);
        assert!(t.app_tokens.iter().any(|x| x == "QQ"), "{:?}", t.app_tokens);
        let t = extract_search_tokens("OBS", "Contoso", "", &[]);
        assert!(t.app_tokens.iter().any(|x| x == "OBS"));
        let t = extract_search_tokens("AI", "Contoso", "", &[]);
        assert!(t.app_tokens.is_empty());
        let t = extract_search_tokens("Pro", "Contoso", "", &[]);
        assert!(t.app_tokens.is_empty());
    }

    #[test]
    fn publisher_tokens_are_controlled() {
        // 公司后缀按词剥离，不削坏单词本身
        let t = extract_search_tokens("AcmeWidget", "Scorpion Incorporated", "", &[]);
        assert!(
            t.publisher_tokens.iter().any(|x| x == "Scorpion"),
            "{:?}",
            t.publisher_tokens
        );
        // 全描述词 publisher 不产生目录 token
        let t = extract_search_tokens("AcmeWidget", "Software Technologies Inc", "", &[]);
        assert!(t.publisher_tokens.is_empty(), "{:?}", t.publisher_tokens);
        // 首词 distinctive 时补首词 token；描述词/地名首词不补
        let t = extract_search_tokens("WeChat", "Tencent Technology (Shenzhen) Co., Ltd.", "", &[]);
        assert!(t.publisher_tokens.iter().any(|x| x == "Tencent"), "{:?}", t.publisher_tokens);
        let t = extract_search_tokens("AcmeWidget", "China Mobile Communications", "", &[]);
        assert!(!t.publisher_tokens.iter().any(|x| x == "China"), "{:?}", t.publisher_tokens);
        // 受控别名：全名命中才补短名；子串不命中
        let t = extract_search_tokens("AMD Software", "Advanced Micro Devices, Inc.", "", &[]);
        assert!(t.publisher_tokens.iter().any(|x| x == "AMD"), "{:?}", t.publisher_tokens);
        let t = extract_search_tokens("AcmeWidget", "PHP Group", "", &[]);
        assert!(!t.publisher_tokens.iter().any(|x| x == "HP"), "{:?}", t.publisher_tokens);
        let t = extract_search_tokens("AcmeWidget", "TeamViewer GmbH", "", &[]);
        assert!(!t.publisher_tokens.iter().any(|x| x == "EA"), "{:?}", t.publisher_tokens);
        let t = extract_search_tokens("AcmeWidget", "HP Inc.", "", &[]);
        assert!(t.publisher_tokens.iter().any(|x| x == "HP"), "{:?}", t.publisher_tokens);
        // 大厂品牌仍可作厂商目录 token
        let t = extract_search_tokens("Chrome", "Google LLC", "", &[]);
        assert!(t.publisher_tokens.iter().any(|x| x == "Google"));
    }

    #[test]
    fn expands_env_vars_in_install_location() {
        let lookup = |name: &str| match name {
            "PROGRAMFILES" => Some(r"C:\Program Files".to_string()),
            "USERPROFILE" => Some(r"C:\Users\alex".to_string()),
            "SYSTEMROOT" => Some(r"C:\Windows".to_string()),
            _ => None,
        };
        assert_eq!(
            expand_env_vars_with(r"%ProgramFiles%\Foo", &lookup),
            r"C:\Program Files\Foo"
        );
        // 别名推导：LOCALAPPDATA / WINDIR
        assert_eq!(
            expand_env_vars_with(r"%LOCALAPPDATA%\Foo", &lookup),
            r"C:\Users\alex\AppData\Local\Foo"
        );
        assert_eq!(expand_env_vars_with(r"%WINDIR%\System32", &lookup), r"C:\Windows\System32");
        assert_eq!(
            expand_env_vars_with(r"%ProgramFiles(x86)%\Foo", &lookup),
            r"C:\Program Files (x86)\Foo"
        );
        // 未知变量保留字面量；非变量的 % 不动
        assert_eq!(expand_env_vars_with(r"%NOPE%\Foo", &lookup), r"%NOPE%\Foo");
        assert_eq!(expand_env_vars_with("100% done", &lookup), "100% done");
    }
}
