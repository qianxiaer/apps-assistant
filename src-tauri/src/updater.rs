//! 免令牌 GitHub Releases 更新引擎（https://github.com/<owner>/<repo>/releases/latest/download/latest.json）。
//!
//! 安全与可靠性护栏：
//! 1. 仅信任硬编码 HTTPS 源 `https://github.com/qianxiaer/apps-assistant/releases/`，
//!    严格校验协议、主机、端口 443、无 userinfo、无 query/fragment、无路径穿越
//!    （含 `.` / `..` / `%2e` / `%2f` / `%5c` / `%00` 及双重编码）；资产 URL 精确绑定目标 Tag 与文件名；
//!    每一跳重定向仅允许 github.com 下载入口或 GitHub 官方资产 CDN 域名。
//! 2. 严格按数值 SemVer（3/4 段纯数字）只升不降，下载及安装前双重校验。
//! 3. 元数据请求设总超时 20s + 读超时 20s；大文件流式下载使用 `total_timeout = None`
//!    + `read_timeout = 30s`，支持最多 2 次 `Range` 断点续传（严格校验 206 与 Content-Range）。
//! 4. 先拉取 `SHA256SUMS.txt`（限 64 KiB）并与 `latest.json` 摘要交叉一致；流式限额 128 MiB，
//!    拒绝 `text/html`；完成后强校验 SHA-256 与 Windows PE DataDirectory[2] `RT_VERSION`
//!    (`VS_FIXEDFILEINFO`) 内嵌版本号。
//! 5. 裸 exe 直接暂存同目录（免跨盘符复制），通过校验后保留暂存包支持免重下重试；
//!    原子重命名热替换并携带 `--wait-pid <PID>` 重启，失败自动回滚旧版。

use std::cmp::Ordering;
use std::error::Error as StdError;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tauri::{AppHandle, Emitter};
use url::Url;

#[cfg(windows)]
use crate::winutil::to_wide;

pub const UPDATE_HOST: &str = "github.com";
pub const UPDATE_REPO: &str = "qianxiaer/apps-assistant";
pub const UPDATE_LATEST_URL: &str =
    "https://github.com/qianxiaer/apps-assistant/releases/latest/download/latest.json";
pub const UPDATE_DL_PATH_PREFIX: &str = "/qianxiaer/apps-assistant/releases/download/";
pub const UPDATE_LATEST_PATH_PREFIX: &str = "/qianxiaer/apps-assistant/releases/latest/download/";
pub const UPDATE_HTML_PATH_PREFIX: &str = "/qianxiaer/apps-assistant/releases/tag/";
/// GitHub Release 资产下载会 302 跳转到带临时签名的官方 CDN 域名，仅重定向跳放行这些主机。
pub const GITHUB_ASSET_HOSTS: [&str; 3] = [
    "release-assets.githubusercontent.com",
    "objects.githubusercontent.com",
    "github-releases.githubusercontent.com",
];
pub const UPDATE_EVENT_NAME: &str = "app-update-progress";

pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

const MAX_MANIFEST_BYTES: u64 = 1024 * 1024; // 1 MiB
const MAX_SHA256SUMS_BYTES: u64 = 64 * 1024; // 64 KiB
const MAX_BINARY_BYTES: u64 = 128 * 1024 * 1024; // 128 MiB
const MAX_REDIRECTS: usize = 5;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
const DOWNLOAD_CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const DOWNLOAD_READ_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_DOWNLOAD_RETRIES: usize = 2;
const PROGRESS_INTERVAL: Duration = Duration::from_millis(100);
const UPDATE_TMP_PREFIX: &str = ".apps-assistant-update-";
const WAIT_PID_TIMEOUT_MS: u32 = 10_000;
const STALE_PART_AGE: Duration = Duration::from_secs(24 * 60 * 60);
const BARE_EXE_NAME: &str = "apps-assistant.exe";
const SHA256SUMS_NAME: &str = "SHA256SUMS.txt";

static CANCEL_DOWNLOAD: AtomicBool = AtomicBool::new(false);
static PENDING_UPDATE: Mutex<Option<PreparedUpdate>> = Mutex::new(None);

struct StagedFileGuard {
    path: PathBuf,
    armed: bool,
}

impl StagedFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StagedFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UrlKind {
    Download,
    ReleasePage,
}

#[derive(Debug, Clone, Copy)]
pub struct AppVersion {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub build: u64,
    pub has_build: bool,
}

impl AppVersion {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let without_v = trimmed.strip_prefix('v').unwrap_or(trimmed);
        if without_v.is_empty() {
            return Err("版本号为空".to_string());
        }
        let parts: Vec<&str> = without_v.split('.').collect();
        if parts.len() != 3 && parts.len() != 4 {
            return Err(format!("非法版本号格式（仅支持 X.Y.Z 或 X.Y.Z.W）: {raw}"));
        }
        let mut nums = [0u64; 4];
        for (idx, part) in parts.iter().enumerate() {
            if part.is_empty() || !part.chars().all(|c| c.is_ascii_digit()) {
                return Err(format!("非法版本号段: {raw}"));
            }
            if part.len() > 1 && part.starts_with('0') {
                return Err(format!("版本号不支持前导零: {raw}"));
            }
            nums[idx] = part
                .parse::<u64>()
                .map_err(|_| format!("版本号数值溢出: {raw}"))?;
        }
        Ok(Self {
            major: nums[0],
            minor: nums[1],
            patch: nums[2],
            build: nums[3],
            has_build: parts.len() == 4,
        })
    }

    pub fn as_tuple(self) -> (u64, u64, u64, u64) {
        (self.major, self.minor, self.patch, self.build)
    }

    pub fn normalized_string(self) -> String {
        if self.has_build {
            format!("{}.{}.{}.{}", self.major, self.minor, self.patch, self.build)
        } else {
            format!("{}.{}.{}", self.major, self.minor, self.patch)
        }
    }
}

impl PartialEq for AppVersion {
    fn eq(&self, other: &Self) -> bool {
        self.as_tuple() == other.as_tuple()
    }
}

impl Eq for AppVersion {}

impl Ord for AppVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_tuple().cmp(&other.as_tuple())
    }
}

impl PartialOrd for AppVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for AppVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.normalized_string())
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ManifestAsset {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub browser_download_url: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LatestManifest {
    #[serde(default)]
    pub tag_name: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub html_url: String,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub prerelease: bool,
    #[serde(default)]
    pub published_at: String,
    #[serde(default)]
    pub assets: Vec<ManifestAsset>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum UpdateInstallStrategy {
    HotReplace,
    Installer,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppVersionInfo {
    pub version: String,
    pub is_debug: bool,
    pub dir_writable: bool,
    pub latest_feed_url: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub latest_tag: String,
    pub has_update: bool,
    pub release_name: String,
    pub release_notes: String,
    pub published_at: String,
    pub html_url: String,
    pub strategy: Option<UpdateInstallStrategy>,
    pub asset_name: String,
    pub asset_size: u64,
    pub dir_writable: bool,
    pub can_install: bool,
    pub notice: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateProgressEvent {
    pub phase: String,
    pub downloaded_bytes: u64,
    pub total_bytes: u64,
    pub percent: u32,
    pub speed_bps: u64,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateApplyResult {
    pub strategy: UpdateInstallStrategy,
    pub version: String,
    pub restarting: bool,
    pub message: String,
}

#[derive(Debug, Clone)]
struct PreparedUpdate {
    target_version: AppVersion,
    target_tag: String,
    strategy: UpdateInstallStrategy,
    asset: ManifestAsset,
    checksums_url: String,
    staged_path: Option<PathBuf>,
    staged_sha256: Option<String>,
}

fn percent_decode_once(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("URL 包含不完整的百分号编码".to_string());
            }
            let hi = (bytes[i + 1] as char)
                .to_digit(16)
                .ok_or_else(|| "URL 包含非法百分号编码".to_string())?;
            let lo = (bytes[i + 2] as char)
                .to_digit(16)
                .ok_or_else(|| "URL 包含非法百分号编码".to_string())?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "URL 解码后不是有效 UTF-8".to_string())
}

/// 严格 URL 白名单校验：
/// - 仅允许 `https`
/// - 主机严格等于 `github.com`
/// - 端口严格为 `443`
/// - 无 userinfo、无查询参数 `?`、无锚点 `#`
/// - 原始及解码路径无 `..`、`.`、`\`、NUL、控制字符及 `%2e` / `%2f` / `%5c` / `%00`（含双重编码）
/// - Download 要求 `/qianxiaer/apps-assistant/releases/download/` 或 `.../releases/latest/download/` 前缀；
///   ReleasePage 要求 `/qianxiaer/apps-assistant/releases/tag/` 前缀
pub fn validate_update_url(raw: &str, kind: UrlKind) -> Result<Url, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("更新 URL 为空".to_string());
    }
    if trimmed
        .bytes()
        .any(|b| b == 0 || b == b'\\' || b < 0x20 || b == 0x7F)
    {
        return Err("更新 URL 包含非法字符".to_string());
    }
    let parsed = Url::parse(trimmed).map_err(|e| format!("更新 URL 解析失败: {e}"))?;
    if parsed.scheme() != "https" {
        return Err(format!("仅允许 HTTPS 更新地址: {}", parsed.scheme()));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("更新 URL 不允许包含认证信息".to_string());
    }
    if parsed.host_str() != Some(UPDATE_HOST) {
        return Err(format!(
            "更新地址主机不在白名单内: {}",
            parsed.host_str().unwrap_or("<none>")
        ));
    }
    if parsed.port_or_known_default() != Some(443) {
        return Err("更新地址仅允许 443 端口".to_string());
    }
    if let Some(p) = parsed.port() {
        if p != 443 {
            return Err(format!("更新地址仅允许 443 端口: {p}"));
        }
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("更新 URL 不允许包含查询参数或锚点".to_string());
    }

    let path_allowed = |p: &str| match kind {
        UrlKind::Download => {
            p.starts_with(UPDATE_DL_PATH_PREFIX) || p.starts_with(UPDATE_LATEST_PATH_PREFIX)
        }
        UrlKind::ReleasePage => p.starts_with(UPDATE_HTML_PATH_PREFIX),
    };

    // 检查原始路径（防 Url::parse 提前折叠 `..` 或 `.`）
    if let Some(after_scheme) = trimmed.strip_prefix("https://") {
        if let Some(slash_idx) = after_scheme.find('/') {
            let raw_orig_path = &after_scheme[slash_idx..];
            let lower_orig = raw_orig_path.to_ascii_lowercase();
            for forbidden in ["%2e", "%2f", "%5c", "%00"] {
                if lower_orig.contains(forbidden) {
                    return Err("更新 URL 路径包含禁止的编码序列".to_string());
                }
            }
            for seg in raw_orig_path.split('/') {
                if seg == ".." || seg == "." {
                    return Err("更新 URL 不允许路径穿越".to_string());
                }
            }
        }
    }

    let raw_path = parsed.path();
    let lower_path = raw_path.to_ascii_lowercase();
    for forbidden in ["%2e", "%2f", "%5c", "%00"] {
        if lower_path.contains(forbidden) {
            return Err("更新 URL 路径包含禁止的编码序列".to_string());
        }
    }
    if !path_allowed(raw_path) {
        return Err(format!("更新 URL 路径超出允许范围: {raw_path}"));
    }

    let decoded = percent_decode_once(raw_path)?;
    if decoded.contains('\0') || decoded.contains('\\') || !path_allowed(&decoded) {
        return Err("更新 URL 解码后路径不合法".to_string());
    }
    if decoded.contains('%') {
        let double_lower = decoded.to_ascii_lowercase();
        for forbidden in ["%2e", "%2f", "%5c", "%00"] {
            if double_lower.contains(forbidden) {
                return Err("更新 URL 包含双重编码穿越序列".to_string());
            }
        }
    }
    for seg in decoded.split('/') {
        if seg == ".." || seg == "." {
            return Err("更新 URL 不允许路径穿越".to_string());
        }
    }
    if let Some(segs) = parsed.path_segments() {
        for seg in segs {
            if seg == ".." || seg == "." {
                return Err("更新 URL 不允许路径穿越".to_string());
            }
        }
    }
    Ok(parsed)
}

/// 校验更新资产 URL 精确绑定 `<UPDATE_DL_PATH_PREFIX><tag_name>/<file_name>`，防止跨版本拼接旧包。
pub fn validate_asset_url(raw: &str, tag_name: &str, file_name: &str) -> Result<Url, String> {
    let parsed = validate_update_url(raw, UrlKind::Download)?;
    let expected_path = format!("{UPDATE_DL_PATH_PREFIX}{tag_name}/{file_name}");
    if parsed.path() != expected_path {
        return Err(format!(
            "更新资产 URL 与目标版本/文件名不绑定: {}（期望 {expected_path}）",
            parsed.path()
        ));
    }
    Ok(parsed)
}

/// 每一跳重定向白名单校验：
/// - 仅允许 `https`、端口 443、无 userinfo、无 `#fragment`、无路径穿越与禁止编码；
/// - `github.com` 仍须满足 `validate_update_url(..., UrlKind::Download)`；
/// - GitHub 资产 CDN 域名（`GITHUB_ASSET_HOSTS`）允许携带签名 `?query`，但路径仍严禁穿越。
pub fn validate_redirect_url(raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("重定向 URL 为空".to_string());
    }
    if trimmed
        .bytes()
        .any(|b| b == 0 || b == b'\\' || b < 0x20 || b == 0x7F)
    {
        return Err("重定向 URL 包含非法字符".to_string());
    }
    let parsed = Url::parse(trimmed).map_err(|e| format!("重定向 URL 解析失败: {e}"))?;
    if parsed.scheme() != "https" {
        return Err(format!("仅允许 HTTPS 重定向: {}", parsed.scheme()));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("重定向 URL 不允许包含认证信息".to_string());
    }
    if parsed.port_or_known_default() != Some(443) || parsed.port().is_some_and(|p| p != 443) {
        return Err("重定向仅允许 443 端口".to_string());
    }
    if parsed.fragment().is_some() {
        return Err("重定向 URL 不允许包含锚点".to_string());
    }

    match parsed.host_str() {
        Some(UPDATE_HOST) => validate_update_url(trimmed, UrlKind::Download).map(|_| ()),
        Some(host) if GITHUB_ASSET_HOSTS.contains(&host) => {
            if let Some(after_scheme) = trimmed.strip_prefix("https://") {
                if let Some(slash_idx) = after_scheme.find('/') {
                    let raw_with_q = &after_scheme[slash_idx..];
                    let raw_orig_path = raw_with_q.split('?').next().unwrap_or(raw_with_q);
                    let lower_orig = raw_orig_path.to_ascii_lowercase();
                    for forbidden in ["%2e", "%2f", "%5c", "%00"] {
                        if lower_orig.contains(forbidden) {
                            return Err("重定向路径包含禁止的编码序列".to_string());
                        }
                    }
                    for seg in raw_orig_path.split('/') {
                        if seg == ".." || seg == "." {
                            return Err("重定向不允许路径穿越".to_string());
                        }
                    }
                }
            }
            let raw_path = parsed.path();
            let lower_path = raw_path.to_ascii_lowercase();
            for forbidden in ["%2e", "%2f", "%5c", "%00"] {
                if lower_path.contains(forbidden) {
                    return Err("重定向路径包含禁止的编码序列".to_string());
                }
            }
            let decoded = percent_decode_once(raw_path)?;
            if decoded.contains('\0') || decoded.contains('\\') {
                return Err("重定向解码后路径不合法".to_string());
            }
            if decoded.contains('%') {
                let double_lower = decoded.to_ascii_lowercase();
                for forbidden in ["%2e", "%2f", "%5c", "%00"] {
                    if double_lower.contains(forbidden) {
                        return Err("重定向包含双重编码穿越序列".to_string());
                    }
                }
            }
            for seg in decoded.split('/') {
                if seg == ".." || seg == "." {
                    return Err("重定向不允许路径穿越".to_string());
                }
            }
            if let Some(segs) = parsed.path_segments() {
                for seg in segs {
                    if seg == ".." || seg == "." {
                        return Err("重定向不允许路径穿越".to_string());
                    }
                }
            }
            Ok(())
        }
        other => Err(format!(
            "重定向主机不在白名单内: {}",
            other.unwrap_or("<none>")
        )),
    }
}

fn validate_asset_name(name: &str) -> Result<(), String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains(':')
        || trimmed.ends_with('.')
        || trimmed.ends_with(' ')
        || trimmed.chars().any(|c| c.is_control())
    {
        return Err(format!("非法更新资产文件名: {name}"));
    }
    Ok(())
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// 校验 `SHA256SUMS.txt` 内容并提取指定文件名的 64 位小写 SHA-256。
pub fn parse_sha256sums(content: &str, target_filename: &str) -> Result<String, String> {
    let mut ci_match: Option<String> = None;
    for raw_line in content.lines() {
        let line = raw_line.trim().trim_start_matches('\u{feff}');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, |c: char| c.is_ascii_whitespace());
        let hash = parts.next().unwrap_or("").trim();
        let rest = parts.next().unwrap_or("").trim();
        if !is_valid_sha256_hex(hash) {
            continue;
        }
        let mut fname = rest;
        if let Some(stripped) = fname.strip_prefix('*') {
            fname = stripped.trim();
        }
        if let Some(stripped) = fname.strip_prefix("./") {
            fname = stripped;
        }
        if fname.is_empty() || fname.contains('/') || fname.contains('\\') || fname.contains("..") {
            continue;
        }
        let hash_lower = hash.to_ascii_lowercase();
        if fname == target_filename {
            return Ok(hash_lower);
        }
        if ci_match.is_none() && fname.eq_ignore_ascii_case(target_filename) {
            ci_match = Some(hash_lower);
        }
    }
    ci_match.ok_or_else(|| format!("SHA256SUMS.txt 中未找到 {target_filename} 的校验值"))
}

fn sha256_of_file(path: &Path) -> Result<(String, u64), String> {
    let mut file = File::open(path).map_err(|e| format!("打开更新文件失败: {e}"))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf).map_err(|e| format!("读取更新文件失败: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
        if total > MAX_BINARY_BYTES {
            return Err("更新文件超出大小上限（128 MiB）".to_string());
        }
    }
    Ok((format!("{:x}", hasher.finalize()), total))
}

fn read_u16_le(data: &[u8], off: usize) -> Option<u16> {
    let b = data.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let b = data.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

struct PeSection {
    virtual_address: u32,
    virtual_size: u32,
    raw_offset: u32,
    raw_size: u32,
}

fn rva_to_offset(rva: u32, sections: &[PeSection]) -> Option<usize> {
    for s in sections {
        let span = s.virtual_size.max(s.raw_size);
        if rva >= s.virtual_address {
            let delta = rva - s.virtual_address;
            if delta < span && delta < s.raw_size {
                return s.raw_offset.checked_add(delta).map(|v| v as usize);
            }
        }
    }
    None
}

/// 纯 Rust 解析 Windows PE 头、DataDirectory[2] 资源目录树 `RT_VERSION (Type=16)`
/// 与 `VS_FIXEDFILEINFO` 版本四元组。
pub fn verify_pe_bytes(
    data: &[u8],
    expected: AppVersion,
    require_amd64_version_info: bool,
) -> Result<(), String> {
    if data.len() < 64 || &data[0..2] != b"MZ" {
        return Err("更新包不是有效的 Windows 可执行文件（缺少 MZ 头）".to_string());
    }
    let pe_offset = read_u32_le(data, 0x3C).ok_or_else(|| "PE 头偏移无效".to_string())? as usize;
    if pe_offset < 64 || data.get(pe_offset..pe_offset.saturating_add(4)) != Some(b"PE\0\0") {
        return Err("更新包不是有效的 Windows PE 文件（缺少 PE 签名）".to_string());
    }

    let coff_off = pe_offset + 4;
    let machine = read_u16_le(data, coff_off).ok_or_else(|| "COFF 头不完整".to_string())?;
    if require_amd64_version_info {
        if machine != 0x8664 {
            return Err(format!(
                "裸可执行文件架构不匹配（预期 x64 0x8664，实际 0x{machine:04X}）"
            ));
        }
    } else if machine != 0x8664 && machine != 0x014C {
        return Err(format!("不支持的 PE 目标架构: 0x{machine:04X}"));
    }

    if !require_amd64_version_info {
        return Ok(());
    }

    let num_sections =
        read_u16_le(data, coff_off + 2).ok_or_else(|| "COFF 节数量缺失".to_string())? as usize;
    if num_sections == 0 || num_sections > 96 {
        return Err("PE 节数量异常".to_string());
    }
    let opt_hdr_size =
        read_u16_le(data, coff_off + 16).ok_or_else(|| "COFF 可选头大小缺失".to_string())? as usize;
    let opt_off = coff_off + 20;
    let opt_end = opt_off
        .checked_add(opt_hdr_size)
        .ok_or_else(|| "PE 可选头溢出".to_string())?;
    if opt_end > data.len() {
        return Err("PE 可选头超出文件边界".to_string());
    }

    let opt_magic = read_u16_le(data, opt_off).ok_or_else(|| "PE 可选头魔数缺失".to_string())?;
    let (data_dir_off, num_rva_off) = match opt_magic {
        0x20B => (opt_off + 112, opt_off + 108), // PE32+
        0x10B => (opt_off + 96, opt_off + 92),   // PE32
        _ => return Err(format!("不支持的 PE Optional Header 魔数: 0x{opt_magic:04X}")),
    };
    if num_rva_off + 4 > opt_end {
        return Err("PE DataDirectory 计数越界".to_string());
    }
    let num_rva = read_u32_le(data, num_rva_off).unwrap_or(0) as usize;
    if num_rva <= 2 {
        return Err("PE 文件缺少资源表（无法校验版本号）".to_string());
    }
    let rsrc_dir_entry_off = data_dir_off + 2 * 8;
    if rsrc_dir_entry_off + 8 > opt_end {
        return Err("PE 资源表目录项越界".to_string());
    }
    let rsrc_rva = read_u32_le(data, rsrc_dir_entry_off).unwrap_or(0);
    let rsrc_size = read_u32_le(data, rsrc_dir_entry_off + 4).unwrap_or(0);
    if rsrc_rva == 0 || rsrc_size == 0 {
        return Err("PE 文件不包含资源表（缺少版本信息）".to_string());
    }

    let mut sections = Vec::with_capacity(num_sections);
    for i in 0..num_sections {
        let s_off = opt_end + i * 40;
        if s_off + 40 > data.len() {
            return Err("PE 节表越界".to_string());
        }
        sections.push(PeSection {
            virtual_size: read_u32_le(data, s_off + 8).unwrap_or(0),
            virtual_address: read_u32_le(data, s_off + 12).unwrap_or(0),
            raw_size: read_u32_le(data, s_off + 16).unwrap_or(0),
            raw_offset: read_u32_le(data, s_off + 20).unwrap_or(0),
        });
    }

    let rsrc_base = rva_to_offset(rsrc_rva, &sections)
        .ok_or_else(|| "无法映射 PE 资源表文件偏移".to_string())?;

    let dir_entries = |dir_rel: usize| -> Result<Vec<(u32, u32)>, String> {
        let abs = rsrc_base
            .checked_add(dir_rel)
            .ok_or_else(|| "资源目录偏移溢出".to_string())?;
        let named = read_u16_le(data, abs + 12).ok_or_else(|| "资源目录越界".to_string())? as usize;
        let ids = read_u16_le(data, abs + 14).ok_or_else(|| "资源目录越界".to_string())? as usize;
        let total = named.saturating_add(ids).min(256);
        let mut out = Vec::with_capacity(total);
        for i in 0..total {
            let e_off = abs + 16 + i * 8;
            let name_or_id = read_u32_le(data, e_off).ok_or_else(|| "资源项越界".to_string())?;
            let off_to_data =
                read_u32_le(data, e_off + 4).ok_or_else(|| "资源项越界".to_string())?;
            out.push((name_or_id, off_to_data));
        }
        Ok(out)
    };

    const RT_VERSION: u32 = 16;
    let type_entries = dir_entries(0)?;
    let (_, ver_sub_raw) = type_entries
        .into_iter()
        .find(|(id, off)| *id == RT_VERSION && (*off & 0x8000_0000) != 0)
        .ok_or_else(|| "PE 文件缺少 RT_VERSION 版本资源".to_string())?;

    let name_entries = dir_entries((ver_sub_raw & 0x7FFF_FFFF) as usize)?;
    let (_, lang_sub_raw) = name_entries
        .into_iter()
        .find(|(_, off)| (*off & 0x8000_0000) != 0)
        .ok_or_else(|| "RT_VERSION 资源条目缺失".to_string())?;

    let lang_entries = dir_entries((lang_sub_raw & 0x7FFF_FFFF) as usize)?;
    let (_, data_entry_rel) = lang_entries
        .into_iter()
        .find(|(_, off)| (*off & 0x8000_0000) == 0)
        .ok_or_else(|| "RT_VERSION 语言条目缺失".to_string())?;

    let de_abs = rsrc_base
        .checked_add(data_entry_rel as usize)
        .ok_or_else(|| "资源数据项偏移溢出".to_string())?;
    let ver_data_rva = read_u32_le(data, de_abs).ok_or_else(|| "版本资源 RVA 缺失".to_string())?;
    let ver_data_size =
        read_u32_le(data, de_abs + 4).ok_or_else(|| "版本资源长度缺失".to_string())? as usize;
    if !(52..=1024 * 1024).contains(&ver_data_size) {
        return Err("版本资源长度异常".to_string());
    }
    let ver_data_off = rva_to_offset(ver_data_rva, &sections)
        .ok_or_else(|| "无法映射版本资源文件偏移".to_string())?;
    let ver_end = ver_data_off
        .checked_add(ver_data_size)
        .ok_or_else(|| "版本资源范围溢出".to_string())?;
    let ver_slice = data
        .get(ver_data_off..ver_end)
        .ok_or_else(|| "版本资源超出文件边界".to_string())?;

    const VS_FFI_SIGNATURE: u32 = 0xFEEF_04BD;
    let mut found_ver = None;
    let mut off = 0usize;
    while off + 52 <= ver_slice.len() {
        if read_u32_le(ver_slice, off) == Some(VS_FFI_SIGNATURE) {
            let file_ver_ms = read_u32_le(ver_slice, off + 8).unwrap_or(0);
            let file_ver_ls = read_u32_le(ver_slice, off + 12).unwrap_or(0);
            let major = (file_ver_ms >> 16) as u64;
            let minor = (file_ver_ms & 0xFFFF) as u64;
            let patch = (file_ver_ls >> 16) as u64;
            let build = (file_ver_ls & 0xFFFF) as u64;
            found_ver = Some(AppVersion {
                major,
                minor,
                patch,
                build,
                has_build: build != 0,
            });
            break;
        }
        off += 4;
    }

    let actual = found_ver.ok_or_else(|| "PE 版本资源中未找到 VS_FIXEDFILEINFO".to_string())?;
    if actual != expected {
        return Err(format!(
            "下载的可执行文件版本不匹配：预期 {expected}，实际嵌入 {actual}"
        ));
    }
    Ok(())
}

pub fn verify_pe_file(
    path: &Path,
    expected: AppVersion,
    require_amd64_version_info: bool,
) -> Result<(), String> {
    let meta = fs::metadata(path).map_err(|e| format!("读取更新文件元数据失败: {e}"))?;
    if meta.len() > MAX_BINARY_BYTES {
        return Err("更新文件超出大小上限（128 MiB）".to_string());
    }
    let bytes = fs::read(path).map_err(|e| format!("读取更新文件失败: {e}"))?;
    verify_pe_bytes(&bytes, expected, require_amd64_version_info)
}

pub fn is_current_exe_dir_writable() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let Some(dir) = exe.parent() else {
        return false;
    };
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let probe = dir.join(format!(
        "{UPDATE_TMP_PREFIX}probe-{}-{stamp}.tmp",
        std::process::id()
    ));
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(f) => {
            drop(f);
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

pub fn select_update_asset(
    manifest: &LatestManifest,
    dir_writable: bool,
) -> Result<(UpdateInstallStrategy, ManifestAsset, String, String), String> {
    let tag_name = manifest.tag_name.trim();
    if tag_name.is_empty() {
        return Err("发布清单缺少 tag_name".to_string());
    }
    let checksums = manifest
        .assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case(SHA256SUMS_NAME))
        .ok_or_else(|| "发布清单缺少 SHA256SUMS.txt 校验文件，已拒绝更新".to_string())?;
    validate_asset_name(&checksums.name)?;
    validate_asset_url(
        &checksums.browser_download_url,
        tag_name,
        checksums.name.trim(),
    )?;

    let bare_exe = manifest.assets.iter().find(|a| {
        let lower = a.name.trim().to_ascii_lowercase();
        lower == BARE_EXE_NAME
            || (lower.ends_with(".exe")
                && !lower.contains("setup")
                && !lower.contains("installer"))
    });
    let setup_exe = manifest.assets.iter().find(|a| {
        let lower = a.name.trim().to_ascii_lowercase();
        lower.ends_with("-setup.exe") || lower.ends_with("_setup.exe")
    });

    if dir_writable {
        if let Some(asset) = bare_exe {
            validate_asset_name(&asset.name)?;
            validate_asset_url(&asset.browser_download_url, tag_name, asset.name.trim())?;
            return Ok((
                UpdateInstallStrategy::HotReplace,
                asset.clone(),
                checksums.browser_download_url.clone(),
                String::new(),
            ));
        }
    }

    if let Some(asset) = setup_exe {
        validate_asset_name(&asset.name)?;
        validate_asset_url(&asset.browser_download_url, tag_name, asset.name.trim())?;
        let notice = if !dir_writable {
            "当前安装目录不可写，将下载安装包并引导覆盖升级。".to_string()
        } else {
            "未提供裸可执行文件，将下载安装包进行升级。".to_string()
        };
        return Ok((
            UpdateInstallStrategy::Installer,
            asset.clone(),
            checksums.browser_download_url.clone(),
            notice,
        ));
    }

    if bare_exe.is_some() && !dir_writable {
        return Err(
            "当前安装目录不可写且发布中未提供安装包，请尝试以管理员身份重启后重试或前往发布页手动下载。"
                .to_string(),
        );
    }

    Err("发布清单中未找到可用的 Windows 更新资产".to_string())
}

fn updates_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            if !local.is_empty() {
                return PathBuf::from(local).join("AppsAssistant").join("updates");
            }
        }
    }
    std::env::temp_dir().join("AppsAssistant").join("updates")
}

fn build_http_client(
    total_timeout: Option<Duration>,
    read_timeout: Duration,
) -> Result<reqwest::Client, String> {
    let policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= MAX_REDIRECTS {
            return attempt.error("更新下载重定向次数过多");
        }
        let target = attempt.url().as_str();
        if let Err(err) = validate_redirect_url(target) {
            return attempt.error(format!("已拦截不安全的更新重定向: {err}"));
        }
        attempt.follow()
    });

    let mut builder = reqwest::Client::builder()
        .redirect(policy)
        .connect_timeout(DOWNLOAD_CONNECT_TIMEOUT)
        .read_timeout(read_timeout)
        .user_agent(format!("AppsAssistant/{CURRENT_VERSION}"));
    if let Some(total) = total_timeout {
        builder = builder.timeout(total);
    }
    builder
        .build()
        .map_err(|e| format!("初始化 HTTP 客户端失败: {e}"))
}

fn format_network_error(prefix: &str, err: &reqwest::Error) -> String {
    let mut chain = Vec::new();
    let mut cur: Option<&dyn StdError> = err.source();
    while let Some(src) = cur {
        let s = src.to_string();
        if !s.is_empty() && chain.last().map(|p| p != &s).unwrap_or(true) {
            chain.push(s);
        }
        if chain.len() >= 4 {
            break;
        }
        cur = src.source();
    }
    let detail = if chain.is_empty() {
        err.to_string()
    } else {
        format!("{err} -> {}", chain.join(" -> "))
    };
    if err.is_timeout() {
        format!("{prefix}: 网络响应超时（请检查网络或系统代理后重试）: {detail}")
    } else if err.is_connect() {
        format!("{prefix}: 无法连接到更新服务器: {detail}")
    } else {
        format!("{prefix}: {detail}")
    }
}

fn is_html_content_type(resp: &reqwest::Response) -> bool {
    resp.headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|ct| ct.to_ascii_lowercase().contains("text/html"))
        .unwrap_or(false)
}

fn content_range_starts_at(header_value: &str, expected_start: u64) -> bool {
    let trimmed = header_value.trim();
    let Some(rest) = trimmed.strip_prefix("bytes ") else {
        return false;
    };
    let Some((range_part, _total_part)) = rest.split_once('/') else {
        return false;
    };
    let Some((start_str, _end_str)) = range_part.split_once('-') else {
        return false;
    };
    start_str.trim().parse::<u64>().ok() == Some(expected_start)
}

async fn fetch_limited_text(
    client: &reqwest::Client,
    raw_url: &str,
    limit: u64,
    what: &str,
) -> Result<String, String> {
    let url = validate_update_url(raw_url, UrlKind::Download)?;
    let resp = client
        .get(url)
        .header(reqwest::header::CACHE_CONTROL, "no-store")
        .send()
        .await
        .map_err(|e| format_network_error(&format!("请求{what}失败"), &e))?;
    if !resp.status().is_success() {
        return Err(format!("获取{what}失败（HTTP {}）", resp.status().as_u16()));
    }
    if is_html_content_type(&resp) {
        return Err(format!("获取{what}失败：服务器返回了 HTML 页面而非预期文件"));
    }
    if let Some(len) = resp.content_length() {
        if len > limit {
            return Err(format!("{what}体积超过安全上限（{len} 字节）"));
        }
    }
    let mut stream = resp.bytes_stream();
    let mut buf = Vec::new();
    while let Some(chunk) = stream.next().await {
        let bytes = chunk.map_err(|e| format_network_error(&format!("读取{what}失败"), &e))?;
        if (buf.len() as u64).saturating_add(bytes.len() as u64) > limit {
            return Err(format!("{what}体积超过安全上限（{limit} 字节）"));
        }
        buf.extend_from_slice(&bytes);
    }
    String::from_utf8(buf).map_err(|e| format!("{what}不是合法 UTF-8: {e}"))
}

pub fn get_app_version_info() -> AppVersionInfo {
    AppVersionInfo {
        version: CURRENT_VERSION.to_string(),
        is_debug: cfg!(debug_assertions),
        dir_writable: is_current_exe_dir_writable(),
        latest_feed_url: UPDATE_LATEST_URL.to_string(),
    }
}

fn lock_pending() -> std::sync::MutexGuard<'static, Option<PreparedUpdate>> {
    match PENDING_UPDATE.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn store_pending_update(update: Option<PreparedUpdate>) {
    *lock_pending() = update;
}

fn get_pending_update() -> Option<PreparedUpdate> {
    lock_pending().clone()
}

pub async fn check_for_updates() -> Result<UpdateCheckResult, String> {
    let current = AppVersion::parse(CURRENT_VERSION)?;
    let dir_writable = is_current_exe_dir_writable();
    let client = build_http_client(Some(REQUEST_TIMEOUT), REQUEST_TIMEOUT)?;
    let raw = fetch_limited_text(
        &client,
        UPDATE_LATEST_URL,
        MAX_MANIFEST_BYTES,
        "更新清单 latest.json",
    )
    .await?;
    let manifest: LatestManifest =
        serde_json::from_str(&raw).map_err(|e| format!("解析 latest.json 失败: {e}"))?;

    let latest_tag = manifest.tag_name.trim().to_string();
    let latest = AppVersion::parse(&latest_tag)?;
    let safe_html_url = if manifest.html_url.trim().is_empty() {
        String::new()
    } else if validate_update_url(&manifest.html_url, UrlKind::ReleasePage).is_ok() {
        manifest.html_url.trim().to_string()
    } else {
        String::new()
    };

    if manifest.draft || manifest.prerelease || latest <= current {
        store_pending_update(None);
        return Ok(UpdateCheckResult {
            current_version: current.normalized_string(),
            latest_version: latest.normalized_string(),
            latest_tag,
            has_update: false,
            release_name: manifest.name,
            release_notes: manifest.body,
            published_at: manifest.published_at,
            html_url: safe_html_url,
            strategy: None,
            asset_name: String::new(),
            asset_size: 0,
            dir_writable,
            can_install: false,
            notice: "当前已是最新版本。".to_string(),
        });
    }

    match select_update_asset(&manifest, dir_writable) {
        Ok((strategy, asset, checksums_url, notice)) => {
            // 若此前已校验暂存过同一版本同一资产，则保留 staged_path 免重复下载
            let prev = get_pending_update();
            let (staged_path, staged_sha256) = match prev {
                Some(p)
                    if p.target_version == latest
                        && p.asset.name == asset.name
                        && p.strategy == strategy
                        && p.staged_path.as_ref().map(|x| x.is_file()).unwrap_or(false) =>
                {
                    (p.staged_path, p.staged_sha256)
                }
                _ => (None, None),
            };
            store_pending_update(Some(PreparedUpdate {
                target_version: latest,
                target_tag: latest_tag.clone(),
                strategy,
                asset: asset.clone(),
                checksums_url,
                staged_path,
                staged_sha256,
            }));
            Ok(UpdateCheckResult {
                current_version: current.normalized_string(),
                latest_version: latest.normalized_string(),
                latest_tag,
                has_update: true,
                release_name: manifest.name,
                release_notes: manifest.body,
                published_at: manifest.published_at,
                html_url: safe_html_url,
                strategy: Some(strategy),
                asset_name: asset.name,
                asset_size: asset.size,
                dir_writable,
                can_install: true,
                notice,
            })
        }
        Err(err) => {
            store_pending_update(None);
            Ok(UpdateCheckResult {
                current_version: current.normalized_string(),
                latest_version: latest.normalized_string(),
                latest_tag,
                has_update: true,
                release_name: manifest.name,
                release_notes: manifest.body,
                published_at: manifest.published_at,
                html_url: safe_html_url,
                strategy: None,
                asset_name: String::new(),
                asset_size: 0,
                dir_writable,
                can_install: false,
                notice: err,
            })
        }
    }
}

fn emit_progress(
    app: &AppHandle,
    phase: &str,
    downloaded: u64,
    total: u64,
    speed_bps: u64,
    message: &str,
) {
    let percent = if total > 0 {
        ((downloaded.saturating_mul(100)) / total).min(100) as u32
    } else if matches!(phase, "verifying" | "installing" | "restarting" | "done") {
        100
    } else {
        0
    };
    let _ = app.emit(
        UPDATE_EVENT_NAME,
        UpdateProgressEvent {
            phase: phase.to_string(),
            downloaded_bytes: downloaded,
            total_bytes: total,
            percent,
            speed_bps,
            message: message.to_string(),
        },
    );
}

pub fn cancel_update_download() -> bool {
    let prev = CANCEL_DOWNLOAD.swap(true, AtomicOrdering::SeqCst);
    !prev
}

pub async fn download_and_install_update(app: &AppHandle) -> Result<UpdateApplyResult, String> {
    CANCEL_DOWNLOAD.store(false, AtomicOrdering::SeqCst);

    let pending = match get_pending_update() {
        Some(u) => u,
        None => {
            let check = check_for_updates().await?;
            if !check.has_update {
                return Err("当前已是最新版本，无需更新。".to_string());
            }
            if !check.can_install {
                return Err(check.notice);
            }
            get_pending_update().ok_or_else(|| "未找到待安装更新信息".to_string())?
        }
    };

    let current = AppVersion::parse(CURRENT_VERSION)?;
    if pending.target_version <= current {
        store_pending_update(None);
        return Err(format!(
            "已拦截降级安装（当前 {current}，目标 {}）",
            pending.target_version
        ));
    }
    validate_asset_name(&pending.asset.name)?;
    let download_url = validate_asset_url(
        &pending.asset.browser_download_url,
        &pending.target_tag,
        pending.asset.name.trim(),
    )?;
    let checksums_url = validate_asset_url(
        &pending.checksums_url,
        &pending.target_tag,
        SHA256SUMS_NAME,
    )?;

    // 若已存在之前通过校验的暂存包且复核 SHA-256 一致，跳过下载直接安装重启
    let mut verified_path: Option<PathBuf> = None;
    let mut verified_sha256: Option<String> = None;
    if let (Some(cached_path), Some(cached_sha)) =
        (&pending.staged_path, &pending.staged_sha256)
    {
        if cached_path.is_file() {
            if let Ok((disk_sha, _)) = sha256_of_file(cached_path) {
                if disk_sha == *cached_sha {
                    emit_progress(
                        app,
                        "verifying",
                        pending.asset.size,
                        pending.asset.size,
                        0,
                        "已复用本地校验通过的更新包…",
                    );
                    verified_path = Some(cached_path.clone());
                    verified_sha256 = Some(disk_sha);
                }
            }
        }
    }

    if verified_path.is_none() {
        // 1. 拉取 SHA256SUMS.txt（小文件使用总超时 20s + 读超时 20s）
        emit_progress(
            app,
            "verifying",
            0,
            pending.asset.size,
            0,
            "正在获取校验清单 SHA256SUMS.txt…",
        );
        let meta_client = build_http_client(Some(REQUEST_TIMEOUT), REQUEST_TIMEOUT)?;
        let sums_text = fetch_limited_text(
            &meta_client,
            checksums_url.as_str(),
            MAX_SHA256SUMS_BYTES,
            "校验清单 SHA256SUMS.txt",
        )
        .await?;
        let expected_sha256 = parse_sha256sums(&sums_text, &pending.asset.name)?;
        if !pending.asset.sha256.trim().is_empty() {
            let manifest_sha = pending.asset.sha256.trim().to_ascii_lowercase();
            if manifest_sha != expected_sha256 {
                return Err("latest.json 与 SHA256SUMS.txt 的哈希不一致，已拒绝下载".to_string());
            }
        }

        if CANCEL_DOWNLOAD.load(AtomicOrdering::SeqCst) {
            return Err("已取消更新下载".to_string());
        }

        // 2. 确定落盘路径：裸 exe 直接同目录暂存，确保同卷原子 rename
        let staged_path = if pending.strategy == UpdateInstallStrategy::HotReplace {
            let exe = std::env::current_exe().map_err(|e| format!("无法获取当前程序路径: {e}"))?;
            let parent = exe.parent().ok_or_else(|| "无法定位当前程序目录".to_string())?;
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            parent.join(format!(
                "{UPDATE_TMP_PREFIX}{}-{stamp}.tmp",
                pending.target_version.normalized_string()
            ))
        } else {
            let dir = updates_dir();
            fs::create_dir_all(&dir).map_err(|e| format!("创建更新缓存目录失败: {e}"))?;
            dir.join(&pending.asset.name)
        };

        let mut temp_guard = StagedFileGuard::new(staged_path.clone());
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&staged_path)
            .map_err(|e| format!("创建临时更新文件失败: {e}"))?;

        // 3. 流式下载：大文件严禁设置总超时（仅 30s 空闲读超时），支持最多 2 次 Range 断点续传
        let dl_client = build_http_client(None, DOWNLOAD_READ_TIMEOUT)?;
        let mut hasher = Sha256::new();
        let mut downloaded = 0u64;
        let mut total = pending.asset.size;
        let started = Instant::now();
        let mut last_emit = Instant::now() - PROGRESS_INTERVAL;
        let mut attempt = 0usize;

        emit_progress(
            app,
            "downloading",
            0,
            total,
            0,
            &format!("正在下载 {}…", pending.asset.name),
        );

        loop {
            if CANCEL_DOWNLOAD.load(AtomicOrdering::SeqCst) {
                return Err("已取消更新下载".to_string());
            }

            let mut req_builder = dl_client
                .get(download_url.clone())
                .header(reqwest::header::CACHE_CONTROL, "no-store");
            let requested_resume = downloaded > 0;
            if requested_resume {
                req_builder = req_builder
                    .header(reqwest::header::RANGE, format!("bytes={downloaded}-"));
            }

            let resp = match req_builder.send().await {
                Ok(r) => r,
                Err(e) => {
                    if attempt < MAX_DOWNLOAD_RETRIES && !CANCEL_DOWNLOAD.load(AtomicOrdering::SeqCst)
                    {
                        attempt += 1;
                        let _ = tauri::async_runtime::spawn_blocking(|| {
                            std::thread::sleep(Duration::from_millis(800));
                        })
                        .await;
                        continue;
                    }
                    return Err(format_network_error("连接下载源失败", &e));
                }
            };

            let status = resp.status();
            if status == reqwest::StatusCode::RANGE_NOT_SATISFIABLE && requested_resume {
                break;
            }
            if !status.is_success() {
                return Err(format!("下载更新失败（HTTP {}）", status.as_u16()));
            }
            if is_html_content_type(&resp) {
                return Err("下载失败：服务器返回了 HTML 页面而非更新包".to_string());
            }

            if requested_resume && status == reqwest::StatusCode::PARTIAL_CONTENT {
                let cr = resp
                    .headers()
                    .get(reqwest::header::CONTENT_RANGE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if !content_range_starts_at(cr, downloaded) {
                    return Err("续传响应范围与本地偏移不一致，已中止下载".to_string());
                }
                if let Some(len) = resp.content_length() {
                    let candidate_total = downloaded.saturating_add(len);
                    if candidate_total > MAX_BINARY_BYTES {
                        return Err("更新包超过安全上限（128 MiB）".to_string());
                    }
                    if total == 0 {
                        total = candidate_total;
                    }
                }
            } else {
                if requested_resume {
                    file.set_len(0)
                        .map_err(|e| format!("重置临时更新文件失败: {e}"))?;
                    file.seek(SeekFrom::Start(0))
                        .map_err(|e| format!("重置临时更新文件指针失败: {e}"))?;
                    hasher = Sha256::new();
                    downloaded = 0;
                }
                let content_len = resp.content_length().unwrap_or(0);
                if content_len > MAX_BINARY_BYTES {
                    return Err("更新包超过安全上限（128 MiB）".to_string());
                }
                if content_len > 0 {
                    total = content_len;
                }
            }

            let mut stream = resp.bytes_stream();
            let mut interrupted_err: Option<String> = None;

            while let Some(chunk_res) = stream.next().await {
                if CANCEL_DOWNLOAD.load(AtomicOrdering::SeqCst) {
                    return Err("已取消更新下载".to_string());
                }
                let chunk = match chunk_res {
                    Ok(c) => c,
                    Err(e) => {
                        interrupted_err = Some(format_network_error("下载数据流中断", &e));
                        break;
                    }
                };
                downloaded = downloaded.saturating_add(chunk.len() as u64);
                if downloaded > MAX_BINARY_BYTES {
                    return Err("更新包超出大小上限（128 MiB），已中止下载".to_string());
                }
                hasher.update(&chunk);
                file.write_all(&chunk)
                    .map_err(|e| format!("写入更新包失败: {e}"))?;

                let now = Instant::now();
                if now.duration_since(last_emit) >= PROGRESS_INTERVAL
                    || (total > 0 && downloaded >= total)
                {
                    let elapsed = now.duration_since(started).as_secs_f64().max(0.05);
                    let speed = (downloaded as f64 / elapsed) as u64;
                    emit_progress(
                        app,
                        "downloading",
                        downloaded,
                        total,
                        speed,
                        &format!("正在下载 {}…", pending.asset.name),
                    );
                    last_emit = now;
                }
            }

            if let Some(err_msg) = interrupted_err {
                if attempt < MAX_DOWNLOAD_RETRIES && !CANCEL_DOWNLOAD.load(AtomicOrdering::SeqCst) {
                    attempt += 1;
                    let _ = tauri::async_runtime::spawn_blocking(|| {
                        std::thread::sleep(Duration::from_millis(800));
                    })
                    .await;
                    continue;
                }
                return Err(err_msg);
            }

            break;
        }

        file.flush().map_err(|e| format!("刷新临时更新文件失败: {e}"))?;
        file.sync_all().map_err(|e| format!("同步临时更新文件失败: {e}"))?;
        drop(file);

        if pending.asset.size > 0 && downloaded != pending.asset.size {
            return Err(format!(
                "下载文件大小不匹配（预期 {} 字节，实际 {downloaded} 字节）",
                pending.asset.size
            ));
        }

        emit_progress(
            app,
            "verifying",
            downloaded,
            downloaded,
            0,
            "正在校验 SHA-256 与 PE 版本资源…",
        );

        let actual_sha256 = format!("{:x}", hasher.finalize());
        if actual_sha256 != expected_sha256 {
            return Err(format!(
                "SHA-256 校验失败，文件可能已损坏或被篡改（预期 {expected_sha256}，实际 {actual_sha256}）"
            ));
        }

        let require_amd64_ver = pending.strategy == UpdateInstallStrategy::HotReplace;
        let check_path = staged_path.clone();
        let expected_ver = pending.target_version;
        tauri::async_runtime::spawn_blocking(move || {
            verify_pe_file(&check_path, expected_ver, require_amd64_ver)
        })
        .await
        .map_err(|e| format!("校验线程异常: {e}"))??;

        temp_guard.disarm();
        // 保存暂存路径与哈希，若后续开发模式跳过或取消重启可免重下
        let mut guard = lock_pending();
        if let Some(cur) = guard.as_mut() {
            if cur.target_version == pending.target_version && cur.asset.name == pending.asset.name {
                cur.staged_path = Some(staged_path.clone());
                cur.staged_sha256 = Some(actual_sha256.clone());
            }
        }
        verified_path = Some(staged_path);
        verified_sha256 = Some(actual_sha256);
    }

    let staged_path = verified_path.ok_or_else(|| "更新暂存文件缺失".to_string())?;
    let expected_sha = verified_sha256.ok_or_else(|| "更新校验摘要缺失".to_string())?;

    if cfg!(debug_assertions) {
        emit_progress(
            app,
            "done",
            pending.asset.size,
            pending.asset.size,
            0,
            "校验通过（开发模式跳过替换）",
        );
        return Ok(UpdateApplyResult {
            strategy: pending.strategy,
            version: pending.target_version.normalized_string(),
            restarting: false,
            message: format!(
                "开发模式已完成 v{} 下载、SHA-256 与 PE 校验，为保护调试环境已跳过覆盖当前二进制。",
                pending.target_version
            ),
        });
    }

    // 安装前再次复核 SHA-256
    let (disk_sha, _) = sha256_of_file(&staged_path)?;
    if disk_sha != expected_sha {
        let _ = fs::remove_file(&staged_path);
        store_pending_update(None);
        return Err("更新暂存文件在安装前被外部改动，已删除并中止升级".to_string());
    }

    emit_progress(
        app,
        "installing",
        pending.asset.size,
        pending.asset.size,
        0,
        match pending.strategy {
            UpdateInstallStrategy::HotReplace => "正在替换程序并准备重启…",
            UpdateInstallStrategy::Installer => "正在启动安装程序…",
        },
    );

    match pending.strategy {
        UpdateInstallStrategy::HotReplace => {
            apply_hot_replace(&staged_path, pending.target_version)?;
            emit_progress(
                app,
                "restarting",
                pending.asset.size,
                pending.asset.size,
                0,
                "正在重启至新版本…",
            );
            crate::audit_log::audit(
                "update-hot-replace",
                &format!("to={} asset={}", pending.target_tag, pending.asset.name),
            );
            app.exit(0);
            Ok(UpdateApplyResult {
                strategy: UpdateInstallStrategy::HotReplace,
                version: pending.target_version.normalized_string(),
                restarting: true,
                message: format!("即将重启至 v{}。", pending.target_version),
            })
        }
        UpdateInstallStrategy::Installer => {
            launch_installer(&staged_path)?;
            emit_progress(
                app,
                "restarting",
                pending.asset.size,
                pending.asset.size,
                0,
                "安装包已启动，正在退出当前进程…",
            );
            crate::audit_log::audit(
                "update-installer",
                &format!("to={} asset={}", pending.target_tag, pending.asset.name),
            );
            app.exit(0);
            Ok(UpdateApplyResult {
                strategy: UpdateInstallStrategy::Installer,
                version: pending.target_version.normalized_string(),
                restarting: true,
                message: format!("已启动 v{} 安装程序，当前窗口即将关闭。", pending.target_version),
            })
        }
    }
}

fn apply_hot_replace(staged_exe: &Path, expected_version: AppVersion) -> Result<(), String> {
    verify_pe_file(staged_exe, expected_version, true)?;

    let current_exe =
        std::env::current_exe().map_err(|e| format!("无法获取当前程序路径: {e}"))?;
    let exe_dir = current_exe
        .parent()
        .ok_or_else(|| "无法定位当前程序目录".to_string())?;
    let staged_dir = staged_exe
        .parent()
        .ok_or_else(|| "无法定位暂存文件所在目录".to_string())?;
    if exe_dir.canonicalize().ok() != staged_dir.canonicalize().ok() {
        return Err("热替换暂存文件必须与当前程序位于同一目录".to_string());
    }

    let exe_name = current_exe
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| BARE_EXE_NAME.to_string());
    let default_old = exe_dir.join(format!("{exe_name}.old"));
    let old_backup = if default_old.exists() && fs::remove_file(&default_old).is_err() {
        exe_dir.join(format!("{exe_name}.old.{}", std::process::id()))
    } else {
        default_old
    };

    fs::rename(&current_exe, &old_backup)
        .map_err(|e| format!("无法备份当前程序文件（可能无写入权限）: {e}"))?;

    if let Err(e) = fs::rename(staged_exe, &current_exe) {
        let _ = fs::rename(&old_backup, &current_exe);
        return Err(format!("替换新版本程序失败，已自动回滚: {e}"));
    }

    let pid = std::process::id().to_string();
    if let Err(e) = Command::new(&current_exe)
        .args(["--wait-pid", &pid])
        .spawn()
    {
        let _ = fs::rename(&current_exe, staged_exe);
        let _ = fs::rename(&old_backup, &current_exe);
        return Err(format!("启动新版本失败，已回滚旧版本: {e}"));
    }
    Ok(())
}

#[cfg(windows)]
fn launch_shell_open(target: &std::ffi::OsStr) -> Result<(), String> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let verb = to_wide(std::ffi::OsStr::new("open"));
    let wide_target = to_wide(target);
    let res = unsafe {
        ShellExecuteW(
            null_mut(),
            verb.as_ptr(),
            wide_target.as_ptr(),
            null(),
            null(),
            SW_SHOWNORMAL,
        )
    };
    if (res as isize) <= 32 {
        return Err(format!("系统启动目标失败（错误码 {}）", res as isize));
    }
    Ok(())
}

fn launch_installer(installer_path: &Path) -> Result<(), String> {
    let cache_dir = updates_dir();
    let staged_canon = installer_path
        .canonicalize()
        .map_err(|e| format!("无法校验安装包路径: {e}"))?;
    let cache_canon = cache_dir
        .canonicalize()
        .map_err(|e| format!("无法校验更新缓存目录: {e}"))?;
    if !staged_canon.starts_with(&cache_canon) {
        return Err("安装包路径不在受信任的更新缓存目录内".to_string());
    }
    let ext = staged_canon
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();
    if ext != "exe" {
        return Err("安装包扩展名无效".to_string());
    }
    #[cfg(windows)]
    {
        launch_shell_open(staged_canon.as_os_str())
    }
    #[cfg(not(windows))]
    {
        Err("当前平台不支持运行 Windows 安装包".to_string())
    }
}

pub fn open_release_url(raw_url: &str) -> Result<(), String> {
    let url = validate_update_url(raw_url, UrlKind::ReleasePage)?;
    #[cfg(windows)]
    {
        launch_shell_open(std::ffi::OsStr::new(url.as_str()))
    }
    #[cfg(not(windows))]
    {
        let _ = url;
        Err("当前平台不支持打开外部链接".to_string())
    }
}

/// 纯逻辑解析 `--wait-pid <pid>` 或 `--wait-pid=<pid>`。
pub fn parse_wait_pid_args<I, S>(args: I) -> Option<u32>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        let s = arg.as_ref();
        if let Some(val) = s.strip_prefix("--wait-pid=") {
            if let Ok(pid) = val.trim().parse::<u32>() {
                if pid > 0 {
                    return Some(pid);
                }
            }
        } else if s == "--wait-pid" {
            if let Some(next) = iter.next() {
                if let Ok(pid) = next.as_ref().trim().parse::<u32>() {
                    if pid > 0 {
                        return Some(pid);
                    }
                }
            }
        }
    }
    None
}

#[cfg(target_os = "windows")]
extern "system" {
    fn OpenProcess(dw_desired_access: u32, b_inherit_handle: i32, dw_process_id: u32) -> isize;
    fn WaitForSingleObject(h_handle: isize, dw_milliseconds: u32) -> u32;
    fn CloseHandle(h_object: isize) -> i32;
}

#[cfg(target_os = "windows")]
fn wait_for_pid_exit(pid: u32, timeout_ms: u32) {
    const SYNCHRONIZE: u32 = 0x0010_0000;
    if pid == 0 || pid == std::process::id() {
        return;
    }
    unsafe {
        let handle = OpenProcess(SYNCHRONIZE, 0, pid);
        if handle != 0 {
            let _ = WaitForSingleObject(handle, timeout_ms);
            let _ = CloseHandle(handle);
        }
    }
}

#[cfg(not(target_os = "windows"))]
fn wait_for_pid_exit(_pid: u32, _timeout_ms: u32) {}

fn cleanup_update_leftovers() {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let exe_name = exe
                .file_name()
                .map(|n| n.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            if !exe_name.is_empty() {
                let old_exact = format!("{exe_name}.old");
                let old_prefix = format!("{exe_name}.old.");
                let tmp_prefix = UPDATE_TMP_PREFIX.to_ascii_lowercase();
                if let Ok(entries) = fs::read_dir(dir) {
                    for entry in entries.flatten() {
                        let fname = entry.file_name().to_string_lossy().to_ascii_lowercase();
                        if fname == old_exact
                            || fname.starts_with(&old_prefix)
                            || (fname.starts_with(&tmp_prefix) && fname.ends_with(".tmp"))
                        {
                            let _ = fs::remove_file(entry.path());
                        }
                    }
                }
            }
        }
    }

    let dir = updates_dir();
    if let Ok(entries) = fs::read_dir(&dir) {
        let now = SystemTime::now();
        for entry in entries.flatten() {
            let path = entry.path();
            let is_part = path
                .extension()
                .map(|ext| ext.eq_ignore_ascii_case("part"))
                .unwrap_or(false);
            if !is_part {
                continue;
            }
            let stale = fs::metadata(&path)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|m| now.duration_since(m).ok())
                .map(|age| age >= STALE_PART_AGE)
                .unwrap_or(false);
            if stale {
                let _ = fs::remove_file(&path);
            }
        }
    }
}

/// 若通过 `--wait-pid <PID>` 启动（热更新或管理员重启），在主线程同步等待旧进程退出，
/// 避免与旧进程的单实例互斥锁产生竞态；普通冷启动无该参数则直接返回。
pub fn wait_for_previous_pid_blocking() {
    if let Some(pid) = parse_wait_pid_args(std::env::args().skip(1)) {
        wait_for_pid_exit(pid, WAIT_PID_TIMEOUT_MS);
    }
}

/// 后台线程清理 `.old`、`.tmp` 与过期 `.part` 残留，不阻塞首屏。
pub fn spawn_post_update_cleanup() {
    let has_wait_pid = parse_wait_pid_args(std::env::args().skip(1)).is_some();
    std::thread::spawn(move || {
        cleanup_update_leftovers();
        if has_wait_pid {
            std::thread::sleep(Duration::from_millis(400));
            cleanup_update_leftovers();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_minimal_pe_with_rt_version(
        machine: u16,
        version: Option<(u16, u16, u16, u16)>,
    ) -> Vec<u8> {
        let mut pe = vec![0u8; 0x600];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&machine.to_le_bytes());
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        pe[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes());

        let opt = 0x98;
        pe[opt..opt + 2].copy_from_slice(&0x20Bu16.to_le_bytes()); // PE32+
        pe[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
        pe[opt + 112 + 16..opt + 112 + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // .rsrc RVA
        pe[opt + 112 + 20..opt + 112 + 24].copy_from_slice(&0x200u32.to_le_bytes()); // .rsrc Size

        let sec = 0x188;
        pe[sec..sec + 5].copy_from_slice(b".rsrc");
        pe[sec + 8..sec + 12].copy_from_slice(&0x200u32.to_le_bytes());
        pe[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes());
        pe[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());

        if let Some((major, minor, patch, build)) = version {
            let r = 0x200;
            // Root dir -> RT_VERSION (16) -> subdir 0x20
            pe[r + 14..r + 16].copy_from_slice(&1u16.to_le_bytes());
            pe[r + 16..r + 20].copy_from_slice(&16u32.to_le_bytes());
            pe[r + 20..r + 24].copy_from_slice(&0x8000_0020u32.to_le_bytes());
            // Name dir -> ID 1 -> subdir 0x40
            pe[r + 0x20 + 14..r + 0x20 + 16].copy_from_slice(&1u16.to_le_bytes());
            pe[r + 0x20 + 16..r + 0x20 + 20].copy_from_slice(&1u32.to_le_bytes());
            pe[r + 0x20 + 20..r + 0x20 + 24].copy_from_slice(&0x8000_0040u32.to_le_bytes());
            // Lang dir -> 0x0409 -> data entry 0x60
            pe[r + 0x40 + 14..r + 0x40 + 16].copy_from_slice(&1u16.to_le_bytes());
            pe[r + 0x40 + 16..r + 0x40 + 20].copy_from_slice(&0x0409u32.to_le_bytes());
            pe[r + 0x40 + 20..r + 0x40 + 24].copy_from_slice(&0x60u32.to_le_bytes());
            // Data entry -> RVA 0x1080, size 0x80
            pe[r + 0x60..r + 0x64].copy_from_slice(&0x1080u32.to_le_bytes());
            pe[r + 0x64..r + 0x68].copy_from_slice(&0x80u32.to_le_bytes());
            // VS_FIXEDFILEINFO at rel 0xA8
            let ffi = r + 0xA8;
            let ms = ((major as u32) << 16) | (minor as u32);
            let ls = ((patch as u32) << 16) | (build as u32);
            pe[ffi..ffi + 4].copy_from_slice(&0xFEEF_04BDu32.to_le_bytes());
            pe[ffi + 8..ffi + 12].copy_from_slice(&ms.to_le_bytes());
            pe[ffi + 12..ffi + 16].copy_from_slice(&ls.to_le_bytes());
        }
        pe
    }

    #[test]
    fn url_whitelist_accepts_valid_and_blocks_unsafe() {
        assert!(validate_update_url(UPDATE_LATEST_URL, UrlKind::Download).is_ok());
        assert!(validate_update_url(
            "https://github.com:443/qianxiaer/apps-assistant/releases/download/v0.2.2/apps-assistant.exe",
            UrlKind::Download
        )
        .is_ok());
        assert!(validate_update_url(
            "https://github.com/qianxiaer/apps-assistant/releases/tag/v0.2.2",
            UrlKind::ReleasePage
        )
        .is_ok());

        for bad in [
            "",
            "http://github.com/qianxiaer/apps-assistant/releases/latest/download/latest.json",
            "https://evil.example/qianxiaer/apps-assistant/releases/latest/download/latest.json",
            "https://github.com:8443/qianxiaer/apps-assistant/releases/latest/download/latest.json",
            "https://user:pass@github.com/qianxiaer/apps-assistant/releases/latest/download/latest.json",
            "https://github.com/other/repo/releases/latest/download/latest.json",
            "https://github.com/qianxiaer/apps-assistant/releases/tag/v0.2.2",
            "https://github.com/qianxiaer/apps-assistant/releases/download/../other/app.exe",
            "https://github.com/qianxiaer/apps-assistant/releases/download/./v0.2.2/app.exe",
            "https://github.com/qianxiaer/apps-assistant/releases/download/%2e%2e/other/app.exe",
            "https://github.com/qianxiaer/apps-assistant/releases/download/%252e%252e/other/app.exe",
            "https://github.com/qianxiaer/apps-assistant/releases/download/v0.2.2%2fapp.exe",
            "https://github.com/qianxiaer/apps-assistant/releases/download/v0.2.2\\app.exe",
            "https://github.com/qianxiaer/apps-assistant/releases/latest/download/latest.json?token=abc",
            "https://github.com/qianxiaer/apps-assistant/releases/latest/download/latest.json#frag",
        ] {
            assert!(
                validate_update_url(bad, UrlKind::Download).is_err(),
                "expected reject for {bad}"
            );
        }

        // 资产 URL 必须精确绑定当前 Tag 与文件名，拒绝跨版拼包
        assert!(validate_asset_url(
            "https://github.com/qianxiaer/apps-assistant/releases/download/v0.2.2/apps-assistant.exe",
            "v0.2.2",
            "apps-assistant.exe"
        )
        .is_ok());
        assert!(validate_asset_url(
            "https://github.com/qianxiaer/apps-assistant/releases/download/v0.2.1/apps-assistant.exe",
            "v0.2.2",
            "apps-assistant.exe"
        )
        .is_err());

        // 重定向跳允许 github.com 下载入口与 GitHub 官方资产 CDN 域名（允许带签名 query）
        assert!(validate_redirect_url(
            "https://github.com/qianxiaer/apps-assistant/releases/download/v0.2.2/apps-assistant.exe"
        )
        .is_ok());
        assert!(validate_redirect_url(
            "https://release-assets.githubusercontent.com/github-production-release-asset/123/apps-assistant.exe?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=deadbeef"
        )
        .is_ok());
        assert!(validate_redirect_url(
            "https://objects.githubusercontent.com/github-production-release-asset-2e65be/123/apps-assistant.exe?sp=r&sig=abc"
        )
        .is_ok());

        for bad_redir in [
            "https://evil.example/payload.exe",
            "http://objects.githubusercontent.com/a/b.exe?sig=1",
            "https://objects.githubusercontent.com:8443/a/b.exe?sig=1",
            "https://objects.githubusercontent.com/a/b.exe?sig=1#frag",
            "https://objects.githubusercontent.com/a/../b.exe?sig=1",
            "https://objects.githubusercontent.com/a/%2e%2e/b.exe?sig=1",
            "https://github.com/qianxiaer/apps-assistant/releases/download/v0.2.2/apps-assistant.exe?x=1",
        ] {
            assert!(
                validate_redirect_url(bad_redir).is_err(),
                "expected redirect reject for {bad_redir}"
            );
        }
    }

    #[test]
    fn version_parsing_and_no_downgrade() {
        let v010 = AppVersion::parse("0.1.0").unwrap();
        let v020 = AppVersion::parse("v0.2.0").unwrap();
        let v0201 = AppVersion::parse("v0.2.0.1").unwrap();
        let v0100 = AppVersion::parse("0.10.0").unwrap();
        assert!(v020 > v010);
        assert!(v0201 > v020);
        assert!(v0100 > v020);
        assert_eq!(
            AppVersion::parse("0.1.0").unwrap(),
            AppVersion::parse("v0.1.0.0").unwrap()
        );
        assert!(AppVersion::parse("v0.2.0-beta.1").is_err());
        assert!(AppVersion::parse("v01.2.3").is_err());
        assert!(AppVersion::parse("1.2").is_err());
    }

    #[test]
    fn sha256sums_parser_handles_standard_formats() {
        let h1 = "a".repeat(64);
        let h2 = "B".repeat(64);
        let txt = format!(
            "# comment\n{h1}  apps-assistant.exe\n{h2} *./Apps-Assistant-v0.2.0-windows-x64-setup.exe\n{h1}  ../evil.exe\n"
        );
        assert_eq!(parse_sha256sums(&txt, "apps-assistant.exe").unwrap(), h1);
        assert_eq!(
            parse_sha256sums(&txt, "Apps-Assistant-v0.2.0-windows-x64-setup.exe").unwrap(),
            h2.to_ascii_lowercase()
        );
        assert!(parse_sha256sums(&txt, "../evil.exe").is_err());
        assert!(parse_sha256sums(&txt, "missing.exe").is_err());
    }

    #[test]
    fn content_range_offset_check_works() {
        assert!(content_range_starts_at("bytes 1024-4095/8192", 1024));
        assert!(content_range_starts_at("bytes 0-99/*", 0));
        assert!(!content_range_starts_at("bytes 512-4095/8192", 1024));
        assert!(!content_range_starts_at("", 0));
    }

    #[test]
    fn pe_validation_checks_rt_version_and_arch() {
        let target = AppVersion::parse("0.2.0").unwrap();
        let valid_x64 = build_minimal_pe_with_rt_version(0x8664, Some((0, 2, 0, 0)));
        assert!(verify_pe_bytes(&valid_x64, target, true).is_ok());

        let wrong_ver = build_minimal_pe_with_rt_version(0x8664, Some((0, 1, 9, 0)));
        assert!(verify_pe_bytes(&wrong_ver, target, true).is_err());

        let no_ver = build_minimal_pe_with_rt_version(0x8664, None);
        assert!(verify_pe_bytes(&no_ver, target, true).is_err());

        let wrong_arch = build_minimal_pe_with_rt_version(0x014C, Some((0, 2, 0, 0)));
        assert!(verify_pe_bytes(&wrong_arch, target, true).is_err());
        assert!(verify_pe_bytes(&wrong_arch, target, false).is_ok());
        assert!(verify_pe_bytes(b"<html>login</html>", target, false).is_err());
    }

    #[test]
    fn asset_selection_prefers_hot_replace_and_falls_back() {
        let base = "https://github.com/qianxiaer/apps-assistant/releases/download/v0.2.2";
        let manifest = LatestManifest {
            tag_name: "v0.2.2".to_string(),
            name: "Apps Assistant v0.2.2".to_string(),
            body: "notes".to_string(),
            html_url: "https://github.com/qianxiaer/apps-assistant/releases/tag/v0.2.2"
                .to_string(),
            draft: false,
            prerelease: false,
            published_at: "2026-12-30T00:00:00Z".to_string(),
            assets: vec![
                ManifestAsset {
                    name: "apps-assistant.exe".to_string(),
                    size: 100,
                    sha256: "a".repeat(64),
                    browser_download_url: format!("{base}/apps-assistant.exe"),
                },
                ManifestAsset {
                    name: "Apps-Assistant-v0.2.2-windows-x64-setup.exe".to_string(),
                    size: 200,
                    sha256: "b".repeat(64),
                    browser_download_url: format!(
                        "{base}/Apps-Assistant-v0.2.2-windows-x64-setup.exe"
                    ),
                },
                ManifestAsset {
                    name: "SHA256SUMS.txt".to_string(),
                    size: 50,
                    sha256: "c".repeat(64),
                    browser_download_url: format!("{base}/SHA256SUMS.txt"),
                },
            ],
        };

        let (strategy, asset, _, _) = select_update_asset(&manifest, true).unwrap();
        assert_eq!(strategy, UpdateInstallStrategy::HotReplace);
        assert_eq!(asset.name, "apps-assistant.exe");

        let (strategy, asset, _, notice) = select_update_asset(&manifest, false).unwrap();
        assert_eq!(strategy, UpdateInstallStrategy::Installer);
        assert_eq!(asset.name, "Apps-Assistant-v0.2.2-windows-x64-setup.exe");
        assert!(notice.contains("不可写"));

        let mut no_sums = manifest.clone();
        no_sums.assets.retain(|a| a.name != "SHA256SUMS.txt");
        assert!(select_update_asset(&no_sums, true).is_err());

        let mut cross_tag = manifest.clone();
        cross_tag.assets[0].browser_download_url =
            "https://github.com/qianxiaer/apps-assistant/releases/download/v0.2.1/apps-assistant.exe"
                .to_string();
        assert!(select_update_asset(&cross_tag, true).is_err());
    }

    #[test]
    fn wait_pid_arg_parser_works() {
        assert_eq!(
            parse_wait_pid_args(["--foo", "--wait-pid", "12345"]),
            Some(12345)
        );
        assert_eq!(parse_wait_pid_args(["--wait-pid=987"]), Some(987));
        assert_eq!(parse_wait_pid_args(["--wait-pid=0"]), None);
        assert_eq!(parse_wait_pid_args(["--wait-pid", "abc"]), None);
        assert_eq!(parse_wait_pid_args(["--other"]), None);
    }
}
