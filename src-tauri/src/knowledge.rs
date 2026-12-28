use crate::models::AppCategory;

#[derive(Debug, Clone)]
pub struct AppClassification {
    pub category: AppCategory,
    pub summary: String,
    pub keep_recommended: bool,
}

fn contains_any(haystack: &str, patterns: &[&str]) -> bool {
    patterns.iter().any(|p| haystack.contains(p))
}

fn has_word(text: &str, word: &str) -> bool {
    text.split(|c: char| !c.is_alphanumeric() && c != '+' && c != '#')
        .any(|tok| tok == word)
}

/// Match `pattern` only at ASCII word boundaries. Short brand names must not
/// fire inside longer words: "opera" in "Cooperation", "lark" in "Clark",
/// "thunder" in "Thunderbird", "edge" in "Knowledge". A neighbouring CJK
/// character counts as a boundary ("360安全卫士", "QQ音乐"), as do spaces,
/// punctuation and string ends; ASCII letters/digits/`_` do not.
fn contains_word_boundary(text: &str, pattern: &str) -> bool {
    if pattern.is_empty() {
        return false;
    }
    let is_word_char = |c: char| c.is_ascii_alphanumeric() || c == '_';
    text.match_indices(pattern).any(|(idx, _)| {
        let prev_ok = text[..idx].chars().next_back().map_or(true, |c| !is_word_char(c));
        let next_ok = text[idx + pattern.len()..]
            .chars()
            .next()
            .map_or(true, |c| !is_word_char(c));
        prev_ok && next_ok
    })
}

fn contains_any_word_boundary(text: &str, patterns: &[&str]) -> bool {
    patterns.iter().any(|p| contains_word_boundary(text, p))
}

/// publisher 是否含某个词（词边界，短名不受子串误伤：
/// publisher "Googley" 不算 Google、"Team" 不含 EA）。
/// `p` 须已小写。CJK 词按子串。
fn publisher_has(p: &str, word: &str) -> bool {
    crate::safety::publisher_has_word(p, word)
}

fn publisher_has_any(p: &str, words: &[&str]) -> bool {
    words.iter().any(|w| publisher_has(p, w))
}

/// 微软佐证：publisher 为 Microsoft，或 Store 包名是微软的
/// （Microsoft.* / 发布者 ID 8wekyb3d8bbwe）。系统级判定
/// （System + 建议保留）不能只凭名字子串——第三方应用取名
/// "WebView2 Helper"、"Realtek 音效助手" 不得冒充系统组件。
fn microsoft_corroborated(p: &str, pkg: &str) -> bool {
    publisher_has(p, "microsoft")
        || pkg.starts_with("microsoft.")
        || pkg.contains("8wekyb3d8bbwe")
}

/// 厂商佐证：publisher 或包名命中厂商词（词边界）。
fn vendor_corroborated(p: &str, pkg: &str, words: &[&str]) -> bool {
    publisher_has_any(p, words)
        || words.iter().any(|w| contains_word_boundary(pkg, w))
}

/// 通用英文品牌名（Cursor/Lark/Steam/Zoom…）的受控匹配：
/// publisher 为空时（绿色/手动目标无登记）允许凭 distinctive
/// 名称判定；publisher 存在时必须与品牌对得上，
/// "Cursor 鼠标工具（Contoso）" 不得判成代码编辑器。
fn brand_corroborated(p: &str, words: &[&str]) -> bool {
    p.trim().is_empty() || publisher_has_any(p, words)
}

fn result(category: AppCategory, summary: &str, keep_recommended: bool) -> AppClassification {
    AppClassification {
        category,
        summary: summary.to_string(),
        keep_recommended,
    }
}

/// Offline local knowledge base for categorizing Windows apps and providing concise Chinese descriptions.
/// Strictly zero network requests. Unknown apps fall back to Other + "暂无说明".
pub fn classify_app(
    name: &str,
    publisher: &str,
    package_full_name: &str,
    is_system_component: bool,
) -> AppClassification {
    let n = name.trim().to_lowercase();
    let p = publisher.trim().to_lowercase();
    let pkg = package_full_name.trim().to_lowercase();
    let all = format!("{n} {pkg}");
    // 系统级判定佐证：名字像系统组件不够，publisher/包名须对得上
    let ms = microsoft_corroborated(&p, &pkg);

    // 1. Specific high-precision System / Runtime / Driver rules (keep_recommended = true)
    if ms && contains_any(&all, &["visual c++", "vcpp_crt", "universal crt"]) {
        return result(
            AppCategory::System,
            "微软 Visual C++ 运行库，大量桌面软件和游戏依赖它运行；建议保留，卸载可能影响其他软件。",
            true,
        );
    }
    if ms && all.contains("webview2") {
        return result(
            AppCategory::System,
            "微软内置网页渲染引擎，多款现代 Windows 应用依赖它显示界面；建议保留，卸载可能影响其他软件。",
            true,
        );
    }
    if ms
        && contains_any(
            &all,
            &[
                ".net ",
                ".net framework",
                "windows desktop runtime",
                "asp.net",
                "dotnet",
            ],
        )
    {
        return result(
            AppCategory::System,
            "微软 .NET 运行时环境，供依赖 .NET 的程序运行；建议保留，卸载可能影响其他软件。",
            true,
        );
    }
    if ms && all.contains("winappruntime") {
        return result(
            AppCategory::System,
            "Windows App SDK 运行时组件，现代微软应用的基础运行框架；建议保留，卸载可能影响其他软件。",
            true,
        );
    }
    if vendor_corroborated(&p, &pkg, &["amd", "advanced micro devices"])
        && contains_any(&all, &["amdradeonsoftware", "amd software", "amd chipset"])
    {
        return result(
            AppCategory::System,
            "AMD 显卡驱动与控制软件，负责图形渲染与硬件加速；建议保留，卸载可能影响其他软件和显示效果。",
            true,
        );
    }
    if vendor_corroborated(&p, &pkg, &["nvidia"])
        && all.contains("nvidia")
        && (contains_any(
            &all,
            &["driver", "physx", "geforce", "graphics", "hd audio", "frameview"],
        ) || contains_any_word_boundary(&all, &["cuda", "app"]))
    {
        return result(
            AppCategory::System,
            "NVIDIA 显卡驱动与图形运行组件；建议保留，卸载可能影响其他软件和游戏性能。",
            true,
        );
    }
    if vendor_corroborated(&p, &pkg, &["intel"])
        && all.contains("intel")
        && contains_any(
            &all,
            &[
                "graphics",
                "chipset",
                "driver",
                "wi-fi",
                "wireless",
                "bluetooth",
                "management engine",
                "rapid storage",
            ],
        )
    {
        return result(
            AppCategory::System,
            "Intel 硬件驱动或系统底层组件；建议保留，卸载可能影响其他软件或硬件功能。",
            true,
        );
    }
    if vendor_corroborated(&p, &pkg, &["realtek"]) && all.contains("realtek") {
        return result(
            AppCategory::System,
            "Realtek 声卡/网卡驱动程序；建议保留，卸载可能影响其他软件或导致无声音/断网。",
            true,
        );
    }
    if ms && (all.contains("languageexperiencepack") || all.contains("语言体验包")) {
        return result(
            AppCategory::System,
            "Windows 系统语言体验包（中文界面汉化）；建议保留，卸载可能影响系统语言显示及其他软件。",
            true,
        );
    }
    if ms && contains_any(&all, &["applicationcompatibility", "compatibility fix"]) {
        return result(
            AppCategory::System,
            "Windows 应用兼容性增强组件，帮助旧版程序正常运行；建议保留，卸载可能影响其他软件。",
            true,
        );
    }
    if ms && contains_any(&all, &["windowsstore", "storepurchaseapp", "microsoft store"]) {
        return result(
            AppCategory::System,
            "Microsoft Store 微软商店及应用购买更新服务；建议保留，卸载可能影响其他软件安装更新。",
            true,
        );
    }
    if ms && contains_any(&all, &["winget.source", "desktopappinstaller"]) {
        return result(
            AppCategory::System,
            "Windows 官方包管理器（winget）与应用安装源；建议保留，卸载可能影响其他软件安装。",
            true,
        );
    }
    if ms && contains_any(&all, &["widgetsplatformruntime", "startexperiencesapp"]) {
        return result(
            AppCategory::System,
            "Windows 开始菜单与小组件平台运行时；建议保留，卸载可能影响系统界面及其他软件。",
            true,
        );
    }

    // Media codec & image extensions (system-level codecs)
    if ms && all.contains("av1videoextension") {
        return result(
            AppCategory::System,
            "Windows AV1 视频解码扩展，用于播放 AV1 格式高清视频；建议保留，卸载可能影响其他软件播放媒体。",
            true,
        );
    }
    if ms && all.contains("avcencodervideoextension") {
        return result(
            AppCategory::System,
            "Windows AVC/H.264 视频编码扩展，用于录制与转码常见视频；建议保留，卸载可能影响其他软件处理媒体。",
            true,
        );
    }
    if ms && all.contains("hevcvideoextension") {
        return result(
            AppCategory::System,
            "Windows HEVC/H.265 视频解码扩展，用于播放 4K/手机 HDR 视频；建议保留，卸载可能影响其他软件播放媒体。",
            true,
        );
    }
    if ms && all.contains("mpeg2videoextension") {
        return result(
            AppCategory::System,
            "Windows MPEG-2 视频解码扩展，用于播放 DVD 与老式视频文件；建议保留，卸载可能影响其他软件播放媒体。",
            true,
        );
    }
    if ms && all.contains("vp9videoextensions") {
        return result(
            AppCategory::System,
            "Windows VP9 视频解码扩展，用于播放网页及高清 VP9 视频；建议保留，卸载可能影响其他软件播放媒体。",
            true,
        );
    }
    if ms && all.contains("webmediaextensions") {
        return result(
            AppCategory::System,
            "Windows 网页媒体扩展（支持 Ogg/Vorbis/Theora 格式）；建议保留，卸载可能影响其他软件播放媒体。",
            true,
        );
    }
    if ms && all.contains("heifimageextension") {
        return result(
            AppCategory::System,
            "Windows HEIF/HEIC 图片解码扩展，用于查看苹果等设备拍摄的照片；建议保留，卸载可能影响其他软件预览图片。",
            true,
        );
    }
    if ms && all.contains("rawimageextension") {
        return result(
            AppCategory::System,
            "Windows 相机 RAW 原始图片解码扩展，用于查看单反/微单原图；建议保留，卸载可能影响其他软件预览图片。",
            true,
        );
    }
    if ms && all.contains("webpimageextension") {
        return result(
            AppCategory::System,
            "Windows WebP 图片解码扩展，用于查看网页常用的 WebP 图片；建议保留，卸载可能影响其他软件预览图片。",
            true,
        );
    }

    // Visual Studio & Windows SDK underlying components
    if ms
        && contains_any(
            &all,
            &[
                "vs_community",
            "vs_minshell",
            "vs_filehandler",
            "vs_coreeditor",
            "vs_filetracker",
            "vs_githubprotocol",
            "vs_vswebprotocol",
            "vs script debugging",
            "visual studio setup",
            "winrt intellisense",
            "kits configuration",
            "application verifier",
            "windows app certification",
            "extension sdk",
            "msi development tools",
            "winappdeploy",
            "diagnosticshub",
        ],
    ) {
        return result(
            AppCategory::System,
            "Visual Studio 或 Windows SDK 配套底层组件；建议保留，卸载可能影响其他软件或本地编译环境。",
            true,
        );
    }

    // 1b. The SystemComponent / NonRemovable flag wins over every generic
    // rule below: a flagged entry is a sub-component of something else
    // (Office/VS/browser updaters, built-in Windows apps), so it must never
    // be presented as a safely removable standalone app just because its
    // name matches a browser/office/media pattern.
    if is_system_component {
        let summary = if contains_any(&all, &["microsoft edge", "microsoftedge"])
            || n == "edge"
        {
            "微软 Edge 浏览器系统组件，系统集成较深；建议保留，卸载可能影响其他软件。"
        } else if contains_any(&all, &["windowsnotepad", "记事本"]) {
            "Windows 自带记事本系统组件；建议保留，卸载可能影响其他软件打开文本文件。"
        } else if contains_any(&all, &["windowscalculator", "计算器"]) {
            "Windows 自带计算器系统组件；建议保留，卸载可能影响其他软件。"
        } else if contains_any(&all, &["windows.photos", "microsoft photos"]) || n == "照片" {
            "Windows 自带照片查看系统组件；建议保留，卸载可能影响其他软件预览图片。"
        } else if contains_any(&all, &["windowscamera"]) || n == "相机" {
            "Windows 自带相机系统组件；建议保留，卸载可能影响其他软件使用摄像头。"
        } else if contains_any(&all, &["microsoft.paint"]) || n == "画图" {
            "Windows 自带画图系统组件；建议保留，卸载可能影响其他软件处理图片。"
        } else if contains_any(&all, &["screensketch", "截图工具", "snipping tool"]) {
            "Windows 自带截图工具系统组件；建议保留，卸载可能影响其他软件截图。"
        } else {
            "系统级组件或软件运行依赖项；建议保留，卸载可能影响其他软件。"
        };
        return result(AppCategory::System, summary, true);
    }

    // 1c. Security / system-maintenance tools (before browser rules so that
    // 360安全卫士 is not confused with 360浏览器).
    if brand_corroborated(&p, &["火绒", "huorong"]) && contains_any(&all, &["火绒", "huorong"]) {
        return result(
            AppCategory::System,
            "火绒安全软件，负责病毒查杀与系统防护；卸载后将失去这层防护，确认已有其他杀毒软件再卸载。",
            false,
        );
    }
    if brand_corroborated(&p, &["360", "qihoo", "奇虎"])
        && contains_any(&all, &["360安全卫士", "360杀毒", "360 total security"])
    {
        return result(
            AppCategory::System,
            "360 安全防护软件，负责病毒查杀、漏洞修复与系统清理；卸载后将失去这层防护，确认已有其他杀毒软件再卸载。",
            false,
        );
    }
    if brand_corroborated(&p, &["腾讯", "tencent"])
        && contains_any(&all, &["腾讯电脑管家", "电脑管家"])
    {
        return result(
            AppCategory::System,
            "腾讯电脑管家，负责病毒查杀与系统清理加速；卸载后将失去这层防护，确认已有其他杀毒软件再卸载。",
            false,
        );
    }
    if brand_corroborated(
        &p,
        &["鲁大师", "奇鲁", "驱动精灵", "驱动人生", "360", "金山", "kingsoft"],
    ) && contains_any(&all, &["鲁大师", "驱动精灵", "驱动人生", "360驱动大师"])
    {
        return result(
            AppCategory::System,
            "硬件检测与驱动管理工具，用于查看配置、更新驱动；不使用时可卸载，卸载前无需备份数据。",
            false,
        );
    }

    // 2. Browsers & Browser-installed PWAs
    if crate::winutil::is_chromium_pwa_publisher(publisher) {
        return result(
            AppCategory::Browser,
            "由浏览器安装的网页应用（PWA），卸载仅移除该网页应用，不会影响浏览器本体，可安全卸载。",
            false,
        );
    }
    if all.contains("chrome remote desktop") {
        return result(
            AppCategory::Network,
            "Chrome 远程桌面，用于远程访问其他电脑，不使用时可卸载。",
            false,
        );
    }
    // Standalone Chrome entry: "Google Chrome" or a bare "Chrome" from Google.
    if all.contains("google chrome")
        || n == "chrome"
        || (contains_word_boundary(&all, "chrome") && publisher_has(&p, "google"))
    {
        return result(
            AppCategory::Browser,
            "谷歌 Chrome 网页浏览器，日常上网使用；卸载前请先确认书签、保存的密码与扩展已同步或备份数据，再改用其他浏览器。",
            false,
        );
    }
    // Standalone Edge entry: "Microsoft Edge", its package name, or a bare
    // "Edge" from Microsoft. Word boundary keeps "Knowledge" out.
    if contains_any(&all, &["microsoft edge", "microsoftedge"])
        || n == "edge"
        || (contains_word_boundary(&n, "edge") && publisher_has(&p, "microsoft"))
    {
        return result(
            AppCategory::Browser,
            "微软 Edge 内置 Chromium 浏览器，系统集成较深，建议保留；如确需卸载，卸载前请先确认书签、保存的密码与扩展已同步或备份数据。",
            true,
        );
    }
    if contains_any(&all, &["360浏览器", "qq浏览器", "夸克浏览器", "quark browser"])
        || (contains_word_boundary(&all, "firefox")
            && brand_corroborated(&p, &["mozilla", "firefox"]))
        || contains_word_boundary(&all, "brave browser")
        || (contains_word_boundary(&all, "opera")
            && brand_corroborated(&p, &["opera"]))
        || (contains_word_boundary(&all, "vivaldi")
            && brand_corroborated(&p, &["vivaldi"]))
        || (contains_word_boundary(&all, "arc")
            && brand_corroborated(&p, &["the browser company", "arc"]))
    {
        return result(
            AppCategory::Browser,
            "网页浏览器，日常上网与网页浏览使用；卸载前请先确认书签与保存的密码已同步或备份数据，再改用其他浏览器。",
            false,
        );
    }

    // 3. Communication
    if contains_any(&all, &["weixinshare"]) {
        return result(
            AppCategory::Communication,
            "微信 Windows 系统分享扩展，用于在右键分享中发送到微信，不用可卸载。",
            false,
        );
    }
    // Mail clients first: Thunderbird is mail, not the 迅雷 (Thunder) downloader.
    if contains_any_word_boundary(&all, &["thunderbird", "foxmail"])
        || contains_any(&all, &["网易邮箱大师", "邮箱大师"])
    {
        return result(
            AppCategory::Communication,
            "电子邮件客户端，用于收发与管理邮箱；卸载前请先备份数据（本地邮件、账户配置与通讯录），确认无重要邮件仅存本机再卸载。",
            false,
        );
    }
    if all.contains("企业微信") || contains_word_boundary(&all, "wecom") {
        return result(
            AppCategory::Communication,
            "企业微信办公通讯客户端，用于工作聊天与文件传输；卸载前请先备份数据（本地聊天文件与重要文档），确认已保存再卸载。",
            false,
        );
    }
    if contains_any(&all, &["微信", "wechat"]) {
        return result(
            AppCategory::Communication,
            "腾讯微信桌面客户端，用于日常聊天与文件传输；卸载前请先备份数据（聊天记录与本地文件），确认已迁移或保存再卸载。",
            false,
        );
    }
    // Chat apps holding local records/files: warn about backup, never
    // promise a consequence-free uninstall. Short names need word
    // boundaries ("lark" must not fire inside "Clark").
    if contains_any(&all, &["tencent qq", "钉钉", "飞书"])
        || contains_any_word_boundary(
            &all,
            &["dingtalk", "feishu", "telegram", "microsoft teams"],
        )
        || (contains_word_boundary(&all, "lark")
            && brand_corroborated(&p, &["lark", "bytedance", "字节", "feishu", "飞书"]))
        || (contains_word_boundary(&all, "discord")
            && brand_corroborated(&p, &["discord"]))
        || (contains_word_boundary(&all, "slack")
            && brand_corroborated(&p, &["slack"]))
        || n == "qq"
        || n.starts_with("qq ")
        || n == "tim"
        || n.starts_with("tim ")
    {
        return result(
            AppCategory::Communication,
            "即时通讯与协作软件，用于聊天、文件传输与团队协作；卸载前请先备份数据（本地聊天文件与重要文档），确认已保存再卸载。",
            false,
        );
    }
    if contains_any(&all, &["腾讯会议"])
        || (contains_word_boundary(&all, "zoom") && brand_corroborated(&p, &["zoom"]))
        || (contains_word_boundary(&all, "skype")
            && brand_corroborated(&p, &["skype", "microsoft"]))
    {
        return result(
            AppCategory::Communication,
            "视频会议软件，用于语音视频与在线会议，不使用时可卸载。",
            false,
        );
    }

    // 4. Network tools
    if contains_any(&all, &["clash verge", "mihomo", "shadowsocks", "flclash", "sing-box"])
        || contains_any_word_boundary(&all, &["clash", "v2ray", "v2rayn"])
    {
        return result(
            AppCategory::Network,
            "网络代理分流客户端，用于管理代理节点与规则，不使用时可卸载。",
            false,
        );
    }
    if contains_any(
        &all,
        &[
            "wireguard",
            "tailscale",
            "zerotier",
            "openvpn",
            "cloudflare warp",
            "wireshark",
            "fiddler",
            "motrix",
            "迅雷",
            "qbittorrent",
            "filezilla",
            "xshell",
            "finalshell",
            "todesk",
            "向日葵",
            "sunlogin",
            "anydesk",
            "rustdesk",
        ],
    ) || (contains_word_boundary(&all, "charles")
        && brand_corroborated(&p, &["xk72", "charles"]))
        || (contains_word_boundary(&all, "thunder")
            && brand_corroborated(&p, &["xunlei", "迅雷"]))
        || (contains_word_boundary(&all, "putty")
            && brand_corroborated(&p, &["tatham", "putty", "simon"]))
    {
        return result(
            AppCategory::Network,
            "网络下载、组网抓包或远程控制工具，不使用时可卸载。",
            false,
        );
    }

    // 5. Dev tools
    // Data-bearing dev infrastructure first: these hold databases, volumes
    // or virtual machines on this machine, so the copy must warn about
    // backing up before uninstall instead of promising a safe removal.
    if contains_word_boundary(&all, "docker") || all.contains("dockerdesktop") {
        return result(
            AppCategory::Dev,
            "Docker 容器平台，用于运行容器化应用；卸载前请先备份数据（数据卷、容器与镜像），确认重要卷已导出再卸载。",
            false,
        );
    }
    if contains_word_boundary(&all, "mysql") {
        let summary = if all.contains("workbench") {
            "MySQL Workbench 数据库管理工具，用于连接与管理 MySQL；卸载前请先备份数据（连接配置与 SQL 脚本），确认已保存再卸载。"
        } else {
            "MySQL 数据库服务器，保存本机数据库数据；卸载前请先备份数据（导出数据库或复制数据目录），确认备份可用再卸载。"
        };
        return result(AppCategory::Dev, summary, false);
    }
    if contains_any_word_boundary(
        &all,
        &[
            "postgresql",
            "mariadb",
            "mongodb",
            "redis",
            "elasticsearch",
            "rabbitmq",
        ],
    ) || contains_any_word_boundary(&all, &["sql server", "oracle database"]) {
        return result(
            AppCategory::Dev,
            "数据库或消息中间件服务，保存本机业务数据；卸载前请先备份数据（导出或快照数据目录），确认备份可用再卸载。",
            false,
        );
    }
    if contains_any(&all, &["vmware", "virtualbox", "windows subsystem for linux"])
        || contains_word_boundary(&all, "wsl")
    {
        return result(
            AppCategory::Dev,
            "虚拟机或 Linux 子系统环境，保存虚拟机/发行版磁盘数据；卸载前请先备份数据（导出虚拟机或发行版），确认已保存再卸载。",
            false,
        );
    }
    if all.contains("antigravity") {
        return result(
            AppCategory::Dev,
            "Google Antigravity AI 编程助手与开发环境，不使用时可安全卸载。",
            false,
        );
    }
    if n == "git" || n.starts_with("git ") || p.contains("git development community") {
        return result(
            AppCategory::Dev,
            "分布式代码版本管理工具，用于源码管理与 GitHub 协作，不做开发可卸载。",
            false,
        );
    }
    if all.contains("node.js") || n == "nodejs" {
        return result(
            AppCategory::Dev,
            "JavaScript/TypeScript 运行环境与 npm 包管理工具，前端开发必需，不用可卸载。",
            false,
        );
    }
    if n == "uv" || (publisher_has(&p, "astral") && has_word(&n, "uv")) {
        return result(
            AppCategory::Dev,
            "Astral 出品的高速 Python 包与虚拟环境管理工具，不用 Python 可安全卸载。",
            false,
        );
    }
    if contains_any(&all, &["rustup", "rust toolchain"]) {
        return result(
            AppCategory::Dev,
            "Rust 编程语言工具链与编译器管理器，不做 Rust 开发可安全卸载。",
            false,
        );
    }
    if contains_any(&all, &["eclipse temurin", "openjdk", "adoptium", "java se", "java development"]) {
        return result(
            AppCategory::Dev,
            "Java 开发/运行工具包（JDK/JRE），若无 Java 程序依赖可卸载。",
            false,
        );
    }
    if (contains_word_boundary(&all, "python")
        && brand_corroborated(&p, &["python"]))
        || all.contains("pythonsoftwarefoundation")
    {
        return result(
            AppCategory::Dev,
            "Python 编程语言解释器与运行环境，不运行 Python 脚本时可卸载。",
            false,
        );
    }
    // VS Code as a standalone entry, before the Visual Studio rules below.
    if contains_any_word_boundary(&all, &["visual studio code", "vs code", "vscode"])
        || (n == "code" && publisher_has(&p, "microsoft"))
    {
        return result(
            AppCategory::Dev,
            "Visual Studio Code（VS Code）代码编辑器，用于编写与调试代码；卸载前如需保留设置与扩展清单请先备份数据（同步或导出配置），不使用时可卸载。",
            false,
        );
    }
    if (contains_word_boundary(&all, "cursor")
        && brand_corroborated(&p, &["anysphere"]))
        || contains_any_word_boundary(&all, &["windsurf", "trae"])
    {
        return result(
            AppCategory::Dev,
            "现代化代码编辑器 / AI 编程工具，不使用时可卸载。",
            false,
        );
    }
    if brand_corroborated(&p, &["microsoft"])
        && (contains_any(
            &all,
            &[
                "visual studio 生成工具",
                "visual studio build tools",
                "visual studio installer",
                "visual studio ",
            ],
        ) || n == "visual studio")
    {
        return result(
            AppCategory::Dev,
            "微软 C/C++ 编译工具链或 Visual Studio 安装器，本地编译软件依赖它，不做开发可卸载。",
            false,
        );
    }
    if brand_corroborated(&p, &["microsoft"])
        && contains_any(&all, &["windows software development kit", "windows sdk"])
    {
        return result(
            AppCategory::Dev,
            "Windows 平台软件开发工具包（头文件与编译库），不做原生开发可卸载。",
            false,
        );
    }
    if brand_corroborated(&p, &["microsoft"])
        && contains_any(&all, &["windowsterminal", "windows terminal"])
    {
        return result(
            AppCategory::Dev,
            "微软现代多标签命令行终端工具，不用命令行时可安全卸载。",
            false,
        );
    }
    if brand_corroborated(&p, &["microsoft"]) && all.contains("powershell") {
        return result(
            AppCategory::Dev,
            "微软新版 PowerShell 命令行与脚本环境，不依赖新版脚本时可卸载。",
            false,
        );
    }
    if contains_any(&all, &["postman", "apifox", "dbeaver", "navicat"]) {
        return result(
            AppCategory::Dev,
            "API 调试或数据库管理工具，保存接口集合/数据库连接配置；卸载前请先备份数据（导出集合、连接与脚本），确认已同步或保存再卸载。",
            false,
        );
    }
    if contains_any(&all, &["anaconda", "miniconda"]) {
        return result(
            AppCategory::Dev,
            "Python 数据科学发行版与虚拟环境管理器；卸载前请先备份数据（导出环境清单与重要项目），确认已保存再卸载。",
            false,
        );
    }
    if contains_any(
        &all,
        &[
            "jetbrains",
            "intellij",
            "pycharm",
            "webstorm",
            "android studio",
            "sublime text",
            "notepad++",
            "golang",
            "go programming",
        ],
    ) || contains_any_word_boundary(&all, &["goland", "clion", "rider", "cmake", "llvm", "mingw"])
    {
        return result(
            AppCategory::Dev,
            "软件开发或调试辅助工具，不做相关开发时可卸载。",
            false,
        );
    }

    // 6. Office & productivity
    if brand_corroborated(&p, &["microsoft"]) && all.contains("onedrive") {
        return result(
            AppCategory::Office,
            "微软 OneDrive 云盘文件同步工具；卸载前请先确认文件已同步完成并备份数据（仅存本机的文件另行保存），再卸载。",
            false,
        );
    }
    // Office single products (standalone Word/Excel/... entries), each with
    // its own description. Generic English words (word/access/project/
    // publisher) require the Microsoft qualifier or a bare exact name from
    // Microsoft, so "Password Manager" / "Excellent ..." stay unmatched.
    // ms 已在函数开头按 publisher/包名佐证定义，此处复用
    if contains_word_boundary(&all, "microsoft word") || (n == "word" && ms) {
        return result(
            AppCategory::Office,
            "Microsoft Word 文字处理软件，用于编辑文档；不使用时可卸载，文档文件本身不受影响。",
            false,
        );
    }
    if contains_word_boundary(&all, "microsoft excel") || (n == "excel" && ms) {
        return result(
            AppCategory::Office,
            "Microsoft Excel 电子表格软件，用于表格、统计与数据分析；不使用时可卸载，表格文件本身不受影响。",
            false,
        );
    }
    if contains_word_boundary(&all, "microsoft powerpoint")
        || (contains_word_boundary(&all, "powerpoint")
            && (ms || (n == "powerpoint" && p.trim().is_empty())))
    {
        return result(
            AppCategory::Office,
            "Microsoft PowerPoint 演示文稿软件，用于制作幻灯片；不使用时可卸载，演示文件本身不受影响。",
            false,
        );
    }
    if contains_word_boundary(&all, "microsoft outlook")
        || (n == "outlook" && ms)
        || all.contains("microsoft.outlookforwindows")
    {
        return result(
            AppCategory::Office,
            "Microsoft Outlook 邮件与日历客户端；卸载前请先备份数据（本地邮件存档 PST、账户与日历），确认重要邮件已保存再卸载。",
            false,
        );
    }
    if contains_word_boundary(&all, "microsoft onenote")
        || (contains_word_boundary(&all, "onenote")
            && (ms || (n == "onenote" && p.trim().is_empty())))
    {
        return result(
            AppCategory::Office,
            "Microsoft OneNote 笔记软件，用于记录与整理笔记；卸载前请先确认笔记本已同步或备份数据，再卸载。",
            false,
        );
    }
    if contains_word_boundary(&all, "microsoft access") || (n == "access" && ms) {
        return result(
            AppCategory::Office,
            "Microsoft Access 桌面数据库软件；卸载前请先备份数据（数据库文件），确认已保存再卸载。",
            false,
        );
    }
    if contains_word_boundary(&all, "microsoft publisher") || (n == "publisher" && ms) {
        return result(
            AppCategory::Office,
            "Microsoft Publisher 桌面排版软件，用于制作宣传册与海报；不使用时可卸载，文件本身不受影响。",
            false,
        );
    }
    if contains_word_boundary(&all, "microsoft visio")
        || (contains_word_boundary(&all, "visio") && ms)
    {
        return result(
            AppCategory::Office,
            "Microsoft Visio 流程图与图表绘制软件；不使用时可卸载，绘图文件本身不受影响。",
            false,
        );
    }
    if contains_word_boundary(&all, "microsoft project") || (n == "project" && ms) {
        return result(
            AppCategory::Office,
            "Microsoft Project 项目管理软件，用于排期与任务管理；不使用时可卸载，项目文件本身不受影响。",
            false,
        );
    }
    if contains_any(&all, &["libreoffice", "openoffice"]) {
        return result(
            AppCategory::Office,
            "开源办公套件（文档、表格与演示），不使用时可卸载，文档文件本身不受影响。",
            false,
        );
    }
    if (ms && all.contains("windowsnotepad")) || n == "记事本" {
        return result(
            AppCategory::Office,
            "Windows 自带纯文本记事本，体积极小，可保留或按需卸载。",
            false,
        );
    }
    if (ms && all.contains("windowscalculator")) || n == "计算器" {
        return result(
            AppCategory::Office,
            "Windows 自带计算器工具，体积极小，可保留或按需卸载。",
            false,
        );
    }
    if (ms && contains_any(&all, &["screensketch", "snipping tool"])) || n == "截图工具" {
        return result(
            AppCategory::Office,
            "Windows 自带截图与录屏工具，日常截屏很实用，有替代工具可卸载。",
            false,
        );
    }
    if contains_any(&all, &["百度网盘", "阿里云盘", "夸克网盘", "quarkclouddrive"]) {
        return result(
            AppCategory::Office,
            "网盘客户端，用于云端文件存储与同步；卸载前请先确认文件已同步完成并备份数据（仅存本机的下载文件另行保存），再卸载。",
            false,
        );
    }
    if (contains_word_boundary(&all, "notion") && brand_corroborated(&p, &["notion"]))
        || (contains_word_boundary(&all, "obsidian")
            && brand_corroborated(&p, &["obsidian", "dynalist"]))
    {
        return result(
            AppCategory::Office,
            "笔记与知识管理软件；卸载前请先确认笔记已同步或备份数据（本地知识库另行保存），再卸载。",
            false,
        );
    }
    if (brand_corroborated(&p, &["microsoft"])
        && contains_any(&all, &["microsoft 365", "microsoft office"]))
        || contains_any(
            &all,
            &[
                "wps office",
            "wpsoffice",
            "adobe acrobat",
            "foxit",
            "福昕",
            "7-zip",
            "winrar",
            "bandizip",
            "listary",
        ],
    ) || contains_any_word_boundary(&all, &["wps", "typora", "xmind"])
        || n == "everything"
        || (contains_word_boundary(&all, "everything") && publisher_has(&p, "voidtools"))
    {
        return result(
            AppCategory::Office,
            "办公文档或效率辅助工具，不使用时可卸载，文档文件本身不受影响。",
            false,
        );
    }

    // 7. Media & entertainment
    if (ms && contains_any(&all, &["windows.photos", "microsoft photos"])) || n == "照片" {
        return result(
            AppCategory::Media,
            "Windows 自带相册与看图工具，有其他看图软件时可卸载。",
            false,
        );
    }
    if (ms && all.contains("windowscamera")) || n == "相机" {
        return result(
            AppCategory::Media,
            "Windows 自带摄像头拍照录像工具，不用电脑摄像头可安全卸载。",
            false,
        );
    }
    if (ms && all.contains("microsoft.paint")) || n == "画图" {
        return result(
            AppCategory::Media,
            "Windows 自带轻量图片涂鸦编辑工具，不使用时可安全卸载。",
            false,
        );
    }
    if ms
        && contains_any(
            &all,
            &[
                "gamingapp",
                "xboxgamingoverlay",
                "xbox.tcui",
                "xboxidentityprovider",
                "xboxspeechtotextoverlay",
                "xbox ",
            ],
        )
    {
        return result(
            AppCategory::Media,
            "微软 Xbox 游戏平台 / Game Bar 录屏与账号服务，不玩微软商店游戏可安全卸载。",
            false,
        );
    }
    if (contains_word_boundary(&all, "steam")
        && brand_corroborated(&p, &["valve", "steam"]))
        || contains_any(&all, &["epic games", "wegame", "battle.net"])
    {
        return result(
            AppCategory::Media,
            "游戏平台软件，已安装游戏与本地存档保存在本机；卸载前请先备份数据（确认云存档已同步、本地存档另行保存），再卸载。",
            false,
        );
    }
    if contains_any(
        &all,
        &[
            "spotify",
            "网易云音乐",
            "qq音乐",
            "potplayer",
            "vlc media",
            "obs studio",
            "剪映",
            "哔哩哔哩",
            "bilibili",
            "爱奇艺",
            "腾讯视频",
        ],
    ) || (contains_word_boundary(&all, "vlc")
        && brand_corroborated(&p, &["videolan", "vlc"]))
        || (contains_word_boundary(&all, "capcut")
            && brand_corroborated(&p, &["capcut", "bytedance", "字节"]))
        || (contains_word_boundary(&all, "photoshop")
            && brand_corroborated(&p, &["adobe", "photoshop"]))
        || (contains_word_boundary(&all, "premiere")
            && brand_corroborated(&p, &["adobe", "premiere"]))
        || (contains_word_boundary(&all, "blender")
            && brand_corroborated(&p, &["blender"]))
    {
        return result(
            AppCategory::Media,
            "影音播放或创作编辑软件，不使用时可卸载，媒体文件本身不受影响。",
            false,
        );
    }

    // Unknown fallback: honestly report "暂无说明" and place into Other.
    // (System-component entries never reach here; see section 1b.)
    result(AppCategory::Other, "暂无说明", false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_system_runtimes_as_keep_recommended() {
        let vc = classify_app(
            "Microsoft Visual C++ 2015-2022 Redistributable (x64)",
            "Microsoft Corporation",
            "",
            false,
        );
        assert_eq!(vc.category, AppCategory::System);
        assert!(vc.keep_recommended);
        assert!(vc.summary.contains("建议保留"));

        let wv2 = classify_app("Microsoft Edge WebView2 Runtime", "Microsoft Corporation", "", true);
        assert_eq!(wv2.category, AppCategory::System);
        assert!(wv2.keep_recommended);
        assert!(wv2.summary.contains("卸载可能影响其他软件"));

        let hevc = classify_app(
            "Microsoft HEVCVideoExtension",
            "Microsoft Corporation",
            "Microsoft.HEVCVideoExtension_2.4.45.0_x64__8wekyb3d8bbwe",
            false,
        );
        assert_eq!(hevc.category, AppCategory::System);
        assert!(hevc.keep_recommended);
    }

    #[test]
    fn classifies_common_apps_accurately() {
        let git = classify_app("Git", "The Git Development Community", "", false);
        assert_eq!(git.category, AppCategory::Dev);
        assert!(!git.keep_recommended);

        let chrome = classify_app("Google Chrome", "Google LLC", "", false);
        assert_eq!(chrome.category, AppCategory::Browser);

        let wechat = classify_app("微信", "腾讯科技(深圳)有限公司", "", false);
        assert_eq!(wechat.category, AppCategory::Communication);

        let clash = classify_app("Clash Verge", "Clash Verge Rev", "", false);
        assert_eq!(clash.category, AppCategory::Network);

        let onedrive = classify_app("Microsoft OneDrive", "Microsoft Corporation", "", false);
        assert_eq!(onedrive.category, AppCategory::Office);

        let xbox = classify_app("Microsoft GamingApp", "Microsoft Corporation", "Microsoft.GamingApp", false);
        assert_eq!(xbox.category, AppCategory::Media);
    }

    #[test]
    fn unknown_app_falls_back_to_other_without_guessing() {
        let unk = classify_app("DBX", "dbx", "", false);
        assert_eq!(unk.category, AppCategory::Other);
        assert_eq!(unk.summary, "暂无说明");
        assert!(!unk.keep_recommended);

        let sys_unk = classify_app("SomeRandomInternalPkg", "Contoso", "", true);
        assert_eq!(sys_unk.category, AppCategory::System);
        assert!(sys_unk.keep_recommended);
        assert!(sys_unk.summary.contains("建议保留"));
    }

    #[test]
    fn does_not_misclassify_git_substring() {
        let digital = classify_app("DigitalArtStudioX", "Unknown", "", false);
        assert_eq!(digital.category, AppCategory::Other);
        assert_eq!(digital.summary, "暂无说明");
    }

    #[test]
    fn classifies_browser_pwa() {
        let pwa = classify_app("Muse", r"Google\Chrome", "", false);
        assert_eq!(pwa.category, AppCategory::Browser);
        assert!(!pwa.keep_recommended);
        assert!(pwa.summary.contains("PWA"));
    }

    #[test]
    fn data_bearing_apps_warn_to_back_up_before_uninstall() {
        for (name, publisher) in [
            ("MySQL Server 8.0", "Oracle Corporation"),
            ("MySQL Workbench 8.0 CE", "Oracle Corporation"),
            ("Docker Desktop", "Docker Inc."),
            ("微信", "腾讯科技(深圳)有限公司"),
            ("企业微信", "腾讯科技(深圳)有限公司"),
            ("PostgreSQL 16", "The PostgreSQL Global Development Group"),
            ("Redis", "Redis"),
            ("Microsoft SQL Server 2022", "Microsoft Corporation"),
            ("钉钉", "阿里巴巴"),
            ("飞书", "北京飞书科技有限公司"),
            ("Thunderbird", "Mozilla"),
            ("Microsoft Outlook", "Microsoft Corporation"),
            ("Microsoft OneDrive", "Microsoft Corporation"),
            ("百度网盘", "百度"),
            ("Steam", "Valve Corporation"),
        ] {
            let cls = classify_app(name, publisher, "", false);
            assert!(
                cls.summary.contains("卸载前") && cls.summary.contains("备份数据"),
                "{name} must warn to back up data before uninstall, got: {}",
                cls.summary
            );
            assert!(
                !cls.summary.contains("可安全卸载"),
                "{name} must not promise a safe uninstall, got: {}",
                cls.summary
            );
        }
    }

    #[test]
    fn system_component_flag_is_not_masked_by_generic_rules() {
        // Names that generic rules would call Browser/Media/Office/Dev or
        // even Communication must stay System + keep-recommended when the
        // entry is flagged as a system component.
        for (name, publisher) in [
            ("Microsoft Edge Update", "Microsoft Corporation"),
            ("Google Chrome", "Google LLC"),
            ("Microsoft WindowsNotepad", "Microsoft Corporation"),
            ("Microsoft Photos", "Microsoft Corporation"),
            ("Microsoft Word", "Microsoft Corporation"),
            ("微信", "腾讯科技(深圳)有限公司"),
            ("Docker Desktop", "Docker Inc."),
        ] {
            let cls = classify_app(name, publisher, "", true);
            assert_eq!(cls.category, AppCategory::System, "{name}");
            assert!(cls.keep_recommended, "{name}");
            assert!(cls.summary.contains("建议保留"), "{name}: {}", cls.summary);
            assert!(!cls.summary.contains("可安全卸载"), "{name}: {}", cls.summary);
        }
    }

    #[test]
    fn short_names_require_word_boundaries() {
        // "opera" inside "Cooperation" and "lark" inside "Clark" must not fire.
        let coop = classify_app("Cooperation Suite", "Contoso", "", false);
        assert_eq!(coop.category, AppCategory::Other);
        assert_eq!(coop.summary, "暂无说明");

        let clark = classify_app("Clark Notes", "Clark Labs", "", false);
        assert_eq!(clark.category, AppCategory::Other);
        assert_eq!(clark.summary, "暂无说明");

        // The real products still match.
        assert_eq!(
            classify_app("Opera GX", "Opera Software", "", false).category,
            AppCategory::Browser
        );
        assert_eq!(
            classify_app("Lark", "Lark Technologies", "", false).category,
            AppCategory::Communication
        );
        // "edge" inside "Knowledge" must not become a browser.
        assert_eq!(
            classify_app("Knowledge Base", "Contoso", "", false).category,
            AppCategory::Other
        );
        // "discord" inside "Discordant", "steam" inside "Steamer".
        assert_eq!(
            classify_app("Discordant Tones", "Contoso", "", false).category,
            AppCategory::Other
        );
        assert_eq!(
            classify_app("Steamer Pro", "Contoso", "", false).category,
            AppCategory::Other
        );
    }

    #[test]
    fn thunderbird_is_mail_not_downloader() {
        let tb = classify_app("Mozilla Thunderbird", "Mozilla", "", false);
        assert_eq!(tb.category, AppCategory::Communication);
        assert!(tb.summary.contains("邮件"));
        assert!(tb.summary.contains("备份数据"));

        let thunder = classify_app("迅雷", "深圳市迅雷网络技术有限公司", "", false);
        assert_eq!(thunder.category, AppCategory::Network);
        let thunder_en = classify_app("Thunder", "Xunlei", "", false);
        assert_eq!(thunder_en.category, AppCategory::Network);
    }

    #[test]
    fn standalone_browser_office_vscode_and_security_entries_have_descriptions() {
        let chrome = classify_app("Chrome", "Google LLC", "", false);
        assert_eq!(chrome.category, AppCategory::Browser);
        assert!(chrome.summary.contains("Chrome"));

        let edge = classify_app("Edge", "Microsoft Corporation", "", false);
        assert_eq!(edge.category, AppCategory::Browser);
        assert!(edge.keep_recommended);
        assert!(edge.summary.contains("Edge"));

        for (name, needle) in [
            ("Microsoft Word", "文档"),
            ("Microsoft Excel", "表格"),
            ("Microsoft PowerPoint", "演示"),
            ("Microsoft Outlook", "邮件"),
            ("Microsoft OneNote", "笔记"),
            ("Microsoft Access", "数据库"),
            ("Microsoft Publisher", "排版"),
            ("Microsoft Visio", "流程图"),
            ("Microsoft Project", "项目管理"),
        ] {
            let cls = classify_app(name, "Microsoft Corporation", "", false);
            assert_eq!(cls.category, AppCategory::Office, "{name}");
            assert!(cls.summary.contains(needle), "{name}: {}", cls.summary);
            assert_ne!(cls.summary, "暂无说明", "{name}");
        }
        // Bare single-product names from Microsoft also resolve.
        assert_eq!(
            classify_app("Word", "Microsoft Corporation", "", false).category,
            AppCategory::Office
        );
        assert_eq!(
            classify_app("Excel", "Microsoft Corporation", "", false).category,
            AppCategory::Office
        );
        // ...but generic English words from others do not.
        assert_eq!(
            classify_app("Password Manager", "Contoso", "", false).category,
            AppCategory::Other
        );
        assert_eq!(
            classify_app("Excellent Tools", "Contoso", "", false).category,
            AppCategory::Other
        );

        for name in ["Visual Studio Code", "VS Code"] {
            let cls = classify_app(name, "Microsoft Corporation", "", false);
            assert_eq!(cls.category, AppCategory::Dev, "{name}");
            assert!(cls.summary.contains("VS Code"), "{name}: {}", cls.summary);
        }

        let huorong = classify_app("火绒安全软件", "北京火绒网络科技有限公司", "", false);
        assert_eq!(huorong.category, AppCategory::System);
        assert!(huorong.summary.contains("火绒"));
        assert!(huorong.summary.contains("防护"));

        let guard360 = classify_app("360安全卫士", "360.cn", "", false);
        assert_eq!(guard360.category, AppCategory::System);
        assert!(guard360.summary.contains("360"));
        // 360浏览器 stays a browser, not the security suite.
        assert_eq!(
            classify_app("360浏览器", "360.cn", "", false).category,
            AppCategory::Browser
        );
    }

    #[test]
    fn system_classification_requires_corroboration() {
        // 名字像系统组件、publisher 却对不上：不得判 System+建议保留
        for (name, publisher) in [
            ("WebView2 Helper", "Contoso"),
            ("Microsoft Visual C++ Redistributable", "Contoso"),
            (".NET Runtime Helper", "Contoso"),
            ("Realtek 音效助手", "Contoso"),
            ("NVIDIA Driver Updater", "Contoso"),
            ("Intel Graphics Helper", "Contoso"),
            ("AMD Software Helper", "Contoso"),
            ("HEVCVideoExtension", "Contoso"),
            ("Microsoft Store Helper", "Contoso"),
            ("WindowsNotepad", "Contoso"),
        ] {
            let cls = classify_app(name, publisher, "", false);
            assert_ne!(cls.category, AppCategory::System, "{name}");
            assert!(!cls.keep_recommended, "{name}: {}", cls.summary);
        }
        // publisher/包名佐证齐全时仍判系统组件
        let realtek = classify_app(
            "Realtek High Definition Audio Driver",
            "Realtek Semiconductor Corp.",
            "",
            false,
        );
        assert_eq!(realtek.category, AppCategory::System);
        assert!(realtek.keep_recommended);
        let amd = classify_app("AMD Software", "Advanced Micro Devices, Inc.", "", false);
        assert_eq!(amd.category, AppCategory::System);
        assert!(amd.keep_recommended);
        let hevc_pkg = classify_app(
            "HEVCVideoExtension",
            "",
            "Microsoft.HEVCVideoExtension_2.4.45.0_x64__8wekyb3d8bbwe",
            false,
        );
        assert_eq!(hevc_pkg.category, AppCategory::System);
        assert!(hevc_pkg.keep_recommended);
        // publisher 子串冒充不算佐证（词边界）
        let fake = classify_app("WebView2 Runtime", "Microsofty Labs", "", false);
        assert_ne!(fake.category, AppCategory::System);
        assert!(!fake.keep_recommended);
    }

    #[test]
    fn generic_brand_names_require_publisher_match() {
        // 通用英文名 + 无关 publisher：不冒充知名产品
        for (name, publisher) in [
            ("Cursor Mouse Tool", "Contoso"),
            ("Lark Bird Guide", "Contoso"),
            ("Steam Cleaner", "Contoso"),
            ("Zoom Photo Viewer", "Contoso"),
            ("PowerPoint Viewer", "Contoso"),
            ("OneNote Clone", "Contoso"),
            ("Python Learning Game", "Contoso"),
            ("Charles Diary", "Contoso"),
            ("Thunder Weather", "Contoso"),
            ("Arc Welder Calculator", "Contoso"),
            ("Opera Music Player", "Contoso"),
            ("Firefox Theme Pack", "Contoso"),
            ("火绒壁纸", "Contoso"),
            ("电脑管家助手", "Contoso"),
        ] {
            let cls = classify_app(name, publisher, "", false);
            assert_eq!(cls.category, AppCategory::Other, "{name}: {}", cls.summary);
            assert_eq!(cls.summary, "暂无说明", "{name}");
        }
        // 真实 publisher 对得上时正常判定
        assert_eq!(
            classify_app("Cursor", "Anysphere, Inc.", "", false).category,
            AppCategory::Dev
        );
        assert_eq!(
            classify_app("Steam", "Valve Corporation", "", false).category,
            AppCategory::Media
        );
        assert_eq!(
            classify_app("Python 3.12.4", "Python Software Foundation", "", false).category,
            AppCategory::Dev
        );
        assert_eq!(
            classify_app("Mozilla Firefox", "Mozilla", "", false).category,
            AppCategory::Browser
        );
        // publisher 为空（绿色/手动目标）凭 distinctive 名称判定
        assert_eq!(classify_app("Cursor", "", "", false).category, AppCategory::Dev);
        assert_eq!(classify_app("Steam", "", "", false).category, AppCategory::Media);
    }
}
