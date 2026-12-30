# Changelog

版本发布流水线会自动提取与 Tag 同名的 `## vX.Y.Z` 章节作为 GitHub Release 更新说明及客户端更新弹窗日志。

## v0.3.0

- 新增系统右键菜单管理模块：支持扫描并无损启停文件、文件夹、目录/桌面空白处、磁盘驱动器、快捷方式、发送到（`SendTo`）与新建（`ShellNew`）右键菜单项；支持失效残留检测与一键清理、删除前强制 `.reg`/文件备份与一键还原、Win11 经典/现代右键菜单切换与重启资源管理器。
- 新增系统右键强删集成与应用内表格右键菜单：支持在系统文件/文件夹右键注册「使用软件管家强删/分析」（`--shred` 直达「强制删除」页分析）；「已安装软件」列表支持行右键及行尾更多按钮弹出快捷操作菜单。
- 新增搁置项目清理模块：默认扫描 `%USERPROFILE%\Documents\antigravity`（支持扩展自定义目录与系统/主工作区根防误删护栏），兼容两级 `<项目名>\<yyyyMMdd_HHmmss>` 与单级项目结构，支持技术栈/`.git`/占用进程识别、移入回收站或彻底删除及空壳父目录自动清理。
- 新增单实例运行机制：基于 Windows 内核命名互斥锁与本地随机令牌回环唤醒，限制同用户最多打开一个窗口；二次启动自动置顶已有窗口并转发 `--shred` 目标；热更新与管理员重启均先主线程同步等待旧进程退出防锁竞态。

## v0.2.2

- 更新源切换至 GitHub Releases（`https://github.com/qianxiaer/apps-assistant/releases/latest/download/latest.json`），支持 GitHub 资产 CDN 重定向白名单校验与资产-Tag 精确绑定防跨版拼包。
- 为 `reqwest 0.13` 启用 `system-proxy` 系统代理支持并展开网络异常根因链，提升代理环境下的检查与下载稳定性。
- 补齐 `src-tauri/icons/` 桌面端与安装包多尺寸应用图标及零依赖生成脚本 `scripts/gen-icons.mjs`。
- 切换为 GitHub Actions（`windows-latest`）自动 CI 校验与原子发布流水线，并彻底移除历史旧流水线配置与残留引用。

## v0.2.1

- 加固更新下载可靠性：统一复用 `reqwest 0.13`（Windows `native-tls` / 非 Windows `rustls`），元数据请求设 20s 超时，大文件下载取消总超时改为 30s 空闲读超时并支持最多 2 次 `Range` 断点续传与下载速率显示。
- 强化安全校验与热更新体验：URL 白名单新增禁 `?query`、`#fragment` 及 `.` / 双重百分号编码穿越；PE 校验升级为 `DataDirectory[2]` + `RT_VERSION` 目录树解析 `VS_FIXEDFILEINFO`；裸 exe 同目录暂存并支持复用已校验暂存包；`--wait-pid` 清理改为后台线程非阻塞执行。
- 优化自动化构建流水线与发版脚本：`.gitattributes` 强制工作流纯 LF 换行；完善 PE 版本资源校验与构建前清理逻辑；`tag-release.ps1` 增加工作流 LF 检查与远端操作自动重试。

## v0.2.0

- 新增免令牌检查更新与一键下载重启更新，启动后静默检查一次并支持标题栏/侧栏徽标提示与更新弹窗。
- 强化更新安全校验：严格 URL 白名单（HTTPS、固定主机、443 端口、无 userinfo、防路径穿越，逐跳校验重定向）、数值 SemVer 只升不降、`SHA256SUMS.txt` 与 manifest SHA-256 校验、Windows PE 头及裸 `apps-assistant.exe` 的 `VS_FIXEDFILEINFO` 版本资源校验。
- 支持双策略升级：安装目录可写时优先裸 `apps-assistant.exe` 同目录暂存原子热替换并 `--wait-pid` 自动重启（失败自动回滚）；目录不可写或无裸程序时自动回退 NSIS 安装包升级。
- 接入自动编译打包流水线与本地一键发版脚本 `scripts/tag-release.ps1`。

## v0.1.0

- 初始版本：多来源软件管理、卸载进程树跟踪、强制删除、深度残留扫描、隔离区回滚与垃圾/缓存清理。
- Release 构建默认启用 UAC 管理员启动清单。
