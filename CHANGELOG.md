# Changelog

版本发布流水线会自动提取与 Tag 同名的 `## vX.Y.Z` 章节作为 Gitea Release 更新说明及客户端更新弹窗日志。

## v0.2.1

- 加固更新下载可靠性：统一复用 `reqwest 0.13`（Windows `native-tls` / 非 Windows `rustls`），元数据请求设 20s 超时，大文件下载取消总超时改为 30s 空闲读超时并支持最多 2 次 `Range` 断点续传与下载速率显示。
- 强化安全校验与热更新体验：URL 白名单新增禁 `?query`、`#fragment` 及 `.` / 双重百分号编码穿越；PE 校验升级为 `DataDirectory[2]` + `RT_VERSION` 目录树解析 `VS_FIXEDFILEINFO`；裸 exe 同目录暂存并支持复用已校验暂存包；`--wait-pid` 清理改为后台线程非阻塞执行。
- 修复 Gitea 流水线线上隐患：新增 `.gitattributes` 并将 `.gitea/workflows/*.yml` 强制纯 LF；CI 合并为单 job `check`；Release 移除 `jq`/`zip` 依赖、构建前清理旧 `bundle/` 并精确匹配 NSIS 安装包同时校验 PE 版本资源，消除管道 heredoc 与 `curl | head` 冲突；`tag-release.ps1` 增加工作流 LF 检查与远端操作自动重试。

## v0.2.0

- 新增免令牌检查更新与一键下载重启更新：固定拉取 `https://git.askzhao.site/dl/personal/apps-assistant/latest.json`，启动后静默检查一次并支持标题栏/侧栏徽标提示与更新弹窗。
- 强化更新安全校验：严格 URL 白名单（HTTPS、固定主机、443 端口、无 userinfo、防路径穿越，逐跳校验重定向）、数值 SemVer 只升不降、`SHA256SUMS.txt` 与 manifest SHA-256 校验、Windows PE 头及裸 `apps-assistant.exe` 的 `VS_FIXEDFILEINFO` 版本资源校验。
- 支持双策略升级：安装目录可写时优先裸 `apps-assistant.exe` 同目录暂存原子热替换并 `--wait-pid` 自动重启（失败自动回滚）；目录不可写或无裸程序时自动回退 NSIS 安装包升级。
- 接入 Gitea 服务器自动编译打包与免令牌只读静态分发流水线（`.gitea/workflows/ci.yml`、`.gitea/workflows/release.yml`）及本地一键发版脚本 `scripts/tag-release.ps1`。

## v0.1.0

- 初始版本：多来源软件管理、卸载进程树跟踪、强制删除、深度残留扫描、隔离区回滚与垃圾/缓存清理。
- Release 构建默认启用 UAC 管理员启动清单。
