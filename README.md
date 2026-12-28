# Apps Assistant

基于 **Tauri 2（Rust + React 19 / TypeScript）** 的 Windows 本机软件管家：软件管理、安全强删、深度残留清理与垃圾/缓存清理。

## 核心特性

- **多来源软件统一管理**：扫描 HKLM/HKCU（32 位与 64 位视图）Win32 桌面软件及 Microsoft Store（UWP/MSIX）商店应用，支持按名称、分类、来源与估算大小排序（版本与安装日期仅在列表中展示，不参与排序）。
- **卸载进程树跟踪**：使用 Windows **Job Object** 追踪卸载程序及派生的子卸载进程（兼容 Inno Setup / NSIS / MSI 等），确认进程树全部退出后再启动残留扫描；支持 MSI `/I` 自动转为 `/X` 及静默参数 `/qn /norestart`；遇到 `ERROR_ELEVATION_REQUIRED` 自动回退 UAC 提权执行。
- **强制删除与绿色软件清理**：针对无卸载器或卸载器已损坏的软件、绿色便携目录或遗留 `.exe`，结合 **Windows Restart Manager** 与 `sysinfo` 预检文件占用进程，并支持顽固文件 `MoveFileExW(..., MOVEFILE_DELAY_UNTIL_REBOOT)` 计划重启后删除。
- **可解释深度残留扫描**：
  - 安装目录残留与原卸载注册表键
  - `AppData\Roaming`、`AppData\Local`、`AppData\Local\Programs`、`AppData\LocalLow`、`ProgramData`、`Temp`
  - 桌面与开始菜单快捷方式（`.lnk` 目标路径特征比对 + 名称匹配）
  - 注册表 `SOFTWARE`（含 `<Publisher>\<AppName>` 二级路径）、`App Paths`、`CurrentVersion\Run` 自启项与 `C:\Windows\System32\Tasks` 计划任务 XML
  - 每条残留均附带**置信度标签（高/中/低）**与**命中原因**，高置信默认勾选，中低置信默认不选供人工确认。
- **安全护栏与隔离区回滚中心**：
  - 硬编码拦截 `C:\`、`C:\Windows`、`Program Files`、`ProgramData`、`Users`、`AppData` 根路径、关键注册表根键与系统关键进程（含本应用自身）
  - 删除注册表前强制 `reg.exe export` 导出 `.reg` 备份（备份失败拒绝盲删）
  - 文件/目录默认安全移入 `%LOCALAPPDATA%\AppsAssistant\quarantine\`，支持**一键还原**或手动清空释放空间
- **垃圾/缓存清理**（合并自 dev-disk-cleaner）：构建产物、客户端更新器残留、Temp、包管理器与 IDE 缓存、Downloads 安装残留；进程占用与白名单自动保护，风险分级，清理前逐项核对精确路径，支持回收站/永久删除两种模式、清理历史、磁盘体检与清理设置。
- **批量卸载队列**：多选软件顺序执行静默/标准卸载，并支持完成后逐项扫描残留。
- **免令牌检查更新与一键重启升级**：启动时静默检查 `https://git.askzhao.site/dl/personal/apps-assistant/latest.json`（只升不降 + URL 白名单 + `SHA256SUMS.txt` + PE 头/`VS_FIXEDFILEINFO` 版本强校验），优先裸 `apps-assistant.exe` 原地热替换并 `--wait-pid` 自动重启；安装目录不可写时自动回退 NSIS 安装包升级。

## 开发与构建

环境要求：Node.js 20+（`package.json` 的 `engines`/`packageManager` 已声明）、Rust stable（仓库根目录 `rust-toolchain.toml` 已锁定 channel 与 `x86_64-pc-windows-msvc` target）、Visual Studio Build Tools (`VC.Tools.x86.x64`)、Windows SDK、WebView2。

```powershell
# 安装前端依赖
npm install

# 前端类型检查与构建
npm run build

# 运行 Rust 单元测试（仅在临时沙箱目录执行，不触碰真实软件）
cd src-tauri
cargo test

# 开发模式启动桌面窗口
npm run tauri dev

# 构建发布版可执行文件（--no-bundle 只出 exe、不打安装包；
# 产物在 src-tauri/target/release/apps-assistant.exe，请勿单独使用 cargo build --release）
npm run tauri build -- --no-bundle

# 构建 NSIS 安装包（同时生成可执行文件，产物在 src-tauri/target/release/bundle/nsis/）
npm run tauri build -- --bundles nsis
```

## Gitea 服务器自动构建、静态分发与一键发版

仓库已接入自建 Gitea 服务器（`host-mode act_runner`，标签 `ubuntu-latest`，`XWIN_CACHE_DIR` 复用宿主机预配缓存，不依赖 `github.com` 远程 Action）：

- **CI 校验**（`.gitea/workflows/ci.yml`）：推送 `main` 或发起 PR 自动执行 `frontend-check`（`npm ci && npm run build`）与 `rust-check`（`CARGO_TARGET_DIR` 与 Release 隔离，`cargo xwin check --tests --locked`）。
- **Release 自动发布**（`.gitea/workflows/release.yml`）：推送 `v*` 标签或在 Gitea 页面手动触发 `workflow_dispatch`（指定已有 `tag` 幂等重跑），先校验 Tag 格式与三处版本号一致，再交叉编译并将以下产物集中到 `release-out/`（含 PE 头与 `VS_FIXEDFILEINFO` 版本资源校验）：
  - `apps-assistant.exe`（Windows x64 裸可执行文件，供客户端热替换）
  - `Apps-Assistant-<tag>-windows-x64-setup.exe`（NSIS 安装包）
  - `Apps-Assistant-<tag>-windows-x64-portable.zip`（免安装绿色包）
  - `SHA256SUMS.txt`（SHA-256 校验文件，不含自身）
  发布说明自动从 `CHANGELOG.md` 提取对应 `## vX.Y.Z` 章节。构建完成后幂等创建/更新 Gitea Release，并调用 `/usr/local/bin/gitea-publish-public-release --keep 5` 同步至免令牌只读静态分发目录 `https://git.askzhao.site/dl/personal/apps-assistant/`，最后匿名验证 `latest.json` 及全部资产 HTTP 200。

### 本地一键发版（本机不编译）

```powershell
# 1. 先在 CHANGELOG.md 添加 ## v0.2.0 章节并提交到 main
# 2. 演练检查（不改文件、不提交、不推送）
.\scripts\tag-release.ps1 -Version 0.2.0 -DryRun

# 3. 正式同步版本号（含锁文件，UTF-8 无 BOM）、提交、打 Annotated Tag 并推送触发服务器自动发版
.\scripts\tag-release.ps1 -Version 0.2.0

# 也支持 npm 快捷命令或 -NoPush 仅本地提交打标
npm run release -- -Version 0.2.0 -NoPush
```

### 客户端更新源与安全校验

- 更新清单固定为免令牌 HTTPS 地址：`https://git.askzhao.site/dl/personal/apps-assistant/latest.json`
- URL 白名单仅允许 `https://git.askzhao.site:443/dl/personal/apps-assistant/`（含每一跳重定向校验），无 userinfo、禁止 `..` 路径穿越
- 严格按 SemVer 只升不降；强制核对 `SHA256SUMS.txt` 与 Windows PE / `VS_FIXEDFILEINFO` 版本资源通过后才执行替换或拉起安装程序

## 迁移说明（2026-12-28）

本仓库由自建 Gitea 迁移至 GitHub，仅迁移了文本文件快照：

- **二进制图标待补**：`src-tauri/icons/` 下图标尚未迁移，补齐前 Tauri 打包会因缺图标失败。
- **CI / 发版仍在 Gitea**：`.gitea/workflows` 在 GitHub 上不生效，自动发版与客户端更新源（`git.askzhao.site`）尚未切换，迁移完成前请勿停用 Gitea 侧链路。
- 原 git 历史保留在 Gitea 备份中。
