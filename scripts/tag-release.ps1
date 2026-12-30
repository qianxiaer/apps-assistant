param(
    [Parameter(Mandatory = $true)]
    [string]$Version,
    [switch]$DryRun,
    [switch]$NoPush
)

$ErrorActionPreference = "Stop"

function Write-Utf8NoBom {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Content
    )
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $utf8NoBom)
}

function Parse-VersionTuple {
    param([string]$Raw)
    $clean = $Raw.Trim().TrimStart('v')
    if ($clean -notmatch '^[0-9]+\.[0-9]+\.[0-9]+(\.[0-9]+)?$') {
        throw "版本号格式非法：$Raw（仅支持 X.Y.Z 或 X.Y.Z.W）"
    }
    $parts = $clean.Split('.') | ForEach-Object { [uint64]$_ }
    while ($parts.Count -lt 4) {
        $parts += [uint64]0
    }
    return [uint64[]]$parts[0..3]
}

function Compare-VersionTuple {
    param(
        [uint64[]]$A,
        [uint64[]]$B
    )
    for ($i = 0; $i -lt 4; $i++) {
        if ($A[$i] -lt $B[$i]) { return -1 }
        if ($A[$i] -gt $B[$i]) { return 1 }
    }
    return 0
}

function Get-RepoRoot {
    $scriptDir = Split-Path -Parent $PSCommandPath
    return (Resolve-Path (Join-Path $scriptDir "..")).Path
}

function Assert-GitSuccess {
    param([string]$Action)
    if ($LASTEXITCODE -ne 0) {
        throw "Git 操作失败：$Action（exit code $LASTEXITCODE）"
    }
}

function Invoke-GitWithRetry {
    param(
        [Parameter(Mandatory = $true)][string[]]$ArgsList,
        [Parameter(Mandatory = $true)][string]$Action,
        [int]$MaxRetries = 1,
        [int]$DelaySeconds = 2
    )
    for ($attempt = 0; $attempt -le $MaxRetries; $attempt++) {
        $output = & git @ArgsList
        if ($LASTEXITCODE -eq 0) {
            return $output
        }
        if ($attempt -lt $MaxRetries) {
            Write-Warning "Git 操作暂时失败（$Action，exit code $LASTEXITCODE），${DelaySeconds}s 后重试..."
            Start-Sleep -Seconds $DelaySeconds
        }
    }
    throw "Git 操作失败：$Action（exit code $LASTEXITCODE）"
}

$repoRoot = Get-RepoRoot
Set-Location $repoRoot

$normalizedVer = $Version.Trim().TrimStart('v')
$targetTuple = Parse-VersionTuple $normalizedVer
$tagName = "v$normalizedVer"

# 0. 检查 GitHub 工作流文件存在且为纯 LF（严禁 CRLF）
foreach ($wf in @(".github\workflows\ci.yml", ".github\workflows\release.yml")) {
    $wfPath = Join-Path $repoRoot $wf
    if (-not (Test-Path $wfPath)) {
        throw "缺少 GitHub Actions 工作流文件：$wf"
    }
    $bytes = [System.IO.File]::ReadAllBytes($wfPath)
    if ($bytes -contains [byte]13) {
        throw "工作流文件 $wf 包含 CRLF（CR 字节），请先转为纯 LF 换行符后再发版。"
    }
}

# 1. 分支与工作区检查
$branch = ((& git rev-parse --abbrev-ref HEAD) | Out-String).Trim()
Assert-GitSuccess "读取当前分支"
if ($branch -ne "main") {
    throw "当前分支为 '$branch'，发版脚本要求在 'main' 分支执行。"
}

$dirty = & git status --porcelain
Assert-GitSuccess "检查工作区状态"
if ($dirty) {
    throw "工作区存在未提交改动，请先提交或暂存后再发版。`n$($dirty -join "`n")"
}

# 2. 读取当前三处版本号并校验只升不降
$pkgPath = Join-Path $repoRoot "package.json"
$pkgLockPath = Join-Path $repoRoot "package-lock.json"
$cargoTomlPath = Join-Path $repoRoot "src-tauri\Cargo.toml"
$cargoLockPath = Join-Path $repoRoot "src-tauri\Cargo.lock"
$tauriConfPath = Join-Path $repoRoot "src-tauri\tauri.conf.json"
$changelogPath = Join-Path $repoRoot "CHANGELOG.md"

$pkgRaw = [System.IO.File]::ReadAllText($pkgPath, [System.Text.Encoding]::UTF8)
$pkgLockRaw = [System.IO.File]::ReadAllText($pkgLockPath, [System.Text.Encoding]::UTF8)
$cargoTomlRaw = [System.IO.File]::ReadAllText($cargoTomlPath, [System.Text.Encoding]::UTF8)
$cargoLockRaw = [System.IO.File]::ReadAllText($cargoLockPath, [System.Text.Encoding]::UTF8)
$tauriConfRaw = [System.IO.File]::ReadAllText($tauriConfPath, [System.Text.Encoding]::UTF8)

$pkgVerMatch = [regex]::Match($pkgRaw, '"version"\s*:\s*"([^"]+)"')
if (-not $pkgVerMatch.Success) { throw "未在 package.json 中找到 version 字段" }
$currentVer = $pkgVerMatch.Groups[1].Value
$currentTuple = Parse-VersionTuple $currentVer

if ((Compare-VersionTuple $targetTuple $currentTuple) -le 0) {
    throw "目标版本 $normalizedVer 必须高于当前版本 $currentVer（禁止同版或降级发版）。"
}

# 3. 检查本地与远端是否已存在同名 Tag
$localTag = ((& git tag -l $tagName) | Out-String).Trim()
Assert-GitSuccess "检查本地 Tag"
if ($localTag) {
    throw "本地已存在同名 Tag：$tagName"
}

$remoteTag = ((Invoke-GitWithRetry -ArgsList @("ls-remote", "--tags", "origin", "refs/tags/$tagName") -Action "检查远端 Tag") | Out-String).Trim()
if ($remoteTag) {
    throw "远端 origin 已存在同名 Tag：$tagName"
}

# 4. 检查 CHANGELOG 章节（仅提示不阻断）
$hasChangelogSection = $false
if (Test-Path $changelogPath) {
    $clText = [System.IO.File]::ReadAllText($changelogPath, [System.Text.Encoding]::UTF8)
    $escapedTag = [regex]::Escape($tagName)
    $hasChangelogSection = [regex]::IsMatch($clText, "(?m)^##\s+$escapedTag\b")
}
if (-not $hasChangelogSection) {
    Write-Warning "CHANGELOG.md 中未检测到 '## $tagName' 章节，服务器发布说明将回退为默认文案。"
}

# 5. 生成各文件更新内容（仅替换目标根包版本号）
$rxPkg = New-Object System.Text.RegularExpressions.Regex('("version"\s*:\s*")[^"]+(")')
$newPkgRaw = $rxPkg.Replace($pkgRaw, ('${1}' + $normalizedVer + '${2}'), 1)

# package-lock.json 替换顶层 version 和 packages[""].version 两处
$newPkgLockRaw = [regex]::Replace(
    $pkgLockRaw,
    '(?s)("name"\s*:\s*"apps-assistant",\s*"version"\s*:\s*")[^"]+(")',
    ('${1}' + $normalizedVer + '${2}')
)
$pkgLockCheck = ([regex]::Matches($newPkgLockRaw, [regex]::Escape("""version"": ""$normalizedVer"""))).Count
if ($pkgLockCheck -lt 2) {
    throw "package-lock.json 版本替换校验未通过（匹配次数 $pkgLockCheck < 2），请检查文件结构。"
}

$newTauriConfRaw = $rxPkg.Replace($tauriConfRaw, ('${1}' + $normalizedVer + '${2}'), 1)

$newCargoTomlRaw = [regex]::Replace(
    $cargoTomlRaw,
    '(?ms)(^\[package\].*?^version\s*=\s*")[^"]+(")',
    ('${1}' + $normalizedVer + '${2}')
)
if ($newCargoTomlRaw -eq $cargoTomlRaw) {
    throw "src-tauri/Cargo.toml 未匹配到 [package] version 字段。"
}

$newCargoLockRaw = [regex]::Replace(
    $cargoLockRaw,
    '(?ms)(^\[\[package\]\]\r?\nname\s*=\s*"apps-assistant"\r?\nversion\s*=\s*")[^"]+(")',
    ('${1}' + $normalizedVer + '${2}')
)
if ($newCargoLockRaw -eq $cargoLockRaw) {
    throw "src-tauri/Cargo.lock 未匹配到 apps-assistant 根包版本字段。"
}

Write-Host "准备发布：$currentVer -> $normalizedVer（Tag: $tagName）" -ForegroundColor Cyan
Write-Host "将同步以下文件（UTF-8 无 BOM，本机不编译）："
Write-Host "  - package.json"
Write-Host "  - package-lock.json"
Write-Host "  - src-tauri/Cargo.toml"
Write-Host "  - src-tauri/Cargo.lock"
Write-Host "  - src-tauri/tauri.conf.json"

if ($DryRun) {
    Write-Host "[DryRun] 演练完成，未修改任何文件或 Git 状态。" -ForegroundColor Yellow
    exit 0
}

Write-Utf8NoBom -Path $pkgPath -Content $newPkgRaw
Write-Utf8NoBom -Path $pkgLockPath -Content $newPkgLockRaw
Write-Utf8NoBom -Path $cargoTomlPath -Content $newCargoTomlRaw
Write-Utf8NoBom -Path $cargoLockPath -Content $newCargoLockRaw
Write-Utf8NoBom -Path $tauriConfPath -Content $newTauriConfRaw

& git add -- package.json package-lock.json src-tauri/Cargo.toml src-tauri/Cargo.lock src-tauri/tauri.conf.json
Assert-GitSuccess "暂存版本文件"

& git commit -m "release: 发布 $tagName"
Assert-GitSuccess "提交版本更新"

& git tag -a $tagName -m "Release $tagName"
Assert-GitSuccess "创建 Annotated Tag $tagName"

if ($NoPush) {
    Write-Host "[NoPush] 已完成本地提交与 Tag $tagName，未推送到远端。" -ForegroundColor Yellow
    Write-Host "手动推送命令：git push origin main; git push origin $tagName"
    exit 0
}

Invoke-GitWithRetry -ArgsList @("push", "origin", "main") -Action "推送 main 分支" | Out-Null
Invoke-GitWithRetry -ArgsList @("push", "origin", $tagName) -Action "推送 Tag $tagName" | Out-Null

Write-Host ""
Write-Host "已推送 main 与 $tagName 到 origin，GitHub Actions 将自动编译打包并发布 GitHub Release。" -ForegroundColor Green
Write-Host "  Actions:     https://github.com/qianxiaer/apps-assistant/actions"
Write-Host "  Release:     https://github.com/qianxiaer/apps-assistant/releases/tag/$tagName"
Write-Host "  Latest JSON: https://github.com/qianxiaer/apps-assistant/releases/latest/download/latest.json"
