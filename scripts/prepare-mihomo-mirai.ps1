param(
    [string]$MiraiTag = "v1.0.4",
    [string]$MihomoTag = "v1.19.35",
    [string]$MiraiSource = "https://github.com/zsancc/mirai.git"
)

$ErrorActionPreference = "Stop"
trap {
    Write-Host "准备 mihomo-mirai 源码失败: $_" -ForegroundColor Red
    exit 1
}

$RepoRoot = Split-Path -Parent $PSScriptRoot
$ThirdParty = Join-Path $RepoRoot "third_party"
$MiraiDir = Join-Path $ThirdParty "mirai"
$MihomoDir = Join-Path $ThirdParty "mihomo-mirai"

New-Item -ItemType Directory -Force -Path $ThirdParty | Out-Null

# 1. 准备 third_party/mirai 并切到目标 Tag
if (-not (Test-Path (Join-Path $MiraiDir ".git"))) {
    Write-Host "==> 克隆 mirai ($MiraiSource) -> $MiraiDir ..." -ForegroundColor Cyan
    git clone $MiraiSource $MiraiDir
    if ($LASTEXITCODE -ne 0) { throw "git clone mirai 失败" }
}
Write-Host "==> 切换 mirai 至 $MiraiTag ..." -ForegroundColor Cyan
git -C $MiraiDir fetch --all --tags 2>$null
git -C $MiraiDir checkout --force $MiraiTag
if ($LASTEXITCODE -ne 0) { throw "git checkout mirai $MiraiTag 失败" }

# 2. 准备 third_party/mihomo-mirai 并干净应用官方 Mirai 补丁
if (-not (Test-Path (Join-Path $MihomoDir ".git"))) {
    Write-Host "==> 浅克隆 MetaCubeX/mihomo ($MihomoTag) -> $MihomoDir ..." -ForegroundColor Cyan
    git clone --depth=1 --branch $MihomoTag "https://github.com/MetaCubeX/mihomo.git" $MihomoDir
    if ($LASTEXITCODE -ne 0) { throw "git clone mihomo $MihomoTag 失败" }
} else {
    Write-Host "==> 重置现有 mihomo-mirai 工作区以保证补丁幂等..." -ForegroundColor Cyan
    git -C $MihomoDir reset --hard HEAD
    git -C $MihomoDir clean -fdx
}

$patchFile = Join-Path $MiraiDir "integrations\mihomo\mihomo-$MihomoTag-mirai.patch"
$miraiAdapter = Join-Path $MiraiDir "integrations\mihomo\adapter\outbound\mirai.go"
$miraiTest = Join-Path $MiraiDir "integrations\mihomo\adapter\outbound\mirai_test.go"
if (-not (Test-Path $patchFile) -or -not (Test-Path $miraiAdapter)) {
    throw "未找到 Mirai 集成补丁或适配器文件 ($patchFile)"
}

Copy-Item -Force $miraiAdapter (Join-Path $MihomoDir "adapter\outbound\mirai.go")
if (Test-Path $miraiTest) {
    Copy-Item -Force $miraiTest (Join-Path $MihomoDir "adapter\outbound\mirai_test.go")
}

Write-Host "==> 应用补丁 $(Split-Path -Leaf $patchFile) ..." -ForegroundColor Cyan
git -C $MihomoDir apply --ignore-whitespace $patchFile
if ($LASTEXITCODE -ne 0) { throw "应用 mihomo-mirai 补丁失败" }

Write-Host "third_party/mihomo-mirai ($MihomoTag + mirai $MiraiTag) 已就绪。" -ForegroundColor Green
