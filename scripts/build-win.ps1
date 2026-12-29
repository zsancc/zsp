param(
    [string]$Version = "",
    [string]$DefaultServer = "",
    [switch]$SkipTests
)

$ErrorActionPreference = "Stop"
trap {
    Write-Host "Windows 客户端构建失败: $_" -ForegroundColor Red
    [Environment]::Exit(1)
}

$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

if ([string]::IsNullOrWhiteSpace($Version)) {
    if (Test-Path "VERSION") {
        $Version = (Get-Content -Raw "VERSION").Trim()
    }
    if ([string]::IsNullOrWhiteSpace($Version)) {
        $Version = "2.2.4"
    }
}
$Version = $Version.TrimStart("v", "V")

if ([string]::IsNullOrWhiteSpace($DefaultServer) -and $env:ZSP_DEFAULT_SERVER) {
    $DefaultServer = $env:ZSP_DEFAULT_SERVER.Trim()
}

Write-Host "==> 构建 ZSP Windows 客户端 v$Version ..." -ForegroundColor Green

Write-Host "==> [1/3] 执行静态检查与单元测试..." -ForegroundColor Cyan
go vet ./...
if ($LASTEXITCODE -ne 0) { throw "go vet 检查未通过" }

if (-not $SkipTests) {
    go test ./...
    if ($LASTEXITCODE -ne 0) { throw "go test 测试未通过" }
}

Write-Host "==> [2/3] 生成多分辨率 PE 图标与 Win11 清单资源..." -ForegroundColor Cyan
go run scripts\gen-win-rsrc.go
if ($LASTEXITCODE -ne 0) { throw "生成 Windows 资源文件失败" }

Write-Host "==> [3/3] 编译 Windows 11 原生客户端..." -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path "release\windows" | Out-Null
$outExe = "release\windows\zsp-client-v$Version.exe"
$ldflags = "-s -w -H windowsgui -X github.com/zsancc/zsp/internal/clientcore.ClientVersion=$Version"
if (-not [string]::IsNullOrWhiteSpace($DefaultServer)) {
    $ldflags += " -X github.com/zsancc/zsp/internal/clientcore.DefaultServerURL=$DefaultServer"
}

$origGOOS = $env:GOOS
$origGOARCH = $env:GOARCH
try {
    $env:GOOS = "windows"
    $env:GOARCH = "amd64"
    go build -trimpath -ldflags="$ldflags" -o "$outExe" ./cmd/zsp-win
    if ($LASTEXITCODE -ne 0) { throw "编译 Windows 客户端失败" }
}
finally {
    $env:GOOS = $origGOOS
    $env:GOARCH = $origGOARCH
}

$info = Get-Item $outExe
$sha = (Get-FileHash -Algorithm SHA256 $outExe).Hash.ToLower()
Write-Host "`n构建完成: $($info.FullName) ($([math]::Round($info.Length / 1MB, 2)) MB)" -ForegroundColor Green
Write-Host "SHA256: $sha" -ForegroundColor Cyan
