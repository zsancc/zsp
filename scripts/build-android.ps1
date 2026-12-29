param(
    [string]$Version = "",
    [string]$DefaultServer = "",
    [switch]$SkipCore,
    [switch]$SkipTests
)

$ErrorActionPreference = "Stop"
trap {
    Write-Host "Android 构建失败: $_" -ForegroundColor Red
    exit 1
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

Write-Host "==> 开始构建 ZSP Android 客户端 v$Version (arm64-v8a)..." -ForegroundColor Green

if (-not $env:JAVA_HOME -or -not (Test-Path "$($env:JAVA_HOME)\bin\java.exe")) {
    throw "请先设置 JAVA_HOME（需 JDK 17 或 JDK 21）"
}
$env:PATH = "$($env:JAVA_HOME)\bin;" + $env:PATH

$SdkRoot = if ($env:ANDROID_HOME) { $env:ANDROID_HOME } elseif ($env:ANDROID_SDK_ROOT) { $env:ANDROID_SDK_ROOT } else { "" }
if (-not $SdkRoot -or -not (Test-Path "$SdkRoot\platforms\android-36\android.jar")) {
    throw "请先设置 ANDROID_HOME 并安装 Android SDK platform-36 与 build-tools 34.0.0"
}
$env:ANDROID_HOME = $SdkRoot
$env:ANDROID_SDK_ROOT = $SdkRoot

$GradleCmd = if ($env:GRADLE_BIN) { $env:GRADLE_BIN } else { "gradle" }
if (-not (Get-Command $GradleCmd -ErrorAction SilentlyContinue)) {
    throw "未找到 Gradle（请将 gradle 8.11+ 加入 PATH 或设置 GRADLE_BIN 环境变量）"
}

if (-not [string]::IsNullOrWhiteSpace($DefaultServer)) {
    $env:ZSP_DEFAULT_SERVER = $DefaultServer
}

# 1. 交叉编译 arm64-v8a 纯静态 Go + Mihomo (含 Mirai v1.0.4) 核心库 libzspcore.so
if (-not $SkipCore) {
    if (-not (Test-Path "third_party\mihomo-mirai\adapter\outbound\mirai.go") -or -not (Test-Path "third_party\mirai\go.mod")) {
        Write-Host "==> 自动准备 third_party/mihomo-mirai (Mihomo v1.19.35 + Mirai v1.0.4)..." -ForegroundColor Cyan
        & "$PSScriptRoot\prepare-mihomo-mirai.ps1"
        if ($LASTEXITCODE -ne 0) { throw "准备 mihomo-mirai 源码失败" }
    }
    Write-Host "==> [1/3] 交叉编译 Android arm64-v8a 原生核心 (libzspcore.so)..." -ForegroundColor Cyan
    New-Item -ItemType Directory -Force -Path "android\app\src\main\jniLibs\arm64-v8a" | Out-Null
    $origGOOS = $env:GOOS
    $origGOARCH = $env:GOARCH
    $origCGO = $env:CGO_ENABLED
    try {
        Push-Location "android\core"
        $env:CGO_ENABLED = "0"
        $env:GOOS = "linux"
        $env:GOARCH = "arm64"
        $ldflags = "-s -w -X github.com/zsancc/zsp/internal/clientcore.ClientVersion=$Version -X github.com/metacubex/mihomo/constant.Version=v1.19.35-mirai-v1.0.4"
        if (-not [string]::IsNullOrWhiteSpace($DefaultServer)) {
            $ldflags += " -X github.com/zsancc/zsp/internal/clientcore.DefaultServerURL=$DefaultServer"
        }
        go build -trimpath -tags "with_gvisor,timetzdata" -ldflags="$ldflags" -o "..\app\src\main\jniLibs\arm64-v8a\libzspcore.so" .
        if ($LASTEXITCODE -ne 0) { throw "编译 libzspcore.so 失败" }
    }
    finally {
        Pop-Location
        $env:GOOS = $origGOOS
        $env:GOARCH = $origGOARCH
        $env:CGO_ENABLED = $origCGO
    }
}

# 2. 写入临时 local.properties 并执行 Gradle 单元测试与 Release APK 构建
$escapedSdk = $SdkRoot.Replace('\', '\\').Replace(':', '\:')
Set-Content -Path "android\local.properties" -Value "sdk.dir=$escapedSdk" -Encoding ASCII

Write-Host "==> [2/3] 执行 Gradle 单元测试与 Release APK 构建..." -ForegroundColor Cyan
Push-Location "android"
try {
    $gradleTasks = @()
    if (-not $SkipTests) { $gradleTasks += ":app:testDebugUnitTest" }
    $gradleTasks += ":app:assembleRelease"
    & $GradleCmd @gradleTasks --no-daemon
    if ($LASTEXITCODE -ne 0) { throw "Gradle 构建 APK 失败" }
}
finally {
    Pop-Location
}

# 3. 归档 APK 并校验签名（如设置了 ZSP_KEYSTORE/ZSP_KEYSTORE_PASS 则使用正式签名，否则使用 debug 签名）
Write-Host "==> [3/3] 归档 APK 并校验签名..." -ForegroundColor Cyan
$builtApk = if ($env:ZSP_ANDROID_BUILD_DIR) {
    Join-Path $env:ZSP_ANDROID_BUILD_DIR "app\outputs\apk\release\app-release.apk"
} else {
    "android\app\build\outputs\apk\release\app-release.apk"
}
if (-not (Test-Path $builtApk)) {
    throw "未找到 Gradle 输出的 Release APK ($builtApk)"
}
New-Item -ItemType Directory -Force -Path "release\android" | Out-Null
$outApk = "release\android\zsp-client-v$Version-android-arm64.apk"
Copy-Item -Force $builtApk $outApk

$apksigner = "$SdkRoot\build-tools\34.0.0\apksigner.bat"
if (Test-Path $apksigner) {
    & $apksigner verify --print-certs $outApk
    if ($LASTEXITCODE -ne 0) { throw "APK 签名校验失败" }
}

$info = Get-Item $outApk
$sha = (Get-FileHash -Algorithm SHA256 $outApk).Hash.ToLower()
Write-Host "`nAndroid 构建完成: $($info.FullName) ($([math]::Round($info.Length / 1MB, 2)) MB)" -ForegroundColor Green
Write-Host "SHA256: $sha" -ForegroundColor Cyan
