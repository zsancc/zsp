# ZSP Client

轻量、原生、全端默认 TUN 的跨平台代理客户端（Windows 11 + Android），共用同一套纯 Go 核心引擎与 Mihomo 三层配置继承引擎，并原生集成 [Mirai](https://github.com/zsancc/mirai) 双栈传输协议。

## 核心特性

- **Windows 11 纯原生桌面客户端**（`cmd/zsp-win`）
  - 纯 Win32 + DWM 圆角 + GDI/GDI+ 双缓冲自绘 + 系统托盘，**零 WebView2、零 Electron / Chromium**，单可执行文件 < 10 MB。
  - 内置 5 套视觉主题、开机自启（任务计划延迟拉起防桌面未就绪竞态）、系统托盘状态图标实时反馈、后台静默更新与延迟重连生效。
  - Wintun TUN 模式默认启用，自动为控制面地址、局域网/回环网段及本机物理网关注入直连保护路由。
- **Android 原生客户端**（`android/`）
  - Jetpack Compose + Material 3 原生界面（同步 5 套主题）、`VpnService` 全局 TUN、通知栏快捷磁贴、应用分流绕过（Per-App Bypass）与应用内 APK 更新安装。
  - Go 静态交叉编译单核心 `libzspcore.so`（`arm64-v8a`，内嵌 Mihomo `v1.19.35` + Mirai `v1.0.4` + gVisor TUN），兼容官方全协议与 Mirai TCP/UDP 双栈。
- **共享客户端核心与三层配置继承**（`internal/clientcore`、`internal/configmerge`、`internal/protocol`）
  - **离线韧性**：Ed25519 离线许可签名校验 + 单调时钟防回拨 + 后台周期静默续签（断网或 304 ETag 命中绝不断开有效本地连接）。
  - **三层配置合并**：服务端全局基线 YAML → 分组节点与专属规则 → 客户端本地覆写（`rule` / `global` 切换、混合端口、局域网共享、TUN MTU / Stack、Fake-IP / Real-IP、阻断 QUIC、本地自定义域名与 YAML）。
  - **真实出站计量**：通过 Mihomo `/connections` WebSocket 增量统计真实代理出站流量，无本地双跳中继损耗。

## 目录结构

```text
.
├── cmd/zsp-win/           # Windows 11 原生客户端（Win32 / GDI+ / 托盘 / 自启）
├── android/
│   ├── app/               # Android Jetpack Compose 客户端（包名 io.github.zsancc.zsp）
│   └── core/              # Android 端 Go + Mihomo + Mirai 静态单内核（libzspcore.so）
├── internal/
│   ├── clientcore/        # 跨平台客户端核心（状态机、同步、Mihomo 管控、流量统计、热更新）
│   ├── configmerge/       # Mihomo 三层配置继承与 DNS/分流/防死锁合并引擎
│   └── protocol/          # 客户端-控制面通信 DTO、Ed25519 许可与设备凭证密码学原语
├── scripts/
│   ├── build-win.ps1      # Windows 客户端一键测试与编译脚本
│   ├── build-android.ps1  # Android arm64-v8a 核心与 APK 构建脚本
│   ├── gen-win-rsrc.go    # 纯 Go 生成多分辨率 PE 图标与 Win11 清单 (.syso)
│   └── prepare-mihomo-mirai.ps1  # 拉取 Mihomo + Mirai 源码并应用融合补丁
└── VERSION                # 当前发布版本号
```

## 快速构建

> 本开源仓库**不包含任何硬编码服务端地址或私密签名凭据**。未注入默认地址时，首次启动可在界面直接填写控制面地址（或通过 `ZSP_SERVER` 环境变量指定）。

### 1. 构建 Windows 11 客户端

前置要求：Go 1.24+（推荐 Go 1.26）。

```powershell
# 标准构建（默认不内置服务地址，运行时在界面配置）
powershell -ExecutionPolicy Bypass -File scripts\build-win.ps1

# 可选：编译期注入默认控制面地址
powershell -ExecutionPolicy Bypass -File scripts\build-win.ps1 -DefaultServer "https://panel.example.com"
```

输出产物：`release\windows\zsp-client-v<version>.exe`。

Windows 运行时依赖的 `mihomo.exe`（及 Geo 规则）会自动从控制面拉取，也可手动放置于 `%LOCALAPPDATA%\zsp\core\mihomo.exe`。

### 2. 构建 Android 客户端（arm64-v8a）

前置要求：Go 1.24+、JDK 17/21（设置 `JAVA_HOME`）、Android SDK（设置 `ANDROID_HOME`，含 `platforms;android-36` 与 `build-tools;34.0.0`）、Gradle 8.11+。

```powershell
# 可选：提供正式签名密钥库环境变量（未提供时回退 debug 签名）
$env:ZSP_KEYSTORE = "path\to\release.jks"
$env:ZSP_KEYSTORE_PASS = "your-keystore-password"
$env:ZSP_KEY_ALIAS = "zsp"

# 一键准备 Mihomo+Mirai 源码、编译 libzspcore.so、运行单测并打包 APK
powershell -ExecutionPolicy Bypass -File scripts\build-android.ps1

# 可选：编译期注入默认控制面地址
powershell -ExecutionPolicy Bypass -File scripts\build-android.ps1 -DefaultServer "https://panel.example.com"
```

输出产物：`release\android\zsp-client-v<version>-android-arm64.apk`。

### 3. 运行单元测试

```powershell
go vet ./...
go test -v ./...
```

## 开源协议

本项目基于 [GNU General Public License v3.0](LICENSE) 开源（与 Android 静态内嵌的 [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) 保持协议兼容）。
