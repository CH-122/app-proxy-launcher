# AppProxy Launcher

[![Latest Release](https://img.shields.io/github/v/release/CH-122/app-proxy-launcher?label=Release)](https://github.com/CH-122/app-proxy-launcher/releases/latest)

**AppProxy Launcher** 是一款基于 **Tauri v2**（Rust + Vue 3 + TypeScript）开发的轻量级 Windows 应用程序代理启动器。无需管理员权限、无需安装虚拟网卡（TUN）或内核驱动，只需将任意 Windows 可执行程序（`.exe`）或桌面快捷方式（`.lnk`）拖入或添加到启动器，点击「启动」即可强制该应用及其派生的子进程网络流量自动走指定的本地 SOCKS5 代理（如 Clash Verge 混合端口 `127.0.0.1:7897`）。

---

## 下载安装

前往 **[GitHub Releases 最新版本](https://github.com/CH-122/app-proxy-launcher/releases/latest)**（或查看 [全部历史版本](https://github.com/CH-122/app-proxy-launcher/releases)）下载 Windows x64 预编译包：

- **`AppProxy-Launcher_<version>_x64-setup.exe`（推荐）**：NSIS 图形化安装程序，安装后自带桌面/开始菜单快捷方式与卸载入口。
- **`AppProxy-Launcher_<version>_x64.msi`**：标准 Windows Installer 安装包，适合企业分发或静默安装。
- **`AppProxy-Launcher_<version>_x64-portable.zip`**：免安装绿色便携版，解压后直接运行根目录中的 `app-proxy-launcher.exe`（请保持同级 `resources/` 目录完整）。
- **`SHA256SUMS.txt`**：各发布包的 SHA-256 校验值。

> **运行提示**：需 Windows 10 / 11（系统通常已内置 WebView2 Runtime）；若首次运行遇到 Windows SmartScreen 拦截提示，点击「更多信息」→「仍要运行」即可。

---

## 界面预览

### 主界面（代理状态栏、应用卡片与 30px 底部状态栏）

![AppProxy Launcher 主界面](docs/screenshots/main.png)

### 拖放添加应用（全局拖拽识别 `.exe` / `.lnk`）

![AppProxy Launcher 拖放添加应用](docs/screenshots/drag-drop.png)

### 实时流量日志抽屉（全局设置与管理 · 3. 通用与日志）

![AppProxy Launcher 实时流量日志抽屉](docs/screenshots/logs-drawer.png)

---

## 核心特性

- **零内核侵入与双架构注入**：纯用户态挂起创建（`CreateProcessW` + `CREATE_SUSPENDED`）与 `retour` Inline Hook，免驱动签名；自动识别目标 PE 架构，分别通过宿主直接注入 64 位 `hook_x64.dll` 或经由 32 位辅助进程 `inject_helper_x86.exe` 注入 `hook_x86.dll`。
- **同步 + IOCP 异步全覆盖**：
  - 拦截经典 `connect` / `WSAConnect`，结合 `ioctlsocket`（`FIONBIO`）状态追踪与无损阻塞切换，兼容常规非阻塞 Socket。
  - 拦截 `CreateIoCompletionPort` 与 `WSAIoctl`（`WSAID_CONNECTEX`）并返回自定义 `ConnectEx` 跳板，使用带 `hEvent | 1` 的 Overlapped I/O 完成 SOCKS5 握手并经由 `PostQueuedCompletionStatus` 回投 IOCP 完成通知，适配 Go `net.Dial`、.NET `SocketsHttpHandler`、Tokio、libuv、Electron / Chromium 等现代异步框架。
- **Fake-IP 防 DNS 泄漏**：拦截 `GetAddrInfoW`、`getaddrinfo`、`GetAddrInfoExW` 及对应 `FreeAddrInfo*` 释放函数，为域名分配 `198.18.0.0/15` 保留段虚拟 IP，并在 SOCKS5 握手阶段使用域名模式（`ATYP = 0x03`）交由代理端远端解析。
- **沙盒安全子进程传染**：拦截 `CreateProcessW`、`CreateProcessA`、`CreateProcessAsUserW` 与 `ResumeThread`，支持同架构子进程自动传染；自动跳过 Chromium/Electron 的 GPU、Renderer、Crashpad、Audio 等无网络沙盒辅助进程，避免沙盒初始化冲突与窗口闪烁。
- **原生桌面交互与实时状态监控**：
  - 支持全局窗口拖放识别 `.exe` 与 `.lnk` 快捷方式、自动规范化路径并提取 48×48 透明通道 PNG 图标。
  - 配置文件原子写入（`config.json.tmp` + `sync_all` + `rename`），基于 `sysinfo` 实时统计进程树存活数量并支持一键结束进程树。
  - 30px 底部状态栏联动代理端口健康探测与进程树汇总，支持右侧滑出「全局设置与管理」抽屉直达「3. 通用与日志」实时查看本地 UDP 遥测日志与异常提示。

---

## 项目结构

```text
app-proxy-launcher/
├── .cargo/
│   └── config.toml                 # 项目级 Cargo 镜像源配置 (rsproxy-sparse)
├── scripts/
│   └── build-hooks.ps1             # 一键编译 x64/x86 Hook DLL 与 inject_helper_x86.exe
├── src/                            # 前端界面 (Vue 3 + TypeScript + Vite)
│   ├── App.vue                     # 代理栏、拖拽添加、应用卡片、30px 底栏与设置/日志抽屉
│   ├── main.ts
│   └── style.css
├── src-tauri/                      # Tauri v2 宿主后端 (Rust)
│   ├── resources/                  # 打包内置的注入产物 (hook_x64.dll / hook_x86.dll / inject_helper_x86.exe)
│   ├── src/
│   │   ├── main.rs                 # Windows 应用入口
│   │   ├── lib.rs                  # IPC 命令注册、配置迁移与状态管理
│   │   ├── config.rs               # %APPDATA%\com.appproxy.launcher\config.json 原子读写
│   │   ├── icon_and_lnk.rs         # .lnk 解析、路径规范化与 48x48 HICON 转 PNG Base64
│   │   ├── injector.rs             # PE 架构检测、挂起启动与跨架构注入、SOCKS5 延迟检测
│   │   ├── logger.rs               # 127.0.0.1 UDP 遥测接收器与日志环形缓冲
│   │   └── monitor.rs              # 基于 sysinfo 的父子进程树 BFS 存活监控与终止
│   ├── capabilities/default.json   # Tauri 权限声明 (core / dialog / opener)
│   ├── Cargo.toml
│   └── tauri.conf.json             # 窗口配置 (devUrl: http://localhost:1425) 与 resources 打包
└── hook-dll/                       # 核心劫持引擎 (独立 Rust cdylib + 32 位注入助手工程)
    ├── Cargo.toml
    └── src/
        ├── lib.rs                  # DllMain、Winsock/ConnectEx、Fake-IP DNS、进程传染与 UDP 日志发送
        ├── fake_ip.rs              # 198.18.0.0/15 Fake-IP 分配与本地地址绕过规则
        ├── socks5.rs               # RFC 1928 同步与 Overlapped SOCKS5 握手及响应排空
        └── bin/inject_helper.rs    # 供 64 位宿主调用的 32 位挂起注入启动助手
```

---

## Hook 拦截矩阵

| 拦截维度 | 目标 API | 核心处理逻辑 |
| --- | --- | --- |
| **同步连接** | `connect`, `WSAConnect` | 放行回环（`127.0.0.0/8`）、链路本地及 UDP；将 TCP 非回环 IPv4（含 `::ffff:a.b.c.d`）重定向至 `MY_PROXY_ADDR`，执行无认证 SOCKS5 握手并排空 `BND.ADDR`/`BND.PORT`。 |
| **异步连接 (IOCP)** | `CreateIoCompletionPort`, `WSAIoctl` (`WSAID_CONNECTEX`), `ConnectEx` | 追踪 Socket 绑定的 IOCP 句柄与 CompletionKey；在 `detour_connect_ex` 内通过独立 `OVERLAPPED`（`hEvent \| 1`）完成代理连接与握手后，向调用方 IOCP 投递完成状态。 |
| **阻塞状态** | `ioctlsocket`, `closesocket` | 追踪 `FIONBIO` 标志位；同步握手前切回阻塞模式，完成后无损恢复非阻塞状态，关闭时清理状态与 IOCP 映射。 |
| **DNS 解析** | `GetAddrInfoW`, `getaddrinfo`, `GetAddrInfoExW`, `FreeAddrInfoW`, `freeaddrinfo`, `FreeAddrInfoExW` | 拦截域名解析并分配 `198.18.0.0/15` Fake-IP（纯 `AF_INET6` 请求返回 `WSAHOST_NOT_FOUND` 以回落 IPv4）；拦截释放函数避免跨堆释放崩溃。 |
| **进程传染** | `CreateProcessW`, `CreateProcessA`, `CreateProcessAsUserW`, `ResumeThread` | 跳过 Chromium GPU / Renderer / Crashpad 等非网络沙盒进程；对正常子进程注入同架构 DLL，若调用方主动挂起则延后至 `ResumeThread` 时注入。 |

---

## 快速开始

### 环境要求

- **操作系统**：Windows 10 / 11（已安装 WebView2 Runtime）
- **Rust 工具链**（MSVC）：
  ```powershell
  rustup target add x86_64-pc-windows-msvc
  rustup target add i686-pc-windows-msvc
  ```
- **Visual Studio Build Tools / VS Community**：包含 MSVC x86/x64 C++ 生成工具
- **Bun**（>= 1.x）或 Node.js

### 安装依赖与构建 Hook DLL

```powershell
# 1. 安装前端与 Tauri CLI 依赖
bun install

# 2. 编译 64 位 / 32 位 Hook DLL 与 32 位注入助手并复制到 src-tauri/resources/
bun run build:hooks
```

### 运行开发模式与打包

```powershell
# 启动开发模式 (默认开发端口 1425，避免占用常见 1420 端口)
bun run tauri dev

# 仅检查与构建前端
bun run build

# 构建 Release 可执行文件及 MSI / NSIS 安装包
bun run tauri build
```

构建产物默认位于 `src-tauri/target/release/`：
- 独立可执行文件：`src-tauri/target/release/app-proxy-launcher.exe`（需与同目录 `resources/` 一起分发）
- MSI 安装包：`src-tauri/target/release/bundle/msi/`
- NSIS 安装包：`src-tauri/target/release/bundle/nsis/`

---

## 测试验证

```powershell
# 运行 hook-dll 单元测试 (Fake-IP 分配/绕过、SOCKS5 报文构建、沙盒进程过滤)
cd hook-dll
cargo test --lib

# 运行 src-tauri 单元测试与真实注入端到端测试
# 包含 curl.exe (connect) 与 pwsh.exe (.NET GetAddrInfoExW + ConnectEx + IOCP) 实测
cd ../src-tauri
cargo test
```

---

## 使用说明与已知边界

1. **确认本地代理监听**：启动目标应用前，请先确保本地代理客户端（如 Clash Verge）已开启 SOCKS5 / 混合端口；界面顶部支持一键「测试代理」，底部状态栏也会自动探测并提示连通状态。
2. **单实例应用（如 Electron / 浏览器）**：若目标程序（例如 Chrome、VS Code、Antigravity 等）已在系统后台打开，直接再次启动会激活已有无代理进程。请先完全退出旧实例后再从本启动器点击「启动」。
3. **跨架构子进程**：64 位父进程直接拉起 32 位子进程（或相反）时，内联 `CreateRemoteThread(LoadLibraryW)` 会自动跳过并向「3. 通用与日志」发送一条橙色告警日志。
4. **受保护进程与纯内核/直接系统调用程序**：带内核反作弊（PPL / EAC / BattlEye）的进程会拒绝用户态远程线程注入；少数绕过 `ws2_32.dll` 直接发起系统调用的原生程序建议配合系统 TUN 模式使用。

---

## macOS 支持（`feat/macos-support`）

由于 macOS 的 SIP 与 Hardened Runtime 限制，macOS 版本采用**免 TUN、零系统权限的轻量代理启动方案**，并提供 Spotlight 式快速启动体验：

- **代理启动机制**：直接拉起 `.app/Contents/MacOS/<binary>` 并注入 `HTTP_PROXY`、`HTTPS_PROXY`、`ALL_PROXY`（及小写变量）和 `NO_PROXY`；自动识别 Electron / Chromium / CEF 应用并附加 `--proxy-server=socks5://<proxy>` 与 `--host-resolver-rules` 参数；所有目标应用均在独立进程组启动，不随启动器退出而中断。
- **退出重开自动恢复关联**：启动器会自动持久化代理会话（`sessions.json`，包含 PID 与进程启动时间校验）；若不小心退出 AppProxy Launcher 后重新打开，仍在运行中的已代理应用会自动重新关联并保留「已代理运行中」状态。
- **未代理应用识别与一键重启接管**：若目标软件从 Finder / Dock 外部无代理启动，或是在启动器退出期间新打开导致未走代理，启动器会自动标记为「外部运行中 · 未代理」；在主界面横幅、卡片、Spotlight 快速启动框或顶部菜单栏点击即可一键优雅退出旧实例并带代理重启接管（也可按需开启顶部「外部自动接管」开关自动完成）。
- **后台常驻与防误退保护**：关闭主窗口（红色关闭按钮 / `Cmd + W`）会隐藏窗口并同步隐藏 Dock 图标，仅保留顶部菜单栏在后台持续运行；按 `Cmd + Q` 触发退出时会弹窗二次确认并支持「保留在后台」，随时可从顶部菜单栏「显示主窗口」或重新打开 `AppProxy Launcher.app` 恢复界面。
- **已安装应用选择器**：点击「+ 添加应用」自动扫描 `/Applications`、`~/Applications` 与 `/System/Applications` 中的 `.app`，支持搜索、多选添加与图标解析（`Info.plist` + `sips`），也支持通过「浏览本地文件…」选取任意二进制。
- **Spotlight 式全局快速启动框**：默认通过全局快捷键 `Alt+Space`（macOS 为 `Option+Space`，可在「全局设置与管理 → 1. 代理与网络」自定义）随时呼出搜索浮窗，支持模糊搜索已添加应用及本机应用，方向键选择后回车即可自动添加并带代理启动。
- **顶部菜单栏（Menu Bar）快捷列表**：点击顶部状态栏图标即可直接从下拉菜单一键代理启动常用应用、重启接管未代理应用或显示主窗口。

### 安装与首次打开提示（macOS）

从 GitHub Releases 或 Actions Artifacts 下载的 macOS 安装包（`*_universal.dmg` / `*_universal.app.zip`）未经过 Apple 付费开发者账号公证，**每次新安装或更新版本后**首次打开时，系统可能会提示「已损坏，无法打开」或「无法验证开发者」。

将 `AppProxy Launcher.app` 拖入「应用程序」文件夹后，在终端执行一次以下命令解除隔离标记即可（**只需执行一次，后续正常启动无需再执行**）：

```bash
xattr -cr "/Applications/AppProxy Launcher.app"
```

### macOS 本地构建

```bash
# 1. 安装依赖（需 Xcode Command Line Tools、Rust 工具链与 Bun）
bun install

# 2. 开发模式运行
bun run tauri dev

# 3. 构建 macOS .app / .dmg
bun run tauri build
```

> **提示**：当目标软件（如 Chrome、VS Code、Antigravity 等单实例应用）已以无代理方式在后台运行时，通过主界面「重启并接管代理」、Spotlight 快速启动框或菜单栏点击该应用，启动器会自动先优雅退出旧实例再带代理重新打开。
