# team-workers · 远程设备管理

简体中文 · [English](README_EN.md) · [部署与迁移](docs/rust.md) · [下载中心构建](packaging/native/README.md) · [AI Skill](packaging/native/skill/SKILL.md)

用一个自托管的 Hub 管理 macOS、Windows、Linux 和 NAS。设备主动连接 Hub，用户可以通过管理台、命令行或 AI 助手查看在线状态、运行授权任务、传输文件和追踪执行记录。

## 从哪里开始

| 你的目标 | 第一步 |
| --- | --- |
| 同一局域网直接控制 | [开启直连和离线配对](docs/lan.md)，已配对的 Rust 控制端可在 Hub 离线时执行命令、上传和下载 |
| 接入一台电脑 | 登录已有 Hub，在「设备」创建设备，再到「下载中心」选择对应平台的设备端 |
| 自己搭建 Hub | 按下方步骤本机试用，正式部署参考 [Linux 服务与反向代理](docs/rust.md#linux-常驻服务) |
| 让 AI 操作已授权设备 | 从下载中心获取 [device-remote Skill](packaging/native/skill/README.md)，配置自己的 Hub 地址和控制令牌 |
| 接入 NAS | 使用 [Docker Compose 部署包](packaging/native/nas/README.md)，默认以非 root 用户只读挂载指定共享目录 |
| 升级已有系统 | 先看 [备份与回退](docs/rust.md#替换已有-hub)，再分批更新设备和控制端 |

## 三个 Rust 程序

| 程序 | 运行位置 | 主要职责 |
| --- | --- | --- |
| `team-workers-hub` | 服务器 | 内嵌 Web 管理台、HTTP API、设备长连接、SQLite、账号、授权和审计 |
| `team-workers-device` | 每台受控设备 | 本机配对、命令白名单、后台作业、文件访问与传输 |
| `team-workers-client` | 操作者或 AI 助手所在电脑 | 查询设备、提交命令、查看任务回执、上传下载和发起设备间传输 |

设备端默认沿用 Hub。需要直连时，在设备本机开启「局域网优先」或「仅局域网」，在控制端运行 `team-workers-client lan discover` 和 `team-workers-client lan pair 设备ID`。由设备主人核对配对码并授权后，控制端可自动直连。详见[连接方式与撤销授权](docs/lan.md)。

设备间传输在自动模式下依次尝试 QUIC、WebRTC 和 Hub 中转。可在任务中心查看进度、暂停、恢复和取消。详见[传输机制](docs/transfers.md)和 [Rust CLI 示例](docs/rust.md#3-使用控制端)。

### 下载版和源码版有什么区别

**下载中心的设备端自带 Python 和 Node.js，目标电脑无需另装。** 支持 macOS 通用版（Apple Silicon / Intel）、Windows x64、Linux glibc（x86_64 / ARM64）和双架构 NAS 容器。Windows 诊断工具、AI Skill 和 Hub 按各自用途独立分发。

- 设备端内置 Python 3.13.18、pip、venv、Node.js 24.24.0、npm 和 npx。首次启动在用户目录离线解压，NAS 在镜像构建时准备。只调整相关子进程的环境。第三方项目依赖需另外准备。
- 在本机配置页确认允许的命令。已配对设备升级时保留原白名单。可运行设备程序并附加 `--runtime-check`，检查解释器、包管理器和临时虚拟环境。
- 普通 `cargo build` 生成独立运行的 Rust 核心程序。需要带解释器的发行包时，按[打包说明](packaging/native/README.md)准备各架构归档并设置 `TW_RUNTIME_DIR`。
- 下载后核对同名 `.sha256` 文件。macOS 发行包使用本地签名，未经 Apple 公证。Windows 程序未签名。

## 从源码试用

以下示例在 macOS 或 Linux 的 Bash / zsh 中运行。请准备稳定版 Rust、Cargo 和平台 C 编译工具链，参见[构建依赖](docs/rust.md#从源码构建)。每个终端都从仓库根目录开始。

### 1. 编译并启动 Hub

```sh
cargo build --release --workspace --locked
umask 077
mkdir -p "$HOME/.team-workers-rust-trial"
export ADMIN_EMAIL=admin@example.test
printf '管理员密码至少 12 位，含大小写字母、数字和符号。输入后按回车\n'
read -rs ADMIN_PASSWORD
export ADMIN_PASSWORD
./target/release/team-workers-hub --db "$HOME/.team-workers-rust-trial/hub.db"
```

打开[本机登录页](http://127.0.0.1:8766/login.html)，使用刚设置的邮箱和密码登录。在「设备」创建测试设备，记下 ID 和仅显示一次的设备私钥。新搭建的 Hub 需要[放入发行文件](packaging/native/README.md#发布和验证)后才会显示下载项。

### 2. 配对本机测试设备

```sh
umask 077
mkdir -p "$HOME/.team-workers-rust-trial/files"
./target/release/team-workers-device --config "$HOME/.team-workers-rust-trial/device.json"
```

在自动打开的配置页输入 `ws://127.0.0.1:8765/ws`、设备 ID 和私钥。只勾选测试所需的 `echo`，文件范围选择「仅指定目录」并选中刚创建的 `files`。保存后确认管理台显示在线。

### 3. 用控制端验证

在「授权与协助」为测试设备创建短期控制令牌，勾选「基础查看」和「执行命令」。将下面的 `dev-REPLACE` 换成列表中的设备 ID。

```sh
export REMOTE_SERVER=http://127.0.0.1:8766
printf '输入临时控制令牌，输入后按回车\n'
read -rs REMOTE_TOKEN
export REMOTE_TOKEN
./target/release/team-workers-client list
./target/release/team-workers-client exec dev-REPLACE -- echo hello
unset REMOTE_TOKEN
```

任务回执应包含 `hello`。测试结束后撤销令牌，在前两个终端按 Ctrl+C 停止试用程序，并清除 `ADMIN_PASSWORD`。仅想做自动验证时，编译后运行 `packaging/smoke_native.sh target/release`，它会在临时目录中测试两台设备、命令和文件传输。

## 部署与权限

- 直接运行 Hub 时默认监听回环地址的 HTTP `8766` 和 WebSocket `8765`。[systemd 示例](deploy/team-workers-rust.service)使用 `18766` 和 `18765`。对外由反向代理提供 HTTPS 和 WSS，设备地址以 `/ws` 结尾。Hub 直接读取进程环境变量，手工启动时不会自动加载 `.env`。
- 控制令牌用于操作设备，设备私钥用于配对。设备私钥保存在本机 `device.json`。保护好配置、数据库及其备份，勿将它们放进 Git 或公共下载目录。参见[临时令牌](docs/temp-tokens.md)和[跨账号协助](docs/assist.md)。
- **空命令白名单拒绝全部命令。空文件根目录列表允许访问当前系统用户可访问的路径。** 建议显式设置 `allowed_roots`。文件范围只约束文件工具，授权 Shell、解释器或包管理器后，远端可以用当前用户权限运行代码。
- 升级前等待活动任务结束，备份程序、数据库、配置和下载目录。每个数据库只运行一个 Hub，同一设备 ID 只保留一个连接。升级后核对在线状态、内核和已授权的命令。

## 开发与兼容

Rust 源码位于 [native](native)，其中 `protocol` 和 `files` 提供共享协议与文件操作。[跨进程测试](native/tests)覆盖新旧版本互通、权限与传输。[性能实测](docs/rust.md#验证与性能)包含测试条件和原始结果，便于在自己的硬件上复测。

0.9 协议支持分批迁移。旧版 [Python Hub 与设备端](prototype/ws_remote)、[Python Skill](skill/device-remote/README.md) 和[部署说明](deploy/README.md)仍保留。Rust 设备端在当前 Windows 会话运行，未包含旧版 WinDesk、自动提权或 Windows 自启设置界面。Rust Skill 暂未包含旧版目录同步和脚本插件。

<details>
<summary>查看 Python 版发布记录（0.3.0 至 0.9.0）</summary>

0.9.0 的[文件传输](docs/transfers.md)优先使用 QUIC。macOS 15 及以上使用 Apple Network.framework，Windows 和 Linux 使用 Rust Quinn。仍用 `transfer company:D:/项目/ home:D:/项目/`，自动模式下依次尝试 QUIC、WebRTC 和 Hub 中转。

0.8.0 的[设备间传输](docs/transfers.md)可复用直连、合并小文件，并在覆盖时只发送变化的块。任务中心显示数据载荷、复用量和链路质量。

0.7.1 支持由 Hub 统一下发[私服 STUN 配置](docs/transfers.md)，在任务中心查看公网映射、直连耗时和中转原因。

0.7.0 新增[设备间传输](docs/transfers.md)。用一行 `transfer company:D:/项目/ home:D:/项目/` 提交后台任务。两台设备优先直连，无法建联时自动切换到 Hub 中转。进度、暂停、恢复和取消都在任务中心。

0.6.0 的 Windows x64 程序内置自包含的 .NET 10 桌面助手。Windows x64、macOS Apple Silicon 和 Linux x86_64（glibc）的发行包均包含[离线脚本环境](packaging/README.md#内置脚本环境)，提供 Python、pip、venv、Node.js、npm 和 npx。三端 CLI 可查询已启用的解释器，按目标系统和脚本扩展名选择运行方式，同步和后台任务共用参数处理。参见[跨平台脚本](skill/device-remote/README.md#跨平台脚本)。

0.5.1 新增[登录待命和桌面状态](skill/device-remote/WINDESK.md)及[离屏图形回归](skill/device-remote/WORK.md#离屏图形回归)。已登记的应用测试可以在无人操作时比较渲染结果。查看真实桌面上的测试窗口仍需本机选择。

0.5.0 支持 [Windows 后台与桌面助手](docs/windows-0.5.0.md)共用一个设备 ID。已有 Session 0 后台的用户可在同账号普通桌面运行 `team-workers-device-win.exe --desktop-assistant`，按需共享一个测试窗口。关闭助手后，后台任务继续执行。

0.4.0 的 Windows x64 设备端内置 [WinDesk 窗口验证](skill/device-remote/WINDESK.md)。本机选择测试窗口后可按需截图，允许交互后可操作具名按钮。

0.3.0 新增[异步任务中心](skill/device-remote/WORK.md)、[增量目录同步](skill/device-remote/SYNC.md)和 [Windows 本机协助与诊断](docs/windows-assist.md)。登录后打开 `/work.html` 可查看队列和事件。

</details>

## 许可

[PolyForm Noncommercial License 1.0.0](LICENSE)。商用授权请联系作者。
