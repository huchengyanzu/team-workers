# team-workers 设备端 · 三端可执行程序

## Rust 原生包

发布到管理台时请使用[全平台 Rust 下载中心构建说明](native/README.md)，其中包含 macOS App、Windows 诊断、Linux 桌面、NAS 和 AI Skill 的打包步骤。

在仓库根目录执行 `packaging/build_native.sh`。默认打包本机架构，macOS 可用 `--universal-macos` 合并 Apple Silicon 和 Intel 版本。已配置交叉工具链时，可用 `--target <Rust 目标三元组>`。压缩包与校验文件写入 `target/packages/`，不会自动发布。详见[构建、验证与兼容范围](../docs/rust.md)。

## 原有设备端发行包

把本目录的程序拷到任意机器，**双击/运行即可**——不需要装 Python、不需要装依赖。首次运行后用浏览器填一次服务端地址和私钥，就永久上线（重启自动重连）。

## QUIC 构建依赖（0.9.0）

macOS 构建机使用 Swift 编译器和 macOS 15 或更高版本 SDK。Windows 与 Linux 需要 Rust 稳定版、Cargo 和对应的原生 C 编译工具链，已用 Rust 1.94.1 验证。构建脚本先生成对应平台的 `team-workers-quic`，然后封入设备端。终端用户无需安装编译器。Mac 运行系统低于 15 时自动使用 WebRTC。

可运行 `python packaging/build_quic.py` 单独构建。交叉编译时可将 `TW_QUIC_PREBUILT` 设为对应目标架构的可信产物路径，打包后用 `packaging/smoke_release.py` 验证实际协议和内容。详见[传输验证说明](../benchmarks/INTEROP.md)。

## 三个平台

| 平台 | 文件 | 运行方式 |
|---|---|---|
| macOS (Apple Silicon) | `dist/team-workers-device-mac` | 终端里 `./team-workers-device-mac`，或双击（会开终端） |
| Linux (x86_64) | `dist/team-workers-device-linux` | `chmod +x team-workers-device-linux && ./team-workers-device-linux` |
| Windows (x86_64) | `dist/team-workers-device-win.exe` | 双击运行 |

> 单文件内置：执行内核（4 工具）、文件工具、Web 配置页。默认配置文件 `device.json` 位于当前用户的应用数据目录，可在配置页修改。使用 `--config` 时以指定路径为准。

## Windows 桌面助手构建

0.6.0 使用 `prototype/ws_remote/windows/TeamWorkers.Desktop.csproj` 和 .NET 10 SDK。请在 Windows x64 构建机安装 SDK、Anaconda 和下文的 Python 打包依赖。执行 `python packaging/build_win.py` 会先运行离线协议和授权规则测试，再把自包含的桌面助手装入设备单文件程序。用户侧无需单独安装 .NET。更新包含的运行时需要用已更新的 SDK 重新发布。

使用 `team-workers-device-win.exe --desktop-version` 可检查内置助手的 .NET 运行时。此命令不会读取设备配置、连接 Hub 或打开共享面板。`--version` 仍显示整个设备端的版本。

## Windows 后台与桌面助手

已有 Session 0 后台时，用同一账号登录普通桌面，在设备程序目录运行 `.\windows-setup.ps1 -DesktopAssistant` 可添加开始菜单快捷方式和当前用户的登录待命面板。追加 `-ManualOnly` 可取消面板自动启动。待命面板独立于原有后台，直到本机点击选择窗口才发起连接。也可运行 `.\windows-launch.ps1 -Mode assistant` 或 `.\team-workers-device-win.exe --desktop-assistant`。本机配置页的默认端口是 18770。使用其他端口时给脚本传 `-WebPort`，给设备程序传 `--web-port`。详情见 [窗口验证](../skill/device-remote/WINDESK.md)。

## 设备间传输

0.7.0 设备构建环境额外安装仓库根目录的 `requirements-p2p.txt`。Hub 仍然只使用原依赖。先部署 Hub，再更新参与新传输的两端和 Skill。旧版客户端继续使用原有上传下载命令。NAS 镜像的管理策略和授权目录仍然适用。参见[传输说明](../docs/transfers.md)。

## 内置脚本环境

| 设备端 | 脚本运行时 | 随包工具 |
| --- | --- | --- |
| Windows x64、macOS Apple Silicon、Linux x86_64（glibc） | CPython 3.13.18 | pip、venv、标准库 |
| 同上 | Node.js 24.24.0 | npm、npx |

设备执行脚本，Hub 负责任务调度。各平台的设备包只包含本平台文件。首次连接或运行设备程序的 `--runtime-check` 时，程序校验压缩包并解压到当前用户数据目录的 `runtimes` 子目录，按清单摘要复用。自检无需配对，检查工具版本、常用标准库及新虚拟环境的 pip。不会改动系统 PATH。

首次配置页预选内置命令，保存前可以取消。升级沿用原白名单。已启用的 `python`、`python3`、`pip`、`pip3`、`node`、`npm`、`npx` 按名称使用随包环境。要固定使用已有项目解释器，可配置并调用其绝对路径。使用 `python -m venv` 隔离项目依赖。第三方库、Git、编译器和浏览器不随包提供，离线安装第三方包需另备 wheel 或 npm 缓存。运行时升级会更换目录，不要把项目文件存进该目录。

构建机使用 Python 3.11.4+（支持 tar 的 data 过滤器）。构建脚本按本机平台和架构读取 `runtimes.lock.json`，从 Python Build Standalone 和 Node.js 官方发布目录取对应文件，验证 SHA-256 后打包。默认缓存为 `packaging/dist/runtime-cache`，也可以通过 `TW_RUNTIME_CACHE` 指向预置缓存。升级运行时需更新锁文件并在三端复测。Windows 的自包含 .NET 10 仅供桌面助手使用。

## 版本和运行状态

本机配置页显示运行中的客户端版本。三端命令行均可用 `--version` 检查文件版本。Windows 文件属性和 macOS App 使用同一版本源 `prototype/ws_remote/tw_version.py`。管理台「设备」可查看最后心跳、版本和会话，点「诊断」查看资源及依赖。版本比较以 Hub 的运行版本为参考，升级前请核对下载中心目标平台的包，升级后以新心跳为准。

设备每 20 秒随心跳上报 CPU、内存、用户主目录所在磁盘空间及所有网卡合计收发速率。CPU 和网速需要两个采样点，缺少 `psutil` 或系统限制读取时相应数据不可用。依赖检查结合内置清单与 PATH 中的固定工具名，不执行工具、不上传路径，也不代表已获准执行。

## 首次配置（三端相同）

1. 运行程序，它会**自动用系统默认浏览器打开配置页** `http://127.0.0.1:18770/`（终端也会打印这个地址）；18770 被占用时自动试 18771…，浏览器会跟着打开实际端口
2. 配置页只绑本机回环，别人访问不到；若浏览器没弹出，手动打开终端里打印的地址即可
3. 填写：
   - **服务端地址**：`wss://hub.example.com/ws`
   - **设备 ID** 和 **私钥**：由服务端管理台创建设备时下发（只在创建时显示一次）
   - **显示名 / 平台**：随便填，平台会自动识别
   - **命令白名单**：点「全选」或按需勾选
   - **文件访问范围**：默认「不限目录」——文件工具可读写这台机器上的任意路径（适合工作区多、无法逐一列举的机器）；覆盖写入需明确授权，大文件请用新版 upload / download 分块校验和续传。若只想开放部分目录，选「仅指定目录」，再点「＋ 选择目录」逐层点选添加（不用手写路径）。
4. 点「保存并连接」，状态卡显示「在线」即成功

之后每次启动自动用保存的配置连服务端，断线自动重连。

> **登录自启和退出程序**
> - Windows 的「设备端登录自启」管理当前用户的 TeamWorkersDevice 登录项。后台会话另有「登录时打开助手待命面板」，只管理 TeamWorkersDesktop。两个开关都不会停用另行安装的服务或计划任务。
> - macOS：写入用户级 LaunchAgent，登录后后台启动且不弹浏览器（详见下方 macOS 段）；
> - Linux：暂无一键开关，开关会置灰，可自行加 systemd/cron。
>
> 点「退出程序」即可优雅关闭本机进程，不用去 Dock 或托盘里找图标。
> 登录自启时不弹浏览器。手动双击运行会打开本机配置页。

> **关于私钥**：出于安全，已保存的私钥不会在配置页回显。以后要改白名单、文件访问范围等，
> 直接改完保存即可——私钥留空表示保持不变；只有想更换私钥时才在私钥框填新值。
> 首次配置时私钥必填。

## 获取设备凭证（device_id + 私钥）

在服务端管理台 `https://hub.example.com/` 登录后 → 设备管理 → 创建设备 → 复制下发的 ID 和私钥（私钥只显示一次）。

## 排错

- 配置页打不开：确认程序在运行；端口 18770 被占用时程序会自动试 18771…
- 状态「认证失败」：device_id 或私钥不对，重新核对；私钥可能已被服务端重置
- 状态「离线」但配置对：设备是出站连接，不需要公网 IP/开端口，但要能对该域名 8443 做 TLS 握手。部分企业网络会拦截这类 TLS 握手（ConnectionReset），换网络或用手机热点可验证。这是网络环境问题，不是程序问题。
- Windows 双击后窗口一闪而过：在 cmd 里 `team-workers-device-win.exe` 运行看报错
- Windows 配置页保存时报 `CSRF check failed`：这是**旧版 exe** 的问题——它内置的页面漏了 `X-Local-Config` 头。
  当前 `dist/team-workers-device-win.exe` **已重新打包并实测修复**（带头 POST 200、无头 403），换上新 exe 即可正常网页保存。
  若一时无法替换，也可用 `windows-setup.ps1` 直接写配置绕过。

## macOS 安装（启动台 + 登录自启）

已安装应用到 `/Applications/team-workers-device.app`，启动台显示「team-workers 设备端」。
app 的 Dock 图标正常显示；如 Dock 被系统设为自动隐藏，把鼠标移到屏幕底部即可看到。
配置保存在 `~/Library/Application Support/team-workers/device.json`（权限 600）。

在本机配置页切换「设备端登录自启」。设置只修改当前用户的 `~/Library/LaunchAgents/com.teamworkers.device.plist`，下次登录生效。切换时保留当前连接，不会再启动一个客户端。点「退出程序」可结束当前进程。

旧版启动项可能指向已移动的程序，或设置了常驻重启。将应用移至最终位置，运行该应用后关闭再开启自启即可更新路径。若 macOS 已在系统设置中禁止该应用在后台运行，还需检查「登录项与扩展」。

## Windows CSRF 报错的解决方式

**首选：换成修复版 exe**。`dist/team-workers-device-win.exe` 已于 2026-11-20 重打包并在 Windows 实测：
配置页带头 POST 返回 200、无头 POST 返回 403，网页保存不再报 CSRF。用新 exe 替换家里机器上旧的即可。

**备用：不改 exe 直接写配置**。把 `dist/windows-setup.ps1` 与 exe 放同一目录，
右键「使用 PowerShell 运行」，按提示填设备 ID 和私钥，脚本直接写 `device.json`，重启即上线。

可选的 `windows-launch.ps1` 用于从本机切换会话，具体用法见 [Windows 权限与交互桌面](../skill/device-remote/README.md#windows-权限与交互桌面)。

**自行重打**：在 Windows 上先 `python -m pip install pyinstaller -r ../requirements.txt -r ../requirements-p2p.txt`，
再 `python build_win.py`，产物覆盖 `dist/team-workers-device-win.exe`。

## skill 分发

在仓库根目录运行 `python3 packaging/build_skill.py --server https://hub.example.com`，将示例地址换成实际 Hub 的 HTTPS 地址。
生成的 `packaging/dist/device-remote.zip` 包含 Skill 文档、工作流与目录同步指南，以及 `scripts/` 中所需的 CLI 模块，不包含本地配置或令牌。
将压缩包解压到 `~/.workbuddy/skills/` 等目录。首次使用请配置 `REMOTE_TOKEN`，升级时保留已有的 `scripts/config.local.json`。

## 自己重新打包（可选）

在打包环境的 `packaging/` 目录先执行 `python3 -m pip install pyinstaller -r ../requirements.txt -r ../requirements-p2p.txt`。Windows 请使用运行打包脚本的同一 Anaconda 环境。

`build_device.sh` 是打包脚本，需在**对应平台本机**运行（PyInstaller 不能跨平台）：
- Mac：`bash build_device.sh macos`
- Linux 在系统 Python 对应的虚拟环境运行 `bash build_device.sh linux`。精简系统需要安装 binutils、venv 和对应版本的 Python 共享库。Ubuntu 24.04 使用 `apt-get install --no-install-recommends binutils python3-venv libpython3.12`。
- Windows：在 Windows 上运行 `packaging/build_win.py`（脚本已补齐，见上）

打包需要完整的 `../prototype/ws_remote/`（含 `ui/`、`tw_version.py`、`device_health.py`、`recipes.py` 等）以及 `../prototype/exec_server.py`。

## 验证发布包

`python3 packaging/build_hub.py` 按清单生成 `packaging/dist/team-workers-hub.zip`，只含服务端模块、管理台、依赖清单和 Windows 辅助脚本。设备端二进制与 Skill 分别构建，不会将本地数据、配置及旧版二进制带入 Hub 包。可以用 `--output` 指定独立的发行目录。

本机运行 `python3 packaging/smoke_release.py <设备程序路径> <Skill压缩包路径>` 可用临时 Hub 验证客户端版本、异步提交、脚本摘要、重复请求、输出和事件。脚本还会启动第二个临时客户端，分别强制直连和中转，校验文件内容及 Hub 转发字节。Windows 后台会话加上 `--session-zero`。详见[传输复测方法](../docs/transfers.md#复测)。
