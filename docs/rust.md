# team-workers Rust 原生版

适用于 0.9 协议。三个程序可以独立部署，运行它们无需安装 Python、Node.js 或独立 QUIC 助手。已有 Python Hub、设备程序和 Agent Skill 可以分批切换。

| 程序 | 放在哪里 | 负责什么 |
|---|---|---|
| `team-workers-hub` | 服务端 | HTTP API、WebSocket、内嵌管理台、SQLite、账号、授权、审计、工作流和传输队列 |
| `team-workers-device` | 受控设备 | 本机配置、心跳、重连、白名单执行、后台任务、文件读写、直连和中转 |
| `team-workers-client` | 控制端 | 设备列表和创建、执行与查询、目录列表、文件上传下载、设备间传输 |

Windows 文件名加 `.exe`。压缩包用户在解压目录运行下文的 `./team-workers-…`。从源码编译的用户先进入 `target/release`。所有程序都有 `--help` 和 `--version`。

## 从源码构建

在仓库根目录使用稳定版 Rust、Cargo 和本机 C 编译工具链。工作区声明 Rust 1.89 起，当前锁文件实测使用 Rust 1.94.1。首次构建需要下载依赖。SQLite 随程序编译，系统需提供可信证书库。各平台设备端与控制端使用 rustls 的 AWS-LC 实现连接 WSS 和 HTTPS，编译时请准备 Xcode 命令行工具和 CMake。设备间 QUIC 传输继续使用 Quinn 的 ring 实现。

```sh
cargo build --workspace --release --locked
cd target/release
./team-workers-hub --version
./team-workers-device --version
./team-workers-client --version
```

若 macOS 上 `cargo` 不在 PATH，而 rustup 已安装，可在当前终端使用 `export PATH="$HOME/.cargo/bin:$PATH"`。Apple Silicon 上也可以直接把 `$HOME/.rustup/toolchains/stable-aarch64-apple-darwin/bin` 加入 PATH。

## 本机试用

建议先用新目录和测试设备，避免碰到已有服务的数据。下文的终端都在程序所在目录，示例适用于 macOS 和 Linux。

### 1. 启动 Hub

准备一个专用管理员邮箱和高强度密码。示例用 Bash 或 zsh 的隐藏输入读取密码，口令不会进入命令历史。新数据库也可只设置高熵 `CONTROL_TOKEN` 用于无浏览器的 API 测试。仅用令牌初始化时不会输出管理员密码。

```sh
umask 077
mkdir -p "$HOME/.team-workers-rust-trial"
export ADMIN_EMAIL=admin@example.test
printf '首次设置管理员密码（建议至少 12 位，含大小写字母、数字和符号）\n'
read -rs ADMIN_PASSWORD
export ADMIN_PASSWORD
./team-workers-hub --db "$HOME/.team-workers-rust-trial/hub.db"
```

用浏览器打开 [登录页](http://127.0.0.1:8766/login.html)。登录后在「设备管理」创建测试设备，保管好仅显示一次的设备 ID 和私钥。在「授权与协助」的「临时 Token」中选择该设备，按需授予基础查看、执行命令、文件传输权限。令牌用于控制端，设备私钥仅用于设备端。用完可在管理台撤销令牌。

Hub 默认只监听 `127.0.0.1`，HTTP 为 `8766`，设备 WebSocket 为 `8765`。数据库已存在时不会用启动环境中的密码和令牌覆盖用户凭证。`ADMIN_EMAIL` 会更新首个管理员的登录邮箱，接管旧库时先核对它。Hub 读取进程环境变量，独立运行时不会自动加载 `.env`。

### 2. 配对设备

在另一个终端运行下列命令，使用独立的配置文件，避免替换已配对设备。

```sh
mkdir -p "$HOME/.team-workers-rust-trial/files"
./team-workers-device --config "$HOME/.team-workers-rust-trial/device.json"
```

在弹出的本机页面填 `ws://127.0.0.1:8765/ws`、测试设备 ID 和私钥。在命令白名单里添加 `echo`、`pwd` 和 `sleep`，文件范围选「仅指定目录」并选中刚建的 `files` 目录，保存后查看上线状态。首次手工配置时可使用下列格式，将示例值换成自己的配对信息和已存在的目录。

```json
{
  "server_url": "ws://127.0.0.1:8765/ws",
  "device_id": "dev-REPLACE",
  "key": "REPLACE",
  "allowlist": ["echo", "pwd", "sleep"],
  "allowed_roots": ["~/.team-workers-rust-trial/files"]
}
```

- Unix 配置目录需归当前用户所有，权限 `0700`，配置文件权限 `0600`。Windows 会核对所有者与 ACL。配置含设备私钥，切勿上传或放进同步目录。
- `allowlist: []` 拒绝全部命令。省略时读取 `EXEC_ALLOWLIST` 或平台默认集合。程序会在配置生效时解析受信任的可执行文件，直接传递参数。文件目录限制只约束文件工具，允许解释器或 shell 等价于授予其当前系统用户的执行能力。
- 为兼容旧配置，`allowed_roots: []` 或缺省值允许访问当前用户有权限的本机路径。正式使用请显式设置有限的根目录。拒绝路径穿越、链接和特殊文件。Windows 网络共享需显式配置。
- 本机配置页默认使用 `127.0.0.1:18770` 到 `18779` 中可用的首个端口。`--no-browser` 只关闭自动打开，`--no-web` 关闭配置服务，后者要求已有有效配置。macOS 配置 API 使用系统 `lsof` 校验访问者，Linux 使用 `/proc`。
- macOS 已安装 `com.teamworkers.device` 用户登录项的设备可以在本机配置页开关「设备端登录自启」。开关只管理指向当前程序和配置的登录项，下次登录时生效，当前连接保持不变。没有安装该登录项时请使用系统的「登录项与扩展」。
- 变更已配对的服务端地址会清空旧设备密钥。请核对地址后再次输入对应设备的新私钥并保存，防止旧凭证被转发。
- 默认配置为 macOS 的 `~/Library/Application Support/team-workers/device.json`、Linux 的 `~/.local/share/team-workers/device.json`、Windows 的 `%USERPROFILE%\AppData\Local\team-workers\device.json`。无需把原设备和 Rust 设备同时启动。相同 ID 的新连接会替换旧连接。

### 3. 使用控制端

同一局域网可使用 [QUIC 直连和离线配对](lan.md)。纯局域网模式无需下方 Hub 令牌。直连回执通过本机审计查证，`task` 查询只适用于 Hub 任务。

在第三个终端设置 Hub 地址和刚签发的令牌。命令行也支持 `--config /绝对路径/config.local.json`，复用现有 Agent Skill 的 `server`、`token` 和可选的 `transfer_aliases`。地址或令牌的命令行参数优先于环境变量，环境变量优先于配置文件。切换服务地址时需单独提供新令牌。远程连接使用 HTTPS 和 WSS。

```sh
export REMOTE_SERVER=http://127.0.0.1:8766
printf '请输入控制令牌\n'
read -rs REMOTE_TOKEN
export REMOTE_TOKEN
./team-workers-client list
./team-workers-client --json list
```

将 `dev-REPLACE` 换成列表中的 ID。命令按参数执行，`--` 后的参数按原样传给批准的程序。普通命令用 `task_id` 续查，后台作业用 `result.job_id` 查询或取消。

```sh
D=dev-REPLACE
./team-workers-client exec "$D" -- echo hello
./team-workers-client file-list "$D" .
./team-workers-client start --timeout 30 "$D" -- sleep 10
./team-workers-client job "$D" job-REPLACE
./team-workers-client cancel "$D" job-REPLACE
./team-workers-client task task-REPLACE
```

文件上传、下载的参数顺序都与 `remote.py` 一致。先写设备端路径，再写本地路径。默认保留断点，可用 `--restart` 从头开始，`--compress` 尝试压缩，`--overwrite` 显式允许覆盖。接收端先写临时文件，整文件大小和 SHA-256 校验通过才发布。

```sh
printf 'hello from team-workers\n' > sample.txt
./team-workers-client upload "$D" remote.txt sample.txt
./team-workers-client download "$D" remote.txt received.txt
cmp sample.txt received.txt
```

设备间传输支持一个源和最多 32 个目标，控制端只需提交任务。路径用第一个冒号与设备分隔，可以写成 `"office:D:/项目 1/"`。`--key` 是本账号的幂等键，重试同一次请求须沿用相同参数。`wait` 等待超时会退出，Hub 任务继续运行。

```sh
./team-workers-client transfer --key trial-01 --route auto "$D:remote.txt" "dev-OTHER:copy.txt"
./team-workers-client transfer list
./team-workers-client transfer status tx-REPLACE
./team-workers-client transfer wait tx-REPLACE --timeout 60
```

另有 `pause`、`resume`、`cancel`、`retry`。`auto` 尝试 QUIC、WebRTC 和中转，`direct` 只允许直连，`relay` 强制中转。同一设备内部使用本地传输。直连验证本次连接的身份，中转数据由两台设备协商临时密钥加密。Hub 仍可见设备 ID、路径和任务状态。对端已存在文件时，`--overwrite` 可复用相同的 64 KiB 块。设备或网络需要 STUN 时可设置 `TW_STUN_URL`，例如 `stun:stun.example.com:3478`，空值关闭。设备端 `TW_QUIC=off` 可停用 QUIC。

## 替换已有 Hub

1. 建议先用测试账号验证 API、工作流和传输。等待执行中的命令结束，核对等待中的工作流和传输。停止旧 Hub 后再备份数据库、服务配置和下载目录。生产库的拷贝也含有效密钥和待下发任务，勿让测试副本与真实设备互通。
2. 使用 SQLite 自带的 `.backup` 生成一致的备份。以下命令在服务端数据目录运行，确保 `hub.db` 确实是旧库。单独拷贝一个正在使用 WAL 的数据库文件可能漏掉未合并的事务。
3. 保持原路径、反代端口和登录邮箱。只启动一个 Hub。Rust 使用旁边的 `.hub.lock` 文件排除另一 Rust 实例，旧 Python Hub 不使用该锁。文件在正常退出后仍可存在，不要手工删除正在使用的锁。
4. 新 Hub 会补齐表、列和索引。尚未提交的会话、验证码图片与审批预览需要重新获取。已下发但结果不明的命令会保留失败或未知状态，需要人工核查，避免重复执行。离线传输和工作流会从 SQLite 恢复并重新检查权限。
5. 保持原有设备连接方式，先替换一台测试设备，确认心跳、任务、权限、断点续传后再逐步扩展。恢复 Python 版前先停 Rust，核对挂起任务，保留切换后的最新数据库备份。已验证与 0.9 Python Hub 双向切换。恢复旧快照会丢失切换后的变更，也可能重新提交已完成的任务。

```sh
umask 077
snapshot="hub-before-rust-$(date +%Y%m%d-%H%M%S).db"
test -f hub.db && sqlite3 hub.db ".backup '$snapshot'" && sqlite3 "$snapshot" 'PRAGMA quick_check;'
```

### Linux 常驻服务

仓库 `deploy/team-workers-rust.service` 与 Linux 压缩包内的同名文件使用专用账号 `team-workers`。程序放在 `/opt/team-workers/team-workers-hub`，只读配置来自 `/opt/team-workers/.env`，数据库为 `/opt/team-workers/data/hub.db`。创建服务账号后，确保它能遍历程序目录、读取下载目录并读写数据目录及其中原有的数据库和 WAL 文件。配置文件由 systemd 读取，可归 root 所有并设为 `0600`。

```sh
# 确认已停旧服务、备份数据并准备好账号和 .env，再从 Linux 解压目录安装
sudo install -d /opt/team-workers /opt/team-workers/ui/downloads
sudo install -d -o team-workers -g team-workers -m 0700 /opt/team-workers/data
sudo install -m 0755 team-workers-hub /opt/team-workers/team-workers-hub
sudo install -m 0644 team-workers-rust.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now team-workers-rust.service
curl -fsS http://127.0.0.1:18766/login.html -o /dev/null
```

保留原 Caddy 或 Nginx 入口。管理台和 API 反代至 `127.0.0.1:18766`，设备 `/ws` 反代至 `127.0.0.1:18765`，开启 WebSocket 升级和 TLS。外部使用 `https://域名` 与 `wss://域名/ws`。`--cookie-secure` 用于 HTTPS。可信代理默认仅回环地址，反代应覆盖 `X-Real-IP`。`/api/transfer` 需允许至少 768 KiB 请求体，等待上游至少 90 秒。验证码邮件需要 `RESEND_API_KEY`、`TEAM_WORKERS_EMAIL_FROM` 和 `TEAM_WORKERS_EMAIL_REPLY_TO`。未配置邮件服务也能使用预设管理员和已配对设备。

## 发布包和下载中心

从仓库根目录执行打包脚本。脚本需要 Bash 和 tar，Windows 目标还需要 zip。交叉编译需要另行准备 Rust 目标库、C 编译器和链接器。macOS 通用包需本机同时有 `aarch64-apple-darwin` 和 `x86_64-apple-darwin` 标准库，以及 Xcode 命令行工具。Windows 本机可在 Developer PowerShell 直接用 Cargo 构建 `.exe`。

```sh
packaging/build_native.sh
packaging/build_native.sh --universal-macos
packaging/build_native.sh --target x86_64-unknown-linux-gnu
packaging/build_native.sh --target aarch64-unknown-linux-gnu
packaging/build_native.sh --target x86_64-pc-windows-gnu
```

选择与构建环境匹配的命令。`--no-build` 只打包已编译好的文件，使用前应先确认代码与发布产物一致。包位于 `target/packages/`，设置 `CARGO_TARGET_DIR` 时随之改变。每个包旁有 `.sha256` 文件，压缩包内有 `SHA256SUMS`。macOS 包仅做本地签名，没有开发者证书和公证。Windows 包未签名。通过可信渠道独立核对发布者和校验值。

```sh
# 在压缩包所在目录运行，示例为 macOS 通用包
shasum -a 256 -c team-workers-rust-macos-universal.tar.gz.sha256
tar -xzf team-workers-rust-macos-universal.tar.gz
cd team-workers-rust-macos-universal
shasum -a 256 -c SHA256SUMS
./smoke_native.sh .
```

Linux 可使用 `sha256sum -c`。Mac 和 Linux 发行包内的 `smoke_native.sh` 会启动一个回环 Hub 和两台临时设备，验证命令、上传、中转及下载，退出时清理测试数据。它不连接现有服务，也不读取现有设备配置。

按需把审核过的压缩包及其校验文件复制到 Hub 的 `--downloads` 目录。管理台登录时仅显示找到的 Rust 发行包。默认目录为启动位置下的 `prototype/ws_remote/ui/downloads`，systemd 示例使用 `/opt/team-workers/ui/downloads`。下载地址是公开的，仅放发行文件。旧设备端和 Skill 下载地址映射到新 Rust 文件，旧 PowerShell 脚本不再提供。Rust 下载中心的独立构建和验证方法见[打包说明](../packaging/native/README.md)。

## 验证与性能

仓库内的开发验证可分两层执行。第一组无需 Python，第二组使用原 Python 程序作为兼容性参考，请使用已安装 `requirements.txt` 和 `requirements-p2p.txt` 的虚拟环境。协议测试会创建临时用户、数据库和文件，在回环端口和本机设备进程间运行。

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --workspace --release --locked
packaging/smoke_native.sh target/release
```

```sh
cargo build --release --locked --manifest-path native/quic-rust/Cargo.toml
TW_PROFILE=release python -m unittest discover -s native/tests -v
TW_PROFILE=release python benchmarks/rust_core.py --rounds 5 --calls 80 --mib 8
TW_PROFILE=release python benchmarks/rust_peers.py --rounds 5 --mib 32
```

本轮在 macOS 上通过 21 项 Rust 单元测试与 37 项跨进程集成测试。使用[带内置环境的设备构建](../packaging/native/README.md)时，在上述 unittest 命令前加上 `TW_TEST_BUNDLED=1` 可启用离线工具及命令授权测试。覆盖原有 Skill、Python 和 Rust 混用、不中断设备进程更换 Hub、离线队列恢复、临时授权撤销、命令并发、文件校验和直连回退。HTTPS 与 WSS 验证使用本机临时 CA 和 TLS 代理，不修改系统信任库。Linux x86_64 和 ARM64 各运行 13 项容器内测试。Windows x64 交叉编译后在 Windows 上通过了 `--runtime-check`。Apple Silicon 和 Intel（通过 Rosetta）、Linux x86_64 和 ARM64 以及两种架构的 NAS 镜像均通过内置工具自检。

### 本机结果

测试主机为 Apple Silicon macOS，Python 3.13.12，Rust 1.94.1 release。两套实现交替运行五轮，使用同一个 Python 请求生成器，表中取各轮结果的中位数。控制链路每轮预热后，每一类串行操作执行 80 次，统计每轮平均耗时；并发测试用 8 个线程请求 160 次设备列表。每个请求使用新的 HTTP 连接，命令耗时包括真实启动 `echo` 子进程。内存取每轮结束时 Hub 与一台设备的 RSS 之和，未扣除共享页。

| 控制端经 Hub 操作一台设备 | Python | Rust |
|---|---:|---:|
| 查询设备列表 | 1.20 ms | 0.37 ms |
| 列目录 | 5.08 ms | 0.94 ms |
| 执行 echo | 17.67 ms | 3.04 ms |
| 8 并发查询设备列表 | 1,284 次/秒 | 5,736 次/秒 |
| 上传 8 MiB | 16.85 MiB/s | 87.70 MiB/s |
| 下载 8 MiB | 17.37 MiB/s | 105.98 MiB/s |
| 两进程合计 RSS | 166.31 MiB | 45.73 MiB |

设备间测试使用 32 MiB 固定随机文件，Python 设备搭配原有独立 Rust Quinn 助手，Rust 设备使用进程内 Quinn。每 10 ms 查询一次任务状态，计时包含提交、握手或连接复用、传输、落盘和 Hub 完成回执。测试检查传输模式和数据量，并在计时后逐字节比对文件。增量测试仅改动第一个字节，两套程序都只发送一个 64 KiB 的数据块。

| 两台设备经同一 Hub | Python | Rust |
|---|---:|---:|
| 首次 QUIC 直连 | 44.18 MiB/s | 84.03 MiB/s |
| 复用 QUIC 连接 | 47.02 MiB/s | 98.83 MiB/s |
| 复用连接增量同步 | 128.29 ms | 91.65 ms |
| 强制 Hub 中转 | 28.60 MiB/s | 309.91 MiB/s |

各轮数据保存在仓库 `benchmarks/results/rust-core-macos.json` 和 `benchmarks/results/rust-peers-macos.json`。本机数据主要衡量运行时、协议处理和本机文件系统的开销。真实跨网性能还受带宽、丢包、NAT、磁盘和负载影响。测试关闭公网 STUN，没有连接生产设备或使用真实邮件服务。

## 当前边界

- 设备使用当前系统用户和会话。Windows 设备端通过本机网页配置，双击在当前会话启动。独立诊断程序显示会话、屏幕和依赖情况，协助由用户在系统快速助手里确认。旧版 WinDesk 独立桌面、自动提权、Windows 登录自启设置没有打包。下载中心的设备包包含 Python 3.13.18（pip、venv）和 Node.js 24.24.0（npm、npx），可离线执行已授权的脚本。普通 Cargo 构建默认不捆绑，详见[构建说明](../packaging/native/README.md)。
- [Rust Skill](../packaging/native/skill/SKILL.md) 支持设备、任务、文件、传输、工作流、概览、日志、计划预览和查询。审批操作仍需人工核对。已有 Python Skill 可继续连接 Hub。原来的目录同步、脚本插件与 Windows 专用控制命令没有移入本次 Skill。独立的 `prototype/exec_server.py` 原型未替换。
- 本地作业记录只在设备进程内保留。设备进程退出前先处理活跃作业。Windows 版本通过交叉编译、程序启动与 HTTPS 测试。登录会话、ACL、进程取消及界面交互需在目标 Windows 环境验证。
- 发行文件沿用仓库 `LICENSE` 的 PolyForm Noncommercial License 1.0.0。
