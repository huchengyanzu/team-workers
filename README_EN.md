# team-workers · Remote device management

English · [简体中文](README.md) · [Deployment and migration](docs/rust.md) · [Building distributions](packaging/native/README.md) · [AI Skill](packaging/native/skill/SKILL.md)

Manage macOS, Windows, Linux and NAS devices through a self-hosted Hub. Each device opens an outbound WebSocket connection. Operators can use the web console, CLI or an AI assistant to run approved tasks, transfer files and review activity.

## Choose a starting point

| Goal | First step |
| --- | --- |
| Control a computer on your LAN | [Enable direct access](docs/lan.md) in local device settings, run `team-workers-client lan pair DEVICE_ID`, and confirm the code and permissions on the device. Paired clients can run approved commands and transfer files while the Hub is offline. |
| Connect a computer | Sign in to your Hub, create a device under Devices, then choose a package in the Download Center |
| Host a Hub | Try the local walkthrough below, then review the [Linux service and reverse proxy guide](docs/rust.md#linux-常驻服务) |
| Connect an AI assistant | Download the [device-remote Skill](packaging/native/skill/README.md) and configure your Hub URL and control token |
| Connect a NAS | Follow the [Docker Compose guide](packaging/native/nas/README.md). The container runs as a non-root user and mounts the chosen share read-only by default |
| Migrate an existing installation | Review [backup and rollback](docs/rust.md#替换已有-hub), then upgrade devices and controllers in batches |

## Three Rust programs

| Program | Runs on | Responsibilities |
| --- | --- | --- |
| `team-workers-hub` | Server | Embedded web console, HTTP API, device connections, SQLite, accounts, permissions and audit logs |
| `team-workers-device` | Each managed device | Pairing, command allowlist, background jobs, file access and transfers |
| `team-workers-client` | Operator or assistant machine | Device queries, commands, task receipts, uploads, downloads and device transfers |

Automatic device transfers try QUIC, then WebRTC and finally Hub relay. Use the task center to follow progress, pause, resume or cancel a transfer. See [transfer details](docs/transfers.md) and [Rust CLI examples](docs/rust.md#3-使用控制端).

### Download Center packages and source builds

**Device packages include Python and Node.js for offline use.** The Download Center supports universal macOS builds (Apple Silicon and Intel), Windows x64, glibc Linux (x86_64 and ARM64) and dual-architecture NAS images built with Docker. The Windows diagnostic tool, AI Skill and Hub are separate.

- Device packages include Python 3.13.18, pip, venv, Node.js 24.24.0, npm and npx. On first launch the device extracts the tools into the user's data directory. NAS images prepare them at build time. Only child processes receive environment changes. Supply third-party project dependencies separately.
- Review the command allowlist on the device. Upgrades retain existing permissions. Run the packaged device executable with `--runtime-check` to test the interpreters, package managers and a temporary virtual environment.
- A standard Cargo build produces standalone Rust programs. To bundle scripting tools, [prepare the runtime archives](packaging/native/README.md) and set `TW_RUNTIME_DIR` before compiling.
- Verify each download against its matching `.sha256` file. The macOS packages use ad hoc signing and have no Apple notarization. Windows executables are unsigned.

## Local walkthrough

Use Bash or zsh on macOS or Linux with stable Rust, Cargo and a C build toolchain. See [build prerequisites](docs/rust.md#从源码构建). Start each terminal at the repository root.

### 1. Build and start the Hub

```sh
cargo build --release --workspace --locked
umask 077
mkdir -p "$HOME/.team-workers-rust-trial"
export ADMIN_EMAIL=admin@example.test
printf 'Use 12+ characters with upper and lower case, a digit and a symbol. Press Enter\n'
read -rs ADMIN_PASSWORD
export ADMIN_PASSWORD
./target/release/team-workers-hub --db "$HOME/.team-workers-rust-trial/hub.db"
```

Open the [local login page](http://127.0.0.1:8766/login.html) using the email and password above. Create a test device and save its ID and one-time pairing key. A new Hub lists downloads once you [populate the download directory](packaging/native/README.md#发布和验证).

### 2. Pair a local test device

```sh
umask 077
mkdir -p "$HOME/.team-workers-rust-trial/files"
./target/release/team-workers-device --config "$HOME/.team-workers-rust-trial/device.json"
```

In the local setup page, enter `ws://127.0.0.1:8765/ws`, the device ID and the pairing key. Allow only `echo` for this test. Restrict file access to the new `files` directory. Save the configuration and confirm the device is online.

### 3. Verify control from another terminal

Under Authorization and Assistance, issue a temporary token scoped to the test device with basic viewing and command execution permissions. Replace `dev-REPLACE` with the device ID from the listing.

```sh
export REMOTE_SERVER=http://127.0.0.1:8766
printf 'Enter the temporary control token and press Enter\n'
read -rs REMOTE_TOKEN
export REMOTE_TOKEN
./target/release/team-workers-client list
./target/release/team-workers-client exec dev-REPLACE -- echo hello
unset REMOTE_TOKEN
```

The receipt should include `hello`. Revoke the token, stop the two test processes with Ctrl+C and unset `ADMIN_PASSWORD`. For an automated check, run `packaging/smoke_native.sh target/release` after building. It tests a command and a file transfer between two temporary devices.

## Deployment and permissions

- The standalone Hub listens on loopback HTTP port `8766` and WebSocket port `8765`. The [systemd unit](deploy/team-workers-rust.service) uses `18766` and `18765`. Terminate HTTPS and WSS at the reverse proxy and route `/ws` to the WebSocket listener. Supply configuration through the process environment. A manually started Hub does not load `.env` automatically.
- Use a control token on the operator machine and the pairing key on the device. The device stores the key in `device.json`. Keep local configuration, databases and backups out of Git and public downloads. See [temporary tokens](docs/temp-tokens.md) and [cross-account assistance](docs/assist.md).
- **An empty command allowlist denies all commands. An empty file root list permits paths accessible to the current OS user.** Set `allowed_roots` explicitly. File restrictions apply to file tools. Allowing a shell, interpreter or package manager permits code execution as the device user.
- Let running tasks finish before upgrading. Back up binaries, configuration, the database and downloads. Run one Hub per database and one connection per device ID. Verify connectivity, engine and allowed commands after migration.

## Development and compatibility

The Rust workspace lives under [native](native). The programs share protocol and file handling code. [Integration tests](native/tests) cover mixed deployments, permissions and transfers. See [benchmarks](docs/rust.md#验证与性能) for the test environment, raw data and reproduction steps.

Protocol 0.9 supports gradual migration. The [Python Hub and device](prototype/ws_remote), [Python Skill](skill/device-remote/README.md) and [deployment notes](deploy/README.md) remain available. The Rust Windows device uses the current session. It omits legacy WinDesk, automatic elevation and Windows sign-in settings. The Rust Skill currently omits legacy directory sync and script plugins.

<details>
<summary>Python release history, 0.3.0 through 0.9.0</summary>

[File transfers](docs/transfers.md) in 0.9.0 use Apple Network.framework on macOS 15+ and Rust Quinn on Windows and Linux. The same `transfer company:D:/project/ home:D:/project/` command tries QUIC first when both devices support it, then WebRTC and finally the Hub relay in automatic mode.

In 0.8.0, [device transfers](docs/transfers.md) reuse direct connections, batch small files and send changed blocks on overwrite. The task center shows payload size, locally reused bytes and connection quality.

With 0.7.1, set `TW_STUN_URL=stun:stun.example.com:3478` on the Hub using your own STUN hostname. The Hub supplies it to both devices for direct transfers. Expand a transfer in the task center to inspect mappings, handshake time and relay fallback reasons.

Version 0.7.0 adds device-to-device file jobs. Run `transfer company:D:/project/ home:D:/project/` after installing the CLI. Both paths refer to registered devices. The CLI returns a job ID and can exit immediately. The devices try a direct connection and fall back to an encrypted Hub relay. Open the task center to track progress, pause, resume or cancel. Both devices and the Hub need the new protocol. Existing upload and download commands remain available.

Version 0.6.0 bundles a self-contained .NET 10 desktop helper for Windows x64. Run `context` to inspect available interpreters. Both `exec` and `start` accept `--script` for script files on the device, `--shell` to select an interpreter, and `--argv-json` for literal argument arrays. See the [CLI guide](skill/device-remote/README.md#跨平台脚本).

Version 0.5.1 adds a visible Windows standby panel at sign-in and desktop lock status. Use `windows-setup.ps1 -DesktopAssistant` locally to enable the panel, or add `-ManualOnly` to disable automatic launch. Registered offscreen rendering tests can run unattended through `work visual`. Sharing a real application window still requires local consent.

Version 0.5.0 lets an existing Windows Session 0 client and an attended desktop assistant share one device ID. Sign in with the same Windows account, run `team-workers-device-win.exe --desktop-assistant` from the same installation without elevation and select a test window. Use `--web-port` if the local page uses a port other than 18770. Closing the assistant leaves background jobs running.

Version 0.4.0 bundles [WinDesk](skill/device-remote/WINDESK.md) in the Windows x64 client. A local user can share one foreground application for up to five minutes and optionally allow clicks on named buttons. Commands remain the default.

Version 0.3.0 adds a workflow dashboard at `/work.html`, scheduled health checks, device-local build and test recipes, resumable directory sync and a Windows Quick Assist launcher. See the Chinese guides for [workflows](skill/device-remote/WORK.md), [directory sync](skill/device-remote/SYNC.md) and [Windows assistance](docs/windows-assist.md).

</details>

## License

[PolyForm Noncommercial License 1.0.0](LICENSE). Contact the author for commercial licensing.
