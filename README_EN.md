# team-workers · Remote Device Control Platform

English · [简体中文](README.md)

[File transfers](docs/transfers.md) in 0.9.0 use Apple Network.framework on macOS 15+ and Rust Quinn on Windows and Linux. The same `transfer company:D:/project/ home:D:/project/` command tries QUIC first when both devices support it, then WebRTC and finally the Hub relay in automatic mode.

In 0.8.0, [device transfers](docs/transfers.md) reuse direct connections, batch small files and send changed blocks on overwrite. The task center shows payload size, locally reused bytes and connection quality.

With 0.7.1, set `TW_STUN_URL=stun:stun.example.com:3478` on the Hub using your own STUN hostname. The Hub supplies it to both devices for direct transfers. Expand a transfer in the task center to inspect mappings, handshake time and relay fallback reasons.

Version 0.7.0 adds device-to-device file jobs. Run `transfer company:D:/project/ home:D:/project/` after installing the CLI. Both paths refer to registered devices. The CLI returns a job ID and can exit immediately. The devices try a direct connection and fall back to an encrypted Hub relay. Open the task center to track progress, pause, resume or cancel. Both devices and the Hub need the new protocol. Existing upload and download commands remain available.

Version 0.6.0 bundles a self-contained .NET 10 desktop helper for Windows x64. Run `context` to inspect available interpreters. Both `exec` and `start` accept `--script` for script files on the device, `--shell` to select an interpreter, and `--argv-json` for literal argument arrays. See the [CLI guide](skill/device-remote/README.md#跨平台脚本).

Version 0.5.1 adds a visible Windows standby panel at sign-in and desktop lock status. Use `windows-setup.ps1 -DesktopAssistant` locally to enable the panel, or add `-ManualOnly` to disable automatic launch. Registered offscreen rendering tests can run unattended through `work visual`. Sharing a real application window still requires local consent.

Version 0.5.0 lets an existing Windows Session 0 client and an attended desktop assistant share one device ID. Sign in with the same Windows account, run `team-workers-device-win.exe --desktop-assistant` from the same installation without elevation and select a test window. Use `--web-port` if the local page uses a port other than 18770. Closing the assistant leaves background jobs running.

Version 0.4.0 bundles [WinDesk](skill/device-remote/WINDESK.md) in the Windows x64 client. A local user can share one foreground application for up to five minutes and optionally allow clicks on named buttons. Commands remain the default.

Version 0.3.0 adds a workflow dashboard at `/work.html`, scheduled health checks, device-local build and test recipes, resumable directory sync and a Windows Quick Assist launcher. See the Chinese guides for [workflows](skill/device-remote/WORK.md), [directory sync](skill/device-remote/SYNC.md) and [Windows assistance](docs/windows-assist.md).

A remote control platform built on persistent WebSocket connections. It lets AI agents
run commands, read/write files and manage devices on controlled machines. The repository
includes the server, web admin console, device clients for three platforms, an agent skill
and deployment scripts.

## Layout

| Directory | Contents |
|---|---|
| `prototype/ws_remote/` | Server (Hub + HTTP API + web admin console) and device client source |
| `skill/device-remote/` | Agent skill: CLI script `remote.py` plus SKILL.md / README.md |
| `deploy/` | Server deployment guide and a systemd unit example |
| `packaging/` | Build scripts and configuration (release binaries are not committed; they are served by the admin download center) |

## Quick start

### 1. Start the server
See `deploy/README.md`. The server binds only to loopback HTTP ports; terminate public
HTTPS at a reverse proxy such as Caddy or Nginx. Sign in at `/login.html` in your browser,
which then takes you to the admin console at `/admin.html`.

### 2. Configure the agent skill
```bash
cp skill/device-remote/scripts/config.local.json.example skill/device-remote/scripts/config.local.json
# edit server / token
python3 skill/device-remote/scripts/remote.py list
```
See `skill/device-remote/SKILL.md` for details.

For resumable transfers, background jobs, Windows sessions and batch approvals, see [CLI guide](skill/device-remote/README.md).

### 3. Device clients
In the admin console, open "Downloads" and grab the binary for your operating system,
then enter the server address (`wss://<your-domain>/ws`), device ID and device key to come online.

## Security model

- **Control token**: one per user; you can only control devices under your own account. Other users' devices return 404.
- **Temporary control tokens**: limited to chosen devices, hours and permissions. Expiry or revocation also stops their queued work. See [temporary tokens](docs/temp-tokens.md) (Chinese).
- **Temporary assistance**: a device owner can lend a device to another account for a limited time. The device stays in the owner's account and both sides see the log. See [assistance](docs/assist.md) (Chinese).
- **Device key**: shown only once at creation or reset; never written to disk or logs. It is a different credential from the control token.
- **Command grading**: green (read-only) runs directly; yellow (write/overwrite) requires prior notice; red (delete / system paths / irreversible) requires explicit second confirmation.
- **No silent offline**: an offline device is always reported as offline, never faked with a result.

## Configuration and credentials

All tokens, passwords and mail delivery credentials are supplied through `.env` or
`config.local.json` and are **never committed**. See `.env.example`. The admin password is
passed in via the `ADMIN_PASSWORD` environment variable (`server.py` reads it as the default
for `--admin-pass`); email verification codes are sent via Resend using `RESEND_API_KEY`,
so an SMTP account password / email app password is no longer used.

## License

Licensed under the [PolyForm Noncommercial License 1.0.0](LICENSE): free use, modification
and redistribution for **noncommercial purposes** such as personal research, experimentation
and study. Commercial use is prohibited. Contact the author for commercial licensing.
