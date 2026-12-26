# team-workers · 远程设备控制平台

[English](README_EN.md) · 简体中文

0.9.0 的[文件传输](docs/transfers.md)优先使用 QUIC。macOS 15 及以上使用 Apple Network.framework，Windows 和 Linux 使用 Rust Quinn。仍用 `transfer company:D:/项目/ home:D:/项目/`，自动模式下依次尝试 QUIC、WebRTC 和 Hub 中转。

0.8.0 的[设备间传输](docs/transfers.md)可复用直连、合并小文件，并在覆盖时只发送变化的块。任务中心显示数据载荷、复用量和链路质量。

0.7.1 支持由 Hub 统一下发[私服 STUN 配置](docs/transfers.md)，在任务中心查看公网映射、直连耗时和中转原因。

0.7.0 新增[设备间传输](docs/transfers.md)。用一行 `transfer company:D:/项目/ home:D:/项目/` 提交后台任务。两台设备优先直连，无法建联时自动切换到 Hub 中转。进度、暂停、恢复和取消都在任务中心。

0.6.0 的 Windows x64 程序内置自包含的 .NET 10 桌面助手。Windows x64、macOS Apple Silicon 和 Linux x86_64（glibc）的发行包均包含[离线脚本环境](packaging/README.md#内置脚本环境)，提供 Python、pip、venv、Node.js、npm 和 npx。三端 CLI 可查询已启用的解释器，按目标系统和脚本扩展名选择运行方式，同步和后台任务共用参数处理。参见[跨平台脚本](skill/device-remote/README.md#跨平台脚本)。

0.5.1 新增[登录待命和桌面状态](skill/device-remote/WINDESK.md)及[离屏图形回归](skill/device-remote/WORK.md#离屏图形回归)。已登记的应用测试可以在无人操作时比较渲染结果。查看真实桌面上的测试窗口仍需本机选择。

0.5.0 支持 [Windows 后台与桌面助手](docs/windows-0.5.0.md)共用一个设备 ID。已有 Session 0 后台的用户可在同账号普通桌面运行 `team-workers-device-win.exe --desktop-assistant`，按需共享一个测试窗口。关闭助手后，后台任务继续执行。

0.4.0 的 Windows x64 设备端内置 [WinDesk 窗口验证](skill/device-remote/WINDESK.md)。本机选择测试窗口后可按需截图，允许交互后可操作具名按钮。

0.3.0 新增[异步任务中心](skill/device-remote/WORK.md)、[增量目录同步](skill/device-remote/SYNC.md)和 [Windows 本机协助与诊断](docs/windows-assist.md)。登录后打开 `/work.html` 可查看队列和事件。

通过 WebSocket 长连接，让 AI Agent 在受控设备上执行命令、读写文件、管理设备。
包含服务端、管理台、三端设备程序、Agent Skill 与部署脚本。

## 目录结构

| 目录 | 内容 |
|---|---|
| `prototype/ws_remote/` | 服务端（Hub + HTTP API + Web 管理台）与设备端源码 |
| `skill/device-remote/` | Agent 技能：CLI 脚本 `remote.py`+ SKILL.md / README.md |
| `deploy/` | 服务端部署说明与 systemd 示例 |
| `packaging/` | 打包脚本与构建配置（发行二进制不入库，由管理台「下载中心」分发） |

## 快速开始

### 1. 启动服务端
见 `deploy/README.md`。服务端只绑定回环 HTTP 端口，公网 HTTPS 由 Caddy / Nginx 等反向代理终止；
浏览器从 `/login.html` 登录，登录后进入管理台 `/admin.html`。

### 2. 配置 Agent Skill
```bash
cp skill/device-remote/scripts/config.local.json.example skill/device-remote/scripts/config.local.json
# 编辑 server / token
python3 skill/device-remote/scripts/remote.py list
```
详细说明见 `skill/device-remote/SKILL.md`。

大文件断点续传、后台任务、Windows 会话和批量计划的用法见 [CLI guide](skill/device-remote/README.md)。

### 3. 设备端
在管理台「下载中心」按系统下载设备程序，填入服务端地址（`wss://<域名>/ws`）、设备 ID 与私钥即可上线。

## 安全模型

- **控制 token**：每个用户独立，只能控制自己名下设备，跨用户返回 404。
- **临时控制 Token**：限定设备、时长和权限，到期或撤销后停止下发新任务，见[临时控制 Token](docs/temp-tokens.md)。
- **临时协助**：设备留在主人自己的账号下，由主人限时授权给另一个账号使用，双方都有记录，见[临时协助](docs/assist.md)。
- **设备私钥**：仅创建/重置时显示一次，不落盘、不入日志；与控制 token 是两种不同凭证。
- **命令分级**：绿（只读）直接执行；黄（写入/覆盖）先告知；红（删除/系统目录/不可逆）必须二次确认。
- **离线零静默**：设备离线一律明确回报，不伪造结果。

## 配置与凭证

所有 token、密码与邮件发信凭证均通过 `.env` 或 `config.local.json` 提供，**不入库**。
模板见 `.env.example`。服务端管理员口令通过环境变量 `ADMIN_PASSWORD` 传入（`server.py` 的 `--admin-pass`
默认读取该变量）；邮箱验证码走 Resend，凭证为 `RESEND_API_KEY`，不再使用邮箱授权码 / SMTP 口令。

## 许可

采用 [PolyForm Noncommercial License 1.0.0](LICENSE)：允许个人研究、实验、学习等**非商业用途**下自由使用、修改与分发，
禁止商业使用。商用授权请联系作者。
