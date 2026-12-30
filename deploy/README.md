# team-workers 部署

## Rust Hub

[原生版部署与回退步骤](../docs/rust.md#替换已有-hub)使用 `deploy/team-workers-rust.service`。Hub 内置管理台，运行时使用单个 `team-workers-hub` 可执行文件。默认服务账号为 `team-workers`，需能读写数据库目录。切换前先停旧服务，备份 SQLite、配置和下载目录，同一数据库只启动一个 Hub。原有 HTTPS 和 WSS 反代端口保持不变。

## Python Hub

服务端是纯 Python 标准库 + `websockets` 的常驻进程，推荐部署在 Linux 主机上，
前面用 Caddy / Nginx 终止 TLS 并反代到本机回环端口。仓库提供 systemd 示例
`deploy/team-workers.service`，其余步骤与具体云厂商无关。

## 1. 准备

```bash
# 目录可自定义
sudo mkdir -p /opt/team-workers/data /opt/team-workers/ui/downloads /opt/team-workers/deploy
sudo cp -a prototype/ws_remote/. /opt/team-workers/
sudo cp packaging/windows-{setup,launch,assist}.ps1 /opt/team-workers/ui/downloads/
sudo cp deploy/team-workers.service /opt/team-workers/deploy/
sudo cp requirements.txt /opt/team-workers/
cd /opt/team-workers

python3 -m venv venv
venv/bin/pip install -r requirements.txt
```

## 2. 配置环境变量

```bash
# /opt/team-workers/.env（权限 600，勿提交）
ADMIN_EMAIL=admin@example.com
ADMIN_PASSWORD=<强口令，至少 12 位，含大小写/数字/符号>
CONTROL_TOKEN=<随机串，可用 python3 -c "import secrets;print(secrets.token_urlsafe(32))" 生成>
RESEND_API_KEY=<可选，邮箱验证码用>
TEAM_WORKERS_EMAIL_FROM='team-workers <no-reply@notify.example.com>'
TEAM_WORKERS_EMAIL_REPLY_TO=support@example.com
```

服务只监听回环：

- HTTP API / 管理台：`127.0.0.1:18766`
- WebSocket 设备长链：`127.0.0.1:18765`

## 3. 启动与自检

```bash
set -a; source .env; set +a
venv/bin/python server.py --db ./data/hub.db --host 127.0.0.1 --ws-port 18765 --http-port 18766 --cookie-secure

# 自检
curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:18766/login.html
```

长期运行建议交给 systemd：

```bash
sudo cp deploy/team-workers.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now team-workers.service
```

## 4. 反向代理与 TLS

把管理台与 API 反代到 `127.0.0.1:18766`，把设备 WebSocket 反代到
`127.0.0.1:18765`，并在代理层启用 TLS。设备端填写的地址必须以 `/ws` 结尾
（例如 `wss://<你的域名>/ws`）。

大文件接口 `/api/transfer` 需允许至少 768 KiB 请求体和 90 秒上游等待时间。批量审批状态保存在 Hub 进程内，请保持单进程部署。先升级 Hub，再更新各设备端和 Skill。保留原来的 `.env`、数据库及设备密钥。旧设备不支持分块传输和显式执行模式。

## 5. 回滚

- 停止并禁用服务：`sudo systemctl disable --now team-workers.service`
- 恢复反向代理配置并 reload
- 数据在 `/opt/team-workers/data/hub.db`，如需回滚版本，直接替换代码目录后重启

## 临时 Token 与下载更新

仅需更新 Hub（整个 `prototype/ws_remote/`）。数据库结构、设备端和 Skill 不变。升级后，只勾选了「基础控制」的旧临时 Token 变为只读，升级前提交的定时任务需人工检查，见[升级说明](../docs/temp-tokens.md#从早期版本升级)。

`/downloads/` 改为分块发送，不再把安装包整个读进内存。客户端连续 60 秒不接收数据时断开。

## 临时协助更新

仅需更新 Hub，设备端不变，Skill 建议一起更新以显示设备主人。首次启动会自动新增 `assist_requests`、`device_grants` 两张表，并给 `tasks` 表增加 `grant_id` 列，请先备份数据库。新文件包括 `assist.py` 和 `ui/assist.html`。

反向代理如果按路径放行，需要增加 `/assist.html` 和 `/api/assist`。`/assist.html` 不含账号数据，未登录也要能打开。

## 安全要点

- 服务端只绑定回环，公网入口统一走反代。
- `ADMIN_PASSWORD` 与控制 token 分离，均只放在 `.env`（600），不入库。
- 首次登录后建议在管理台立即修改管理员口令；怀疑泄露时轮换控制 token。
- 设备私钥只在创建/重置时显示一次，不落盘、不入日志。

## 0.3.0 工作流升级

先备份 SQLite 数据库，再同步完整 `prototype/ws_remote/`、`requirements.txt` 与三个 Windows 脚本。保留原有环境变量、数据库和下载文件。新模块包括 `tw_version.py`、`workflows.py`、`recipes.py`、`device_health.py` 及 `ui/work.html`。配置反向代理时同时放行登录后的 `/work.html` 和 `/api/work` 路由。每个 SQLite 数据库只运行一个 Hub 实例。

首次启动自动增加 workflow_runs 和 workflow_events 两张表。升级顺序为 Hub、目标设备、完整 Skill 包。先用测试账号执行 [双机巡检](../skill/device-remote/WORK.md)，确认版本、任务回执、事件和恢复，再安排正式任务。升级客户端前等待活动任务退出。回滚前取消未下发的计划，避免后续升级再次调度旧任务。
