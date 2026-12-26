# device-remote（远程设备控制 skill）

一个通用的 Agent Skill，让 AI 助手通过远程控制服务端（hub）的 REST API 操作受控设备：
列设备、查状态、下发命令、查长任务、安全拉取文件、管理设备，还可通过 [WinDesk](WINDESK.md) 验证本机用户共享的 Windows 窗口。
兼容 Claude Code / Cursor / WorkBuddy。

> 本技能只面向控制端：不连真机、不部署服务端、不读取设备私钥文件、不打印 token 明文。

## 目录结构

```
device-remote/
├── SKILL.md            # 技能说明（AI 读取的触发/配置/安全/回执规则）
├── README.md           # 本文件（安装与使用）
├── WINDESK.md          # Windows 窗口验证
├── WORK.md             # 异步任务
├── TRANSFER.md        # 设备间异步传输
├── SYNC.md             # 目录同步
└── scripts/
    ├── remote.py       # 控制端 CLI
    ├── transfer        # macOS / Linux 单行入口
    ├── transfer.cmd    # Windows 单行入口
    ├── transfer_cli.py # 设备间传输
    ├── work.py         # 异步工作流
    ├── windesk_client.py  # Windows 窗口验证
    ├── folder_sync.py  # 目录同步
    └── folder_transport.py  # 构建时从 transfer.py 加入分发包
```

## 安装

把整个 `device-remote/` 目录拷贝到对应工具的 skills 目录（目录名即技能名 `device-remote`）：

**Claude Code（全局）**

```bash
cp -R device-remote ~/.claude/skills/
```

**Cursor**

Cursor 支持项目级与全局 skills；任选其一：

```bash
cp -R device-remote ~/.cursor/skills/          # 全局
# 或
cp -R device-remote <你的项目>/.cursor/skills/  # 项目级
```

**WorkBuddy**

```bash
cp -R device-remote ~/.workbuddy/skills/
```

安装后，AI 助手在识别到「遥控设备 / 查设备状态 / 下发命令 / 查长任务 / 管理设备」等意图时，
会自动加载 `SKILL.md` 并按其中的安全规则执行。

## 配置

```bash
export REMOTE_SERVER='https://hub.example.com'   # 示例地址，替换为你的服务端
export REMOTE_TOKEN='<运维提供的控制 token>'
```

- `REMOTE_SERVER`：服务端 REST 根地址。脚本自动拼接 `/api/...`。
- `REMOTE_TOKEN`：**每个用户有自己独立的控制 token**（对应请求头 `X-Control-Token`），
  由服务端管理台「用户管理」创建账号时下发（创建/重置时仅显示一次）。
  用谁的 token 就只能看到和控制谁的设备，跨用户的设备返回 404。
  管理员可在「用户管理」里查看或重置自己的控制 token。
  **不要用设备私钥代替控制 token。**
- **去哪里取 token**：登录管理台 `https://hub.example.com/admin.html` → 左侧「用户管理」（仅超管可见）→
  表格「控制 TOKEN」列找到自己账号，复制。普通用户看不到该页时，用下方自助注册或找超管要 token。
  token 在页面上可能截断显示，点「重置 Token」可重新生成并完整显示一次（旧值立即失效）。
- 临时 Token（`tw_` 开头）同样填在这里，只能控制授权设备。执行命令需要「基础查看」和「执行命令」两项权限。到期或撤销后，正在执行的任务跑完，未下发的停止。
- 别人临时授权给你的设备会一起出现在 `list` 里，用你自己的 token 操作，见[临时协助](https://github.com/huchengyanzu/team-workers/blob/main/docs/assist.md)。
- token 不写日志；可用 `--token` 临时传入。若 token 被重置，旧 token 立即失效。
- 免 token 的 exec 环境（如 myclaw）：可把 `{"server":"...","token":"..."}` 写入
  `scripts/config.local.json`，脚本自动读取（该文件已 gitignore，勿提交/勿回显）。
  自助注册成功后也会自动写入这个文件，之后所有命令免 token。

### 新用户自助注册（邮箱验证码）

没有账号时无需 token：

```bash
python3 scripts/remote.py register user@example.com
python3 scripts/remote.py register-confirm user@example.com 123456 'Str0ng!Pass2026'
```

验证码发到邮箱（5 分钟有效、最多试 5 次、一次性），注册成功后专属 token 自动写入
`config.local.json`。需服务端已配置 Resend 邮件（统一发信 `no-reply@notify.example.com`）。

本机测试可用 `--base` / `--token` 覆盖环境变量，无需改动全局配置。

## 运行环境与 TLS / OpenSSL（重要）

- **服务端地址由你的部署决定**：文档示例统一写作 `hub.example.com`；设备端填 `wss://<你的域名>/ws`。
- **控制端 `remote.py`**：常规操作使用 Python 3 标准库。只有 WinDesk 截图解密需要 `cryptography`。Windows 上如果 TLS 握手失败，换用 **Python 3.13+（OpenSSL 3.5.x）** 或 **Anaconda Python（Python 3.11.15 + OpenSSL 3.5.5）**。查看版本：`python -c "import ssl; print(ssl.OPENSSL_VERSION)"`。
- **设备端单文件程序**：官方下载包已内置 OpenSSL 3.5.5（Windows 随包带 `libssl-3-x64.dll` / `libcrypto-3-x64.dll`），**无需另装，也不要删除随包 DLL**。不要自行用系统 Python 重打包：系统 Python 3.13.12 + OpenSSL 3.0.18（`libssl-3.dll`）在本链路会随机握手失败。
- **典型症状**：`ConnectionResetError [WinError 64/10054]`、`ssl.SSLError`、`Tunnel connection failed: 502`、设备一直 offline。先确认 OpenSSL 版本，再确认网络出口/代理放行 `hub.example.com:443`；代理拦截该域名时任何版本都连不上。
- **不要降级到 OpenSSL 3.0.x**：那正是会失败的栈；应升到 3.5.x 或直接使用官方包。

## 设备间传输

Hub 和参与设备均升级至 0.7.0 后，将 Skill 的 `scripts` 目录加入 PATH，使用 `transfer company:D:/项目/ home:D:/项目/` 直接提交。也可运行 `python3 scripts/remote.py transfer company:D:/项目/ home:D:/项目/`。提交后可以关闭控制端。参见[设备间传输](TRANSFER.md)。

## 跨平台脚本

`exec` 同步返回，`start` 返回后台任务编号。省略脚本选项时直接执行命令和参数。示例在控制端 Skill 根目录运行，请替换设备名称和目标机脚本绝对路径。

```sh
python3 scripts/remote.py context build-win
python3 scripts/remote.py exec build-win -- pip --version
python3 scripts/remote.py exec --script build-linux -- /srv/project/test.mjs
python3 scripts/remote.py exec --script build-win -- 'C:\Build Tools\check.ps1' '测试 1'
python3 scripts/remote.py start --shell auto build-mac -- '/Users/build/project/verify' Release
python3 scripts/remote.py exec --shell bash build-linux -- /srv/project/test.sh 'a b'
python3 scripts/remote.py exec --script --argv-json '["/srv/project/check.py","","中文 路径","a\"b"]' build-linux
```

`context` 返回的 `cli.bundled` 给出内置版本，`cli.enabled` 是实际允许的内置命令名，不上传安装路径。`cli.preferred` 在 Windows 优先 pwsh、powershell，在 macOS 优先 zsh、bash、sh，在 Linux 优先 bash、sh、zsh。没有可用项时为 `null`。

| 选项 | 解释器选择 |
| --- | --- |
| `--script` | `.ps1` 优先 PowerShell 7，其次 Windows PowerShell。`.bash`、`.zsh` 采用对应解释器。`.sh` 优先 sh，其次 bash。`.py` 用设备上报的 Python。使用内置 Node.js 可运行 .js、.mjs 和 .cjs 文件。 |
| `--shell auto` | 先按上述扩展名选择。未识别扩展名时使用目标系统的首选 Shell。PowerShell 只接受 `.ps1`。 |
| `--shell bash` 等 | 显式选择 bash、zsh、sh、pwsh 或 powershell。与脚本类型冲突时拒绝下发。 |
| `--argv-json` | 提供包含命令名或脚本路径的 JSON 字符串数组。可配合脚本选项使用，与位置命令互斥。 |

所有选项放在设备 ID 前。脚本已在目标机上，参数逐项传入，命令行不会拼接为脚本文本。PowerShell 使用 `-NoProfile -NonInteractive -File` 并遵循现有执行策略。旧设备仍可用普通命令。新选项不改变原有设备权限，解释器需要已在设备本地配置中启用。仅在确实需要脚本的设备上启用对应解释器。

## 命令示例

```bash
# 列设备（ID / 名称 / 平台 / 状态 / 最后心跳）
python3 scripts/remote.py list

# 下发 exec：设备可用 ID 或唯一显示名；expect-hostname 必须精确匹配
python3 scripts/remote.py exec --expect-hostname EXAMPLE-HOST dev-xxxx -- cmd /c ver
python3 scripts/remote.py exec dev-xxxx -- ls -la /tmp
# --json 输出统一回执：stdout/退出码/设备耗时/端到端耗时/错误分类
python3 scripts/remote.py --json exec dev-xxxx -- cmd /c ver

# 安全拉取文件到 ~/Downloads：先预检，再严格解码与字节校验，最后原子落盘
python3 scripts/remote.py pull --expect-hostname EXAMPLE-HOST dev-xxxx 'C:\Users\user\Desktop\demo.txt'
# 默认名为 demo_<task_id>.txt；--name 仅接受单个 basename
python3 scripts/remote.py pull dev-xxxx 'C:\Users\user\Desktop\demo.txt' --name demo.txt
# 同名文件默认冲突；确认覆盖时显式加 --overwrite
python3 scripts/remote.py pull dev-xxxx 'C:\Users\user\Desktop\demo.txt' --overwrite
python3 scripts/remote.py --json pull dev-xxxx 'C:\Users\user\Desktop\demo.txt'

# 长任务：15s 内无结果会返回 task_id，用 task 查询
python3 scripts/remote.py task task-xxxxxxxx

# 创建设备（打印一次性私钥，只显示一次）
python3 scripts/remote.py create "客厅 Mac mini" macos

# 启用 / 禁用 / 重置私钥 / 删除（delete 必须带 --yes）
python3 scripts/remote.py enable  dev-xxxx
python3 scripts/remote.py disable dev-xxxx
python3 scripts/remote.py reset-key dev-xxxx
python3 scripts/remote.py delete  dev-xxxx --yes

# 输出原始 JSON，便于脚本处理
python3 scripts/remote.py --json list
```

### 工具白名单

可用工具为 `exec` / `start_job` / `query_job` / `cancel_job` / `file_read` / `file_write` / `file_list`；其它工具服务端返回 400。
`exec` 的 `arguments` 为 `{"command": ["命令名", "参数1", ...]}`。

### exec / pull 结构化回执

- 目标解析：精确 `device_id` 优先，否则匹配唯一 `display_name`；设备必须在线且启用。`--expect-hostname` 精确比对 `info.hostname`，不匹配不下发。
- `exec`：回执含 `task_id`、`target`、`command`、`status`、`stdout`、`stderr`、`exit_code`、`duration_ms`、`elapsed_ms`、`error`。命令非零退出保留真实退出码；连接/超时/协议错误有独立状态；任何失败 CLI 都非零退出。
- `pull`：回执含 `task_id`、`preflight_task_id`、`target`、`source_path`、`destination_path`、`status`、`expected_bytes`、`actual_bytes`、`elapsed_ms`、`error`。来源先经 `file_list` 确认为普通文件并记录大小，再经 `file_read` 严格 base64 解码；解码长度、读取大小、预检大小不一致均不落盘。
- 落盘安全：默认根为解析后的 `~/Downloads`，默认名 `<stem>_<task_id><suffix>`；`--name` 拒绝路径分隔符、`.`、`..` 和空名。目标限制在下载根内，拒绝最终软链接与目录；同目录临时件写盘/fsync/复核后原子发布。
- 防覆盖：同名文件默认 `conflict`，展示源/目标/大小。交互模式只接受精确“确认”，其它输入为 `cancel`；非交互或 `--json` 模式需显式 `--overwrite`。确认前不写临时文件；默认发布 no-replace，`--overwrite` 才用原子替换。

### 错误码提示

- `401` → `auth_error`：控制 token 错误，或临时 Token 已到期、已撤销 → 检查 `REMOTE_TOKEN` / `--token`。
- `403` 对应 `permission_error`，`404` 对应 `not_found`。
- `409` 按原因区分设备离线（`offline`）、图形能力不可用（`unavailable`）和名称、请求或计划冲突（`conflict`）。
- `400` → `rejected`；`429` → `rate_limited`；其它 HTTP 错误 → `http_error`。
- 网络失败 → `connect_error`；传输/回执/执行超时 → `timeout`；缺字段或类型非法 → `protocol_error`。
- 命令非零退出或设备返回 `ok=false` → `command_failed`，保留真实退出码（如有）。
- `pull` 另有 `source_not_found` / `source_changed` / `conflict` / `cancel` / `io_error`；失败均不静默。

## 安全规则摘要

下发命令前由 AI 判断风险等级：

- 🟢 **绿**（读文件、查状态、列目录）：可直接执行。
- 🟡 **黄**（覆盖/移动、写非登记目录）：执行前确保范围和影响已获同意，已明确授权的同一操作无需重复确认。
- 🔴 **红**（删除、关机、系统目录、不可逆批量）：**必须二次确认**——
  文案含操作对象+数量，只接受「确认」/「取消」精确回复，10 分钟超时按取消处理。

精确路径/文件名/命令串建议用户打字提供而非语音；日志与回执不打印 token 与私钥明文；
本 skill 不存储私钥、只执行明确批准的设备清单。完整规则见 `SKILL.md`。

## 回执格式

普通查询直接返回结果。批量操作逐台汇总，提交异步任务时保留任务编号。需要完整执行信息时查看 `exec` 或 `pull` 的 `--json` 回执。设备离线时说明目标和最后心跳时间。不要在日志或回执中输出 token 或设备私钥。

## 设备端程序使用说明

本 skill 控制的是**被控机器**上运行的设备端程序。管理台「下载中心」可下载三端单文件程序（无需 Python）：

- **Windows**：`team-workers-device-win.exe`，双击运行。
- **macOS**：`team-workers-device.app`（双击）或 `team-workers-device-mac`（终端运行）。
- **Linux**：`chmod +x team-workers-device-linux && ./team-workers-device-linux`。

**首次配置**：运行后自动打开本地配置页 `http://127.0.0.1:18770/`（只绑回环），
填入服务端地址 `wss://hub.example.com/ws`、设备 ID 与私钥（管理台「设备管理 → 创建设备」下发，私钥只显示一次），
点「保存并连接」显示「在线」即可。Windows 和 macOS 可在配置页切换「设备端登录自启」。Windows 的桌面助手有独立的[本机入口](WINDESK.md#在本机启动)。

设备上线后用 `python3 scripts/remote.py list` 找到它的 device_id，即可用本 skill 遥控。
注意：设备端填的是**私钥**，本 skill 填的是**控制 token**，二者不同、不要混用。
服务端地址必须是 `/ws` 结尾，写成其它路径会 404 离线。Windows 上若自编译，必须遵守上文「运行环境与 TLS / OpenSSL」要求；官方 exe 已内置正确 OpenSSL，无需处理。更多细节见 `SKILL.md` 的「设备端程序使用说明」。

## 任务中心与目录同步

- [异步工作流与事件](WORK.md) 支持登记脚本、离线排队、批量提交、计划执行、结果查询和通知。
- [目录同步](SYNC.md) 支持差异、增量、批量选择、压缩与双设备中转。

升级时请使用完整分发包，并保留原有本地配置。

## 文件传输、后台任务和批量计划

以下命令在 `skill/device-remote/scripts` 下运行。密钥只通过现有受保护配置提供。升级顺序为 Hub、设备端、控制端。部署时带上整个 `prototype/ws_remote` 目录，包括新增的 `plans.py`、`execution_context.py` 和 `transfer.py`。保留原有数据库、设备配置和密钥。

### 传输

```bash
python3 remote.py upload dev-xxxx '/work/archive.zip' ./archive.zip
python3 remote.py download dev-xxxx '/work/archive.zip' ./copy.zip
```

两条命令的参数顺序均为设备、设备路径、本地路径。默认显示进度，`--quiet` 只显示最终回执。中断后重新执行相同命令即可续传。回执含 `size`、`sha256`、`resumed_bytes` 和总耗时。上传核对已传前缀，下载核对源文件版本，双方均在最终发布前核对整文件 SHA-256。临时文件位于目标同目录，未完成时保留以便续传。默认不替换已有文件，目标已有相同内容时上传可直接返回成功。明确同意覆盖后才可用 `--overwrite`。仅在确认放弃原有进度时使用 `--restart`。容器启用写入风控时，先确认影响再加 `--ack-risk`。

`POST /api/transfer` 仅转发分块，不把正文存入任务表。单块 512 KiB，单文件上限 128 GiB。反向代理应允许该路由 768 KiB 请求体，等待上游至少 90 秒。普通任务请求体上限仍为 256 KiB。目标文件系统需支持同目录原子替换，默认禁止覆盖的发布方式还需要硬链接。旧设备需先升级，不自动改用远程 shell 传文件。

### 执行与跟踪

```bash
python3 remote.py exec --timeout 120 --wait dev-xxxx -- sleep 20
python3 remote.py start --timeout 1800 dev-xxxx -- sleep 30
python3 remote.py job dev-xxxx job-xxxx --follow
python3 remote.py cancel dev-xxxx job-xxxx
```

`exec` 默认沿用设备时限。指定 `--timeout` 可设置至 86400 秒。Hub 仅同步等待 15 秒，`--wait` 会沿用原 task_id 查询，避免重复执行。独立的 `start` 默认时限为一小时，返回 job_id。即使控制端断开，设备也会执行计时。相同配置下网络重连后仍可查询原任务。设备进程重启会丢失内存中的 job_id。

`job --follow` 按字节偏移持续读取 stdout 和 stderr，按 Ctrl+C 只停止跟踪。使用 `--json` 时每次返回一行 JSON，含分通道游标和 Base64 增量。命令本身需要刷新输出。取消执行要使用 `cancel`。非零退出、超时和取消会分别显示。

### Windows 权限与交互桌面

```bash
python3 remote.py context dev-xxxx
python3 remote.py exec --mode normal dev-xxxx -- whoami
python3 remote.py exec --mode admin dev-xxxx -- whoami
python3 remote.py exec --mode desktop dev-xxxx -- hostname
```

`current` 保持原有行为。其余模式是执行前置条件。设备端每次执行前重新检查当前进程权限和会话。管理员实例仅满足 admin，普通实例满足 normal，已登录用户的非提权交互实例另可满足 desktop。Session 0 无法显示窗口。管理台设备列表也会显示会话信息。

切换前退出当前设备端。在受控 Windows 本机的已登录桌面，将 `packaging/windows-launch.ps1` 与设备程序、`device.json` 放在同一私有目录，用 PowerShell 运行 `.\windows-launch.ps1 -Mode desktop`。需要维护时运行 `.\windows-launch.ps1 -Mode admin` 并在本机批准 UAC。若控制台已经提权，则仅在本机输入 ADMIN 确认一次。管理员实例关闭配置网页，获准命令在维护期间均有管理员权限。完成后退出该实例，用普通账户重新启动。启动器不修改登录设置或自启项。

### 多设备计划

把下列示例中的设备 ID、主机名和命令替换为实际目标，存为本地 `plan.json`。不要在命令参数或影响描述中放口令或令牌。

```json
{
  "items": [
    {"device_id":"dev-aaaa","hostname":"office","command":["hostname"],"effect":"读取公司电脑的主机名","timeout":20,"retries":1},
    {"device_id":"dev-bbbb","hostname":"home","command":["hostname"],"effect":"读取家里电脑的主机名","mode":"current"}
  ]
}
```

1. 运行 `python3 remote.py plan plan.json` 获取预览、计划 ID 和摘要。此阶段不执行命令。按设备展示主机名、命令、模式、影响和数量。
2. 收到对完整清单的明确确认后，运行 `python3 remote.py decide PLAN_ID DIGEST 确认 --wait`。逐台确认时可重复使用 `--only dev-aaaa`，仅执行选中设备的全部步骤，其他设备标记为 skipped。取消整份计划时将「确认」换成「取消」。缺少确认、摘要不符、跨账号访问、过期或重复提交都不会执行。
3. 使用 `python3 remote.py report PLAN_ID --wait` 续查。汇总包含每台设备的状态、尝试次数及 task_id，详细输出通过 `task TASK_ID` 获取。部分失败时 CLI 返回非零。

每份计划最多 32 个步骤，最多并发下发 4 项。同台设备按清单顺序执行，前一步未成功时，后续步骤标记为 blocked。审批有效期 10 分钟，批准后的排队时间不占审批时限。批准后也会在下发前复核账号、设备归属和主机名。重试默认为 0，最多 2 次，仅限设备离线且尚未创建任务。已下发但结果未知时先按 task_id 核查。计划和汇总在单进程内存中保存，完成后最多保留一小时，每个账号保留最近 32 份历史记录。Hub 重启后旧审批失效，已下发任务保留在任务表。计划授权不替代设备本地策略或系统权限。
