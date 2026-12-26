---
name: device-remote
description: >
  远程设备控制。当用户要求「遥控某台设备」「看看某台设备在不在线 / 查设备状态 / 列出设备」、
  「在某台机器上执行一条命令 / 下发指令 / 跑个命令看输出」、「查询已下发的长任务结果」、
  「在已配对设备之间传文件、目录或批量分发」、「把设备上的文件安全取到本机」、「新增一台受控设备 / 重置设备私钥 / 禁用或删除设备」时使用。
  通过 WebSocket 远程控制服务端（hub）的 REST API 操作受控设备；
  所有控制端请求用 X-Control-Token 鉴权。涉及设备侧命令的风险分级与二次确认规则见正文。
---

# device-remote（远程设备控制）

控制端 skill：经 hub 的 REST API 遥控已登记设备。不连真机、不读设备私钥、不部署服务端。
常规命令只依赖 Python 3 标准库。需要在 Windows 上验证图形界面时，先读 [WinDesk 窗口验证](WINDESK.md)。仅在本机已共享测试窗口后按需获取图像或操作具名按钮，截图解密需要控制端安装 cryptography。有已登记的离屏测试时，优先用 `work visual 应用名 设备ID --key 本次编号` 提交，见 [离屏图形回归](WORK.md#离屏图形回归)。0.5.1 的 `desktop_state` 只表示桌面状态。0.5.0 起的后台设备可用 `windesk status` 检查桌面助手。`waiting` 表示等待本机启动助手，`selecting` 表示等待本机选择，`sharing` 表示正在共享。不要将图形输入排队或自动重试。

统一前缀：`python3 scripts/remote.py [--json] <子命令> ...`。`exec` / `pull` 的 `--json` 输出统一结构化回执；其它子命令保持原始 JSON。

设备间传输直接用 `transfer company:D:/项目/ home:D:/项目/`，或在 Skill 目录执行 `python3 scripts/remote.py transfer company:D:/项目/ home:D:/项目/`。一次调用传入所有目标并返回每个目标的任务编号。无需先检查在线状态、逐块传输或反复查询。只有用户要求等待时才用 `transfer wait ID`。详情见[设备间传输](TRANSFER.md)。

## 配置 token

每个用户 token 独立，只能控名下设备（跨用户返回 404）；重置后旧值失效。优先级从高到低：

```bash
--token '<token>'                          # 命令行临时
export REMOTE_TOKEN='<token>'              # 环境变量
# scripts/config.local.json（推荐，权限 600）：{"server":"https://hub.example.com","token":"<token>"}
```

获取：管理台 `https://hub.example.com/admin.html` →「用户管理」→ 控制 TOKEN 列点「复制」（只能查看本人令牌）。
token 不得出现在日志、回执、命令行回显中。**设备私钥 ≠ 控制 token**：私钥填在设备端（create/reset-key 时只回显一次），token 填本 skill。

无账号时自助注册（无需现成 token）：

```bash
python3 scripts/remote.py register user@example.com
python3 scripts/remote.py register-confirm user@example.com <6位验证码> 'Str0ng!Pass2026'
```

验证码 5 分钟有效、最多 5 次、一次性、不回显；注册后 token 自动写入 config.local.json。

## 网络与 TLS 前置检查（连不上先看这里）

- 服务端地址没有内置默认值：由 `config.local.json` 的 `server` 或 `REMOTE_SERVER` 提供；文档示例统一写作 `https://hub.example.com`（设备端为 `wss://hub.example.com/ws`）。
- HTTPS 依赖 Python 或系统提供的 OpenSSL。**Windows 推荐 Python 3.13+（OpenSSL 3.5.x）或 Anaconda Python（3.11.15 + OpenSSL 3.5.5）**；用 `python -c "import ssl; print(ssl.OPENSSL_VERSION)"` 确认。不要降级到 OpenSSL 3.0.x（`libssl-3.dll`），那是已知会随机握手失败的栈。
- 设备端官方单文件程序已内置 OpenSSL 3.5.5（Windows 随包 `libssl-3-x64.dll` / `libcrypto-3-x64.dll`），无需单独安装或删除 DLL；自编译时必须用 Anaconda Python 并带上这两个 DLL。
- 典型失败：`ConnectionResetError [WinError 64/10054]`、`ssl.SSLError`、`Tunnel connection failed: 502`、设备持续 offline。先查 OpenSSL 版本，再查网络/代理是否放行 `hub.example.com:443`；代理拦截该域名时任何版本都连不上。
- 遇到代理/沙箱返回的 403（如 `403 Forbidden`、`CONNECT tunnel failed, response 403`、提示 host 未放行）时，请求尚未到达服务端：先引导用户在当前运行环境的出站白名单中放行当前 hub 域名，不要误判为服务端故障或 token 问题。
- hub 返回 JSON 且写明「该临时 Token 未开启…权限」的 403，是临时 Token 缺少该项权限。不要重试或换接口绕过，请用户在管理台开启。
- token 错误是 401、设备离线是 409；出现上述 TLS/网络报错时不要误判为 token 问题。

## 别人临时授权的设备

`list` 中带 `[某账号 授权，某时间 到期]` 的设备归别人所有，只是临时借用。用法和自己的设备相同，用同一个 token，`exec`、`start`、`job`、`upload`、`download`、`pull` 等按授权的权限可用。

- 只做用户本次交代的事。不要翻看无关文件，不读取密码、密钥、聊天记录、浏览器数据等隐私内容。
- 修改、删除、安装和重启等操作，下发前要让用户向设备主人确认，不能只凭用户本人同意。
- 所有命令行和访问过的文件路径，设备主人都能在日志中看到。
- 不支持 `work`、`plan` 和设备间 `transfer`。两台设备之间传文件时，先 `download` 到控制端再 `upload`。
- 返回「对方没有授权…」时说明缺少的权限，请用户联系对方。授权结束后设备会从 `list` 消失，不要重试。

发起请求需要用户在网页「授权与协助」中生成链接，CLI 不能代为请求或同意。

## 跨平台命令

普通命令使用 `exec` 或 `start` 直接传参数。0.6.0 起可用 `context` 查看设备实际启用的解释器。发行包自带 Python、pip、venv、Node.js、npm 和 npx。请按 cli.enabled 选择内置命令，无需先安装系统运行时。运行目标机现有脚本时，在设备 ID 前指定 `--script` 按扩展名选择，或用 `--shell` 指定解释器。跨系统传递包含空格、引号和空串的参数可用 `--argv-json`。详见 [跨平台脚本](README.md#跨平台脚本)。

## 命令清单

| 命令 | 用法 | 要点 |
|---|---|---|
| `list` | `list` | 设备 ID/名称/平台/状态/心跳；在线只看 status |
| `work` | `work batch health dev-a dev-b --key 本次编号` | 持久异步任务、定时巡检、依赖和事件，见 [WORK.md](WORK.md) |
| `diff` / `sync` | `diff SOURCE DEST [--from DEV] [--to DEV] [--include REL]` | 先比较再按需同步，不删除目标独有文件，见 [SYNC.md](SYNC.md) |
| `exec` | `exec [--expect-hostname HOST] <设备ID或名称> -- <命令> [参数...]` | `--` 后为设备命令；统一回执含 stdout/退出码/双耗时；超时返回 task_id；失败非零退出 |
| `windesk` | `windesk status dev-xxxx` | 查看共享状态。截图和具名按钮操作见 [窗口验证](WINDESK.md) |
| `context` | `context dev-xxxx` | 查看账号、权限、会话和当前支持的模式 |
| `transfer` | `transfer 源设备:路径 目标设备:路径 [更多目标...]` | 异步设备间传输，支持 `list`、`status`、`wait`、`pause`、`resume`、`retry` 和 `cancel`。 |
| `upload` / `download` | `upload dev-xxxx 远端文件 本地文件` | 控制端与设备之间传文件，下载参数顺序相同。支持进度、校验、断点续传 |
| `start` | `start --timeout 1800 dev-xxxx -- 命令 参数` | 后台任务，返回 job_id |
| `job` / `cancel` | `job dev-xxxx job-xxxx --follow` | 读取增量输出。用 cancel 取消任务 |
| `plan` | `plan plan.json` | 只生成多机清单和摘要，预览有效期 10 分钟 |
| `decide` / `report` | `decide PLAN_ID DIGEST 确认 --wait` | 用户明确确认后方可执行。取消用「取消」，汇总用 `report PLAN_ID` |
| `pull` | `pull [--expect-hostname HOST] <设备ID或名称> <远程路径> [--name 文件名] [--overwrite]` | 来源预检 + 字节校验后原子保存到 `~/Downloads`；默认防覆盖 |
| `task` | `task task-xxxx` | 查长任务：queued/dispatched/done/failed/timeout |
| `file-read` | `file-read dev-xxxx <路径> [-o 本地文件]` | 旧式 base64 直读；安全下载请用 `pull`；单文件上限 8MB |
| `file-write` | `file-write dev-xxxx <路径> --from 本地文件` | 默认拒绝覆盖，必要时显式指定 `--overwrite` |
| `file-list` | `file-list dev-xxxx <路径>` | 列目录 |
| `create` | `create "显示名" macos\|win\|linux` | 返回一次性私钥，不落盘 |
| `enable` / `disable` | `enable dev-xxxx` / `disable dev-xxxx` | 禁用会断开长连接 |
| `reset-key` | `reset-key dev-xxxx` | 重置私钥，一次性回显 |
| `delete` | `delete dev-xxxx --yes` | 不可逆，强制 --yes |
| `register` / `register-confirm` | 见上 | 邮箱注册 |

`exec` 走设备命令白名单；`file-*` 是设备端原生文件原语，不受 exec 白名单限制，支持二进制与分块传输。

用户要求提交即返回时，优先用 `work submit` 或 `work batch` 执行已授权的登记模板。收到编号即报告已提交、设备范围与查询方式，不能把已提交当成已完成。重复提交使用原 key。需要异步执行单条在线命令时用 `start` 并保存 job_id。仅在要求等待时加 `--wait` 或持续跟踪。不要把任务编号当成下次唤醒会话的承诺。

长命令可用 `exec --timeout 120 --wait dev-xxxx -- 命令`。HTTP 等待到期后只按原 task_id 续查，不自动重发。Windows 可加 `--mode normal|admin|desktop` 限定实际执行环境，不满足时会拒绝。大文件传输中断后重复同一条传输命令。覆盖目标或放弃续传进度须先确认。详见同目录 README.md。

## A/B：可信 exec 回执与安全 pull

```bash
# 绿级只读命令直接执行；主机名不匹配会拒发
python3 scripts/remote.py exec --expect-hostname EXAMPLE-HOST dev-xxxx -- cmd /c ver
python3 scripts/remote.py --json exec --expect-hostname EXAMPLE-HOST dev-xxxx -- cmd /c ver

# 先预检桌面文件，再严格解码并原子保存到 ~/Downloads
python3 scripts/remote.py pull --expect-hostname EXAMPLE-HOST dev-xxxx 'C:\Users\user\Desktop\demo.txt'
# 默认文件名：demo_<task_id>.txt；需要指定名字时仅可传单个 basename
python3 scripts/remote.py pull dev-xxxx 'C:\Users\user\Desktop\demo.txt' --name demo.txt
# 已存在同名文件：非交互模式默认冲突；确认覆盖必须显式加 --overwrite
python3 scripts/remote.py pull dev-xxxx 'C:\Users\user\Desktop\demo.txt' --overwrite
```

- 设备目标支持精确 `device_id` 或唯一 `display_name`，必须在线且启用；`--expect-hostname` 精确比对 `info.hostname`。
- `exec` 回执包含 `task_id`、`target{device_id,display_name,hostname}`、`command`、`status`、`stdout`、`stderr`、`exit_code`、`duration_ms`、`elapsed_ms`、`error`。非零退出码保留原值，CLI 以非零状态结束；连接失败、离线、超时、协议错误不会伪装成命令失败。
- `pull` 回执包含 `task_id`、`preflight_task_id`、`target`、`source_path`、`destination_path`、`status`、`expected_bytes`、`actual_bytes`、`elapsed_ms`、`error`。base64 严格解码，传输大小与预检大小都必须一致，否则不落盘。
- 默认落地根为解析后的 `~/Downloads`；默认名 `<stem>_<task_id><suffix>`。目标被限制在下载根内，拒绝最终软链接和目录；临时文件同目录写盘、fsync、字节复核后原子发布。
- 同名文件默认冲突并展示源/目标/大小。交互模式只接受精确“确认”，其它输入均取消；非交互或 `--json` 模式必须显式 `--overwrite`。确认前不创建临时文件，默认发布使用 no-replace，绝不安静覆盖。

## 安全规则：指令分级（下发前必判）

按实际影响判断。只读查询和查看进度直接执行。用户已明确授权对象、范围和预期影响的黄色操作，无需再次问同一问题。命令行参数、分块、轮询都属于同一操作，不按请求次数重复确认。

| 级别 | 典型操作 | 处理 |
|---|---|---|
| 🟢 绿 | 只读：cat/head/tail/ls/pwd/ps、状态与磁盘网络查询 | 直接执行，返回查询结果 |
| 🟡 黄 | 覆盖/移动文件、写非登记目录、改配置、装依赖；`pull --overwrite` 覆盖本地同名文件 | 范围或影响尚未明确时先说明并取得同意，不得扩大范围 |
| 🔴 红 | 删除、关机重启、写系统目录（/etc、/usr、/System、C:\Windows）、不可逆批量、清空日志/数据库 | 强制二次确认，见下 |

**红级二次确认（强制）**

1. 不下发，先展示文案，必须含**对象 + 数量**，例：「即将在 dev-xxxx 删除 3 个文件：/data/a.log、/data/b.log、/data/c.tmp。不可逆，请回复「确认」或「取消」。」
2. 只认字面「确认」/「取消」（"好""OK""嗯"一律不算）。
3. 单次确认自发出起有效 10 分钟。批量计划以服务端返回的剩余时间为准，批准后排队不再计入确认时限。超时不下发，回执「已超时取消」。
4. 取消或超时不下发。确认后只执行已批准的清单，按请求汇总结果。

多台设备或同一设备的多步操作，可用 `plan` 预览，列明每台设备的 ID、主机名、操作、对象数量及影响。收到对整个清单的「确认」后，向 `decide` 提交原计划 ID 和摘要。用户逐台明确选择「确认」或「取消」时，可用重复的 `--only 设备ID` 仅提交已批准的设备。不得把部分同意视为全部批准。单台设备只批准其中部分步骤时，应重新预览缩小后的计划。范围扩大或变更需重新确认。旧 Hub 不支持计划时沿用逐台确认。只自动重试明确未下发的离线项。普通查询无需建立审批计划。

对启用本地策略的容器设备，仅在已获该项写入授权后使用 `--ack-risk` 传递黄色操作确认。用户已批准的计划会在下发指定步骤时传递该确认。设备端的高风险确认与系统权限仍需满足。

## 结果与异常

普通查询直接回答。分块、轮询和重试合并汇总，批量操作逐台列出结果。区分已提交、已完成和结果未知。保留命令行的结构化回执，需要追踪时附上任务编号和设备。报告失败时说明具体原因。不要输出 token 或设备私钥。

只有设备确实离线时才报告离线，附设备 ID 和可用的最后心跳时间。已禁用的设备标明禁用。HTTP 409 也可能表示显示名重复、计划冲突、版本不支持或缺少交互桌面。先看错误码和具体原因，不能仅凭 409 触发重试。

## 设备端程序（用户问"怎么装/怎么用"时）

被控机器上运行的单文件程序，无需 Python/依赖。管理台「下载中心」按系统下载：

| 平台 | 文件 | 运行 |
|---|---|---|
| Win x86_64 | `team-workers-device-win.exe` | 双击（首次自动开配置页） |
| macOS | `team-workers-device-mac` / `team-workers-device.app` | `./team-workers-device-mac` 或双击 app |
| Linux x86_64 | `team-workers-device-linux` | `chmod +x team-workers-device-linux && ./team-workers-device-linux` |

首次配置：运行后自动开 `http://127.0.0.1:18770/`（占用顺延，只绑回环）→ 填服务端 `wss://hub.example.com/ws`（必须 `/ws` 结尾，写成 `/cn/ws` 会 404 离线）+ 设备 ID/私钥（管理台「创建设备」下发，只显示一次）+ 白名单全选 + 文件范围不限 → 「保存并连接」，显示「在线」即成功。

Win 备用：配置页报 `CSRF check failed` 时用 `windows-setup.ps1` 直接写配置绕过页面。
Windows 和 macOS 的本机配置页提供「设备端登录自启」。它只控制当前用户的登录项，不控制另行安装的系统服务。Windows 的「打开桌面助手」和助手待命开关独立于设备端登录项。
手动抑制弹浏览器：`--no-browser`（三端）或 Mac `TEAM_WORKERS_NO_BROWSER=1`。
上线后用 `list` 找 device_id 即可 exec / 文件工具。
