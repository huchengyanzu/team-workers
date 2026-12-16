# 设备间传输

```sh
transfer company:D:/项目/ home:D:/项目/
transfer "mac:/Users/build/发布包/App 1.exe" "company:D:/发布/App 1.exe" "home:D:/安装/App 1.exe"
```

一次调用提交所有目标，每个目标返回一个任务编号。控制端可立即退出。Hub 保存任务，已配对的源设备和目标设备负责读写。目录按内容复制，保留目标独有文件。传单个文件时请写明目标文件名。只有确实要替换不同内容时才传 `--overwrite`。

## 启用命令

Hub 和参与设备需要 0.7.0 及以上版本。控制端使用现有 Skill 的 Python、Hub 地址和控制令牌。可直接从 Skill 根目录运行 `python3 scripts/remote.py transfer company:D:/项目/ home:D:/项目/`。如需启用 `transfer` 短命令，在该目录执行以下命令，对当前终端生效。

**macOS / Linux**

```sh
chmod +x scripts/transfer
export PATH="$PWD/scripts:$PATH"
```

**Windows PowerShell**

```powershell
$env:Path = "$PWD\scripts;" + $env:Path
```

Windows 的 `transfer.cmd` 调用 `python`。如使用 Windows Python Launcher，可直接执行 `py -3 scripts/remote.py transfer company:D:/项目/ home:D:/项目/`。

## 设备与路径

- 第一个冒号前是设备 ID 或唯一显示名。Windows 盘符、中文和路径内空格原样传递。路径有空格时用引号包住整个端点。
- Hub 优先匹配设备 ID 和显示名，随后尝试 `company`（公司电脑、公司的电脑）、`home`（家里电脑、家里的电脑）和 `mac`（唯一的 Mac）。重名时请改用设备 ID。
- 可在现有 `scripts/config.local.json` 中增加字段 `"transfer_aliases": {"lab": "dev-0123456789ab"}`。例如 `transfer lab:/work/app.zip home:D:/app.zip`。自定义别名在控制端优先解析，请绑定真实设备 ID。
- 两端仍按各自文件访问范围解析路径。建议指定绝对路径。控制端本地文件请使用原有 `remote.py upload` 或 `remote.py download`。

## 任务管理

```sh
transfer list
transfer status ID
transfer pause ID
transfer resume ID
transfer cancel ID
transfer retry ID
transfer wait ID --timeout 600
```

将 ID 换成提交返回的任务编号。普通查询只请求一次。仅 `wait` 在本地持续等待，超时退出或中断等待不会取消任务。等待成功退出码为 0，失败、已取消或超时返回非零。加 `--json` 获取完整回执。

离线任务等待设备上线。暂停保留进度。取消会清理本任务的临时文件，`cleanup_pending` 为真时仍待设备完成清理。已成功发布的文件保留。失败后可用 `retry` 重试对应目标，避免重新提交整个批次。

## 跨平台直连（0.9.0）

沿用相同命令。Hub 和两端支持时优先 QUIC，协商失败或传输中断时自动尝试 WebRTC。仅自动模式允许继续切换到 Hub 中转。无需自行拆包、重传或手动选择引擎。

先看 `route` 确认最终路径。直连时，`diagnostics.transport=quic` 表示使用 QUIC，`quic_path=ice` 表示复用了打洞端口，文件仍在两端之间传输。`quic_failure` 记录改用 WebRTC 前的失败类别。中转任务的直连诊断仅描述之前的尝试。

## 自动提速（0.8.0）

Hub 和两端设备均升级后，仍用原命令即可。工具自动复用可用直连，按链路质量选路和调整并发、分块，并将相邻的小文件合批。已授权覆盖且目标有旧文件时，用 `--overwrite` 启用覆盖，程序会比较同一偏移的 64 KiB 数据块并复用相同部分。目标独有文件仍会保留。与旧设备传输时自动使用旧协议。

用 `transfer status ID --json` 查看本次尝试的文件数据载荷 `wire_bytes`（压缩后，不含协议开销）、目标复用字节 `delta_bytes` 和小文件批次数 `batches`。直连详情 `diagnostics` 中的 `reused` 表示复用连接，`retransmit_ppm` 统计每百万次 SCTP 数据发送中的重传次数，无法直接推算公网丢包率。

## 可选参数

| 参数 | 用途 |
| --- | --- |
| `--route auto` | 默认优先直连，失败时自动回退至 Hub 中转。同设备任务走本机。 |
| `--route direct` | 跨设备仅使用直连，无法直连时不经 Hub 转发文件。 |
| `--route relay` | 跨设备指定 Hub 中转。 |
| `--limit-bps 1048576` | 每个目标限速 1 MiB/s，省略时自动调速。 |
| `--key release-20261216` | 重试同一次提交时复用相同键和参数，取回原任务。 |
| `--ack-risk` | 仅在 NAS 容器策略要求时确认已获授权的写入。 |

任务状态为 `queued` 或 `running` 时仅说明任务已受理。确认传输成功时应核对 `completed` 和 `verified`。网络连接中断导致提交结果不明时，先查 `transfer list` 或用原有幂等键重新提交相同请求。
