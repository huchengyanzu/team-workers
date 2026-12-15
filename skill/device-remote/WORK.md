# 异步工作流（0.3.0）

适用于已授权的设备巡检、构建和测试。设备可以离线排队，发起进程收到 `run-…` 后即可退出。使用管理台的“任务中心”查看状态和结果。以下命令在 Skill 目录运行。

## 先试一次只读巡检

```sh
python3 scripts/remote.py work catalog
python3 scripts/remote.py work batch health dev-a dev-b --key check-20261215
python3 scripts/remote.py work list
python3 scripts/remote.py work show run-0123456789abcdef01234567
python3 scripts/remote.py work events --after 0
```

将设备和任务编号替换为真实值。每项新工作使用新的 `--key`。网络超时后重发同一请求时保留原键，Hub 会返回已有编号，内容改变会报冲突。按账号隔离。相同的键不会另建任务。

- `work show <编号> --wait` 可选等待结束。去掉 `--wait` 立即取一次状态。
- `work cancel <编号>` 停止后续轮次并请求取消正在执行的步骤。断网时等待设备恢复，最终结果取决于是否成功取消。
- `work events --after <cursor> --follow` 输出每行一个 JSON 事件。消费者保存已处理的最大 `seq` 后可断线续读。管理台的系统通知需要开着任务中心页面并允许通知。Agent 宿主如需主动唤醒会话，须将事件订阅接入自身事件机制。
- 定时参数以秒计。`--delay 300 --count 24 --interval 3600` 表示五分钟后首次执行，每轮结束后一小时再执行，共 24 次。每轮排队期限 `--ttl` 默认 86400 秒，最长 7 天，运行时限由本地模板定义。最多 365 轮，重复间隔最短 60 秒。

## 在设备本地登记模板

将以下 `recipes` 字段合并到现有设备配置，保留设备 ID、密钥、服务器和其他原有字段。仅在已获授权的环境使用。先确认没有正在运行的任务，再重启设备客户端。已登记的解释器仍受设备命令白名单和本机权限限制。模板不自动改变权限。

```json
{
  "recipes": {
    "unit-tests": {
      "version": "1.0",
      "command": ["python3", "-m", "unittest", "discover", "-s", "/work/project/tests"],
      "timeout": 900,
      "repeatable": true
    }
  }
}
```

Windows 可在自己的模板中使用本机 Python 名称和绝对路径。各设备的同名模板可以绑定不同参数。版本、参数或超时变化会改变摘要，队列中的旧模板将被阻止。请勿把令牌或口令写进参数。默认禁止对非重复性模板做失败重试和多轮调度。

### 离屏图形回归

将应用已有的离屏测试登记为 `visual.应用名` 模板，例如 `visual.player`。在测试环境安装 Pillow 并把 Skill 内的 `scripts/visual_test.py` 放到测试脚本旁。以下示例由应用的渲染函数输出一张新 PNG。渲染函数和参考图来自被测项目。

```python
from pathlib import Path
from visual_test import verify
from player.tests import render_player

verify(render_player, Path(__file__).with_name("player.png"), tolerance=2, max_pixels=10)
```

`render_player(path)` 应同步写入指定路径。将以上脚本配置为模板的固定命令，用 `work visual player dev-a dev-b --key player-42` 提交后即可退出。用 `work show 任务编号 --wait` 查看结果。模板沿用版本摘要和任务队列。设备上没有预先登记应用时不会退回真实桌面操作。

默认逐像素比较 RGBA 四个通道。某个通道差值超过 `tolerance` 时计入差异，超过 `max_pixels` 个差异像素或尺寸不同即失败。报告含尺寸、差异像素数和包围框（右边和下边为开区间）。缺失输出、损坏或动画 PNG 会导致任务失败。测试结束自动清理临时图，只回传测试输出。

### 分发已登记的脚本

在本地模板中将脚本绝对路径作为参数，设置 `script_sha256` 为路径到预期 SHA-256 的映射。例如本地命令为 `["python3","/work/ci/check.py"]`，就提供 `{"/work/ci/check.py":"实际的64位小写十六进制摘要"}`。字段中只登记一个文件时，设备向所属账号公布该文件的目标路径和校验值。其他参数保留在设备本机。

```sh
python3 scripts/remote.py work batch unit-tests dev-a dev-b --artifact ./check.py --key checks-v2
```

带 `--artifact` 时所有目标须在线，先比对每台设备登记的文件摘要，再上传到对应路径。不会替换内容不同的已有文件。所有文件传输成功后才提交执行，传输阶段仍需保持控制端运行。某台传输失败时，已成功传输的文件保留，下次可复用。设备启动任务前再次校验文件。没有文件分发需求时直接省略该参数。目录与增量更新见 [SYNC.md](SYNC.md)。

## 依赖与告警

将以下示例保存为 `pipeline.json` 并替换设备编号，用 `python3 scripts/remote.py work submit pipeline.json` 提交。一个账号最多 64 个活跃工作流，每个工作流 1 到 32 步。无依赖的步骤可以并行，顺序执行需要显式写 `after`。

```json
{
  "name": "双机测试",
  "key": "test-20261215-1",
  "steps": [
    {"id":"check","device_id":"dev-a","recipe":"health","limits":{"min_disk_gb":5,"max_memory_percent":95}},
    {"id":"unit","device_id":"dev-a","recipe":"unit-tests","after":["check"],"retries":1},
    {"id":"second","device_id":"dev-b","recipe":"unit-tests","after":["unit"]},
    {"id":"diagnose","device_id":"dev-a","recipe":"health","after":["unit"],"when":"failure"}
  ]
}
```

- `after` 只能引用清单前面的步骤。`when` 默认 `success`（前置步骤全部成功），`failure` 仅在有明确失败或超时时触发，`always` 在指定依赖全部结束时触发。
- 巡检读取在线心跳，阈值支持 `min_disk_gb`、`max_memory_percent`、`max_cpu_percent`。越界或无法采样时报告失败。CPU 首次可在第二次心跳后读取。
- `retries` 只对可重复的任务开放，最大 3。设备离线、并发已满仅排队。明确启动后退出失败才会重试脚本，超时或回执不确定不会重发。结果未知时查对应任务和实际产物。
- 单进程 Hub 使用同一 SQLite 数据库，重启时恢复队列、任务编号、结果与通知。设备临时断网可重新查询；设备客户端进程重启后不能恢复旧进程句柄，未确认的运行结果为 `unknown`。已完成记录仍可查。工作流保存每个输出通道的前 4096 字符，轮次保留汇总。
- 传统 `start` 仍适用于在线设备的一次性异步任务，`plan` 适用于需要先确认的操作清单。它们不会自动转入工作流。
