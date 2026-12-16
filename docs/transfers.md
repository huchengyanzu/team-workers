# 设备间传输与后续工具设计

## 一次提交即可完成的工作

```sh
transfer company:D:/项目/ home:D:/项目/
```

[安装短命令并配置设备别名](../skill/device-remote/TRANSFER.md#启用命令)。源和目标都是本账号已配对的设备。目录内容复制到目标目录，目标独有的文件保留。重名设备请使用唯一设备 ID。旧版的 upload 和 download 仍支持控制端本地文件。

一个业务动作应有一条命令和一个对应的 API。Agent 只需给出意图和必要参数。设备发现、分块、进度、校验、重复提交处理、错误重试和清理由工具内部完成。长任务默认返回可持久查询的编号，调用方退出后仍能执行。一个动作涉及多个目标时分别返回结果，重试一个目标不应重发其他已完成任务。只有显式等待才持续跟踪。后续构建、分发与目录同步也按这个标准设计和验收。

## 网络和安装

设备源码环境安装 `python -m pip install -r requirements.txt -r requirements-p2p.txt`。两端始终需要连上 Hub。

### 私服 STUN 与直连诊断（0.7.1）

1. 在自己的服务器上提供 STUN Binding 服务（可复用 coturn），确保设备所在网络能到达服务器的 UDP 端口。仅有 HTTPS 反向代理无法提供 STUN。
2. 在 Hub 环境文件中设置 `TW_STUN_URL=stun:stun.example.com:3478`，将示例域名替换为自己的 STUN 主机，重启 Hub。0.7.1 起，Hub 会在尝试直连时自动下发此地址。设备本地环境变量优先，显式空值仅使用本机地址。没有配置时不联系第三方 STUN。0.7.0 设备仍需在本机设置。
3. 用 `transfer` 提交一次自动选路的传输，在任务中心展开「传输详情」，或用 `transfer status ID --json` 查看 `diagnostics`。ICE 同时收集本地 IPv4、IPv6 和 STUN 映射，按优先级交错检查可用路径。首条成功协商的路径承载文件，传输窗口与分块随确认速度调整。握手超时或直连中断时，自动模式会切换到加密中转。

两端的映射计数为零时，检查 STUN 配置和 UDP 可达性。公网映射存在仍可能因网络过滤或映射变化无法建联。端口保留或改写仅描述 STUN 观测，不能据此断定 NAT 类型。若已通过公网 IPv4 直连，设备还会比较对端实际使用的地址端口与其公布的映射。诊断仅保留计数、映射观察、握手耗时及可用的 ICE 往返延迟，不落盘候选 IP 或 SDP。

## 执行路径

- Hub 通过现有 WebSocket 校验设备归属和连接，保存每个目标的任务。两端都需要 0.7.0 的文件协议。离线的目标上线后再开始，不在服务器预存整份源文件。
- 同设备使用本机通道。跨设备尝试 WebRTC 有序数据通道。自动模式下，连接失败或传输中断会重新核对目标文件前缀，再通过 WebSocket 二进制中转。直连期间 Hub 仍负责信令、取消和进度。通过该路径发送的文件数据不计入中转流量。
- 中转双方在已认证的 Hub 信令上交换本次连接的 X25519 公钥，各方向使用独立的 ChaCha20-Poly1305 密钥。Hub 参与身份认证，因此必须信任 Hub。Hub 可以看到任务路径、设备、进度和信令。生产使用 HTTPS/WSS。
- 传输按有序偏移追加，动态调整块大小和未确认块数。接收端逐块检查摘要，完整文件 SHA-256 校验成功再发布。相同内容会跳过。目录按文件发布，已完成的文件不会随以后取消而删除。
- 暂停保留未完成文件。取消终止当前尝试，目标端确认删除本任务临时文件后才清除清理标记。设备离线时保持待清理。失败任务保留缓存 24 小时，期间可以重试。正常排队期限 24 小时，暂停后由用户恢复或取消。
- 命令行不上传访问凭据到对端。源端和目标端分别校验原有文件范围和容器策略。覆盖不同内容的文件需要明确指定覆盖选项。

## API

提交 `POST /api/transfers`。控制接口复用用户认证，管理台写请求同时发送 `X-Work-Request: 1`。

```json
{
  "source": {"device_id": "company", "path": "D:/项目/"},
  "targets": [{"device_id": "home", "path": "D:/项目/"}],
  "key": "release-123",
  "route": "auto"
}
```

返回 `transfers` 数组。使用相同 key 重试同一次提交可取回原任务。查询 `GET /api/transfers` 或 `GET /api/transfers/<id>`。对单个编号使用 `POST /api/transfers/<id>/pause`、`resume`、`retry` 或 `cancel`。支持 `auto`、`direct` 和 `relay` 三种路径偏好，`limit_bps` 为每个目标每秒的字节数。

## 复测

在新仓库的 Python 环境安装上述两组依赖后，运行以下命令。测试自动创建临时 Hub 和两个设备，对同一份随机数据先走默认路径，再强制中转，独立复核两份 SHA-256。测试结束后自动删除样本。无需生产账号。

```sh
(cd prototype/ws_remote && TW_STUN_URL="" TW_TRANSFER_TEST_MIB=135 python3 -m unittest -q test_transfer_jobs.Jobs.test_compare_routes)
```

2026-12-16 在 Apple Silicon 上两次回环传输 135 MiB，IPv6 直连分别用时 13.00 和 12.21 秒，Hub 转发 0 字节。加密中转分别用时 8.64 和 9.17 秒，Hub 每次转发 141,628,041 字节，包含协议开销。记录的时间含建联、传输与任务内校验。两端和 Hub 均在同一台主机运行，不能据此推算公司与家庭网络之间的吞吐量。默认模式优先节省 Hub 带宽，不在传输中对两条路线竞速。

故障回归可运行 `(cd prototype/ws_remote && python3 -m unittest -q test_transfer_jobs test_peer_transport test_transfer_files test_transfer_cli)`，覆盖断线转中转、续传、离线取消、Hub 重启以及按目标重试。
