# 传输通道回环基准

在同一台电脑上比较 WebRTC、TCP 和 QUIC 的内存传输成本。所有连接只使用 `127.0.0.1` 和临时端口，测试不访问 Hub、STUN 或已配对的设备。延迟、丢包、磁盘、跨网带宽以及 Hub 信令的影响需要在实际设备上另测。

## 运行

在仓库根目录使用已安装 `requirements-p2p.txt` 的 Python 3.11+ 环境。原生对照组要求 macOS 15 以上以及包含 Network.framework 的 Swift 工具链。程序把编译产物和每次新建的测试证书放在临时目录中，客户端仅接受这枚证书。测试身份仅导入内存。

```sh
python -m unittest discover -s benchmarks -v
python benchmarks/transport.py --rounds 5 --mib 8 --protocols webrtc-1 webrtc-2 webrtc-4
```

在 macOS 上，可以从 Git 导出受信任的 0.7.1 实现，在同一批次加入历史基线与原生对照。脚本会把完整的原始样本和各项中位数写到标准输出。

```sh
mkdir -p packaging/dist/benchmark-071
git show a066079:prototype/ws_remote/peer_transport.py > packaging/dist/benchmark-071/peer_transport.py
python benchmarks/transport.py \
  --baseline packaging/dist/benchmark-071/peer_transport.py \
  --rounds 5 --mib 8 --protocols webrtc-1 webrtc-2 webrtc-4 tcp quic \
  > packaging/dist/benchmark-071/final.json
```

- `--baseline` 会加载指定的 Python 模块作为独立对照组。`--peer` 可以另外指定被测模块，默认使用工作区的 `prototype/ws_remote/peer_transport.py`。
- `webrtc` 使用被测模块的兼容接口。`webrtc-1`、`webrtc-2` 和 `webrtc-4` 使用新版分帧和对应数量的 WebRTC 数据通道，共用一条 SCTP 连接。
- `tcp` 和 `quic` 通过 Swift 调用 macOS Network.framework。TCP 是明文基准，QUIC 使用单条加密流。两者只在此独立基准中启用。

## 计量口径

每个协议先做一次完整预热，之后轮换每轮首个协议。使用固定种子的伪随机数据，默认 8 MiB，每次发送 256 KiB。每次均新建连接，接收完毕后校验长度和 SHA-256。若有任何一次校验失败，程序退出并报错。

- `handshake_ms` 从开始建连计至发送端就绪。WebRTC 等待两端就绪，含进程内协商。原生组使用 Network.framework 客户端的 ready 回调。
- `transfer_ms` 计量发送开始至接收完整数据，含用户态复制和协议处理。按有效字节数除以这段时间计算十进制 `mbps`。编译、进程启动、样本读盘、证书生成、握手、校验与关闭均独立于吞吐计时。
- `cpu_ms` 取传输期间同一进程内收发两端消耗的 CPU 时间。`cpu_pct` 以一个核心为 100%，多线程时可超过 100%。`sha256_ms` 为接收端单次摘要时间。
- 新通道提供 `packets` 和 `retransmits` 时，保留发送端每次传输的 SCTP 计数。重传数无法单独推断物理链路的丢包率。

## 2026-12-16 实测

Apple Silicon，macOS 27.2.1，Python 3.13.12，aiortc 1.17.2，aioice 0.15.1。按上面的 8 MiB 命令运行 5 轮，各列独立取中位数。历史模块 SHA-256 以 `cc3af910` 开头，被测模块以 `0f527e20` 开头。

| 路径 | 吞吐 Mbps | 建连 ms | 传输 ms | 收发 CPU ms | SHA-256 ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| 0.7.1 WebRTC | 60.25 | 26.61 | 1113.90 | 1103.60 | 3.95 |
| 新版 WebRTC 单流 | 84.79 | 26.33 | 791.49 | 784.80 | 3.97 |
| 新版 WebRTC 双流 | 84.30 | 26.02 | 796.08 | 791.15 | 4.00 |
| 新版 WebRTC 四流 | 83.38 | 26.44 | 804.91 | 787.49 | 3.97 |
| 原生 TCP | 14619.08 | 0.72 | 4.59 | 5.95 | 3.67 |
| 原生 QUIC | 4499.75 | 7.21 | 14.91 | 17.51 | 3.74 |

新版单流相对 0.7.1 的吞吐提升约 40.7%，进程 CPU 时间下降约 28.9%。新版三组有效样本均未观察到 SCTP 重传，多流在本机回环上没有表现出稳定增益。两套原生实现使用不同的语言、库、并发模型和加密方式，这些差值包含实现成本，无法据此确定公网带宽或直接预测替换协议后的提升幅度。
