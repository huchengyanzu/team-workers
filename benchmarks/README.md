# 传输通道回环基准

在同一台电脑上比较 WebRTC、TCP 和 QUIC 的传输成本。`transport.py` 仅使用 `127.0.0.1` 和临时端口，不访问 Hub、STUN 或已配对的设备。另用 `packaging/bench_transfer.py` 启动临时 Hub 和两个测试客户端，测量完整文件任务。公网带宽、延迟和丢包的影响需要在实际设备上另测。

[苹果原生 QUIC、Go、Rust 的文件传输对比](QUIC.md)包含 macOS 和 Windows 实测数据、选型建议及复测命令。

## Rust 和 Python 完整链路

[测试方法和中位数](../docs/rust.md#本机结果)按工作负载对比两套 Hub 与设备进程，均使用临时数据库和测试文件。控制链路脚本 [rust_core.py](rust_core.py) 测 HTTP、WebSocket、执行、文件上传下载和内存，见[五轮样本](results/rust-core-macos.json)。双设备脚本 [rust_peers.py](rust_peers.py) 测 QUIC 首次连接、连接复用、增量同步及 Hub 中转，见[五轮样本](results/rust-peers-macos.json)。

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
- `tcp` 和 `quic` 通过 Swift 调用 macOS Network.framework。TCP 是明文基准，QUIC 使用单条加密流。这两个基准仅用于单机对照。0.9.0 产品代码的测试见[互通报告](INTEROP.md)。
- `tcp-file` 和 `quic-file` 逐块读取源文件并写入独立临时文件。接收完成后同步文件，再回读计算 SHA-256。Python 另行打开输出文件核对摘要，随后自动清理。系统文件缓存保持开启。
- `--mib` 支持 1 到 256 MiB。`--seed` 默认为 710，使用 80 可与完整任务的大文件样本对齐。对比前应检查报告的字节数和 SHA-256 一致。

## 计量口径

每个协议先做一次完整预热，之后轮换每轮首个协议。使用固定种子的伪随机数据，默认 8 MiB，每次发送 256 KiB。每次均新建连接，接收完毕后校验长度和 SHA-256。若有任何一次校验失败，程序退出并报错。

- `handshake_ms` 从开始建连计至发送端就绪。WebRTC 等待两端就绪，含进程内协商。原生组使用 Network.framework 客户端的 ready 回调。
- `transfer_ms` 计量发送开始至接收完整数据，含用户态复制和协议处理。按有效字节数除以这段时间计算十进制 `mbps`。文件模式包含读取、写入及同步，内存模式预先加载数据。编译、进程启动、证书生成、握手、校验与关闭均独立于吞吐计时。
- `verified_ms` 为同一次建连、传输和接收端 SHA-256 的耗时总和，排除测试工具的额外复核。各列分别取中位数。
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

## 135 MiB 大文件复测

以下三组按顺序执行，避免在同一台机器上同时跑多个吞吐测试。前两组每种模式预热一轮。完整任务交替运行 0.7.1 和 0.8.0，各执行三次。源文件、目标文件和测试账号均在临时目录生成。

```sh
D="$PWD/packaging/dist/bench-135-080"
mkdir -p "$D/base"
git archive a066079 prototype | tar -xf - -C "$D/base"
python benchmarks/transport.py --mib 135 --seed 80 --rounds 5 \
  --protocols quic-file tcp-file quic tcp > "$D/file-isolated.json"
python benchmarks/transport.py --mib 135 --seed 80 --rounds 3 \
  --baseline "$D/base/prototype/ws_remote/peer_transport.py" \
  --protocols webrtc-1 webrtc-2 tcp quic > "$D/streams.json"
for run in old-1 new-1 new-2 old-2 old-3 new-3; do
  case "$run" in
    old*) root="$D/base" ;;
    new*) root="$PWD" ;;
  esac
  TW_BENCH_ROOT="$root" TW_BENCH_BULK_MIB=135 python packaging/bench_transfer.py > "$D/$run.log" || exit 1
done
```

### 2026-12-16 结果

Apple Silicon / macOS 27.2.1，Python 3.13.12，aiortc 1.17.2。[逐轮数据](results/135-mib-macos.json)记录了 41 个正式样本，全部校验通过。下表单位为毫秒，内存模式取协议对照组 3 轮中位数，文件模式取独立文件组 5 轮中位数。收发 CPU 时间只覆盖传输阶段。

| 模式 | 建连 | 传输 | 回读或内存校验 | 建连到校验完成 | 收发 CPU |
| --- | ---: | ---: | ---: | ---: | ---: |
| 0.7.1 WebRTC | 27.28 | 11225.97 | 64.78 | 11316.85 | 11189.76 |
| 0.8.0 WebRTC 单流 | 25.84 | 13598.25 | 66.53 | 13692.19 | 13433.46 |
| 0.8.0 WebRTC 双流 | 25.35 | 13347.91 | 66.04 | 13439.51 | 13207.24 |
| 原生 QUIC 内存 | 6.68 | 183.26 | 63.80 | 253.12 | 230.17 |
| 原生 TCP 内存 | 0.66 | 61.89 | 63.94 | 127.54 | 77.51 |
| 原生 QUIC 文件 | 6.85 | 199.27 | 81.16 | 287.55 | 249.99 |
| 原生 TCP 文件 | 0.63 | 61.84 | 80.74 | 143.78 | 81.80 |

完整文件任务走同机 IPv6 直连，包含临时 Hub、任务调度、文件操作与校验。0.7.1 中位耗时 13.995 秒，0.8.0 为 14.207 秒。新版的握手中位数为 41 毫秒，数据阶段中位数为 14090 毫秒，三次任务的 SCTP 数据重传数均为零。

文件模式使用同一份伪随机数据，在 macOS 上单独验证原生通道及文件读写。它没有接入 Hub 的设备鉴权、候选路径协商、断点续传、增量覆盖与中转回退。回环结果无法直接换算成公司到家庭网络的速度。
