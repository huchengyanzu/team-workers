# Apple 与 Quinn 原生辅助程序互通验证

`test_quic_interop.py` 启动两个实际设备传输辅助程序，以临时证书和回环地址验证单条双向 QUIC 流。每个测试独立创建和清理临时文件。监听端持有私钥，连接端只取得预期的服务端公钥证书。

## 复测

在仓库根目录使用 Python 3.11+ 和已安装 cryptography 的环境。默认读取 `packaging/dist/quic-dev/apple` 和 `packaging/dist/quic-dev/rust`。也可以指定编译好的文件。运行 Apple 辅助程序需要 macOS 15 及以上。

```sh
export TW_QUIC_APPLE_BIN="$PWD/packaging/dist/quic-dev/apple"
export TW_QUIC_RUST_BIN="$PWD/packaging/dist/quic-dev/rust"
TW_QUIC_INTEROP_MIB=135 .venv/bin/python benchmarks/test_quic_interop.py -v
```

日常快速验证默认使用 8 MiB。若未指定环境变量且缺少对应辅助程序，相关测试显示为跳过。显式指定的文件不存在时测试报错。完整矩阵应通过 14 项，无跳过。

- 四组客户端与监听端组合分别对照源文件和目标文件的 SHA-256。传输文件后在同一条流上再同时互发两份不同长度和内容的二进制数据，检查两个方向的摘要。
- IPv6 回环分别用两种辅助程序建立连接，检查双向首字节。其余测试使用 IPv4 回环。
- 两种客户端分别尝试使用另一张同名证书验证对端。保持标准输入打开，要求客户端因握手失败退出且不输出 READY。
- 接收中止时检查两端及时退出。单独验证监听等待中关闭标准输入，以及发送尾部 128 KiB 加 7 字节后立刻关闭标准输入仍能收到完整数据。

## 135 MiB 回环结果

2026-12-16 在同一台 Apple Silicon Mac 上分别启动两个进程，运行三轮完整矩阵。每轮 14 项全部通过，12 份大文件的 SHA-256 均为 `eed81198acc4d0d3ce5767ef8e303e23f9b0045d8b418e3c2cb3962e59058c64`。表内方向为连接端发送、监听端接收。

| 方向 | 第一轮 MiB/s | 第二轮 MiB/s | 第三轮 MiB/s | 中位数 MiB/s |
| --- | ---: | ---: | ---: | ---: |
| Apple → Apple | 617.16 | 580.46 | 590.39 | 590.39 |
| Apple → Quinn | 223.78 | 212.43 | 214.61 | 214.61 |
| Quinn → Apple | 110.61 | 107.69 | 110.05 | 110.05 |
| Quinn → Quinn | 104.18 | 102.76 | 103.75 | 103.75 |

标准输出中 `setup_ms` 从启动连接端进程开始，持续到首个字节往返完成。吞吐量 `mib_s` 包含读取源文件、两个辅助程序的标准输入输出管道、QUIC 传输、目标文件写入及同步。该计时排除生成文件、连接初始化、独立回读校验及随后进行的双向并发测试。

本结果用于验证跨实现的字节流与子进程协议。Rust 产物运行于 macOS。实际 Windows 和 Linux 环境、Hub 调度与设备授权、跨网连接和回退需要各自独立验证。

## 0.9.0 完整任务

以下测试包含 Hub 调度、设备协商、文件读写、分块和任务内校验。以提交到完成的总时间计算吞吐，独立回读 SHA-256 的时间另计。辅助程序的 CPU 时间不包含在 Python 基准输出的 cpu_s 内。

在同一台 Apple Silicon Mac 上，每轮依次使用 Apple、Quinn 和 WebRTC 传输相同的 135 MiB 文件。两个测试设备均使用本轮指定的实现，9 份数据的 SHA-256 都与上面的回环矩阵一致。测试脚本会检查指定协议，避免意外回退影响对照。

| 引擎 | 第一轮秒 | 第二轮秒 | 第三轮秒 | 中位数 MiB/s |
| --- | ---: | ---: | ---: | ---: |
| Apple QUIC | 0.8249 | 0.8678 | 0.7782 | 163.66 |
| Rust Quinn | 2.9752 | 3.0223 | 2.9990 | 45.02 |
| WebRTC | 16.3974 | 15.4670 | 16.2449 | 8.31 |

以下命令从仓库根目录运行，使用已安装设备依赖的 Python 环境。非 Mac 平台可以只指定本平台的辅助程序，省略 TW_TEST_QUIC_OTHER。

```sh
export TW_TEST_QUIC="$PWD/packaging/dist/quic-dev/apple"
export TW_TEST_QUIC_OTHER="$PWD/packaging/dist/quic-dev/rust"
.venv/bin/python -m unittest discover -s prototype/ws_remote -p test_quic_transport.py
TW_BENCH_BULK_MIB=135 TW_BENCH_TRANSPORT=quic TW_QUIC_HELPER="$TW_TEST_QUIC" .venv/bin/python packaging/bench_transfer.py
TW_BENCH_BULK_MIB=135 TW_BENCH_TRANSPORT=quic TW_QUIC_HELPER="$TW_TEST_QUIC_OTHER" .venv/bin/python packaging/bench_transfer.py
TW_BENCH_BULK_MIB=135 TW_BENCH_TRANSPORT=webrtc TW_QUIC=off .venv/bin/python packaging/bench_transfer.py
```

### 打包与异常路径

- macOS 和 Windows x64 发行程序均在临时 Hub 上启动两个隔离客户端，验证了 QUIC、强制中转、连接复用及修改 1 字节后只发送 64 KiB。Windows 还覆盖了 Session 0。
- 集成测试覆盖两种辅助程序交叉收发、强制复用 ICE 端口、取消并清理临时文件、QUIC 传输首块后中断再由 WebRTC 续传，以及两种直连都失败后自动中转。
- Linux x86_64 的 musl 产物在无外部网络的 Alpine 容器中通过双向 8 MiB + 77 字节校验。未验证完整 Linux 设备包、NAS 镜像构建和 ARM64。

### Mac 与 Windows 之间的局域网对照

2026-12-16，Apple Silicon Mac 与 Windows x64 构建机。每次由临时 Hub 的任务调度器启动，使用设备端文件引擎。测试夹具通过 SSH 标准输入输出传递 Windows 端控制消息，文件数据由设备通过 IPv6 局域网直传。没有启用 STUN，每次均重新协商，先测 QUIC 双向，再关闭 QUIC 测 WebRTC 双向。

| 方向 | QUIC 秒 | WebRTC 秒 | QUIC MiB/s | WebRTC MiB/s | 耗时比（WebRTC / QUIC） |
| --- | ---: | ---: | ---: | ---: | ---: |
| Mac → Windows | 29.466 | 117.116 | 4.58 | 1.15 | 3.97 |
| Windows → Mac | 25.433 | 107.918 | 5.31 | 1.25 | 4.24 |

四次传输的 Hub 中转字节均为 0。数据为 Python Random(123) 生成的 135 MiB 文件，每次都回读核对 SHA-256，结果均为 `a961a8c5f9b9aeb0f3c29d5be1de4cc4bad5eb2d29fdf321e02eff8813c21ded`。每个方向每种协议只有一个样本，部分 WebRTC 测试期间本机也在运行项目回归测试。这个对照用来验证两端实际互通，不能预测跨公网打洞成功率或稳定吞吐。
