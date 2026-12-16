# 设备文件传输的 QUIC 选型

2026-12-16，基于 team-workers 0.8.0。建议先用 **Rust + Quinn** 实现一个跨平台传输组件。它在 macOS 和 Windows 上都比 Go 方案更快，CPU 时间、峰值内存和可执行文件体积也更低。苹果 Network.framework 在 Mac 上最快。如果以后需要单独优化 Mac，可以再评估维护第二套实现的成本。

本次选型基准测试针对 0.8.0。0.9.0 已分别接入 Apple Network.framework 和 Rust Quinn，保留 WebRTC 回退。[互通与端到端复测](INTEROP.md)单独列出。[64 个逐轮样本](results/quic-comparison.json)均通过大小、接收端 SHA-256 和独立回读校验。

## 135 MiB 文件

单机回环，Mac 为 Apple Silicon，Windows 为公司构建机 x86-64。各列为中位数。总耗时从开始建连到接收端校验完成，含磁盘读写、同步和 TLS 握手。吞吐只计读写、传输和同步阶段。两台机器分别测量，同平台内比较。

| 平台 | 实现 | 总耗时 | 吞吐 MiB/s | CPU 秒 | 峰值内存 MiB | 程序 MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| macOS | Network.framework | 0.278 s | 687.1 | 0.344 | 17.9 | 0.12 |
| macOS | Quinn | 1.178 s | 122.3 | 3.008 | 16.5 | 2.63 |
| macOS | quic-go | 1.471 s | 96.7 | 5.511 | 20.8 | 6.69 |
| Windows | Quinn | 0.720 s | 217.7 | 1.609 | 14.6 | 5.04 |
| Windows | quic-go | 1.159 s | 127.5 | 4.656 | 17.5 | 7.29 |

- 相对 Go，Rust 在 Mac 上总耗时降低 20%，在 Windows 上降低 38%。Mac 上 Rust 有一轮耗时 1.72 秒，超过 Go 的最慢一轮。上线前还应检查长尾延迟。
- 1 MiB 文件的总耗时中位数在 Mac 上分别为苹果 16.1、Rust 18.9、Go 19.9 毫秒，在 Windows 上为 Rust 11.0、Go 14.8 毫秒。小样本主要用于校验冷启动流程。
- CPU 时间覆盖整个收发进程，可包含多核工作。Mac 使用子进程资源使用量和系统 time 的峰值 RSS，Windows 使用进程时间和峰值工作集。程序体积不含系统框架。各实现使用自己的默认协议栈、调度和加密库，不能归因为语言本身。
- Linux x86-64 已交叉构建 Go 和 Rust 静态测试程序，分别为 7.10 和 3.12 MiB。未在 Linux 运行，也未进行跨设备、跨实现或公网测试。

## 方法

使用 127.0.0.1 和临时端口。每轮启动独立进程，内部两个端点建立单条双向 QUIC 流，文件单向发送。所有实现使用同一张测试证书、ALPN、256 KiB 应用缓冲和 4 MiB 初始接收窗口。证书和输出文件放在临时目录。测试工具在进程退出后独立回读，校验失败就中止。每种实现先预热一次，正式轮次交替调整执行顺序。

135 MiB 文件的随机种子为 80，SHA-256 为 `eed81198acc4d0d3ce5767ef8e303e23f9b0045d8b418e3c2cb3962e59058c64`。操作系统文件缓存保持开启。测试保持相同的验证算法，Rust 使用 ring 的 SHA-256，Swift 在回读时逐块释放临时对象。

这一轮比较不包含产品的 Hub 调度、打洞、中转、增量识别、断点续传及任务取消。真实上线前，应在同一对设备上对比 WebRTC 与 Quinn 的直连成功率、传输耗时及回退行为。保留当前一行命令和现有传输路径，先验证兼容性。

## 复测

从仓库根目录执行，Python 环境需具备 requirements-p2p.txt 中的依赖。测试版本为 Swift 6.4.4、Go 1.27.5、quic-go 0.66.0、Rust 1.94.1、Quinn 0.11.12。使用仓库中的依赖锁文件。

macOS 15 及以上需要 swiftc、go、cargo。脚本会自动编译三组程序。

```sh
python3 benchmarks/quic_comparison.py --mib 1 --rounds 3
python3 benchmarks/quic_comparison.py --mib 135 --rounds 9
```

Windows 用 PowerShell 从同一目录执行。以下命令使用本机 Go 和 Rust 工具链。本次 Windows 构建机缺少 MSVC 链接器，实测程序在 Mac 上交叉构建，Go 关闭 CGO，Rust 目标为 x86_64-pc-windows-gnu，链接器为 Zig 0.14.1。不同链接器可能改变体积和运行表现。

```powershell
$env:CGO_ENABLED = "0"
go -C benchmarks/quic-go build -mod=readonly -trimpath -ldflags="-s -w" -o ../../go-trial.exe .
cargo build --manifest-path benchmarks/quic-rust/Cargo.toml --locked --release --target-dir packaging/dist/quic-build
$rustBin = "packaging/dist/quic-build/release/tw-quinn-trial.exe"
python benchmarks/quic_comparison.py --go-bin go-trial.exe --rust-bin $rustBin --mib 1 --rounds 4
python benchmarks/quic_comparison.py --go-bin go-trial.exe --rust-bin $rustBin --mib 135 --rounds 10
```
