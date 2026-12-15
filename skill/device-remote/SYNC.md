# 目录差异和增量同步

从 0.3.0 开始，控制端、Hub 和参与传输的设备均需支持目录协议。命令在本 Skill 的 `scripts/` 目录执行。认证、设备归属、主机名检查、设备允许目录和容器写入确认延用单文件接口。

## 操作

两个位置参数分别是源目录与目标目录。用 `--from` 和 `--to` 指明远端设备，省略的一端为控制端。支持设备 ID 或唯一名称。两个位置都明确指定，复制的是源目录的内容。建议先查看 `diff`。它只读取目录树和文件摘要。

```bash
# 查看将从本机发布到构建机的内容
python3 remote.py diff ./build 'D:\project\release' --to dev-build
# 同步选定的文件和目录，使用压缩传输
python3 remote.py sync ./build 'D:\project\release' --to dev-build --include app.zip --include docs --compress
# 下载构建机的报告
python3 remote.py sync 'D:\project\reports' ./reports --from dev-build
# 通过控制端中转到另一台设备，并校验双方主机名
python3 remote.py sync 'D:\project\release' /srv/app/releases --from dev-build --to dev-test --from-hostname BUILD --to-hostname TEST
```

- `--include` 可重复，必须是用 `/` 分隔的精确相对文件或目录路径。省略时包含源目录的全部普通文件，含隐藏文件。请限定到项目发布目录，避免带入凭据或本地私有配置。
- 同一路径同一 SHA-256 的文件跳过。目标独有的文件与目录保留，空目录一起创建。默认遇到内容不同的同名文件会在写入前停止。只有已授权替换时才传 `--overwrite`。若设备启用了容器写入确认，再加 `--ack-risk`。
- 文件和目录类型冲突、跨平台大小写或 Unicode 名称碰撞、保留文件名、路径穿越均拒绝写入。遇到符号链接、硬链接、重解析点及特殊文件时跳过来源，若其占据目标路径则拒绝。请使用实际项目目录，受限设备优先使用相对允许目录的路径。
- `--compress` 对有压缩收益的分块使用 zlib，接收端自动解压并校验。没有落地的中转压缩包。两台远端之间的文件内容经 Hub 与控制端内存中转，控制端需要保持运行。
- 单文件上限 128 GiB。先以临时文件接收，完整校验后逐文件发布。未复制文件不影响已完成的文件。中途断开可重跑同一命令继续，若未完成文件的校验失败且确认放弃既有分块，可加 `--restart`。目录不保证整体原子切换，不同步权限、时间戳、属主或链接。
- 进度输出到标准错误。使用 `--quiet` 或全局 `--json` 关闭进度。回执含新增 `added`、变化 `updated`、未变 `unchanged`、目标独有 `only_destination`、新建目录 `mkdir`（空字符串代表目标根目录）、跳过项 `skipped` 与冲突 `conflicts`。另有待复制总字节 `bytes`、完成文件数 `copied`、复用字节 `resumed_bytes`、分块压缩后有效载荷字节 `payload_bytes`，后者不含 Base64 与协议开销。
