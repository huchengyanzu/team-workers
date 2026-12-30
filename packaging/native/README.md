# 全平台 Rust 下载中心

下载清单由 [downloads.json](../../native/hub/src/downloads.json) 定义并编译进 Rust Hub。管理台只显示已安装的非空常规文件。名称、架构、说明、大小和校验链接均由 Hub 返回。公开 URL 使用新的文件名，原有 macOS、Windows、Linux 设备端及 device-remote.zip 路径映射至对应 Rust 包。旧脚本不再分发。

## 构建

下载中心设备包使用离线运行环境。构建机需要 Python 3.11.4+。在仓库根目录先运行以下命令。工具按 runtimes.lock.json 校验 SHA-256，生成各架构独立归档。也可用 --target 指定单个三元组。每台构建机在编译时都需要设置 TW_RUNTIME_DIR，Windows PowerShell 可使用 `$env:TW_RUNTIME_DIR = (Resolve-Path target/runtime-bundles).Path`。分机编译时请将同一份归档与相应 JSON 带到最终打包机。

```sh
python3 packaging/prepare_native_tools.py
export TW_RUNTIME_DIR="$PWD/target/runtime-bundles"
```

在各目标系统使用 `cargo build --release --workspace --locked` 构建，或准备对应的 C 工具链和 Rust 标准库进行交叉编译。最终合并和签名在 Apple Silicon Mac 上进行。下列目录均相对于仓库根目录。将各平台生成的 team-workers-device 和 team-workers-client 放在对应 release 目录，Windows 文件带 .exe 后缀。

| 目标 | 目录 |
| --- | --- |
| Apple Silicon | `target/release` 或 `target/aarch64-apple-darwin/release` |
| Intel Mac | `target/x86_64-apple-darwin/release` |
| Linux x64 | `target/x86_64-unknown-linux-gnu/release` |
| Linux ARM64 | `target/aarch64-unknown-linux-gnu/release` |
| Windows x64 | `target/x86_64-pc-windows-gnu/release` |

另在 Windows x64 或配置好交叉链接器的构建机上编译独立诊断窗口。下方示例使用 GNU 目标，在 MSVC 主机也可用原生 rustc 编译并传入对应 exe。

```sh
rustc --edition=2024 --target x86_64-pc-windows-gnu -C opt-level=s -C strip=symbols \
  packaging/windows_assist.rs -o target/team-workers-rust-assist.exe
```

在 Mac 上运行打包工具。工具会验证每个设备程序确实嵌入对应的归档。工具只读取清单指定的程序和静态资源，不读取个人应用目录、配对密钥或控制令牌。输出目录必须尚不存在。

```sh
python3 packaging/build_downloads.py --assist target/team-workers-rust-assist.exe \
  --output target/rust-downloads
(cd target/rust-downloads && cat *.sha256 | shasum -a 256 -c -)
```

检查输出的 9 项下载与 9 个校验文件。预期包括 macOS 通用 App 与命令行，Windows 设备端与诊断工具，Linux 桌面包与两个单文件，NAS 部署包和 AI Skill。macOS 使用本地签名，Windows 未签名。发布前请按组织要求完成签名与公证，若签名改变了文件，请重新打包并更新校验值。

## 内置环境与授权

设备端首次运行时在用户数据目录 runtimes 下按归档摘要解压当前架构所需文件，后续直接复用。NAS 在构建镜像时准备，运行时保持只读。运行 `team-workers-device --runtime-check` 可离线检查七个命令、标准库和新建 venv。运行 `TW_PROFILE=release TW_TEST_BUNDLED=1 python3 -m unittest discover -s native/tests -p test_bundled.py` 验证本机配对及白名单隔离。

首次配对时本地页面会预选内置命令，核对后再保存。升级保留原白名单。使用 python、python3、pip、pip3、node、npm、npx 名称调用内置工具，使用单独授权的绝对路径访问其他解释器。运行时仅调整相关子进程环境。允许解释器或包管理器会授予运行代码的能力，请仅向可信控制端开放。第三方依赖需自行准备，建议 Python 项目使用 venv。控制端、Skill 和本机诊断工具不负责运行设备任务，无需内置这两套环境。

## 发布和验证

1. 备份现有程序、下载目录和配置。将新的下载文件放到独立目录，先做完整性校验。不要把开发目录、备份或真实配置放入下载目录。
2. 使用同一版本的 Rust Hub 和管理台。首次替换时先在回环地址、独立数据库上测试。切换前确认没有执行中的任务。Hub 的 `--downloads` 指向新目录。清单和页面更新时重新编译 Hub，同一清单下只换文件时可原子更新文件与摘要。
3. 登录后访问下载中心。核对 `GET /api/downloads`、所有 `/downloads/<file>` 及相应的 `.sha256`，并确认脚本和未列出的文件返回 404。若验证失败，恢复原程序与原下载目录，保留当前数据库。

## 功能范围

- [AI Skill](skill/SKILL.md) 包含 macOS 通用、Windows x64、Linux x64 和 ARM64 控制端。保留旧安装时的本机配置，切勿将个人令牌添加到发布包。
- [NAS](nas/README.md) 使用 Docker Compose 和固定版本的基础镜像。仅挂载指定共享目录，默认只读。配置与审计记录放在单独的目录。
- [Linux 桌面](linux/README.md) 使用本机网页配对。
- Windows 双击设备端完成配置和启动。对现有自定义配置可使用 `team-workers-rust-win.exe --config device.json`。独立诊断程序只显示本机信息和系统协助入口说明。旧 PowerShell 启动器和 .NET WinDesk 未包含在新版下载中。
