# Linux Rust 桌面设备端

适用于 glibc 2.28 及以上的 x86_64 或 ARM64 系统。需有系统 CA 证书与 xdg-open。解压后进入本目录。先用 `uname -m` 确认架构，选择对应的二进制文件。

```sh
install -Dm755 "bin/$(uname -m)/team-workers-device" "$HOME/.local/bin/team-workers-device"
install -Dm644 team-workers-device.png "$HOME/.local/share/icons/hicolor/256x256/apps/team-workers-device.png"
install -Dm644 team-workers.desktop "$HOME/.local/share/applications/team-workers.desktop"
"$HOME/.local/bin/team-workers-device" --open-browser
```

请确保桌面会话的 PATH 包含 `~/.local/bin`，或把桌面入口中 Exec 和 TryExec 的命令改成刚安装的绝对路径。已配对设备沿用 `~/.local/share/team-workers/device.json`。请先退出旧设备端。新设备首次启动在本机页面完成配对，只选择需要的命令和目录。

设备端内置 Python 3.13.18（pip、venv）和 Node.js 24.24.0（npm、npx）。仅在白名单中允许需要的命令。第三方依赖需自行准备。
