# device-remote 原生版

将解压得到的 device-remote 目录放入助手的 skills 目录，保留原来的 scripts/config.local.json。安装前请备份原目录，避免旧脚本和新版指令混用。若使用新配置，将 config.example.json 复制成 scripts/config.local.json 后在本机填写。仅允许当前账号读取配置，Unix 上使用 chmod 600。选择命令和运行方式见 SKILL.md。

包内的 macOS 通用程序为本地签名，Windows 程序未签名。请在运行前核对 SHA256SUMS。若 Unix 解压工具未保留可执行位，用 chmod +x 为本机对应的控制端恢复执行权限。
