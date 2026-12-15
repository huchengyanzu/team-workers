# TW-050 · Windows 后台与桌面助手协作

0.5.0 开发和自动化回归已完成。真实交互桌面的验收待完成。

## 交付

- [x] 现有 Session 0 设备端维持单一设备 ID、Hub 长连接和原有命令、文件、异步任务执行环境。无需迁移数据库或变更 MCP 工具参数。
- [x] 同一安装文件提供桌面助手模式。助手由本机用户主动打开，只接收 WinDesk 请求，无需录入私钥。普通桌面的原有直连方式仍可用。
- [x] 两端通过已有的本机配置端口核对连接对端、Windows 账号、程序文件和会话。修复 Windows 回环连接查询误取本进程 PID 的问题。第二个助手不能覆盖正在使用的会话。
- [x] 本机配置页、管理台和 Skill 区分等待助手、选择窗口和共享中。后台执行模式保持原值。离线后管理台不显示正在共享。
- [x] 共享默认只读。具名按钮沿用本机授权和一次性截图回执。助手退出或 Hub 连接中断后清除会话，重连需要重新选择窗口。

## 使用边界

后台继续使用原有的启动方式和设备配置。本版没有新建开机服务或自动登录项。启用本机配置页，在同一 Windows 账号的普通交互桌面运行 `team-workers-device-win.exe --desktop-assistant`。如需开始菜单入口，在同目录执行 `.\windows-setup.ps1 -DesktopAssistant`。端口和授权说明见 [WinDesk 窗口验证](../skill/device-remote/WINDESK.md)。

正在运行的后台使用 SYSTEM、其他账号，或登录桌面只有提权进程时，助手无法配对。后台任务不会转到桌面用户身份执行。Mac 和 Linux 不启用 Windows 助手。

## 自动化验证

- macOS 下分别在 `prototype/tests` 和 `prototype/ws_remote` 运行 `python3 -m unittest discover -q`。前者 110 项通过，后者 157 项通过、1 项 Windows 专用测试跳过。13 项桌面会话测试使用临时 Hub、真实 WebSocket、本机回环连接和模拟窗口，覆盖任务隔离、重复连接、断线、过期应答、浏览器拒绝、加密分块和一次性回执。
- 在 Windows 构建目录的 `prototype/ws_remote` 运行 `python -m unittest -v test_windows_peer`，验证同会话两个 Python 进程查询对端 PID、账号、程序文件和会话方向。该测试模拟打包标记，不打开图形窗口。
- Windows x64 构建、WinDesk 原生规则检查、PowerShell 语法、页面脚本和任务面板测试通过。
- 运行 `python packaging/smoke_release.py <设备程序> <Skill压缩包>`，在隔离 Hub 上验证 Windows 和 macOS 单文件程序的版本、异步提交、去重、输出和事件。Windows 禁用本机配置页时 WinDesk 不可用。
- 在已有的 Windows Session 0 测试环境给上述命令追加 `--session-zero`，验证打包程序使用临时端口时本机页与 Hub 均显示等待助手，异步任务能完成。测试期间没有访问真实用户的桌面或更改现有设备配置。

## 实机验收清单

- [ ] 在同一账号下连接真实 Session 0 后台与非提权的登录桌面。验证开始菜单入口、自定义端口、选择器标题中的设备 ID 和单一在线记录。
- [ ] 用无敏感信息的测试窗口，分别验证只读和显式允许操作后的具名按钮。关闭助手时验证正在运行的后台任务继续完成。
- [ ] 分别锁屏、切换用户、注销、关闭目标窗口、等待五分钟到期和断开 Hub。确认共享结束、旧回执不可用，恢复连接后需要本机重新选择窗口。
