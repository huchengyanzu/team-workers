# WinDesk 窗口验证（0.7.0）

日常构建、测试和巡检先用命令。需要验证实际界面时，使用已配对 Windows 设备的实时窗口共享。Hub、Windows 设备包和 Skill 都需要支持 WinDesk。Windows x64 包包含 自包含的 .NET 10 桌面助手，无需另装运行时。用 `team-workers-device-win.exe --desktop-version` 查看内置版本。截图解密需要控制端 Python 环境中的 `cryptography`。

## 登录待命

已有 Session 0 后台时，在同一账号的非提权桌面运行 `.\windows-setup.ps1 -DesktopAssistant`。以后登录会打开可见的助手待命面板。也可通过本机配置页的“登录时打开助手待命面板”开关设置。使用自定义端口时给安装脚本加 `-WebPort 18771`。追加 `-ManualOnly` 可关闭自动打开并保留开始菜单入口。后台仍沿用原有启动方式。

`--desktop-standby` 面板等待期间不加载设备配置、不连接 Hub、不枚举窗口，也不开始五分钟共享倒计时。点击“选择测试窗口”后再连接后台。面板等待时后台仍显示 `waiting`。普通桌面直接运行的设备本身已提供窗口入口，无需再注册一个助手。

`desktop_state` 是 Windows 会话状态，后台查询活动控制台，普通设备查询当前会话。`locked` 表示锁定，`unlocked` 表示解锁，`no_console` 表示没有活动控制台，`disconnected` 表示会话断开，`unknown` 表示无法可靠判断。解锁不代表已共享。自动测试应用优先使用 [离屏图形回归](WORK.md#离屏图形回归)。

## 在本机启动

- 0.7.0 在设备本机的普通浏览器打开配置页，点“打开桌面助手”。普通桌面实例直接显示窗口选择器。后台会话首次点击会为当前 Windows 用户注册 `teamworkers-desktop` 应用链接，绑定当前程序和配置页端口。在浏览器确认打开应用后，由桌面用户选择并确认窗口。此入口不会自动共享窗口。
- 若终端标题包含“管理员”，请改用同一账号的非提权桌面打开配置页。在仅有提权进程的桌面上，浏览器启动的助手也无法正常运行。检查浏览器是否允许打开外部应用。
- 设备端已在 Session 0 运行时，需要 0.5.0 或更高版本的 Windows x64 单文件包，并启用本机配置页。用同一 Windows 账号登录普通桌面，从开始菜单打开“Team Workers 桌面助手”，或在安装目录的普通 PowerShell 运行 `.\team-workers-device-win.exe --desktop-assistant`。如果本机配置页使用其他端口，追加 `--web-port 18771` 并替换为实际端口。两端必须运行同一安装路径的文件。助手不读取配置，无需再次配对。不要再启动第二个完整客户端。
- 只有管理员桌面、后台使用 SYSTEM 或另一个账号、未启用本机配置页、使用容器策略时，无法接入助手。后台的命令和文件任务仍按原有配置执行。

## 共享和验证

1. 核对选择器标题中的设备 ID（后台模式），选择测试应用，按“共享所选窗口”。重复点击本机入口会提示使用现有窗口，权限和倒计时保持不变。默认只能查看。需要交互时先勾选允许操作按钮。将测试应用切到前台，移开遮挡待测按钮的共享提示框。
2. 在控制端 Skill 目录执行以下命令。后台模式下，`waiting` 表示等待启动桌面助手，`selecting` 表示正在选择窗口，`sharing` 表示已共享。`desktop_session_id` 是助手所在会话，后台仍在 Session 0。可用精确设备 ID 或唯一显示名。可用 `status` 排查共享状态，已知窗口正在前台共享时可直接请求截图。在截图中检查目标按钮。目标必须是新的 PNG 路径。文件系统不支持硬链接时，控制端会独占创建文件并复核内容。

```sh
python3 scripts/remote.py windesk status "$DEVICE"
python3 scripts/remote.py windesk shot "$DEVICE" --out check.png --max-width 1600
```

3. 只有 `controls=true` 才能触发按钮。使用截图回执的 `frame`。每张图仅能用于一次操作，30 秒内有效。优先使用唯一按钮的完整可访问名称。确需测试物理鼠标时，提供同一按钮的名称及其客户区原始像素坐标。下列示例二选一。

```sh
python3 scripts/remote.py windesk invoke "$DEVICE" --frame "$FRAME" --name '刷新'
python3 scripts/remote.py windesk click "$DEVICE" --frame "$FRAME" --name '刷新' --x 128 --y 90
```

截图有缩放时，原始横坐标约为图片横坐标乘以 `clientWidth / width`，纵坐标乘以 `clientHeight / height`。客户区不含系统标题栏。缺少 Windows UI Automation 按钮语义的自绘控件不支持点击。截图异常、遮挡、焦点改变、尺寸改变或超时后重新检查状态和截图，禁止自动重试输入。某些硬件加速窗口可能返回空白图。

4. Windows 本机可随时停止共享。锁屏、切换用户、注销、关闭助手、关闭目标窗口、设备断线或 5 分钟到期后需要重新共享。后台模式下需在本机重新打开助手。共享期间该设备所属账号的控制令牌持有者均可请求窗口图像，选择窗口前先移走敏感内容。

请求走 `/api/windesk` 即时转发，不排队。图像使用一次性公钥封装并按块传输，Hub 的任务历史不保存图像。控制端解密校验后保存在指定路径。请按测试数据保留要求清理本地文件。
