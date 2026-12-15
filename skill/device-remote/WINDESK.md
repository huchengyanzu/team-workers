# WinDesk 窗口验证（0.4.0）

日常构建、测试和巡检先用命令。需要验证实际界面时，使用已配对 Windows 设备的实时窗口共享。Hub、Windows 设备包和 Skill 都需要支持 WinDesk。Windows x64 包包含 .NET Framework 4.8 辅助程序，无需另装 WinDesk。截图解密需要控制端 Python 环境中的 `cryptography`。

1. Windows 本机在普通用户的已解锁桌面运行设备端。打开设备本机配置页，点“共享测试窗口”，选择测试应用，按“共享所选窗口”。重复点击本机入口会提示使用现有窗口，权限和倒计时保持不变。默认只能查看。需要交互时先勾选允许操作按钮。将测试应用切到前台，移开遮挡待测按钮的共享提示框。
2. 在控制端 Skill 目录执行以下命令。可用精确设备 ID 或唯一显示名。可用 `status` 排查共享状态，已知窗口正在前台共享时可直接请求截图。在截图中检查目标按钮。目标必须是新的 PNG 路径。文件系统不支持硬链接时，控制端会独占创建文件并复核内容。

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

4. Windows 本机可随时停止共享。锁屏、退出、目标窗口关闭、设备断线或 5 分钟到期后需要重新共享。服务会话、管理员设备实例和容器不提供图形操作。共享期间该设备所属账号的控制令牌持有者均可请求窗口图像，选择窗口前先移走敏感内容。

请求走 `/api/windesk` 即时转发，不排队。图像使用一次性公钥封装并按块传输，Hub 的任务历史不保存图像。控制端解密校验后保存在指定路径。请按测试数据保留要求清理本地文件。
