# team-workers 设备端 · Windows 免网页配置脚本
# 用途：不打开浏览器也能生成 device.json（字段与本地配置页一致）。
# 用法：把本脚本和 team-workers-device-win.exe 放在同一个你自己的目录
#       （例如 桌面\team-workers），右键「使用 PowerShell 运行」。
#
# 注意：不要放在 C:\ 根目录、Program Files 或共享可写目录——设备端只接受
#       属主可控、其他账户不可改写的配置路径，否则会拒绝启动。
#
# 白名单说明：本脚本不写 allowlist，设备端会按平台套用默认值
#       （Windows 默认含 cmd / powershell / whoami / hostname / ipconfig /
#        where / git / python / node / npm）。需要收窄或扩展请在本地配置页
#       http://127.0.0.1:18770/ 里调整，或运行后手工编辑 device.json。

[CmdletBinding()]
param(
    [switch]$DesktopAssistant,
    [switch]$ManualOnly,
    [ValidateRange(1,65535)]
    [int]$WebPort = 18770
)
$ErrorActionPreference = 'Stop'
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$cfg = Join-Path $dir "device.json"
$exe = Join-Path $dir "team-workers-device-win.exe"

# Local, visible login panel only. No device credentials or sharing on sign-in.
if ($ManualOnly -and -not $DesktopAssistant) { throw "-ManualOnly 需与 -DesktopAssistant 一起使用" }
if ($DesktopAssistant) {
    if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { throw "缺少设备端 $exe" }
    $principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
        -not [Environment]::UserInteractive -or (Get-Process -Id $PID).SessionId -eq 0) {
        throw "请从本机普通用户的桌面运行安装脚本"
    }
    $programs = [Environment]::GetFolderPath('Programs')
    $shortcut = Join-Path $programs 'Team Workers 桌面助手.lnk'
    $link = (New-Object -ComObject WScript.Shell).CreateShortcut($shortcut)
    $link.TargetPath = $exe
    $link.Arguments = "--desktop-assistant --web-port $WebPort"
    $link.WorkingDirectory = $dir
    $link.Description = '本机选择一个测试窗口。关闭助手即停止共享。'
    $link.Save()
    Write-Host "已添加开始菜单快捷方式 $shortcut"
    $startup = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
    if ($ManualOnly) {
        if (Get-ItemProperty -Path $startup -Name TeamWorkersDesktop -ErrorAction SilentlyContinue) {
            Remove-ItemProperty -Path $startup -Name TeamWorkersDesktop
        }
        Write-Host "已关闭登录时自动打开助手。"
    } else {
        $panel = '"' + $exe + '" --desktop-standby --web-port ' + $WebPort
        Set-ItemProperty -Path $startup -Name TeamWorkersDesktop -Value $panel
        Write-Host "登录时自动打开可见的桌面助手。不会自动共享窗口。可用 -DesktopAssistant -ManualOnly 关闭。"
    }
    return
}

$background = Get-Process -Name 'team-workers-device-win' -ErrorAction SilentlyContinue |
    Where-Object { $_.SessionId -eq 0 -and $_.Path -eq $exe }
if ($background) {
    throw "本机已有 Session 0 后台。请使用 -DesktopAssistant 添加桌面助手入口。"
}

Write-Host "team-workers 设备端配置" -ForegroundColor Cyan
Write-Host "配置将写入：$cfg"

if (Test-Path -LiteralPath $cfg) {
    $ans = Read-Host "已存在 device.json，覆盖会丢失当前设备密钥与白名单。继续？(y/N)"
    if ($ans -notmatch '^(y|Y)$') { Write-Host "已取消，未做任何修改。" -ForegroundColor Yellow; exit 0 }
}

$server = Read-Host "服务端地址（形如 wss://workers.mycli.cn/ws）"
if ([string]::IsNullOrWhiteSpace($server)) {
    Write-Host "服务端地址不能为空。" -ForegroundColor Red; exit 1
}
if ($server -notmatch '^wss?://') {
    Write-Host "服务端地址应以 ws:// 或 wss:// 开头。" -ForegroundColor Red; exit 1
}

$id = Read-Host "设备 ID（服务端管理台创建设备时获取）"
$sec = Read-Host "设备私钥（创建设备时获取，输入不回显）" -AsSecureString
$key = [System.Net.NetworkCredential]::new("", $sec).Password
$name = Read-Host "显示名（回车默认 Windows-Device）"
if ([string]::IsNullOrWhiteSpace($name)) { $name = "Windows-Device" }

if ([string]::IsNullOrWhiteSpace($id) -or [string]::IsNullOrWhiteSpace($key)) {
    Write-Host "设备 ID 和私钥不能为空。" -ForegroundColor Red; exit 1
}

$obj = [ordered]@{
    server_url   = $server
    device_id    = $id
    key          = $key
    display_name = $name
}

$obj | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $cfg -Encoding UTF8
Write-Host "已写入：$cfg" -ForegroundColor Green

$auto = Read-Host "是否设置开机自启？(Y/n)"
if ($auto -notmatch '^(n|N)$') {
    if (Test-Path -LiteralPath $exe) {
        $value = '"' + $exe + '" --config "' + $cfg + '"'
        Set-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' `
            -Name 'TeamWorkersDevice' -Value $value
        Write-Host "已设置开机自启（注册表 HKCU Run → TeamWorkersDevice）" -ForegroundColor Green
        Write-Host "取消自启：Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name TeamWorkersDevice"
    } else {
        Write-Host "同目录未找到 team-workers-device-win.exe，跳过自启设置。" -ForegroundColor Yellow
    }
}

Write-Host ""
Write-Host "下一步：关闭正在运行的设备端，再双击 team-workers-device-win.exe，设备会自动上线。" -ForegroundColor Green
Write-Host "本机配置页：http://127.0.0.1:18770/（仅当前系统用户可访问）"
