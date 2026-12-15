#requires -Version 5.1
# team-workers · 本机诊断与 Windows 快速助手。无需设备配置、网络令牌或管理员权限。
[CmdletBinding()]
param()

function Test-AssistDesktop([bool]$Interactive, [int]$Session) {
    return ($Interactive -and $Session -gt 0)
}

function Get-AssistAppId {
    # Only launch the Microsoft Store Quick Assist app registered to this user.
    $apps = Get-StartApps -ErrorAction Stop
    foreach ($app in $apps) {
        if ($app.AppID -match '\AMicrosoftCorporationII\.QuickAssist_8wekyb3d8bbwe![a-z0-9._-]+\z') {
            return $app.AppID
        }
    }
}

function Open-QuickAssist {
    $appId = Get-AssistAppId
    if (-not $appId) { throw '找不到快速助手。' }
    $shell = Join-Path ([Environment]::GetFolderPath('Windows')) 'explorer.exe'
    Start-Process -FilePath $shell -ArgumentList "shell:AppsFolder\$appId" -ErrorAction Stop
}

function New-AssistRow($Name, $Value, $Detail) {
    [pscustomobject]@{ Name = [string]$Name; Value = [string]$Value; Detail = [string]$Detail }
}

function Get-AssistScreens {
    [System.Windows.Forms.Screen]::AllScreens
}

function Get-AssistRows([string]$Section, [int]$Session) {
    switch ($Section) {
        '环境' {
            New-AssistRow '操作系统' ([Environment]::OSVersion.VersionString) ('会话 ' + $Session)
            New-AssistRow 'PowerShell' $PSVersionTable.PSVersion.ToString() $PSVersionTable.PSEdition
            foreach ($name in 'python.exe', 'git.exe', 'node.exe', 'dotnet.exe', 'pwsh.exe') {
                $tool = Get-Command -Name $name -CommandType Application -ErrorAction SilentlyContinue |
                    Select-Object -First 1
                if ($tool) {
                    New-AssistRow $name '已找到' $tool.Source
                } else {
                    New-AssistRow $name '未在 PATH 中发现' ''
                }
            }
            $clients = @(Get-Process -Name 'team-workers-device-win' -ErrorAction SilentlyContinue)
            if ($clients.Count -eq 0) {
                New-AssistRow 'team-workers' '未检测到进程' ''
            } else {
                foreach ($group in $clients | Group-Object SessionId) {
                    $kind = if ($group.Name -eq '0') { '后台会话' } elseif ($group.Name -eq "$Session") {
                        '当前桌面'
                    } else { '其他会话' }
                    New-AssistRow 'team-workers' $kind ('会话 ' + $group.Name + ' · ' + $group.Count + ' 个进程')
                }
            }
        }
        '显示器' {
            foreach ($screen in Get-AssistScreens) {
                $size = '{0} × {1}' -f $screen.Bounds.Width, $screen.Bounds.Height
                $kind = if ($screen.Primary) { '主屏' } else { '副屏' }
                New-AssistRow $screen.DeviceName $size ("$kind · " + $screen.Bounds.Location.ToString())
            }
        }
        '窗口' {
            foreach ($p in Get-Process | Sort-Object ProcessName) {
                if ($p.SessionId -eq $Session -and $p.MainWindowHandle -ne 0 -and $p.MainWindowTitle) {
                    New-AssistRow $p.ProcessName $p.Id $p.MainWindowTitle
                }
            }
        }
        '进程' {
            foreach ($p in Get-Process | Sort-Object WorkingSet64 -Descending) {
                $detail = '会话 {0} · 工作集 {1:N1} MiB' -f $p.SessionId, ($p.WorkingSet64 / 1MB)
                New-AssistRow $p.ProcessName $p.Id $detail
            }
        }
        '应用' {
            foreach ($app in Get-StartApps -ErrorAction Stop | Sort-Object Name) {
                New-AssistRow $app.Name '开始菜单' $app.AppID
            }
        }
        '服务' {
            # Some services can be visible by name but unreadable to a normal user.
            $issues = @()
            $services = @(Get-Service -ErrorAction SilentlyContinue -ErrorVariable issues | Sort-Object Name)
            if ($issues.Count) {
                New-AssistRow '提示' '服务列表可能不完整' '仅显示本机可读取的服务'
            }
            foreach ($service in $services) {
                New-AssistRow $service.Name $service.Status $service.DisplayName
            }
        }
    }
}

function Test-AssistMatch([string]$Text, [string]$Filter) {
    return $Text.IndexOf($Filter, [StringComparison]::OrdinalIgnoreCase) -ge 0
}

function Show-AssistWindow {
    $ErrorActionPreference = 'Stop'
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
        throw '请在已登录的 Windows 桌面中运行此工具。'
    }
    $session = (Get-Process -Id $PID).SessionId
    if (-not (Test-AssistDesktop ([Environment]::UserInteractive) $session)) {
        throw '请在已登录的桌面使用普通用户 PowerShell 打开本机诊断。'
    }
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    [System.Windows.Forms.Application]::EnableVisualStyles()
    $form = [System.Windows.Forms.Form]::new()
    $form.Text = 'team-workers  ·  Windows 桌面协助'
    $form.StartPosition = 'CenterScreen'
    $form.AutoScaleMode = 'Font'
    $form.Font = [System.Drawing.SystemFonts]::MessageBoxFont
    $form.MinimumSize = [System.Drawing.Size]::new(710, 445)
    $form.ClientSize = [System.Drawing.Size]::new(900, 540)
    $form.Padding = [System.Windows.Forms.Padding]::new(14)

    $notice = [System.Windows.Forms.Label]::new()
    $notice.Dock = 'Top'
    $notice.AutoSize = $true
    $notice.MaximumSize = [System.Drawing.Size]::new($form.ClientSize.Width - 30, 0)
    $notice.Padding = [System.Windows.Forms.Padding]::new(0, 0, 0, 10)
    $form.Add_Resize({
        $notice.MaximumSize = [System.Drawing.Size]::new([Math]::Max(250, $form.ClientSize.Width - 30), 0)
    })
    $notice.Text = "仅与主动联系并核实身份的协助者共享。请在快速助手中分别决定是否共享屏幕、允许控制。`r`n要结束协助，请在快速助手中断开。关闭本机诊断不会中断共享。"

    $toolbar = [System.Windows.Forms.FlowLayoutPanel]::new()
    $toolbar.Dock = 'Top'
    $toolbar.AutoSize = $true
    $toolbar.Padding = [System.Windows.Forms.Padding]::new(0, 0, 0, 6)
    $section = [System.Windows.Forms.ComboBox]::new()
    $section.DropDownStyle = 'DropDownList'
    $section.Width = 112
    $section.Items.AddRange([object[]]@('环境', '显示器', '窗口', '进程', '应用', '服务'))
    $section.SelectedIndex = 0
    $filter = [System.Windows.Forms.TextBox]::new()
    $filter.AccessibleName = '筛选当前列表'
    $filter.Width = 180
    $label = [System.Windows.Forms.Label]::new()
    $label.Text = '筛选'
    $label.AutoSize = $true
    $label.Padding = [System.Windows.Forms.Padding]::new(4)
    $refresh = [System.Windows.Forms.Button]::new()
    $refresh.Text = '刷新'
    $refresh.AutoSize = $true
    $launch = [System.Windows.Forms.Button]::new()
    $launch.Text = '打开快速助手'
    $launch.AutoSize = $true
    $toolbar.Controls.AddRange(@($section, $label, $filter, $refresh, $launch))

    $status = [System.Windows.Forms.Label]::new()
    $status.Dock = 'Bottom'
    $status.Height = $form.Font.Height + 16
    $status.TextAlign = 'MiddleLeft'
    $list = [System.Windows.Forms.ListView]::new()
    $list.Dock = 'Fill'
    $list.View = 'Details'
    $list.FullRowSelect = $true
    $list.ShowItemToolTips = $true
    $null = $list.Columns.Add('名称', 205)
    $null = $list.Columns.Add('状态 / PID', 160)
    $null = $list.Columns.Add('详细信息', 465)
    $form.Controls.AddRange(@($list, $status, $toolbar, $notice))

    $render = {
        $list.BeginUpdate()
        try {
            $list.Items.Clear()
            foreach ($row in $list.Tag) {
                $text = "$($row.Name) $($row.Value) $($row.Detail)"
                if (-not (Test-AssistMatch $text $filter.Text)) { continue }
                $item = $list.Items.Add($row.Name)
                $null = $item.SubItems.Add($row.Value)
                $null = $item.SubItems.Add($row.Detail)
                $item.ToolTipText = $text
            }
            $status.Text = ('{0} 项 · 只读快照，数据仅在本机显示' -f $list.Items.Count)
        } finally {
            $list.EndUpdate()
        }
    }
    $reload = {
        $form.UseWaitCursor = $true
        try {
            $list.Tag = @(Get-AssistRows $section.Text $session)
            & $render
        } catch {
            $list.Tag = @()
            $list.Items.Clear()
            $status.Text = '无法读取此类别，请检查当前会话是否支持。其他类别可继续使用。'
        } finally {
            $form.UseWaitCursor = $false
        }
    }
    $form.Add_Shown($reload)
    $section.Add_SelectedIndexChanged({ $list.Tag = @(); $filter.Clear(); & $reload })
    $filter.Add_TextChanged($render)
    $refresh.Add_Click($reload)
    $launch.Add_Click({
        try {
            Open-QuickAssist
        } catch {
            $null = [System.Windows.Forms.MessageBox]::Show($form,
                '请按 Ctrl + Windows + Q 或从开始菜单打开快速助手。若未安装，请联系管理员或从 Microsoft Store 安装。',
                '无法自动打开快速助手')
        }
    })
    try { $null = $form.ShowDialog() } finally { $form.Dispose() }
}

if ($MyInvocation.InvocationName -ne '.') { Show-AssistWindow }
