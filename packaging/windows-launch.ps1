# Run locally in a signed-in user's PowerShell session. No stored credentials or auto-start changes.
[CmdletBinding()]
param(
    [ValidateSet('normal', 'desktop', 'admin', 'assistant')]
    [string]$Mode = 'normal',
    [ValidateRange(1,65535)]
    [int]$WebPort = 18770
)
$ErrorActionPreference = 'Stop'
$exe = Join-Path $PSScriptRoot 'team-workers-device-win.exe'
$cfg = Join-Path $PSScriptRoot 'device.json'
$files = @($exe)
if ($Mode -ne 'assistant') { $files += $cfg }
foreach ($file in $files) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "Missing $file" }
}
if (-not [Environment]::UserInteractive -or (Get-Process -Id $PID).SessionId -eq 0) {
    throw 'Run from the signed-in desktop. Session 0 cannot host interactive windows.'
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
$admin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($Mode -ne 'admin' -and $admin) {
    throw 'Open a non-elevated PowerShell to launch normal or desktop mode.'
}
if ($Mode -eq 'assistant') {
    & $exe --desktop-assistant --web-port $WebPort
    if ($LASTEXITCODE -ne 0) { throw 'Could not attach to the local background device.' }
    return
}
$session = (Get-Process -Id $PID).SessionId
$existing = Get-Process -Name 'team-workers-device-win' -ErrorAction SilentlyContinue |
    Where-Object { $_.Path -eq $exe -and ($_.SessionId -eq $session -or $_.SessionId -eq 0) }
if ($existing | Where-Object { $_.SessionId -eq 0 }) {
    throw 'The device is running in Session 0. Use -Mode assistant to share a test window.'
}
if ($existing) {
    throw 'Close this device client in the current session before switching modes.'
}
$options = @{
    FilePath = $exe
    WorkingDirectory = $PSScriptRoot
    ArgumentList = @('--config', ('"' + $cfg + '"'), '--no-browser')
    PassThru = $true
}
if ($Mode -eq 'admin') {
    Write-Warning 'All permitted commands will run elevated until this client exits. Close it after maintenance.'
    $options.ArgumentList += '--no-web'
    if (-not $admin) {
        $options.Verb = 'RunAs'
    } elseif ((Read-Host 'Type ADMIN to start this maintenance session') -cne 'ADMIN') {
        return
    }
}
$client = Start-Process @options
Write-Host "Started $Mode client, process $($client.Id). Verify using remote.py context."
