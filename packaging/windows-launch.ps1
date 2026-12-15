# Run locally in a signed-in user's PowerShell session. No stored credentials or auto-start changes.
[CmdletBinding()]
param(
    [ValidateSet('normal', 'desktop', 'admin')]
    [string]$Mode = 'normal'
)
$ErrorActionPreference = 'Stop'
$exe = Join-Path $PSScriptRoot 'team-workers-device-win.exe'
$cfg = Join-Path $PSScriptRoot 'device.json'
foreach ($file in @($exe, $cfg)) {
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
$session = (Get-Process -Id $PID).SessionId
$existing = Get-Process -Name 'team-workers-device-win' -ErrorAction SilentlyContinue |
    Where-Object { $_.SessionId -eq $session -and $_.Path -eq $exe }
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
