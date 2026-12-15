"""Checks for the local Windows diagnostics console. Never opens a real assistance session."""
import codecs
import os
from pathlib import Path
import re
import shutil
import subprocess
import unittest


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'packaging/windows-assist.ps1'
PS = shutil.which('pwsh') or (shutil.which('powershell.exe') if os.name == 'nt' else None)


class AssistContract(unittest.TestCase):
    def test_local_only(self):
        self.assertTrue(SCRIPT.read_bytes().startswith(codecs.BOM_UTF8))
        source = SCRIPT.read_text(encoding='utf-8-sig')
        self.assertIn('Test-AssistDesktop ([Environment]::UserInteractive)', source)
        self.assertEqual(source.count('Start-Process '), 1)
        self.assertEqual(source.count('Open-QuickAssist'), 2)
        self.assertRegex(source, r'(?s)\$launch\.Add_Click\(\{\s*try\s*\{\s*Open-QuickAssist\s*\}')
        self.assertNotRegex(source, re.compile(
            r'(?i)invoke-(?:restmethod|webrequest|expression)|https?://|Get-Clipboard|'
            r'CopyFromScreen|SendKeys|SendInput|Set-ExecutionPolicy|Set-Content|device\.json'))


@unittest.skipUnless(PS, 'Run with Windows PowerShell or PowerShell Core in PATH')
class AssistBehavior(unittest.TestCase):
    def run_ps(self, code):
        # Source from the repository root. Stubs in these tests only replace read-only
        # probes and the native launcher, and expire with each PowerShell process.
        result = subprocess.run(
            [PS, '-NoLogo', '-NoProfile', '-NonInteractive', '-Command',
             "$ErrorActionPreference = 'Stop'\n. ./packaging/windows-assist.ps1\n" + code],
            cwd=ROOT, timeout=25, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            env={**os.environ, 'POWERSHELL_TELEMETRY_OPTOUT': '1'})
        self.assertEqual(result.returncode, 0, result.stdout.decode(errors='replace'))

    def test_interactive_desktop_only(self):
        self.run_ps("""
            if (Test-AssistDesktop $true 0) { throw 'Session 0' }
            if (Test-AssistDesktop $false 3) { throw 'No desktop' }
            if (-not (Test-AssistDesktop $true 1)) { throw 'Normal user excluded' }
        """)

    def test_only_expected_native_app_is_launched(self):
        self.run_ps(r"""
            $expected = 'MicrosoftCorporationII.QuickAssist_8wekyb3d8bbwe!App'
            function Get-StartApps {
                [pscustomobject]@{ AppID='Other.QuickAssist_8wekyb3d8bbwe!App' }
                [pscustomobject]@{ AppID=($expected + ' extra') }
                [pscustomobject]@{ AppID=$expected }
            }
            function Join-Path($Dir, $Name) { 'stub/' + $Name }
            function Start-Process($FilePath, $ArgumentList) {
                if ($FilePath -ne 'stub/explorer.exe') { throw 'unexpected launcher' }
                if ($ArgumentList -ne ('shell:AppsFolder\' + $expected)) { throw 'unexpected app' }
                'ok'
            }
            if ((Open-QuickAssist) -ne 'ok') { throw 'not started' }
            function Get-StartApps { [pscustomobject]@{ AppID='fake' } }
            $missing = $false
            try { Open-QuickAssist } catch { $missing = $true }
            if (-not $missing) { throw 'invalid app accepted' }
        """)

    def test_filter_and_failing_probe(self):
        self.run_ps("""
            if (-not (Test-AssistMatch 'Editor [Example]' '[ex')) { throw 'literal filter' }
            if (Test-AssistMatch 'Editor' '.*') { throw 'filter interpreted as regex' }
            if (-not (Test-AssistMatch 'Editor' '')) { throw 'empty filter' }
            function Get-Service {
                [CmdletBinding()]param()
                Write-Error 'restricted'
                [pscustomobject]@{ Name='Visible'; Status='Running'; DisplayName='Accessible' }
            }
            $rows = @(Get-AssistRows '服务' 4)
            if ($rows.Count -ne 2 -or $rows[1].Name -ne 'Visible') { throw 'incomplete service list' }
        """)

    def test_snapshots(self):
        self.run_ps("""
            function Get-Process {
                [pscustomobject]@{ ProcessName='Editor'; SessionId=4; Id=123; MainWindowHandle=1; MainWindowTitle='Visible'; WorkingSet64=1MB }
                [pscustomobject]@{ ProcessName='Offline'; SessionId=0; Id=124; MainWindowHandle=1; MainWindowTitle='Hidden'; WorkingSet64=2MB }
                [pscustomobject]@{ ProcessName='Task'; SessionId=4; Id=125; MainWindowHandle=0; MainWindowTitle=''; WorkingSet64=3MB }
            }
            function Get-Service { [pscustomobject]@{ Name='Service'; Status='Running'; DisplayName='Demo' } }
            function Get-StartApps { [pscustomobject]@{ Name='App'; AppID='test' } }
            function Get-AssistScreens {
                [pscustomobject]@{ DeviceName='Screen'; Primary=$true
                    Bounds=[pscustomobject]@{ Width=1920; Height=1080; Location='0,0' } }
            }
            $windows = @(Get-AssistRows '窗口' 4)
            if ($windows.Count -ne 1 -or $windows[0].Detail -ne 'Visible') { throw 'window session filter' }
            if (@(Get-AssistRows '进程' 4)[0].Name -ne 'Task') { throw 'process sort' }
            if ((Get-AssistRows '应用' 4).Detail -ne 'test') { throw 'app probe' }
            if ((Get-AssistRows '服务' 4).Value -ne 'Running') { throw 'service probe' }
            if ((Get-AssistRows '显示器' 4).Value -ne '1920 × 1080') { throw 'display size' }
            if (@(Get-AssistRows '环境' 4).Count -lt 7) { throw 'tools missing' }
        """)
