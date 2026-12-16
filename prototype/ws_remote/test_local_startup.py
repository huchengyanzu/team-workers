"""Local settings only. Use a temporary plist and an in-memory Windows registry."""
import asyncio
import json
from pathlib import Path
import plistlib
import runpy
import sys
import tempfile
import unittest
from unittest.mock import patch, Mock, AsyncMock
from contextlib import nullcontext

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import device_web as web
from desktop_session import DesktopBroker


class Registry:
    HKEY_CURRENT_USER = "test"
    KEY_READ = 1
    KEY_WRITE = 2
    KEY_SET_VALUE = 4
    REG_SZ = 1

    def __init__(self):
        self.values = {}

    def CreateKeyEx(self, root, path, reserved, access):
        return nullcontext(root + "\\" + path)

    OpenKey = CreateKeyEx

    def QueryValueEx(self, key, name):
        if (key, name) not in self.values:
            raise FileNotFoundError()
        return self.values[key, name], self.REG_SZ

    def SetValueEx(self, key, name, reserved, kind, value):
        self.values[key, name] = value

    def DeleteValue(self, key, name):
        self.values.pop((key, name), None)


class LocalStartup(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.state = web.DeviceState(config_path="配置 & 文件.json", status="online", conn=object())
        self.api = web.DeviceWebApi(self.state, 18774, None)

    def windows(self):
        self.state.desk = DesktopBroker()
        self.reg = Registry()
        self.enterContext(patch.dict(sys.modules, winreg=self.reg))
        self.enterContext(patch.object(sys, "platform", "win32"))
        self.enterContext(patch.object(sys, "frozen", True, create=True))
        self.enterContext(patch.object(sys, "executable", r"C:\Test App\device.exe"))

    async def request(self, path, data, origin="http://localhost:18774"):
        reader = asyncio.StreamReader()
        body = json.dumps(data).encode()
        reader.feed_data((
            f"POST /api/local/{path} HTTP/1.1\r\nHost: localhost:18774\r\nOrigin: {origin}\r\n"
            f"X-Local-Config: 1\r\nContent-Length: {len(body)}\r\n\r\n"
        ).encode() + body)
        reader.feed_eof()
        writer = Mock(wait_closed=AsyncMock())
        with patch.object(web, "same_user_connection", return_value=True):
            await self.api.handle(reader, writer)
        head, data = writer.write.call_args.args[0].split(b"\r\n\r\n", 1)
        return int(head.split()[1]), json.loads(data)

    def test_device_import_without_mac_plist_dependencies(self):
        # Frozen Windows distributions do not include the macOS plist parser's native DLL.
        with patch.dict(sys.modules, {"plistlib": None, "xml.parsers.expat": None, "pyexpat": None}):
            runpy.run_path(web.__file__)

    async def test_windows_independent_login_switches(self):
        self.windows()
        for target, enabled, client, panel in [
            ("assistant", True, False, True), ("device", True, True, True),
            ("assistant", False, True, False), ("device", False, False, False),
        ]:
            code, result = await self.request("autostart", dict(target=target, enabled=enabled))
            self.assertEqual(code, 200, result)
            self.assertIs(result["enabled"], client)
            self.assertIs(result["assistant_enabled"], panel)
        for invalid in ({"enabled": "false"}, {}, {"target": "other", "enabled": True}):
            self.assertEqual((await self.request("autostart", invalid))[0], 400)
        self.assertEqual(self.reg.values, {})

    async def test_browser_opens_fixed_chooser_without_sharing(self):
        self.windows()
        self.assertEqual((await self.request("windesk", {}, "https://example.invalid"))[0], 403)
        self.assertFalse(self.reg.values)
        with patch.object(web.subprocess, "Popen") as start:
            code, data = await self.request("windesk", {"port": 9999, "args": "untrusted"})
            start.assert_not_called()
        self.assertEqual((code, data.get("open_in_browser")), (200, True))
        cmd = next(value for (key, name), value in self.reg.values.items() if key.endswith("command"))
        self.assertEqual(cmd, r'"C:\Test App\device.exe" --desktop-assistant --web-port 18774')
        self.assertIsNone(self.state.desk.link)
        self.assertFalse(self.api._win_enabled("device"))
        self.assertFalse(self.api._win_enabled("assistant"))
        self.state.desk.link = Mock()
        self.assertTrue((await self.request("windesk", {}))[1]["already_open"])
        self.state.conn = None
        self.assertEqual((await self.request("windesk", {}))[0], 409)

    async def test_login_agent_does_not_stop_or_relaunch_live_client(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(sys, "platform", "darwin"), \
                patch.object(Path, "home", return_value=Path(folder)), \
                patch.object(web.subprocess, "run") as run:
            plist = self.api._mac_plist()
            conn = self.state.conn
            self.assertFalse(self.api._autostart_status()["enabled"])
            for enabled in (True, True, False, False):
                code, result = await self.request("autostart", {"enabled": enabled})
                self.assertEqual(code, 200, result)
                self.assertEqual(plist.exists(), enabled)
                self.assertIs(self.state.conn, conn)
                if enabled:
                    data = plistlib.loads(plist.read_bytes())
                    self.assertTrue(data["RunAtLoad"])
                    self.assertFalse(data["KeepAlive"])
                    self.assertEqual(data["ProgramArguments"][-5:],
                                     ["--config", self.state.config_path, "--web-port", "18774", "--no-browser"])
            self.assertFalse(self.state.shutdown)
            run.assert_not_called()

    def test_failed_replace_preserves_old_agent(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(sys, "platform", "darwin"), \
                patch.object(Path, "home", return_value=Path(folder)):
            plist = self.api._mac_plist()
            plist.parent.mkdir(parents=True)
            plist.write_bytes(b"<bad plist")
            self.assertIn("损坏", self.api._autostart_status()["hint"])
            with patch.object(Path, "replace", side_effect=PermissionError("read only")):
                self.assertFalse(self.api._set_autostart(True)["ok"])
            self.assertEqual(plist.read_bytes(), b"<bad plist")
            self.assertEqual(list(plist.parent.iterdir()), [plist])
