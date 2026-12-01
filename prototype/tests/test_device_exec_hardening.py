"""Offline regression checks for the device and standalone execution boundaries."""
import asyncio
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from html.parser import HTMLParser
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

PROTOTYPE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROTOTYPE))
import device_web
import exec_server as ex


class DeviceAccessTests(unittest.IsolatedAsyncioTestCase):
    async def request(self, owner, method, path, headers=""):
        reader = asyncio.StreamReader()
        reader.feed_data((f"{method} {path} HTTP/1.1\r\nHost: localhost:18770\r\n"
                          + headers + "\r\n").encode())
        reader.feed_eof()
        writer = Mock(wait_closed=AsyncMock())
        writer.get_extra_info.side_effect = {
            "sockname": ("127.0.0.1", 18770), "peername": ("127.0.0.1", 53100)
        }.get
        state = device_web.DeviceState()
        api = device_web.DeviceWebApi(state, 18770, Mock(return_value={}))
        with patch.object(device_web, "same_user_connection", return_value=owner) as check:
            await api.handle(reader, writer)
            check.assert_called_once_with(("127.0.0.1", 18770), ("127.0.0.1", 53100))
        return int(writer.write.call_args.args[0].split()[1]), state

    async def test_other_account_denied_for_reads_and_writes(self):
        headers = "Origin: http://localhost:18770\r\nX-Local-Config: 1\r\n"
        for name in ("config", "info", "status", "browse", "autostart"):
            status, _ = await self.request(False, "GET", "/api/local/" + name)
            self.assertEqual(status, 403, name)
        for name in ("config", "exit", "autostart"):
            status, state = await self.request(False, "POST", "/api/local/" + name, headers)
            self.assertEqual(status, 403, name)
            self.assertFalse(state.shutdown)

    async def test_owner_still_requires_csrf(self):
        status, _ = await self.request(True, "GET", "/api/local/config")
        self.assertEqual(status, 200)
        for headers in ("Origin: http://localhost:18770\r\n",
                        "Origin: https://example.invalid\r\nX-Local-Config: 1\r\n"):
            status, state = await self.request(True, "POST", "/api/local/exit", headers)
            self.assertEqual(status, 403)
            self.assertFalse(state.shutdown)
        status, state = await self.request(True, "POST", "/api/local/exit",
                                          "X-Local-Config: 1\r\nOrigin: http://localhost:18770\r\n")
        self.assertEqual(status, 200)
        self.assertTrue(state.shutdown)

    @unittest.skipUnless(hasattr(os, "geteuid"), "POSIX UID")
    def test_kernel_uid_must_match_client_side_of_connection(self):
        import socket
        import struct
        addr = "%08X" % struct.unpack("=I", socket.inet_aton("127.0.0.1"))[0]
        server, client = f"{addr}:4952", f"{addr}:CF6C"
        def identifies(uid):
            rows = (f"0: {server} {client} 01 0 0 0 {os.geteuid()}\n"
                    f"1: {client} {server} 01 0 0 0 {uid}\n")
            with patch.object(sys, "platform", "linux"), patch("builtins.open", return_value=io.StringIO(rows)):
                return device_web.same_user_connection(("127.0.0.1", 18770), ("127.0.0.1", 53100))
        self.assertFalse(identifies(os.geteuid() + 1))
        self.assertTrue(identifies(os.geteuid()))

    @unittest.skipUnless(hasattr(os, "geteuid"), "POSIX UID")
    def test_mac_socket_must_belong_to_owner_process(self):
        endpoint = b"n127.0.0.1:53100->127.0.0.1:18770"
        for uid, accepted in ((os.geteuid(), True), (os.geteuid() + 1, False)):
            rows = [b"p42", b"u" + str(uid).encode(), endpoint]
            reply = Mock(returncode=0, stdout=b"\n".join(rows))
            with patch.object(sys, "platform", "darwin"), patch.object(subprocess, "run", return_value=reply):
                self.assertEqual(device_web.same_user_connection(("127.0.0.1", 18770),
                                                                  ("127.0.0.1", 53100)), accepted)

    def test_old_key_without_endpoint_requires_pairing(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "private/device.json"
            state = device_web.DeviceState(config={"key": "fixture"}, config_path=str(path))
            api = device_web.DeviceWebApi(state, 18770, dict)
            api._save_config({"server_url": "wss://new.invalid"})
            self.assertFalse(state.config["key"])

    async def test_legacy_config_migrates_and_unpaired_device_never_connects(self):
        # 配置与连接状态机均用真实模块，WebSocket 依赖在离线测试中替换。
        client = Mock()
        modules = {"websockets": Mock(), "websockets.asyncio": Mock(),
                   "websockets.asyncio.client": client}
        spec = importlib.util.spec_from_file_location("device_fixture", PROTOTYPE / "ws_remote/device.py")
        device = importlib.util.module_from_spec(spec)
        with patch.dict(sys.modules, modules):
            spec.loader.exec_module(device)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            legacy = root / "legacy"
            ex.private_directory(legacy)
            old = legacy / "device.json"
            ex.write_private_text(old, json.dumps({"server_url": "wss://old.invalid", "key": "fixture",
                                                   "device_id": "device"}))
            new = root / "private/device.json"
            state = device_web.DeviceState(config=device.load_config(new, (legacy,)), config_path=str(new))
            self.assertEqual(state.config, json.loads(new.read_text()))
            api = device_web.DeviceWebApi(state, 18770, dict)
            api._save_config({"server_url": "wss://new.invalid"})
            await device.run(state, once=True)
            client.connect.assert_not_called()

    def test_server_change_persists_unpaired_config_before_reconnect(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "private/device.json"
            state = device_web.DeviceState(config_path=str(path))
            api = device_web.DeviceWebApi(state, 18770, lambda: {})
            api._save_config({"server_url": "wss://one.invalid", "device_id": "fixture", "key": "synthetic-A"})
            api._save_config({"display_name": "new", "key": ""})
            self.assertEqual(state.config["key"], "synthetic-A")
            api._save_config({"server_url": "wss://two.invalid", "key": "synthetic-A"})
            self.assertFalse(state.public()["configured"])
            self.assertEqual(json.loads(path.read_text())["key"], "")
            self.assertEqual(state.status, "unconfigured")
            api._save_config({"key": "synthetic-B"})
            self.assertTrue(state.public()["configured"])
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
            else:
                ex.private_path(path, restrict=False)
                ex.private_path(path.parent, directory=True, restrict=False)


class ExecutionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.jobs = root / "jobs"
        self.bin = root / ("diagnostic.exe" if os.name == "nt" else "diagnostic")
        self.bin.touch(mode=0o700)
        self.executor = ex.Executor(allowlist=[str(self.bin)])
        self.terminate = self.enterContext(patch.object(self.executor, "_terminate_tree"))
        self.enterContext(patch.object(ex, "JOB_ROOT", str(self.jobs)))
        self.proc = Mock(pid=123, returncode=0)
        self.proc.poll.return_value = 0
        original = subprocess.Popen
        self.spawn = self.enterContext(patch.object(subprocess, "Popen"))
        def launch(argv, *args, **kwargs):
            if argv[0] == str(self.bin.resolve()):
                return self.proc
            return original(argv, *args, **kwargs)
        self.spawn.side_effect = launch

    def test_both_launch_paths_use_bound_absolute_image(self):
        self.assertTrue(self.executor.exec_command([self.bin.name])["ok"])
        job = self.executor.start_job([self.bin.name])
        self.assertTrue(job["ok"])
        attempts = [call.args[0][0] for call in self.spawn.call_args_list
                    if call.kwargs.get("stdin") == subprocess.DEVNULL and call.args[0][0] == str(self.bin.resolve())]
        self.assertEqual(attempts, [str(self.bin.resolve())] * 2)
        other = self.bin.parent / "elsewhere" / self.bin.name
        self.assertFalse(self.executor.exec_command([str(other)])["ok"])
        self.assertFalse(self.executor.start_job([str(other)])["ok"])
        for name in ("stdout.txt", "stderr.txt"):
            path = self.jobs / job["job_id"] / name
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
            else:
                ex.private_path(path, restrict=False)

    def test_explicit_windows_allowlist_never_expands(self):
        self.assertEqual(ex.normalize_allowlist(["whoami"], windows_mode=True), {"whoami"})
        for platform in (True, False):
            self.assertEqual(ex.normalize_allowlist([], windows_mode=platform), set())
        with patch.dict(os.environ, {"EXEC_ALLOWLIST": ""}):
            self.assertEqual(ex.Executor().allowlist, set())
        only = ex.Executor(allowlist=["whoami"], windows_mode=True)
        for name in ("cmd", "powershell"):
            with self.assertRaises(ValueError):
                only._prepare([name])

    def test_shared_http_identity_controls_read_and_cancel(self):
        rpc = ex.McpServer(self.executor)
        callers = ex.CallerIdentities('{"first":"fixture-a","second":"fixture-b"}', "shared")
        def call(token, tool, arguments):
            message = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": {"name": tool, "arguments": arguments}}
            body = json.dumps(message).encode()
            h = object.__new__(ex._HttpHandler)
            h.server = SimpleNamespace(expected_token="shared", callers=callers, mcp_server=rpc,
                                       rate_limiter=ex.RateLimiter(0))
            h.headers = {"Authorization": "Bearer shared", "Content-Length": str(len(body)),
                         "X-Exec-Caller-Token": token}
            h.path, h.rfile, h.client_address = "/mcp", io.BytesIO(body), ("127.0.0.1", 1)
            h._send_json = Mock()
            h.do_POST()
            status, result = h._send_json.call_args.args
            return status, json.loads(result["result"]["content"][0]["text"]) if status == 200 else result
        self.assertEqual(call("", "start_job", {"command": [self.bin.name]})[0], 401)
        _, job = call("fixture-a", "start_job", {"command": [self.bin.name]})
        args = {"job_id": job["job_id"], "caller": "first"}
        for tool in ("query_job", "cancel_job"):
            _, denied = call("fixture-b", tool, args)
            self.assertFalse(denied["ok"])
            self.assertNotIn("stdout", denied)
        self.terminate.assert_not_called()
        self.assertTrue(call("fixture-a", "query_job", args)[1]["ok"])
        self.assertTrue(call("fixture-a", "cancel_job", args)[1]["ok"])
        self.assertEqual(ex.CallerIdentities(None, "shared").identify({}), "local")


class AdminViewTests(unittest.TestCase):
    def test_user_management_only_mounts_for_admin(self):
        page = (PROTOTYPE / "ws_remote/ui/admin.html").read_text()
        class Markup(HTMLParser):
            ids = set()
            def handle_starttag(self, tag, attrs):
                self.ids.add(dict(attrs).get("id"))
        dom = Markup()
        dom.feed(page)
        self.assertTrue(dom.ids.isdisjoint({"nav-users", "view-users", "btn-user-create", "users-retry"}))
        script = re.findall(r"<script>(.*?)</script>", page, re.S)[-1]
        self.assertIn("if (currentRole === 'admin') mountUserManagement();", script)
        mount = script[script.index("function mountUserManagement"):script.index("async function loadUsers")]
        self.assertIn("on: { click: openUserCreateModal }", mount)
        self.assertIn("on: { click: loadUsers }", mount)
        self.assertNotIn("openUserCreateModal);", script)
        node = shutil.which("node")
        if node:
            harness = """
                let created = [], attached = [];
                function $(id) { return id === 'view-downloads' ? { before: n => attached.push(n) } : null; }
                function el(tag, opts) { created.push(opts); return { insertAdjacentHTML() {} }; }
                const document = {querySelector: () => ({before: n => attached.push(n)})};
                function openUserCreateModal() {} function loadUsers() {}
                let currentRole = 'user';
            """ + mount + """
                mountUserManagement();
                if (created.length || attached.length) throw Error('ordinary user received controls');
                currentRole = 'admin'; mountUserManagement();
                if (attached.length !== 2 || !created.some(n => n.on?.click === openUserCreateModal))
                    throw Error('admin controls missing');
            """
            subprocess.run([node, "-e", harness], check=True, capture_output=True)


class WindowsAclTrustTests(unittest.TestCase):
    """Windows ACL 的主体判定：属主自身标识不能被当成「别人」。"""

    def setUp(self):
        self.me = "S-1-5-21-111-222-333-1001"
        self.trusted = ex._WIN_TRUSTED_FIXED | {self.me}

    def test_owner_placeholders_are_not_other_users(self):
        # 新建目录默认 DACL 会带 OWNER RIGHTS 全权；CREATOR OWNER 同为属主占位。
        self.assertFalse(ex.win_untrusted_writer("S-1-3-4", self.trusted))
        self.assertFalse(ex.win_untrusted_writer("S-1-3-0", self.trusted))
        self.assertFalse(ex.win_untrusted_writer("S-1-5-18", self.trusted))
        self.assertFalse(ex.win_untrusted_writer("S-1-5-32-544", self.trusted))
        self.assertFalse(ex.win_untrusted_writer(self.me, self.trusted))

    def test_other_local_users_and_shared_groups_are_other_users(self):
        for sid in ("S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-4",
                    "S-1-5-21-111-222-333-1002"):
            self.assertTrue(ex.win_untrusted_writer(sid, self.trusted), sid)

    def test_unparsable_sid_fails_closed(self):
        self.assertTrue(ex.win_untrusted_writer("", self.trusted))


if __name__ == "__main__":
    unittest.main()
