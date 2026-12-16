"""Local Hub, real WS, real loopback IPC and a simulated foreground app. No OS input."""

import asyncio
import importlib.util
import struct
import unittest
from unittest.mock import AsyncMock, Mock, patch

import test_operations as ops
import desktop_session as ds
from test_windesk import NativeFixture
from windesk import WinDesk
from execution_context import windows_context

BACKGROUND = windows_context(0, True, False)
DESKTOP = windows_context(3, False, True)


async def eventually(predicate):
    for _ in range(200):
        if predicate():
            return
        await asyncio.sleep(0.025)
    raise AssertionError("state transition timed out")


class DesktopFixture(WinDesk):
    def __init__(self, phase):
        super().__init__()
        self.phase = phase
        self.installed = True
        self.native = NativeFixture()
        self.opened = None

    def open_local(self, *, device_id):
        self.opened = device_id
        self._proc = self.native
        return {"ok": True}

    def request(self, args):
        if self.phase != "sharing":
            if args != {"op": "status"}:
                raise AssertionError("unexpected input before consent")
            return {"ok": True, "state": self.phase}
        return super().request(args)


class SessionTests(unittest.IsolatedAsyncioTestCase):
    cli = ops.Operations.cli

    async def asyncSetUp(self):
        self.desk = ds.DesktopBroker()
        self.state = None
        self.clients = []
        original = ops.device.DeviceState

        def state(**kw):
            if not self.state:
                self.state = original(desk=self.desk, **kw)
                return self.state
            return original(**kw)

        self.enterContext(patch.object(ops.device, "execution_context", return_value=BACKGROUND))
        self.enterContext(patch("windesk.execution_context", return_value=DESKTOP))
        self.enterContext(patch.object(ds, "execution_context", return_value=DESKTOP))
        self.owner = self.enterContext(patch("device_web.same_user_connection", return_value=True))
        self.peer = self.enterContext(patch("device_web.peer_session", return_value=3))
        self.host = self.enterContext(patch.object(ds, "peer_session", return_value=0))
        with patch.object(ops.device, "DeviceState", side_effect=state):
            await ops.Operations.asyncSetUp(self)
        self.addAsyncCleanup(self.hub.workflows.close)
        self.did = self.state.config["device_id"]
        self.conn = self.hub.conns[self.did]
        api = ops.device.DeviceWebApi(self.state, 0, ops.device.collect_info)
        server = await asyncio.start_server(api.handle, "127.0.0.1", 0)
        self.port = api.port = server.sockets[0].getsockname()[1]
        self.addAsyncCleanup(server.wait_closed)
        self.addCleanup(server.close)
        self.addAsyncCleanup(self.finish)

    async def finish(self):
        self.desk.close()
        for task in self.clients:
            if not task.done():
                task.cancel()
        await asyncio.gather(*self.clients, return_exceptions=True)

    def phase(self):
        return self.conn.info["windesk"]["assistant"]

    async def connect(self, phase="sharing"):
        gui = DesktopFixture(phase)
        task = asyncio.create_task(ds.run_assistant(gui, self.port))
        self.clients.append(task)
        await eventually(lambda: task.done() or (gui.opened and self.phase() == phase))
        if task.done():
            await task
        self.assertEqual(gui.opened, self.did)
        return gui

    async def test_live_status_and_detach(self):
        initial = await self.cli("windesk", "status", self.did)
        self.assertEqual(initial["state"], "waiting")
        self.assertFalse(initial["interactive"])
        attempt = dict(op="invoke", frame="d" * 32, key="a" * 64)
        code, error = await self.hub.windesk(self.did, attempt, 1)
        self.assertEqual((code, error["error_code"]), (409, "assistant_waiting"))
        gui = await self.connect("selecting")
        code, error = await self.hub.windesk(self.did, attempt, 1)
        self.assertEqual((code, error["error_code"]), (409, "window_pending"))
        self.assertNotIn("desktop", self.conn.info["execution"]["modes"])
        self.assertFalse(self.conn.info["windesk"]["interactive"])
        self.assertFalse(self.desk.request({"op": "exec", "command": ["echo"]})["ok"])
        self.assertFalse(gui.native.commands)
        gui.phase = "sharing"
        await eventually(lambda: self.phase() == "sharing")
        status = await self.cli("windesk", "status", self.did)
        self.assertEqual((status["state"], status["desktop_session_id"]), ("sharing", 3))
        self.assertIs(self.conn, self.hub.conns[self.did])
        gui.phase = "locked"
        await eventually(lambda: self.phase() == "waiting")
        self.assertTrue(self.clients[0].done())
        self.assertEqual(gui.native.returncode, 1)
        self.assertFalse(self.conn.info["windesk"]["interactive"])
        self.assertIs(self.conn, self.hub.conns[self.did])

    async def test_second_assistant_cannot_replace_first(self):
        first = await self.connect()
        second = DesktopFixture("sharing")
        with self.assertRaises(RuntimeError):
            await ds.run_assistant(second, self.port)
        self.assertIsNone(second.opened)
        self.assertIsNone(first.native.returncode)
        self.assertEqual(self.phase(), "sharing")

    async def test_wrong_account_or_session_rejected(self):
        for check, bad in ((self.owner, False), (self.peer, None), (self.host, None)):
            with self.subTest(check=check):
                previous = check.return_value
                check.return_value = bad
                gui = DesktopFixture("sharing")
                with self.assertRaises(RuntimeError):
                    await ds.run_assistant(gui, self.port)
                self.assertIsNone(gui.opened)
                self.assertIsNone(self.desk.link)
                check.return_value = previous

    async def test_browser_cannot_open_a_session(self):
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
        try:
            writer.write(
                (
                    f"POST {ds.ENDPOINT} HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\n"
                    f"Connection: Upgrade\r\nUpgrade: {ds.PROTOCOL}\r\nX-Local-Config: 1\r\n"
                    f"Origin: http://127.0.0.1:{self.port}\r\nContent-Length: 0\r\n\r\n"
                ).encode()
            )
            await writer.drain()
            self.assertIn(b"403", await asyncio.wait_for(reader.readline(), 2))
            self.peer.assert_not_called()
            self.assertIsNone(self.desk.link)
        finally:
            writer.close()
            await writer.wait_closed()

    async def test_unavailable_desktops(self):
        for context in (BACKGROUND, windows_context(1, True, True), windows_context(3, False, False)):
            with patch.object(ds, "execution_context", return_value=context):
                with self.assertRaises(RuntimeError):
                    await ds.run_assistant(DesktopFixture("sharing"), self.port)
        self.host.assert_not_called()

    async def test_disconnect_does_not_restore_previous_grant(self):
        gui = await self.connect()
        await self.state.conn.close()
        await eventually(lambda: self.desk.link is None and gui.native.returncode is not None)
        self.assertEqual(self.desk.info(BACKGROUND)["assistant"], "waiting")
        self.assertFalse(self.desk.request(dict(op="invoke", frame="d" * 32, key="a" * 64))["ok"])

    async def test_background_job_survives_user_exit(self):
        gui = await self.connect()
        code, job = await self.hub.dispatch_task(self.did, "start_job", {"command": ["sleep", "1"]}, 1)
        self.assertEqual(code, 200)
        job_id = job["result"]["job_id"]
        gui.phase = "idle"
        await eventually(lambda: self.phase() == "waiting")
        for _ in range(30):
            code, result = await self.hub.poll_job(self.did, 1, job_id)
            if result.get("status") != "running":
                break
            await asyncio.sleep(0.1)
        self.assertEqual(code, 200)
        self.assertEqual(result["exit_code"], 0)
        self.assertIs(self.conn, self.hub.conns[self.did])
        self.assertTrue(all(request["op"] == "status" for request in gui.native.commands))

    @unittest.skipUnless(importlib.util.find_spec("cryptography"), "optional Skill dependency")
    async def test_encrypted_window_and_single_use_receipt(self):
        gui = await self.connect()
        out = self.root / "window.png"
        result = await self.cli("windesk", "shot", self.did, "--out", out)
        self.assertGreater(result["blocks"], 1)
        self.assertEqual(out.read_bytes(), gui.native.png)
        cmd = ("windesk", "invoke", self.did, "--name", "测试", "--frame", result["frame"])
        self.assertTrue((await self.cli(*cmd))["ok"])
        await self.cli(*cmd, code=1)
        self.assertFalse(self.hub._q("SELECT * FROM tasks"))


class ProtocolTests(unittest.IsolatedAsyncioTestCase):
    async def test_only_one_external_request_can_wait_for_a_poll(self):
        broker = ds.DesktopBroker()
        writer = Mock()
        writer.is_closing.return_value = False
        writer.drain = AsyncMock()
        reader = asyncio.StreamReader()
        link = broker.link = ds._Link(reader, writer, 3)
        async with link.lock:
            first = asyncio.create_task(broker._request(link, {"op": "status"}))
            await asyncio.sleep(0)
            busy = await broker._request(link, {"op": "status"})
            self.assertEqual(busy["error"], "WinDesk busy")
            writer.write.assert_not_called()
        body = b'{"ok":true,"state":"sharing"}'
        reader.feed_data(struct.pack(">I", len(body)) + body)
        self.assertEqual((await first)["assistant"], "sharing")
        writer.write.assert_called_once()
        self.assertFalse(link.inflight)

    async def test_invalidated_link_discards_in_progress_reply(self):
        broker = ds.DesktopBroker()
        writer = Mock()
        writer.is_closing.return_value = False
        writer.drain = AsyncMock()
        reader = asyncio.StreamReader()
        link = broker.link = ds._Link(reader, writer, 3)
        request = asyncio.create_task(broker._request(link, {"op": "status"}))
        await asyncio.sleep(0)
        broker.close()
        body = b'{"ok":true,"state":"sharing"}'
        reader.feed_data(struct.pack(">I", len(body)) + body)
        self.assertEqual(await request, ds.ENDED)
        self.assertEqual(broker.info(None)["assistant"], "waiting")

    async def test_bad_frames(self):
        for data in (b"[]", b"null", b"\x80", b"x" * 2049):
            reader = asyncio.StreamReader()
            reader.feed_data(struct.pack(">I", len(data)) + data)
            with self.assertRaises(ValueError):
                await ds._read(reader, ds.MAX_REQUEST)

    def test_mode_never_loads_config_or_starts_hub(self):
        with (
            patch.object(ops.device, "resolve_default_config") as resolve,
            patch.object(ops.device, "load_config") as load,
            patch.object(ops.device, "run") as run,
            patch("sys.argv", ["device", "--desktop-assistant"]),
            patch.object(ds, "execution_context", return_value=BACKGROUND),
        ):
            with self.assertRaisesRegex(SystemExit, "后台会话无法显示窗口"):
                ops.device.main()
            resolve.assert_not_called()
            load.assert_not_called()
            run.assert_not_called()

    async def test_elevated_launch_reports_admin_terminal_before_connecting(self):
        with (patch.object(ds, "execution_context", return_value=windows_context(2, True, True)),
              patch.object(asyncio, "open_connection") as connect):
            with self.assertRaisesRegex(RuntimeError, "管理员终端"):
                await ds.run_assistant(DesktopFixture("selecting"), 18770)
            connect.assert_not_called()

    def test_no_source_mode_peer_trust(self):
        with patch.object(ds.sys, "frozen", False, create=True):
            self.assertIsNone(ds.peer_session(Mock(), background=False))
