"""Loopback acceptance. The native window is replaced by an in-memory pipe."""

import asyncio
import base64
import hashlib
import importlib.util
import json
import os
import struct
import unittest
from unittest.mock import Mock, patch
import zlib

import test_operations as ops
from windesk import WinDesk
from windesk_protocol import valid

CONTEXT = {"modes": ["current", "normal", "desktop"]}
FRAME = "d" * 32


def image_chunk(kind, data):
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))


class NativeFixture:
    def __init__(self):
        self.stdin = self.stdout = self
        self.returncode = None
        self.commands = []
        self.available = False
        self.png = (
            b"\x89PNG\r\n\x1a\n"
            + image_chunk(b"IHDR", struct.pack(">IIBBBBB", 420, 420, 8, 2, 0, 0, 0))
            + image_chunk(b"IDAT", zlib.compress(b"".join(b"\0" + os.urandom(1260) for _ in range(420))))
            + image_chunk(b"IEND", b"")
        )

    def kill(self):
        self.returncode = 1

    def poll(self):
        return self.returncode

    def write(self, data):
        self.commands.append(json.loads(data))

    def flush(self):
        pass

    def readline(self, limit):
        req = self.commands[-1]
        op = req["op"]
        if op == "shot":
            from cryptography.hazmat.primitives.asymmetric import rsa, padding
            from cryptography.hazmat.primitives import hashes, padding as block
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

            key, iv = os.urandom(32), os.urandom(16)
            enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
            pad = block.PKCS7(128).padder()
            data = enc.update(pad.update(self.png) + pad.finalize()) + enc.finalize()
            rsa_key = rsa.RSAPublicNumbers(
                65537, int.from_bytes(base64.b64decode(req["key"]), "big")
            ).public_key()
            envelope = rsa_key.encrypt(
                key + iv + hashlib.sha256(self.png).digest(),
                padding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None),
            )
            self.available = True
            result = {
                "ok": True,
                "frame": FRAME,
                "shot": {
                    "width": 420,
                    "height": 420,
                    "clientWidth": 420,
                    "clientHeight": 420,
                    "image": base64.b64encode(data).decode(),
                    "envelope": base64.b64encode(envelope).decode(),
                },
            }
        elif op == "status":
            result = {"ok": True, "state": "sharing", "controls": True}
        elif self.available and req["frame"] == FRAME:
            self.available = False
            result = {"ok": True, "op": op}
        else:
            result = {"ok": False, "error": "NEW_FRAME_REQUIRED"}
        return json.dumps(result).encode() + b"\n"


class Protocol(unittest.TestCase):
    def test_contract(self):
        point = dict(op="click", x=0, y=0, frame=FRAME, key="a" * 64)
        self.assertTrue(valid(point))
        self.assertTrue(valid(dict(op="invoke", frame=FRAME, key="b" * 64)))
        for bad in (
            None,
            [],
            {},
            dict(op="start"),
            dict(op="status", exe="x"),
            dict(op="share"),
            dict(point, background=True),
            dict(point, x=True),
            dict(point, y=-1),
            dict(point, frame=None),
            dict(point, key=""),
            dict(point, op="invoke"),
            dict(op="shot", limit=1, key="x" * 344),
        ):
            self.assertFalse(valid(bad), bad)

    def test_not_installed(self):
        desk = WinDesk()
        desk.installed = False
        rpc = ops.device.McpServer(None)
        tools = rpc.dispatch({"id": 1, "method": "tools/list"})["result"]["tools"]
        self.assertNotIn("windesk", [t["name"] for t in tools])
        self.assertFalse(desk.request({"op": "status"})["installed"])
        self.assertTrue(desk.open_local().get("error"))

    def test_locked_and_headless_status(self):
        desk = WinDesk()
        desk.installed = True
        with (
            patch("windesk.execution_context", return_value=CONTEXT),
            patch("windesk.subprocess.run") as run,
        ):
            run.return_value.stdout = b"locked\r\n"
            self.assertEqual(desk.request({"op": "status"})["state"], "locked")
            self.assertEqual(run.call_args.args[0], [str(desk.exe), "--probe"])
            desk.local_ui = False
            self.assertEqual(desk.request({"op": "status"})["state"], "unavailable")
            run.assert_called_once()

    def test_reopening_picker_preserves_existing_session(self):
        desk = WinDesk()
        desk.installed = True
        proc = Mock()
        proc.poll.return_value = None
        with (
            patch("windesk.execution_context", return_value=CONTEXT),
            patch("windesk.subprocess.Popen", return_value=proc) as start,
        ):
            self.assertEqual(desk.open_local(), {"ok": True})
            self.assertEqual(desk.open_local(), {"ok": True, "already_open": True})
            start.assert_called_once()
            proc.kill.assert_not_called()
            proc.stdin.write.assert_not_called()
            desk.close()
            proc.kill.assert_called_once()

    def test_no_share(self):
        desk = WinDesk()
        desk.installed = True
        with patch("windesk.execution_context", return_value={"modes": ["current", "admin"]}):
            self.assertEqual(desk.request({"op": "status"})["state"], "unavailable")
            self.assertIn("error", desk.open_local())
        with patch("windesk.execution_context", return_value=CONTEXT):
            self.assertEqual(
                desk.request({"op": "invoke", "frame": FRAME, "key": "a" * 64})["error"], "NOT_SHARED"
            )
            desk._proc = Mock()
            desk._proc.poll.return_value = None
            desk._proc.stdout.readline.return_value = b"bad output\n"
            self.assertFalse(desk.request({"op": "status"})["ok"])
            self.assertIsNone(desk._proc)


class Loopback(unittest.IsolatedAsyncioTestCase):
    cli = ops.Operations.cli

    async def asyncSetUp(self):
        self.desk = WinDesk()
        self.desk.installed = True
        self.proc = NativeFixture()
        self.desk._proc = self.proc

        self.did = None

        def state(**kw):
            if self.did:
                return original(**kw)
            self.did = kw["config"]["device_id"]
            return original(desk=self.desk, **kw)

        original = ops.device.DeviceState
        self.enterContext(patch("windesk.execution_context", return_value=CONTEXT))
        self.enterContext(patch.object(ops.device, "execution_context", return_value=CONTEXT))
        with patch.object(ops.device, "DeviceState", side_effect=state):
            await ops.Operations.asyncSetUp(self)
        self.addAsyncCleanup(self.hub.workflows.close)

    async def test_picker_local_only(self):
        desk = Mock()
        desk.open_local.return_value = {"ok": True}
        state = ops.device.DeviceState(conn=object(), status="online", desk=desk)
        web = ops.device.DeviceWebApi(state, 9876, lambda: {})

        async def post(origin, header=True):
            reader = asyncio.StreamReader()
            content = f"POST /api/local/windesk HTTP/1.1\r\nHost: 127.0.0.1:9876\r\nOrigin: {origin}\r\n"
            if header:
                content += "X-Local-Config: 1\r\n"
            reader.feed_data((content + "\r\n").encode())
            reader.feed_eof()
            writer = Mock(spec=asyncio.StreamWriter)
            await web.handle(reader, writer)
            return int(writer.write.call_args.args[0].split()[1])

        local = "http://127.0.0.1:9876"
        with patch("device_web.same_user_connection", return_value=False):
            self.assertEqual(await post(local), 403)
        with patch("device_web.same_user_connection", return_value=True):
            self.assertEqual(await post("https://example.com"), 403)
            self.assertEqual(await post(local, False), 403)
            desk.open_local.assert_not_called()
            self.assertEqual(await post(local), 200)
            desk.open_local.assert_called_once_with()
            state.conn = None
            self.assertEqual(await post(local), 409)

    async def test_rejections(self):
        api = ops.server.HttpApi(self.hub, self.hub.db_path, "")
        auth = {"x-control-token": "local-demo-only"}
        body = {"device_id": self.did, "arguments": {"op": "status"}}
        self.assertEqual((await api.route("POST", "/api/windesk", {}, body, {}, {})).status, 401)
        self.assertEqual((await self.hub.windesk(self.did, body["arguments"], 99))[0], 404)
        self.assertEqual(
            (await api.route("POST", "/api/tasks", {}, dict(body, tool="windesk"), auth, {})).status, 400
        )
        for op in ("open", "share", "start", "exec", "anything"):
            rq = dict(body, arguments={"op": op})
            self.assertEqual((await api.route("POST", "/api/windesk", {}, rq, auth, {})).status, 400)
        with patch.object(
            api,
            "_authenticate",
            return_value=(
                {"id": 1, "username": "fixture", "role": "user"},
                "session",
                {"ip": "127.0.0.1"},
                None,
            ),
        ):
            self.assertEqual((await api.route("POST", "/api/windesk", {}, body, {}, {})).status, 403)
        cap = self.hub.conns[self.did].info["windesk"]
        cap["interactive"] = False
        rq = dict(body, arguments=dict(op="invoke", frame=FRAME, key="a" * 64))
        reply = await api.route("POST", "/api/windesk", {}, rq, auth, {})
        self.assertEqual(reply.status, 409)
        self.assertEqual(json.loads(reply.body)["error_code"], "desktop_unavailable")
        self.hub.conns[self.did].info.pop("windesk")
        reply = await api.route("POST", "/api/windesk", {}, body, auth, {})
        self.assertEqual(reply.status, 409)
        self.assertEqual(json.loads(reply.body)["error_code"], "windesk_unavailable")
        self.assertFalse(self.proc.commands)

    @unittest.skipUnless(importlib.util.find_spec("cryptography"), "optional Skill image dependency")
    async def test_encrypted_roundtrip(self):
        self.assertEqual((await self.cli("windesk", "status", self.did))["state"], "sharing")
        out = self.root / "test.png"
        result = await self.cli("windesk", "shot", self.did, "--out", out)
        self.assertGreater(result["blocks"], 1)
        self.assertNotIn("image", result)
        self.assertEqual(out.read_bytes(), self.proc.png)
        await self.cli("windesk", "shot", self.did, "--out", out, code=1)
        cmd = [
            "windesk",
            "click",
            self.did,
            "--frame",
            result["frame"],
            "--name",
            "刷新",
            "--x",
            12,
            "--y",
            24,
        ]
        self.assertTrue((await self.cli(*cmd))["ok"])
        self.assertEqual(self.proc.commands[-1]["key"], hashlib.sha256("刷新".encode()).hexdigest())
        await self.cli(*cmd, code=1)
        self.assertFalse(self.hub._q("SELECT * FROM tasks"))
        self.assertFalse(self.hub.transfers)
        self.desk.close()
        self.assertIsNone(self.desk._image)
