"""Offline regression tests for server-side authentication and connection ownership."""
import asyncio
import io
import json
import unittest
from collections import UserDict
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, Mock, patch

import server


class Sessions(UserDict):
    """In-memory double for the shared SessionStore contract."""
    def create(self, username, ip, user_id):
        sid = f"session-{len(self.data)}-{user_id}"
        self[sid] = dict(username=username, ip=ip, user_id=user_id)
        return sid, self[sid]

    def destroy(self, sid):
        self.pop(sid, None)

    def destroy_by_user(self, user_id):
        revoked = [sid for sid, item in self.items() if item.get("user_id") == user_id]
        for sid in revoked:
            self.destroy(sid)
        return len(revoked)


class AuthTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.hub = Mock()
        self.api = server.HttpApi(self.hub, ":memory:", "", trusted_proxies=["192.0.2.1"])
        self.api.sessions = Sessions()
        self.admin = dict(id=1, username="admin@example.test", role="admin", enabled=True,
                          salt="unused", password_hash="unused")
        self.member = dict(id=2, username="member@example.test", role="user", enabled=True)
        self.users = {1: self.admin, 2: self.member}
        store = patch.object(server, "US", autospec=True)
        self.store = store.start()
        self.addCleanup(store.stop)
        self.store.get_by_id.side_effect = lambda db, uid: self.users.get(uid)
        self.store.get_by_username.side_effect = lambda db, name: next(
            (u for u in self.users.values() if u["username"] == name), None)
        self.store.get_by_token.side_effect = lambda db, token: self.admin if token == "test-token" else None

    def login_session(self, user):
        sid, _ = self.api.sessions.create(user["username"], "192.0.2.8", user["id"])
        return sid

    async def request(self, method="GET", path="/api/session", sid="", token="", body=None):
        return await self.api.route(method, path, {}, body or {},
                                    {"x-control-token": token}, {"session": sid},
                                    peer_ip="192.0.2.9")

    async def test_recreated_account_requires_new_login(self):
        sid = self.login_session(self.member)
        del self.users[2]
        replacement = dict(self.member, id=3)
        self.users[3] = replacement
        self.api.sessions["legacy"] = dict(username=self.member["username"], ip="192.0.2.8")
        for stale in (sid, "legacy"):
            self.assertEqual((await self.request(sid=stale)).status, 401)
            self.assertIsNone(self.api.sessions.get(stale))
        fresh = await self.request(sid=self.login_session(replacement))
        self.assertEqual(json.loads(fresh.body)["id"], 3)

    async def test_admin_writes_require_session_and_self_change_requires_old_password(self):
        for method, path in [
            ("POST", "/api/admin/users"), ("POST", "/api/admin/users/1/password"),
            ("POST", "/api/admin/users/2/password"), ("POST", "/api/admin/users/2/enabled"),
            ("POST", "/api/admin/users/1/token"), ("DELETE", "/api/admin/users/2"),
        ]:
            with self.subTest(method=method, path=path):
                response = await self.request(method, path, token="test-token")
                self.assertEqual(response.status, 403)
        sid = self.login_session(self.admin)
        response = await self.request("POST", "/api/admin/users/1/password", sid=sid)
        self.assertEqual(response.status, 403)
        with patch.object(server.PasswordHasher, "verify", return_value=False):
            response = await self.request("POST", "/api/change-password", sid=sid)
        self.assertEqual(response.status, 401)
        self.store.set_password.assert_not_called()

    async def test_login_binds_user_id_and_self_change_revokes_all_sessions(self):
        self.api.captcha.verify = Mock(return_value=True)
        self.store.verify_login.return_value = True, self.admin
        response = await self.api._login({"email": self.admin["username"]}, "192.0.2.8", {})
        self.assertEqual(response.status, 200)
        sid = server.parse_cookies(response.headers["Set-Cookie"])["session"]
        self.assertEqual(self.api.sessions[sid]["user_id"], self.admin["id"])
        other = self.login_session(self.admin)
        member_sid = self.login_session(self.member)
        with patch.object(server.PasswordHasher, "verify", return_value=True):
            response = await self.request("POST", "/api/change-password", sid=sid,
                                          body={"new_password": "Synthetic-Password-42"})
        self.assertEqual(response.status, 200)
        self.store.set_password.assert_called_once_with(":memory:", 1, "Synthetic-Password-42")
        for revoked in (sid, other):
            self.assertEqual((await self.request(sid=revoked)).status, 401)
        self.assertEqual((await self.request(sid=member_sid)).status, 200)

    async def test_admin_password_set_and_disable_revoke_target_sessions(self):
        admin_sid = self.login_session(self.admin)
        for op, body in [("password", {"new_password": "Synthetic-Password-42"}),
                         ("enabled", {"enabled": False})]:
            with self.subTest(op=op):
                first = self.login_session(self.member)
                second = self.login_session(self.member)
                response = await self.request("POST", f"/api/admin/users/2/{op}",
                                              sid=admin_sid, body=body)
                self.assertEqual(response.status, 200)
                for revoked in (first, second):
                    self.assertEqual((await self.request(sid=revoked)).status, 401)
                self.assertEqual((await self.request(sid=admin_sid)).status, 200)

    async def test_disabled_session_falls_back_to_token_and_current_peer(self):
        self.member["enabled"] = False
        def stale():
            return self.login_session(self.member)
        response = await self.request(sid=stale(), token="test-token")
        data = json.loads(response.body)
        self.assertEqual((data["id"], data["via"]), (1, "token"))
        response = await self.request("POST", "/api/admin/users/2/password", sid=stale(),
                                      token="test-token")
        self.assertEqual(response.status, 403)
        self.assertEqual(self.hub.audit.log.call_args.kwargs["ip"], "192.0.2.9")

    async def test_transport_peer_controls_forwarded_ip(self):
        self.api._login = AsyncMock(return_value=server.json_resp(200, {}))
        for peer, forwarded, expected in [
            ("192.0.2.9", "198.51.100.4", "192.0.2.9"),
            ("192.0.2.1", "198.51.100.4", "198.51.100.4"),
            ("192.0.2.1", "invalid", "192.0.2.1"),
        ]:
            with self.subTest(peer=peer, forwarded=forwarded):
                reader = asyncio.StreamReader()
                request = f"POST /api/login HTTP/1.1\r\nX-Real-IP: {forwarded}\r\n\r\n"
                reader.feed_data(request.encode())
                reader.feed_eof()
                writer = Mock(wait_closed=AsyncMock())
                writer.get_extra_info.return_value = (peer, 12345)
                await self.api.handle(reader, writer)
                self.api._login.assert_awaited_with({}, expected, {})


class MemorySocket:
    def __init__(self):
        self.recv = AsyncMock(return_value=json.dumps({"type": "auth", "device_id": "d"}))
        self.ready = asyncio.Event()
        self.frames = asyncio.Queue()
        self.close = AsyncMock()

    async def send(self, raw):
        if json.loads(raw)["ok"]:
            self.ready.set()

    async def __aiter__(self):
        while (frame := await self.frames.get()) is not None:
            yield json.dumps(frame)


class ConnectionTests(unittest.IsolatedAsyncioTestCase):
    async def test_replaced_and_revoked_connections_cannot_update_state(self):
        for frame in [{"type": "result", "task_id": "sample"}, {"type": "heartbeat"}]:
            with self.subTest(frame=frame):
                hub = object.__new__(server.Hub)
                hub.conns = {}
                hub.transfers = {}
                hub.workflows = Mock()
                hub.device_by_key = Mock(return_value={"device_id": "d", "platform": ""})
                hub.audit = Mock()
                hub.update_device_state = Mock()
                hub.set_task_state = Mock()
                hub._q, hub._x = Mock(return_value=[(1,)]), Mock()
                old, current = MemorySocket(), MemorySocket()
                old_task = asyncio.create_task(hub.device_handler(old))
                await asyncio.wait_for(old.ready.wait(), 1)
                new_task = asyncio.create_task(hub.device_handler(current))
                await asyncio.wait_for(current.ready.wait(), 1)
                hub.update_device_state.reset_mock()
                old.frames.put_nowait(frame)
                await asyncio.wait_for(old_task, 1)
                old.close.assert_awaited_once()
                self.assertIs(hub.conns["d"].ws, current)
                hub.update_device_state.assert_not_called()
                hub.set_task_state.assert_not_called()

                hub.reset_device_key("d", 1)
                self.assertNotIn("d", hub.conns)
                hub.update_device_state.reset_mock()
                current.frames.put_nowait(frame)
                await asyncio.wait_for(new_task, 1)
                current.close.assert_awaited_once()
                hub.set_task_state.assert_not_called()
                hub.update_device_state.assert_not_called()


class StartupTests(unittest.IsolatedAsyncioTestCase):
    async def test_startup_output_omits_secrets(self):
        args = SimpleNamespace(db=":memory:", admin_user="demo", admin_pass=None,
                               control_token="synthetic-control-token", cookie_secure=False,
                               host="localhost", ws_port=1234, http_port=1235)
        class StartupObserved(Exception):
            pass
        http_server = MagicMock()
        http_server.__aenter__.side_effect = StartupObserved
        output = io.StringIO()
        with (patch.object(server, "ensure_admin", return_value="synthetic-initial-password"),
              patch.object(server, "US"), patch.object(server, "Hub"),
              patch.object(server, "ws_serve", return_value=MagicMock()),
              patch.object(asyncio, "start_server", AsyncMock(return_value=http_server)),
              redirect_stdout(output), self.assertRaises(StartupObserved)):
            await server.serve(args)
        self.assertIn("安全渠道", output.getvalue())
        for secret in (args.control_token, "synthetic-initial-password"):
            self.assertNotIn(secret, output.getvalue())
