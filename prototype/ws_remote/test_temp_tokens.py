#!/usr/bin/env python3
"""临时控制 Token 独立验收测试（真实 SQLite + 真实 HttpApi.route 端到端）。

覆盖已定稿契约：
  1. 时长解析（合法映射 / 非法格式 / 超系统可表示范围）
  2. 生命周期（到期、撤销、禁用/启用/删除账号、设备变更、主 token 重置）
  3. 权限边界（设备/概览/日志/任务隔离、管理台总闸、跨用户撤销拒绝、会话优先）
  4. 凭证安全（no-store、列表无明文/摘要、审计零明文、伪造凭证统一 401）
  5. 兼容与幂等（init_schema 幂等、并发下发、并发撤销与使用、主 token 兼容）
  6. 0.9.0 边界（transfers/work/plans/transfer/windesk 新端点不被临时 Token 触达，
     会话优先不被白名单误伤，主 token 行为与合并前一致，/api/session 载荷字段）

运行：
  python3 -m unittest test_temp_tokens -v
  python3 -m unittest discover -p 'test_*.py'
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import re
import sqlite3
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import user_store as US
from server import VERSION, HttpApi, Hub, now_iso

PASSWORD = "Str0ng!Pass2026"
UNAUTH_ERR = "未登录或凭证无效"


class _LiveConn:
    """仅用于让 list_devices/overview 判断在线状态，不触发 WebSocket 关闭。"""

    def __init__(self, owner_id: int):
        self.last_seen = time.time()
        self.owner_id = owner_id
        self.ws = None
        # 0.9.0 dispatch_task 会读取 conn.info / conn.inflight（0.9.0 合并引入）
        self.info = {}
        self.inflight = set()


class TempTokenFixture(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "hub.db")
        self.hub = Hub(self.db, "ctrl-token-global")
        self.api = HttpApi(self.hub, self.db, "ctrl-token-global")
        self.admin, err = US.create_user(self.db, "admin@x.com", PASSWORD, "admin")
        self.alice, err = US.create_user(self.db, "alice@x.com", PASSWORD, "user")
        self.bob, err = US.create_user(self.db, "bob@x.com", PASSWORD, "user")
        assert not err
        self.dev_a, self.dev_a_key = self.hub.create_device("alice-mac", "mac", self.alice["id"])
        self.dev_b, _ = self.hub.create_device("alice-win", "win", self.alice["id"])
        self.dev_bob, _ = self.hub.create_device("bob-mac", "mac", self.bob["id"])
        self.sids = {
            self.admin["id"]: self.login(self.admin),
            self.alice["id"]: self.login(self.alice),
            self.bob["id"]: self.login(self.bob),
        }

    def tearDown(self):
        self.tmp.cleanup()

    # ---------- 公共辅助 ----------
    def login(self, user: dict) -> str:
        sid, _ = self.api.sessions.create(user["username"], "192.0.2.8", user["id"])
        return sid

    async def req(self, method="GET", path="/api/session", *, sid=None, token="",
                  body=None, query=None, headers=None, cookies=None, peer_ip="192.0.2.9"):
        h = dict(headers or {})
        if token:
            h["x-control-token"] = token
        c = dict(cookies or {})
        if sid:
            c["session"] = sid
        return await self.api.route(
            method, path, query or {}, body or {}, h, c, peer_ip=peer_ip)

    def data(self, resp) -> dict:
        return json.loads(resp.body.decode("utf-8"))

    async def issue(self, hours="1", device_ids=None, *, sid=None, user=None,
                    permissions=None):
        if sid is None:
            sid = self.sids[(user or self.alice)["id"]]
        if device_ids is None:
            device_ids = [self.dev_a]
        if permissions is None:
            # 权限开关（6 组、默认全关）落地后，签发必须显式勾选；
            # 本文件旧用例默认勾「基础查看」，使 overview/devices/logs 断言口径不变；下发或查询任务的用例另外勾选「执行命令」。
            permissions = ["basic"]
        return await self.req("POST", "/api/temp-tokens", sid=sid,
                              body={"hours": hours, "device_ids": device_ids,
                                    "permissions": permissions})

    async def issue_ok(self, hours="1", device_ids=None, *, sid=None, user=None,
                       permissions=None) -> dict:
        resp = await self.issue(hours, device_ids, sid=sid, user=user,
                                permissions=permissions)
        self.assertEqual(resp.status, 200, (resp.status, resp.body))
        data = self.data(resp)
        self.assertTrue(data["control_token"].startswith("tw_"))
        return data

    # ---------- 数据库与审计观测 ----------
    def _audit_tables(self, c: sqlite3.Connection):
        return [r[0] for r in c.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'logs_%'"
        ).fetchall() if re.fullmatch(r"logs_\d{6}", r[0])]

    def audit_rows(self) -> list[dict]:
        with sqlite3.connect(self.db) as c:
            rows = []
            for table in self._audit_tables(c):
                cur = c.execute(f"SELECT ts,actor,ip,action,target,detail,result FROM {table}")
                cols = [d[0] for d in cur.description]
                rows.extend(dict(zip(cols, r)) for r in cur.fetchall())
        return rows

    def audit_count(self, action: str, result: str | None = None) -> int:
        return sum(1 for r in self.audit_rows()
                   if r["action"] == action and (result is None or r["result"] == result))

    def needle_hits(self, needle: str, audit_only: bool = False) -> int:
        """用 instr 做字面量子串计数（避免 LIKE 中 _ 通配符影响 tw_ 统计）。"""
        with sqlite3.connect(self.db) as c:
            tables = self._audit_tables(c) if audit_only else [
                r[0] for r in c.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            ]
            hits = 0
            for table in tables:
                cols = [r[1] for r in c.execute(f"PRAGMA table_info({table})").fetchall()]
                for col in cols:
                    hits += c.execute(
                        f"SELECT COUNT(*) FROM {table} WHERE instr(CAST({col} AS TEXT), ?) > 0",
                        (needle,),
                    ).fetchone()[0]
        return hits

    def temp_token_rows(self) -> list[dict]:
        with sqlite3.connect(self.db) as c:
            cur = c.execute("SELECT * FROM temp_tokens")
            cols = [d[0] for d in cur.description]
            return [dict(zip(cols, r)) for r in cur.fetchall()]

    def past_iso(self, seconds: int = 10) -> str:
        return (datetime.now(timezone.utc) - timedelta(seconds=seconds)).isoformat(timespec="seconds")

    def expire_in_db(self, token_id: int, seconds: int = 10) -> None:
        with sqlite3.connect(self.db) as c:
            c.execute("UPDATE temp_tokens SET expires_at=? WHERE id=?", (self.past_iso(seconds), token_id))


# ==========================================================================
# 1. 时长解析
# ==========================================================================
class TestDurationParsing(TempTokenFixture):
    async def test_valid_hours_map_to_expected_seconds(self):
        cases = [
            ("0.5", 1800), ("0.1", 360), ("1", 3600), ("1.0", 3600),
            ("2.5", 9000), ("720", 2592000), ("87600", 315360000),
        ]
        for hours, expected in cases:
            with self.subTest(hours=hours):
                before = self.audit_count("temp_token_issued", "ok")
                resp = await self.issue(hours)
                self.assertEqual(resp.status, 200, (hours, resp.body))
                d = self.data(resp)
                self.assertEqual(d["duration_seconds"], expected)
                self.assertEqual(d["device_count"], 1)
                self.assertEqual(d["permissions"], ["basic"])
                self.assertIn("仅显示这一次", d["hint"])
                self.assertTrue(d["control_token"].startswith("tw_"))
                self.assertGreater(len(d["control_token"]), 40)
                # expires_at 与时长吻合（允许 2 秒边界抖动）
                exp = datetime.fromisoformat(d["expires_at"])
                delta = (exp - datetime.now(timezone.utc)).total_seconds()
                self.assertAlmostEqual(delta, expected, delta=3)
                row = next(r for r in self.temp_token_rows() if r["id"] == d["id"])
                self.assertEqual(row["duration_seconds"], expected)
                self.assertEqual(row["token_hash"], hashlib.sha256(
                    d["control_token"].encode("utf-8")).hexdigest())
                self.assertEqual(self.audit_count("temp_token_issued", "ok"), before + 1)

    async def test_invalid_hours_rejected_without_credential_or_success_audit(self):
        format_bad = ["", "0", "0.0", "-1", "-0.5", "1.25", "0.05", "1.", ".5",
                      "02", "01.5", " 1 ", "1e2", "1" * 21, "１", "+1", "1,5"]
        type_bad = [1.5, 1, None, True, False, [], {}]
        out_of_range = ["999999999", "100000000", "99999999999999999999"]
        for value in format_bad + type_bad + out_of_range:
            with self.subTest(hours=repr(value)):
                before_rows = len(self.temp_token_rows())
                before_ok = self.audit_count("temp_token_issued", "ok")
                resp = await self.issue(value)
                self.assertEqual(resp.status, 400, (value, resp.body))
                err = self.data(resp)["error"]
                if value in out_of_range:
                    self.assertIn("时长超出系统可表示范围", err)
                else:
                    self.assertIn("hours 格式不正确", err)
                self.assertEqual(len(self.temp_token_rows()), before_rows)
                self.assertEqual(self.audit_count("temp_token_issued", "ok"), before_ok)
                # 拒绝路径不得泄露任何明文凭证
                self.assertEqual(self.needle_hits("tw_", audit_only=True), 0)

    async def test_no_device_count_cap_across_sqlite_chunk_boundary(self):
        extra = [self.hub.create_device(f"bulk-{i:04d}", "mac", self.alice["id"])[0]
                 for i in range(520)]
        ids = [self.dev_a, self.dev_b] + extra  # 522 > 500 分块阈值
        d = await self.issue_ok("100", ids)
        self.assertEqual(d["device_count"], 522)
        self.assertEqual(d["duration_seconds"], 360000)
        resp = await self.req("GET", "/api/devices", token=d["control_token"])
        self.assertEqual(resp.status, 200)
        self.assertEqual(len(self.data(resp)["devices"]), 522)
        ov = await self.req("GET", "/api/overview", token=d["control_token"])
        self.assertEqual(self.data(ov)["devices_total"], 522)


# ==========================================================================
# 2. 生命周期
# ==========================================================================
class TestLifecycle(TempTokenFixture):
    async def test_active_before_expiry_and_401_after_expiry(self):
        d = await self.issue_ok("0.1")
        token = d["control_token"]
        sid_ok = await self.req("GET", "/api/session", token=token)
        self.assertEqual(sid_ok.status, 200)
        self.assertEqual(self.data(sid_ok)["via"], "temp_token")
        self.assertTrue(self.data(sid_ok)["scoped"])
        self.assertEqual((await self.req("GET", "/api/devices", token=token)).status, 200)
        listed = self.data(await self.req("GET", "/api/temp-tokens", sid=self.sids[self.alice["id"]]))
        item = next(x for x in listed["tokens"] if x["id"] == d["id"])
        self.assertEqual(item["status"], "active")
        self.assertGreater(item["remaining_seconds"], 0)

        # 到期后所有受限接口 401，文案统一
        self.expire_in_db(d["id"])
        for path in ("/api/session", "/api/devices", "/api/overview", "/api/logs"):
            resp = await self.req("GET", path, token=token)
            self.assertEqual(resp.status, 401, (path, resp.body))
            self.assertEqual(self.data(resp)["error"], UNAUTH_ERR)
        self.assertGreaterEqual(self.audit_count("temp_token_use_denied"), 1)
        listed = self.data(await self.req("GET", "/api/temp-tokens", sid=self.sids[self.alice["id"]]))
        item = next(x for x in listed["tokens"] if x["id"] == d["id"])
        self.assertEqual(item["status"], "expired")
        self.assertEqual(item["remaining_seconds"], 0)
        # 主 token 与其他临时 token 不受影响
        self.assertEqual((await self.req("GET", "/api/session", token=self.alice["control_token"])).status, 200)

    async def test_revoke_immediate_idempotent_and_isolated(self):
        d1 = await self.issue_ok("2", [self.dev_a])
        d2 = await self.issue_ok("2", [self.dev_b])
        sid = self.sids[self.alice["id"]]
        r1 = await self.req("DELETE", f"/api/temp-tokens/{d1['id']}", sid=sid)
        r2 = await self.req("DELETE", f"/api/temp-tokens/{d1['id']}", sid=sid)
        self.assertEqual(r1.status, 200)
        self.assertEqual(r2.status, 200)
        self.assertTrue(self.data(r1)["ok"])
        self.assertEqual(self.data(r1)["revoked_at"], self.data(r2)["revoked_at"])
        self.assertGreaterEqual(self.audit_count("temp_token_revoked"), 1)

        self.assertEqual((await self.req("GET", "/api/session", token=d1["control_token"])).status, 401)
        self.assertEqual((await self.req("GET", "/api/devices", token=d1["control_token"])).status, 401)
        s2 = await self.req("GET", "/api/session", token=d2["control_token"])
        self.assertEqual(s2.status, 200)
        self.assertEqual(self.data(s2)["via"], "temp_token")
        self.assertEqual((await self.req("GET", "/api/session",
                                         token=self.alice["control_token"])).status, 200)
        items = self.data(await self.req("GET", "/api/temp-tokens", sid=sid))["tokens"]
        self.assertEqual({x["id"]: x["status"] for x in items},
                         {d1["id"]: "revoked", d2["id"]: "active"})

    async def test_status_helper_honors_injected_now_and_revoked_precedence(self):
        d = await self.issue_ok("1")
        row = next(r for r in self.temp_token_rows() if r["id"] == d["id"])
        self.assertEqual(US.temp_token_status(row, now=self.past_iso(3600)), "active")
        future = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat(timespec="seconds")
        self.assertEqual(US.temp_token_status(row, now=future), "expired")
        with sqlite3.connect(self.db) as c:
            c.execute("UPDATE temp_tokens SET revoked_at=? WHERE id=?", (now_iso(), d["id"]))
        row = next(r for r in self.temp_token_rows() if r["id"] == d["id"])
        self.assertEqual(US.temp_token_status(row, now=self.past_iso(3600)), "revoked")

    async def test_main_token_reset_does_not_affect_issued_temp_tokens(self):
        dev_admin, _ = self.hub.create_device("admin-mac", "mac", self.admin["id"])
        admin_sid = self.sids[self.admin["id"]]
        d = await self.issue_ok("2", [dev_admin], sid=admin_sid)
        resp = await self.req("POST", f"/api/admin/users/{self.admin['id']}/token",
                              sid=admin_sid)
        self.assertEqual(resp.status, 200, resp.body)
        new_token = self.data(resp)["control_token"]
        self.assertNotEqual(new_token, self.admin["control_token"])
        self.assertEqual((await self.req("GET", "/api/session",
                                         token=self.admin["control_token"])).status, 401)
        s_new = await self.req("GET", "/api/session", token=new_token)
        self.assertEqual((s_new.status, self.data(s_new)["via"]), (200, "token"))
        s_tmp = await self.req("GET", "/api/session", token=d["control_token"])
        self.assertEqual((s_tmp.status, self.data(s_tmp)["via"]), (200, "temp_token"))
        # 数据层重置其他用户主 token 同样不影响其已下发临时 token
        d_alice = await self.issue_ok("2")
        US.reset_token(self.db, self.alice["id"])
        self.assertEqual((await self.req("GET", "/api/session",
                                         token=self.alice["control_token"])).status, 401)
        s_alice_tmp = await self.req("GET", "/api/session", token=d_alice["control_token"])
        self.assertEqual((s_alice_tmp.status, self.data(s_alice_tmp)["via"]), (200, "temp_token"))

    async def test_disable_and_reenable_does_not_revive_temp_tokens(self):
        d = await self.issue_ok("2")
        admin_sid = self.sids[self.admin["id"]]
        r = await self.req("POST", f"/api/admin/users/{self.alice['id']}/enabled",
                           sid=admin_sid, body={"enabled": False})
        self.assertEqual(r.status, 200, r.body)
        self.assertEqual((await self.req("GET", "/api/session", token=d["control_token"])).status, 401)
        self.assertEqual((await self.req("GET", "/api/session",
                                         token=self.alice["control_token"])).status, 401)

        r = await self.req("POST", f"/api/admin/users/{self.alice['id']}/enabled",
                           sid=admin_sid, body={"enabled": True})
        self.assertEqual(r.status, 200)
        # 临时 token 不复活；主 token 恢复
        self.assertEqual((await self.req("GET", "/api/session", token=d["control_token"])).status, 401)
        self.assertEqual((await self.req("GET", "/api/session",
                                         token=self.alice["control_token"])).status, 200)
        row = next(x for x in self.temp_token_rows() if x["id"] == d["id"])
        self.assertIsNotNone(row["revoked_at"])
        # 禁用会销毁会话；重新登录后才能再次下发临时 token
        fresh = await self.issue_ok("1", sid=self.login(self.alice))
        self.assertEqual((await self.req("GET", "/api/session",
                                         token=fresh["control_token"])).status, 200)

    async def test_delete_account_401_and_temp_rows_removed(self):
        d = await self.issue_ok("2")
        admin_sid = self.sids[self.admin["id"]]
        alice_sid = self.sids[self.alice["id"]]
        for dev in (self.dev_a, self.dev_b):
            r = await self.req("DELETE", f"/api/admin/devices/{dev}", sid=alice_sid)
            self.assertEqual(r.status, 200)
        r = await self.req("DELETE", f"/api/admin/users/{self.alice['id']}", sid=admin_sid)
        self.assertEqual(r.status, 200, r.body)
        self.assertEqual((await self.req("GET", "/api/session", token=d["control_token"])).status, 401)
        self.assertEqual((await self.req("GET", "/api/session",
                                         token=self.alice["control_token"])).status, 401)
        self.assertEqual([x for x in self.temp_token_rows() if x["user_id"] == self.alice["id"]], [])

    async def test_device_delete_disable_rename_bind_by_id(self):
        d = await self.issue_ok("2", [self.dev_a], permissions=["basic", "exec"])
        token = d["control_token"]
        alice_sid = self.sids[self.alice["id"]]

        r = await self.req("POST", f"/api/admin/devices/{self.dev_a}/rename",
                           sid=alice_sid, body={"display_name": "alice-mac-renamed"})
        self.assertEqual(r.status, 200, r.body)
        devices = self.data(await self.req("GET", "/api/devices", token=token))["devices"]
        self.assertEqual([x["device_id"] for x in devices], [self.dev_a])
        self.assertEqual(devices[0]["display_name"], "alice-mac-renamed")

        # 禁用设备后不可下发（按 ID 校验 enabled）
        r = await self.req("POST", f"/api/admin/devices/{self.dev_a}/enabled",
                           sid=alice_sid, body={"enabled": False})
        self.assertEqual(r.status, 200)
        rejected_before = self.audit_count("task_rejected")
        r = await self.req("POST", "/api/tasks", token=token,
                           body={"device_id": self.dev_a, "tool": "exec", "arguments": {}})
        self.assertEqual(r.status, 404)
        self.assertEqual(self.audit_count("task_rejected"), rejected_before)

        # 重新启用后按 ID 恢复访问（409 表示设备离线而非越权）
        r = await self.req("POST", f"/api/admin/devices/{self.dev_a}/enabled",
                           sid=alice_sid, body={"enabled": True})
        self.assertEqual(r.status, 200)
        r = await self.req("POST", "/api/tasks", token=token,
                           body={"device_id": self.dev_a, "tool": "exec", "arguments": {}})
        self.assertEqual(r.status, 409, r.body)

        # 删除设备后凭证本身有效但不再可达该设备
        r = await self.req("DELETE", f"/api/admin/devices/{self.dev_a}", sid=alice_sid)
        self.assertEqual(r.status, 200)
        self.assertEqual(self.data(await self.req("GET", "/api/devices", token=token))["devices"], [])
        r = await self.req("POST", "/api/tasks", token=token,
                           body={"device_id": self.dev_a, "tool": "exec", "arguments": {}})
        self.assertEqual(r.status, 404)
        self.assertEqual((await self.req("GET", "/api/session", token=token)).status, 200)


# ==========================================================================
# 3. 权限边界
# ==========================================================================
class TestPermissionBoundary(TempTokenFixture):
    async def test_devices_and_overview_converge_to_authorized_device(self):
        self.hub.conns[self.dev_a] = _LiveConn(self.alice["id"])
        self.hub.conns[self.dev_b] = _LiveConn(self.alice["id"])
        ta = self.hub.create_task(self.dev_a, "exec", {}, self.alice["id"])
        self.hub.create_task(self.dev_b, "exec", {}, self.alice["id"])
        self.hub.create_task(self.dev_bob, "exec", {}, self.bob["id"])
        a = self.hub.audit
        a.log("task_dispatch", actor=self.admin["username"], actor_id=self.admin["id"],
              target=self.dev_a, target_owner_id=self.alice["id"])
        a.log("task_dispatch", actor=self.admin["username"], actor_id=self.admin["id"],
              target=self.dev_b, target_owner_id=self.alice["id"])
        a.log("task_dispatch", actor=self.admin["username"], actor_id=self.admin["id"],
              target=self.dev_bob, target_owner_id=self.bob["id"])
        a.log("user_create", actor=self.admin["username"], actor_id=self.admin["id"],
              target="carol@x.com")

        d = await self.issue_ok("1", [self.dev_a], permissions=["basic", "exec"])
        token = d["control_token"]
        devs = self.data(await self.req("GET", "/api/devices", token=token))["devices"]
        self.assertEqual([x["device_id"] for x in devs], [self.dev_a])
        ov = self.data(await self.req("GET", "/api/overview", token=token))
        self.assertEqual((ov["devices_total"], ov["devices_online"], ov["tasks_today"]), (1, 1, 1))
        self.assertTrue(ov["last_logs"])
        self.assertTrue(all(r["target"] == self.dev_a for r in ov["last_logs"]))
        self.assertFalse(any(r["action"] == "user_create" for r in ov["last_logs"]))

        # 主 token 仍保持全量可见性
        ov_full = self.data(await self.req("GET", "/api/overview",
                                           token=self.alice["control_token"]))
        self.assertEqual((ov_full["devices_total"], ov_full["devices_online"],
                          ov_full["tasks_today"]), (2, 2, 2))
        self.assertFalse(any(r["target"] == self.dev_bob for r in ov_full["last_logs"]))
        self.assertTrue(any(r["target"] == self.dev_b for r in ov_full["last_logs"]))
        # 授权设备上的任务可通过任务详情读取
        self.assertEqual((await self.req("GET", f"/api/tasks/{ta}", token=token)).status, 200)

    async def test_logs_and_log_actions_scoped_even_for_admin_issued_token(self):
        dev_admin, _ = self.hub.create_device("admin-mac", "mac", self.admin["id"])
        a = self.hub.audit
        a.log("task_dispatch", actor=self.admin["username"], actor_id=self.admin["id"],
              target=dev_admin, target_owner_id=self.admin["id"])
        a.log("user_create", actor=self.admin["username"], actor_id=self.admin["id"],
              target="carol@x.com")
        a.log("task_dispatch", actor=self.alice["username"], actor_id=self.alice["id"],
              target=self.dev_a, target_owner_id=self.alice["id"])
        admin_sid = self.sids[self.admin["id"]]
        full_actions = self.data(await self.req("GET", "/api/log-actions", sid=admin_sid))["actions"]
        self.assertIn("user_create", full_actions)

        d = await self.issue_ok("1", [dev_admin], sid=admin_sid)
        token = d["control_token"]
        session = self.data(await self.req("GET", "/api/session", token=token))
        self.assertEqual((session["role"], session["via"], session["scoped"]),
                         ("admin", "temp_token", True))
        logs = self.data(await self.req("GET", "/api/logs", token=token))
        self.assertEqual(logs["total"], 1)
        self.assertEqual([r["target"] for r in logs["rows"]], [dev_admin])
        self.assertEqual(self.data(await self.req("GET", "/api/log-actions", token=token))["actions"],
                         ["task_dispatch"])
        # 伪造过滤条件也不能越权
        forged = self.data(await self.req("GET", "/api/logs", token=token,
                                          query={"action": ["user_create"]}))
        self.assertEqual(forged["total"], 0)
        # 管理端总闸对超管下发的临时 token 同样生效
        self.assertEqual((await self.req("GET", "/api/admin/users", token=token)).status, 403)

    async def test_task_dispatch_and_query_isolation_without_oracle(self):
        ta = self.hub.create_task(self.dev_a, "exec", {}, self.alice["id"])
        tb = self.hub.create_task(self.dev_b, "exec", {}, self.alice["id"])
        tc = self.hub.create_task(self.dev_bob, "exec", {}, self.bob["id"])
        d = await self.issue_ok("1", [self.dev_a], permissions=["basic", "exec"])
        token = d["control_token"]

        rejected_before = self.audit_count("task_rejected")
        for dev in (self.dev_b, self.dev_bob, "dev-nonexistent"):
            r = await self.req("POST", "/api/tasks", token=token,
                               body={"device_id": dev, "tool": "exec", "arguments": {}})
            self.assertEqual(r.status, 404, (dev, r.body))
        # 越权前置拦截，不写 task_rejected
        self.assertEqual(self.audit_count("task_rejected"), rejected_before)
        # 授权设备的 tool 白名单检查仍在，且会写 task_rejected
        r = await self.req("POST", "/api/tasks", token=token,
                           body={"device_id": self.dev_a, "tool": "evil_tool", "arguments": {}})
        self.assertEqual(r.status, 400)
        self.assertEqual(self.audit_count("task_rejected"), rejected_before + 1)

        self.assertEqual((await self.req("GET", f"/api/tasks/{ta}", token=token)).status, 200)
        self.assertEqual((await self.req("GET", f"/api/tasks/{tb}", token=token)).status, 404)
        self.assertEqual((await self.req("GET", f"/api/tasks/{tc}", token=token)).status, 404)
        # 主 token 查自己任务不回退
        self.assertEqual((await self.req("GET", f"/api/tasks/{tb}",
                                         token=self.alice["control_token"])).status, 200)
        self.assertEqual((await self.req("GET", f"/api/tasks/{tc}",
                                         token=self.bob["control_token"])).status, 200)

    async def test_early_gate_blocks_admin_ui_and_temp_token_endpoints(self):
        d = await self.issue_ok("1", [self.dev_a])
        token = d["control_token"]
        tid = d["id"]
        admin_err = "管理台操作请用会话登录"
        temp_err = "请用管理台登录后管理临时 Token"
        blocked = [
            ("GET", "/admin.html", None, admin_err),
            ("GET", "/api/admin/users", None, admin_err),
            ("GET", "/api/admin/devices", None, admin_err),
            ("POST", "/api/admin/devices", {"display_name": "x"}, admin_err),
            ("POST", f"/api/admin/users/{self.alice['id']}/enabled", {"enabled": False}, admin_err),
            ("GET", "/api/temp-tokens", None, temp_err),
            ("POST", "/api/temp-tokens", {"hours": "1", "device_ids": [self.dev_a],
                                          "permissions": ["basic"]}, temp_err),
            ("GET", f"/api/temp-tokens/{tid}", None, temp_err),
            ("DELETE", f"/api/temp-tokens/{tid}", None, temp_err),
            # 权限动态可变后新增的 PATCH 同样在总闸内：临时 Token 不得自我提权
            ("PATCH", f"/api/temp-tokens/{tid}", {"permissions": ["basic", "transfer"]}, temp_err),
        ]
        for method, path, body, expected in blocked:
            with self.subTest(method=method, path=path):
                r = await self.req(method, path, token=token, body=body)
                self.assertEqual(r.status, 403, (path, r.body))
                self.assertEqual(self.data(r)["error"], expected)
        # PATCH 自我提权被拦后权限不变，且会话端点始终 200 并回显 permissions
        row = next(x for x in self.temp_token_rows() if x["id"] == tid)
        self.assertEqual(json.loads(row["permissions"]), ["basic"])
        s = await self.req("GET", "/api/session", token=token)
        self.assertEqual(s.status, 200, s.body)
        payload = self.data(s)
        self.assertEqual(payload["via"], "temp_token")
        self.assertEqual(payload["permissions"], ["basic"])

    async def test_cross_user_revoke_denied_and_own_missing_id_404(self):
        d = await self.issue_ok("2")
        target = f"/api/temp-tokens/{d['id']}"
        for sid in (self.sids[self.admin["id"]], self.sids[self.bob["id"]]):
            r = await self.req("DELETE", target, sid=sid)
            self.assertEqual(r.status, 403, r.body)
            self.assertIn("只能撤销自己", self.data(r)["error"])
        self.assertEqual(self.audit_count("temp_token_revoke_denied"), 2)
        self.assertEqual((await self.req("GET", "/api/session",
                                         token=d["control_token"])).status, 200)
        alice_sid = self.sids[self.alice["id"]]
        self.assertEqual((await self.req("DELETE", "/api/temp-tokens/999999", sid=alice_sid)).status, 404)
        self.assertEqual((await self.req("DELETE", "/api/temp-tokens/abc", sid=alice_sid)).status, 400)

    async def test_main_token_forbidden_on_temp_token_endpoints(self):
        sid = self.sids[self.alice["id"]]
        d = await self.issue_ok("1")
        cases = [
            ("GET", "/api/temp-tokens", None),
            ("POST", "/api/temp-tokens", {"hours": "1", "device_ids": [self.dev_a],
                                          "permissions": ["basic"]}),
            ("DELETE", f"/api/temp-tokens/{d['id']}", None),
            ("PATCH", f"/api/temp-tokens/{d['id']}", {"permissions": ["basic", "transfer"]}),
        ]
        for method, path, body in cases:
            with self.subTest(method=method, path=path):
                r = await self.req(method, path, token=self.alice["control_token"], body=body)
                self.assertEqual(r.status, 403, (path, r.body))
                self.assertEqual(self.data(r)["error"], "请用管理台登录后管理临时 Token")
        # 403 未撤销凭证，也未改动权限（主 token 不能改临时 token 权限）
        self.assertEqual((await self.req("GET", "/api/session", token=d["control_token"])).status, 200)
        row = next(x for x in self.temp_token_rows() if x["id"] == d["id"])
        self.assertEqual(json.loads(row["permissions"]), ["basic"])
        self.assertIsNone(row["revoked_at"])

    async def test_session_cookie_takes_precedence_over_temp_token_header(self):
        d_bob = await self.issue_ok("1", [self.dev_bob], user=self.bob)
        alice_sid = self.sids[self.alice["id"]]
        s = self.data(await self.req("GET", "/api/session", sid=alice_sid,
                                     token=d_bob["control_token"]))
        self.assertEqual((s["via"], s["id"], s.get("scoped", False)),
                         ("session", self.alice["id"], False))
        devs = self.data(await self.req("GET", "/api/devices", sid=alice_sid,
                                        token=d_bob["control_token"]))["devices"]
        self.assertEqual({x["device_id"] for x in devs}, {self.dev_a, self.dev_b})
        r = await self.req("POST", "/api/temp-tokens", sid=alice_sid,
                           headers={"x-control-token": d_bob["control_token"]},
                           body={"hours": "1", "device_ids": [self.dev_a],
                                 "permissions": ["basic"]})
        # headers 中附带他人临时 token，但会话仍优先
        self.assertEqual(r.status, 200, r.body)
        s2 = self.data(await self.req("GET", "/api/session", sid=alice_sid, token="tw_bogus"))
        self.assertEqual(s2["via"], "session")

    async def test_issue_device_ids_validation_no_oracle(self):
        sid = self.sids[self.alice["id"]]
        bad_format = [[], "dev-a", [123], [""], ["x" * 129], [None]]
        for ids in bad_format:
            with self.subTest(device_ids=repr(ids)):
                # permissions 合法：确保 400 的确来自 device_ids 校验（校验顺序 device_ids 最前）
                r = await self.req("POST", "/api/temp-tokens", sid=sid,
                                   body={"hours": "1", "device_ids": ids,
                                         "permissions": ["basic"]})
                self.assertEqual(r.status, 400, (ids, r.body))
                self.assertEqual(self.data(r)["error"], "device_ids 格式不正确")
        for foreign in (self.dev_bob, "dev-nonexistent"):
            with self.subTest(foreign=foreign):
                before = len(self.temp_token_rows())
                r = await self.req("POST", "/api/temp-tokens", sid=sid,
                                   body={"hours": "1", "device_ids": [self.dev_a, foreign],
                                         "permissions": ["basic"]})
                self.assertEqual(r.status, 404)
                self.assertEqual(self.data(r)["error"], "设备不存在")
                self.assertNotIn(foreign, r.body.decode("utf-8"))
                self.assertEqual(len(self.temp_token_rows()), before)
        self.assertEqual(self.temp_token_rows(), [])


# ==========================================================================
# 4. 凭证安全
# ==========================================================================
class TestCredentialSecurity(TempTokenFixture):
    async def test_no_store_and_zero_plaintext_in_list_db_and_audit(self):
        resp = await self.issue("2.5")
        self.assertEqual(resp.status, 200, resp.body)
        self.assertEqual(resp.headers.get("Cache-Control"), "no-store")
        d = self.data(resp)
        token = d["control_token"]
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()

        sid = self.sids[self.alice["id"]]
        listed = await self.req("GET", "/api/temp-tokens", sid=sid)
        self.assertEqual(listed.headers.get("Cache-Control"), "no-store")
        body = listed.body.decode("utf-8")
        payload = self.data(listed)
        self.assertIn("server_time", payload)
        for item in payload["tokens"]:
            self.assertNotIn("control_token", item)
            self.assertNotIn("token_hash", item)
            self.assertTrue(item["token_prefix"].startswith("tw_"))
            self.assertIn(item["status"], ("active", "expired", "revoked"))
            self.assertIsInstance(item["remaining_seconds"], int)
            self.assertEqual(item["permissions"], ["basic"])
        self.assertNotIn(token, body)
        self.assertNotIn(digest, body)

        # 库内不存明文；审计表全量扫描确认明文与 tw_ 出现次数均为 0
        self.assertEqual(self.needle_hits(token), 0)
        self.assertEqual(self.needle_hits(token, audit_only=True), 0)
        self.assertEqual(self.needle_hits("tw_", audit_only=True), 0)
        self.assertGreaterEqual(self.audit_count("temp_token_issued", "ok"), 1)
        # 签发审计 detail 记录权限组，但仍不含任何凭证明文
        ok_detail = next(r["detail"] for r in self.audit_rows()
                         if r["action"] == "temp_token_issued" and r["result"] == "ok")
        self.assertIn("permissions=", ok_detail)
        self.assertNotIn(digest, ok_detail)

    async def test_forged_tampered_empty_and_long_tokens_all_401_uniform(self):
        d = await self.issue_ok("1")
        good = d["control_token"]
        tampered = good[:-1] + ("A" if good[-1] != "A" else "B")
        bad_tokens = [
            "", "tw_", "tw_" + "x" * 43, tampered, "tw_" + "A" * 10000,
            "tw_" + "!@#$%^&*()", "tw_" + good, "not-a-token",
            self.alice["control_token"] + " ", "x" * 4096,
        ]
        for bad in bad_tokens:
            with self.subTest(token=bad[:40]):
                r = await self.req("GET", "/api/session", token=bad)
                self.assertEqual(r.status, 401, r.body)
                self.assertEqual(self.data(r)["error"], UNAUTH_ERR)
        # 合法 token 仍然工作
        self.assertEqual((await self.req("GET", "/api/session", token=good)).status, 200)


# ==========================================================================
# 5. 兼容与幂等
# ==========================================================================
class TestCompatibilityAndIdempotency(TempTokenFixture):
    async def test_init_schema_idempotent_preserves_rows(self):
        d = await self.issue_ok("1")
        for _ in range(3):
            US.init_schema(self.db)
        with sqlite3.connect(self.db) as c:
            cols = {r[1] for r in c.execute("PRAGMA table_info(temp_tokens)").fetchall()}
            idx = {r[1] for r in c.execute("PRAGMA index_list(temp_tokens)").fetchall()}
        self.assertTrue({"token_hash", "token_prefix", "user_id", "allowed_device_ids",
                         "duration_seconds", "created_at", "expires_at", "revoked_at",
                         "last_used_at", "ip_created", "permissions"}.issubset(cols))
        self.assertTrue(idx)
        row = next(r for r in self.temp_token_rows() if r["id"] == d["id"])
        self.assertEqual(json.loads(row["permissions"]), ["basic"])
        self.assertTrue(any(r["id"] == d["id"] for r in self.temp_token_rows()))
        self.assertEqual((await self.req("GET", "/api/session",
                                         token=d["control_token"])).status, 200)

    async def test_concurrent_issue_and_use_do_not_overwrite(self):
        devices = [self.dev_a, self.dev_b] + [
            self.hub.create_device(f"conc-{i}", "mac", self.alice["id"])[0] for i in range(4)
        ]
        results = await asyncio.gather(*[
            self.issue("0.5" if i % 2 else "1", [dev]) for i, dev in enumerate(devices)
        ])
        self.assertTrue(all(r.status == 200 for r in results),
                        [r.body for r in results if r.status != 200])
        issued = [self.data(r) for r in results]
        self.assertEqual(len({x["id"] for x in issued}), len(devices))
        self.assertEqual(len({x["control_token"] for x in issued}), len(devices))
        uses = await asyncio.gather(*[
            self.req("GET", "/api/devices", token=x["control_token"]) for x in issued
        ])
        for i, r in enumerate(uses):
            self.assertEqual(r.status, 200)
            self.assertEqual([d["device_id"] for d in self.data(r)["devices"]], [devices[i]])
        rows = self.data(await self.req("GET", "/api/temp-tokens",
                                        sid=self.sids[self.alice["id"]]))["tokens"]
        self.assertEqual(len(rows), len(devices))

    async def test_concurrent_revoke_and_use_never_succeed_after_revoke(self):
        d = await self.issue_ok("2")
        token = d["control_token"]
        tid = d["id"]
        sid = self.sids[self.alice["id"]]
        before = await asyncio.gather(*[self.req("GET", "/api/session", token=token)
                                        for _ in range(10)])
        self.assertTrue(all(r.status == 200 for r in before))
        r = await self.req("DELETE", f"/api/temp-tokens/{tid}", sid=sid)
        self.assertEqual(r.status, 200)
        revoked_at = self.data(r)["revoked_at"]
        after = await asyncio.gather(*[self.req("GET", "/api/session", token=token)
                                       for _ in range(10)])
        self.assertTrue(all(x.status == 401 for x in after))

        # 并发撤销 + 使用混合：无 500，且使用不会在撤销时间戳之后落库
        d2 = await self.issue_ok("2")
        t2 = d2["control_token"]
        mixed = await asyncio.gather(
            *[self.req("GET", "/api/session", token=t2) for _ in range(12)],
            self.req("DELETE", f"/api/temp-tokens/{d2['id']}", sid=sid),
        )
        self.assertTrue(all(x.status in (200, 401) for x in mixed))
        self.assertEqual((await self.req("GET", "/api/session", token=t2)).status, 401)
        row = next(x for x in self.temp_token_rows() if x["id"] == d2["id"])
        self.assertEqual(US.temp_token_status(row), "revoked")
        if row["last_used_at"]:
            self.assertLessEqual(row["last_used_at"], row["revoked_at"])

    async def test_existing_main_token_behavior_unchanged(self):
        ta = self.hub.create_task(self.dev_a, "exec", {}, self.alice["id"])
        tb = self.hub.create_task(self.dev_b, "exec", {}, self.alice["id"])
        s = self.data(await self.req("GET", "/api/session", token=self.alice["control_token"]))
        self.assertEqual((s["via"], s.get("scoped", False)), ("token", False))
        devs = self.data(await self.req("GET", "/api/devices",
                                        token=self.alice["control_token"]))["devices"]
        self.assertEqual({x["device_id"] for x in devs}, {self.dev_a, self.dev_b})
        self.assertEqual((await self.req("GET", f"/api/tasks/{ta}",
                                         token=self.alice["control_token"])).status, 200)
        self.assertEqual((await self.req("GET", f"/api/tasks/{tb}",
                                         token=self.alice["control_token"])).status, 200)
        self.assertEqual((await self.req("GET", "/api/logs",
                                         token=self.alice["control_token"])).status, 200)
        # 跨用户主 token 隔离仍然成立
        bob_devs = self.data(await self.req("GET", "/api/devices",
                                            token=self.bob["control_token"]))["devices"]
        self.assertEqual([x["device_id"] for x in bob_devs], [self.dev_bob])
        self.assertEqual((await self.req("GET", f"/api/tasks/{ta}",
                                         token=self.bob["control_token"])).status, 404)

    async def test_touch_last_used_throttled(self):
        d = await self.issue_ok("2")
        tid = d["id"]
        with sqlite3.connect(self.db) as c:
            c.execute("UPDATE temp_tokens SET last_used_at=? WHERE id=?", ("2000-01-01T00:00:00+00:00", tid))
        with patch.dict(US._TEMP_TOKEN_LAST_USED, clear=True):
            US.touch_temp_token_last_used(self.db, tid, min_interval_seconds=60)
            first = next(x for x in self.temp_token_rows() if x["id"] == tid)["last_used_at"]
            self.assertNotEqual(first, "2000-01-01T00:00:00+00:00")
            with sqlite3.connect(self.db) as c:
                c.execute("UPDATE temp_tokens SET last_used_at=? WHERE id=?", ("2000-01-01T00:00:00+00:00", tid))
            US.touch_temp_token_last_used(self.db, tid, min_interval_seconds=60)
            second = next(x for x in self.temp_token_rows() if x["id"] == tid)["last_used_at"]
            self.assertEqual(second, "2000-01-01T00:00:00+00:00")


# ==========================================================================
# 6. 0.9.0 边界：合并 transfers / work / plans / transfer / windesk 后的总闸与兼容
# ==========================================================================
class TestZeroNineZeroBoundary(TempTokenFixture):
    """0.9.0 端点按权限组 fail-closed 放行；未开启的权限组一律 403 且不产生副作用。

    白名单总闸在 /api/transfers、/api/work、/api/plans、/api/transfer、/api/windesk
    与静态页面等全部分支之前拦截，所以 403 后相关表行数与 plans 内存记录必须不变。
    （权限开关落地后：缺省签发的 Token 只有「基础查看」，其余 5 组按组给中文文案。）
    """

    # 总闸默认文案（路径未归入任何权限组：既非管理台、也非 temp-tokens 管理路径）
    GATE_ERR = "临时 Token 无权访问该接口"
    ADMIN_ERR = "管理台操作请用会话登录"
    TEMP_MANAGE_ERR = "请用管理台登录后管理临时 Token"

    def _group_err(self, group: str) -> str:
        return "该临时 Token 未开启「%s」权限" % US.TEMP_PERMISSION_LABELS[group]

    def _side_effect_snapshot(self) -> dict:
        tables = ("transfer_jobs", "workflow_runs", "workflow_events",
                  "tasks", "temp_tokens", "devices")
        with sqlite3.connect(self.db) as c:
            counts = {t: c.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in tables}
        counts["plans_in_memory"] = len(self.api.plans.records)
        return counts

    async def test_temp_token_blocked_on_all_new_zero_nine_endpoints(self):
        d = await self.issue_ok("1", [self.dev_a, self.dev_b])  # 只开「基础查看」
        token = d["control_token"]
        health_step = {"steps": [{"id": "s1", "device_id": self.dev_a, "recipe": "health"}]}
        blocked = [
            ("workflow", "GET", "/work.html", None),
            ("transfer", "POST", "/api/transfers", {
                "source": {"device_id": self.dev_a, "path": "/tmp/a"},
                "targets": [{"device_id": self.dev_b, "path": "/tmp/b"}],
            }),
            ("transfer", "GET", "/api/transfers", None),
            ("transfer", "GET", "/api/transfers/tx-0123456789ab", None),
            ("transfer", "POST", "/api/transfers/tx-0123456789ab/cancel", {}),
            ("transfer", "POST", "/api/transfer", {
                "device_id": self.dev_a, "arguments": {"op": "stat", "path": "/tmp/a"},
            }),
            ("workflow", "POST", "/api/work", dict(key="blocked-run", **health_step)),
            ("workflow", "POST", "/api/work/preview", dict(key="blocked-preview", **health_step)),
            ("workflow", "GET", "/api/work", None),
            ("workflow", "GET", "/api/work/events", None),
            ("workflow", "GET", "/api/work/run-0123456789ab", None),
            ("workflow", "POST", "/api/work/run-0123456789ab", {"action": "cancel"}),
            ("plans", "POST", "/api/plans", {"items": [{
                "device_id": self.dev_a, "command": ["uname", "-a"], "effect": "probe",
            }]}),
            ("plans", "GET", "/api/plans/plan-0123456789ab", None),
            ("plans", "POST", "/api/plans/plan-0123456789ab", {"decision": "确认"}),
        ]
        audit_before = len(self.audit_rows())
        before = self._side_effect_snapshot()
        for group, method, path, body in blocked:
            with self.subTest(group=group, method=method, path=path):
                r = await self.req(method, path, token=token, body=body)
                self.assertEqual(r.status, 403, (path, r.body))
                self.assertEqual(self.data(r)["error"], self._group_err(group))
        # 未归入任何权限组的路径仍是默认文案（不是「未开启 XX 权限」）
        unmapped = [
            ("POST", "/api/logout", None),
            ("GET", "/api/tasks", None),
            ("GET", "/api/plans", None),
            ("DELETE", "/api/tasks/task-0123456789ab", None),
            ("GET", "/api/dashboard", None),
        ]
        for method, path, body in unmapped:
            with self.subTest(method=method, path=path):
                r = await self.req(method, path, token=token, body=body)
                self.assertEqual(r.status, 403, (path, r.body))
                self.assertEqual(self.data(r)["error"], self.GATE_ERR)
        # 403 后未产生 transfer_jobs / workflow_runs / workflow_events / 新 plan / 新任务，
        # 也未写任何业务审计（含 temp_token_issued 等）
        self.assertEqual(self._side_effect_snapshot(), before)
        self.assertEqual(len(self.audit_rows()), audit_before)
        self.assertEqual(before["transfer_jobs"], 0)
        self.assertEqual(before["workflow_runs"], 0)
        self.assertEqual(before["plans_in_memory"], 0)

    async def test_windesk_blocked_for_temp_token_and_via_guard_holds(self):
        """windesk 权限组 + 设备级收敛 + via 护栏三层防线。"""
        body = {"device_id": self.dev_a, "arguments": {"op": "status"}}
        d_basic = await self.issue_ok("1", [self.dev_a])  # 未开 windesk
        d_wd = await self.issue_ok("1", [self.dev_a], permissions=["windesk"])
        before = self._side_effect_snapshot()

        # ① 未开启 windesk 权限组：总闸 403 + 中文组名
        r = await self.req("POST", "/api/windesk", token=d_basic["control_token"], body=body)
        self.assertEqual(r.status, 403, r.body)
        self.assertEqual(self.data(r)["error"], self._group_err("windesk"))

        # ② 已开 windesk 但设备在白名单外：设备级收敛 404（与不存在同形）
        r = await self.req("POST", "/api/windesk", token=d_wd["control_token"],
                           body={"device_id": self.dev_b, "arguments": {"op": "status"}})
        self.assertEqual(r.status, 404, r.body)
        self.assertEqual(self.data(r)["error"], "device not found")
        r_missing = await self.req("POST", "/api/windesk", token=d_wd["control_token"],
                                   body={"device_id": "dev-nonexistent",
                                         "arguments": {"op": "status"}})
        self.assertEqual(r_missing.body, r.body)

        # ③ 会话调 /api/windesk：via 护栏 403（不因会话而放宽）
        r = await self.req("POST", "/api/windesk", sid=self.sids[self.alice["id"]], body=body)
        self.assertEqual(r.status, 403, r.body)
        self.assertEqual(self.data(r)["error"], "control token required")

        # ④ 白名单内设备：过设备校验后进入业务（离线设备按既定 409 device_offline）
        r = await self.req("POST", "/api/windesk", token=d_wd["control_token"], body=body)
        self.assertEqual(r.status, 409, r.body)
        self.assertEqual(self.data(r)["error_code"], "device_offline")

        # ⑤ 纵深防御：模拟总闸被误放宽，windesk 分支内仍按设备白名单收敛，且会话仍被 via 护栏拦
        with patch.object(self.api, "_temp_token_allowed", return_value=True):
            r_a = await self.req("POST", "/api/windesk", token=d_basic["control_token"], body=body)
            r_b = await self.req("POST", "/api/windesk", token=d_basic["control_token"],
                                 body={"device_id": self.dev_b, "arguments": {"op": "status"}})
            r_s = await self.req("POST", "/api/windesk", sid=self.sids[self.alice["id"]],
                                 body=body)
        self.assertEqual(r_a.status, 409, r_a.body)          # 白名单内 → 业务（离线 409）
        self.assertEqual(self.data(r_a)["error_code"], "device_offline")
        self.assertEqual(r_b.status, 404, r_b.body)          # 白名单外 → 仍 404
        self.assertEqual(self.data(r_b)["error"], "device not found")
        self.assertEqual(r_s.status, 403, r_s.body)          # 会话 → via 护栏
        self.assertEqual(self.data(r_s)["error"], "control token required")
        self.assertEqual(self._side_effect_snapshot(), before)

    async def test_session_cookie_still_full_scope_on_tasks_and_devices(self):
        d_bob = await self.issue_ok("1", [self.dev_bob], user=self.bob)
        alice_sid = self.sids[self.alice["id"]]
        # /api/devices：会话优先，返回 alice 全量设备
        devs = self.data(await self.req("GET", "/api/devices", sid=alice_sid,
                                        token=d_bob["control_token"]))["devices"]
        self.assertEqual({x["device_id"] for x in devs}, {self.dev_a, self.dev_b})
        # /api/tasks：会话优先，不被白名单/scope 误伤（通过越权拦截后按设备离线回 409）
        r = await self.req("POST", "/api/tasks", sid=alice_sid, token=d_bob["control_token"],
                           body={"device_id": self.dev_b, "tool": "exec", "arguments": {}})
        self.assertEqual(r.status, 409, r.body)
        # 但归属隔离不因会话优先而放宽：他人设备仍按不存在
        r_bob = await self.req("POST", "/api/tasks", sid=alice_sid, token=d_bob["control_token"],
                               body={"device_id": self.dev_bob, "tool": "exec", "arguments": {}})
        self.assertEqual(r_bob.status, 404, r_bob.body)

    async def test_main_token_keeps_zero_nine_endpoint_behavior(self):
        token = self.alice["control_token"]
        # 主 token（via=token）与合并前一致：按各端点原校验走，不是被总闸 403
        for path, expected in (("/api/transfers", {"transfers": []}),
                               ("/api/work", {"runs": []}),
                               ("/api/work/events", {"events": [], "cursor": 0})):
            with self.subTest(path=path):
                r = await self.req("GET", path, token=token)
                self.assertEqual(r.status, 200, r.body)
                self.assertEqual(self.data(r), expected)
        checks = [
            ("GET", "/api/transfers/tx-missing", None, 404, "transfer not found"),
            ("POST", "/api/transfers", {}, 400, None),
            ("GET", "/api/work/run-missing", None, 404, "workflow not found"),
            ("POST", "/api/work", {}, 400, "invalid identifier"),
            ("POST", "/api/work/preview", {}, 400, "invalid identifier"),
            ("GET", "/api/plans/plan-missing", None, 404, "plan missing or expired"),
            ("POST", "/api/plans", {}, 400, "expected 1 to 32 operations"),
            ("POST", "/api/transfer", {}, 400, "invalid transfer operation"),
            ("POST", "/api/windesk", {}, 400, "invalid WinDesk request"),
        ]
        for method, path, body, status, err in checks:
            with self.subTest(method=method, path=path):
                r = await self.req(method, path, token=token, body=body)
                self.assertEqual(r.status, status, (path, r.body))
                if err is not None:
                    self.assertEqual(self.data(r)["error"], err)

    async def test_temp_token_session_payload_exposes_scope_fields(self):
        d = await self.issue_ok("1", [self.dev_a])
        s = self.data(await self.req("GET", "/api/session", token=d["control_token"]))
        self.assertEqual(s["via"], "temp_token")
        self.assertIs(s["scoped"], True)
        self.assertEqual(s["expires_at"], d["expires_at"])
        self.assertEqual(s["device_count"], 1)
        self.assertEqual(s["hub_version"], VERSION)
        self.assertEqual((s["id"], s["email"], s["role"]),
                         (self.alice["id"], "alice@x.com", "user"))
        # 权限开关：默认签发的临时 Token 只开「基础查看」，会话载荷回显规范化顺序
        self.assertEqual(s["permissions"], ["basic"])
        # 多组权限按固定顺序回显（与服务端 TEMP_PERMISSIONS 一致）
        d2 = await self.issue_ok("1", [self.dev_a],
                                 permissions=["windesk", "transfer", "basic"])
        s2 = self.data(await self.req("GET", "/api/session", token=d2["control_token"]))
        self.assertEqual(s2["permissions"], ["basic", "transfer", "windesk"])
        # 主 token 会话载荷保持旧形状（不含 scoped / expires_at / device_count / permissions）
        main = self.data(await self.req("GET", "/api/session", token=self.alice["control_token"]))
        self.assertEqual(main["via"], "token")
        self.assertEqual(main["hub_version"], VERSION)
        self.assertFalse(main.get("scoped", False))
        self.assertNotIn("expires_at", main)
        self.assertNotIn("device_count", main)
        self.assertNotIn("permissions", main)
        self.assertNotIn("scoped", main)
        # 会话登录同样不带这两个新增字段（前端旧逻辑不受影响）
        sess = self.data(await self.req("GET", "/api/session", sid=self.sids[self.alice["id"]]))
        self.assertEqual(sess["via"], "session")
        self.assertNotIn("permissions", sess)
        self.assertNotIn("scoped", sess)


if __name__ == "__main__":
    unittest.main()
