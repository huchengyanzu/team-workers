"""临时控制 Token 权限开关 / PATCH 动态改权 / 0.9.0 设备级收敛 —— 独立验收用例。

验收口径（与实现同源，逐条断言）：
A 签发校验：6 组枚举、规范化顺序、缺失/空/畸形文案、校验顺序（device_ids→permissions→hours→归属）
B 权限门禁矩阵：6 组 × 各组端点（开组进业务、未开组 403 中文组名）、未映射路径、管理台/管理路径、
  403 无副作用、GET /api/session 恒放行
C 设备级收敛：/api/transfer、/api/transfers*、/api/work*（含 events 游标分页）、/api/plans*、/api/windesk
D 权限动态可变 PATCH：即时生效（同一个 token 值下一请求即按新权限判定）、校验/错误、
  跨用户/非会话/撤销与过期的状态门禁、字段不变量与审计可见性、并发 PATCH×DELETE
E 旧库迁移兼容：旧表补列幂等、旧行 fail-closed（'[]'）、畸形库值容错不 500
F 回归：会话与主 token 行为与 0.9.0 之前一致、_authenticate 仍返回 4 元组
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
from server import HttpApi, Hub, now_iso

# 拼接构造：满足口令强度（≥12 位、大小写/数字/特殊符号），避免单字面量
PASSWORD = "".join(["Qa", "-Perms!", "2026"])
UNAUTH_ERR = "未登录或凭证无效"
GATE_ERR = "临时 Token 无权访问该接口"
ADMIN_ERR = "管理台操作请用会话登录"
TEMP_MANAGE_ERR = "请用管理台登录后管理临时 Token"
WORK = {"x-work-request": "1"}
TABLES = ("transfer_jobs", "workflow_runs", "workflow_events", "tasks",
          "temp_tokens", "devices", "users")


class _LiveConn:
    """最小设备连接桩（0.9.0 dispatch_task 会读 conn.info / conn.inflight）。"""

    def __init__(self, owner_id: int):
        self.last_seen = time.time()
        self.owner_id = owner_id
        self.ws = None
        self.info = {}
        self.inflight = set()


class _FakeWS:
    """满足 `Hub.device_handler` 需要的最小帧队列（recv / send / async for / close）。"""

    def __init__(self, auth_frame: dict):
        self.queue: asyncio.Queue = asyncio.Queue()
        self.sent: list[str] = []
        self.closed = False
        self.queue.put_nowait(json.dumps(auth_frame))

    def feed(self, raw) -> None:
        self.queue.put_nowait(raw)

    async def recv(self):
        return await self.queue.get()

    async def send(self, raw) -> None:
        self.sent.append(raw)

    def __aiter__(self):
        return self

    async def __anext__(self):
        raw = await self.queue.get()
        if raw is None:
            raise StopAsyncIteration
        return raw

    async def close(self, code: int = 1000, reason: str = "") -> None:
        self.closed = True
        self.feed(None)


class PermissionFixture(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "hub.db")
        self.hub = Hub(self.db, "hub-token")
        self.api = HttpApi(self.hub, self.db, "hub-token")
        # 传输/工作流会起后台驱动循环。验收只判路由与状态（wire 级行为），
        # 故禁用驱动避免竞态；路由/持久化/收敛逻辑全部走真实实现。
        self._patches = [
            patch.object(self.hub.workflows, "start", lambda: None),
            patch.object(self.hub.file_jobs, "start", lambda: None),
        ]
        for p in self._patches:
            p.start()
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(self._stop_patches)
        self.admin, err = US.create_user(self.db, "admin@x.com", PASSWORD, "admin")
        assert not err
        self.alice, err = US.create_user(self.db, "alice@x.com", PASSWORD, "user")
        assert not err
        self.bob, err = US.create_user(self.db, "bob@x.com", PASSWORD, "user")
        assert not err
        self.dev_a, self.dev_a_key = self.hub.create_device("alice-mac", "mac", self.alice["id"])
        self.dev_b, self.dev_b_key = self.hub.create_device("alice-win", "win", self.alice["id"])
        self.dev_c, _ = self.hub.create_device("alice-linux", "linux", self.alice["id"])
        self.dev_bob, _ = self.hub.create_device("bob-mac", "mac", self.bob["id"])
        self.sids = {
            self.admin["id"]: self.login(self.admin),
            self.alice["id"]: self.login(self.alice),
            self.bob["id"]: self.login(self.bob),
        }

    def _stop_patches(self):
        for p in self._patches:
            p.stop()

    async def asyncTearDown(self):
        workers = [r["worker"] for r in self.api.plans.records.values() if r.get("worker")]
        for w in workers:
            if not w.done():
                w.cancel()
        await asyncio.gather(*workers, return_exceptions=True)
        await self.hub.workflows.close()
        await self.hub.file_jobs.close()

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

    async def issue(self, hours="1", device_ids=None, permissions=None, *,
                    sid=None, user=None):
        if sid is None:
            sid = self.sids[(user or self.alice)["id"]]
        if device_ids is None:
            device_ids = [self.dev_a]
        if permissions is None:
            permissions = ["basic"]
        return await self.req("POST", "/api/temp-tokens", sid=sid,
                              body={"hours": hours, "device_ids": device_ids,
                                    "permissions": permissions})

    async def issue_ok(self, hours="1", device_ids=None, permissions=None, *,
                       sid=None, user=None) -> dict:
        resp = await self.issue(hours, device_ids, permissions, sid=sid, user=user)
        self.assertEqual(resp.status, 200, (resp.status, resp.body))
        data = self.data(resp)
        self.assertTrue(data["control_token"].startswith("tw_"))
        return data

    async def patch_perms(self, tid, permissions, *, sid=None, body=None, token=""):
        if sid is None:
            sid = self.sids[self.alice["id"]]
        payload = {"permissions": permissions} if body is None else body
        return await self.req("PATCH", f"/api/temp-tokens/{tid}", sid=sid,
                              token=token, body=payload)

    @staticmethod
    def _perm_err(group: str) -> str:
        return "该临时 Token 未开启「%s」权限" % US.TEMP_PERMISSION_LABELS[group]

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
        with sqlite3.connect(self.db) as c:
            tables = self._audit_tables(c) if audit_only else [
                r[0] for r in c.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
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

    def row_of(self, tid: int) -> dict:
        return next(r for r in self.temp_token_rows() if r["id"] == tid)

    def set_permissions_raw(self, tid: int, raw) -> None:
        with sqlite3.connect(self.db) as c:
            c.execute("UPDATE temp_tokens SET permissions=? WHERE id=?", (raw, tid))

    def expire_in_db(self, tid: int, seconds: int = 10) -> None:
        past = (datetime.now(timezone.utc) - timedelta(seconds=seconds)).isoformat(timespec="seconds")
        with sqlite3.connect(self.db) as c:
            c.execute("UPDATE temp_tokens SET expires_at=? WHERE id=?", (past, tid))

    def count(self, table: str) -> int:
        with sqlite3.connect(self.db) as c:
            return c.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]

    def snapshot(self) -> dict:
        counts = {t: self.count(t) for t in ("transfer_jobs", "workflow_runs",
                                             "workflow_events", "tasks", "temp_tokens",
                                             "devices")}
        counts["plans_in_memory"] = len(self.api.plans.records)
        return counts

    def job_state(self, job_id: str) -> str | None:
        with sqlite3.connect(self.db) as c:
            row = c.execute("SELECT state FROM transfer_jobs WHERE id=?", (job_id,)).fetchone()
        return row[0] if row else None

    def run_state(self, run_id: str) -> str | None:
        with sqlite3.connect(self.db) as c:
            row = c.execute("SELECT state FROM workflow_runs WHERE id=?", (run_id,)).fetchone()
        return row[0] if row else None

    def set_hostname(self, device_id: str, hostname: str) -> None:
        self.hub.update_device_state(device_id, "offline", {"hostname": hostname})

    def add_event(self, subject: str, kind: str = "online", owner: int | None = None) -> int:
        with sqlite3.connect(self.db) as c:
            cur = c.execute(
                "INSERT INTO workflow_events(owner,stamp,subject,kind,detail) VALUES(?,?,?,?,?)",
                (owner or self.alice["id"], time.time(), subject, kind, ""),
            )
            return cur.lastrowid

    def add_run(self, run_id: str, devices, owner: int | None = None) -> None:
        owner = owner or self.alice["id"]
        payload = {"id": run_id, "owner": owner, "name": run_id, "state": "waiting",
                   "steps": [{"id": f"s{i}", "device_id": d, "state": "waiting"}
                             for i, d in enumerate(devices)],
                   "history": []}
        with sqlite3.connect(self.db) as c:
            c.execute("INSERT INTO workflow_runs VALUES(?,?,?,?,?,?)",
                      (run_id, owner, run_id, "waiting", time.time(), json.dumps(payload)))

    # ---------- 业务夹具 ----------
    @staticmethod
    def work_body(key: str, devices) -> dict:
        return {"key": key, "steps": [{"id": f"s{i}", "device_id": d, "recipe": "health"}
                                      for i, d in enumerate(devices)]}

    async def make_run(self, key: str, devices) -> dict:
        r = await self.req("POST", "/api/work", sid=self.sids[self.alice["id"]],
                           headers=WORK, body=self.work_body(key, devices))
        self.assertEqual(r.status, 200, r.body)
        return self.data(r)

    @staticmethod
    def job_body(src_dev, src_path, dst_dev, dst_path) -> dict:
        return {"source": {"device_id": src_dev, "path": src_path},
                "targets": [{"device_id": dst_dev, "path": dst_path}]}

    async def make_job(self, src_dev, src_path, dst_dev, dst_path) -> str:
        r = await self.req("POST", "/api/transfers", sid=self.sids[self.alice["id"]],
                           headers=WORK, body=self.job_body(src_dev, src_path, dst_dev, dst_path))
        self.assertEqual(r.status, 200, r.body)
        return self.data(r)["transfers"][0]["id"]


# ==========================================================================
# A. 签发校验
# ==========================================================================
class TestIssuance(PermissionFixture):
    async def test_each_group_can_be_issued_alone_and_is_echoed(self):
        # 契约固定：枚举顺序 = 规范化顺序 = UI 展示顺序；6 组中文名逐条钉死
        self.assertEqual(list(US.TEMP_PERMISSIONS),
                         ["basic", "exec", "transfer", "workflow", "plans", "windesk"])
        self.assertEqual(US.TEMP_PERMISSION_LABELS,
                         {"basic": "基础查看", "exec": "执行命令", "transfer": "文件传输", "workflow": "工作流",
                          "plans": "计划审批", "windesk": "桌面 WinDesk"})
        for group in US.TEMP_PERMISSIONS:
            with self.subTest(group=group):
                before_ok = self.audit_count("temp_token_issued", "ok")
                d = await self.issue_ok(permissions=[group])
                self.assertEqual(d["permissions"], [group])
                self.assertEqual(json.loads(self.row_of(d["id"])["permissions"]), [group])
                listed = self.data(await self.req(
                    "GET", "/api/temp-tokens", sid=self.sids[self.alice["id"]]))["tokens"]
                self.assertEqual(
                    next(x for x in listed if x["id"] == d["id"])["permissions"], [group])
                self.assertEqual(self.audit_count("temp_token_issued", "ok"), before_ok + 1)
                detail = next(r["detail"] for r in self.audit_rows()
                              if r["action"] == "temp_token_issued" and r["result"] == "ok"
                              and r["target"] == "temp_token#%s" % d["id"])
                self.assertIn("permissions=" + group, detail)

    async def test_combination_order_and_duplicates_are_normalized(self):
        cases = [
            (["windesk", "basic", "basic"], ["basic", "windesk"]),
            (["plans", "transfer", "basic", "workflow", "windesk", "exec"],
             list(US.TEMP_PERMISSIONS)),
            (["windesk", "exec", "plans", "workflow", "transfer", "basic", "transfer"],
             list(US.TEMP_PERMISSIONS)),
            (["plans", "windesk"], ["plans", "windesk"]),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                d = await self.issue_ok(permissions=raw)
                self.assertEqual(d["permissions"], expected)
                self.assertEqual(json.loads(self.row_of(d["id"])["permissions"]), expected)

    async def test_missing_null_and_empty_permissions_rejected(self):
        sid = self.sids[self.alice["id"]]
        bodies = [
            {"hours": "1", "device_ids": [self.dev_a]},                        # 缺失
            {"hours": "1", "device_ids": [self.dev_a], "permissions": None},   # null
            {"hours": "1", "device_ids": [self.dev_a], "permissions": []},     # 空
        ]
        for body in bodies:
            with self.subTest(body=body):
                rows_before = len(self.temp_token_rows())
                ok_before = self.audit_count("temp_token_issued", "ok")
                r = await self.req("POST", "/api/temp-tokens", sid=sid, body=body)
                self.assertEqual(r.status, 400, r.body)
                self.assertEqual(self.data(r)["error"], US.PERM_EMPTY_ERR)
                self.assertEqual(len(self.temp_token_rows()), rows_before)
                self.assertEqual(self.audit_count("temp_token_issued", "ok"), ok_before)
        self.assertEqual(self.temp_token_rows(), [])
        rejects = [x for x in self.audit_rows()
                   if x["action"] == "temp_token_issued" and x["result"] == "reject"]
        self.assertEqual(len(rejects), len(bodies))
        self.assertTrue(all(x["detail"] == "empty permissions" for x in rejects))
        self.assertEqual(self.needle_hits("tw_", audit_only=True), 0)

    async def test_malformed_permissions_rejected(self):
        sid = self.sids[self.alice["id"]]
        bad = ["basic", {"basic": True}, ["root"], ["BASIC"], [1], [True], [["basic"]],
               ["basic", ""], [" basic"], ["basic", None], 5, True, ["basic", "admin"],
               ["basic", {"x": 1}], ["basic", "transfer "]]
        for value in bad:
            with self.subTest(permissions=repr(value)):
                rows_before = len(self.temp_token_rows())
                r = await self.req("POST", "/api/temp-tokens", sid=sid,
                                   body={"hours": "1", "device_ids": [self.dev_a],
                                         "permissions": value})
                self.assertEqual(r.status, 400, (value, r.body))
                self.assertEqual(self.data(r)["error"], US.PERM_FORMAT_ERR)
                self.assertEqual(len(self.temp_token_rows()), rows_before)
        self.assertEqual(self.temp_token_rows(), [])
        rejects = [x for x in self.audit_rows()
                   if x["action"] == "temp_token_issued" and x["result"] == "reject"]
        self.assertEqual(len(rejects), len(bad))
        self.assertTrue(all(x["detail"] == "invalid permissions" for x in rejects))
        self.assertEqual(self.needle_hits("tw_", audit_only=True), 0)

    async def test_validation_order_and_no_side_effects(self):
        sid = self.sids[self.alice["id"]]
        cases = [
            # device_ids 先于 permissions，permissions 先于 hours，hours 先于设备归属
            ({"hours": "0", "device_ids": [], "permissions": ["nope"]},
             400, "device_ids 格式不正确"),
            ({"hours": "0", "device_ids": [self.dev_a]}, 400, US.PERM_EMPTY_ERR),
            ({"hours": "0", "device_ids": [self.dev_a], "permissions": []},
             400, US.PERM_EMPTY_ERR),
            ({"hours": "0", "device_ids": [self.dev_a], "permissions": ["nope"]},
             400, US.PERM_FORMAT_ERR),
            ({"hours": "0", "device_ids": [self.dev_a], "permissions": ["basic"]},
             400, "hours 格式不正确"),
            ({"hours": "1", "device_ids": self.dev_a, "permissions": ["nope"]},
             400, "device_ids 格式不正确"),
            ({"hours": "1", "device_ids": [self.dev_bob], "permissions": ["basic"]},
             404, "设备不存在"),
            ({"hours": "1", "device_ids": ["dev-nonexistent"], "permissions": ["basic"]},
             404, "设备不存在"),
        ]
        for body, status, expected in cases:
            with self.subTest(body=body):
                rows_before = len(self.temp_token_rows())
                ok_before = self.audit_count("temp_token_issued", "ok")
                r = await self.req("POST", "/api/temp-tokens", sid=sid, body=body)
                self.assertEqual(r.status, status, (body, r.body))
                self.assertEqual(self.data(r)["error"], expected)
                self.assertEqual(len(self.temp_token_rows()), rows_before)
                self.assertEqual(self.audit_count("temp_token_issued", "ok"), ok_before)
        self.assertEqual(self.temp_token_rows(), [])
        self.assertEqual(self.needle_hits("tw_", audit_only=True), 0)


# ==========================================================================
# B. 权限门禁矩阵
# ==========================================================================
class TestPermissionGate(PermissionFixture):
    def _probes(self):
        return [
            ("basic", "GET", "/api/overview", None),
            ("basic", "GET", "/api/devices", None),
            ("basic", "GET", "/api/logs", None),
            ("basic", "GET", "/api/log-actions", None),
            ("exec", "POST", "/api/tasks",
             {"device_id": self.dev_a, "tool": "exec", "arguments": {}}),
            ("exec", "GET", "/api/tasks/task-missing", None),
            ("transfer", "POST", "/api/transfer",
             {"device_id": self.dev_a, "arguments": {"op": "stat", "path": "/tmp/a"}}),
            ("transfer", "GET", "/api/transfers", None),
            ("transfer", "POST", "/api/transfers",
             self.job_body(self.dev_a, "/tmp/s", self.dev_a, "/tmp/t")),
            ("transfer", "GET", "/api/transfers/tx-missing", None),
            ("transfer", "POST", "/api/transfers/tx-missing/cancel", {}),
            ("workflow", "GET", "/work.html", None),
            ("workflow", "POST", "/api/work/preview", self.work_body("matrix-prev", [self.dev_a])),
            ("workflow", "GET", "/api/work", None),
            ("workflow", "POST", "/api/work", self.work_body("matrix-run", [self.dev_a])),
            ("workflow", "GET", "/api/work/events", None),
            ("workflow", "GET", "/api/work/run-missing", None),
            ("workflow", "POST", "/api/work/run-missing", {"action": "cancel"}),
            ("plans", "POST", "/api/plans", {"items": [{
                "device_id": self.dev_a, "command": ["uname", "-a"], "effect": "probe"}]}),
            ("plans", "GET", "/api/plans/plan-missing", None),
            ("plans", "POST", "/api/plans/plan-missing", {"decision": "确认"}),
            ("windesk", "POST", "/api/windesk",
             {"device_id": self.dev_a, "arguments": {"op": "status"}}),
        ]

    async def test_group_gate_matrix(self):
        probes = self._probes()
        # 每一组端点都被矩阵覆盖（6 个组、22 条路径）
        self.assertEqual({p[0] for p in probes}, set(US.TEMP_PERMISSIONS))
        for token_group in US.TEMP_PERMISSIONS:
            d = await self.issue_ok("1", [self.dev_a, self.dev_b], permissions=[token_group])
            token = d["control_token"]
            for group, method, path, body in probes:
                with self.subTest(token_group=token_group, method=method, path=path):
                    r = await self.req(method, path, token=token, body=body)
                    if group == token_group:
                        # 已开启：进入业务分支（200/400/404/409 皆可，但绝不是权限 403）
                        self.assertNotEqual(r.status, 403, (path, r.body))
                    else:
                        self.assertEqual(r.status, 403, (path, r.body))
                        self.assertEqual(self.data(r)["error"], self._perm_err(group))

    async def test_work_html_only_with_workflow_group(self):
        d_wf = await self.issue_ok("1", [self.dev_a], permissions=["workflow"])
        r = await self.req("GET", "/work.html", token=d_wf["control_token"])
        self.assertEqual(r.status, 200, r.body)
        self.assertIn("text/html", r.ctype)
        self.assertIn(b"<", r.body)
        # 基础查看令牌（默认签发）不放行静态页面，且给的是组名文案
        d_basic = await self.issue_ok("1", [self.dev_a])
        r = await self.req("GET", "/work.html", token=d_basic["control_token"])
        self.assertEqual(r.status, 403, r.body)
        self.assertEqual(self.data(r)["error"], self._perm_err("workflow"))

    async def test_unmapped_admin_and_management_paths_keep_their_messages(self):
        # 即便 6 组权限全开，未映射路径 / 管理台 / 临时 Token 管理路径仍然一律 403
        d = await self.issue_ok("1", [self.dev_a, self.dev_b],
                                permissions=["windesk", "plans", "workflow",
                                             "transfer", "basic", "exec"])
        token, tid = d["control_token"], d["id"]
        unmapped = [
            ("POST", "/api/logout", None),          # 无会话也换不到登出分支
            ("GET", "/api/tasks", None),            # 无 id 的集合路径不映射
            ("GET", "/api/plans", None),
            ("DELETE", "/api/tasks/task-0123456789ab", None),
            ("PUT", "/api/devices", {}),
            ("GET", "/api/unknown", None),
        ]
        for method, path, body in unmapped:
            with self.subTest(path=path, method=method):
                r = await self.req(method, path, token=token, body=body)
                self.assertEqual(r.status, 403, (path, r.body))
                self.assertEqual(self.data(r)["error"], GATE_ERR)
        admin_paths = [
            ("GET", "/admin.html", None),
            ("GET", "/api/admin/users", None),
            ("GET", "/api/admin/devices", None),
            ("POST", "/api/admin/devices", {"display_name": "x"}),
            ("DELETE", "/api/admin/devices/%s" % self.dev_a, None),
            ("POST", "/api/admin/users/%s/enabled" % self.alice["id"], {"enabled": False}),
        ]
        for method, path, body in admin_paths:
            with self.subTest(path=path, method=method):
                r = await self.req(method, path, token=token, body=body)
                self.assertEqual(r.status, 403, (path, r.body))
                self.assertEqual(self.data(r)["error"], ADMIN_ERR)
        manage_paths = [
            ("GET", "/api/temp-tokens", None),
            ("POST", "/api/temp-tokens", {"hours": "1", "device_ids": [self.dev_a],
                                          "permissions": ["basic"]}),
            ("GET", "/api/temp-tokens/%s" % tid, None),
            ("PATCH", "/api/temp-tokens/%s" % tid, {"permissions": ["basic"]}),
            ("DELETE", "/api/temp-tokens/%s" % tid, None),
        ]
        for method, path, body in manage_paths:
            with self.subTest(path=path, method=method):
                r = await self.req(method, path, token=token, body=body)
                self.assertEqual(r.status, 403, (path, r.body))
                self.assertEqual(self.data(r)["error"], TEMP_MANAGE_ERR)
        # 全权限令牌也删不掉自己、降不了自己的权、动不了自己的设备
        row = self.row_of(tid)
        self.assertIsNone(row["revoked_at"])
        self.assertEqual(json.loads(row["permissions"]), list(US.TEMP_PERMISSIONS))
        self.assertEqual((await self.req("GET", "/api/session", token=token)).status, 200)
        devs = self.data(await self.req("GET", "/api/devices", token=token))["devices"]
        self.assertEqual({x["device_id"] for x in devs}, {self.dev_a, self.dev_b})
        self.assertEqual(len(self.hub.list_devices(self.alice["id"])), 3)  # dev_c 未被删除

    async def test_403_responses_leave_no_side_effects(self):
        d = await self.issue_ok("1", [self.dev_a])  # 只开「基础查看」
        token = d["control_token"]
        probes = [
            ("GET", "/work.html", None),
            ("POST", "/api/transfers",
             self.job_body(self.dev_a, "/tmp/s", self.dev_a, "/tmp/t")),
            ("POST", "/api/transfer",
             {"device_id": self.dev_a, "arguments": {"op": "stat", "path": "/tmp/a"}}),
            ("POST", "/api/work", self.work_body("noop-run", [self.dev_a])),
            ("POST", "/api/work/preview", self.work_body("noop-prev", [self.dev_a])),
            ("POST", "/api/work/run-missing", {"action": "cancel"}),
            ("POST", "/api/plans", {"items": [{
                "device_id": self.dev_a, "command": ["uname"], "effect": "probe"}]}),
            ("POST", "/api/windesk", {"device_id": self.dev_a, "arguments": {"op": "status"}}),
            ("GET", "/api/logout-not-exist", None),
        ]
        before = self.snapshot()
        audit_before = len(self.audit_rows())
        task_rows_before = self.count("tasks")
        for method, path, body in probes:
            with self.subTest(path=path, method=method):
                r = await self.req(method, path, token=token, body=body)
                self.assertEqual(r.status, 403, (path, r.body))
                # 每条 403 之后逐次核对：表行数 / 内存 plan / 审计条数均不变
                self.assertEqual(self.snapshot(), before)
                self.assertEqual(len(self.audit_rows()), audit_before)
        self.assertEqual(self.api.plans.records, {})
        self.assertEqual(self.count("tasks"), task_rows_before)
        self.assertEqual(before["transfer_jobs"], 0)
        self.assertEqual(before["workflow_runs"], 0)
        self.assertEqual(before["workflow_events"], 0)

    async def test_session_endpoint_always_ok_for_any_permission_set(self):
        cases = []
        d_full = await self.issue_ok("1", [self.dev_a],
                                     permissions=["windesk", "plans", "transfer",
                                                  "workflow", "basic", "exec"])
        cases.append((d_full, list(US.TEMP_PERMISSIONS)))
        d_one = await self.issue_ok("1", [self.dev_a], permissions=["plans"])
        cases.append((d_one, ["plans"]))
        # 历史 Token（权限列被写回空数组）：会话端点仍 200，其余端点 fail-closed
        d_legacy = await self.issue_ok("1", [self.dev_a], permissions=["basic"])
        self.set_permissions_raw(d_legacy["id"], "[]")
        cases.append((d_legacy, []))
        for d, expected in cases:
            with self.subTest(expected=expected):
                r = await self.req("GET", "/api/session", token=d["control_token"])
                self.assertEqual(r.status, 200, r.body)
                payload = self.data(r)
                self.assertEqual(payload["via"], "temp_token")
                self.assertIs(payload["scoped"], True)
                self.assertEqual(payload["permissions"], expected)
                self.assertEqual(payload["device_count"], 1)
        # 空权限令牌：连最基本的 overview/devices 也 403「基础查看」
        for path in ("/api/overview", "/api/devices", "/api/logs", "/api/log-actions"):
            r = await self.req("GET", path, token=d_legacy["control_token"])
            self.assertEqual(r.status, 403, (path, r.body))
            self.assertEqual(self.data(r)["error"], self._perm_err("basic"))


# ==========================================================================
# C-1. /api/transfer（单操作 relay）
# ==========================================================================
class TestTransferOpScope(PermissionFixture):
    async def test_out_of_scope_is_404_before_validation_and_audits_nothing(self):
        d = await self.issue_ok("1", [self.dev_a], permissions=["transfer"])
        token = d["control_token"]
        r_out = await self.req("POST", "/api/transfer", token=token,
                               body={"device_id": self.dev_b,
                                     "arguments": {"op": "stat", "path": "/tmp/a"}})
        r_missing = await self.req("POST", "/api/transfer", token=token,
                                   body={"device_id": "dev-nonexistent",
                                         "arguments": {"op": "stat", "path": "/tmp/a"}})
        self.assertEqual(r_out.status, 404, r_out.body)
        self.assertEqual(self.data(r_out)["error"], "device not found")
        # 越权设备与不存在设备同 body（不泄露存在性）
        self.assertEqual(r_out.body, r_missing.body)

        # 越权 + 参数非法：仍 404（设备校验先于参数校验），且不写 file_transfer 审计
        audit_before = self.audit_count("file_transfer")
        bad_bodies = [
            {"device_id": self.dev_b, "arguments": {"op": "evil"}},
            {"device_id": self.dev_b, "arguments": "not-a-dict"},
            {"device_id": self.dev_b},
            {"device_id": self.dev_bob, "arguments": {"op": "stat", "path": "/tmp/a"}},
            {"device_id": 123, "arguments": {"op": "stat"}},
        ]
        for body in bad_bodies:
            with self.subTest(body=body):
                r = await self.req("POST", "/api/transfer", token=token, body=body)
                self.assertEqual(r.status, 404, (body, r.body))
                self.assertEqual(self.data(r)["error"], "device not found")
        self.assertEqual(self.audit_count("file_transfer"), audit_before)

    async def test_in_scope_enters_business_branches(self):
        d = await self.issue_ok("1", [self.dev_a], permissions=["transfer"])
        token = d["control_token"]
        # 白名单内 + 合法 op，设备离线：既定业务错误 409 device_offline（不是 403/404）
        before = self.audit_count("file_transfer")
        r = await self.req("POST", "/api/transfer", token=token,
                           body={"device_id": self.dev_a,
                                 "arguments": {"op": "stat", "path": "/tmp/a"}})
        self.assertEqual(r.status, 409, r.body)
        self.assertEqual(self.data(r)["error_code"], "device_offline")
        self.assertEqual(self.audit_count("file_transfer"), before + 1)
        # 白名单内 + 非法 op：参数校验 400（越权前拦的是 404，两者可区分）
        r = await self.req("POST", "/api/transfer", token=token,
                           body={"device_id": self.dev_a, "arguments": {"op": "evil"}})
        self.assertEqual(r.status, 400, r.body)
        self.assertEqual(self.data(r)["error"], "invalid transfer operation")
        # 白名单内 + 在线但未声明可续传：业务 400（说明请求真的进到了 hub.transfer）
        self.hub.conns[self.dev_a] = _LiveConn(self.alice["id"])
        r = await self.req("POST", "/api/transfer", token=token,
                           body={"device_id": self.dev_a,
                                 "arguments": {"op": "stat", "path": "/tmp/a"}})
        self.assertEqual(r.status, 400, r.body)
        self.assertEqual(self.data(r)["error"],
                         "upgrade the device to use resumable transfers")


# ==========================================================================
# C-2. /api/transfers（设备到设备任务）
# ==========================================================================
class TestTransferJobsScope(PermissionFixture):
    async def test_submit_rejects_out_of_scope_devices_with_same_shape(self):
        d = await self.issue_ok("1", [self.dev_a], permissions=["transfer"])
        token = d["control_token"]
        cases = [
            (self.dev_a, self.dev_b, self.dev_b),          # target 越权
            (self.dev_b, self.dev_a, self.dev_b),          # source 越权
            (self.dev_b, self.dev_b, self.dev_b),          # 全外
            (self.dev_a, "dev-nonexistent", "dev-nonexistent"),
        ]
        for src, dst, offending in cases:
            with self.subTest(src=src, dst=dst):
                rows_before = self.count("transfer_jobs")
                r = await self.req("POST", "/api/transfers", token=token,
                                   body=self.job_body(src, "/tmp/s", dst, "/tmp/t"))
                self.assertEqual(r.status, 400, r.body)
                self.assertEqual(
                    self.data(r)["error"],
                    "设备不存在、已停用或重名，请用设备 ID：" + offending)
                self.assertEqual(self.count("transfer_jobs"), rows_before)
        # 白名单内的正常提交：200 生成 job（响应形状不变，无 total）
        r = await self.req("POST", "/api/transfers", token=token,
                           body=self.job_body(self.dev_a, "/tmp/s", self.dev_a, "/tmp/t"))
        self.assertEqual(r.status, 200, r.body)
        payload = self.data(r)
        self.assertEqual(set(payload), {"transfers"})
        self.assertEqual(len(payload["transfers"]), 1)
        job = payload["transfers"][0]
        self.assertEqual(job["source"]["device_id"], self.dev_a)
        self.assertEqual(job["target"]["device_id"], self.dev_a)
        self.assertEqual(self.job_state(job["id"]), "queued")

    async def test_list_single_and_actions_are_device_scoped(self):
        # 会话建 3 类 job：全内 / 跨范围 / 全外
        j_in = await self.make_job(self.dev_a, "/s/in", self.dev_a, "/t/in")
        j_cross = await self.make_job(self.dev_a, "/s/cross", self.dev_b, "/t/cross")
        j_out = await self.make_job(self.dev_b, "/s/out", self.dev_b, "/t/out")
        d = await self.issue_ok("1", [self.dev_a], permissions=["transfer"])
        token = d["control_token"]

        # 列表：只见全内那条；响应仍 {"transfers":[...]}，无 total
        r = await self.req("GET", "/api/transfers", token=token)
        self.assertEqual(r.status, 200, r.body)
        payload = self.data(r)
        self.assertEqual(set(payload), {"transfers"})
        self.assertEqual([j["id"] for j in payload["transfers"]], [j_in])
        # 会话（无收敛）仍见全部 3 条
        s = self.data(await self.req("GET", "/api/transfers", sid=self.sids[self.alice["id"]]))
        self.assertEqual({j["id"] for j in s["transfers"]}, {j_in, j_cross, j_out})

        # 单条 GET：越权与不存在同形 404
        self.assertEqual((await self.req("GET", "/api/transfers/" + j_in, token=token)).status, 200)
        for job in (j_cross, j_out, "tx-nonexistent"):
            r = await self.req("GET", "/api/transfers/" + job, token=token)
            self.assertEqual(r.status, 404, (job, r.body))
            self.assertEqual(self.data(r)["error"], "transfer not found")

        # 这几个 job 都还在内存 live 表里（route 取单条时 live 优先），
        # 记录 live 快照：越权访问不得改动 live 里的对象（含 updated 时间戳）
        live = self.hub.file_jobs.live
        self.assertTrue({j_in, j_cross, j_out}.issubset(live))
        live_before = {job: dict(live[job]) for job in (j_cross, j_out)}

        # 动作：越权 job 一律 404 且先于状态机（cancel/pause/resume/retry 都不改状态）
        for action in ("cancel", "pause", "resume", "retry"):
            for job in (j_cross, j_out):
                with self.subTest(action=action, job=job):
                    r = await self.req("POST", f"/api/transfers/{job}/{action}", token=token,
                                       body={})
                    self.assertEqual(r.status, 404, r.body)
                    self.assertEqual(self.data(r)["error"], "transfer not found")
        self.assertEqual(self.job_state(j_cross), "queued")
        self.assertEqual(self.job_state(j_out), "queued")
        # live 对象一字未动（未改 state/updated，也未被摘出）
        for job in (j_cross, j_out):
            self.assertIn(job, live)
            self.assertEqual(live[job], live_before[job], job)

        # 白名单内 job 可操作（cancel 200 → 状态落库 canceled）
        r = await self.req("POST", f"/api/transfers/{j_in}/cancel", token=token, body={})
        self.assertEqual(r.status, 200, r.body)
        self.assertEqual(self.data(r)["state"], "canceled")
        self.assertEqual(self.job_state(j_in), "canceled")

        # 白名单内新 job：可见、可读、可取消
        r = await self.req("POST", "/api/transfers", token=token,
                           body=self.job_body(self.dev_a, "/tmp/s2", self.dev_a, "/tmp/t2"))
        self.assertEqual(r.status, 200, r.body)
        j_new = self.data(r)["transfers"][0]["id"]
        listed = self.data(await self.req("GET", "/api/transfers", token=token))["transfers"]
        self.assertIn(j_new, {j["id"] for j in listed})
        self.assertEqual((await self.req("GET", "/api/transfers/" + j_new, token=token)).status,
                         200)
        # 越权 job 依旧不可见（不受新 job 影响）
        self.assertNotIn(j_cross, {j["id"] for j in listed})


# ==========================================================================
# C-3. /api/work（工作流）与 /api/work/events（事件游标）
# ==========================================================================
class TestWorkflowScope(PermissionFixture):
    async def test_preview_scope(self):
        d = await self.issue_ok("1", [self.dev_a], permissions=["workflow"])
        token = d["control_token"]
        r = await self.req("POST", "/api/work/preview", token=token,
                           body=self.work_body("prev-ok", [self.dev_a]))
        self.assertEqual(r.status, 200, r.body)
        self.assertEqual(self.data(r), {"valid": True})
        # 混入越权 step：404 device missing or disabled，且不写 runs/events
        runs_before, events_before = self.count("workflow_runs"), self.count("workflow_events")
        body = {"key": "prev-bad", "steps": [
            {"id": "s1", "device_id": self.dev_a, "recipe": "health"},
            {"id": "s2", "device_id": self.dev_b, "recipe": "health", "after": ["s1"]},
        ]}
        r = await self.req("POST", "/api/work/preview", token=token, body=body)
        self.assertEqual(r.status, 404, r.body)
        self.assertEqual(self.data(r)["error"], "device missing or disabled")
        self.assertEqual((self.count("workflow_runs"), self.count("workflow_events")),
                         (runs_before, events_before))
        # 完全越权（单 step 在白名单外）同样 404
        r = await self.req("POST", "/api/work/preview", token=token,
                           body=self.work_body("prev-out", [self.dev_b]))
        self.assertEqual(r.status, 404, r.body)
        self.assertEqual(self.data(r)["error"], "device missing or disabled")

    async def test_submit_with_mixed_steps_is_rejected_without_rows(self):
        d = await self.issue_ok("1", [self.dev_a], permissions=["workflow"])
        token = d["control_token"]
        before = (self.count("workflow_runs"), self.count("workflow_events"),
                  self.audit_count("workflow", "ok"))
        r = await self.req("POST", "/api/work", token=token,
                           body=self.work_body("mix-run", [self.dev_a, self.dev_b]))
        self.assertEqual(r.status, 404, r.body)
        self.assertEqual(self.data(r)["error"], "device missing or disabled")
        self.assertEqual((self.count("workflow_runs"), self.count("workflow_events"),
                          self.audit_count("workflow", "ok")), before)
        # 全内 → 200 生成 run
        r = await self.req("POST", "/api/work", token=token,
                           body=self.work_body("in-run", [self.dev_a]))
        self.assertEqual(r.status, 200, r.body)
        report = self.data(r)
        self.assertEqual([s["device_id"] for s in report["steps"]], [self.dev_a])
        self.assertEqual(self.count("workflow_runs"), 1)

    async def test_list_single_and_cancel_are_device_scoped(self):
        run_in = await self.make_run("scope-in", [self.dev_a])
        run_cross = await self.make_run("scope-cross", [self.dev_a, self.dev_b])
        d = await self.issue_ok("1", [self.dev_a], permissions=["workflow"])
        token = d["control_token"]

        listed = self.data(await self.req("GET", "/api/work", token=token))["runs"]
        self.assertEqual([x["id"] for x in listed], [run_in["id"]])
        all_runs = self.data(await self.req("GET", "/api/work",
                                            sid=self.sids[self.alice["id"]]))["runs"]
        self.assertEqual({x["id"] for x in all_runs}, {run_in["id"], run_cross["id"]})

        # 越权 run：GET / cancel 一律 404，状态与事件行数不变
        events_before = self.count("workflow_events")
        r = await self.req("GET", "/api/work/" + run_cross["id"], token=token)
        self.assertEqual(r.status, 404, r.body)
        self.assertEqual(self.data(r)["error"], "workflow not found")
        r = await self.req("POST", "/api/work/" + run_cross["id"], token=token,
                           body={"action": "cancel"})
        self.assertEqual(r.status, 404, r.body)
        self.assertEqual(self.data(r)["error"], "workflow not found")
        self.assertEqual(self.run_state(run_cross["id"]), "waiting")
        self.assertEqual(self.count("workflow_events"), events_before)

        # 白名单内 run：可读、可取消
        r = await self.req("GET", "/api/work/" + run_in["id"], token=token)
        self.assertEqual(r.status, 200, r.body)
        self.assertEqual(self.data(r)["id"], run_in["id"])
        r = await self.req("POST", "/api/work/" + run_in["id"], token=token,
                           body={"action": "cancel"})
        self.assertEqual(r.status, 200, r.body)
        self.assertEqual(self.run_state(run_in["id"]), "cancelling")
        # 越权 run 仍未被动过
        self.assertEqual(self.run_state(run_cross["id"]), "waiting")

    async def test_idempotent_replay_of_out_of_scope_run_is_404(self):
        body = self.work_body("replay-1", [self.dev_a, self.dev_b])
        r = await self.req("POST", "/api/work", sid=self.sids[self.alice["id"]],
                           headers=WORK, body=body)
        self.assertEqual(r.status, 200, r.body)
        d = await self.issue_ok("1", [self.dev_a], permissions=["workflow"])
        token = d["control_token"]
        runs_before = self.count("workflow_runs")
        for path in ("/api/work", "/api/work/preview"):
            with self.subTest(path=path):
                r = await self.req("POST", path, token=token, body=body)
                self.assertEqual(r.status, 404, r.body)
                self.assertEqual(self.data(r)["error"], "workflow not found")
        self.assertEqual(self.count("workflow_runs"), runs_before)

    async def test_events_visibility_rules(self):
        d = await self.issue_ok("1", [self.dev_a], permissions=["workflow"])
        token = d["control_token"]
        run_in, run_cross, run_out = "run-in-0001", "run-cross-0001", "run-out-0001"
        self.add_run(run_in, [self.dev_a])
        self.add_run(run_cross, [self.dev_a, self.dev_b])
        self.add_run(run_out, [self.dev_b])
        seqs = {
            "presence_in": self.add_event(self.dev_a, "online"),
            "presence_out": self.add_event(self.dev_b, "online"),
            "presence_other_own": self.add_event(self.dev_c, "offline"),
            "run_in": self.add_event(run_in, "submitted"),
            "run_cross": self.add_event(run_cross, "submitted"),
            "run_out": self.add_event(run_out, "submitted"),
            "run_ghost": self.add_event("run-not-in-db", "submitted"),
            "dev_ghost": self.add_event("dev-not-anyones", "online"),
        }
        visible = {seqs["presence_in"], seqs["run_in"]}
        r = await self.req("GET", "/api/work/events", token=token)
        self.assertEqual(r.status, 200, r.body)
        payload = self.data(r)
        got = [e["seq"] for e in payload["events"]]
        self.assertEqual(got, sorted(got))
        self.assertEqual(set(got), visible)
        self.assertEqual(len(got), len(visible))            # 无重复
        self.assertEqual(payload["cursor"], max(seqs.values()))
        # 会话不过滤（旧行为不变）：全部事件可见
        sess = self.data(await self.req("GET", "/api/work/events",
                                        sid=self.sids[self.alice["id"]]))
        self.assertEqual({e["seq"] for e in sess["events"]}, set(seqs.values()))
        # 从上次 cursor 继续：没有新事件时不再重复返回
        r = await self.req("GET", "/api/work/events", token=token,
                           query={"after": [str(payload["cursor"])]})
        self.assertEqual(self.data(r), {"events": [], "cursor": payload["cursor"]})

    async def test_events_from_real_producers_match_visibility_rules(self):
        """用真实产出方（workflows.presence / workflows.save）造事件，验证可见性规则与
        subject 约定确实对得上：presence → subject=设备 id；run 事件 → subject=run id。"""
        d = await self.issue_ok("1", [self.dev_a], permissions=["workflow"])
        token = d["control_token"]

        class _Conn:
            def __init__(self, owner_id, device_id):
                self.owner_id = owner_id
                self.device_id = device_id

        def run_of(run_id, devices):
            now = time.time()
            return {"id": run_id, "owner": self.alice["id"], "name": run_id, "key": run_id,
                    "state": "waiting", "created": now, "updated": now, "due": now,
                    "iteration": 1, "count": 1, "interval": 0, "ttl": 86400, "digest": "prod",
                    "steps": [{"id": f"s{i}", "device_id": did, "state": "waiting"}
                              for i, did in enumerate(devices)],
                    "history": []}

        self.hub.workflows.presence(_Conn(self.alice["id"], self.dev_a), "online")
        self.hub.workflows.presence(_Conn(self.alice["id"], self.dev_b), "offline")
        self.hub.workflows.save(run_of("run-prod-in", [self.dev_a]), "submitted", "prod")
        self.hub.workflows.save(run_of("run-prod-cross", [self.dev_a, self.dev_b]),
                                "submitted", "prod")

        r = await self.req("GET", "/api/work/events", token=token)
        self.assertEqual(r.status, 200, r.body)
        events = self.data(r)["events"]
        subjects = [e["subject"] for e in events]
        # 白名单设备 presence + 白名单 run 事件可见；越权设备/跨范围 run 事件不可见
        self.assertEqual(subjects, [self.dev_a, "run-prod-in"])
        self.assertEqual([e["kind"] for e in events], ["online", "submitted"])
        self.assertTrue(all(e["seq"] for e in events))
        # 会话不过滤：4 条全可见
        sess = self.data(await self.req("GET", "/api/work/events",
                                        sid=self.sids[self.alice["id"]]))
        self.assertEqual({e["subject"] for e in sess["events"]},
                         {self.dev_a, self.dev_b, "run-prod-in", "run-prod-cross"})
        # 真实产出的 run 同样受单 run 接口收敛约束
        self.assertEqual((await self.req("GET", "/api/work/run-prod-in", token=token)).status, 200)
        r = await self.req("GET", "/api/work/run-prod-cross", token=token)
        self.assertEqual(r.status, 404, r.body)
        self.assertEqual(self.data(r)["error"], "workflow not found")

    async def test_events_cursor_advances_across_invisible_batches(self):
        d = await self.issue_ok("1", [self.dev_a], permissions=["workflow"])
        token = d["control_token"]
        noise = [self.add_event(self.dev_b, "online") for _ in range(520)]
        first = await self.req("GET", "/api/work/events", token=token)
        p1 = self.data(first)
        self.assertEqual(p1["events"], [])
        # 每次最多扫描 5 批 × 100 行：cursor 前进到第 500 条，而不是停在原地
        self.assertEqual(p1["cursor"], noise[499])
        second = self.data(await self.req("GET", "/api/work/events", token=token,
                                          query={"after": [str(p1["cursor"])]}))
        self.assertEqual(second["events"], [])
        self.assertEqual(second["cursor"], noise[-1])
        vis = self.add_event(self.dev_a, "online")
        third = self.data(await self.req("GET", "/api/work/events", token=token,
                                         query={"after": [str(second["cursor"])]}))
        self.assertEqual([e["seq"] for e in third["events"]], [vis])
        self.assertEqual(third["cursor"], vis)
        # 再拉一次：无新事件、cursor 不再变化（不会死循环）
        fourth = self.data(await self.req("GET", "/api/work/events", token=token,
                                          query={"after": [str(third["cursor"])]}))
        self.assertEqual(fourth, {"events": [], "cursor": vis})

    async def test_events_paginate_over_100_visible_with_noise_no_loss(self):
        d = await self.issue_ok("1", [self.dev_a], permissions=["workflow"])
        token = d["control_token"]
        self.add_run("run-mix-in", [self.dev_a])
        self.add_run("run-mix-cross", [self.dev_a, self.dev_b])
        visible = [self.add_event("run-mix-in", "submitted") for _ in range(5)]
        invisible = set()
        for i in range(150):
            visible.append(self.add_event(self.dev_a, "online" if i % 2 else "offline"))
            invisible.add(self.add_event(self.dev_b, "online"))
            if i % 15 == 0:
                invisible.add(self.add_event("run-mix-cross", "submitted"))
            if i % 25 == 0:
                invisible.add(self.add_event("run-ghost-mix", "submitted"))
                invisible.add(self.add_event("dev-unknown-mix", "online"))
        self.assertGreater(len(visible), 100)
        cursor, seen, pages = 0, [], 0
        while pages < 40:
            r = await self.req("GET", "/api/work/events", token=token,
                               query={"after": [str(cursor)]})
            self.assertEqual(r.status, 200, r.body)
            page = self.data(r)
            self.assertLessEqual(len(page["events"]), 100)
            self.assertGreaterEqual(page["cursor"], cursor)
            seqs = [e["seq"] for e in page["events"]]
            self.assertEqual(seqs, sorted(seqs))
            if not seqs and page["cursor"] == cursor:
                break
            seen.extend(seqs)
            cursor = page["cursor"]
            pages += 1
        else:
            self.fail("事件分页未收敛（疑似 cursor 不前进导致死循环）")
        self.assertGreaterEqual(pages, 2)                     # 确实发生了 >100 截断分页
        self.assertEqual(len(seen), len(set(seen)))           # 不重复
        self.assertEqual(seen, sorted(seen))                  # 不回退
        self.assertEqual(set(seen), set(visible))             # 不丢可见事件
        self.assertTrue(invisible.isdisjoint(set(seen)))      # 不泄露不可见事件


# ==========================================================================
# C-4. /api/plans（计划审批）
# ==========================================================================
class TestPlansScope(PermissionFixture):
    async def test_preview_scope_and_404_precedence(self):
        self.set_hostname(self.dev_a, "alice-mac")
        self.set_hostname(self.dev_b, "alice-win")
        d = await self.issue_ok("1", [self.dev_a], permissions=["plans"])
        token = d["control_token"]
        items = [
            {"device_id": self.dev_b, "hostname": "alice-win",
             "command": ["uname", "-a"], "effect": "probe"},
            {"device_id": self.dev_b, "command": ["uname", "-a"], "effect": "probe"},
            {"device_id": "dev-nonexistent", "command": ["uname", "-a"], "effect": "probe"},
        ]
        for item in items:
            with self.subTest(item=item):
                r = await self.req("POST", "/api/plans", token=token, body={"items": [item]})
                self.assertEqual(r.status, 404, r.body)
                self.assertEqual(self.data(r)["error"], "device not found")
        # 越权一条也不产生 plan 记录
        self.assertEqual(self.api.plans.records, {})
        # 白名单内 → 200
        r = await self.req("POST", "/api/plans", token=token, body={"items": [{
            "device_id": self.dev_a, "hostname": "alice-mac",
            "command": ["uname", "-a"], "effect": "probe"}]})
        self.assertEqual(r.status, 200, r.body)
        plan = self.data(r)
        self.assertEqual([x["device_id"] for x in plan["items"]], [self.dev_a])

    async def test_mixed_device_plan_is_invisible_and_untouchable(self):
        self.set_hostname(self.dev_a, "alice-mac")
        self.set_hostname(self.dev_b, "alice-win")
        sid = self.sids[self.alice["id"]]
        r = await self.req("POST", "/api/plans", sid=sid, body={"items": [
            {"device_id": self.dev_a, "hostname": "alice-mac",
             "command": ["uname", "-a"], "effect": "a"},
            {"device_id": self.dev_b, "hostname": "alice-win",
             "command": ["uname", "-a"], "effect": "b"}]})
        self.assertEqual(r.status, 200, r.body)
        plan = self.data(r)
        plan_id, digest = plan["plan_id"], plan["digest"]
        self.assertEqual(self.api.plans.records[plan_id]["state"], "pending")

        d = await self.issue_ok("1", [self.dev_a], permissions=["plans"])
        token = d["control_token"]
        ok_before = self.audit_count("plan_decision", "ok")
        for method, body in (
            ("GET", None),
            ("POST", {"digest": digest, "decision": "确认"}),
            ("POST", {"digest": digest, "decision": "确认", "only": [self.dev_a]}),
            ("POST", {"decision": "取消"}),
            ("POST", {"digest": digest, "decision": "确认", "only": [self.dev_b]}),
        ):
            with self.subTest(method=method, body=body):
                r = await self.req(method, "/api/plans/" + plan_id, token=token, body=body)
                self.assertEqual(r.status, 404, r.body)
                self.assertEqual(self.data(r)["error"], "plan missing or expired")
        # 整单按不存在处理：状态未变、未派发、无成功决策审计
        record = self.api.plans.records[plan_id]
        self.assertEqual(record["state"], "pending")
        self.assertEqual(record["results"], [])
        self.assertEqual(self.audit_count("plan_decision", "ok"), ok_before)
        self.assertEqual(self.audit_count("plan_dispatch"), 0)

    async def test_in_scope_plan_allows_get_and_partial_only(self):
        self.set_hostname(self.dev_a, "alice-mac")
        self.set_hostname(self.dev_b, "alice-win")
        sid = self.sids[self.alice["id"]]
        r = await self.req("POST", "/api/plans", sid=sid, body={"items": [
            {"device_id": self.dev_a, "hostname": "alice-mac",
             "command": ["uname", "-a"], "effect": "a"},
            {"device_id": self.dev_b, "hostname": "alice-win",
             "command": ["uname", "-a"], "effect": "b"}]})
        plan = self.data(r)
        plan_id, digest = plan["plan_id"], plan["digest"]
        d = await self.issue_ok("1", [self.dev_a, self.dev_b], permissions=["plans"])
        token = d["control_token"]

        r = await self.req("GET", "/api/plans/" + plan_id, token=token)
        self.assertEqual(r.status, 200, r.body)
        self.assertEqual([x["device_id"] for x in self.data(r)["items"]],
                         [self.dev_a, self.dev_b])

        # only 含未预览/范围外设备 → 400（不泄露该设备是否存在）
        r = await self.req("POST", "/api/plans/" + plan_id, token=token,
                           body={"digest": digest, "decision": "确认",
                                 "only": [self.dev_b, self.dev_c]})
        self.assertEqual(r.status, 400, r.body)
        self.assertEqual(self.data(r)["error"],
                         "selection must be a nonempty subset of the previewed devices")
        r = await self.req("POST", "/api/plans/" + plan_id, token=token,
                           body={"digest": digest, "decision": "确认", "only": []})
        self.assertEqual(r.status, 400, r.body)
        # 部分确认：选中的 queued，未选中的 skipped
        r = await self.req("POST", "/api/plans/" + plan_id, token=token,
                           body={"digest": digest, "decision": "确认", "only": [self.dev_a]})
        self.assertEqual(r.status, 200, r.body)
        payload = self.data(r)
        self.assertEqual(payload["state"], "running")
        self.assertEqual([(x["device_id"], x["state"]) for x in payload["results"]],
                         [(self.dev_a, "queued"), (self.dev_b, "skipped")])
        # 等后台收尾（设备离线 → offline → finished），确保不留悬挂任务
        deadline = asyncio.get_running_loop().time() + 2
        while self.api.plans.records[plan_id]["state"] != "finished":
            if asyncio.get_running_loop().time() > deadline:
                self.fail("plan 未在预期时间内收尾")
            await asyncio.sleep(0.01)
        self.assertEqual(self.api.plans.records[plan_id]["results"][1]["state"], "skipped")


# ==========================================================================
# C-5. /api/windesk（桌面能力）
# ==========================================================================
class TestWindeskScope(PermissionFixture):
    async def test_scope_param_validation_and_via_guard(self):
        d = await self.issue_ok("1", [self.dev_a], permissions=["windesk"])
        token = d["control_token"]
        # ① 白名单外：合法参数与非法参数一律 404（设备校验先于参数校验），与不存在同 body
        out_body = {"device_id": self.dev_b, "arguments": {"op": "status"}}
        bad_arg = {"device_id": self.dev_b, "arguments": {"op": "shot"}}
        r_out = await self.req("POST", "/api/windesk", token=token, body=out_body)
        r_bad = await self.req("POST", "/api/windesk", token=token, body=bad_arg)
        r_missing = await self.req("POST", "/api/windesk", token=token,
                                   body={"device_id": "dev-nonexistent",
                                         "arguments": {"op": "status"}})
        for r in (r_out, r_bad):
            self.assertEqual(r.status, 404, r.body)
            self.assertEqual(self.data(r)["error"], "device not found")
            self.assertEqual(r.body, r_missing.body)
        # ② 白名单内 + 非法参数 → 400 invalid WinDesk request
        for body in ({"device_id": self.dev_a, "arguments": {"op": "shot"}},
                     {"device_id": self.dev_a, "arguments": {"op": "click"}},
                     {"device_id": self.dev_a}):
            r = await self.req("POST", "/api/windesk", token=token, body=body)
            self.assertEqual(r.status, 400, (body, r.body))
            self.assertEqual(self.data(r)["error"], "invalid WinDesk request")
        # ③ 白名单内 + 合法参数，设备离线 → 409 device_offline（进入业务）
        r = await self.req("POST", "/api/windesk", token=token,
                           body={"device_id": self.dev_a, "arguments": {"op": "status"}})
        self.assertEqual(r.status, 409, r.body)
        self.assertEqual(self.data(r)["error_code"], "device_offline")
        # ④ 会话调 /api/windesk 仍被 via 护栏拦
        r = await self.req("POST", "/api/windesk", sid=self.sids[self.alice["id"]],
                           body={"device_id": self.dev_a, "arguments": {"op": "status"}})
        self.assertEqual(r.status, 403, r.body)
        self.assertEqual(self.data(r)["error"], "control token required")
        # ⑤ 主 token：合法参数同上旧行为（离线 409），不存在设备 404
        main = self.alice["control_token"]
        r = await self.req("POST", "/api/windesk", token=main,
                           body={"device_id": self.dev_a, "arguments": {"op": "status"}})
        self.assertEqual(r.status, 409, r.body)
        self.assertEqual(self.data(r)["error_code"], "device_offline")
        r = await self.req("POST", "/api/windesk", token=main,
                           body={"device_id": "dev-nonexistent",
                                 "arguments": {"op": "status"}})
        self.assertEqual(r.status, 404, r.body)
        self.assertEqual(self.data(r)["error"], "device not found")
        # ⑥ 未开 windesk 组的临时 Token 连参数校验都进不去
        d_basic = await self.issue_ok("1", [self.dev_a])
        r = await self.req("POST", "/api/windesk", token=d_basic["control_token"],
                           body={"device_id": self.dev_a, "arguments": {"op": "status"}})
        self.assertEqual(r.status, 403, r.body)
        self.assertEqual(self.data(r)["error"], self._perm_err("windesk"))


# ==========================================================================
# D. 权限动态可变（PATCH）
# ==========================================================================
class TestDynamicPermissions(PermissionFixture):
    async def test_patch_adds_permission_and_next_request_uses_it(self):
        sid = self.sids[self.alice["id"]]
        d = await self.issue_ok("2", [self.dev_a, self.dev_b], permissions=["basic"])
        token, tid = d["control_token"], d["id"]
        r = await self.req("GET", "/api/transfers", token=token)
        self.assertEqual(r.status, 403, r.body)
        self.assertEqual(self.data(r)["error"], self._perm_err("transfer"))

        r = await self.patch_perms(tid, ["basic", "transfer"], sid=sid)
        self.assertEqual(r.status, 200, r.body)
        self.assertEqual(r.headers.get("Cache-Control"), "no-store")
        payload = self.data(r)
        self.assertEqual(set(payload), {"ok", "id", "permissions", "expires_at", "status"})
        self.assertEqual(payload, {"ok": True, "id": tid,
                                   "permissions": ["basic", "transfer"],
                                   "expires_at": d["expires_at"], "status": "active"})
        raw = r.body.decode("utf-8")
        self.assertNotIn("control_token", payload)
        self.assertNotIn(token, raw)
        self.assertNotIn(hashlib.sha256(token.encode("utf-8")).hexdigest(), raw)

        # 同一个 token 值，下一请求立即按新权限判定（无缓存）
        r = await self.req("GET", "/api/transfers", token=token)
        self.assertEqual(r.status, 200, r.body)
        self.assertEqual(self.data(r), {"transfers": []})
        r = await self.req("POST", "/api/transfer", token=token,
                           body={"device_id": self.dev_a, "arguments": {"op": "stat"}})
        self.assertEqual(r.status, 409, r.body)     # 进业务（离线），不再是 403
        s = self.data(await self.req("GET", "/api/session", token=token))
        self.assertEqual(s["permissions"], ["basic", "transfer"])
        # 列表同步更新
        listed = self.data(await self.req("GET", "/api/temp-tokens", sid=sid))["tokens"]
        self.assertEqual(next(x for x in listed if x["id"] == tid)["permissions"],
                         ["basic", "transfer"])
        # 审计：old=/new= + 无明文
        updated = [x for x in self.audit_rows()
                   if x["action"] == "temp_token_permissions_updated"]
        self.assertEqual(len(updated), 1)
        self.assertEqual((updated[0]["result"], updated[0]["target"]),
                         ("ok", "temp_token#%s" % tid))
        self.assertEqual(updated[0]["detail"], "old=basic new=basic,transfer")
        self.assertEqual(self.needle_hits(token), 0)
        self.assertEqual(self.needle_hits("tw_", audit_only=True), 0)

    async def test_patch_removes_permission_and_next_request_uses_it(self):
        sid = self.sids[self.alice["id"]]
        d = await self.issue_ok("2", [self.dev_a], permissions=["basic", "transfer", "windesk"])
        token, tid = d["control_token"], d["id"]
        self.assertEqual((await self.req("GET", "/api/transfers", token=token)).status, 200)
        r = await self.patch_perms(tid, ["basic"], sid=sid)
        self.assertEqual(r.status, 200, r.body)
        self.assertEqual(self.data(r)["permissions"], ["basic"])
        for method, path, body in (("GET", "/api/transfers", None),
                                   ("POST", "/api/transfers",
                                    self.job_body(self.dev_a, "/tmp/s", self.dev_a, "/tmp/t")),
                                   ("POST", "/api/windesk",
                                    {"device_id": self.dev_a, "arguments": {"op": "status"}})):
            with self.subTest(path=path):
                r = await self.req(method, path, token=token, body=body)
                self.assertEqual(r.status, 403, (path, r.body))
                group = "windesk" if path == "/api/windesk" else "transfer"
                self.assertEqual(self.data(r)["error"], self._perm_err(group))
        # 仍保留的基础查看权限不受影响
        self.assertEqual((await self.req("GET", "/api/overview", token=token)).status, 200)
        s = self.data(await self.req("GET", "/api/session", token=token))
        self.assertEqual(s["permissions"], ["basic"])
        updated = [x for x in self.audit_rows()
                   if x["action"] == "temp_token_permissions_updated"]
        self.assertEqual(updated[-1]["detail"], "old=basic,transfer,windesk new=basic")

    async def test_patch_body_and_id_validation(self):
        sid = self.sids[self.alice["id"]]
        d = await self.issue_ok("2", [self.dev_a], permissions=["basic"])
        tid = d["id"]
        cases = [
            (f"/api/temp-tokens/{tid}", {}, 400, US.PERM_EMPTY_ERR),
            (f"/api/temp-tokens/{tid}", {"permissions": None}, 400, US.PERM_EMPTY_ERR),
            (f"/api/temp-tokens/{tid}", {"permissions": []}, 400, US.PERM_EMPTY_ERR),
            (f"/api/temp-tokens/{tid}", {"permissions": "basic"}, 400, US.PERM_FORMAT_ERR),
            (f"/api/temp-tokens/{tid}", {"permissions": ["nope"]}, 400, US.PERM_FORMAT_ERR),
            (f"/api/temp-tokens/{tid}", {"permissions": ["BASIC"]}, 400, US.PERM_FORMAT_ERR),
            (f"/api/temp-tokens/{tid}", {"permissions": ["basic", 1]}, 400, US.PERM_FORMAT_ERR),
            (f"/api/temp-tokens/{tid}", {"permissions": ["basic"], "hours": "99"},
             400, "仅支持修改 permissions"),
            (f"/api/temp-tokens/{tid}", {"permissions": ["basic"], "device_ids": [self.dev_a]},
             400, "仅支持修改 permissions"),
            (f"/api/temp-tokens/{tid}", {"hours": "99"}, 400, "仅支持修改 permissions"),
            ("/api/temp-tokens/abc", {"permissions": ["basic"]},
             400, "invalid temp token id"),
            (f"/api/temp-tokens/{tid}/extra", {"permissions": ["basic"]},
             400, "invalid temp token id"),
            ("/api/temp-tokens/999999", {"permissions": ["basic"]},
             404, "temp token not found"),
        ]
        for path, body, status, expected in cases:
            with self.subTest(path=path, body=body):
                r = await self.req("PATCH", path, sid=sid, body=body)
                self.assertEqual(r.status, status, (path, body, r.body))
                self.assertEqual(self.data(r)["error"], expected)
        # 校验失败一律不改库、不写成功审计
        self.assertEqual(json.loads(self.row_of(tid)["permissions"]), ["basic"])
        self.assertEqual(self.audit_count("temp_token_permissions_updated"), 0)

    async def test_patch_cross_user_denied_and_audited(self):
        d = await self.issue_ok("2", [self.dev_a], permissions=["basic"])
        tid, token = d["id"], d["control_token"]
        for who in (self.bob, self.admin):
            with self.subTest(who=who["username"]):
                r = await self.patch_perms(tid, ["basic", "transfer", "windesk"],
                                           sid=self.sids[who["id"]])
                self.assertEqual(r.status, 403, r.body)
                self.assertEqual(self.data(r)["error"], "只能修改自己的临时 Token")
        denied = [x for x in self.audit_rows()
                  if x["action"] == "temp_token_permissions_update_denied"]
        self.assertEqual(len(denied), 2)
        for row in denied:
            self.assertEqual(row["result"], "fail")
            self.assertEqual(row["target"], "temp_token#%s" % tid)
            self.assertNotIn(token, row["detail"])
        # 被拒后目标权限未变、令牌仍可用
        self.assertEqual(json.loads(self.row_of(tid)["permissions"]), ["basic"])
        s = self.data(await self.req("GET", "/api/session", token=token))
        self.assertEqual(s["permissions"], ["basic"])
        self.assertEqual(self.audit_count("temp_token_permissions_updated"), 0)
        self.assertEqual(self.needle_hits("tw_", audit_only=True), 0)

    async def test_patch_requires_management_session(self):
        d = await self.issue_ok("2", [self.dev_a], permissions=["basic"])
        tid, token = d["id"], d["control_token"]
        # 主 token 调 PATCH：不是会话 → 403
        r = await self.req("PATCH", f"/api/temp-tokens/{tid}", token=self.alice["control_token"],
                           body={"permissions": ["basic", "transfer"]})
        self.assertEqual(r.status, 403, r.body)
        self.assertEqual(self.data(r)["error"], TEMP_MANAGE_ERR)
        # 临时 token 自己调 PATCH（自我提权）：总闸先拦 → 同样文案
        r = await self.req("PATCH", f"/api/temp-tokens/{tid}", token=token,
                           body={"permissions": ["basic", "transfer"]})
        self.assertEqual(r.status, 403, r.body)
        self.assertEqual(self.data(r)["error"], TEMP_MANAGE_ERR)
        self.assertEqual(json.loads(self.row_of(tid)["permissions"]), ["basic"])
        self.assertIsNone(self.row_of(tid)["revoked_at"])
        self.assertEqual(self.audit_count("temp_token_permissions_updated"), 0)

    async def test_patch_revoked_or_expired_is_409_and_unchanged(self):
        sid = self.sids[self.alice["id"]]
        msg = "临时 Token 已撤销或已过期，无法修改权限"
        # 已撤销
        d = await self.issue_ok("2", [self.dev_a], permissions=["basic"])
        r = await self.req("DELETE", "/api/temp-tokens/%s" % d["id"], sid=sid)
        self.assertEqual(r.status, 200, r.body)
        r = await self.patch_perms(d["id"], ["basic", "transfer"], sid=sid)
        self.assertEqual(r.status, 409, r.body)
        self.assertEqual(self.data(r)["error"], msg)
        self.assertEqual(json.loads(self.row_of(d["id"])["permissions"]), ["basic"])
        # 已过期
        d2 = await self.issue_ok("2", [self.dev_a], permissions=["basic"])
        self.expire_in_db(d2["id"])
        r = await self.patch_perms(d2["id"], ["basic", "transfer"], sid=sid)
        self.assertEqual(r.status, 409, r.body)
        self.assertEqual(self.data(r)["error"], msg)
        self.assertEqual(json.loads(self.row_of(d2["id"])["permissions"]), ["basic"])
        self.assertEqual((await self.req("GET", "/api/session",
                                         token=d2["control_token"])).status, 401)
        self.assertEqual(self.audit_count("temp_token_permissions_updated"), 0)

    async def test_patch_invariants_and_audit_visibility(self):
        sid = self.sids[self.alice["id"]]
        d = await self.issue_ok("30", [self.dev_a, self.dev_b], permissions=["basic"])
        tid, token = d["id"], d["control_token"]
        before = self.row_of(tid)
        r = await self.patch_perms(tid, ["windesk", "basic"], sid=sid)
        self.assertEqual(r.status, 200, r.body)
        self.assertEqual(self.data(r)["permissions"], ["basic", "windesk"])
        after = self.row_of(tid)
        # 逐字段不变量：只改 permissions，其余列一字不动
        for col in ("expires_at", "created_at", "allowed_device_ids", "duration_seconds",
                    "token_hash", "token_prefix", "ip_created", "revoked_at", "user_id"):
            self.assertEqual(before[col], after[col], col)
        self.assertEqual(json.loads(after["permissions"]), ["basic", "windesk"])
        # 凭证明文仍不落库、不进审计
        self.assertEqual(self.needle_hits(token), 0)
        self.assertEqual(self.needle_hits(token, audit_only=True), 0)
        self.assertEqual(self.needle_hits("tw_", audit_only=True), 0)
        # 审计可见性：临时 Token 的 /api/logs 按设备白名单收敛 → 看不到该更新；
        # owner 会话可按动作查到（target=temp_token#<id> 不在白名单内）
        r = await self.req("GET", "/api/logs", token=token,
                           query={"action": ["temp_token_permissions_updated"]})
        self.assertEqual(r.status, 200, r.body)
        self.assertEqual(self.data(r)["total"], 0)
        r = await self.req("GET", "/api/logs", sid=sid,
                           query={"action": ["temp_token_permissions_updated"]})
        self.assertEqual(r.status, 200, r.body)
        logs = self.data(r)
        self.assertGreaterEqual(logs["total"], 1)
        row = logs["rows"][0]
        self.assertEqual((row["target"], row["result"]), ("temp_token#%s" % tid, "ok"))
        self.assertIn("old=basic", row["detail"])
        self.assertIn("new=basic,windesk", row["detail"])

    async def test_concurrent_patch_and_revoke_never_500(self):
        sid = self.sids[self.alice["id"]]
        d = await self.issue_ok("2", [self.dev_a], permissions=["basic"])
        tid = d["id"]
        candidates = (["basic"], ["basic", "transfer"], ["windesk"],
                      ["basic", "plans"], ["transfer"], ["basic"])
        tasks = [self.patch_perms(tid, perms, sid=sid) for perms in candidates]
        tasks.append(self.req("DELETE", "/api/temp-tokens/%s" % tid, sid=sid))
        results = await asyncio.gather(*tasks)
        statuses = [r.status for r in results]
        self.assertTrue(all(s in (200, 409) for s in statuses), statuses)
        self.assertEqual(results[-1].status, 200)
        row = self.row_of(tid)
        self.assertIsNotNone(row["revoked_at"])
        self.assertIn(json.loads(row["permissions"]),
                      [list(p) for p in candidates] + [["basic", "transfer"]])
        # 撤销落定后任何 PATCH 必 409 且不再改权限
        snapshot = json.loads(row["permissions"])
        r = await self.patch_perms(tid, ["basic", "transfer", "workflow"], sid=sid)
        self.assertEqual(r.status, 409, r.body)
        self.assertEqual(json.loads(self.row_of(tid)["permissions"]), snapshot)
        self.assertEqual((await self.req("GET", "/api/session", token=d["control_token"])).status,
                         401)
        self.assertEqual(self.audit_count("temp_token_permissions_update_denied"), 0)


# ==========================================================================
# 越权尝试的审计留痕口径
# 403 总闸：零审计；带 scope 的 404 POST（work / plans）：不写审计（越权与不存在两臂同形，
# 不产生状态 oracle，也不让探测流量刷审计）；其余业务拒绝（含 transfers 提交的 400）：照旧
# 记 result=fail，且绝不记 ok、不泄露明文；会话/主 token（scope is None）一律不变。
# ==========================================================================
class TestDeniedAttemptAudit(PermissionFixture):
    async def test_out_of_scope_posts_audit_policy_for_temp_token(self):
        d = await self.issue_ok("1", [self.dev_a],
                                permissions=["basic", "transfer", "workflow", "plans"])
        token = d["control_token"]
        self.set_hostname(self.dev_a, "alice-mac")
        self.set_hostname(self.dev_b, "alice-win")
        sid = self.sids[self.alice["id"]]
        # 会话先建一条含越权设备的 plan，供临时 Token 越权触碰
        r = await self.req("POST", "/api/plans", sid=sid, body={"items": [
            {"device_id": self.dev_b, "hostname": "alice-win",
             "command": ["uname"], "effect": "b"}]})
        plan_id = self.data(r)["plan_id"]
        runs_before = self.count("workflow_runs")
        jobs_before = self.count("transfer_jobs")

        # 404 路径（带 scope）：越权与「真不存在」都不落任何审计行
        quiet = [
            ("workflow", "/api/work", self.work_body("audit-mix", [self.dev_a, self.dev_b])),
            ("workflow", "/api/work/preview", self.work_body("audit-prev", [self.dev_a, self.dev_b])),
            ("workflow", "/api/work", self.work_body("audit-ghost", ["dev-nonexistent"])),
            ("plan_decision", "/api/plans/" + plan_id, {"decision": "取消"}),
            ("plan_decision", "/api/plans/plan-missing", {"decision": "确认"}),
            ("plan_preview", "/api/plans", {"items": [
                {"device_id": self.dev_b, "hostname": "alice-win",
                 "command": ["uname"], "effect": "b"}]}),
            ("plan_preview", "/api/plans", {"items": [
                {"device_id": "dev-nonexistent", "command": ["uname"], "effect": "b"}]}),
        ]
        for action, path, body in quiet:
            with self.subTest(action=action, path=path):
                rows_before = len(self.audit_rows())
                r = await self.req("POST", path, token=token, body=body)
                self.assertEqual(r.status, 404, r.body)
                self.assertEqual(len(self.audit_rows()), rows_before, (action, path))
        # 400 业务拒绝（transfers 提交：越权与不存在同形文案）：仍记 result=fail，绝不记 ok
        ok_before = self.audit_count("transfer_job", "ok")
        fail_before = self.audit_count("transfer_job", "fail")
        r = await self.req("POST", "/api/transfers", token=token,
                           body=self.job_body(self.dev_a, "/tmp/s", self.dev_b, "/tmp/t"))
        self.assertEqual(r.status, 400, r.body)
        self.assertEqual(self.audit_count("transfer_job", "ok"), ok_before)
        self.assertEqual(self.audit_count("transfer_job", "fail"), fail_before + 1)
        # 403 总闸路径（未开权限组）不写任何审计
        audit_before = len(self.audit_rows())
        r = await self.req("POST", "/api/windesk", token=token,
                           body={"device_id": self.dev_a, "arguments": {"op": "status"}})
        self.assertEqual(r.status, 403, r.body)
        self.assertEqual(len(self.audit_rows()), audit_before)
        # 无业务副作用：不制造 job / run / 决策
        self.assertEqual(self.count("workflow_runs"), runs_before)
        self.assertEqual(self.count("transfer_jobs"), jobs_before)
        self.assertEqual(self.api.plans.records[plan_id]["state"], "pending")
        self.assertNotIn(token, json.dumps(self.audit_rows(), ensure_ascii=False))
        # 上述任何审计行都对临时 Token 自己的 /api/logs 不可见（按设备白名单收敛）
        for action in ("transfer_job", "workflow", "plan_decision", "plan_preview"):
            r = await self.req("GET", "/api/logs", token=token, query={"action": [action]})
            self.assertEqual(self.data(r)["total"], 0, action)

    async def test_session_and_main_token_404_posts_are_still_audited(self):
        """`scope is None` 分支不变：会话/主 token 的 404/400 POST 照旧记 fail。"""
        main = self.alice["control_token"]
        checks = [
            ("workflow", "POST", "/api/work", 404, None,
             self.work_body("sess-ghost", [self.dev_bob])),
            ("workflow", "POST", "/api/work/run-missing", 404, None, {"action": "cancel"}),
            ("plan_decision", "POST", "/api/plans/plan-missing", 404, None,
             {"decision": "取消"}),
            ("plan_preview", "POST", "/api/plans", 404, None,
             {"items": [{"device_id": "dev-nonexistent", "command": ["uname"], "effect": "x"}]}),
            ("transfer_job", "POST", "/api/transfers", 400, WORK,
             self.job_body(self.dev_a, "/tmp/s", "dev-nonexistent", "/tmp/t")),
        ]
        for action, method, path, status, headers, body in checks:
            with self.subTest(action=action, path=path):
                ok_before = self.audit_count(action, "ok")
                fail_before = self.audit_count(action, "fail")
                r = await self.req(method, path, token=main, headers=headers, body=body)
                self.assertEqual(r.status, status, r.body)
                self.assertEqual(self.audit_count(action, "ok"), ok_before)
                self.assertEqual(self.audit_count(action, "fail"), fail_before + 1)
        # 会话侧同样不变（排查会话 cookie 而不是 header 的情况）
        fail_before = self.audit_count("workflow", "fail")
        r = await self.req("POST", "/api/work", sid=self.sids[self.alice["id"]], headers=WORK,
                           body=self.work_body("sess-ghost2", [self.dev_bob]))
        self.assertEqual(r.status, 404, r.body)
        self.assertEqual(self.audit_count("workflow", "fail"), fail_before + 1)


# ==========================================================================
# E. 旧库迁移兼容
# ==========================================================================
class TestLegacyMigration(PermissionFixture):
    async def test_old_table_gets_permissions_column_and_rows_fail_closed(self):
        db = str(Path(self.tmp.name) / "legacy.db")
        hub = Hub(db, "hub-token")
        api = HttpApi(hub, db, "hub-token")
        alice, err = US.create_user(db, "alice@x.com", PASSWORD, "user")
        self.assertFalse(err)
        dev, _ = hub.create_device("alice-mac", "mac", alice["id"])
        sid, _ = api.sessions.create(alice["username"], "192.0.2.8", alice["id"])
        # 重建「无 permissions 列」的旧表并塞一行旧数据（0.9.0 之前签发的行）
        plaintext = "tw_" + "legacyoldrow" + "0" * 20
        digest = hashlib.sha256(plaintext.encode("utf-8")).hexdigest()
        future = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(timespec="seconds")
        with sqlite3.connect(db) as c:
            c.execute("DROP TABLE temp_tokens")
            c.execute("""CREATE TABLE temp_tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                token_hash TEXT NOT NULL UNIQUE,
                token_prefix TEXT NOT NULL,
                user_id INTEGER NOT NULL,
                allowed_device_ids TEXT NOT NULL,
                duration_seconds INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                revoked_at TEXT,
                last_used_at TEXT,
                ip_created TEXT NOT NULL DEFAULT '')""")
            cur = c.execute(
                "INSERT INTO temp_tokens(token_hash,token_prefix,user_id,allowed_device_ids,"
                "duration_seconds,created_at,expires_at,revoked_at,last_used_at,ip_created) "
                "VALUES(?,?,?,?,?,?,?,NULL,NULL,?)",
                (digest, plaintext[:10], alice["id"], json.dumps([dev]), 3600,
                 now_iso(), future, "192.0.2.9"))
            old_id = cur.lastrowid
        with sqlite3.connect(db) as c:
            cols = {r[1] for r in c.execute("PRAGMA table_info(temp_tokens)").fetchall()}
        self.assertNotIn("permissions", cols)

        # init_schema 幂等补列（调 2 次）
        cols_after = None
        for _ in range(2):
            US.init_schema(db)
            with sqlite3.connect(db) as c:
                cols_after = {r[1] for r in c.execute("PRAGMA table_info(temp_tokens)").fetchall()}
        self.assertIn("permissions", cols_after)
        with sqlite3.connect(db) as c:
            raw = c.execute("SELECT permissions FROM temp_tokens WHERE id=?", (old_id,)).fetchone()
        self.assertEqual(raw[0], "[]")                     # 旧行默认 fail-closed
        # 数据层读取：permissions 归一为 []，不抛 KeyError
        row = US.get_temp_token_by_hash(db, digest)
        self.assertEqual(row["permissions"], [])
        self.assertEqual(row["allowed_device_ids"], [dev])
        listed = US.list_temp_tokens(db, alice["id"])
        self.assertEqual([(x["id"], x["permissions"]) for x in listed], [(old_id, [])])

        async def call(method, path, *, token="", body=None, use_sid=None):
            h = {"x-control-token": token} if token else {}
            ck = {"session": use_sid} if use_sid else {}
            return await api.route(method, path, {}, body or {}, h, ck, peer_ip="192.0.2.9")

        # 旧 token：会话端点 200 + permissions []；基础端点 403「基础查看」，不是 500
        r = await call("GET", "/api/session", token=plaintext)
        self.assertEqual(r.status, 200, r.body)
        payload = json.loads(r.body.decode("utf-8"))
        self.assertEqual(payload["via"], "temp_token")
        self.assertEqual(payload["permissions"], [])
        for path in ("/api/overview", "/api/devices", "/api/logs", "/api/log-actions"):
            r = await call("GET", path, token=plaintext)
            self.assertEqual(r.status, 403, (path, r.body))
            self.assertEqual(json.loads(r.body.decode("utf-8"))["error"],
                             self._perm_err("basic"))
        # owner 会话给旧 token 补开权限（active 行可改）→ 下一请求立即可用
        r = await call("PATCH", "/api/temp-tokens/%s" % old_id, use_sid=sid,
                       body={"permissions": ["basic"]})
        self.assertEqual(r.status, 200, r.body)
        self.assertEqual(json.loads(r.body.decode("utf-8"))["permissions"], ["basic"])
        r = await call("GET", "/api/devices", token=plaintext)
        self.assertEqual(r.status, 200, r.body)
        self.assertEqual([x["device_id"] for x in json.loads(r.body.decode("utf-8"))["devices"]],
                         [dev])
        self.assertEqual(US.get_temp_token_by_hash(db, digest)["permissions"], ["basic"])

    async def test_malformed_db_permissions_are_tolerated(self):
        rows = []
        for raw in ("oops", "{}", '["basic","root"]', '"basic"', "null", "[]"):
            d = await self.issue_ok("2", [self.dev_a], permissions=["basic"])
            self.set_permissions_raw(d["id"], raw)
            rows.append((d, raw))
        expected = {
            "oops": [], "{}": [], '["basic","root"]': ["basic"],
            '"basic"': [], "null": [], "[]": [],
        }
        for d, raw in rows:
            with self.subTest(raw=raw):
                want = expected[raw]
                digest = hashlib.sha256(d["control_token"].encode("utf-8")).hexdigest()
                # 数据层容错：不抛异常，脏值一律按可解析子集 / 空集处理
                self.assertEqual(US.get_temp_token_by_hash(self.db, digest)["permissions"], want)
                listed = self.data(await self.req(
                    "GET", "/api/temp-tokens", sid=self.sids[self.alice["id"]]))["tokens"]
                self.assertEqual(
                    next(x for x in listed if x["id"] == d["id"])["permissions"], want)
                # HTTP 层：会话端点 200 回显；基础端点按解析结果放行/拒绝，绝不 500
                r = await self.req("GET", "/api/session", token=d["control_token"])
                self.assertEqual(r.status, 200, (raw, r.body))
                self.assertEqual(self.data(r)["permissions"], want)
                r = await self.req("GET", "/api/overview", token=d["control_token"])
                if "basic" in want:
                    self.assertEqual(r.status, 200, (raw, r.body))
                else:
                    self.assertEqual(r.status, 403, (raw, r.body))
                    self.assertEqual(self.data(r)["error"], self._perm_err("basic"))


# ==========================================================================
# 真实 DeviceConn 上线 + 真实工作流驱动（端到端闭环，不 patch 驱动）
# ==========================================================================
class TestRealDeviceConnE2E(PermissionFixture):
    async def test_real_presence_and_health_run_visibility(self):
        """两台设备真连上来（device_handler）→ 真跑 health 工作流 → 校验事件可见性规则。

        health recipe 只读 devices.info_json 判定，不需要设备应答 start_job；
        presence 事件由 device_handler 在连接时写，run 事件由 _tick/_step/_finish 写。
        """
        info = {"platform": "darwin", "health": {"cpu": 5, "memory": 30},
                "disk_free_gb": 100, "arch": "arm64", "cpu_count": 8,
                "client_version": "0.9.0"}
        ws_a = _FakeWS({"type": "auth", "device_id": self.dev_a, "key": self.dev_a_key,
                        "platform": "mac", "info": dict(info, hostname="alice-mac")})
        ws_b = _FakeWS({"type": "auth", "device_id": self.dev_b, "key": self.dev_b_key,
                        "platform": "win", "info": dict(info, hostname="alice-win")})
        tasks = [asyncio.create_task(self.hub.device_handler(ws_a)),
                 asyncio.create_task(self.hub.device_handler(ws_b))]
        try:
            for _ in range(200):
                if {c.device_id for c in self.hub.conns.values()} == {self.dev_a, self.dev_b}:
                    break
                await asyncio.sleep(0.02)
            self.assertEqual({c.device_id for c in self.hub.conns.values()},
                             {self.dev_a, self.dev_b})
            # 夹具默认把 workflows.start patch 掉了；本用例显式启动真实驱动循环
            self.hub.workflows.__class__.start(self.hub.workflows)
            d = await self.issue_ok("1", [self.dev_a], permissions=["workflow"])
            token = d["control_token"]
            sid = self.sids[self.alice["id"]]
            # 会话在「未授权设备」dev_b 上也建一条同 recipe 的 run（会真跑完）
            r = await self.req("POST", "/api/work", sid=sid, headers=WORK,
                               body=self.work_body("e2e-unauth", [self.dev_b]))
            self.assertEqual(r.status, 200, r.body)
            run_b = self.data(r)["id"]
            # 临时 Token（白名单仅 dev_a）在授权设备上建 run
            r = await self.req("POST", "/api/work", token=token,
                               body=self.work_body("e2e-auth", [self.dev_a]))
            self.assertEqual(r.status, 200, r.body)
            run_a = self.data(r)["id"]
            # 等两条 run 都跑到终态（真实驱动 0.5s 一轮）
            deadline = asyncio.get_running_loop().time() + 10
            while not (self.run_state(run_a) == "ok" and self.run_state(run_b) == "ok"):
                self.assertLess(asyncio.get_running_loop().time(), deadline,
                                "工作流未在预期时间内跑到终态：%s/%s" % (
                                    self.run_state(run_a), self.run_state(run_b)))
                await asyncio.sleep(0.05)

            # 临时 Token 的事件视图：只见授权设备 presence + 授权 run 的全生命周期
            r = await self.req("GET", "/api/work/events", token=token)
            self.assertEqual(r.status, 200, r.body)
            events = self.data(r)["events"]
            by_subject: dict[str, list[str]] = {}
            for e in events:
                by_subject.setdefault(e["subject"], []).append(e["kind"])
            self.assertEqual(set(by_subject), {self.dev_a, run_a})
            self.assertEqual(by_subject[self.dev_a], ["online"])
            self.assertEqual(by_subject[run_a][0], "submitted")
            self.assertIn("ok", by_subject[run_a])
            self.assertIn("step_ok", by_subject[run_a])
            # cursor 推进到本次最大 seq，续拉不再重复
            cursor = self.data(r)["cursor"]
            again = self.data(await self.req("GET", "/api/work/events", token=token,
                                             query={"after": [str(cursor)]}))
            self.assertEqual(again, {"events": [], "cursor": cursor})

            # 会话视图：四类 subject 全见（证明未见的 event 真的存在，只是被收敛掉）
            sess = self.data(await self.req("GET", "/api/work/events", sid=sid))["events"]
            self.assertEqual({e["subject"] for e in sess},
                             {self.dev_a, self.dev_b, run_a, run_b})
            self.assertIn("ok", [e["kind"] for e in sess if e["subject"] == run_b])

            # 越权 cancel：404 且 run_b 终态不变；白名单内 run 可读（真实形状 payload）
            r = await self.req("POST", "/api/work/" + run_b, token=token,
                               body={"action": "cancel"})
            self.assertEqual(r.status, 404, r.body)
            self.assertEqual(self.data(r)["error"], "workflow not found")
            self.assertEqual(self.run_state(run_b), "ok")
            r = await self.req("GET", "/api/work/" + run_a, token=token)
            self.assertEqual(r.status, 200, r.body)
            report = self.data(r)
            self.assertEqual((report["id"], report["state"]), (run_a, "ok"))
            self.assertEqual(report["steps"][0]["state"], "ok")
            # 列表同样收敛：只见自己的 run
            listed = self.data(await self.req("GET", "/api/work", token=token))["runs"]
            self.assertEqual([x["id"] for x in listed], [run_a])
        finally:
            for ws in (ws_a, ws_b):
                ws.feed(None)
            await asyncio.gather(*tasks, return_exceptions=True)
            await self.hub.workflows.close()


# ==========================================================================
# F. 回归：会话与主 token 行为与 0.9.0 之前一致
# ==========================================================================
class TestRegression(PermissionFixture):
    async def test_session_and_main_token_behavior_unchanged(self):
        sid = self.sids[self.alice["id"]]
        main = self.alice["control_token"]
        # 会话：/api/session 无新增字段；0.9.0 端点按原校验走（不是权限 403）
        s = self.data(await self.req("GET", "/api/session", sid=sid))
        self.assertEqual(s["via"], "session")
        self.assertNotIn("permissions", s)
        self.assertNotIn("scoped", s)
        for path, expected in (("/api/transfers", {"transfers": []}),
                               ("/api/work", {"runs": []}),
                               ("/api/work/events", {"events": [], "cursor": 0})):
            with self.subTest(who="session", path=path):
                r = await self.req("GET", path, sid=sid)
                self.assertEqual(r.status, 200, r.body)
                self.assertEqual(self.data(r), expected)
        r = await self.req("POST", "/api/windesk", sid=sid,
                           body={"device_id": self.dev_a, "arguments": {"op": "status"}})
        self.assertEqual(r.status, 403, r.body)
        self.assertEqual(self.data(r)["error"], "control token required")

        # 主 token：形状与错误文案与合并前一致
        s = self.data(await self.req("GET", "/api/session", token=main))
        self.assertEqual(s["via"], "token")
        self.assertNotIn("permissions", s)
        self.assertNotIn("scoped", s)
        for path, expected in (("/api/transfers", {"transfers": []}),
                               ("/api/work", {"runs": []}),
                               ("/api/work/events", {"events": [], "cursor": 0})):
            with self.subTest(who="token", path=path):
                r = await self.req("GET", path, token=main)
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
                r = await self.req(method, path, token=main, body=body)
                self.assertEqual(r.status, status, (path, r.body))
                if err is not None:
                    self.assertEqual(self.data(r)["error"], err)
        # 主 token 设备离线时进入业务（旧行为）
        r = await self.req("POST", "/api/transfer", token=main,
                           body={"device_id": self.dev_a,
                                 "arguments": {"op": "stat", "path": "/tmp/a"}})
        self.assertEqual(r.status, 409, r.body)
        self.assertEqual(self.data(r)["error_code"], "device_offline")
        r = await self.req("POST", "/api/windesk", token=main,
                           body={"device_id": self.dev_a, "arguments": {"op": "status"}})
        self.assertEqual(r.status, 409, r.body)
        self.assertEqual(self.data(r)["error_code"], "device_offline")
        # 跨用户主 token 隔离不变（伴星设备的任务不可见）
        bob_devs = self.data(await self.req("GET", "/api/devices",
                                            token=self.bob["control_token"]))["devices"]
        self.assertEqual([x["device_id"] for x in bob_devs], [self.dev_bob])
        self.assertEqual((await self.req("GET", "/api/overview",
                                         token=self.bob["control_token"])).status, 200)

    async def test_authenticate_returns_four_tuple(self):
        d = await self.issue_ok("1", [self.dev_a, self.dev_b],
                                permissions=["windesk", "basic"])
        token = d["control_token"]
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        sid = self.sids[self.alice["id"]]

        none_case = self.api._authenticate({}, {})
        self.assertEqual(len(none_case), 4)
        self.assertEqual(none_case, (None, "", None, None))
        self.assertEqual(self.api._authenticate({"x-control-token": "tw_bogus"}, {}),
                         (None, "", None, None))
        self.assertEqual(self.api._authenticate({"x-control-token": "not-a-token"}, {}),
                         (None, "", None, None))

        user, via, session, scope = self.api._authenticate({"x-control-token": self.alice["control_token"]}, {})
        self.assertEqual((user["id"], via, session, scope),
                         (self.alice["id"], "token", None, None))

        user, via, session, scope = self.api._authenticate({}, {"session": sid})
        self.assertEqual((user["id"], via, scope), (self.alice["id"], "session", None))
        self.assertIsInstance(session, dict)

        user, via, session, scope = self.api._authenticate({"x-control-token": token}, {})
        self.assertEqual((user["id"], via, session), (self.alice["id"], "temp_token", None))
        self.assertEqual(scope.temp_token_id, d["id"])
        self.assertEqual(scope.user_id, self.alice["id"])
        self.assertEqual(scope.allowed_device_ids, frozenset({self.dev_a, self.dev_b}))
        self.assertEqual(scope.permissions, frozenset({"basic", "windesk"}))
        self.assertEqual(scope.expires_at, d["expires_at"])
        self.assertTrue(scope.allows(self.dev_a))
        self.assertFalse(scope.allows(self.dev_bob))
        # 一个已过期/被撤销的临时 token 不会产出 scope
        self.expire_in_db(d["id"])
        self.assertEqual(self.api._authenticate({"x-control-token": token}, {}),
                         (None, "", None, None))
        # 库里只有摘要：暗文明文不落库，摘要可查
        self.assertEqual(self.needle_hits(token), 0)
        self.assertGreaterEqual(self.needle_hits(digest), 1)


if __name__ == "__main__":
    unittest.main()
