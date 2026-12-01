#!/usr/bin/env python3
"""日志权限隔离回归测试。

覆盖：
  - 普通用户只能看到自己 + 自己设备相关的日志（含总数、分页、动作候选）
  - 管理员可以看到全部日志
  - 即使伪造 actor 查询参数也越权不到他人日志
  - 设备不能回填不属于自己任务的执行结果

运行： python3 -m unittest test_log_scope -v
"""
from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from pathlib import Path

import user_store as US
from server import HttpApi, Hub


class TestLogScope(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "hub.db")
        self.hub = Hub(self.db, "ctrl-token")
        self.admin, _ = US.create_user(self.db, "admin@x.com", "Str0ng!Pass2026", "admin")
        self.alice, _ = US.create_user(self.db, "alice@x.com", "Str0ng!Pass2026", "user")
        self.bob, _ = US.create_user(self.db, "bob@x.com", "Str0ng!Pass2026", "user")
        self.alice_dev, self.alice_key = self.hub.create_device("alice-mac", "mac", self.alice["id"])
        self.bob_dev, self.bob_key = self.hub.create_device("bob-win", "win", self.bob["id"])

        a = self.hub.audit
        # 新口径：归属由 actor_id / target_owner_id（不可复用的 users.id）决定，
        # actor 字符串只用于展示，不再作为可见性依据。
        aid, bid, admin_id = self.alice["id"], self.bob["id"], self.admin["id"]
        a.log("login_success", actor="alice@x.com", ip="1.1.1.1", actor_id=aid)
        a.log("login_success", actor="bob@x.com", ip="2.2.2.2", actor_id=bid)
        a.log("device_online", actor=self.alice_dev, ip="-", target=self.alice_dev,
              actor_id=aid, target_owner_id=aid)
        a.log("device_online", actor=self.bob_dev, ip="-", target=self.bob_dev,
              actor_id=bid, target_owner_id=bid)
        # 管理员下发到两人设备：按 target_owner_id 归属，alice 只能看到发往自己设备的那条
        a.log("task_dispatch", actor="admin@x.com", ip="3.3.3.3", target=self.alice_dev,
              actor_id=admin_id, target_owner_id=aid)
        a.log("task_dispatch", actor="admin@x.com", ip="3.3.3.3", target=self.bob_dev,
              actor_id=admin_id, target_owner_id=bid)
        # 纯管理员操作，普通用户都不该看到
        a.log("user_create", actor="admin@x.com", ip="3.3.3.3", target="carol@x.com",
              actor_id=admin_id)

        self.api = HttpApi(self.hub, self.db, "ctrl-token")
        self.alice_scope = self.api._log_scope(self.alice)

    def tearDown(self):
        self.tmp.cleanup()

    def _get(self, path: str, query: dict, user: dict) -> dict:
        headers = {"x-control-token": user["control_token"]}
        resp = asyncio.run(self.api.route("GET", path, query, {}, headers, {}))
        return json.loads(resp.body)

    # ---------- 可见范围计算 ----------
    def test_scope_admin_none_user_own_email_and_devices(self):
        self.assertIsNone(self.api._log_scope(self.admin))
        scope = self.alice_scope
        self.assertEqual(scope, {"user_id": self.alice["id"]})

    # ---------- 存储层过滤 ----------
    def test_query_scope_filters_actor_target_and_total(self):
        r = self.hub.audit.query(scope=self.alice_scope, page_size=100)
        self.assertEqual(r["total"], 3, r["rows"])
        actors = {row["actor"] for row in r["rows"]}
        self.assertIn("alice@x.com", actors)
        self.assertIn(self.alice_dev, actors)
        self.assertNotIn("bob@x.com", actors)
        self.assertNotIn(self.bob_dev, actors)
        self.assertTrue(any(row["target"] == self.alice_dev
                            and row["action"] == "task_dispatch" for row in r["rows"]))
        self.assertFalse(any(row["target"] == self.bob_dev for row in r["rows"]))

    def test_query_empty_scope_denies_all(self):
        r = self.hub.audit.query(scope={"actors": [], "targets": []})
        self.assertEqual(r["total"], 0)
        self.assertEqual(r["rows"], [])

    def test_query_admin_scope_none_sees_all(self):
        self.assertEqual(self.hub.audit.query(scope=None, page_size=100)["total"], 7)

    def test_query_scope_works_with_day_filter(self):
        today = __import__("datetime").datetime.now().strftime("%Y-%m-%d")
        r = self.hub.audit.query(day=today, scope=self.alice_scope, page_size=100)
        # 按 GMT+8 自然日过滤，跨晚间可能落到前一天/后一天，这里只断言隔离关系
        for row in r["rows"]:
            self.assertTrue(row["actor"] in ("alice@x.com", self.alice_dev)
                            or row["target"] == self.alice_dev, row)

    def test_distinct_actions_scoped(self):
        acts = self.hub.audit.distinct_actions(self.alice_scope)
        self.assertIn("login_success", acts)
        self.assertIn("device_online", acts)
        self.assertIn("task_dispatch", acts)
        self.assertNotIn("user_create", acts)

    def test_overview_last_logs_scoped(self):
        ov = self.hub.overview(self.alice["id"], self.alice_scope)
        self.assertEqual(len(ov["last_logs"]), 3)
        self.assertFalse(any(row["actor"] == "bob@x.com" for row in ov["last_logs"]))
        ov_admin = self.hub.overview(self.admin["id"], None)
        self.assertEqual(len(ov_admin["last_logs"]), 7)

    # ---------- HTTP 端点 ----------
    def test_api_logs_endpoint_enforces_scope(self):
        data = self._get("/api/logs", {}, self.alice)
        self.assertEqual(data["total"], 3)
        self.assertFalse(any(row["actor"] == "bob@x.com" for row in data["rows"]))

    def test_api_logs_forged_actor_cannot_escape_scope(self):
        data = self._get("/api/logs", {"actor": ["bob"]}, self.alice)
        self.assertEqual(data["total"], 0)
        self.assertEqual(data["rows"], [])

    def test_api_logs_admin_sees_all(self):
        data = self._get("/api/logs", {}, self.admin)
        self.assertEqual(data["total"], 7)

    def test_api_log_actions_scoped(self):
        data = self._get("/api/log-actions", {}, self.alice)
        self.assertIn("task_dispatch", data["actions"])
        self.assertNotIn("user_create", data["actions"])
        admin_data = self._get("/api/log-actions", {}, self.admin)
        self.assertIn("user_create", admin_data["actions"])

    # ---------- 设备结果回填 ----------
    def test_device_cannot_tamper_other_device_task(self):
        task_id = self.hub.create_task(self.bob_dev, "exec", {}, self.bob["id"])
        self.assertFalse(self.hub.set_task_state(
            task_id, "done", {"ok": True}, device_id=self.alice_dev))
        self.assertEqual(self.hub.get_task(task_id)["state"], "queued")
        self.assertTrue(self.hub.set_task_state(
            task_id, "done", {"ok": True}, device_id=self.bob_dev))
        self.assertEqual(self.hub.get_task(task_id)["state"], "done")

    def test_ws_foreign_result_rejected_without_dropping_connection(self):
        """走真实 device_handler：越权 result 必须留痕，且不能把设备连接打断。

        回归上一轮引入的 self.hub.audit 错误（Hub 内没有 hub 属性，异常被
        device_handler 的 except Exception: pass 吞掉并导致连接关闭）。
        """
        task_id = self.hub.create_task(self.bob_dev, "exec", {}, self.bob["id"])

        class FakeWS:
            def __init__(self, messages):
                self.messages = list(messages)
                self.sent = []

            async def recv(self):
                return self.messages.pop(0)

            def __aiter__(self):
                return self

            async def __anext__(self):
                if not self.messages:
                    raise StopAsyncIteration
                return self.messages.pop(0)

            async def send(self, msg):
                self.sent.append(msg)

        ws = FakeWS([
            json.dumps({"type": "auth", "device_id": self.alice_dev,
                        "key": self.alice_key}),
            json.dumps({"type": "result", "task_id": task_id, "ok": True}),
            json.dumps({"type": "heartbeat", "info": {"marker": "processed"}}),
        ])
        asyncio.run(self.hub.device_handler(ws))

        self.assertEqual(self.hub.get_task(task_id)["state"], "queued")
        rows = self.hub.audit.query(scope=None, page_size=100)["rows"]
        self.assertTrue(any(r["action"] == "task_result_rejected" for r in rows))
        # 越权 result 后的心跳仍被消费，证明循环没有被异常提前打断
        self.assertEqual(ws.messages, [])


if __name__ == "__main__":
    unittest.main()
