#!/usr/bin/env python3
"""跨账号临时协助：设备归主人，授权限定设备、权限和时长，两边都能看到记录。

角色：alice 发起请求（被授权人），bob 是设备主人，admin 是无关第三方。
"""
import asyncio
import re
import sqlite3
import unittest
from datetime import datetime, timedelta, timezone

import assist
import user_store as US
from server import Hub
from test_temp_token_origin import Device
from test_temp_token_permissions import WORK, PermissionFixture


class AssistFixture(PermissionFixture):
    def setUp(self):
        super().setUp()
        self.bob2, _ = self.hub.create_device("bob-private", "mac", self.bob["id"])
        self.a_sid, self.b_sid = self.sids[self.alice["id"]], self.sids[self.bob["id"]]
        self.token = US.get_by_id(self.db, self.alice["id"])["control_token"]
        self.device = Device(self.hub, self.bob["id"], self.dev_bob, {
            "hostname": "bob-host", "transfer_version": 1, "file_jobs": 1})
        self.hub.conns[self.dev_bob] = self.device

    async def ask(self, permissions=("exec",), sid=None, note="看看电脑"):
        r = await self.req("POST", "/api/assist/requests", sid=sid or self.a_sid,
                           body={"note": note, "permissions": list(permissions)})
        self.assertEqual(r.status, 200, r.body)
        return self.data(r)

    async def accept(self, code, permissions=("exec",), hours="1", devices=None, sid=None):
        return await self.req("POST", "/api/assist/accept", sid=sid or self.b_sid, body={
            "code": code, "device_ids": devices or [self.dev_bob],
            "permissions": list(permissions), "hours": hours})

    async def grant(self, permissions=("exec",), **options):
        r = await self.accept((await self.ask())["code"], permissions, **options)
        self.assertEqual(r.status, 200, r.body)
        return self.data(r)

    async def run_task(self, token=None, device=None, tool="exec", arguments=None):
        return await self.req("POST", "/api/tasks", token=token or self.token, body={
            "device_id": device or self.dev_bob, "tool": tool,
            "arguments": arguments or {"command": ["uname", "-a"]}})

    async def visible(self, **auth):
        auth = auth or {"token": self.token}
        return {d["device_id"]: d for d in self.data(await self.req("GET", "/api/devices", **auth))["devices"]}

    def expire(self, grant_id):
        past = (datetime.now(timezone.utc) - timedelta(seconds=5)).isoformat(timespec="seconds")
        with sqlite3.connect(self.db) as c:
            c.execute("UPDATE device_grants SET expires_at=? WHERE id=?", (past, grant_id))

    def logs(self, action):
        return [r for r in self.audit_rows() if r["action"] == action]


class Requests(AssistFixture):
    async def test_consent_flow_shows_who_is_asking_and_link_works_once(self):
        asked = await self.ask(["exec", "transfer"], note="  电脑变慢  ")
        r = await self.req("POST", "/api/assist/lookup", sid=self.b_sid, body={"code": asked["code"]})
        seen = self.data(r)
        self.assertEqual((seen["requester"], seen["note"], seen["permissions"]),
                         ("alice@x.com", "电脑变慢", ["basic", "exec", "transfer"]))
        self.assertEqual((await self.accept(asked["code"])).status, 200)
        for _ in range(2):
            self.assertEqual((await self.accept(asked["code"])).status, 404)
        self.assertEqual(self.count("device_grants"), 1)

    async def test_code_is_never_stored_or_logged(self):
        asked = await self.ask()
        await self.accept(asked["code"])
        self.assertEqual(self.needle_hits(asked["code"]), 0)

    async def test_concurrent_acceptance_creates_one_grant(self):
        asked = await self.ask()
        results = await asyncio.gather(*(asyncio.to_thread(
            assist.accept, self.db, asked["code"], self.bob["id"], [self.dev_bob], ["basic"], 60)
            for _ in range(8)))
        self.assertEqual(sum(g is not None for g, _ in results), 1)

    async def test_unusable_links(self):
        own = await self.ask()
        r = await self.accept(own["code"], sid=self.a_sid, devices=[self.dev_a])
        self.assertEqual((r.status, self.data(r)["error"]), (404, assist.OWN_CODE))
        cancelled, declined, expired, disabled = [await self.ask() for _ in range(4)]
        r = await self.req("DELETE", "/api/assist/requests/%d" % cancelled["id"], sid=self.b_sid)
        self.assertEqual(r.status, 404)  # 别人不能取消
        r = await self.req("DELETE", "/api/assist/requests/%d" % cancelled["id"], sid=self.a_sid)
        self.assertEqual(r.status, 200)
        r = await self.req("POST", "/api/assist/decline", sid=self.b_sid, body={"code": declined["code"]})
        self.assertEqual(r.status, 200)
        with sqlite3.connect(self.db) as c:
            c.execute("UPDATE assist_requests SET expires_at='2020-01-01T00:00:00+00:00' WHERE id=?",
                      (expired["id"],))
        for code in (cancelled["code"], declined["code"], expired["code"], "x" * 43, "", None, 5, ["a"]):
            r = await self.accept(code)
            self.assertEqual((r.status, self.data(r)["error"]), (404, assist.BAD_CODE), code)
        US.set_enabled(self.db, self.alice["id"], False)
        US.set_enabled(self.db, self.alice["id"], True)
        self.assertEqual((await self.accept(disabled["code"])).status, 404)
        self.assertEqual(self.count("device_grants"), 0)

    async def test_owner_can_only_grant_own_enabled_devices_within_limits(self):
        code = (await self.ask())["code"]
        self.hub.set_device_enabled(self.bob2, False, self.bob["id"])
        for devices in ([self.dev_a], [self.dev_bob, self.dev_a], ["dev-none"], [self.bob2]):
            self.assertEqual((await self.accept(code, devices=devices)).status, 404, devices)
        for bad in ({"hours": "24.1"}, {"hours": "0"}, {"hours": "-1"}, {"permissions": ["plans"]},
                    {"permissions": ["workflow"]}, {"permissions": [1]}, {"devices": [""]}, {"devices": [1]}):
            self.assertEqual((await self.accept(code, **bad)).status, 400, bad)
        self.assertEqual((await self.accept(code, permissions=[], hours="24")).status, 200)

    async def test_request_input_and_pending_limit(self):
        for body in ({"note": "x" * 201}, {"note": 1}, {"permissions": "exec"}, {"permissions": ["root"]}):
            r = await self.req("POST", "/api/assist/requests", sid=self.a_sid, body=body)
            self.assertEqual(r.status, 400, body)
        for _ in range(assist.MAX_PENDING):
            await self.ask()
        r = await self.req("POST", "/api/assist/requests", sid=self.a_sid, body={})
        self.assertEqual(r.status, 429)

    async def test_management_requires_a_web_session(self):
        temp = (await self.issue_ok(permissions=list(US.TEMP_PERMISSIONS)))["control_token"]
        for token in (self.token, temp):
            for method, path in (("GET", ""), ("POST", "/requests"), ("POST", "/accept"),
                                 ("POST", "/lookup"), ("DELETE", "/grants/1")):
                r = await self.req(method, "/api/assist" + path, token=token)
                self.assertEqual(r.status, 403, path)
        self.assertEqual((await self.req("GET", "/api/assist")).status, 401)
        self.assertEqual((await self.req("GET", "/assist.html")).status, 200)


class Access(AssistFixture):
    async def test_device_stays_with_its_owner_and_only_granted_one_is_visible(self):
        self.assertNotIn(self.dev_bob, await self.visible())
        await self.grant(["exec"])
        for auth in ({"token": self.token}, {"sid": self.a_sid}):
            seen = await self.visible(**auth)
            self.assertNotIn(self.bob2, seen)
            shared = seen[self.dev_bob]["shared"]
            self.assertEqual((shared["owner"], shared["permissions"]), ("bob@x.com", ["basic", "exec"]))
            self.assertNotIn("shared", seen[self.dev_a])
        self.assertNotIn("shared", (await self.visible(sid=self.b_sid))[self.dev_bob])
        self.assertTrue(US.owns_device(self.db, self.bob["id"], self.dev_bob))
        self.assertFalse(US.owns_device(self.db, self.alice["id"], self.dev_bob))

    async def test_exec_runs_as_device_owner_task_and_is_private_to_the_helper(self):
        self.assertEqual((await self.run_task()).status, 404)
        await self.grant()
        r = await self.run_task()
        self.assertEqual(r.status, 200, r.body)
        self.assertEqual(self.device.sent, ["exec"])
        mine = self.data(r)["task_id"]
        self.assertEqual((await self.req("GET", "/api/tasks/" + mine, token=self.token)).status, 200)
        self.assertEqual((await self.req("GET", "/api/tasks/" + mine, sid=self.b_sid)).status, 200)
        # 主人自己的历史任务、同一主人的其他设备、无关第三方都不可见
        theirs = self.hub.create_task(self.dev_bob, "exec", {}, self.bob["id"])
        self.assertEqual((await self.req("GET", "/api/tasks/" + theirs, token=self.token)).status, 404)
        self.assertEqual((await self.run_task(device=self.bob2)).status, 404)
        admin = US.get_by_id(self.db, self.admin["id"])["control_token"]
        self.assertEqual((await self.run_task(token=admin)).status, 404)
        self.assertEqual((await self.req("GET", "/api/tasks/" + mine, token=admin)).status, 404)

    async def test_each_permission_is_separate(self):
        calls = {
            "exec": lambda: self.run_task(),
            "transfer": lambda: self.req("POST", "/api/transfer", token=self.token, body={
                "device_id": self.dev_bob, "arguments": {"op": "stat", "path": "/tmp/a"}}),
            "windesk": lambda: self.req("POST", "/api/windesk", token=self.token, body={
                "device_id": self.dev_bob, "arguments": {"op": "status"}}),
        }
        for given in ("basic", *calls):
            issued = await self.grant([given])
            for name, call in calls.items():
                with self.subTest(given=given, call=name):
                    self.device.sent.clear()
                    r = await call()
                    if name == given:
                        self.assertNotIn(r.status, (403, 404), r.body)
                    else:
                        self.assertEqual(r.status, 403, r.body)
                        self.assertEqual(self.device.sent, [])
            await self.req("DELETE", "/api/assist/grants/%d" % issued["id"], sid=self.b_sid)

    async def test_every_way_of_ending_stops_new_operations(self):
        async def by(sid, gid):
            self.assertEqual((await self.req("DELETE", "/api/assist/grants/%d" % gid, sid=sid)).status, 200)

        async def toggle(user):
            US.set_enabled(self.db, user["id"], False)
            US.set_enabled(self.db, user["id"], True)

        async def disable_device(gid):
            self.hub.set_device_enabled(self.dev_bob, False, self.bob["id"])

        async def expire(gid):
            self.expire(gid)

        ways = {"owner": lambda g: by(self.b_sid, g), "helper": lambda g: by(self.a_sid, g),
                "expired": expire, "owner disabled": lambda g: toggle(self.bob),
                "helper disabled": lambda g: toggle(self.alice), "device disabled": disable_device}
        for name, stop in ways.items():
            with self.subTest(name):
                issued = await self.grant()
                task = self.data(await self.run_task())["task_id"]
                self.device.sent.clear()
                await stop(issued["id"])
                self.assertEqual((await self.run_task()).status, 404)
                self.assertEqual((await self.req("GET", "/api/tasks/" + task, token=self.token)).status, 403)
                self.assertNotIn(self.dev_bob, await self.visible())
                self.assertEqual(self.device.sent, [])

    async def test_running_command_still_returns_after_revocation(self):
        issued = await self.grant()

        async def revoke():
            await self.req("DELETE", "/api/assist/grants/%d" % issued["id"], sid=self.b_sid)

        self.device.exec_hook = revoke
        self.assertEqual(self.data(await self.run_task())["state"], "done")
        self.assertEqual((await self.run_task()).status, 404)

    async def test_helper_cannot_manage_or_pass_on_the_device(self):
        issued = await self.grant(["exec", "transfer", "windesk"])
        base = "/api/admin/devices/" + self.dev_bob
        for method, path, body in (("POST", base + "/rename", {"display_name": "mine"}),
                                   ("POST", base + "/key", {}), ("DELETE", base, {}),
                                   ("POST", base + "/enabled", {"enabled": False})):
            self.assertEqual((await self.req(method, path, sid=self.a_sid, body=body)).status, 404, path)
        self.assertEqual((await self.issue("1", [self.dev_bob], ["exec"])).status, 404)
        third = await self.ask(sid=self.sids[self.admin["id"]])
        self.assertEqual((await self.accept(third["code"], sid=self.a_sid)).status, 404)
        # 已有的临时 Token 也看不到、用不了借来的设备
        temp = (await self.issue_ok("1", [self.dev_a], permissions=["basic", "exec"]))["control_token"]
        self.assertEqual(set(await self.visible(token=temp)), {self.dev_a})
        self.assertEqual((await self.run_task(token=temp)).status, 404)
        # 无关用户不能结束授权
        r = await self.req("DELETE", "/api/assist/grants/%d" % issued["id"], sid=self.sids[self.admin["id"]])
        self.assertEqual(r.status, 404)

    async def test_background_orchestration_is_refused_with_a_clear_message(self):
        await self.grant(["exec", "transfer"])
        plan = {"items": [{"device_id": self.dev_bob, "command": ["uname"], "effect": "x"}]}
        for path, body in (("/api/plans", plan), ("/api/work", self.work_body("k", [self.dev_bob])),
                           ("/api/transfers", self.job_body(self.dev_a, "/a", "bob-mac", "/b"))):
            r = await self.req("POST", path, sid=self.a_sid, headers=WORK, body=body)
            self.assertEqual(r.status, 400, path)
            self.assertIn("别人授权的设备", self.data(r)["error"])
        self.assertEqual(self.count("workflow_runs") + self.count("transfer_jobs"), 0)
        r = await self.req("POST", "/api/work", sid=self.a_sid, headers=WORK, body=self.work_body("k", [self.dev_a]))
        self.assertEqual(r.status, 200, r.body)

    async def test_overlapping_grants_use_their_union_and_end_independently(self):
        first = await self.grant(["exec"], hours="1")
        await self.grant(["transfer"], hours="2")
        self.assertEqual((await self.visible())[self.dev_bob]["shared"]["permissions"],
                         ["basic", "exec", "transfer"])
        await self.req("DELETE", "/api/assist/grants/%d" % first["id"], sid=self.b_sid)
        self.assertEqual((await self.visible())[self.dev_bob]["shared"]["permissions"], ["basic", "transfer"])
        self.assertEqual((await self.run_task()).status, 403)


class Records(AssistFixture):
    async def test_both_sides_see_what_was_done_and_nobody_else_does(self):
        issued = await self.grant(["exec", "transfer"])
        await self.run_task(arguments={"command": ["ls", "-la", "/home/bob"]})
        await self.run_task(tool="file_read", arguments={"path": "/home/bob/a.txt"})
        # 直接从中间偏移开始读，不先 stat，也必须留下记录
        for offset in (4096, 8192):
            await self.req("POST", "/api/transfer", token=self.token, body={
                "device_id": self.dev_bob, "arguments": {"op": "read", "path": "/home/bob/b.zip", "offset": offset}})
        tag = "grant#%d " % issued["id"]
        self.assertEqual([r["detail"] for r in self.logs("task_dispatch")],
                         [tag + "exec ls -la /home/bob", tag + "file_read /home/bob/a.txt"])
        self.assertEqual([r["detail"] for r in self.logs("file_transfer")], [tag + "read /home/bob/b.zip"])
        self.assertEqual({r["actor"] for r in self.logs("task_dispatch")}, {"alice@x.com"})
        for sid in (self.a_sid, self.b_sid):
            r = await self.req("GET", "/api/logs", sid=sid, query={"action": ["task_dispatch"]})
            self.assertEqual(self.data(r)["total"], 2)
        carol, _ = US.create_user(self.db, "carol@x.com", "Str0ng!Pass2026")
        r = await self.req("GET", "/api/logs", sid=self.login(carol), query={"action": ["task_dispatch"]})
        self.assertEqual(self.data(r)["total"], 0)

    async def test_owner_own_audit_stays_terse(self):
        await self.run_task(token=US.get_by_id(self.db, self.bob["id"])["control_token"])
        self.assertEqual(self.logs("task_dispatch")[0]["detail"], "tool=exec")

    async def test_helper_cannot_read_unrelated_owner_logs(self):
        await self.grant()
        await self.run_task(token=US.get_by_id(self.db, self.bob["id"])["control_token"])
        r = await self.req("GET", "/api/logs", token=self.token, query={"action": ["task_dispatch"]})
        self.assertEqual(self.data(r)["total"], 0)

    async def test_overview_lists_both_directions(self):
        pending = await self.ask(note="等一下")
        issued = await self.grant(["exec"])
        mine = self.data(await self.req("GET", "/api/assist", sid=self.a_sid))
        theirs = self.data(await self.req("GET", "/api/assist", sid=self.b_sid))
        self.assertEqual([r["id"] for r in mine["requests"]], [pending["id"]])
        self.assertEqual((mine["received"][0]["with"], mine["given"]), ("bob@x.com", []))
        self.assertEqual((theirs["given"][0]["with"], theirs["received"], theirs["requests"]),
                         ("alice@x.com", [], []))
        self.assertEqual(theirs["given"][0]["devices"], [{"device_id": self.dev_bob, "display_name": "bob-mac"}])
        await self.req("DELETE", "/api/assist/grants/%d" % issued["id"], sid=self.b_sid)
        ended = self.data(await self.req("GET", "/api/assist", sid=self.a_sid))["received"][0]
        self.assertEqual((ended["active"], ended["ended_by_me"]), (False, False))

    async def test_upgrade_adds_columns_and_deleting_a_user_cleans_up(self):
        with sqlite3.connect(self.db) as c:
            c.execute("ALTER TABLE tasks DROP COLUMN grant_id")
            c.execute("DROP TABLE device_grants")
            c.execute("DROP TABLE assist_requests")
        Hub(self.db, "t")
        Hub(self.db, "t")
        await self.grant()
        await self.ask()
        for did in (self.dev_a, self.dev_b, self.dev_c):
            self.hub.delete_device(did, self.alice["id"])
        self.assertTrue(US.delete_user(self.db, self.alice["id"])[0])
        self.assertEqual(self.count("device_grants") + self.count("assist_requests"), 0)


class Pages(unittest.TestCase):
    def test_permission_lists_match_the_server(self):
        from server import UI_DIR
        for name, marker in (("assist.html", "var PERMISSIONS = ["), ("admin.html", "var ASSIST_PERMISSIONS = [")):
            text = (UI_DIR / name).read_text(encoding="utf-8")
            block = text[text.index(marker):]
            block = block[:block.index("];")]
            self.assertEqual(tuple(re.findall(r"key: '(\w+)'", block)), assist.PERMISSIONS, name)
        self.assertNotIn("innerHTML", (UI_DIR / "assist.html").read_text(encoding="utf-8").split("<script>")[1])


if __name__ == "__main__":
    unittest.main()
