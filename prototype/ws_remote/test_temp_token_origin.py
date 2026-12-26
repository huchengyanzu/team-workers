#!/usr/bin/env python3
"""临时 Token 失效后，由它发起的后台任务必须停止继续下发。

契约：
  1. 工作流、设备间传输、计划都记录来源 Token；每次新下发前复核有效性与权限组。
  2. 已在设备上执行的部分跑完并如实记录结果，后续步骤、重试和下一轮不再下发。
  3. 主 Token / 会话发起的任务不受影响；账号本人重新提交或重试即接管任务。
  4. 审计 detail 以 temp_token#<id> 开头，能区分同一账号下的来源。
"""
import asyncio
import json
import sqlite3
import time
import unittest

import user_store as US
from server import Hub
from test_temp_token_permissions import WORK, PermissionFixture, _LiveConn

DIGEST = "a" * 64


class Device(_LiveConn):
    """记录 Hub 下发内容，并按 tool 返回可调结果的设备。"""

    def __init__(self, hub, owner_id, device_id, info):
        super().__init__(owner_id)
        self.hub, self.device_id, self.info = hub, device_id, info
        self.ws = self
        self.sent = []
        self.xfer = []
        self.job = {"status": "running"}
        self.exec_hook = None

    async def close(self, code=1000, reason=""):
        pass

    async def send(self, raw):
        msg = json.loads(raw)
        if msg["type"] == "xfer":
            self.xfer.append(msg)
            return
        self.sent.append(msg["tool"])
        reply = {"ok": True, "job_id": "job-1", "exit_code": 0}
        if msg["tool"] == "query_job":
            reply.update(self.job)
        if msg["tool"] == "exec" and self.exec_hook:
            await self.exec_hook()
        future = self.hub.pending.get(msg["task_id"])
        if future is None:
            future = self.hub.transfers[msg["task_id"]][1]
        asyncio.get_running_loop().call_soon(future.set_result, reply)


class OriginFixture(PermissionFixture):
    def setUp(self):
        super().setUp()
        self.a = self.connect(self.dev_a)
        self.b = self.connect(self.dev_b)
        self.sid = self.sids[self.alice["id"]]

    def connect(self, device_id, hub=None):
        info = {"hostname": "host-" + device_id, "file_jobs": 1, "recipes": {
            "build": {"digest": DIGEST, "timeout": 60, "repeatable": True, "version": "1"}}}
        with sqlite3.connect(self.db) as c:
            c.execute("UPDATE devices SET info_json=? WHERE device_id=?", (json.dumps(info), device_id))
        hub = hub or self.hub
        hub.conns[device_id] = Device(hub, self.alice["id"], device_id, info)
        return hub.conns[device_id]

    async def revoke(self, issued):
        r = await self.req("DELETE", "/api/temp-tokens/%d" % issued["id"], sid=self.sid)
        self.assertEqual(r.status, 200)

    def stops(self):
        return [(r["target"], r["detail"], r["actor"]) for r in self.audit_rows()
                if r["action"] == "temp_token_job_stopped"]


class WorkflowOrigin(OriginFixture):
    async def submit(self, token="", steps=1, **extra):
        rows = [dict(id="s%d" % i, device_id=self.dev_a, recipe="build",
                     after=["s%d" % (i - 1)] if i else [], **extra.pop("step", {}))
                for i in range(steps)]
        auth = {"token": token} if token else {"sid": self.sid, "headers": WORK}
        r = await self.req("POST", "/api/work", body=dict(key="k1", steps=rows, **extra), **auth)
        self.assertEqual(r.status, 200, r.body)
        return self.data(r)["id"]

    async def tick(self, rid, times=1, hub=None):
        flows = (hub or self.hub).workflows
        for _ in range(times):
            run = flows.active.get(rid)
            if not run:
                return
            for step in run["steps"]:
                step.pop("_next", None)
            await flows._tick(run)

    async def view(self, rid):
        return self.data(await self.req("GET", "/api/work/" + rid, sid=self.sid))

    async def test_every_way_of_losing_the_token_stops_scheduled_work(self):
        async def expire(d):
            self.expire_in_db(d["id"])

        async def narrow(d):
            self.assertEqual((await self.patch_perms(d["id"], ["basic"])).status, 200)

        for n, lose in enumerate((self.revoke, expire, narrow)):
            with self.subTest(n=n):
                d = await self.issue_ok(permissions=["workflow"])
                r = await self.req("POST", "/api/work", token=d["control_token"], body={
                    "key": "late%d" % n, "delay": 86400, "count": 365, "interval": 86400,
                    "steps": [{"id": "s", "device_id": self.dev_a, "recipe": "build"}]})
                rid = self.data(r)["id"]
                self.assertTrue(self.hub.workflows.authorized(self.hub.workflows.active[rid]))
                await lose(d)
                await self.tick(rid)
                seen = await self.view(rid)
                self.assertEqual(seen["state"], "blocked")
                self.assertIn("#%d" % d["id"], seen["steps"][0]["error"])
                self.assertNotIn(rid, self.hub.workflows.active)
                self.assertEqual(self.a.sent, [])
                self.assertIn((rid, "temp_token#%d" % d["id"], "alice@x.com"), self.stops())

    async def test_driver_stops_future_work_without_waiting_for_its_due_time(self):
        d = await self.issue_ok(permissions=["workflow"])
        rid = await self.submit(d["control_token"], delay=86400)
        await self.revoke(d)
        flows = self.hub.workflows
        driver = asyncio.create_task(flows._drive())
        try:
            for _ in range(100):
                if rid not in flows.active:
                    break
                await asyncio.sleep(0.02)
        finally:
            driver.cancel()
        self.assertEqual((await self.view(rid))["state"], "blocked")

    async def test_running_job_finishes_but_next_step_is_blocked(self):
        d = await self.issue_ok(permissions=["workflow"])
        rid = await self.submit(d["control_token"], steps=2)
        await self.tick(rid)
        self.assertEqual(self.a.sent, ["start_job"])
        await self.revoke(d)
        await self.tick(rid, 2)
        self.assertEqual((await self.view(rid))["steps"][0]["state"], "running")
        self.assertNotIn("cancel_job", self.a.sent)
        self.a.job = {"status": "finished", "stdout": "built"}
        await self.tick(rid, 3)
        seen = await self.view(rid)
        self.assertEqual([s["state"] for s in seen["steps"]], ["ok", "blocked"])
        self.assertEqual(seen["steps"][0]["output"]["stdout"], "built")
        self.assertEqual(seen["state"], "blocked")
        self.assertEqual(self.a.sent.count("start_job"), 1)

    async def test_no_retry_and_no_next_iteration(self):
        for n, status in enumerate(("failed", "finished")):
            with self.subTest(status=status):
                self.a.sent.clear()
                self.a.job = {"status": "running"}
                d = await self.issue_ok(permissions=["workflow"])
                r = await self.req("POST", "/api/work", token=d["control_token"], body={
                    "key": "again%d" % n, "count": 3, "interval": 60, "steps": [
                        {"id": "s", "device_id": self.dev_a, "recipe": "build", "retries": 3}]})
                rid = self.data(r)["id"]
                await self.tick(rid)
                await self.revoke(d)
                self.a.job = {"status": status}
                await self.tick(rid, 4)
                seen = await self.view(rid)
                self.assertEqual(seen["state"], "blocked")
                self.assertEqual(self.a.sent.count("start_job"), 1)
                if status == "finished":
                    self.assertEqual(seen["history"][0]["state"], "ok")

    async def test_origin_survives_hub_restart(self):
        d = await self.issue_ok(permissions=["workflow"])
        rid = await self.submit(d["control_token"], delay=60)
        await self.revoke(d)
        hub = Hub(self.db, "hub-token")
        device = self.connect(self.dev_a, hub)
        hub.workflows.active[rid]["due"] = time.time() - 1
        await self.tick(rid, hub=hub)
        self.assertEqual(device.sent, [])
        self.assertEqual(self.run_state(rid), "blocked")

    async def test_owner_work_is_unaffected_and_owner_can_take_over(self):
        d = await self.issue_ok(permissions=["workflow"])
        rid = await self.submit(d["control_token"])
        self.assertEqual(await self.submit(), rid)  # 本人用相同 key 与内容重新提交
        await self.revoke(d)
        await self.tick(rid)
        self.assertEqual(self.a.sent, ["start_job"])
        self.a.job = {"status": "finished"}
        await self.tick(rid)
        self.assertEqual((await self.view(rid))["state"], "ok")
        self.assertEqual(self.stops(), [])


class TransferOrigin(OriginFixture):
    async def submit(self, token="", target="/tmp/t"):
        auth = {"token": token} if token else {"sid": self.sid, "headers": WORK}
        body = self.job_body(self.dev_a, "/tmp/s", self.dev_b, target)
        r = await self.req("POST", "/api/transfers", body=body, **auth)
        self.assertEqual(r.status, 200, r.body)
        return self.data(r)["transfers"][0]["id"]

    async def issue_transfer(self):
        return await self.issue_ok("1", [self.dev_a, self.dev_b], permissions=["transfer"])

    def job(self, tid):
        with sqlite3.connect(self.db) as c:
            return json.loads(c.execute(
                "SELECT payload FROM transfer_jobs WHERE id=?", (tid,)).fetchone()[0])

    async def test_queued_transfer_never_starts(self):
        for offline in (False, True):
            with self.subTest(offline=offline):
                d = await self.issue_transfer()
                tid = await self.submit(d["control_token"], "/tmp/q%d" % offline)
                await self.revoke(d)
                if offline:
                    self.hub.conns.pop(self.dev_b)
                await self.hub.file_jobs.tick()
                j = self.job(tid)
                self.assertEqual(j["state"], "failed")
                self.assertIn("#%d" % d["id"], j["error"])
                self.assertEqual(self.a.xfer + self.b.xfer, [])
                self.assertIn((tid, "temp_token#%d" % d["id"], "alice@x.com"), self.stops())

    async def test_started_transfer_finishes_even_after_a_reconnect(self):
        d = await self.issue_transfer()
        tid = await self.submit(d["control_token"])
        jobs = self.hub.file_jobs
        await jobs.tick()
        self.assertEqual(self.job(tid)["state"], "running")
        await self.revoke(d)
        attempt, = jobs.attempts.values()
        jobs.interrupted(attempt, "network")
        await jobs.stop(attempt)
        jobs.live[tid]["_due"] = 0
        await jobs.tick()
        attempt, = jobs.attempts.values()
        await jobs.receive(self.b, {"attempt": attempt.nonce, "op": "done", "bytes": 1})
        self.assertEqual(self.job(tid)["state"], "completed")
        self.assertEqual(self.stops(), [])

    async def test_started_transfer_does_not_wait_for_an_offline_device(self):
        d = await self.issue_transfer()
        tid = await self.submit(d["control_token"])
        jobs = self.hub.file_jobs
        await jobs.tick()
        await self.revoke(d)
        self.hub.conns.pop(self.dev_b)
        await jobs.tick()
        jobs.live[tid]["_due"] = 0
        await jobs.tick()
        self.assertEqual(self.job(tid)["state"], "failed")

    async def test_owner_retry_takes_over(self):
        d = await self.issue_transfer()
        tid = await self.submit(d["control_token"])
        await self.revoke(d)
        jobs = self.hub.file_jobs
        await jobs.tick()
        r = await self.req("POST", "/api/transfers/%s/retry" % tid, sid=self.sid, headers=WORK)
        self.assertEqual(r.status, 200, r.body)
        await jobs.tick()
        self.assertEqual(self.job(tid)["state"], "running")

    async def test_owner_resubmission_takes_over_and_owner_jobs_are_unaffected(self):
        d = await self.issue_transfer()
        shared = await self.submit(d["control_token"], "/tmp/shared")
        self.assertEqual(await self.submit(target="/tmp/shared"), shared)
        await self.revoke(d)
        await self.hub.file_jobs.tick()
        self.assertEqual(self.job(shared)["state"], "running")


class PlanOrigin(OriginFixture):
    async def preview(self, **auth):
        r = await self.req("POST", "/api/plans", body={"items": [
            {"device_id": self.dev_a, "command": ["uname"], "effect": "probe"} for _ in range(3)]}, **auth)
        self.assertEqual(r.status, 200, r.body)
        return self.data(r)

    async def approve(self, plan, **auth):
        r = await self.req("POST", "/api/plans/" + plan["plan_id"], body={
            "digest": plan["digest"], "decision": "确认"}, **auth)
        self.assertEqual(r.status, 200, r.body)
        await self.api.plans.records[plan["plan_id"]]["worker"]
        return self.api.plans.records[plan["plan_id"]]["results"]

    async def test_revocation_during_a_plan_keeps_the_running_step_only(self):
        d = await self.issue_ok(permissions=["plans"])
        plan = await self.preview(token=d["control_token"])

        async def revoke_once():
            self.a.exec_hook = None
            await self.revoke(d)

        self.a.exec_hook = revoke_once
        results = await self.approve(plan, token=d["control_token"])
        self.assertEqual([r["state"] for r in results], ["ok", "denied", "blocked"])
        self.assertEqual(self.a.sent, ["exec"])
        self.assertEqual(self.stops(), [(plan["plan_id"], "temp_token#%d" % d["id"], "alice@x.com")])
        dispatched = [r["detail"] for r in self.audit_rows() if r["action"] == "plan_dispatch"]
        self.assertTrue(dispatched[0].startswith("temp_token#%d plan-" % d["id"]))

    async def test_owner_approval_does_not_depend_on_the_previewing_token(self):
        d = await self.issue_ok(permissions=["plans"])
        plan = await self.preview(token=d["control_token"])
        await self.revoke(d)
        results = await self.approve(plan, sid=self.sid)
        self.assertEqual([r["state"] for r in results], ["ok"] * 3)


class AuditOrigin(OriginFixture):
    async def test_detail_names_the_token_only_for_temporary_tokens(self):
        body = {"device_id": self.dev_a, "tool": "exec", "arguments": {"command": ["pwd"]}}
        first = await self.issue_ok(permissions=["exec"])
        second = await self.issue_ok(permissions=["exec"])
        main = US.get_by_id(self.db, self.alice["id"])["control_token"]
        for token in (first["control_token"], second["control_token"], main):
            self.assertEqual((await self.req("POST", "/api/tasks", token=token, body=body)).status, 200)
        self.assertEqual(
            [r["detail"] for r in self.audit_rows() if r["action"] == "task_dispatch"],
            ["temp_token#%d tool=exec" % first["id"], "temp_token#%d tool=exec" % second["id"],
             "tool=exec"])

    async def test_view_only_token_cannot_run_commands_or_read_task_output(self):
        d = await self.issue_ok(permissions=["basic"])
        for tool in ("exec", "start_job", "file_read", "file_write", "file_list"):
            r = await self.req("POST", "/api/tasks", token=d["control_token"], body={
                "device_id": self.dev_a, "tool": tool, "arguments": {}})
            self.assertEqual(r.status, 403, tool)
        task = self.hub.create_task(self.dev_a, "exec", {}, self.alice["id"])
        self.assertEqual((await self.req("GET", "/api/tasks/" + task, token=d["control_token"])).status, 403)
        self.assertEqual((await self.req("GET", "/api/devices", token=d["control_token"])).status, 200)
        self.assertEqual(self.a.sent, [])


if __name__ == "__main__":
    unittest.main()
