"""Real CLI -> HTTP -> SQLite -> two loopback devices, no external network."""

import asyncio
import json
import hashlib
import time
import unittest
from unittest.mock import patch

import test_operations as ops
from workflows import Workflows
from recipes import recipe_catalog, resolve_recipe

RECIPES = {
    "visual.demo": {"command": ["echo", "verified"]},
    "test": {"command": ["echo", "pass"], "version": "3", "repeatable": True},
    "pause": {"command": ["sleep", "2"]},
    "fail": {"command": ["false"], "repeatable": True},
}


class WorkTests(unittest.IsolatedAsyncioTestCase):
    cli = ops.Operations.cli

    async def asyncSetUp(self):
        original = ops.device.DeviceState

        def fixture(**kwargs):
            cfg = kwargs["config"]
            script = str(self.root / (cfg["device_id"] + ".txt"))
            cfg["recipes"] = {
                **RECIPES,
                "sample": {
                    "command": ["cat", script],
                    "script_sha256": {script: hashlib.sha256(b"artifact").hexdigest()},
                },
            }
            cfg["allowlist"].append("cat")
            return original(**kwargs)

        with patch.object(ops.device, "DeviceState", fixture):
            await ops.Operations.asyncSetUp(self)
        self.w = self.hub.workflows
        self.addAsyncCleanup(self.w.close)
        self.a, self.b = [d["device_id"] for d in self.hub.list_devices(1)]

    def submit(self, key="case", **kwargs):
        body = dict(key=key, steps=[dict(id="a", device_id=self.a, recipe="test")])
        body.update(kwargs)
        return self.w.route(1, "POST", "/api/work", {}, body)

    async def test_visual_uses_registered_recipe_only(self):
        run = await self.cli("work", "visual", "demo", self.a, self.b, "--key", "vis-01")
        result = await self.cli("work", "show", run["id"], "--wait")
        self.assertEqual([s["output"]["stdout"].strip() for s in result["steps"]], ["verified"] * 2)
        await self.cli("work", "visual", "../other", self.a, "--key", "bad", code=1)
        await self.cli("work", "visual", "missing", self.a, "--key", "missing", code=1)

    async def test_dependency_batch(self):
        steps = [
            dict(id="build", device_id=self.a, recipe="test"),
            dict(id="test", device_id=self.b, recipe="fail", after=["build"]),
            dict(id="ship", device_id=self.b, recipe="test", after=["test"]),
            dict(id="diagnostics", device_id=self.a, recipe="health", after=["test"], when="failure"),
        ]
        spec = self.root / "pipeline.json"
        spec.write_text(json.dumps(dict(key="pipeline", steps=steps)))
        run = await self.cli("work", "submit", spec)
        self.assertEqual(run["state"], "waiting")
        result = await self.cli("work", "show", run["id"], "--wait", code=1)
        self.assertEqual([s["state"] for s in result["steps"]], ["ok", "failed", "blocked", "ok"])
        self.assertEqual(result["steps"][0]["output"]["stdout"].strip(), "pass")
        self.assertIn("client_version", result["steps"][3]["output"])
        events = await self.cli("work", "events")
        self.assertEqual(events["events"][-1]["kind"], "failed")
        self.assertFalse((await self.cli("work", "events", "--after", events["cursor"]))["events"])

    async def test_idempotence_scope_cancel(self):
        code, reply = self.submit(delay=200)
        self.assertEqual(code, 200)
        rid = reply["id"]
        self.assertEqual(self.submit(delay=200)[1]["id"], rid)
        self.assertEqual(self.submit(delay=100)[0], 409)
        self.assertEqual(self.w.route(2, "GET", "/api/work/" + rid, {}, None)[0], 404)
        self.assertEqual(self.w.route(2, "GET", "/api/work/events", {}, None)[1]["events"], [])
        self.assertEqual(self.w.route(2, "POST", "/api/work/" + rid, {}, {"action": "cancel"})[0], 404)
        self.assertNotIn("_identity", json.dumps(reply))
        await self.cli("work", "cancel", rid)
        result = await self.cli("work", "show", rid, "--wait", code=1)
        self.assertEqual(result["state"], "cancelled")
        self.assertEqual(self.hub._q("SELECT COUNT(*) FROM tasks")[0][0], 0)

    async def test_restart_recovers_and_never_replays_uncertain(self):
        rid = self.submit()[1]["id"]
        await self.w.close()
        recovered = Workflows(self.hub)
        self.assertIn(rid, recovered.active)
        run = recovered.active[rid]
        run["steps"][0]["state"] = "sending"
        recovered.save(run, "simulated_crash")
        after = Workflows(self.hub)
        await after._tick(after.active[rid])
        result = after.route(1, "GET", "/api/work/" + rid, {}, None)[1]
        self.assertEqual(result["state"], "unknown")
        self.assertEqual(self.hub._q("SELECT COUNT(*) FROM tasks")[0][0], 0)

    async def test_offline_busy_recover(self):
        rid = self.submit()[1]["id"]
        await self.w.close()
        run = self.w.active[rid]
        with patch.dict(self.hub.conns, {}, clear=True):
            await self.w._tick(run)
            self.assertEqual(run["steps"][0]["state"], "offline")
        with patch.object(
            self.hub,
            "dispatch_task",
            return_value=(200, {"result": {"ok": False, "error_code": "concurrency_limit"}}),
        ):
            await self.w._tick(run)
            self.assertEqual(run["steps"][0]["state"], "busy")
        run["steps"][0]["_next"] = 0
        await self.w._tick(run)
        self.assertEqual(run["steps"][0]["state"], "running")
        recovered = Workflows(self.hub)
        await asyncio.sleep(0.25)
        await recovered._tick(recovered.active[rid])
        self.assertEqual(recovered.route(1, "GET", "/api/work/" + rid, {}, None)[1]["state"], "ok")
        self.assertEqual(self.hub._q("SELECT COUNT(*) FROM tasks WHERE tool='start_job'")[0][0], 1)

    async def test_schedule_and_policy(self):
        invalid = [
            dict(id="a", device_id=self.a, recipe="test", command=["echo"]),
            dict(id="a", device_id=self.a, recipe="test", after=["a"]),
            dict(id="a", device_id=self.a, recipe="pause", retries=2),
        ]
        for row in invalid:
            self.assertEqual(self.submit(steps=[row])[0], 400)
        first = await self.cli(
            "work",
            "batch",
            "health",
            self.a,
            self.b,
            "--key",
            "daily",
            "--count",
            "2",
            "--interval",
            "60",
        )
        await self.w.close()
        run = self.w.active[first["id"]]
        if run["iteration"] == 1:
            await self.w._tick(run)
        self.assertEqual(run["iteration"], 2)
        self.assertGreater(run["due"], time.time() + 50)
        run["due"] = time.time()
        await self.w._tick(run)
        self.assertEqual(run["state"], "ok")
        self.assertEqual(len(run["history"]), 2)

    async def test_cancel_running(self):
        rid = self.submit(steps=[dict(id="c", device_id=self.a, recipe="pause")])[1]["id"]
        await self.w.close()
        run = self.w.active[rid]
        await self.w._tick(run)
        self.assertEqual(run["steps"][0]["state"], "running")
        self.w.route(1, "POST", "/api/work/" + rid, {}, {"action": "cancel"})
        await self.w._tick(run)
        self.assertEqual(run["steps"][0]["state"], "cancelled")

    async def test_device_key_rotation_blocks_work(self):
        rid = self.submit()[1]["id"]
        await self.w.close()
        run = self.w.active[rid]
        self.hub.reset_device_key(self.a, 1)
        await self.w._tick(run)
        self.assertEqual(run["steps"][0]["state"], "blocked")

    def test_recipe_reject_change(self):
        cfg = {"recipes": {"check": {"command": ["echo", "test"]}}}
        args = dict(recipe="check", digest=recipe_catalog(cfg)["check"]["digest"])
        cfg["recipes"]["check"]["command"].append("changed")
        with self.assertRaises(ValueError):
            resolve_recipe(cfg, args)

    async def test_staged_batch_and_replay(self):
        src = self.root / "sample.txt"
        src.write_bytes(b"artifact")
        args = ["work", "batch", "sample", self.a, self.b, "--artifact", src, "--key", "pair"]
        await self.cli(*args, "--count", "2", "--interval", "120", code=1)
        for did in (self.a, self.b):
            self.assertFalse((self.root / (did + ".txt")).exists())
        result = await self.cli(*args)
        replay = await self.cli(*args)
        self.assertEqual(result["id"], replay["id"])
        report = await self.cli("work", "show", result["id"], "--wait")
        self.assertEqual(report["summary"], {"ok": 2})
        self.assertEqual([row["output"]["stdout"] for row in report["steps"]], ["artifact"] * 2)
        src.write_bytes(b"changed")
        await self.cli(*args, code=1)
        self.assertEqual(self.hub._q("SELECT COUNT(*) FROM tasks WHERE tool='start_job'")[0][0], 2)

    async def test_monitor_condition(self):
        steps = [
            dict(id="disk", device_id=self.a, recipe="health", limits={"min_disk_gb": 10000000}),
            dict(id="branch", device_id=self.a, recipe="test", after=["disk"], when="failure"),
        ]
        rid = self.submit(steps=steps)[1]["id"]
        report = await self.cli("work", "show", rid, "--wait", code=1)
        self.assertEqual(report["summary"], {"failed": 1, "ok": 1})
        self.assertIn("min_disk_gb", report["steps"][0]["error"])
