"""Isolated HTTP -> hub -> WebSocket -> device -> CLI acceptance tests."""
import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import time
from unittest.mock import patch
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import device
import server
from execution_context import windows_context, mode_error
from file_tools import FileTools
from transfer import transfer, CHUNK

CLI = HERE.parents[1] / "skill/device-remote/scripts/remote.py"


class Operations(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        db = str(self.root / "hub.db")
        server.ensure_admin(db, "test", None)
        server.US.migrate_legacy_admin(db, "local-demo-only")
        self.hub = server.Hub(db, "")
        api = server.HttpApi(self.hub, db, "")
        web = await asyncio.start_server(api.handle, "127.0.0.1", 0)
        self.addAsyncCleanup(web.wait_closed)
        self.addCleanup(web.close)
        self.url = "http://127.0.0.1:%d" % web.sockets[0].getsockname()[1]
        ws = await server.ws_serve(self.hub.device_handler, "127.0.0.1", 0)
        self.addAsyncCleanup(ws.wait_closed)
        self.addCleanup(ws.close)
        devices = []

        async def join_devices():
            # Wait for each device to release its pooled transports after the
            # test WebSocket closes, before IsolatedAsyncioTestCase tears down.
            ws.close()
            await asyncio.wait_for(asyncio.gather(*devices), timeout=10)

        self.addAsyncCleanup(join_devices)
        for label in ("alpha", "beta"):
            did, key = self.hub.create_device(label, "test", 1)
            state = device.DeviceState(config={
                "server_url": "ws://127.0.0.1:%d" % ws.sockets[0].getsockname()[1],
                "device_id": did, "key": key, "allowed_roots": [str(self.root)],
                "allowlist": ["echo", "sleep", "false"],
            })
            task = asyncio.create_task(device.run(state, once=True))
            devices.append(task)
            for _ in range(150):
                if task.done():
                    await task
                if state.status == "online":
                    break
                await asyncio.sleep(.02)
            self.assertEqual(state.status, "online")

    async def cli(self, *argv, code=0):
        proc = await asyncio.create_subprocess_exec(
            sys.executable, str(CLI), "--base", self.url, "--json", *map(str, argv),
            env={**os.environ, "REMOTE_TOKEN": "local-demo-only", "no_proxy": "127.0.0.1"},
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        stdout, stderr = await asyncio.wait_for(proc.communicate(), 180)
        self.assertEqual(proc.returncode, code, (stderr[:500], stdout[:500]))
        return json.loads(stdout) if stdout else None

    async def test_transfer(self):
        source = self.root / "source"
        dest = self.root / "copy"
        with source.open("wb") as f:
            for _ in range(int(os.getenv("TW_TEST_MB", "9"))):
                f.write(os.urandom(1024**2))
            f.write(b"end")
        reply = await self.cli("upload", "alpha", "test.bin", source)
        self.assertEqual(reply["size"], source.stat().st_size)
        self.assertEqual((await self.cli("upload", "alpha", "test.bin", source))["resumed_bytes"], reply["size"])
        digest = reply["sha256"]
        with source.open("rb") as f:
            dest.with_name(".copy." + digest + ".tw-part").write_bytes(f.read(333))
        download = await self.cli("download", "alpha", "test.bin", dest)
        self.assertEqual(download["resumed_bytes"], 333)
        with dest.open("rb") as f:
            self.assertEqual(hashlib.file_digest(f, "sha256").hexdigest(), digest)
        self.assertEqual(self.hub._q("select count(*) from tasks")[0][0], 0)
        await self.cli("upload", "alpha", "../outside", source, code=1)

    async def test_plan(self):
        devices = self.hub.list_devices(1)
        path = self.root / "plan.json"
        items = [dict(device_id=d["device_id"], command=["echo", "hello"],
                      effect="打印一行测试输出") for d in devices]
        path.write_text(json.dumps({"items": items}))
        preview = await self.cli("plan", path)
        self.assertEqual(preview["state"], "pending")
        self.assertEqual(self.hub._q("select count(*) from tasks")[0][0], 0)
        plan_id, digest = preview["plan_id"], preview["digest"]
        await self.cli("decide", plan_id, "wrong", "确认", code=1)
        receipt = await self.cli("decide", plan_id, digest, "确认", "--wait")
        self.assertEqual(receipt["summary"], {"ok": 2})
        await self.cli("decide", plan_id, digest, "确认", code=1)
        self.assertEqual(self.hub._q("select count(*) from tasks")[0][0], 2)
        cancel = await self.cli("plan", path)
        report = await self.cli("decide", cancel["plan_id"], cancel["digest"], "取消")
        self.assertEqual(report["state"], "cancelled")
        self.assertEqual(self.hub._q("select count(*) from tasks")[0][0], 2)

    async def test_concurrent_wait_and_job(self):
        with patch.object(server, "TASK_TIMEOUT", 0.15):
            waiting = asyncio.create_task(self.cli(
                "exec", "--timeout", "20", "--wait", "alpha", "--", "sleep", "2"))
            await asyncio.sleep(.4)
            reply = await self.cli("exec", "alpha", "--", "echo", "other")
            self.assertEqual(reply["stdout"].strip(), "other")
            self.assertFalse(waiting.done())
            self.assertEqual((await waiting)["exit_code"], 0)
        self.assertEqual(self.hub._q("select count(*) from tasks")[0][0], 2)

    async def test_subset_and_order(self):
        a, b = [d["device_id"] for d in self.hub.list_devices(1)]
        path = self.root / "subset.json"
        items = [dict(device_id=did, command=cmd, effect="test") for did, cmd in (
            (a, ["echo", "first"]), (b, ["echo", "skip"]), (a, ["false"]), (a, ["echo", "blocked"]))]
        path.write_text(json.dumps({"items": items}))
        preview = await self.cli("plan", path)
        args = ("decide", preview["plan_id"], preview["digest"], "确认")
        await self.cli(*args, "--only", "other", code=1)
        result = await self.cli(*args, "--only", a, "--wait", code=1)
        self.assertEqual([r["state"] for r in result["results"]], ["ok", "skipped", "failed", "blocked"])
        self.assertEqual(self.hub._q("select count(*) from tasks")[0][0], 2)

    async def test_approval_survives_queue_delay(self):
        plans = server.Plans(self.hub)
        did = self.hub.list_devices(1)[0]["device_id"]
        items = [dict(device_id=did, command=["echo", "test"], effect="one test")]
        _, p = plans.preview(1, {"items": items})
        pid = p["plan_id"]
        plans.access(1, pid, {"digest": p["digest"], "decision": "确认"})
        plans.records[pid]["deadline"] = time.monotonic() - 1
        await plans.records[pid]["worker"]
        self.assertEqual(plans.access(1, pid)[1]["summary"], {"ok": 1})

    async def test_scope_and_expiry(self):
        plans = server.Plans(self.hub)
        did = self.hub.list_devices(1)[0]["device_id"]
        items = [dict(device_id=did, command=["echo", "test"], effect="one test")]
        _, preview = plans.preview(1, {"items": items})
        pid = preview["plan_id"]
        approve = {"digest": preview["digest"], "decision": "确认"}
        self.assertEqual(plans.access(2, pid, approve)[0], 404)
        self.assertEqual(plans.access(1, pid, dict(approve, command=["echo"]))[0], 400)
        plans.records[pid]["deadline"] = time.monotonic() - 1
        self.assertEqual(plans.access(1, pid, approve)[0], 404)
        _, preview = plans.preview(1, {"items": items})
        pid = preview["plan_id"]
        self.hub.conns[did].info["hostname"] = "other-host"
        plans.access(1, pid, dict(approve, digest=preview["digest"]))
        await plans.records[pid]["worker"]
        self.assertEqual(plans.access(1, pid)[1]["summary"], {"denied": 1})
        self.assertEqual(self.hub._q("select count(*) from tasks")[0][0], 0)
        status, _ = await self.hub.transfer(did, {"op": "stat", "path": "test.bin"}, 2)
        self.assertEqual(status, 404)

    async def test_partial_failure_and_retry(self):
        plans = server.Plans(self.hub)
        items = [dict(device_id=d["device_id"], command=["echo", "test"], effect="one test", retries=1)
                 for d in self.hub.list_devices(1)]
        _, preview = plans.preview(1, {"items": items})
        pid = preview["plan_id"]
        self.hub.conns[items[0]["device_id"]].last_seen = 0
        plans.access(1, pid, {"digest": preview["digest"], "decision": "确认"})
        await plans.records[pid]["worker"]
        report = plans.access(1, pid)[1]
        self.assertEqual(report["summary"], {"ok": 1, "offline": 1})
        self.assertEqual([r["attempts"] for r in report["results"]], [2, 1])
        self.assertEqual(self.hub._q("select count(*) from tasks")[0][0], 1)

    async def test_jobs(self):
        info = await self.cli("context", "alpha")
        self.assertIn("current", info["execution"]["modes"])
        job = await self.cli("start", "--timeout", "30", "alpha", "--", "echo", "hello")
        result = await self.cli("job", "--follow", "alpha", job["job_id"])
        self.assertEqual(base64.b64decode(result["stdout_b64"]).strip(), b"hello")
        job = await self.cli("start", "alpha", "--", "sleep", "20")
        cancel = await self.cli("cancel", "alpha", job["job_id"])
        self.assertEqual(cancel["status"], "cancelled")
        result = await self.cli("exec", "--timeout", "0.1", "beta", "--", "sleep", "5", code=1)
        self.assertEqual(result["status"], "timeout")


class LocalChecks(unittest.TestCase):
    def test_unattended_timeout_and_cursor(self):
        ex = device.Executor(allowlist=["sleep", "echo"])
        self.addCleanup(ex.shutdown)
        job_id = ex.start_job(["sleep", "5"], timeout=.15)["job_id"]
        time.sleep(.6)
        self.assertIsNotNone(ex._jobs[job_id]["proc"].poll())
        self.assertEqual(ex.query_job(job_id)["status"], "timeout")
        job_id = ex.start_job(["echo", "hello"])["job_id"]
        ex._jobs[job_id]["proc"].wait(timeout=2)
        first = ex.query_job(job_id, cursor={})
        self.assertEqual(base64.b64decode(first["stdout_b64"]), b"hello\n")
        self.assertEqual(ex.query_job(job_id, cursor=first["cursor"])["stdout_b64"], "")
        self.assertFalse(ex.query_job(job_id, cursor={"stdout": -1})["ok"])

    def test_session_zero(self):
        self.assertTrue(mode_error("desktop", windows_context(0, True, False)))
        self.assertTrue(mode_error("normal", windows_context(1, True, True)))
        self.assertTrue(mode_error("admin", windows_context(1, False, True)))
        self.assertIsNone(mode_error("desktop", windows_context(2, False, True)))

    def test_retry_resume_and_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            files = FileTools([tmp])
            chunk = b"x" * CHUNK
            meta = dict(path="a.bin", size=len(chunk), sha256=hashlib.sha256(chunk).hexdigest())
            def call(op, **kw):
                return transfer(files, dict(meta, op=op, **kw))
            self.assertEqual(call("begin")["offset"], 0)
            args = dict(content_b64=base64.b64encode(chunk).decode(), offset=0, chunk_sha256="broken")
            self.assertFalse(call("append", **args)["ok"])
            args["chunk_sha256"] = meta["sha256"]
            self.assertTrue(call("append", **args)["ok"])
            self.assertTrue(call("append", **args)["ok"])
            self.assertEqual(call("begin")["offset"], CHUNK)
            dest = Path(tmp, "a.bin")
            dest.write_bytes(b"concurrent")
            self.assertFalse(call("commit")["ok"])
            self.assertEqual(dest.read_bytes(), b"concurrent")
            self.assertTrue(call("commit", overwrite=True)["ok"])
            self.assertEqual(dest.read_bytes(), chunk)
