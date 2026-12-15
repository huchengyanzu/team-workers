"""Deterministic failure injection for scheduled workflows, with an isolated SQLite Hub."""

import asyncio
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import AsyncMock, patch

import server
from recipes import recipe_catalog
from workflows import Workflows


class WaitGate(asyncio.Semaphore):
    """Let the test mutate device/account state while a step is waiting for a slot."""

    def __init__(self):
        super().__init__(0)
        self.entered = asyncio.Event()

    async def acquire(self):
        self.entered.set()
        return await super().acquire()


class WorkflowFaults(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        db = str(Path(tmp.name) / "hub.sqlite")
        server.ensure_admin(db, "local-only", None)
        server.US.migrate_legacy_admin(db, "local-test")
        self.hub = server.Hub(db, "")
        self.did, _ = self.hub.create_device("fixture", "test", 1)
        self.info = {
            "recipes": recipe_catalog(
                {"recipes": {"test": {"command": ["echo", "ok"], "repeatable": True, "timeout": 30}}}
            )
        }
        self.hub.update_device_state(self.did, "online", self.info)
        self.conn = server.DeviceConn(
            self.did, ws=None, info=self.info, owner_id=1, last_seen=time.time()
        )
        self.hub.conns[self.did] = self.conn
        self.hub.dispatch_task = AsyncMock(
            return_value=(
                200,
                {
                    "task_id": "test-start",
                    "result": {"ok": True, "job_id": "first", "status": "running"},
                },
            )
        )
        self.hub.poll_job = AsyncMock(
            return_value=(200, {"ok": True, "job_id": "first", "status": "finished", "exit_code": 0})
        )
        self.w = self.hub.workflows
        # Advance the queue one turn at a time instead of racing a real timer.
        start = patch.object(Workflows, "start", autospec=True)
        start.start()
        self.addCleanup(start.stop)

    def submit(self, key="one", retries=0, **options):
        row = dict(id="step", device_id=self.did, recipe="test", retries=retries)
        body = dict(key=key, steps=[row], **options)
        return self.w.route(1, "POST", "/api/work", {}, body)

    def create(self, **options):
        code, reply = self.submit(**options)
        self.assertEqual(code, 200, reply)
        return self.w.active[reply["id"]]

    def cancel(self, run):
        code, reply = self.w.route(1, "POST", "/api/work/" + run["id"], {}, {"action": "cancel"})
        self.assertEqual(code, 200, reply)

    def restart(self, run):
        self.w = Workflows(self.hub)
        return self.w.active[run["id"]]

    async def while_waiting(self, run, change):
        gate = self.w.slots = WaitGate()
        task = asyncio.create_task(self.w._tick(run))
        try:
            await asyncio.wait_for(gate.entered.wait(), 2)
            self.hub.dispatch_task.assert_not_awaited()
            change()
        finally:
            gate.release()
            await asyncio.wait_for(task, 2)

    async def test_user_disabled_while_waiting(self):
        run = self.create()
        await self.while_waiting(run, lambda: server.US.set_enabled(self.hub.db_path, 1, False))
        self.hub.dispatch_task.assert_not_awaited()
        self.assertEqual(run["steps"][0]["state"], "blocked")

    async def test_device_disabled_while_waiting(self):
        run = self.create()

        def disable():
            self.hub.conns.clear()
            self.hub.set_device_enabled(self.did, False, 1)

        await self.while_waiting(run, disable)
        self.hub.dispatch_task.assert_not_awaited()
        self.assertEqual(run["steps"][0]["state"], "blocked")

    async def test_ttl_expires_while_waiting(self):
        run = self.create(ttl=10)
        await self.while_waiting(run, lambda: run.update(due=time.time() - 20))
        self.hub.dispatch_task.assert_not_awaited()
        self.assertEqual(run["steps"][0]["state"], "timeout")

    async def test_repeated_busy_is_not_unknown_on_restart(self):
        run = self.create()
        busy = (200, {"result": {"ok": False, "error_code": "concurrency_limit"}})
        self.hub.dispatch_task.return_value = busy
        for _ in range(2):
            await self.w._tick(run)
            self.assertEqual(run["steps"][0]["state"], "busy")
            run["steps"][0]["_next"] = 0
        self.assertEqual(self.hub.dispatch_task.await_count, 2)
        run = self.restart(run)
        self.assertEqual(run["steps"][0]["state"], "busy")
        self.assertEqual(run["steps"][0]["attempts"], 0)

    async def test_running_cancel_offline_reconnect(self):
        run = self.create()
        await self.w._tick(run)
        self.hub.conns.clear()
        self.cancel(run)
        await self.w._tick(run)
        self.assertEqual(run["state"], "cancelling")
        self.hub.dispatch_task.assert_awaited_once()
        run = self.restart(run)
        self.hub.conns[self.did] = self.conn
        self.hub.dispatch_task.return_value = (
            200,
            {"result": {"ok": True, "status": "cancelled", "job_id": "first"}},
        )
        await self.w._tick(run)
        self.hub.dispatch_task.assert_awaited_with(self.did, "cancel_job", {"job_id": "first"}, 1)
        self.assertEqual(run["state"], "cancelled")
        self.hub.poll_job.assert_not_awaited()

    async def test_offline_cancel_deadline_is_not_success(self):
        run = self.create()
        await self.w._tick(run)
        self.hub.conns.clear()
        self.cancel(run)
        run["steps"][0]["_deadline"] = time.time() - 1
        await self.w._tick(run)
        self.hub.dispatch_task.assert_awaited_once()
        self.assertEqual(run["state"], "unknown")

    async def test_cancel_events_idempotent_across_restart(self):
        run = self.create(delay=3600)
        self.cancel(run)
        run = self.restart(run)
        self.cancel(run)
        await self.w._tick(run)
        self.cancel(run)
        events = self.w.route(1, "GET", "/api/work/events", {}, None)[1]["events"]
        lifecycle = {"submitted", "cancelling", "cancelled"}
        self.assertEqual(
            [e["kind"] for e in events if e["kind"] in lifecycle],
            ["submitted", "cancelling", "cancelled"],
        )
        self.assertFalse(self.w.active)
        self.hub.dispatch_task.assert_not_awaited()

    async def test_capacity_replay_and_cancel_before_due(self):
        delayed = self.create(delay=3600)
        for n in range(63):
            self.assertEqual(self.submit(key=f"wait{n}", delay=3600)[0], 200)
        delayed = self.restart(delayed)
        self.assertEqual(self.submit(delay=3600)[1]["id"], delayed["id"])
        self.assertEqual(self.submit(key="overflow")[0], 429)
        self.cancel(delayed)
        await self.w._tick(delayed)
        self.assertEqual(self.submit(key="overflow")[0], 200)
        self.hub.dispatch_task.assert_not_awaited()
        self.assertEqual(len(self.w.active), 64)

    async def test_unconfirmed_start_never_replayed(self):
        run = self.create(count=2, interval=60)
        self.hub.dispatch_task.return_value = (503, {"task_id": "uncertain"})
        await self.w._tick(run)
        w = Workflows(self.hub)
        self.assertNotIn(run["id"], w.active)
        self.assertEqual(run["state"], "unknown")
        self.assertEqual(run["steps"][0]["task_id"], "uncertain")
        self.hub.dispatch_task.assert_awaited_once()

    async def test_delayed_submission_does_not_age_before_due(self):
        run = self.restart(self.create(delay=3600, ttl=1))
        initial_due = run["due"]
        with patch("workflows.time") as clock:
            # Simulate a restart one second before the scheduled time.
            clock.time.return_value = initial_due - 1
            driver = asyncio.create_task(self.w._drive())
            try:
                await asyncio.sleep(0)
                self.assertNotIn(run["id"], self.w.pending)
            finally:
                driver.cancel()
                await asyncio.gather(driver, return_exceptions=True)
            self.hub.dispatch_task.assert_not_awaited()
            clock.time.return_value = self.conn.last_seen = initial_due
            await self.w._tick(run)
            self.hub.dispatch_task.assert_awaited_once()
            self.assertEqual(run["steps"][0]["state"], "running")
            # A queue deadline must not expire a job that has already started.
            clock.time.return_value = initial_due + 3
            await self.w._tick(run)
            self.assertEqual(run["state"], "ok")

    async def test_events_cursor_resume_with_interleaved_owners(self):
        other = server.DeviceConn("other", ws=None, owner_id=2)
        for i in range(103):
            self.w.presence(self.conn, "online" if i % 2 == 0 else "offline")
            if i % 10 == 0:
                self.w.presence(other, "online" if i % 20 == 0 else "offline")

        def page(after):
            return self.w.route(1, "GET", "/api/work/events", {"after": [str(after)]}, None)[1]

        first = page(0)
        self.assertEqual(len(first["events"]), 100)
        self.w = Workflows(self.hub)
        tail = page(first["cursor"])
        all_events = first["events"] + tail["events"]
        self.assertEqual(len(all_events), 103)
        self.assertEqual(len(set(r["seq"] for r in all_events)), 103)
        self.assertEqual({r["subject"] for r in all_events}, {self.did})
        self.assertEqual(page(tail["cursor"]), {"cursor": tail["cursor"], "events": []})

    async def test_queue_cancel_during_slot_wait(self):
        run = self.create()
        await self.while_waiting(run, lambda: self.cancel(run))
        self.hub.dispatch_task.assert_not_awaited()
        self.assertEqual(run["state"], "cancelled")

    async def test_retry_after_explicit_failure_only(self):
        run = self.create(retries=1)
        step = run["steps"][0]
        self.hub.poll_job.side_effect = [
            (503, {"error": "connection interrupted"}),
            (200, {"ok": True, "job_id": "first", "status": "failed", "exit_code": 1}),
            (200, {"ok": True, "job_id": "second", "status": "finished", "exit_code": 0}),
        ]
        await self.w._tick(run)
        await self.w._tick(run)
        self.assertEqual(step["state"], "running")
        self.hub.dispatch_task.assert_awaited_once()
        step["_next"] = 0
        await self.w._tick(run)
        self.assertEqual(step["state"], "retry")
        run = self.restart(run)
        step = run["steps"][0]
        self.assertEqual(step["attempts"], 1)
        self.assertNotIn("job_id", step)
        step["_next"] = 0
        self.hub.dispatch_task.return_value = (
            200,
            {"task_id": "test-retry", "result": {"ok": True, "job_id": "second", "status": "running"}},
        )
        await self.w._tick(run)
        await self.w._tick(run)
        self.assertEqual(step["attempts"], 2)
        self.assertEqual(run["state"], "ok")
        self.assertEqual(self.hub.dispatch_task.await_count, 2)

    async def test_cancel_arrives_after_exit(self):
        run = self.create()
        await self.w._tick(run)
        self.cancel(run)
        self.hub.dispatch_task.return_value = (
            200,
            {"result": {"ok": True, "job_id": "first", "status": "finished", "exit_code": 0}},
        )
        await self.w._tick(run)
        self.assertEqual(run["state"], "ok")

    async def test_cancel_backoff(self):
        run = self.create()
        await self.w._tick(run)
        self.cancel(run)
        self.hub.dispatch_task.return_value = (503, {})
        await self.w._tick(run)
        await self.w._tick(run)
        self.assertEqual(self.hub.dispatch_task.await_count, 2)
