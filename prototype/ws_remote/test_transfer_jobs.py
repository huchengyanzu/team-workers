"""Exercise the full authenticated Hub -> two device loops, without any real account."""

import asyncio
import hashlib
import os
import unittest
from unittest.mock import patch

import test_operations as ops
import transfer_device as td
import transfer_jobs as tj


class Jobs(unittest.IsolatedAsyncioTestCase):
    cli = ops.Operations.cli

    async def asyncSetUp(self):
        # On Windows, Proactor traceback collection on every UDP packet can
        # exhaust the integration-test deadline even on loopback.
        if os.name == "nt":
            asyncio.get_running_loop().set_debug(False)
        await ops.Operations.asyncSetUp(self)
        self.jobs = self.hub.file_jobs
        self.addAsyncCleanup(self.hub.workflows.close)
        self.addAsyncCleanup(self.jobs.close)
        self.source = self.root / "sample.bin"
        self.source.write_bytes(os.urandom(1024 * 1024 + 135))
        self.dest = self.root / "copy.bin"

    def submit(self, source="sample.bin", target="copy.bin", dest="beta", **opts):
        code, data = self.jobs.route(
            1,
            "POST",
            "/api/transfers",
            dict(
                source=dict(device_id="alpha", path=source),
                targets=[dict(device_id=dest, path=target)],
                **opts,
            ),
        )
        self.assertEqual(code, 200, data)
        return data["transfers"][0]["id"]

    def status(self, tid, action=None):
        code, data = self.jobs.route(
            1,
            "POST" if action else "GET",
            "/api/transfers/" + tid + ("/" + action if action else ""),
            {},
        )
        self.assertEqual(code, 200, data)
        return data

    async def wait(self, tid, state="completed", condition=None, timeout=24):
        until = asyncio.get_running_loop().time() + timeout
        while True:
            j = self.status(tid)
            if j["state"] == state and (not condition or condition(j)):
                return j
            if j["state"] == "failed" or asyncio.get_running_loop().time() > until:
                self.fail(str(j))
            await asyncio.sleep(0.05)

    async def test_relay_idempotency_and_skip(self):
        tid = self.submit(route="relay", key="release")
        self.assertEqual(self.submit(route="relay", key="release"), tid)
        done = await self.wait(tid)
        self.assertTrue(done["verified"])
        self.assertGreater(done["relay_bytes"], self.source.stat().st_size)
        self.assertEqual(self.dest.read_bytes(), self.source.read_bytes())
        self.assertEqual((await self.wait(self.submit(route="relay")))["skipped"], 1)
        self.assertEqual(self.jobs.route(2, "GET", "/api/transfers/" + tid, {})[0], 404)
        self.assertNotIn("_identities", done)
        self.assertFalse(list(self.root.glob("*.part")))

    async def test_one_command_multiple_destinations_retry_only_failed(self):
        names = {"alpha": "公司的电脑", "beta": "家里的电脑"}
        for d in self.hub.list_devices(1):
            self.assertTrue(self.hub.rename_device(d["device_id"], names[d["display_name"]], 1)[0])
        tree = self.root / "项目"
        tree.mkdir()
        self.source.rename(tree / "数据.bin")
        conflict = self.root / "备份" / "数据.bin"
        conflict.parent.mkdir()
        conflict.write_bytes(b"existing")
        args = ("company:项目/", "home:项目 副本/", "company:备份/", "--key", "batch-test")
        with patch.object(ops, "CLI", ops.CLI.with_name("transfer")):
            batch = await self.cli(*args)
            first, second = [row["id"] for row in batch["transfers"]]
            self.assertNotEqual(first, second)
            completed = await self.wait(first)
            await self.wait(second, "failed")
            self.assertEqual(conflict.read_bytes(), b"existing")
            conflict.unlink()
            await self.cli("retry", second)
            retried = await self.wait(second)
            self.assertEqual(retried["attempts"], 2)
            again = await self.cli(*args)
            self.assertEqual(again["transfers"], [completed, retried])
        expected = (tree / "数据.bin").read_bytes()
        self.assertEqual(conflict.read_bytes(), expected)
        self.assertEqual((self.root / "项目 副本/数据.bin").read_bytes(), expected)

    async def test_same_device_folder(self):
        tree = self.root / "目录"
        (tree / "empty").mkdir(parents=True)
        (tree / "zero").touch()
        (tree / "hello").write_text("sample" * 50000)
        done = await self.wait(self.submit("目录/", "backup/", dest="alpha"))
        self.assertEqual(done["route"], "local")
        self.assertEqual(done["relay_bytes"], 0)
        self.assertTrue((self.root / "backup/empty").is_dir())
        self.assertEqual((self.root / "backup/hello").read_bytes(), (tree / "hello").read_bytes())
        self.assertEqual((self.root / "backup/zero").stat().st_size, 0)

    async def test_pause_resume_and_cleanup(self):
        tid = self.submit(route="relay", limit_bps=400000)
        await self.wait(tid, "running", lambda j: j["bytes"] > 0)
        self.status(tid, "pause")
        await asyncio.sleep(0.4)
        self.assertFalse(self.dest.exists())
        self.status(tid, "resume")
        done = await self.wait(tid)
        self.assertGreater(done["resumed_bytes"], 0)
        self.assertEqual(self.dest.read_bytes(), self.source.read_bytes())
        self.source.write_bytes(os.urandom(1500000))
        other = self.submit(route="relay", limit_bps=250000, overwrite=True)
        await self.wait(other, "running", lambda j: j["bytes"] > 0)
        self.status(other, "cancel")
        await self.wait(other, "canceled", lambda j: not j["cleanup_pending"])
        self.assertEqual(self.dest.stat().st_size, 1024 * 1024 + 135)
        self.assertFalse(list(self.root.rglob("*.part")))

    async def test_failures_do_not_overwrite(self):
        self.dest.write_bytes(b"unchanged")
        await self.wait(self.submit(route="relay"), "failed")
        self.assertEqual(self.dest.read_bytes(), b"unchanged")
        await self.wait(self.submit(target="../outside", route="relay"), "failed")
        self.assertFalse((self.root.parent / "outside").exists())

    async def test_automatic_fallback(self):
        for c in self.hub.conns.values():
            c.info["file_p2p"] = True
        with patch.object(td.peer_transport, "connect", side_effect=TimeoutError):
            done = await self.wait(self.submit())
        self.assertEqual(done["route"], "relay")
        self.assertEqual(done["attempts"], 2)
        self.assertEqual(self.dest.read_bytes(), self.source.read_bytes())

    @unittest.skipUnless(td.peer_transport.available(), "requires aiortc")
    async def test_p2p_no_relay_bytes(self):
        done = await self.wait(self.submit(route="direct"))
        self.assertTrue(done["route"].startswith("p2p"), done)
        self.assertEqual(done["relay_bytes"], 0)
        self.assertEqual(self.dest.read_bytes(), self.source.read_bytes())

    @unittest.skipUnless(td.peer_transport.available(), "requires aiortc")
    async def test_compare_routes(self):
        """Repeatable loopback comparison. Exclude file generation and external verification."""
        loop = asyncio.get_running_loop()
        loop.set_debug(False)
        size = int(os.environ.get("TW_TRANSFER_TEST_MIB", "2"))
        self.assertGreater(size, 0)

        def digest(path):
            with path.open("rb") as stream:
                return hashlib.file_digest(stream, "sha256").digest()

        def prepare():
            with self.source.open("wb") as stream:
                for _ in range(size):
                    stream.write(os.urandom(1024**2))
            return digest(self.source)

        expected = await asyncio.to_thread(prepare)
        for mode in ("auto", "relay"):
            start = loop.time()
            result = await self.wait(self.submit(route=mode), timeout=max(25, size * 2))
            elapsed = loop.time() - start
            self.assertEqual(result["bytes"], size * 1024**2)
            self.assertTrue(result["verified"])
            self.assertEqual(result["relay_bytes"] == 0, mode == "auto")
            self.assertEqual(await asyncio.to_thread(digest, self.dest), expected)
            self.dest.unlink()
            if "TW_TRANSFER_TEST_MIB" in os.environ:
                print(f"{result['route']}  {size} MiB  {elapsed:.2f}s  "
                      f"Hub bytes {result['relay_bytes']}  window {result['window']}  "
                      f"chunk {result['chunk_size']}")

    async def test_offline_and_restore(self):
        target = self.hub.create_device("home-test", "win", 1)[0]
        tid = self.submit(dest=target)
        await asyncio.sleep(0.1)
        self.assertEqual(self.status(tid)["state"], "queued")
        await self.jobs.close()
        self.jobs = tj.TransferJobs(self.hub)
        self.addAsyncCleanup(self.jobs.close)
        self.assertEqual(self.status(tid)["state"], "queued")
        self.assertEqual(self.status(tid, "cancel")["state"], "canceled")
        self.assertFalse(self.status(tid)["cleanup_pending"])

    @unittest.skipUnless(td.peer_transport.available(), "requires aiortc")
    async def test_drop_after_ack_resumes_on_relay(self):
        ack = td.Window.ack

        async def drop(flow, pipe):
            await ack(flow, pipe)
            if pipe.link.route.startswith("p2p"):
                raise td.NetworkError("injected after first ack")

        with patch.object(td.Window, "ack", drop):
            result = await self.wait(self.submit(limit_bps=700000))
        self.assertEqual(result["route"], "relay")
        self.assertGreater(result["resumed_bytes"], 0)
        self.assertEqual(result["attempts"], 2)
        self.assertEqual(self.dest.read_bytes(), self.source.read_bytes())

    async def test_disconnect_cancel_and_clean_on_reconnect(self):
        tid = self.submit(route="relay", limit_bps=160000)
        j = await self.wait(tid, "running", lambda j: j["bytes"] > 0)
        did = j["target"]["device_id"]
        conn = self.hub.conns.pop(did)
        try:
            self.assertTrue(self.status(tid, "cancel")["cleanup_pending"])
            await asyncio.sleep(0.2)
            self.assertTrue(self.status(tid)["cleanup_pending"])
            self.assertTrue(list(self.root.glob("*.part")))
        finally:
            self.hub.conns[did] = conn
        await self.wait(tid, "canceled", lambda j: not j["cleanup_pending"])
        self.assertFalse(list(self.root.glob("*.part")))
        self.assertFalse(self.dest.exists())

    async def test_restart_during_transfer(self):
        tid = self.submit(route="relay", limit_bps=500000)
        await self.wait(tid, "running", lambda j: j["bytes"] > 0)
        await self.jobs.close()
        self.hub.file_jobs = self.jobs = tj.TransferJobs(self.hub)
        self.addAsyncCleanup(self.jobs.close)
        self.jobs.start()
        done = await self.wait(tid)
        self.assertGreater(done["resumed_bytes"], 0)
        self.assertEqual(self.dest.read_bytes(), self.source.read_bytes())

    async def test_local_overlap(self):
        (self.root / "dir").mkdir()
        await self.wait(self.submit("dir", "dir/nested", dest="alpha"), "failed")
        self.assertFalse((self.root / "dir/nested").exists())

    async def test_failed_identity(self):
        self.hub.create_device("公司的电脑", "win", 1)
        self.hub.create_device("公司电脑", "win", 1)
        with self.assertRaises(ValueError):
            tj.endpoint({"device_id": "company", "path": "/a"}, self.hub.list_devices(1))
        j = self.submit()
        self.hub.reset_device_key(self.status(j)["target"]["device_id"], 1)
        await asyncio.sleep(0.25)
        self.assertFalse(self.dest.exists())
