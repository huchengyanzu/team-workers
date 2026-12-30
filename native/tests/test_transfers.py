"""Exercise real WebSockets and real files in a disposable directory, with no public STUN."""
import os
from pathlib import Path
import tempfile
import time
import unittest

from local_pair import Pair


def submit(p, a, src, b, dst, route="relay", **options):
    return p.api("/api/transfers", {
        "source": {"device_id": a, "path": str(src)},
        "targets": [{"device_id": b, "path": str(dst)}],
        "route": route,
        **options,
    })["transfers"][0]["id"]


def wait(p, tid, states=("completed",), seconds=30):
    deadline = time.monotonic() + seconds
    while True:
        job = p.api("/api/transfers/" + tid)
        if job["state"] in states:
            return job
        if job["state"] in ("failed", "canceled", "completed") or time.monotonic() > deadline:
            raise AssertionError(job)
        time.sleep(.05)


def check_tree(src, dst):
    def tree(root):
        return {str(f.relative_to(root)): None if f.is_dir() else f.read_bytes()
                for f in root.rglob("*")}
    if tree(Path(src)) != tree(Path(dst)):
        raise AssertionError("copy does not match the source tree")


class Transfers(unittest.TestCase):
    def test_relay_interoperability(self):
        for hub in ("rust", "python"):
            with self.subTest(hub=hub), tempfile.TemporaryDirectory() as tmp, Pair(tmp, hub) as p:
                a, x, _ = p.start("left", implementation="rust")
                b, y, _ = p.start("right", implementation="python")
                src = x / "source"
                src.mkdir()
                (src / "子目录").mkdir()
                (src / "子目录" / "empty").touch()
                (src / "compressible").write_bytes(b"hello" * 65535)
                (src / "random").write_bytes(os.urandom(1_234_567))
                for i in range(155):
                    (src / f"small {i}").write_bytes(os.urandom(i + 1))
                for source, folder, target, dest in [(a, src, b, y / "copy"),
                                                      (b, y / "copy", a, x / "back")]:
                    job = wait(p, submit(p, source, folder, target, dest))
                    self.assertEqual(job["route"], "relay")
                    self.assertEqual(job["files"], 158)
                    self.assertTrue(job["verified"])
                    self.assertGreater(job["batches"], 1)
                    check_tree(src, dest)

    def test_offline_queue_survives_hub_switch(self):
        for first, second in (("python", "rust"), ("rust", "python")):
            with self.subTest(first=first), tempfile.TemporaryDirectory() as tmp:
                with Pair(tmp, hub=first) as p:
                    left, right = p.create("left"), p.create("right")
                    a, b = left["device_id"], right["device_id"]
                    src = p.base / "left" / "files" / "source 中文"
                    dst = p.base / "right" / "files" / "copy 📂"
                    tid = submit(p, a, src, b, dst, key="switch")
                    wait(p, tid, ["queued"])
                with Pair(tmp, hub=second, token=p.token) as q:
                    self.assertEqual(submit(q, a, src, b, dst, key="switch"), tid)
                    q.start("left", pair=left)
                    src.write_bytes(os.urandom(200_123))
                    q.start("right", pair=right)
                    job = wait(q, tid)
                    self.assertTrue(job["verified"])
                    self.assertEqual(job["attempts"], 1)
                    self.assertEqual(dst.read_bytes(), src.read_bytes())
                    self.assertEqual(submit(q, a, src, b, dst, key="switch"), tid)

    def test_delta_and_local(self):
        with tempfile.TemporaryDirectory() as tmp, Pair(tmp) as p:
            a, x, _ = p.start("left")
            b, y, _ = p.start("right")
            src, dst = x / "原始文件", y / "副本"
            data = bytearray(os.urandom(1 << 20))
            src.write_bytes(data)
            tid = submit(p, a, src, b, dst, key="first")
            self.assertEqual(tid, submit(p, a, src, b, dst, key="first"))
            self.assertEqual(wait(p, tid)["wire_bytes"], len(data))
            self.assertEqual(wait(p, submit(p, a, src, b, dst))["skipped"], 1)
            data[123456] ^= 1
            src.write_bytes(data)
            wait(p, submit(p, a, src, b, dst), ["failed"])
            self.assertNotEqual(dst.read_bytes(), data)
            job = wait(p, submit(p, a, src, b, dst, overwrite=True))
            self.assertEqual(job["delta_bytes"], len(data) - 65536)
            self.assertEqual(job["wire_bytes"], 65536)
            self.assertEqual(dst.read_bytes(), data)
            local = x / "local"
            self.assertEqual(wait(p, submit(p, a, src, a, local))["route"], "local")
            self.assertEqual(local.read_bytes(), data)
            wait(p, submit(p, a, x, a, x / "nested"), ["failed"])
            self.assertFalse((x / "nested").exists())

    def test_pause_resume_cancel(self):
        with tempfile.TemporaryDirectory() as tmp, Pair(tmp) as p:
            a, x, _ = p.start("left")
            b, y, _ = p.start("right")
            src, dst = x / "test", y / "output"
            src.write_bytes(os.urandom(1024 * 1024))
            for action in ("resume", "cancel"):
                tid = submit(p, a, src, b, dst, limit_bps=512 * 1024)
                url = "/api/transfers/" + tid
                for _ in range(100):
                    if p.api(url)["bytes"] > 0:
                        break
                    time.sleep(.05)
                p.api(url + "/pause", {})
                wait(p, tid, ["paused"])
                self.assertFalse(dst.exists())
                self.assertTrue(list(y.glob(".tw-*.part")))
                p.api(url + "/" + action, {})
                if action == "resume":
                    self.assertGreater(wait(p, tid)["resumed_bytes"], 0)
                    self.assertEqual(src.read_bytes(), dst.read_bytes())
                    dst.unlink()
                else:
                    wait(p, tid, ["canceled"])
                    for _ in range(100):
                        if not p.api(url)["cleanup_pending"]:
                            break
                        time.sleep(.05)
                self.assertFalse(list(y.glob(".tw-*.part")))

    @unittest.skipIf(os.name == "nt", "symlinks require special privileges on Windows")
    def test_directory_escape(self):
        with tempfile.TemporaryDirectory() as tmp, Pair(tmp) as p:
            a, x, _ = p.start()
            outside = p.base / "secret"
            outside.write_text("test")
            (x / "linked").symlink_to(outside)
            (x / "safe").write_text("ok")
            wait(p, submit(p, a, x / "linked", a, x / "copy"), ["failed"])
            wait(p, submit(p, a, x / "safe", a, x / "linked", overwrite=True), ["failed"])
            self.assertFalse((x / "copy").exists())
            self.assertEqual(outside.read_text(), "test")
