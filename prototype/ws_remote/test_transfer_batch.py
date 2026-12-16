"""Exercise real v2 frames, files and staged partials without external connections."""

import asyncio
import hashlib
import json
import os
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import transfer_batch as batch
from file_tools import FileTools
from transfer_device import Local, NetworkError, Pipe
from transfer_files import DELTA_BLOCK, Destination, Source


class BatchTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.source = self.root / "input"
        self.output = self.root / "output"
        self.fs = FileTools([str(self.root)])
        self.frames = Counter()
        self.payload = []

    def destination(self, overwrite=True):
        return Destination(self.fs, "output", "tx-batch", overwrite)

    async def transfer(self, *, overwrite=True, limit=0, alter=None):
        self.frames.clear()
        self.payload.clear()
        a, b = asyncio.Queue(12), asyncio.Queue(12)
        link = Local(a, b)
        send = link.send

        async def inspect(data):
            end = 2 + int.from_bytes(data[:2], "big")
            header = json.loads(data[2:end])
            self.frames[header["op"]] += 1
            if header["op"] == "data":
                self.payload.append(len(data[end:]))
            if alter:
                alter(header)
            await send(data)

        link.send = inspect
        job = SimpleNamespace(
            files=self.fs,
            mode="local",
            args={"source": "input", "limit_bps": limit},
            destination=lambda: self.destination(overwrite),
            report=AsyncMock(),
            metrics=lambda pipe: {},
        )
        tasks = [
            asyncio.create_task(batch.source(job, Pipe(link))),
            asyncio.create_task(batch.target(job, Pipe(Local(b, a)))),
        ]
        try:
            await asyncio.wait_for(asyncio.gather(*tasks), 15)
        finally:
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
        self.assertEqual(job.report.await_args.args, ("done",))
        stats = job.report.await_args.kwargs
        self.assertEqual(stats["wire_bytes"], sum(self.payload))
        self.assertEqual(stats["bytes"], stats["total"])
        self.assertFalse(list(self.root.rglob("*.part")))
        return stats

    async def test_small_files_share_frames_and_skip_existing(self):
        self.source.mkdir()
        (self.source / "空目录").mkdir()
        (self.source / "zero").touch()
        for i in range(60):
            (self.source / f"图片 {i}.bin").write_bytes(os.urandom(800))
        stats = await self.transfer()
        self.assertEqual((stats["files"], stats["batches"]), (61, 1))
        self.assertEqual(self.frames["group"], 1)
        self.assertLessEqual(self.frames["data"], 2)
        self.assertTrue((self.output / "空目录").is_dir())
        for f in self.source.glob("*"):
            if f.is_file():
                self.assertEqual((self.output / f.name).read_bytes(), f.read_bytes())
        same = await self.transfer(overwrite=False)
        self.assertEqual((same["wire_bytes"], same["skipped"]), (0, 61))
        (self.output / "extra").write_bytes(b"keep")
        (self.source / "新文件").write_bytes(b"new")
        changed = await self.transfer()
        self.assertEqual((changed["wire_bytes"], changed["skipped"]), (3, 61))
        self.assertEqual((self.output / "extra").read_bytes(), b"keep")

    async def test_small_files_resume_reset_and_limit(self):
        self.source.mkdir()
        self.output.mkdir()
        for name in ["a", "b", "c"]:
            (self.source / name).write_bytes(os.urandom(4096))
        _, first, second, third = Source(self.fs, "input").manifest()
        dst = self.destination()
        for e, block in [
            (first, (self.source / "a").read_bytes()[:512]),
            (second, b"bad"),
            (third, (self.source / "c").read_bytes()),
        ]:
            dst.begin(e)
            dst.append(e, 0, block)
        stats = await self.transfer(limit=16384)
        self.assertEqual(stats["resumed_bytes"], 512 + 4096)
        self.assertEqual(stats["wire_bytes"], 4096 * 2 - 512)
        self.assertLessEqual(max(self.payload), 4096)
        for name in ["a", "b", "c"]:
            self.assertEqual((self.source / name).read_bytes(), (self.output / name).read_bytes())

    async def test_delta_pages_and_uneven_tail(self):
        original = os.urandom(DELTA_BLOCK * 13 + 517)
        self.output.write_bytes(original)
        modified = bytearray(original)
        for offset in [5, DELTA_BLOCK * 5 + 43, DELTA_BLOCK * 12 + 2]:
            modified[offset] ^= 1
        self.source.write_bytes(modified)
        with (
            patch("transfer_batch.DELTA_PAGE", DELTA_BLOCK * 4),
            patch("transfer_files.DELTA_PAGE", DELTA_BLOCK * 4),
        ):
            stats = await self.transfer()
        self.assertEqual(self.frames["signatures"], 4)
        self.assertEqual(stats["delta_bytes"], len(original) - DELTA_BLOCK * 3)
        self.assertEqual(stats["wire_bytes"], DELTA_BLOCK * 3)
        self.assertEqual(self.output.read_bytes(), modified)

    async def test_delta_resume_and_growing_or_shrinking_file(self):
        original = os.urandom(DELTA_BLOCK * 5 + 700)
        self.output.write_bytes(original)
        self.source.write_bytes(original + b"x" * 100)
        (entry,) = Source(self.fs, "input").manifest()
        dst = self.destination()
        dst.begin(entry)
        dst.append(entry, 0, original[:500])
        stats = await self.transfer()
        self.assertEqual(stats["resumed_bytes"], 500)
        self.assertEqual(stats["wire_bytes"], 300)
        self.assertEqual(stats["delta_bytes"], 5 * DELTA_BLOCK)
        self.source.write_bytes(original[:-300])
        stats = await self.transfer()
        self.assertEqual(stats["wire_bytes"], 0)
        self.assertEqual(stats["delta_bytes"], len(original) - 300)
        self.assertEqual(self.output.read_bytes(), original[:-300])

    async def test_original_conflict_preserved(self):
        data = os.urandom(2 * DELTA_BLOCK)
        self.source.write_bytes(data)
        self.output.write_bytes(data[:-1] + b"xx")
        with self.assertRaisesRegex(ValueError, "overwrite"):
            await self.transfer(overwrite=False)

        def tamper(header):
            if header["op"] == "commit":
                self.output.write_bytes(b"replacement")

        with self.assertRaisesRegex(ValueError, "destination changed"):
            await self.transfer(alter=tamper)
        self.assertEqual(self.output.read_bytes(), b"replacement")
        self.assertEqual(self.destination().cleanup(), 1)

    async def test_delta_digest_mismatch_cannot_publish(self):
        data = os.urandom(2 * DELTA_BLOCK)
        self.source.write_bytes(data)
        old = os.urandom(len(data))
        self.output.write_bytes(old)
        with (
            patch.object(Destination, "matches", return_value=bytes([1, 1])),
            self.assertRaisesRegex(ValueError, "SHA-256"),
        ):
            await self.transfer()
        self.assertEqual(self.output.read_bytes(), old)
        self.assertEqual(self.destination().cleanup(), 1)

    async def test_batch_bounds_and_invalid_paths(self):
        root = {"kind": "dir", "size": 0, "relative": ""}
        entry = {
            "kind": "file",
            "size": 0,
            "relative": "name",
            "sha256": hashlib.sha256(b"").hexdigest(),
        }
        for invalid in ("../escape", "nested/../../escape", "/abs", "NUL", ""):
            with self.assertRaises(ValueError):
                batch._prepare(self.destination(), [root, dict(entry, relative=invalid)], 0, 2, 0)
        for entries in (
            [root] + [entry] * batch.MAX_ENTRIES,
            [root, dict(entry, size=DELTA_BLOCK + 1)],
            [root, entry, entry],
            [dict(entry, relative=""), entry],
        ):
            with self.assertRaises(ValueError):
                batch._prepare(self.destination(), entries, 0, len(entries), 1 << 30)
        for bad in (b"", b"\x01\x00", b"\x02"):
            with self.assertRaises(ValueError):
                list(batch._spans(bad, DELTA_BLOCK))
        self.assertFalse((self.root / "escape").exists())

    async def test_incomplete_batch_cancel_and_resume(self):
        self.source.mkdir()
        for i in range(4):
            (self.source / str(i)).write_bytes(os.urandom(DELTA_BLOCK))

        def interrupt(header):
            if header["op"] == "commit":
                raise OSError("simulated disconnect after staging")

        with self.assertRaisesRegex(NetworkError, "link write failed"):
            await self.transfer(alter=interrupt)
        self.assertEqual(len(list(self.output.glob("*.part"))), 4)
        self.assertFalse((self.output / "0").exists())
        stats = await self.transfer()
        self.assertEqual(stats["resumed_bytes"], DELTA_BLOCK * 4)
        self.assertEqual(stats["wire_bytes"], 0)
        for f in self.source.iterdir():
            self.assertEqual(f.read_bytes(), (self.output / f.name).read_bytes())
        (self.source / "4").write_bytes(os.urandom(128))
        with self.assertRaisesRegex(NetworkError, "link write failed"):
            await self.transfer(alter=interrupt)
        self.assertEqual(self.destination().cleanup(), 1)
        self.assertTrue((self.output / "0").is_file())

    async def test_metadata_splits_and_named_bounds(self):
        items = [{"relative": str(i) + "测" * 100, "kind": "file", "size": 8} for i in range(260)]
        groups = list(batch._groups(items))
        self.assertEqual(sum(len(g) for g in groups), len(items))
        for group in groups:
            self.assertLessEqual(len(group), batch.MAX_ENTRIES)
            self.assertLessEqual(
                len(json.dumps([w for _, w in group], separators=(",", ":"))),
                batch.MAX_METADATA + 1,
            )

    async def test_mixed_groups_split_by_size(self):
        self.source.mkdir()
        for i in range(11):
            (self.source / f"{i:02}").write_bytes(os.urandom(DELTA_BLOCK))
        (self.source / "z").write_bytes(os.urandom(DELTA_BLOCK + 1))
        stats = await self.transfer()
        self.assertEqual(stats["batches"], 2)
        self.assertEqual(self.frames["group"], 3)
        self.assertEqual(self.frames["signatures"], 0)
        for f in self.source.iterdir():
            self.assertEqual(f.read_bytes(), (self.output / f.name).read_bytes())
