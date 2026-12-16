"""Benchmark two authenticated test devices with generated, deterministic fixtures."""

import asyncio
import hashlib
import json
import os
import random
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(
    0,
    str(
        Path(os.environ.get("TW_BENCH_ROOT", Path(__file__).resolve().parents[1]))
        / "prototype/ws_remote"
    ),
)
import test_transfer_jobs


class TransferBenchmark(unittest.IsolatedAsyncioTestCase):
    asyncSetUp = test_transfer_jobs.Jobs.asyncSetUp
    submit = test_transfer_jobs.Jobs.submit
    status = test_transfer_jobs.Jobs.status

    async def measure(self, name, source, dest, **options):
        start = time.perf_counter()
        cpu = time.process_time()
        tid = self.submit(source, dest, route="direct", **options)
        while time.perf_counter() - start < max(120, int(os.getenv("TW_BENCH_BULK_MIB", "0")) * 2):
            result = self.status(tid)
            if result["state"] not in ("running", "queued"):
                break
            await asyncio.sleep(0.005)
        duration = time.perf_counter() - start
        used = time.process_time() - cpu
        self.assertEqual(result["state"], "completed", result)
        self.assertTrue(result["verified"])
        if expected_transport := os.getenv("TW_BENCH_TRANSPORT"):
            self.assertEqual(result["diagnostics"].get("transport"), expected_transport, result)
            self.assertEqual(result["relay_bytes"], 0)

        def digest(path):
            with path.open("rb") as stream:
                return hashlib.file_digest(stream, "sha256").digest()

        def hashes(p):
            root = self.root / p
            return {
                str(q.relative_to(root)): digest(q)
                for q in (root.rglob("*") if root.is_dir() else [root])
                if q.is_file()
            }

        expected = hashes(source)
        self.assertEqual(expected, hashes(dest))
        checksum = {"sha256": expected["."].hex()} if "." in expected else {}

        print(
            json.dumps(
                dict(
                    case=name,
                    **checksum,
                    seconds=round(duration, 4),
                    cpu_s=round(used, 4),
                    **{
                        key: result.get(key)
                        for key in (
                            "route",
                            "total",
                            "wire_bytes",
                            "batches",
                            "delta_bytes",
                            "window",
                            "chunk_size",
                            "diagnostics",
                        )
                    },
                )
            ),
            flush=True,
        )

    async def test_benchmark(self):
        asyncio.get_running_loop().set_debug(False)
        gen = random.Random(80)
        bulk = int(os.getenv("TW_BENCH_BULK_MIB", "0"))
        if bulk:
            self.assertGreater(bulk, 0)
            with self.source.open("wb") as stream:
                for _ in range(bulk):
                    stream.write(gen.randbytes(1024**2))
            await self.measure("bulk", "sample.bin", "copy.bin")
            return
        self.source.write_bytes(gen.randbytes(8 * 1024**2))
        await self.measure("cold", "sample.bin", "copy.bin")
        await self.measure("warm", "sample.bin", "copy-2.bin")
        with self.source.open("r+b") as f:
            f.seek(3 * 1024**2)
            f.write(gen.randbytes(4096))
        await self.measure("overwrite-4KiB", "sample.bin", "copy.bin", overwrite=True)
        tree = self.root / "tree"
        tree.mkdir()
        for k in range(128):
            (tree / f"{k:03}.bin").write_bytes(gen.randbytes(2048))
        await self.measure("128-files", "tree", "tree-out")
        await self.measure("repeat-folder", "tree", "tree-out")


if __name__ == "__main__":
    os.environ["TW_STUN_URL"] = ""
    unittest.main()
