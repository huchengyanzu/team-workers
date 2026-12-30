"""Loopback comparison of the public HTTP + socket path. No real users/devices."""
import argparse
import base64
import concurrent.futures
import hashlib
import json
import os
import platform
import random
import statistics
import sys
import tempfile
import time
from pathlib import Path

import psutil

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "native/tests"))
from local_pair import Pair  # noqa: E402


def sample(impl, calls, payload, digest):
    with tempfile.TemporaryDirectory() as tmp, Pair(tmp, hub=impl, device=impl) as p:
        did, root, dev = p.start()
        (root / "test").write_text("hello")
        processes = [psutil.Process(proc.pid) for proc in [p.proc, dev]]

        def listing(_=None):
            assert p.api("/api/devices")["devices"][0]["status"] == "online"

        def files():
            assert p.task(did, "file_list", {"path": str(root)})["result"]["ok"]

        def command():
            out = p.task(did, "exec", {"command": ["echo", "team-workers"]})
            assert out["result"]["stdout"].strip() == "team-workers"

        def cpu():
            return sum(sum(proc.cpu_times()[:2]) for proc in processes)

        def elapsed(fn, count):
            start = time.perf_counter()
            for _ in range(count):
                fn()
            return (time.perf_counter() - start) * 1000 / count

        for _ in range(3):
            listing()
            files()
            command()
        start_cpu = cpu()
        results = {"list_ms": elapsed(listing, calls), "file_list_ms": elapsed(files, calls),
                   "exec_ms": elapsed(command, calls)}
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
            list(executor.map(listing, range(8)))
            before = time.perf_counter()
            list(executor.map(listing, range(calls * 2)))
            results["list_rps_8"] = calls * 2 / (time.perf_counter() - before)
        results["control_cpu_ms"] = (cpu() - start_cpu) * 1000
        metadata = {"path": str(root / "payload"), "size": len(payload), "sha256": digest}
        start_cpu = cpu()
        start = time.perf_counter()
        assert p.transfer(did, "begin", **metadata)["offset"] == 0
        for offset in range(0, len(payload), 524288):
            chunk = payload[offset:offset + 524288]
            r = p.transfer(did, "append", offset=offset, **metadata,
                           content_b64=base64.b64encode(chunk).decode(),
                           chunk_sha256=hashlib.sha256(chunk).hexdigest())
            assert r["offset"] == offset + len(chunk)
        assert p.transfer(did, "commit", **metadata)["complete"]
        results["upload_mib_s"] = len(payload) / 2**20 / (time.perf_counter() - start)
        start = time.perf_counter()
        stat = p.transfer(did, "stat", path=metadata["path"])
        h = hashlib.sha256()
        for offset in range(0, len(payload), 524288):
            r = p.transfer(did, "read", offset=offset, path=metadata["path"], version=stat["version"])
            chunk = base64.b64decode(r["content_b64"], validate=True)
            assert r["offset"] == offset and r["sha256"] == hashlib.sha256(chunk).hexdigest()
            h.update(chunk)
        results["download_mib_s"] = len(payload) / 2**20 / (time.perf_counter() - start)
        assert h.hexdigest() == stat["sha256"] == digest
        results["file_cpu_ms"] = (cpu() - start_cpu) * 1000
        for name, proc in zip(("hub", "device"), processes):
            results[name + "_rss_mib"] = proc.memory_info().rss / 2**20
        return {k: round(v, 4) for k, v in results.items()}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--calls", type=int, default=80)
    ap.add_argument("--mib", type=int, default=8)
    args = ap.parse_args()
    if not (1 <= args.rounds <= 30 and 5 <= args.calls <= 1000 and 1 <= args.mib <= 256):
        ap.error("invalid sample size")
    if os.environ.get("TW_PROFILE") != "release":
        ap.error("build with cargo build --release --locked and run with TW_PROFILE=release")
    payload = random.Random(900).randbytes(args.mib * 2**20)
    digest = hashlib.sha256(payload).hexdigest()
    out = {"host": platform.system() + " " + platform.release() + " " + platform.machine(),
           "python": platform.python_version(), "params": vars(args), "sha256": digest,
           "samples": {"rust": [], "python": []}, "median": {}}
    for i in range(args.rounds):
        for impl in (("python", "rust") if i % 2 == 0 else ("rust", "python")):
            print(f"{i + 1}/{args.rounds} {impl}", file=sys.stderr, flush=True)
            out["samples"][impl].append(sample(impl, args.calls, payload, digest))
    for impl, rows in out["samples"].items():
        out["median"][impl] = {k: statistics.median(s[k] for s in rows) for k in rows[0]}
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
