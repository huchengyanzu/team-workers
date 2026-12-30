"""Compare complete device-to-device transfers on loopback, with identical data and STUN off."""
import argparse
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

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "native/tests"))
from local_pair import Pair  # noqa: E402
from test_direct import HELPER  # noqa: E402
from test_transfers import submit  # noqa: E402


def measure(impl, payload):
    results = {}
    with tempfile.TemporaryDirectory() as tmp, Pair(tmp, hub=impl, device=impl) as p:
        p.env.update(TW_QUIC="on", TW_QUIC_HELPER=str(HELPER))
        a, x, _ = p.start("a")
        b, y, _ = p.start("b")
        src = x / "source"
        src.write_bytes(payload)

        def copy(name, target, route="direct", overwrite=False):
            start = time.perf_counter()
            tid = submit(p, a, src, b, target, route=route, overwrite=overwrite)
            while True:
                job = p.api("/api/transfers/" + tid)
                if job["state"] == "completed":
                    break
                if job["state"] in ("failed", "canceled") or time.perf_counter() - start > 120:
                    raise RuntimeError(job)
                time.sleep(.01)
            elapsed = time.perf_counter() - start
            if not job["verified"] or src.read_bytes() != target.read_bytes():
                raise RuntimeError("unverified or mismatched file")
            if route == "direct":
                diag = job["diagnostics"]
                if (not job["route"].startswith("p2p") or job["relay_bytes"] != 0
                        or diag["transport"] != "quic" or bool(diag["reused"]) != (name != "cold")):
                    raise RuntimeError(f"unexpected transport for {name}: {diag}")
            elif job["route"] != "relay":
                raise RuntimeError("relay was not used")
            if name == "delta":
                if job["delta_bytes"] != len(payload) - 65536 or job["wire_bytes"] != 65536:
                    raise RuntimeError("unexpected delta size")
                results["delta_ms"] = round(1000 * elapsed, 4)
            else:
                results[name + "_mib_s"] = round(len(payload) / 2**20 / elapsed, 4)

        copy("cold", y / "first")
        copy("reused", y / "second")
        with src.open("r+b") as out:
            out.write(bytes([payload[0] ^ 1]))
        copy("delta", y / "second", overwrite=True)
        copy("relay", y / "relay", route="relay")
    return results


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--rounds", type=int, default=5)
    ap.add_argument("--mib", type=int, default=32)
    args = ap.parse_args()
    if not 1 <= args.rounds <= 30 or not 1 <= args.mib <= 256:
        ap.error("invalid sample size")
    if os.environ.get("TW_PROFILE") != "release" or not HELPER.is_file():
        ap.error("build root and native/quic-rust in release mode and set TW_PROFILE=release")
    payload = random.Random(900).randbytes(args.mib * 2**20)
    out = {"host": platform.system() + " " + platform.release() + " " + platform.machine(),
           "python": platform.python_version(), "params": vars(args),
           "sha256": hashlib.sha256(payload).hexdigest(), "poll_ms": 10,
           "samples": {"rust": [], "python": []}, "median": {}}
    for i in range(args.rounds):
        for impl in (("python", "rust") if i % 2 == 0 else ("rust", "python")):
            print(f"{i + 1}/{args.rounds} {impl}", file=sys.stderr, flush=True)
            out["samples"][impl].append(measure(impl, payload))
    for impl, rows in out["samples"].items():
        out["median"][impl] = {k: statistics.median(s[k] for s in rows) for k in rows[0]}
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
