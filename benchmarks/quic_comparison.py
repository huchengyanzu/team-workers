"""Run three single-stream QUIC file implementations in rotation on macOS."""

import argparse
import hashlib
import json
import os
import platform
import random
import re
import statistics
import subprocess
import sys
import tempfile
from pathlib import Path

from transport import CHUNK, HERE, MIB, build_swift, prepare_fixture


def build(directory):
    go = directory / "go-trial"
    subprocess.run(
        ["go", "build", "-mod=readonly", "-trimpath", "-ldflags=-s -w", "-o", go, "."],
        cwd=HERE / "quic-go",
        env=dict(os.environ, CGO_ENABLED="0"),
        check=True,
        timeout=300,
    )
    target = Path(os.environ.get("CARGO_TARGET_DIR", directory / "target")).resolve()
    subprocess.run(
        ["cargo", "build", "--locked", "--release", "--target-dir", target],
        cwd=HERE / "quic-rust",
        check=True,
        timeout=300,
    )
    return {"apple": build_swift(directory), "go": go, "rust": target / "release/tw-quinn-trial"}


def cpu_seconds():
    import resource

    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return usage.ru_utime + usage.ru_stime


def windows_trial(args, work):
    import ctypes as ct
    from ctypes import wintypes as wt

    class Counters(ct.Structure):
        _fields_ = [
            ("size", wt.DWORD),
            ("faults", wt.DWORD),
            ("peak", ct.c_size_t),
            ("other", ct.c_size_t * 7),
        ]

    with subprocess.Popen(
        args, cwd=work, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    ) as proc:
        try:
            out, err = proc.communicate(timeout=65)
        except subprocess.TimeoutExpired:
            proc.kill()
            raise
        if proc.returncode:
            raise RuntimeError(err)
        # Query the exact child after exit, while its process handle is open.
        handle = wt.HANDLE(int(proc._handle))
        times = [ct.c_ulonglong() for _ in range(4)]
        if not ct.windll.kernel32.GetProcessTimes(handle, *map(ct.byref, times)):
            raise ct.WinError()
        counters = Counters()
        counters.size = ct.sizeof(counters)
        if not ct.windll.psapi.GetProcessMemoryInfo(handle, ct.byref(counters), counters.size):
            raise ct.WinError()
        return json.loads(out), (times[2].value + times[3].value) / 1e7, counters.peak


def trial(binary, name, sample, identity, digest):
    args = [binary, sample, str(CHUNK)]
    if name == "apple":
        args = [binary, "quic-file", sample, identity, str(CHUNK)]
    with tempfile.TemporaryDirectory(dir=sample.parent) as work:
        if sys.platform == "win32":
            row, cpu, peak_bytes = windows_trial(args, work)
        else:
            before = cpu_seconds()
            run = subprocess.run(
                ["/usr/bin/time", "-l", *args],
                cwd=work,
                capture_output=True,
                check=False,
                text=True,
                timeout=65,
                env=dict(os.environ, LC_ALL="C"),
            )
            cpu = cpu_seconds() - before
            if run.returncode:
                raise RuntimeError(f"{name} failed: {run.stderr}")
            peak = re.search(r"(\d+)\s+maximum resident set size", run.stderr)
            if not peak:
                raise RuntimeError("macOS time did not report peak RSS")
            row = json.loads(run.stdout)
            peak_bytes = int(peak[1])
        dst = Path(work) / "received"
        if not (row["bytes"] == sample.stat().st_size == dst.stat().st_size):
            raise ValueError(f"{name} byte count mismatch")
        with dst.open("rb") as f:
            if not (row["sha256"] == digest == hashlib.file_digest(f, "sha256").hexdigest()):
                raise ValueError(f"{name} digest mismatch")
        # All candidates use whole-process CPU including startup, TLS and digest.
        # Do not compare the Swift transfer-only timer to process-wide counters.
        ms = {field: row[field] for field in ("handshake_ms", "transfer_ms", "sha256_ms")}
        return dict(
            **ms,
            verified_ms=sum(ms.values()),
            mib_s=row["bytes"] / MIB * 1000 / ms["transfer_ms"],
            cpu_ms=cpu * 1000,
            peak_rss_mib=peak_bytes / MIB,
        )


def benchmark(mib, rounds, binaries=None):
    with tempfile.TemporaryDirectory(prefix="tw-quic-") as tmp:
        directory = Path(tmp)
        bins = binaries or build(directory)
        fixture = random.Random(80).randbytes(mib * MIB)
        digest = hashlib.sha256(fixture).hexdigest()
        sample, identity = prepare_fixture(directory, fixture, export_der=True)
        del fixture
        results = {
            name: {"binary_bytes": path.stat().st_size, "samples": []}
            for name, path in bins.items()
        }
        for name, binary in bins.items():
            trial(binary, name, sample, identity, digest)
        names = list(bins)
        for i in range(rounds):
            start = i % len(names)
            for name in names[start:] + names[:start]:
                row = trial(bins[name], name, sample, identity, digest)
                results[name]["samples"].append({k: round(v, 4) for k, v in row.items()})
            print(f"{mib} MiB: {i + 1}/{rounds} verified", file=sys.stderr)
        for group in results.values():
            rows = group["samples"]
            group["median"] = {k: statistics.median(r[k] for r in rows) for k in rows[0]}
        return {
            "platform": platform.platform(),
            "seed": 80,
            "bytes": mib * MIB,
            "sha256": digest,
            "chunk_bytes": CHUNK,
            "rounds": rounds,
            "results": results,
            "versions": {}
            if binaries
            else {
                cmd: subprocess.check_output([cmd, flag], text=True).splitlines()[0]
                for cmd, flag in (("swiftc", "--version"), ("go", "version"), ("rustc", "-V"))
            },
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mib", type=int, default=135)
    parser.add_argument("--rounds", type=int, default=9)
    parser.add_argument("--go-bin", type=Path)
    parser.add_argument("--rust-bin", type=Path)
    args = parser.parse_args()
    binaries = None
    if sys.platform == "win32":
        if not args.go_bin or not args.rust_bin:
            parser.error("Windows comparison requires --go-bin and --rust-bin")
        binaries = {
            "go": args.go_bin.resolve(strict=True),
            "rust": args.rust_bin.resolve(strict=True),
        }
    elif sys.platform != "darwin" or int(platform.mac_ver()[0].split(".")[0]) < 15:
        parser.error("The Apple Network.framework comparison requires macOS 15+")
    elif args.go_bin or args.rust_bin:
        parser.error("Prebuilt comparison binaries are used on Windows only")
    if not 1 <= args.mib <= 256 or not 1 <= args.rounds <= 50:
        parser.error("Use 1–256 MiB and 1–50 rounds")
    print(json.dumps(benchmark(args.mib, args.rounds, binaries), indent=2))
