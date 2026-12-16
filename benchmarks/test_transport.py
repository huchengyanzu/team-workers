"""Run from repository root with python -m unittest discover -s benchmarks."""

import hashlib
import json
import random
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

import transport


class TransportBenchmarkTests(unittest.TestCase):
    def test_results_require_correct_size_and_sha(self):
        digest = hashlib.sha256(bytes(125000)).hexdigest()
        row = {
            "bytes": 125000,
            "sha256": digest,
            "transfer_ms": 100,
            "cpu_ms": 130,
            "handshake_ms": 2,
            "sha256_ms": 3,
        }
        sample = transport.measure(row, 125000, digest)
        self.assertEqual(sample["verified_ms"], 105)
        self.assertEqual(sample["mbps"], 10)
        self.assertEqual(sample["cpu_pct"], 130)
        for size, expected in [(125001, digest), (125000, "broken")]:
            with self.assertRaises(ValueError):
                transport.measure(row, size, expected)

    def test_loopback(self):
        modes = ["webrtc", "webrtc-1", "webrtc-2", "webrtc-4"]
        if sys.platform == "darwin" and shutil.which("swiftc"):
            import platform

            if int(platform.mac_ver()[0].split(".")[0]) >= 15:
                modes.extend(transport.NATIVE)
        data = subprocess.check_output(
            [
                sys.executable,
                str(Path(transport.__file__)),
                "--seed",
                "80",
                "--rounds",
                "1",
                "--mib",
                "1",
                "--protocols",
                *modes,
            ],
            timeout=180,
        )
        result = json.loads(data)
        self.assertEqual(list(result["results"]), modes)
        self.assertEqual(result["seed"], 80)
        self.assertEqual(
            result["sha256"], hashlib.sha256(random.Random(80).randbytes(1 << 20)).hexdigest()
        )
        for entry in result["results"].values():
            self.assertEqual(len(entry["samples"]), 1)
            self.assertEqual(entry["samples"][0]["sha256"], result["sha256"])
            self.assertGreater(entry["median"]["mbps"], 0)
