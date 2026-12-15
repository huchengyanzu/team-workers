"""Exercise health probes without requiring a specific OS, live hardware or psutil."""
from collections import namedtuple
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
import json
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import device
import device_health as health
from tw_version import VERSION

Cpu = namedtuple("Cpu", "user idle iowait guest")


class HealthTests(unittest.TestCase):
    def setUp(self):
        self.api = Mock(Error=RuntimeError)
        self.api.virtual_memory.return_value = SimpleNamespace(available=40, total=100, percent=60)
        self.cpu = self.api.cpu_times
        self.net = self.api.net_io_counters
        self.cpu.return_value = Cpu(10, 10, 0, 0)
        self.net.return_value = SimpleNamespace(bytes_recv=1024, bytes_sent=0)
        self.sampler = health.Sampler()
        self.now = 0
        for item in (patch.object(health, "psutil", self.api),
                     patch.object(health.time, "monotonic", lambda: self.now),
                     patch.object(health.shutil, "disk_usage", return_value=SimpleNamespace(free=2**30, total=2**31)),
                     patch.object(health.shutil, "which", side_effect=lambda name: "/local/private/git" if name == "git" else None)):
            item.start()
            self.addCleanup(item.stop)

    def test_rates_and_cache(self):
        first, tools = self.sampler.snapshot()
        self.assertTrue(first["network_warming"] and first["cpu_warming"])
        self.assertNotIn("cpu_percent", first)
        self.assertNotIn("rx_bytes_sec", first)
        self.assertIs(tools["Git"], True)
        self.assertIs(tools["Python"], False)
        tools["Git"] = False
        self.now = 2
        self.assertTrue(self.sampler.snapshot()[1]["Git"])
        self.cpu.assert_called_once()
        self.now = 4
        self.cpu.return_value = Cpu(16, 13, 1, 3)
        self.net.return_value = SimpleNamespace(bytes_recv=1424, bytes_sent=40)
        current, _ = self.sampler.snapshot()
        self.assertEqual(current["cpu_percent"], 60)
        self.assertEqual(current["rx_bytes_sec"], 100)
        self.assertEqual(current["tx_bytes_sec"], 10)
        self.assertEqual(current["memory_percent"], 60)
        self.assertNotIn("cpu_warming", current)

    def test_counter_reset(self):
        self.sampler.snapshot()
        self.now = 5
        self.cpu.return_value = Cpu(9, 9, 0, 0)
        self.net.return_value = SimpleNamespace(bytes_recv=0, bytes_sent=0)
        current, _ = self.sampler.snapshot()
        self.assertNotIn("cpu_percent", current)
        self.assertNotIn("rx_bytes_sec", current)
        self.now = 10
        self.cpu.return_value = Cpu(9, 14, 0, 0)
        current, _ = self.sampler.snapshot()
        self.assertEqual(current["cpu_percent"], 0)
        self.assertEqual(current["rx_bytes_sec"], 0)

    def test_no_psutil_fallback(self):
        with patch.object(health, "psutil", None):
            current, tools = self.sampler.snapshot()
        self.assertFalse(current["psutil"])
        self.assertEqual(current["disk_free_bytes"], 2**30)
        self.assertNotIn("cpu_percent", current)
        self.assertTrue(tools["Git"])

    def test_partial_probe_failures(self):
        self.api.virtual_memory.side_effect = RuntimeError()
        self.net.side_effect = PermissionError()
        with patch.object(health.shutil, "disk_usage", side_effect=OSError()):
            current, _ = self.sampler.snapshot()
        self.assertNotIn("disk_total_bytes", current)
        self.assertNotIn("rx_bytes_sec", current)
        self.assertNotIn("memory_percent", current)
        self.assertTrue(current["cpu_warming"])

    def test_heartbeat_back_compat_and_scope(self):
        with patch.object(device, "sampler", self.sampler):
            payload = device.heartbeat_info({"platform": "win", "key": "example-key", "recipes": {
                "check": {"command": ["echo", "local-code"], "version": "v1"}
            }})
        self.assertEqual(payload["label"], "win")
        self.assertEqual(payload["client_version"], VERSION)
        self.assertEqual(payload["transfer_version"], 1)
        self.assertEqual(payload["disk_free_gb"], 1.0)
        self.assertEqual(payload["recipes"]["check"]["version"], "v1")
        for secret in ("local-code", "example-key", "/local/private/git"):
            self.assertNotIn(secret, json.dumps(payload, allow_nan=False))


if __name__ == "__main__":
    unittest.main()
