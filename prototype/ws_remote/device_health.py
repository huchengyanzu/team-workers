"""Aggregate host health. Never send addresses, interface names, PATHs or process lists."""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import threading
import time

try:
    import psutil
except (ImportError, OSError, RuntimeError):
    psutil = None


def _cpu_sample():
    counters = psutil.cpu_times()._asdict()
    # Guest ticks are already included in Linux user/nice counters.
    total = sum(v for k, v in counters.items() if k not in ("guest", "guest_nice"))
    return total, counters["idle"] + counters.get("iowait", 0)


def _dependencies():
    """Only test availability. Never execute the candidate tools."""
    tools = {"Python": ("python3", "python"), "Git": ("git",), "Node.js": ("node",)}
    if os.name == "nt":
        tools["PowerShell"] = ("pwsh", "powershell")
    else:
        tools["Shell"] = ("sh",)
    return {key: any(shutil.which(name) for name in names) for key, names in tools.items()}


class Sampler:
    """Share deltas across event-loop and worker threads. First samples have no rate."""

    def __init__(self):
        self.lock = threading.Lock()
        self.cpu = self.net = self.last = None
        self.tool_check = None
        self.tools = {}
        self.health = {}

    def snapshot(self):
        with self.lock:
            now = time.monotonic()
            if self.last is None or now - self.last >= 3:
                self.health = self._read(now)
                self.last = now
            if self.tool_check is None or now - self.tool_check >= 60:
                try:
                    self.tools = _dependencies()
                except (ValueError, OSError):
                    self.tools = {}
                self.tool_check = now
            return dict(self.health), dict(self.tools)

    def _read(self, now):
        data = {"sampled_at": int(time.time()), "psutil": psutil is not None}
        try:
            disk = shutil.disk_usage(Path.home())
            data.update(disk_free_bytes=disk.free, disk_total_bytes=disk.total)
        except (OSError, RuntimeError):
            pass
        if psutil is None:
            return data
        errors = (OSError, RuntimeError, ValueError, NotImplementedError, psutil.Error)
        try:
            mem = psutil.virtual_memory()
            data.update(memory_available_bytes=mem.available, memory_total_bytes=mem.total,
                        memory_percent=round(mem.percent, 1))
        except errors:
            pass
        try:
            total, idle = _cpu_sample()
            if self.cpu is None:
                data["cpu_warming"] = True
            else:
                elapsed, unused = total - self.cpu[0], idle - self.cpu[1]
                if 0 <= unused <= elapsed and elapsed > 0:
                    data["cpu_percent"] = round(100 * (1 - unused / elapsed), 1)
            self.cpu = total, idle
        except errors:
            self.cpu = None
        try:
            net = psutil.net_io_counters()
            if net:
                if self.net is None:
                    data["network_warming"] = True
                else:
                    then, rx, tx = self.net
                    if now > then and net.bytes_recv >= rx and net.bytes_sent >= tx:
                        data["rx_bytes_sec"] = round((net.bytes_recv - rx) / (now - then))
                        data["tx_bytes_sec"] = round((net.bytes_sent - tx) / (now - then))
                self.net = now, net.bytes_recv, net.bytes_sent
        except errors:
            self.net = None
        return data


sampler = Sampler()
