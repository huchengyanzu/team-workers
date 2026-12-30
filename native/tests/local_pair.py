"""Loopback-only harness for the two Hub and device implementations."""
import contextlib
import http.client
import json
import os
import secrets
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BIN = ROOT / "target" / os.environ.get("TW_PROFILE", "debug")
PY = ROOT / "prototype/ws_remote"
PASSWORD = "OnlyForLocalTests-123"
ADMIN = "admin@example.test"


def binary(name):
    return BIN / ("team-workers-" + name + (".exe" if os.name == "nt" else ""))


def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Pair:
    def __init__(self, base, hub="rust", device="rust", token=None):
        self.base = Path(base).resolve()
        self.token = token or secrets.token_urlsafe(32)
        self.hub = hub
        self.device = device
        self.http = port()
        self.ws = port()
        while self.ws == self.http:
            self.ws = port()
        self.stack = contextlib.ExitStack()
        self.db = self.base / "hub.db"
        self.env = {k: v for k, v in os.environ.items() if not k.startswith(
            ("ADMIN_", "CONTROL_", "REMOTE_", "TW_", "RESEND_", "EXEC_"))}
        self.env.update(HOME=str(self.base), USERPROFILE=str(self.base), TW_STUN_URL="",
                        TEAM_WORKERS_NO_BROWSER="1", PYTHONUNBUFFERED="1")

    def spawn(self, name, args, **overrides):
        log = self.stack.enter_context((self.base / (name + ".log")).open("w+"))
        proc = subprocess.Popen(args, cwd=self.base, env={**self.env, **overrides},
                                stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)

        def stop():
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()

        self.stack.callback(stop)
        return proc

    def __enter__(self):
        args = ([sys.executable, PY / "server.py"] if self.hub == "python" else [binary("hub")])
        try:
            self.proc = self.spawn("hub", [*args, "--db", self.db, "--ws-port", str(self.ws),
                                          "--http-port", str(self.http)], ADMIN_EMAIL=ADMIN,
                                   ADMIN_PASSWORD=PASSWORD, CONTROL_TOKEN=self.token)
            for _ in range(200):
                if self.proc.poll() is not None:
                    break
                try:
                    self.api("/api/session")
                    return self
                except (OSError, http.client.HTTPException):
                    time.sleep(0.05)
            raise RuntimeError("Hub not ready: " + (self.base / "hub.log").read_text())
        except BaseException:
            self.stack.close()
            raise

    def __exit__(self, *args):
        self.stack.close()

    def request(self, path, data=None, method=None, token=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.http, timeout=90)
        try:
            h = {"X-Control-Token": self.token if token is None else token}
            if headers:
                h.update(headers)
            body = None
            if data is not None:
                h["Content-Type"] = "application/json"
                body = json.dumps(data, ensure_ascii=False).encode()
            conn.request(method or ("GET" if data is None else "POST"), path, body=body, headers=h)
            r = conn.getresponse()
            raw = r.read()
            return r.status, r.headers, raw
        finally:
            conn.close()

    def api(self, path, data=None, *, status=200, **kwargs):
        code, _, raw = self.request(path, data, **kwargs)
        if code != status:
            raise AssertionError(f"{path} returned {code}, expected {status}: {raw[:500]!r}")
        return json.loads(raw)

    def create(self, name, token=None):
        return self.api("/api/admin/devices", {"display_name": name, "platform": "test"}, token=token)

    def start(self, name="test", *, pair=None, implementation=None, options=None, config=None, owner=None):
        implementation = implementation or self.device
        pair = pair or self.create(name, owner)
        folder = self.base / name
        folder.mkdir(mode=0o700, exist_ok=True)
        files = folder / "files"
        files.mkdir(exist_ok=True)
        cfg = folder / "device.json"
        cfg.write_text(json.dumps({**pair, "server_url": f"ws://127.0.0.1:{self.ws}/ws",
                                   "platform": "mac", "allowlist": ["echo", "sleep", "false", "pwd"],
                                   "allowed_roots": [str(files)], **(config or {})}))
        cfg.chmod(0o600)
        cmd = [sys.executable, PY / "device.py"] if implementation == "python" else [binary("device")]
        proc = self.spawn(name, [*cmd, "--config", cfg, *(options or ["--once", "--no-web"])])
        # On a cold bundled install, the offline archives are verified and
        # extracted into the temporary home before the WebSocket connects.
        for _ in range(1500 if os.getenv("TW_TEST_BUNDLED") == "1" else 250):
            if proc.poll() is not None:
                break
            devices = self.api("/api/devices", token=owner)["devices"]
            if any(d["device_id"] == pair["device_id"] and d["status"] == "online" for d in devices):
                return pair["device_id"], files, proc
            time.sleep(0.05)
        raise RuntimeError("Device not ready: " + (self.base / (name + ".log")).read_text())

    def task(self, did, tool, arguments, **kw):
        return self.api("/api/tasks", {"device_id": did, "tool": tool, "arguments": arguments}, **kw)

    def transfer(self, did, op, **kw):
        return self.api("/api/transfer", {"device_id": did, "arguments": {"op": op, **kw}})
