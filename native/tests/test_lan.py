"""Use independent processes, disposable keys, and the real local owner API."""
import contextlib
import http.client
import json
import os
import re
import sqlite3
import subprocess
import tempfile
import time
import unittest

from local_pair import Pair, binary, port


class Lan(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.p = self.enterContext(Pair(self.tmp))
        self.web = port()
        self.options = ["--web-port", str(self.web), "--no-browser"]
        self.cli = [binary("client"), "--json"]
        self.env = self.p.env.copy()

    def local(self, body=None, status=200, path="lan", csrf=True):
        c = http.client.HTTPConnection("127.0.0.1", self.web, timeout=8)
        try:
            c.request("POST" if body else "GET", "/api/local/" + path,
                      json.dumps(body) if body else None, {"X-Local-Config": "1"} if csrf else {})
            r = c.getresponse()
            data = json.loads(r.read())
            self.assertEqual(r.status, status, data.get("error"))
            return data
        finally:
            c.close()

    def ready(self, mode, *, cold_start=False):
        # The bundled device verifies and unpacks both runtimes before starting HTTP.
        bundled = cold_start and os.environ.get("TW_TEST_BUNDLED") == "1"
        deadline = time.monotonic() + (75 if bundled else 10)
        while time.monotonic() < deadline:
            try:
                v = self.local()
                if v["mode"] == mode and v["ready"] == (mode != "hub"):
                    return v
            except (ConnectionError, http.client.HTTPException):
                pass
            time.sleep(.07)
        self.fail("Local listener failed to reach " + mode)

    def invoke(self, *args, ok=True):
        r = subprocess.run([*self.cli, *args], env=self.env, cwd=self.tmp,
                           capture_output=True, text=True, timeout=18)
        self.assertEqual(r.returncode == 0, ok, r.stderr)
        return json.loads(r.stdout) if ok else r.stderr

    def pair(self, did, *, files=True, commands=True, multicast=False):
        info = self.local({"action": "pair"})
        cmd = [*self.cli, "lan", "pair", did, "--name", "test"]
        if not multicast:
            cmd += ["--invite", info["loopback"]]
        with subprocess.Popen(cmd, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              cwd=self.tmp, env=self.env) as client:
            try:
                line = client.stderr.readline()
                code = re.search(r"配对码 ([0-9]{8})", line)
                self.assertTrue(code, line)
                info = self.local()
                self.assertNotIn("code", info["pending"])
                fp = info["pending"]["fingerprint"]
                self.assertIn(fp, line)
                grant = dict(action="approve", fingerprint=fp, code="wrong", files=files, commands=commands)
                self.local(grant, status=400)
                self.local({**grant, "code": code[1], "commands": False, "files": False}, status=400)
                self.local({**grant, "code": code[1]})
                out, err = client.communicate(timeout=10)
                self.assertEqual(client.returncode, 0, err)
                self.assertEqual(json.loads(out)["route"], "lan")
                return fp
            finally:
                if client.poll() is None:
                    client.kill()

    def test_offline_only(self):
        cfg = self.p.base / "device.json"
        self.p.spawn("device", [binary("device"), "--config", cfg, *self.options])
        self.ready("hub", cold_start=True)
        self.local({"action": "mode", "mode": "auto"}, status=400)
        self.local({"action": "mode", "mode": "lan"}, status=403, csrf=False)
        self.local({"action": "mode", "mode": "lan"})
        data = self.ready("lan")
        self.assertFalse(data["files_available"])
        self.assertEqual(self.local(path="config")["allowlist"], [])
        self.p.proc.terminate()
        self.p.proc.wait(timeout=8)
        did = data["device_id"]
        fp = self.pair(did, files=False)
        self.assertFalse(self.invoke("exec", did, "echo", "deny")["result"]["ok"])
        self.local({"allowlist": ["echo"]}, path="config")
        self.ready("lan")
        self.assertEqual(self.invoke("exec", did, "echo", "ok")["result"]["stdout"].strip(), "ok")
        self.assertIn("未授权", self.invoke("file-list", did, ".", ok=False))
        self.assertEqual(self.invoke("list")["devices"][0]["device_id"], did)
        self.local({"action": "revoke", "fingerprint": fp})
        self.invoke("--mode", "lan", "exec", did, "echo", "denied", ok=False)
        self.invoke("lan", "forget", did)
        self.assertEqual(self.invoke("lan", "peers")["devices"], [])

    def test_revoke_during_command_never_resubmits(self):
        p = self.p
        did, files, _ = p.start(options=self.options, config={"lan_mode": "auto"})
        self.env.update(REMOTE_SERVER=f"http://127.0.0.1:{p.http}", REMOTE_TOKEN=p.token)
        self.ready("auto")
        fp = self.pair(did, files=False)
        self.assertIn("未授权", self.invoke("file-list", did, files, ok=False))
        bg = self.invoke("start", did, "sleep", "30")["result"]
        audit = files.parent / "device.json.lan-audit.jsonl"
        with subprocess.Popen([*self.cli, "exec", did, "sleep", "15"], cwd=self.tmp,
                              env=self.env, stderr=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as proc:
            try:
                for _ in range(80):
                    if any(v["action"] == "exec" and v["status"] == "accepted"
                           for v in map(json.loads, audit.read_text().splitlines())):
                        break
                    time.sleep(.05)
                else:
                    self.fail("No accepted command in audit")
                self.local({"action": "revoke", "fingerprint": fp})
                _, err = proc.communicate(timeout=6)
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("未转发", err)
            finally:
                if proc.poll() is None:
                    proc.kill()
        self.invoke("exec", did, "echo", "revoked", ok=False)
        with contextlib.closing(sqlite3.connect(p.db)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM tasks").fetchone()[0], 0)
        if os.name == "posix":
            with self.assertRaises(ProcessLookupError):
                os.kill(bg["pid"], 0)
        # Re-opening the listener must reload the revoked trust store.
        self.local({"action": "mode", "mode": "hub"})
        self.ready("hub")
        self.local({"action": "mode", "mode": "auto"})
        self.assertEqual(self.ready("auto")["peers"], [])

    def test_switch(self):
        p = self.p
        did, files, device = p.start(options=self.options, config={"lan_mode": "auto"})
        self.ready("auto")
        self.env.update(REMOTE_SERVER=f"http://127.0.0.1:{p.http}", REMOTE_TOKEN=p.token)
        self.invoke("--mode", "lan", "exec", did, "echo", "no", ok=False)
        self.invoke("--mode", "lan", "overview", ok=False)
        fp = self.pair(did)
        self.assertEqual(self.invoke("exec", did, "echo", "local")["route"], "lan")
        self.assertFalse(self.invoke("exec", did, "not_allowed")["result"]["ok"])
        self.assertFalse(self.invoke("file-list", did, p.base)["result"]["ok"])
        self.assertEqual(self.invoke("--mode", "hub", "exec", did, "echo", "remote")
                         ["result"]["stdout"].strip(), "remote")
        self.local({"action": "mode", "mode": "hub"})
        self.ready("hub")
        fallback = self.invoke("exec", did, "echo", "fallback")
        self.assertEqual(fallback["route"], "hub")
        self.assertEqual(fallback["result"]["stdout"].strip(), "fallback")
        self.local({"action": "mode", "mode": "auto"})
        self.ready("auto")
        self.assertEqual(self.invoke("exec", did, "echo", "local")["route"], "lan")
        p.proc.terminate()
        p.proc.wait(timeout=8)
        self.assertIsNone(device.poll())
        self.assertEqual(self.invoke("list")["devices"][0]["route"], "lan")
        bg = self.invoke("start", did, "sleep", "10")["result"]["job_id"]
        self.assertEqual(self.invoke("job", did, bg)["result"]["status"], "running")
        self.assertEqual(self.invoke("cancel", did, bg)["result"]["status"], "cancelled")
        src, dst, remote = p.base / "input", p.base / "output", files / "remote"
        src.write_bytes(os.urandom(700000))
        self.invoke("upload", did, remote, src)
        self.invoke("download", did, remote, dst)
        self.assertEqual(src.read_bytes(), dst.read_bytes())
        self.local({"action": "revoke", "fingerprint": fp})
        self.assertEqual(self.local()["peers"], [])
        audit = (files.parent / "device.json.lan-audit.jsonl").read_text()
        self.assertNotIn("not_allowed", audit)
        events = [json.loads(line) for line in audit.splitlines()]
        accepted = [e["task_id"] for e in events if e["status"] == "accepted"]
        self.assertEqual(len(set(accepted)), len(accepted))
        self.assertEqual(events[-1]["action"], "revoke")

    @unittest.skipUnless(os.environ.get("TW_TEST_MDNS"), "requires IPv4 LAN multicast")
    def test_mdns(self):
        did, _, _ = self.p.start(options=self.options, config={"lan_mode": "auto"})
        self.assertTrue(self.ready("auto")["mdns"])
        self.assertIn(did, [d["device_id"] for d in self.invoke("lan", "discover")["devices"]])
        self.pair(did, multicast=True)
        self.assertEqual(self.invoke("exec", did, "echo", "ok")["route"], "lan")
