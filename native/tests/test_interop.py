"""Black-box compatibility tests. Both pairs of executables use temporary data."""
import base64
import concurrent.futures
import hashlib
import http.client
import json
import os
import random
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path

from local_pair import Pair, ROOT, port


class Interop(unittest.TestCase):
    def test_pairs(self):
        for hub, device in (("rust", "python"), ("python", "rust"), ("rust", "rust")):
            with self.subTest(hub=hub, device=device), tempfile.TemporaryDirectory() as tmp, Pair(tmp, hub, device) as p:
                did, root, _ = p.start()
                run = p.task(did, "exec", {"command": ["echo", "$HOME; 中文"]})
                self.assertEqual(run["result"]["stdout"].strip(), "$HOME; 中文")
                denied = p.task(did, "exec", {"command": ["/unapproved/echo", "x"]})
                self.assertFalse(denied["result"]["ok"])
                job = p.task(did, "start_job", {"command": ["sleep", "4"]})["result"]
                self.assertEqual(job["status"], "running")
                self.assertEqual(p.task(did, "cancel_job", {"job_id": job["job_id"]})["result"]["status"], "cancelled")
                self.assertFalse(p.task(did, "file_list", {"path": str(root.parent)})["result"]["ok"])
                data = random.Random(900).randbytes(1048576 + 73)
                target = root / "分块.bin"
                meta = {"size": len(data), "sha256": hashlib.sha256(data).hexdigest(), "path": str(target)}
                self.assertEqual(p.transfer(did, "begin", **meta)["offset"], 0)
                for pos in range(0, len(data), 524288):
                    block = data[pos:pos + 524288]
                    fields = dict(content_b64=base64.b64encode(block).decode(), offset=pos,
                                  chunk_sha256=hashlib.sha256(block).hexdigest(), **meta)
                    for _ in range(2):
                        self.assertEqual(p.transfer(did, "append", **fields)["offset"], pos + len(block))
                    state = p.transfer(did, "begin", **meta)
                    self.assertEqual(state["prefix"], hashlib.sha256(data[:state["offset"]]).hexdigest())
                self.assertFalse(target.exists())
                self.assertTrue(p.transfer(did, "commit", **meta)["complete"])
                self.assertEqual(target.read_bytes(), data)
                stat = p.transfer(did, "stat", path=str(target))
                got = bytearray()
                while len(got) < len(data):
                    block = p.transfer(did, "read", path=str(target), version=stat["version"], offset=len(got))
                    got.extend(base64.b64decode(block["content_b64"], validate=True))
                self.assertEqual(got, data)
                with closing(sqlite3.connect(p.db)) as db:
                    self.assertEqual(db.execute("SELECT count(*) FROM tasks WHERE tool='transfer'").fetchone()[0], 0)

    def test_same_db_in_both_directions(self):
        with tempfile.TemporaryDirectory() as tmp:
            with Pair(tmp, hub="python") as old:
                device = old.create("saved")
            with Pair(tmp, token=old.token) as rust:
                did, _, _ = rust.start(pair=device)
                job = rust.task(did, "exec", {"command": ["echo", "saved"]})
                rust.api(f"/api/admin/devices/{did}/rename", {"display_name": "renamed"})
            with Pair(tmp, hub="python", token=old.token) as back:
                self.assertEqual(back.api("/api/devices")["devices"][0]["display_name"], "renamed")
                self.assertEqual(back.api("/api/tasks/" + job["task_id"])["result"]["stdout"].strip(), "saved")

    def test_real_controller(self):
        with tempfile.TemporaryDirectory() as tmp, Pair(tmp) as p:
            did, root, _ = p.start()
            # Never read a developer's real config.local.json, even if present.
            scripts = Path(tmp) / "cli"
            shutil.copytree(ROOT / "skill/device-remote/scripts", scripts,
                            ignore=shutil.ignore_patterns("config.local.json", "__pycache__"))
            shutil.copyfile(ROOT / "prototype/ws_remote/transfer.py", scripts / "folder_transport.py")
            args = [sys.executable, scripts / "remote.py", "--json"]
            env = dict(p.env, REMOTE_SERVER=f"http://127.0.0.1:{p.http}", REMOTE_TOKEN=p.token,
                       NO_PROXY="127.0.0.1", no_proxy="127.0.0.1")

            def cli(*extra):
                r = subprocess.run([*args, *extra], cwd=tmp, env=env, timeout=30, capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                return json.loads(r.stdout)

            self.assertIn(did, str(cli("list")))
            self.assertIn("cli-check", str(cli("exec", did, "--", "echo", "cli-check")))
            source, dest = Path(tmp) / "src", Path(tmp) / "dst"
            source.write_bytes(random.Random(25).randbytes(2**20 + 309))
            cli("upload", did, root / "payload", source)
            cli("download", did, root / "payload", dest)
            self.assertEqual(dest.read_bytes(), source.read_bytes())

    @unittest.skipUnless(sys.platform.startswith(("darwin", "linux")), "requires local socket owner check")
    def test_local_config(self):
        with tempfile.TemporaryDirectory() as tmp, Pair(tmp) as p:
            peer = p.create("web")
            local = port()
            did, _, proc = p.start(pair=peer, options=["--web-port", str(local), "--no-browser"])

            def req(op, data=None, status=200, **extra):
                conn = http.client.HTTPConnection("127.0.0.1", local, timeout=10)
                try:
                    headers = {"X-Local-Config": "1", **extra}
                    conn.request("POST" if data else "GET", "/api/local/" + op,
                                 body=json.dumps(data) if data else None, headers=headers)
                    r = conn.getresponse()
                    body = r.read()
                    self.assertEqual(r.status, status, body)
                    self.assertNotIn(peer["key"].encode(), body)
                    return json.loads(body)
                finally:
                    conn.close()

            self.assertTrue(req("config")["configured"])
            if sys.platform == "darwin":
                # A temporary device must never change the installed login item.
                self.assertFalse(req("autostart")["supported"])
                req("autostart", {"enabled": True}, 403, Origin="http://evil.invalid")
                for invalid in ({"enabled": 1}, {"target": "assistant", "enabled": True},
                                {"enabled": False, "program": "/tmp/other"}, {"target": "device"}):
                    req("autostart", invalid, 400)
                req("autostart", {"target": "device", "enabled": True}, 409)
                self.assertFalse((Path(tmp) / "Library" / "LaunchAgents").exists())
            req("config", {"key": "do-not-save"}, 403, Origin="http://evil.invalid")
            req("config", status=403, Host="spoof.test")
            new_key = p.api("/api/admin/devices/" + did + "/key", {})["key"]
            self.assertTrue(req("config", {"key": new_key})["config"]["configured"])
            for _ in range(80):
                if p.api("/api/devices")["devices"][0]["status"] == "online":
                    break
                time.sleep(0.05)
            self.assertEqual(req("status")["state"], "online")
            changed = req("config", {"server_url": "ws://127.0.0.1:1", "key": new_key})
            self.assertFalse(changed["config"]["configured"])
            req("exit", {"stop": True})
            self.assertEqual(proc.wait(timeout=5), 0)

    def test_concurrency(self):
        with tempfile.TemporaryDirectory() as tmp, Pair(tmp) as p:
            did, root, _ = p.start()
            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                calls = [pool.submit(p.task, did, "exec", {"command": ["sleep", "1.5"]}) for _ in range(4)]
                time.sleep(0.25)
                result = p.task(did, "exec", {"command": ["echo", "busy"]})["result"]
                self.assertEqual(result["error_code"], "concurrency_limit")
                self.assertTrue(p.task(did, "file_list", {"path": str(root)})["result"]["ok"])
                self.assertTrue(all(f.result()["result"]["ok"] for f in calls))

    def test_device_survives_hub_replacement(self):
        with tempfile.TemporaryDirectory() as tmp, Pair(tmp, hub="python") as old:
            did, _, proc = old.start("connected", options=["--no-web"])
            started = old.task(did, "start_job", {"command": ["sleep", "45"], "timeout": 60})
            job_id = started["result"]["job_id"]
            old.proc.terminate()
            old.proc.wait(timeout=5)
            for hub in ("rust", "python"):
                next_pair = Pair(tmp, hub=hub, token=old.token)
                next_pair.http, next_pair.ws = old.http, old.ws
                with next_pair as p:
                    for _ in range(160):
                        self.assertIsNone(proc.poll())
                        if p.api("/api/devices")["devices"][0]["status"] == "online":
                            break
                        time.sleep(.05)
                    else:
                        self.fail("running device did not reconnect")
                    state = p.task(did, "query_job", {"job_id": job_id})["result"]
                    self.assertEqual(state["status"], "running")
                    run = p.task(did, "exec", {"command": ["echo", "online"]})
                    self.assertEqual(run["result"]["stdout"].strip(), "online")
                    if hub == "python":
                        stopped = p.task(did, "cancel_job", {"job_id": job_id})["result"]
                        self.assertEqual(stopped["status"], "cancelled")

    def test_late_result_and_heartbeat(self):
        with tempfile.TemporaryDirectory() as tmp, Pair(tmp) as p:
            did, _, _ = p.start()
            seen = p.api("/api/devices")["devices"][0]["last_seen"]
            call = p.task(did, "exec", {"command": ["sleep", "21"], "timeout": 28})
            self.assertEqual(call["state"], "timeout")
            for _ in range(60):
                result = p.api("/api/tasks/" + call["task_id"])
                if result["state"] == "done":
                    break
                time.sleep(0.2)
            self.assertEqual(result["result"]["exit_code"], 0)
            device = p.api("/api/devices")["devices"][0]
            self.assertEqual(device["status"], "online")
            self.assertGreater(device["last_seen"], seen)


if __name__ == "__main__":
    unittest.main()
