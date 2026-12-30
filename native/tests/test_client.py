import json
import os
import subprocess
import tempfile
import unittest

from local_pair import Pair, binary


class Controller(unittest.TestCase):
    def test_native_controller(self):
        for impl in ("rust", "python"):
            with self.subTest(impl=impl), tempfile.TemporaryDirectory() as tmp, Pair(tmp, impl, impl) as p:
                cfg = p.base / "config.local.json"
                cfg.write_text(json.dumps({"server": f"http://127.0.0.1:{p.http}", "token": p.token}))
                cfg.chmod(0o600)

                def invoke(*args, success=True):
                    result = subprocess.run(
                        [binary("client"), "--config", cfg, "--json", *args],
                        capture_output=True, text=True, cwd=tmp, env=p.env, timeout=20)
                    self.assertNotIn(p.token, result.stderr + result.stdout)
                    self.assertEqual(result.returncode == 0, success, result.stderr)
                    if success:
                        return json.loads(result.stdout)

                pair = invoke("create", "native", "test")
                did, files, _ = p.start(pair=pair)
                self.assertEqual(invoke("devices")["devices"][0]["device_id"], did)
                if impl == "rust":
                    self.assertEqual(invoke("overview")["devices_total"], 1)
                    self.assertIn("rows", invoke("logs"))
                    self.assertEqual(invoke("work", "list")["runs"], [])
                    invoke("work", "events")
                    invoke("work", "show", "../devices", success=False)
                    invoke("plan", "show", "../devices", success=False)
                    request = p.base / "work.json"
                    request.write_text(json.dumps({"key": "dry-run", "steps": [
                        {"device_id": did, "id": "health", "recipe": "health"}]}))
                    invoke("work", "preview", request)
                    self.assertEqual(invoke("work", "list")["runs"], [])
                task = invoke("exec", did, "echo", "hello 世界", "--example")
                self.assertEqual(task["result"]["stdout"].strip(), "hello 世界 --example")
                self.assertEqual(invoke("task", task["task_id"])["task_id"], task["task_id"])
                bg = invoke("start", "--timeout", "15", did, "--", "sleep", "8")["result"]
                self.assertEqual(invoke("job", did, bg["job_id"])["result"]["status"], "running")
                self.assertEqual(invoke("cancel", did, bg["job_id"])["result"]["status"], "cancelled")
                src = p.base / "input"
                dst = p.base / "output"
                payload = os.urandom(524288) + b"hello" * 120000
                src.write_bytes(payload)
                remote = str(files / "file")
                self.assertEqual(invoke("upload", did, remote, src, "--compress")["size"], len(payload))
                self.assertEqual(invoke("upload", did, remote, src)["resumed_bytes"], len(payload))
                self.assertIn("file", [e["name"] for e in invoke("file-list", did, files)["result"]["entries"]])
                self.assertEqual(invoke("download", did, remote, dst, "--compress")["size"], len(payload))
                self.assertEqual(dst.read_bytes(), payload)
                invoke("download", did, remote, dst, success=False)
                dst.write_bytes(b"old")
                invoke("download", did, remote, dst, "--overwrite")
                self.assertEqual(dst.read_bytes(), payload)
                invoke("--base", "http://127.0.0.1:1", "list", success=False)
                peer = p.create("second")
                second = peer["device_id"]
                settings = json.loads(cfg.read_text())
                settings["transfer_aliases"] = {"a": did, "b": second}
                cfg.write_text(json.dumps(settings))
                target = p.base / "second" / "files" / "copy 中文"
                args = ["transfer", f"a:{remote}", f"b:{target}", "--key", "stable", "--route", "relay"]
                tid = invoke(*args)["transfers"][0]["id"]
                self.assertEqual(invoke(*args)["transfers"][0]["id"], tid)
                self.assertEqual(invoke("transfer", "list")["transfers"][0]["id"], tid)
                self.assertEqual(invoke("transfer", "pause", tid)["state"], "paused")
                invoke("transfer", "wait", tid, "--timeout", "1", success=False)
                self.assertEqual(invoke("transfer", "status", tid)["state"], "paused")
                self.assertEqual(invoke("transfer", "resume", tid)["state"], "queued")
                p.start("second", pair=peer)
                self.assertTrue(invoke("transfer", "wait", tid, "--timeout", "15")["verified"])
                self.assertEqual(target.read_bytes(), payload)
                invoke("transfer", "status", "../users", success=False)
                invoke("transfer", "list", "--overwrite", success=False)
