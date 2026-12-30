"""Enforced device policies. All test commands are literal echo arguments."""
import base64
import json
import tempfile
import unittest

from local_pair import Pair
from test_transfers import wait, submit


class Policy(unittest.TestCase):
    def test_one_time_confirmation_and_audit(self):
        with tempfile.TemporaryDirectory() as tmp, Pair(tmp) as p:
            log = p.base / "audit.jsonl"
            did, files, _ = p.start(config={"policy_mode": "enforce", "audit_path": str(log)})
            command = ["echo", "reboot"]
            denied = p.task(did, "exec", {"command": command})["result"]
            self.assertEqual(denied["error_code"], "confirm_required")
            token = denied["confirm_token"]
            accepted = p.task(did, "exec", {"command": command, "confirm_token": token})["result"]
            self.assertTrue(accepted["ok"])
            self.assertEqual(accepted["stdout"].strip(), "reboot")
            self.assertFalse(p.task(did, "exec", {"command": command, "confirm_token": token})["result"]["ok"])
            payload = {"path": "x", "content_b64": base64.b64encode(b"hello").decode()}
            self.assertEqual(p.task(did, "file_write", payload)["result"]["error_code"], "ack_required")
            self.assertFalse((files / "x").exists())
            self.assertTrue(p.task(did, "file_write", {**payload, "ack_risk": True})["result"]["ok"])
            wait(p, submit(p, did, files / "x", did, files / "y"), ["failed"])
            self.assertFalse((files / "y").exists())
            wait(p, submit(p, did, files / "x", did, files / "y", ack_risk=True))
            self.assertEqual((files / "y").read_bytes(), b"hello")
            raw = log.read_text()
            self.assertNotIn(token, raw)
            self.assertNotIn("reboot", raw)
            self.assertNotIn(payload["content_b64"], raw)
            self.assertTrue(any(json.loads(line)["confirm_used"] for line in raw.splitlines()))

    def test_mapping_and_audit_mode(self):
        with tempfile.TemporaryDirectory() as tmp, Pair(tmp) as p:
            host = p.base / "host"
            project = host / "data"
            project.mkdir(parents=True)
            (project / "hello").write_text("mapped")
            (host / "outside").write_text("outside")
            did, _, _ = p.start(config={"policy_mode": "audit_only", "audit_path": str(p.base / "audit"),
                                        "host_root": str(host), "allowed_roots": ["/data"]})
            for path in ("/data/hello", "data/hello", str(project / "hello")):
                out = p.task(did, "file_read", {"path": path})["result"]
                self.assertEqual(base64.b64decode(out["content"]), b"mapped")
            for path in ("/outside", "data/../outside"):
                self.assertFalse(p.task(did, "file_read", {"path": path})["result"]["ok"])
            result = p.task(did, "exec", {"command": ["echo", "reboot"]})["result"]
            self.assertTrue(result["ok"])
            self.assertEqual(result["risk"], "red")
