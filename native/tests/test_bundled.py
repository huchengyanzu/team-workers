"""Release-only tests for offline tool dispatch and existing pairing permissions."""
import json
import os
import subprocess
import tempfile
import unittest

from local_pair import Pair, binary


@unittest.skipUnless(os.getenv("TW_TEST_BUNDLED") == "1", "requires a packaged device")
class BundledTools(unittest.TestCase):
    def test_offline_with_empty_path(self):
        with tempfile.TemporaryDirectory() as home:
            env = dict(os.environ, HOME=home, USERPROFILE=home, PATH="",
                       PYTHONHOME="/no-python", NODE_OPTIONS="--invalid")
            result = json.loads(subprocess.check_output(
                [binary("device"), "--runtime-check"], env=env, timeout=150))
            self.assertEqual(result["python"], result["python3"])
            self.assertEqual(result["pip"], result["pip3"])
            self.assertTrue(result["venv"].startswith("pip "))
            self.assertTrue(result["npm"] and result["node"] and result["npx"])

    def test_dispatch_and_allowlist(self):
        with tempfile.TemporaryDirectory() as home, Pair(home) as p:
            p.env["PATH"] = ""
            commands = ["python", "python3", "pip", "pip3", "node", "npm", "npx"]
            did, _, _ = p.start(config={"allowlist": commands})
            info = p.api("/api/devices")["devices"][0]["info"]
            self.assertEqual(info["cli"]["enabled"], commands)
            self.assertTrue(info["bundled"]["node"] and info["bundled"]["python"])
            for name in commands:
                r = p.task(did, "exec", {"command": [name, "--version"]})["result"]
                self.assertEqual(r["exit_code"], 0, r)
            for name, args in (("node", ["-p", "6*7"]), ("python", ["-c", "print(6*7)"])):
                r = p.task(did, "exec", {"command": [name, *args]})["result"]
                self.assertEqual(r["stdout"].strip(), "42")
            limited, _, _ = p.start("limited", config={"allowlist": ["pip", "npm"]})
            for name in ["python", "python3", "node", "npx"]:
                self.assertFalse(p.task(limited, "exec", {"command": [name, "--version"]})["result"]["ok"])
