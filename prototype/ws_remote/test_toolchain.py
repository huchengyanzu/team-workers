"""Tiny offline fixtures exercise the same installation as release builds."""

import hashlib
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import device
import toolchain


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.source = Path(temp.name).resolve()
        self.cache = self.source / "runtime cache"
        self.manifest = {"versions": {"python": "x", "node": "y"}, "files": {}}
        py = "python.exe" if os.name == "nt" else "bin/python3"
        node = "node.exe" if os.name == "nt" else "bin/node"
        npm = "node_modules/npm/bin" if os.name == "nt" else "lib/node_modules/npm/bin"
        self.archive("python", [py])
        self.archive("node-v1", [node, npm + "/npm-cli.js", npm + "/npx-cli.js"])

    def archive(self, name, files):
        path = self.source / (name + ".tar.gz")
        with tarfile.open(path, "w:gz") as tar:
            for file in files:
                info = tarfile.TarInfo(name + "/" + file)
                info.size = 1
                tar.addfile(info, io.BytesIO(b"a"))
        self.manifest["files"][path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
        (self.source / "manifest.json").write_text(json.dumps(self.manifest))

    def test_cache_and_child_only_environment(self):
        tools = toolchain.install(self.source, self.cache)
        with patch.object(toolchain, "unpack", side_effect=AssertionError("warm cache was unpacked")):
            again = toolchain.install(self.source, self.cache)
        self.assertEqual(again.commands, tools.commands)
        env = {"PATH": "project", "PYTHONHOME": "other"}
        child = tools.environment(env)
        self.assertEqual(env, {"PATH": "project", "PYTHONHOME": "other"})
        self.assertNotIn("PYTHONHOME", child)
        self.assertEqual(child["PATH"].split(os.pathsep), [*tools.paths, "project"])

    def test_invalid_hash_cleans_stage_and_retries(self):
        archive = self.source / "node-v1.tar.gz"
        original = archive.read_bytes()
        archive.write_bytes(b"corrupt")
        with self.assertRaisesRegex(ValueError, "Invalid embedded archive"):
            toolchain.install(self.source, self.cache)
        self.assertFalse(list(self.cache.iterdir()))
        archive.write_bytes(original)
        toolchain.install(self.source, self.cache)

    def test_no_alias_leak_or_shell_parsing(self):
        tools = toolchain.install(self.source, self.cache)
        ex = device.Executor(allowlist=["npm", "pip", "python3"], toolchain=tools)
        self.addCleanup(ex.shutdown)
        args = ["spaces & ; *", "", "中文"]
        self.assertEqual(ex._prepare(["npm", *args]), [*tools.commands["npm"], *args])
        self.assertEqual(ex._prepare(["pip", *args]), [*tools.commands["python"], "-m", "pip", *args])
        for name in ("python", "node", "npx", "pip3", tools.commands["node"][0]):
            with self.assertRaises(ValueError):
                ex._prepare([name])
        cli = ex.cli_capabilities()
        self.assertEqual(cli["enabled"], ["npm", "pip", "python3"])
        self.assertNotIn(str(self.cache), json.dumps(cli))
        self.assertEqual(cli["python"], "python3")

    def test_source_has_no_dependency_on_archives(self):
        self.assertIsNone(toolchain.bundled_tools())
        self.assertEqual(toolchain.versions(), {})
