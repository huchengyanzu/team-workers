"""Exercise platform-specific script arguments without a live Hub or installed desktop."""

import argparse
import base64
import importlib.util
import json
import os
import sys
import unittest
from unittest.mock import patch

import test_operations as ops

spec = importlib.util.spec_from_file_location("remote_cli", ops.CLI)
remote = importlib.util.module_from_spec(spec)
spec.loader.exec_module(remote)


class CliTests(unittest.TestCase):
    def target(self, platform, tools):
        ex = ops.device.Executor(allowlist=[])
        self.addCleanup(ex.shutdown)
        ex.windows_mode = platform == "Windows"
        ex._executables = {name: "/private/example/" + name for name in tools}
        with patch.object(sys, "platform", "darwin" if platform == "Darwin" else "linux"):
            cli = ex.cli_capabilities()
        self.assertNotIn("/private", json.dumps(cli))
        return {"info": {"platform": platform, "cli": cli}}

    def command(self, device, path, *args, shell=None):
        opts = argparse.Namespace(shell=shell, script=True)
        return remote._target_command(opts, device, [path, *args])

    def test_windows(self):
        device = self.target("Windows", ["powershell", "pwsh", "python", "cmd"])
        script = r"C:\Build Files\测试.PS1"
        args = ["", "$env:HOME", "x & y", '"quoted"']
        self.assertEqual(
            self.command(device, script, *args),
            ["pwsh", "-NoProfile", "-NonInteractive", "-File", script, *args],
        )
        self.assertEqual(self.command(device, script, shell="powershell")[0], "powershell")
        self.assertEqual(self.command(device, r"D:\test.py")[0], "python")
        for path in (r"C:foo.ps1", r"\\share\other\x.ps1", r"\x.ps1", "-Command"):
            with self.assertRaises(remote.RemoteError):
                self.command(device, path, shell="auto")

    def test_posix(self):
        for os_name, default in (("Darwin", "zsh"), ("Linux", "bash")):
            device = self.target(os_name, ["bash", "zsh", "sh", "python3"])
            self.assertEqual(
                self.command(device, "/test suite", shell="auto"), [default, "--", "/test suite"]
            )
            self.assertEqual(self.command(device, "/test.sh"), ["sh", "--", "/test.sh"])
            self.assertEqual(self.command(device, "/test.bash"), ["bash", "--", "/test.bash"])
            self.assertEqual(self.command(device, "/test.zsh"), ["zsh", "--", "/test.zsh"])
            self.assertEqual(self.command(device, "/test.py"), ["python3", "/test.py"])

    def test_no_implicit_runtime_or_old_client_fallback(self):
        for device in ({}, self.target("Linux", ["echo"]), self.target("Windows", ["cmd"])):
            with self.assertRaises(remote.RemoteError):
                self.command(device, "/work/check.sh", shell="bash")
            self.assertEqual(
                remote._target_command(argparse.Namespace(), device, ["echo", "x y"]), ["echo", "x y"]
            )
        with self.assertRaises(remote.RemoteError):
            self.command(self.target("Linux", ["bash"]), "/test.zsh", shell="bash")

    def test_node_requires_enabled_alias(self):
        device = self.target("Linux", ["bash"])
        for ext in ("js", "mjs", "cjs"):
            path = "/work/test script." + ext
            device["info"]["cli"]["enabled"] = ["npm"]
            with self.assertRaises(remote.RemoteError):
                self.command(device, path, shell="auto")
            device["info"]["cli"]["enabled"] = ["node"]
            self.assertEqual(self.command(device, path, "x & y"), ["node", path, "x & y"])
            with self.assertRaises(remote.RemoteError):
                self.command(device, path, shell="bash")

    def test_invalid_arg_arrays(self):
        for raw in ("{}", "null", "[]", '[""]', '["echo",1]', r'["echo","\u0000"]', "not json"):
            with self.assertRaises(remote.RemoteError):
                remote._argv(argparse.Namespace(argv_json=raw, command=[]))
        with self.assertRaises(remote.RemoteError):
            remote._argv(argparse.Namespace(argv_json='["echo"]', command=["echo"]))


@unittest.skipIf(os.name == "nt", "POSIX fixture")
class ScriptTests(unittest.IsolatedAsyncioTestCase):
    cli = ops.Operations.cli

    async def asyncSetUp(self):
        original = ops.device.DeviceState

        def state(**kw):
            kw["config"]["allowlist"] = ["bash", "echo"]
            return original(**kw)

        with patch.object(ops.device, "DeviceState", state):
            await ops.Operations.asyncSetUp(self)
        self.addAsyncCleanup(self.hub.workflows.close)

    async def test_sync_and_async_preserve_arguments(self):
        script = self.root / "中文 fixture.bash"
        script.write_text('printf "<%s>" "$@"\n')
        args = ["", "中文 路径", "'\"\\", "$HOME & *", "a;b"]
        expected = "".join(f"<{item}>" for item in args)
        sync = await self.cli("exec", "--script", "alpha", "--", script, *args)
        self.assertEqual(sync["stdout"], expected)
        job = await self.cli(
            "start", "--shell", "auto", "--argv-json", json.dumps([str(script), *args]), "alpha"
        )
        result = await self.cli("job", "--follow", "alpha", job["job_id"])
        self.assertEqual(base64.b64decode(result["stdout_b64"]).decode(), expected)
        rejected = await self.cli("exec", "--shell", "zsh", "alpha", "--", "/test.zsh", code=1)
        self.assertIsNone(rejected["task_id"])
