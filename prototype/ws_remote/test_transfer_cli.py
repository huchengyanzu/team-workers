"""Device-to-device CLI calls use one control request and never open file data."""

import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[2] / "skill/device-remote/scripts"
spec = importlib.util.spec_from_file_location("remote_cli", SCRIPTS / "remote.py")
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)


class TransferCLI(unittest.TestCase):
    def setUp(self):
        self.config = {"server": "http://127.0.0.1", "token": "test-fixture-token"}
        self.job = {"id": "tx-demo", "state": "queued"}
        self.request = self.enterContext(patch.object(cli, "request_json"))
        self.request.return_value = (200, {"transfers": [self.job]})
        self.enterContext(patch.object(cli, "_load_local_config", return_value=self.config))
        self.enterContext(patch.dict(os.environ, REMOTE_TOKEN="", REMOTE_SERVER=""))

    def run_cli(self, *args, code=0):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                cli.main(["--json", "transfer", *args])
                status = 0
            except SystemExit as exc:
                status = exc.code
        self.assertEqual(status, code, err.getvalue())
        for text in (err.getvalue(), out.getvalue()):
            self.assertNotIn(self.config["token"], text)
        return json.loads(out.getvalue()) if not code else err.getvalue()

    @unittest.skipIf(os.name == "nt", "POSIX launcher")
    def test_summary_explains_reuse_and_batches_without_extra_requests(self):
        summary = cli._load_sibling("transfer_cli").summary
        self.assertEqual(summary(self.job), "tx-demo  queued")
        self.job.update(diagnostics={"reused": True}, delta_bytes=65536, batches=2)
        line = summary(self.job)
        for label in ("已复用直连", "复用目标文件 65536 B", "小文件批次 2"):
            self.assertIn(label, line)
        self.request.assert_not_called()

    def test_protocol_only_describes_the_active_direct_route(self):
        summary = cli._load_sibling("transfer_cli").summary
        self.job.update(route="p2p-lan", diagnostics={"transport": "quic"})
        self.assertIn("QUIC", summary(self.job))
        self.job.update(diagnostics={"transport": "webrtc", "quic_failure": "network"})
        self.assertIn("回退至 WebRTC", summary(self.job))
        self.job.update(route="relay")
        self.assertNotIn("WebRTC", summary(self.job))

    def test_launcher_on_path(self):
        result = subprocess.run(
            ["transfer", "--help"],
            cwd=SCRIPTS.parent,
            capture_output=True,
            check=True,
            env=dict(os.environ, PATH=str(SCRIPTS) + os.pathsep + os.environ["PATH"]),
        )
        self.assertIn(b"--route", result.stdout)

    def test_single_post_opaque_windows_paths_and_alias(self):
        self.config["transfer_aliases"] = {"lab": "dev-test"}
        targets = [
            {"device_id": "home", "path": r"D:\项目 1\test"},
            {"device_id": "dev-test", "path": "/work/a:b"},
        ]
        self.request.return_value = (200, {"transfers": [self.job, dict(self.job, id="tx-2")]})
        result = self.run_cli(
            "company:D:/项目/",
            r"home:D:\项目 1\test",
            "lab:/work/a:b",
            "--key",
            "release",
            "--route",
            "relay",
            "--limit-bps",
            "1024",
            "--overwrite",
            "--ack-risk",
        )
        self.assertEqual([row["id"] for row in result["transfers"]], ["tx-demo", "tx-2"])
        self.request.assert_called_once_with(
            self.config["server"],
            "POST",
            "/api/transfers",
            self.config["token"],
            body={
                "source": {"device_id": "company", "path": "D:/项目/"},
                "targets": targets,
                "route": "relay",
                "limit_bps": 1024,
                "overwrite": True,
                "ack_risk": True,
                "key": "release",
            },
            timeout=30,
        )

    def test_no_preflight_and_default_auto(self):
        self.run_cli("公司的电脑:D:/项目/", "家里的电脑:D:/项目/")
        self.request.assert_called_once()
        body = self.request.call_args.kwargs["body"]
        self.assertEqual(body["route"], "auto")
        self.assertFalse(body["overwrite"])
        self.assertNotIn("key", body)

    def test_failed_submit_is_not_blindly_repeated(self):
        self.request.return_value = (400, {"error": "重名，请使用 ID"})
        self.assertIn("重名", self.run_cli("a:x", "b:y", code=1))
        self.request.assert_called_once()

    def test_malformed_arguments_fail_without_any_api_call(self):
        for args in (
            ("alpha:x",),
            ("alpha:", "beta:y"),
            ("alpha:x", ":file"),
            ("status", "../test"),
            ("pause", "id", "--overwrite"),
            ("list", "--key", "invalid"),
            ("wait", "id", "--timeout", "-1"),
            ("a:x", "b:y", "--limit-bps", "-1"),
        ):
            with self.subTest(args=args):
                self.run_cli(*args, code=1)
        self.request.assert_not_called()

    def test_task_actions_and_wait(self):
        self.assertEqual(self.run_cli("list"), {"transfers": [self.job]})
        self.request.return_value = (200, self.job)
        for cmd in ("pause", "resume", "cancel", "retry", "status"):
            with self.subTest(cmd=cmd):
                self.request.reset_mock()
                self.assertEqual(self.run_cli(cmd, "tx-demo"), self.job)
                self.request.assert_called_once()
                path = "/api/transfers/tx-demo"
                self.assertEqual(
                    self.request.call_args.args[1:3],
                    ("GET", path) if cmd == "status" else ("POST", path + "/" + cmd),
                )
        self.request.reset_mock()
        self.request.side_effect = [
            (200, self.job),
            (200, dict(self.job, state="completed", verified=True)),
        ]
        with patch("time.sleep"):
            self.assertTrue(self.run_cli("wait", "tx-demo")["verified"])
        self.assertEqual(self.request.call_count, 2)

    def test_wait_failed_or_canceled_is_nonzero(self):
        for state in ("failed", "canceled"):
            self.request.return_value = (200, dict(self.job, state=state))
            self.run_cli("wait", "tx-demo", code=1)

    def test_wait_does_not_cancel_on_timeout(self):
        self.request.return_value = (200, self.job)
        with patch("time.monotonic", side_effect=[0, 0, 1, 1]), patch("time.sleep"):
            self.assertIn("等待超时", self.run_cli("wait", "tx-demo", "--timeout", "1", code=1))
        self.request.assert_called_once()
        self.assertEqual(self.request.call_args.args[1], "GET")

    def test_partial_submission_and_mismatched_status_are_not_success(self):
        self.assertIn("数量", self.run_cli("a:f", "b:f", "c:f", code=1))
        self.request.return_value = (200, self.job)
        self.assertIn("编号", self.run_cli("status", "tx-other", code=1))
        self.request.return_value = (200, dict(self.job, state="completed", verified=False))
        self.run_cli("wait", "tx-demo", code=1)
