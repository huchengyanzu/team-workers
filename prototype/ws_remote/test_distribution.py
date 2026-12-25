"""Exercise the exact Skill ZIP and authenticated Hub routes with two loopback clients."""

import asyncio
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch
from zipfile import ZipFile

import test_operations as ops
from tw_version import VERSION

ROOT = Path(__file__).resolve().parents[2]


class Distribution(unittest.IsolatedAsyncioTestCase):
    cli = ops.Operations.cli

    async def asyncSetUp(self):
        await ops.Operations.asyncSetUp(self)
        self.addAsyncCleanup(self.hub.workflows.close)
        self.addAsyncCleanup(self.hub.file_jobs.close)
        self.did = self.hub.list_devices(1)[0]["device_id"]

    async def test_bundle(self):
        out = self.root / "device-remote.zip"
        await asyncio.to_thread(
            subprocess.run,
            [
                sys.executable,
                str(ROOT / "packaging/build_skill.py"),
                "--server",
                "https://hub.example.com",
                "--output",
                str(out),
            ],
            check=True,
            capture_output=True,
        )
        with ZipFile(out) as archive:
            self.assertEqual(
                set(archive.namelist()),
                {
                    "device-remote/" + name
                    for name in [
                        "README.md",
                        "SKILL.md",
                        "SYNC.md",
                        "WORK.md",
                        "scripts/remote.py",
                        "TRANSFER.md",
                        "scripts/transfer",
                        "scripts/transfer.cmd",
                        "scripts/transfer_cli.py",
                        "scripts/folder_sync.py",
                        "scripts/folder_transport.py",
                        "scripts/work.py",
                        "scripts/windesk_client.py",
                        "scripts/visual_test.py",
                        "WINDESK.md",
                    ]
                },
            )
            launcher = archive.getinfo("device-remote/scripts/transfer")
            self.assertTrue((launcher.external_attr >> 16) & 0o111)
            archive.extractall(self.root)
        extracted = self.root / "device-remote" / "scripts" / "remote.py"
        # zipfile.extractall ignores POSIX mode bits, so exercise the standalone Python entry.
        (self.root / "中文 sample").write_bytes(b"device transfer")
        with patch.object(ops, "CLI", extracted.with_name("transfer")):
            submitted = await self.cli("alpha:中文 sample", "beta:new file", "--route", "relay")
            tid = submitted["transfers"][0]["id"]
        with patch.object(ops, "CLI", extracted):
            receipt = await self.cli("transfer", "wait", tid, "--timeout", "20")
            self.assertTrue(receipt["verified"])
            self.assertEqual((self.root / "new file").read_bytes(), b"device transfer")
            inventory = await self.cli("work", "catalog")
            self.assertEqual(len(inventory), 2)
            run = await self.cli("work", "batch", "health", self.did, "--key", "check")
            result = await self.cli("work", "show", run["id"], "--wait")
            self.assertEqual(result["steps"][0]["output"]["client_version"], VERSION)
            folder = self.root / "input"
            folder.mkdir()
            (folder / "sample").write_text("test" * 4000)
            await self.cli("sync", folder, "received", "--to", self.did, "--compress")
            self.assertEqual(
                (self.root / "received/sample").read_bytes(), (folder / "sample").read_bytes()
            )

    async def test_web_routes(self):
        api = ops.server.HttpApi(self.hub, self.hub.db_path, "")

        async def get(path, headers=None):
            return await api.route("GET", path, {}, {}, headers or {}, {})

        self.assertEqual((await get("/work.html")).status, 302)
        self.assertEqual((await get("/api/work")).status, 401)
        self.assertEqual((await get("/api/transfers")).status, 401)
        auth = {"x-control-token": "local-demo-only"}
        self.assertIn(b"api/", (await get("/work.html", auth)).body)
        for path in ("/api/session", "/api/devices"):
            self.assertEqual(json.loads((await get(path, auth)).body)["hub_version"], VERSION)
        with patch.object(
            api,
            "_authenticate",
            return_value=(
                {"id": 1, "username": "fixture", "role": "user"},
                "session",
                {"ip": "127.0.0.1"},
                None,
            ),
        ):
            denied = await api.route("POST", "/api/transfers", {}, {}, {}, {})
            self.assertEqual(denied.status, 403)
            self.assertEqual(json.loads((await get("/api/transfers")).body), {"transfers": []})
            body = dict(key="ui", steps=[dict(id="sample", device_id=self.did, recipe="health")])
            denied = await api.route("POST", "/api/work", {}, body, {}, {})
            self.assertEqual(denied.status, 403)
            submitted = await api.route("POST", "/api/work", {}, body, {"x-work-request": "1"}, {})
            self.assertEqual(submitted.status, 200)
            rid = json.loads(submitted.body)["id"]
            result = await self.cli("work", "show", rid, "--wait")
            self.assertEqual(result["state"], "ok")
