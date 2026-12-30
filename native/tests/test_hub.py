"""Run after cargo build. All credentials, files and databases are ephemeral."""
import concurrent.futures
import re
import sqlite3
import subprocess
import tempfile
import time
import unittest
from contextlib import closing

from local_pair import ADMIN, PASSWORD, Pair, binary


def session(p, email=ADMIN):
    status, headers, svg = p.request("/api/captcha.svg", token="")
    assert status == 200
    code = "".join(re.findall(r"<text[^>]*>(.)</text>", svg.decode()))
    cookie = headers["Set-Cookie"].split(";")[0]
    data = {"email": email, "password": PASSWORD, "captcha": code}
    status, headers, _ = p.request("/api/login", data, token="", headers={"Cookie": cookie})
    assert status == 200
    p.api("/api/login", data, status=400, token="", headers={"Cookie": cookie})
    return {"token": "", "headers": {"Cookie": headers["Set-Cookie"].split(";")[0]}}


class HubTests(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.p = self.enterContext(Pair(self.tmp, device="python"))

    def test_single_hub_per_database(self):
        p = self.p
        for extra in (["--ws-port", "0", "--http-port", "0"], ["--reset-admin-pass", PASSWORD]):
            out = subprocess.run([binary("hub"), "--db", p.db, *extra], env=p.env, cwd=p.base,
                                 capture_output=True, timeout=5)
            self.assertNotEqual(out.returncode, 0)
            self.assertIn(b"cannot lock Hub database", out.stderr)
            self.assertEqual(p.api("/api/session")["email"], ADMIN)

    def test_auth_and_scope(self):
        p = self.p
        p.api("/api/devices", status=401, token="wrong")
        p.api("/api/temp-tokens", status=403)
        logged_in = session(p)
        did, _, _ = p.start()
        other = p.create("second")["device_id"]
        token = p.api("/api/temp-tokens", {"hours": "0.1", "device_ids": [did],
                                         "permissions": ["basic"]}, **logged_in)
        key = token["control_token"]
        self.assertEqual(p.api("/api/session", token=key)["permissions"], ["basic"])
        self.assertEqual([d["device_id"] for d in p.api("/api/devices", token=key)["devices"]], [did])
        self.assertEqual(p.api("/api/overview", token=key)["devices_total"], 1)
        p.task(did, "exec", {"command": ["echo", "rejected"]}, status=403, token=key)
        endpoint = "/api/temp-tokens/" + str(token["id"])
        p.api(endpoint, {"permissions": ["exec"]}, method="PATCH", **logged_in)
        p.api("/api/devices", status=403, token=key)
        p.task(other, "exec", {}, status=404, token=key)
        t = p.task(did, "exec", {"command": ["echo", "测试"]}, token=key)
        self.assertEqual(t["result"]["stdout"].strip(), "测试")
        self.assertEqual(p.api("/api/tasks/" + t["task_id"], token=key)["state"], "done")
        p.api(endpoint, method="DELETE", **logged_in)
        p.api("/api/session", status=401, token=key)
        self.assertEqual(p.api("/api/temp-tokens", **logged_in)["tokens"][0]["status"], "revoked")
        self.assertNotIn(key, str(p.api("/api/logs")))
        p.api("/api/logout", {}, **logged_in)
        p.api("/api/session", status=401, **logged_in)

    def test_assistance(self):
        p = self.p
        owner = session(p)
        email = "worker@example.test"
        user = p.api("/api/admin/users", {"email": email, "password": PASSWORD, "role": "admin"}, **owner)["user"]
        self.assertEqual(user["role"], "user")
        grant_user = session(p, email)
        did, _, _ = p.start()
        key = user["control_token"]
        p.task(did, "file_list", {"path": "."}, token=key, status=404)
        req = p.api("/api/assist/requests", {"note": "test", "permissions": ["exec"]}, **grant_user)
        code = req["code"]
        self.assertEqual(p.api("/api/assist/lookup", {"code": code}, **owner)["requester"], email)
        grant = p.api("/api/assist/accept", {"code": code, "hours": "1", "device_ids": [did],
                                            "permissions": ["exec"]}, **owner)
        p.api("/api/assist/lookup", {"code": code}, status=404, **owner)
        self.assertEqual(p.api("/api/devices", token=key)["devices"][0]["shared"]["owner"], ADMIN)
        self.assertEqual(len(p.api("/api/assist", **owner)["given"]), 1)
        p.api("/api/transfer", {"device_id": did, "arguments": {"op": "read"}}, status=403, token=key)
        mine = p.task(did, "exec", {"command": ["echo", "owner"]})
        p.api("/api/tasks/" + mine["task_id"], status=404, token=key)
        t = p.task(did, "exec", {"command": ["echo", "worker"]}, token=key)
        self.assertEqual(t["result"]["stdout"].strip(), "worker")
        path = "/api/tasks/" + t["task_id"]
        self.assertTrue(p.api(path, token=key)["result"]["ok"])
        p.api("/api/assist/grants/" + str(grant["id"]), method="DELETE", **owner)
        p.api(path, token=key, status=403)
        p.task(did, "exec", {}, token=key, status=404)
        self.assertEqual(p.api("/api/devices", token=key)["devices"], [])

    def test_lost_connection_and_key_rotation(self):
        p = self.p
        did, _, proc = p.start()
        with concurrent.futures.ThreadPoolExecutor() as pool:
            run = pool.submit(p.task, did, "exec", {"command": ["sleep", "2"]}, status=503)
            with closing(sqlite3.connect(p.db)) as db:
                for _ in range(80):
                    if db.execute("SELECT count(*) FROM tasks WHERE state='dispatched'").fetchone()[0]:
                        break
                    time.sleep(0.015)
            key = p.api("/api/admin/devices/" + did + "/key", {})["key"]
            t = run.result(timeout=6)
        self.assertEqual(p.api("/api/tasks/" + t["task_id"])["state"], "failed")
        proc.wait(timeout=5)
        p.task(did, "exec", {}, status=409)
        p.start("again", pair={"device_id": did, "key": key})
        self.assertTrue(p.task(did, "exec", {"command": ["echo", "online"]})["result"]["ok"])

    def test_download_center_and_embedded_pages(self):
        p = self.p
        for asset in ("/login.html", "/theme.css", "/favicon.png", "/assist.html"):
            code, _, data = p.request(asset, token="")
            self.assertEqual(code, 200)
            self.assertGreater(len(data), 1000)
        self.assertEqual(p.request("/admin.html", token="")[0], 302)
        signed = session(p)
        for page in ("/admin.html", "/work.html"):
            code, _, data = p.request(page, **signed)
            self.assertEqual(code, 200)
            self.assertNotIn(p.token.encode(), data)
        self.assertEqual(p.api("/api/session", **signed)["rust_packages"], [])
        downloads = p.base / "prototype/ws_remote/ui/downloads"
        downloads.mkdir(parents=True)
        name = "team-workers-rust-linux-arm64.tar.gz"
        data = bytes(range(256)) * 4097
        (downloads / name).write_bytes(data)
        (downloads / "private.cfg").write_bytes(b"private")
        listing = p.api("/api/session", **signed)
        self.assertEqual(listing["hub_engine"], "rust")
        self.assertEqual([f["file"] for f in listing["rust_packages"]], [name])
        self.assertEqual(p.request("/downloads/private.cfg", token="")[0], 404)
        legacy = "device-remote.zip"
        skill = "device-remote-rust.zip"
        (downloads / legacy).write_bytes(b"legacy")
        self.assertEqual(p.request("/downloads/" + legacy, token="")[0], 404)
        (downloads / skill).write_bytes(b"native")
        (downloads / (skill + ".sha256")).write_bytes(b"checksum")
        self.assertEqual(p.request("/downloads/" + legacy, token="")[2], b"native")
        self.assertEqual(p.request("/downloads/" + skill + ".sha256", token="")[2], b"checksum")
        entries = p.api("/api/downloads", **signed)["packages"]
        selected = next(row for row in entries if row["file"] == skill)
        self.assertEqual((selected["bytes"], selected["kind"], selected["checksum"]), (6, "skill", True))
        for old in ["windows-launch.ps1", "windows-setup.ps1", "windows-assist.ps1"]:
            (downloads / old).write_bytes(b"legacy")
            self.assertEqual(p.request("/downloads/" + old, token="")[0], 404)
        path = "/downloads/" + name
        status, headers, body = p.request(path, method="HEAD", token="")
        self.assertEqual((status, body, int(headers["Content-Length"])), (200, b"", len(data)))
        self.assertEqual(p.request(path, token="")[2], data)
        self.assertEqual(p.request("/downloads/../hub.db", token="")[0], 404)

    def test_api_limits(self):
        p = self.p
        pair = p.create("offline")
        p.api("/api/admin/devices", {"display_name": "offline"}, status=409)
        p.api("/api/logs?month=123456%3B", status=400)
        p.api("/api/logs?day=2026-02-31", status=400)
        p.api("/api/tasks", {"device_id": pair["device_id"], "tool": "x"}, status=400)
        p.task(pair["device_id"], "exec", {"timeout": True}, status=400)
        p.task(pair["device_id"], "file_write", {"content_b64": "X" * 262144}, status=413)
        p.task(pair["device_id"], "exec", {}, status=409)
        with closing(sqlite3.connect(p.db)) as db:
            stored = db.execute("SELECT key_hash FROM devices").fetchone()[0]
        self.assertNotEqual(stored, pair["key"])
        self.assertEqual(len(stored), 64)
        self.assertNotIn(pair["key"], str(p.api("/api/logs")))


if __name__ == "__main__":
    unittest.main()
