"""Offline verification tests. Seed one-time code hashes as the legacy Hub would."""
import concurrent.futures
from contextlib import closing
from datetime import datetime, timedelta, timezone
import hashlib
import re
import sqlite3
import tempfile
import unittest

from local_pair import Pair, ADMIN, PASSWORD
from test_hub import session


def seed(p, email, purpose, code="012345", seconds=300):
    now = datetime.now(timezone.utc)
    digest = hashlib.sha256(f"{email}|{code}".encode()).hexdigest()
    with closing(sqlite3.connect(p.db)) as db, db:
        db.execute("INSERT INTO email_codes(email,code_hash,purpose,created_at,expires_at) VALUES(?,?,?,?,?)",
                   (email, digest, purpose, now.isoformat(), (now + timedelta(seconds=seconds)).isoformat()))


class Accounts(unittest.TestCase):
    def test_no_mail_configured(self):
        with tempfile.TemporaryDirectory() as tmp, Pair(tmp) as p:
            self.assertTrue(p.api("/api/register/send-code", {"email": "user@example.test"})["ok"])
            p.api("/api/register/send-code", {"email": "USER@example.test"}, status=400)
            p.api("/api/forgot/send-code", {"email": ADMIN}, status=400)
            _, headers, svg = p.request("/api/captcha.svg")
            captcha = "".join(re.findall(r"<text[^>]*>(.)</text>", svg.decode()))
            cookie = headers["Set-Cookie"].split(";")[0]
            p.api("/api/forgot/send-code", {"email": ADMIN, "captcha": captcha},
                  headers={"Cookie": cookie}, status=503)
            with closing(sqlite3.connect(p.db)) as db:
                self.assertEqual(db.execute("SELECT count(*) FROM email_codes WHERE used=0").fetchone()[0], 0)

    def test_register_and_reset(self):
        with tempfile.TemporaryDirectory() as tmp, Pair(tmp) as p:
            email = "new@example.test"
            seed(p, email, "register")
            payload = {"email": email.upper(), "password": PASSWORD, "code": "012345", "role": "admin"}
            account = p.api("/api/register/verify", payload)
            p.api("/api/register/verify", payload, status=400)
            token = account["control_token"]
            self.assertEqual(p.api("/api/session", token=token)["role"], "user")
            old = session(p, email)
            seed(p, email, "reset")
            reset = {"email": email, "code": "012345", "new_password": "New-password-1234"}
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as workers:
                statuses = list(workers.map(lambda _: p.request("/api/forgot/reset", reset)[0], range(2)))
            self.assertEqual(sorted(statuses), [200, 400])
            p.api("/api/session", status=401, **old)
            self.assertEqual(p.api("/api/session", token=token)["role"], "user")
            logs = str(p.api("/api/logs"))
            self.assertNotIn(token, logs)
            self.assertNotIn(reset["new_password"], logs)

    def test_expiration_and_lockout(self):
        with tempfile.TemporaryDirectory() as tmp, Pair(tmp) as p:
            seed(p, ADMIN, "reset", seconds=-10)
            body = {"email": ADMIN, "new_password": "New-password-1234", "code": "012345"}
            p.api("/api/forgot/reset", body, status=400)
            seed(p, ADMIN, "reset")
            for _ in range(5):
                p.api("/api/forgot/reset", {**body, "code": "000000"}, status=400)
            p.api("/api/forgot/reset", body, status=400)
            session(p)
