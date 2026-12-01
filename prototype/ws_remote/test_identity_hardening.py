"""会话、审计归属与注册发码回归。仅使用内存会话和临时 SQLite 文件。"""

import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import user_store as US
from security import AuditLogger, SessionStore


class SessionIdentityTests(unittest.TestCase):
    def test_revoke_all_sessions_of_one_account_lifetime(self):
        sessions = SessionStore()
        old, created = sessions.create("same@example.test", "local", 10)
        second, _ = sessions.create("same@example.test", "local", 10)
        new, _ = sessions.create("same@example.test", "local", 11)
        self.assertEqual(created["user_id"], 10)
        self.assertEqual(sessions.get(old)["user_id"], 10)
        self.assertEqual(sessions.destroy_by_user(10), 2)
        self.assertIsNone(sessions.get(old))
        self.assertIsNone(sessions.get(second))
        self.assertEqual(sessions.get(new)["user_id"], 11)
        self.assertEqual(sessions.destroy_by_user(10), 0)

    def test_unbound_legacy_session_is_discarded(self):
        sessions = SessionStore()
        sid, _ = sessions.create("same@example.test", "local", 11)
        del sessions._items[sid]["user_id"]
        self.assertIsNone(sessions.get(sid))
        self.assertNotIn(sid, sessions._items)
        with self.assertRaises(ValueError):
            sessions.create("same@example.test", "local", 0)


class DatabaseTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = str(Path(tmp.name) / "test.sqlite")

    def test_monthly_migration_idempotent_with_partial_upgrade(self):
        with closing(sqlite3.connect(self.db)) as c, c:
            for table in ("logs_202501", "logs_202502"):
                c.execute(f"CREATE TABLE {table}(id INTEGER PRIMARY KEY, ts TEXT, actor TEXT, "
                          "ip TEXT, action TEXT, target TEXT, detail TEXT, result TEXT)")
                c.execute(f"INSERT INTO {table} VALUES(1, '2025-01-31', 'old', '', 'old', '', '', 'ok')")
            c.execute("ALTER TABLE logs_202502 ADD COLUMN actor_id INTEGER NOT NULL DEFAULT 0")
        AuditLogger(self.db)
        audit = AuditLogger(self.db)
        for month in ("202501", "202502"):
            with closing(sqlite3.connect(self.db)) as c, c:
                schema = {r[1]: r[2:5] for r in c.execute(f"PRAGMA table_info(logs_{month})")}
                self.assertEqual(schema["actor_id"], ("INTEGER", 1, "0"))
                self.assertEqual(schema["target_owner_id"], ("INTEGER", 1, "0"))
                self.assertEqual(c.execute(f"SELECT actor_id,target_owner_id FROM logs_{month}").fetchall(),
                                 [(0, 0)])
            self.assertEqual(audit.query(month=month)["total"], 1)
            self.assertEqual(audit.query(month=month, actor_id=1)["total"], 0)
        self.assertEqual(audit.distinct_actions({"user_id": 1}), [])

    def test_log_legacy_signature_and_display_collision(self):
        audit = AuditLogger(self.db)
        email = "a" * 120 + "@foo.com"
        self.assertEqual(len(email), 128)
        audit.log("legacy", email, "local", "", "", "ok")
        audit.log("previous", actor=email, actor_id=10)
        audit.log("long_email", actor=email + ".cn", actor_id=20)
        self.assertEqual(audit.query(actor=email)["total"], 3)
        self.assertEqual([r["action"] for r in audit.query(actor_id=20)["rows"]], ["long_email"])
        self.assertEqual(audit.query(scope={"user_id": 30})["total"], 0)
        self.assertEqual(audit.query(scope={"actors": [email]})["total"], 0)

    def test_scope_stacks_with_owner_actor_and_date_across_partitions(self):
        audit = AuditLogger(self.db)
        with patch("security.current_month", return_value="202501"), \
             patch("security.now_iso", return_value="2025-01-31T18:00:00+00:00"):
            audit.log("assigned", actor="admin", actor_id=1, target="dev", target_owner_id=2)
        with patch("security.current_month", return_value="202502"), \
             patch("security.now_iso", return_value="2025-02-01T01:00:00+00:00"):
            audit.log("own", actor_id=2)
            audit.log("other", actor_id=1, target="dev", target_owner_id=3)
        scope = {"user_id": 2}
        options = {"day": "2025-02-01", "scope": scope}
        self.assertEqual(audit.query(**options, page_size=1)["total"], 2)
        self.assertEqual(audit.distinct_actions(scope), ["assigned", "own"])
        self.assertEqual(audit.query(**options, target_owner_id=3)["total"], 0)
        self.assertEqual(audit.query(**options, actor_id=1, target_owner_id=2)["total"], 1)
        self.assertEqual(audit.query(**options, actor_id=2, target_owner_id=2)["total"], 0)
        self.assertEqual(audit.query(day="2025-02-01", target_owner_id=2,
                                     scope={"targets": ["other"]})["total"], 0)
        self.assertEqual(audit.query(day="2025-02-01", target_owner_id=2,
                                     scope={"targets": ["dev"]})["total"], 1)

    def test_registration_cooldown_and_delivery_eligibility(self):
        US.init_schema(self.db)
        active = "active@example.test"
        disabled = "disabled@example.test"
        new = "new@example.test"
        for email in (active, disabled):
            user, err = US.create_user(self.db, email, "Example!Pass2026")
            self.assertEqual(err, "")
            if email == disabled:
                US.set_enabled(self.db, user["id"], False)
        with patch("user_store.secrets.randbelow", return_value=123456):
            for email in (new, active, disabled):
                code, err = US.issue_email_code(self.db, email)
                self.assertEqual(err, "")
                self.assertEqual(code, "123456" if email == new else None)
                self.assertEqual(US.verify_email_code(self.db, email, "123456")[0], email == new)
                retry, err = US.issue_email_code(self.db, email.upper())
                self.assertIsNone(retry)
                self.assertIn("发送太频繁", err)
