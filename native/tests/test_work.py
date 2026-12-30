"""Exercise job dependencies, cancellation, restart semantics and ownership."""
import json
import sqlite3
import tempfile
import time
import unittest
from contextlib import closing

from local_pair import Pair
from test_hub import session

RECIPES = {"recipes": {"report": {"command": ["echo", "你好"], "timeout": 15},
                       "wait": {"command": ["sleep", "10"], "timeout": 20},
                       "problem": {"command": ["false"], "repeatable": True}}}


def step(did, name, recipe="health", **extra):
    return {"device_id": did, "id": name, "recipe": recipe, **extra}


def finish(p, rid, predicate=None):
    end = time.monotonic() + 15
    while True:
        run = p.api("/api/work/" + rid)
        if predicate(run) if predicate else run["state"] not in ("running", "waiting", "cancelling"):
            return run
        if time.monotonic() >= end:
            raise AssertionError(run)
        time.sleep(.06)


class Work(unittest.TestCase):
    def test_conditions_recipes_and_cancel(self):
        with tempfile.TemporaryDirectory() as tmp, Pair(tmp) as p:
            did, _, _ = p.start(config=RECIPES)
            body = {"key": "conditions", "steps": [
                step(did, "health"),
                step(did, "fail", "problem"),
                step(did, "skip", after=["fail"]),
                step(did, "recover", "report", when="failure", after=["fail"]),
                step(did, "finish", when="always", after=["skip", "recover"])]}
            self.assertTrue(p.api("/api/work/preview", body)["valid"])
            self.assertEqual(p.api("/api/work")["runs"], [])
            rid = p.api("/api/work", body)["id"]
            self.assertEqual(p.api("/api/work", body)["id"], rid)
            p.api("/api/work", {**body, "ttl": 10}, status=409)
            run = finish(p, rid)
            self.assertEqual(run["state"], "failed")
            self.assertEqual([s["state"] for s in run["steps"]], ["ok", "failed", "blocked", "ok", "ok"])
            self.assertEqual(run["steps"][3]["output"]["stdout"].strip(), "你好")
            self.assertNotIn("_identity", str(run))
            self.assertEqual(run["history"][0]["summary"], run["summary"])
            for bad in (step(did, "x", "report", retries=1), step(did, "x", "unknown"),
                        step(did, "x", "report", digest="changed"), step(did, "x", after=["x"]),
                        step(did, "x", command=["echo"])):
                p.api("/api/work", {"key": "invalid", "steps": [bad]}, status=400)
            rid = p.api("/api/work", {"key": "cancel", "steps": [step(did, "x", "wait")]})["id"]
            finish(p, rid, lambda run: run["steps"][0]["state"] == "running")
            p.api("/api/work/" + rid, {"action": "cancel"})
            self.assertEqual(finish(p, rid)["state"], "cancelled")
            events = p.api("/api/work/events")
            self.assertTrue(any(ev["subject"] == did and ev["kind"] == "online" for ev in events["events"]))
            self.assertEqual(p.api(f"/api/work/events?after={events['cursor']}")["events"], [])

    def test_grants_and_events(self):
        with tempfile.TemporaryDirectory() as tmp, Pair(tmp) as p:
            a, _, _ = p.start("alpha")
            b, _, _ = p.start("beta")
            login = session(p)
            grant = p.api("/api/temp-tokens", {"permissions": ["workflow"], "device_ids": [a],
                                               "hours": "1"}, **login)
            token = grant["control_token"]
            body = {"key": "two", "steps": [step(a, "a"), step(b, "b")]}
            private = p.api("/api/work", body)["id"]
            p.api("/api/work", body, token=token, status=404)
            p.api("/api/work/" + private, {"action": "cancel"}, token=token, status=404)
            events = p.api("/api/work/events", token=token)
            self.assertEqual({e["subject"] for e in events["events"]}, {a})
            self.assertEqual(p.api("/api/work", token=token)["runs"], [])
            body = {"key": "one", "steps": [step(a, "a")], "delay": 100}
            rid = p.api("/api/work", body, token=token)["id"]
            p.api("/api/temp-tokens/" + str(grant["id"]), method="DELETE", **login)
            self.assertEqual(finish(p, rid)["state"], "blocked")

    def test_bidirectional_queue_upgrade(self):
        for before, after in [("python", "rust"), ("rust", "python")]:
            with self.subTest(before=before), tempfile.TemporaryDirectory() as tmp:
                with Pair(tmp, hub=before) as original:
                    device = original.create("builder")
                    did, _, _ = original.start(pair=device, config=RECIPES)
                    request = {"key": "switch", "delay": 3, "steps": [step(did, "run", "report")]}
                    run = original.api("/api/work", request)
                with Pair(tmp, hub=after, token=original.token) as new:
                    new.start(pair=device, config=RECIPES)
                    self.assertEqual(new.api("/api/work", request)["id"], run["id"])
                    final = finish(new, run["id"])
                    self.assertEqual(final["state"], "ok", final)
                    self.assertEqual(final["steps"][0]["output"]["stdout"].strip(), "你好")
                    with closing(sqlite3.connect(new.db)) as db:
                        self.assertEqual(db.execute("SELECT count(*) FROM tasks WHERE tool='start_job'").fetchone()[0], 1)

    def test_uncertain_submission_not_replayed(self):
        with tempfile.TemporaryDirectory() as tmp:
            with Pair(tmp) as p:
                did, _, _ = p.start(config=RECIPES)
                rid = p.api("/api/work", {"key": "uncertain", "delay": 300,
                                         "steps": [step(did, "x", "report")]})["id"]
            with closing(sqlite3.connect(p.db)) as db, db:
                payload = json.loads(db.execute("SELECT payload FROM workflow_runs").fetchone()[0])
                payload["steps"][0]["state"] = "sending"
                payload["state"] = "running"
                db.execute("UPDATE workflow_runs SET state='running',payload=?", (json.dumps(payload),))
            with Pair(tmp, token=p.token) as restarted:
                self.assertEqual(finish(restarted, rid)["state"], "unknown")
                with closing(sqlite3.connect(p.db)) as db:
                    self.assertEqual(db.execute("SELECT count(*) FROM tasks").fetchone()[0], 0)
