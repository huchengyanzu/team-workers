import hashlib
import json
import tempfile
import time
import unittest

from local_pair import Pair
from test_hub import session


def item(did, *cmd):
    return {"device_id": did, "command": list(cmd), "effect": "本地测试"}


def finish(p, url):
    for _ in range(200):
        record = p.api(url)
        if record["state"] == "finished":
            return record
        time.sleep(.05)
    raise AssertionError(record)


class Plans(unittest.TestCase):
    def test_bound_and_ordered(self):
        with tempfile.TemporaryDirectory() as tmp, Pair(tmp) as p:
            a, _, _ = p.start("alpha")
            b, _, _ = p.start("beta")
            preview = p.api("/api/plans", {"items": [
                item(a, "echo", "hello"), item(b, "echo", "other"), item(a, "false"),
                item(a, "echo", "must not execute")]})
            url = "/api/plans/" + preview["plan_id"]
            data = json.dumps([1, preview["plan_id"], preview["items"]], sort_keys=True,
                              ensure_ascii=False).encode()
            self.assertEqual(preview["digest"], hashlib.sha256(data).hexdigest())
            decision = {"digest": preview["digest"], "decision": "确认", "only": [a]}
            p.api(url, {**decision, "digest": "invalid"}, status=400)
            p.api(url, {**decision, "only": ["other"]}, status=400)
            p.api(url, decision)
            p.api(url, decision, status=409)
            result = finish(p, url)
            self.assertEqual([r["state"] for r in result["results"]],
                             ["ok", "skipped", "failed", "blocked"])
            self.assertNotIn("task_id", result["results"][-1])
            preview = p.api("/api/plans", {"items": [item(a, "echo", "cancel")]})
            url = "/api/plans/" + preview["plan_id"]
            self.assertEqual(p.api(url, {"digest": preview["digest"], "decision": "取消"})["state"],
                             "cancelled")

    def test_approval_scope_and_revocation(self):
        with tempfile.TemporaryDirectory() as tmp, Pair(tmp) as p:
            owner = session(p)
            a, _, _ = p.start("alpha")
            b, _, _ = p.start("beta")
            temp = p.api("/api/temp-tokens", {"hours": "1", "permissions": ["plans"],
                                              "device_ids": [a]}, **owner)
            token = temp["control_token"]
            other = p.api("/api/plans", {"items": [item(a, "echo"), item(b, "echo")]})
            url = "/api/plans/" + other["plan_id"]
            p.api(url, token=token, status=404)
            p.api(url, {"digest": other["digest"], "decision": "确认", "only": [a]},
                  status=404, token=token)
            preview = p.api("/api/plans", {"items": [item(a, "sleep", "1"), item(a, "echo")]})
            url = "/api/plans/" + preview["plan_id"]
            p.api(url, {"digest": preview["digest"], "decision": "确认"}, token=token)
            time.sleep(.2)
            p.api("/api/temp-tokens/" + str(temp["id"]), method="DELETE", **owner)
            result = finish(p, url)
            self.assertEqual([r["state"] for r in result["results"]], ["ok", "denied"])
            self.assertNotIn("task_id", result["results"][1])
