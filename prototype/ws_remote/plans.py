"""Single-use, owner-scoped approvals for a bounded multi-device operation."""
import asyncio
import hashlib
import json
import secrets
import time
from collections import Counter

import user_store as users


class Plans:
    def __init__(self, hub):
        self.hub = hub
        self.records = {}
        self.workers = asyncio.Semaphore(4)

    def prune(self):
        now = time.monotonic()
        for key, record in list(self.records.items()):
            if record["state"] != "running" and now >= record["deadline"]:
                del self.records[key]

    def preview(self, owner, body):
        self.prune()
        live = [p for p in self.records.values() if p["state"] in ("pending", "running")]
        if len(self.records) >= 256 or sum(p["owner"] == owner for p in live) >= 16:
            return 429, {"error": "too many pending plans"}
        items = body.get("items")
        if not isinstance(items, list) or not 1 <= len(items) <= 32:
            return 400, {"error": "expected 1 to 32 devices"}
        devices = {d["device_id"]: d for d in self.hub.list_devices(owner)}
        scope = []
        seen = set()
        for row in items:
            if not isinstance(row, dict) or set(row) - {
                    "device_id", "hostname", "command", "timeout", "mode", "effect", "retries"}:
                return 400, {"error": "invalid plan fields"}
            did = row.get("device_id")
            if not isinstance(did, str) or did not in devices:
                return 404, {"error": "device not found"}
            if did in seen:
                return 400, {"error": "only one operation per device per plan"}
            seen.add(did)
            device = devices[did]
            hostname = device["info"].get("hostname")
            if not hostname or row.get("hostname", hostname) != hostname:
                return 409, {"error": "hostname unavailable or changed", "device_id": did}
            cmd = row.get("command")
            effect = row.get("effect")
            timeout = row.get("timeout", 60)
            mode = row.get("mode", "current")
            retries = row.get("retries", 0)
            if not (isinstance(cmd, list) and cmd and all(isinstance(a, str) and "\x00" not in a for a in cmd)
                    and cmd[0] and type(timeout) in (int, float) and 0 < timeout <= 86400
                    and isinstance(effect, str) and 0 < len(effect.strip()) <= 512
                    and type(retries) is int and 0 <= retries <= 2
                    and mode in ("current", "normal", "admin", "desktop")):
                return 400, {"error": "invalid command, effect, mode, timeout or retries"}
            scope.append(dict(device_id=did, display_name=device["display_name"], hostname=hostname,
                              effect=effect, command=list(cmd), timeout=timeout, mode=mode, retries=retries))
        plan_id = "plan-" + secrets.token_hex(12)
        content = json.dumps([owner, plan_id, scope], ensure_ascii=False, sort_keys=True)
        digest = hashlib.sha256(content.encode()).hexdigest()
        record = dict(owner=owner, deadline=time.monotonic()+600, state="pending", digest=digest,
                      items=scope, plan_id=plan_id, results=[])
        self.records[plan_id] = record
        return 200, self.snapshot(record)

    def snapshot(self, record):
        results = record["results"]
        public = {k: record[k] for k in ("plan_id", "state", "digest", "items")}
        if record["state"] == "pending":
            public["expires_in"] = max(0, round(record["deadline"] - time.monotonic()))
        return dict(public, results=results, summary=dict(Counter(item["state"] for item in results)))

    def access(self, owner, plan_id, decision=None):
        self.prune()
        record = self.records.get(plan_id)
        if not record or record["owner"] != owner:
            return 404, {"error": "plan missing or expired"}
        if decision is None:
            return 200, self.snapshot(record)
        if record["state"] != "pending":
            return 409, {"error": "already decided"}
        if set(decision) != {"digest", "decision"} or decision["digest"] != record["digest"]:
            return 400, {"error": "plan digest mismatch"}
        if decision["decision"] == "取消":
            record["state"] = "cancelled"
        elif decision["decision"] == "确认":
            record["state"] = "running"
            record["results"] = [dict(device_id=item["device_id"], state="queued", attempts=0)
                                 for item in record["items"]]
            record["worker"] = asyncio.create_task(self._run(record))
        else:
            return 400, {"error": "expected 确认 or 取消"}
        return 200, self.snapshot(record)

    async def _run(self, record):
        await asyncio.gather(*(self._dispatch(record, item, result)
                               for item, result in zip(record["items"], record["results"])))
        record["state"] = "finished"
        record["deadline"] = time.monotonic() + 3600

    async def _dispatch(self, record, item, result):
        owner = record["owner"]
        did = item["device_id"]
        args = {k: item[k] for k in ("command", "timeout", "mode")}
        try:
            for attempt in range(item["retries"] + 1):
                async with self.workers:
                    if time.monotonic() >= record["deadline"]:
                        result.update(state="expired")
                        return
                    user = users.get_by_id(self.hub.db_path, owner)
                    if not user or not user["enabled"]:
                        result.update(state="denied")
                        return
                    conn = self.hub.conns.get(did)
                    if conn and (conn.info or {}).get("hostname") != item["hostname"]:
                        result.update(state="denied", error="hostname changed")
                        return
                    result.update(state="dispatching", attempts=attempt + 1)
                    code, answer = await self.hub.dispatch_task(did, "exec", args, owner)
                    self.hub.audit.log("plan_dispatch", actor=user["username"], actor_id=owner,
                                       target=did, target_owner_id=owner, ip="-",
                                       detail=record["plan_id"] + " " + str(answer.get("task_id", "")),
                                       result="ok" if code == 200 else "fail")
                # 409 without a task id is the only unambiguous pre-dispatch failure.
                if code != 409 or answer.get("task_id") or attempt == item["retries"]:
                    break
                await asyncio.sleep(2**attempt)
            if code != 200:
                result.update(state="offline" if code == 409 else "failed", error=answer.get("error"),
                              task_id=answer.get("task_id"))
                return
            task_id = answer["task_id"]
            result.update(task_id=task_id, state="running")
            deadline = time.monotonic() + item["timeout"] + 30
            while answer.get("state") in ("timeout", "dispatched", "queued"):
                if time.monotonic() > deadline:
                    result.update(state="unknown")
                    return
                await asyncio.sleep(1)
                answer = self.hub.get_task(task_id) or {}
            out = answer.get("result") or {}
            good = out.get("ok") and out.get("exit_code") == 0
            result.update(state="ok" if good else "failed", exit_code=out.get("exit_code"),
                          error=str(out.get("error") or answer.get("error") or "")[:512])
        except Exception as exc:
            result.update(state="unknown", error=type(exc).__name__)
