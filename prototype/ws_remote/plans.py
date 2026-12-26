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

    def preview(self, owner, body, allowed_device_ids=None):
        self.prune()
        live = [p for p in self.records.values() if p["state"] in ("pending", "running")]
        if len(live) >= 256 or sum(p["owner"] == owner for p in live) >= 16:
            return 429, {"error": "too many pending plans"}
        items = body.get("items")
        if not isinstance(items, list) or not 1 <= len(items) <= 32:
            return 400, {"error": "expected 1 to 32 operations"}
        devices = {d["device_id"]: d for d in self.hub.list_devices(owner)}
        if allowed_device_ids is not None:
            # 越权设备等同于不存在：下方统一 404 device not found
            allowed = set(allowed_device_ids)
            devices = {k: v for k, v in devices.items() if k in allowed}
        scope = []
        for row in items:
            if not isinstance(row, dict) or set(row) - {
                    "device_id", "hostname", "command", "timeout", "mode", "effect", "retries"}:
                return 400, {"error": "invalid plan fields"}
            did = row.get("device_id")
            if not isinstance(did, str) or did not in devices:
                return 404, {"error": "device not found"}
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
        history = [key for key, p in self.records.items()
                   if p["owner"] == owner and p["state"] in ("cancelled", "finished")]
        for key in history[:-31]:
            del self.records[key]
        self.records[plan_id] = record
        return 200, self.snapshot(record)

    def snapshot(self, record):
        results = record["results"]
        public = {k: record[k] for k in ("plan_id", "state", "digest", "items")}
        if record["state"] == "pending":
            public["expires_in"] = max(0, round(record["deadline"] - time.monotonic()))
        return dict(public, results=results, summary=dict(Counter(item["state"] for item in results)))

    def access(self, owner, plan_id, decision=None, allowed_device_ids=None, temp_token_id=None):
        self.prune()
        record = self.records.get(plan_id)
        if not record or record["owner"] != owner:
            return 404, {"error": "plan missing or expired"}
        if allowed_device_ids is not None:
            allowed = set(allowed_device_ids)
            if any(item["device_id"] not in allowed for item in record["items"]):
                # 计划含越权设备：整单按不存在处理（GET/确认/取消一律 404，only 也绕不过）
                return 404, {"error": "plan missing or expired"}
        if decision is None:
            return 200, self.snapshot(record)
        if record["state"] != "pending":
            return 409, {"error": "already decided"}
        if set(decision) - {"digest", "decision", "only"} or decision.get("digest") != record["digest"]:
            return 400, {"error": "plan digest mismatch"}
        selected = {row["device_id"] for row in record["items"]}
        if "only" in decision:
            only = decision["only"]
            if (decision.get("decision") != "确认" or not isinstance(only, list) or not only
                    or any(not isinstance(did, str) or did not in selected for did in only)):
                return 400, {"error": "selection must be a nonempty subset of the previewed devices"}
            selected = set(only)
        if decision.get("decision") == "取消":
            record["state"] = "cancelled"
        elif decision.get("decision") == "确认":
            record["state"] = "running"
            # Whoever approves the plan vouches for every step, not whoever previewed it.
            record["temp_token_id"] = temp_token_id
            # The consent deadline limits decisions, not time already-approved work spends in the queue.
            record["results"] = [
                dict(device_id=item["device_id"], index=i, attempts=0,
                     state="queued" if item["device_id"] in selected else "skipped")
                for i, item in enumerate(record["items"])
            ]
            record["worker"] = asyncio.create_task(self._run(record))
        else:
            return 400, {"error": "expected 确认 or 取消"}
        return 200, self.snapshot(record)

    async def _run(self, record):
        groups = {}
        for item, result in zip(record["items"], record["results"]):
            if result["state"] == "queued":
                groups.setdefault(item["device_id"], []).append((item, result))

        async def run_in_order(steps):
            proceed = True
            for item, result in steps:
                if not proceed:
                    result.update(state="blocked", error="previous step did not succeed")
                    continue
                await self._dispatch(record, item, result)
                proceed = result["state"] == "ok"

        await asyncio.gather(*(run_in_order(steps) for steps in groups.values()))
        record["state"] = "finished"
        record["deadline"] = time.monotonic() + 3600

    async def _dispatch(self, record, item, result):
        owner = record["owner"]
        did = item["device_id"]
        tid = record.get("temp_token_id")
        args = {k: item[k] for k in ("command", "timeout", "mode")}
        # Only a submitted, digest-bound decision for this exact step acknowledges yellow risk.
        # Device-local red confirmation is independent and cannot be satisfied by this flag.
        args["ack_risk"] = True
        try:
            for attempt in range(item["retries"] + 1):
                async with self.workers:
                    user = users.get_by_id(self.hub.db_path, owner)
                    if not user or not user["enabled"]:
                        result.update(state="denied")
                        return
                    if tid is not None and not users.temp_token_usable(self.hub.db_path, tid, "plans"):
                        result.update(state="denied", error=users.temp_token_stopped(tid))
                        if not record.get("stop_logged"):
                            record["stop_logged"] = True
                            self.hub.log_temp_token_stop(owner, tid, record["plan_id"])
                        return
                    conn = self.hub.conns.get(did)
                    if conn and (conn.info or {}).get("hostname") != item["hostname"]:
                        result.update(state="denied", error="hostname changed")
                        return
                    result.update(state="dispatching", attempts=attempt + 1)
                    code, answer = await self.hub.dispatch_task(did, "exec", args, owner)
                    self.hub.audit.log("plan_dispatch", actor=user["username"], actor_id=owner,
                                       target=did, target_owner_id=owner, ip="-",
                                       detail=users.temp_token_detail(
                                           tid, record["plan_id"] + " " + str(answer.get("task_id", ""))),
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
