"""Single-Hub durable queue for explicit, device-local CI recipes and health checks."""

import asyncio
from contextlib import closing
import hashlib
import json
import logging
import re
import secrets
import sqlite3
import time
from collections import Counter

import user_store as users
from recipes import NAME

DONE = {"ok", "failed", "unknown", "cancelled", "blocked", "skipped", "timeout"}
ID = re.compile(r"[A-Za-z0-9_.:-]{1,96}")
LOG = logging.getLogger(__name__)


def number(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"expected integer {low} to {high}")
    return value


def token(value):
    if not isinstance(value, str) or not ID.fullmatch(value):
        raise ValueError("invalid identifier")
    return value


def summary(run):
    return {
        **{
            k: run[k]
            for k in (
                "id",
                "name",
                "state",
                "created",
                "updated",
                "due",
                "iteration",
                "count",
                "interval",
                "key",
            )
        },
        "summary": dict(Counter(s["state"] for s in run["steps"])),
    }


def report(run):
    return {
        **summary(run),
        "steps": [{k: v for k, v in step.items() if not k.startswith("_")} for step in run["steps"]],
        "history": run["history"],
    }


def run_devices(run):
    """Every device a run touches (union of all steps)."""
    return {
        s["device_id"]
        for s in run.get("steps") or []
        if isinstance(s, dict) and isinstance(s.get("device_id"), str)
    }


def in_scope(run, allowed_device_ids):
    """allowed_device_ids=None keeps the pre-0.9.0 behaviour (no extra narrowing)."""
    if allowed_device_ids is None:
        return True
    return run_devices(run) <= set(allowed_device_ids)


class Workflows:
    def __init__(self, hub):
        self.hub = hub
        self.active = {}
        self.pending = {}
        self.loop = None
        self.slots = asyncio.Semaphore(8)
        with closing(sqlite3.connect(hub.db_path)) as c, c:
            c.executescript("""
            CREATE TABLE IF NOT EXISTS workflow_runs (
              id TEXT PRIMARY KEY, owner INTEGER NOT NULL, request_key TEXT NOT NULL,
              state TEXT NOT NULL, updated REAL NOT NULL, payload TEXT NOT NULL,
              UNIQUE(owner,request_key)
            );
            CREATE INDEX IF NOT EXISTS workflow_recent ON workflow_runs(owner,updated);
            CREATE TABLE IF NOT EXISTS workflow_events (
              seq INTEGER PRIMARY KEY AUTOINCREMENT, owner INTEGER NOT NULL,
              stamp REAL NOT NULL, subject TEXT NOT NULL, kind TEXT NOT NULL, detail TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS event_owner ON workflow_events(owner,seq);
            """)
            for (payload,) in c.execute(
                "SELECT payload FROM workflow_runs WHERE state IN ('waiting','running','cancelling')"
            ):
                run = json.loads(payload)
                self.active[run["id"]] = run
        for run in self.active.values():
            for step in run["steps"]:
                if step["state"] == "sending":
                    # Crash between send and receipt: a repeat could run a build twice.
                    step.update(state="unknown", error="Hub restarted during submission")
                    self.save(run, "unknown", step["id"])

    def start(self):
        if self.loop is None or self.loop.done():
            self.loop = asyncio.create_task(self._drive())

    async def close(self):
        tasks = list(self.pending.values()) + ([self.loop] if self.loop else [])
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        self.loop = None

    def presence(self, conn, state):
        self.hub._x(
            "INSERT INTO workflow_events(owner,stamp,subject,kind,detail) VALUES(?,?,?,?,?)",
            (conn.owner_id, time.time(), conn.device_id, state, ""),
        )

    def authorized(self, run):
        """Work submitted by a temporary token needs that token for every new dispatch."""
        tid = run.get("_temp_token_id")
        return tid is None or users.temp_token_usable(self.hub.db_path, tid, "workflow")

    def save(self, run, event, detail=""):
        run["updated"] = time.time()
        with closing(sqlite3.connect(self.hub.db_path)) as c, c:
            c.execute(
                """INSERT INTO workflow_runs VALUES(?,?,?,?,?,?)
              ON CONFLICT(id) DO UPDATE SET state=excluded.state,updated=excluded.updated,payload=excluded.payload""",
                (run["id"], run["owner"], run["key"], run["state"], run["updated"], json.dumps(run)),
            )
            c.execute(
                "INSERT INTO workflow_events(owner,stamp,subject,kind,detail) VALUES(?,?,?,?,?)",
                (run["owner"], run["updated"], run["id"], event, detail),
            )

    def events(self, owner, after, allowed_device_ids=None):
        """Event stream cursor. allowed_device_ids=None keeps the original SQL exactly.

        With a device whitelist: presence events (subject = device id) are visible when
        that device is in scope; run events are visible when every step of that run is in
        scope; unknown subjects are hidden. ``cursor`` always moves to the highest scanned
        seq so the client neither stalls nor re-reads forever.
        """
        def select(after_seq):
            return self.hub._q(
                """SELECT seq,stamp,subject,kind,detail FROM workflow_events
                                 WHERE owner=? AND seq>? ORDER BY seq LIMIT 100""",
                (owner, after_seq),
            )

        if allowed_device_ids is None:
            rows = select(after)
            return {
                "events": [
                    dict(zip(("seq", "stamp", "subject", "kind", "detail"), r)) for r in rows
                ],
                "cursor": rows[-1][0] if rows else after,
            }
        allowed = set(allowed_device_ids)
        cursor, visible = after, []
        for _ in range(5):
            rows = select(cursor)
            if not rows:
                break
            batch_max = rows[-1][0]
            runs_visible = set()
            # Only run ids need a lookup; device ids are decided by the whitelist alone.
            runs_checked = {r[2] for r in rows if r[2] not in allowed}
            for i in range(0, len(runs_checked), 500):
                chunk = list(runs_checked)[i:i + 500]
                found = self.hub._q(
                    "SELECT payload FROM workflow_runs WHERE owner=? AND id IN (%s)"
                    % ",".join("?" for _ in chunk),
                    (owner, *chunk),
                )
                for (payload,) in found:
                    run = json.loads(payload)
                    if in_scope(run, allowed):
                        runs_visible.add(run["id"])
            cursor = batch_max
            for r in rows:
                if r[2] in allowed or r[2] in runs_visible:
                    visible.append(
                        dict(zip(("seq", "stamp", "subject", "kind", "detail"), r))
                    )
                    if len(visible) >= 100:
                        # Truncated mid-batch: resume right after the last returned event.
                        cursor = r[0]
                        break
            if len(visible) >= 100 or len(rows) < 100:
                break
        return {"events": visible, "cursor": cursor}

    def route(self, owner, method, path, query, body, allowed_device_ids=None,
              temp_token_id=None):
        try:
            if path == "/api/work/preview" and method == "POST":
                return self.submit(owner, body, preview=True,
                                   allowed_device_ids=allowed_device_ids)
            if path == "/api/work":
                if method == "GET":
                    limit = 100 if allowed_device_ids is None else 500
                    rows = self.hub._q(
                        "SELECT payload FROM workflow_runs WHERE owner=? "
                        "ORDER BY updated DESC LIMIT %d" % limit,
                        (owner,),
                    )
                    runs = [json.loads(r[0]) for r in rows]
                    if allowed_device_ids is not None:
                        runs = [run for run in runs if in_scope(run, allowed_device_ids)][:100]
                    return 200, {"runs": [summary(run) for run in runs]}
                if method == "POST":
                    return self.submit(owner, body, allowed_device_ids=allowed_device_ids,
                                       temp_token_id=temp_token_id)
            if path == "/api/work/events" and method == "GET":
                after = number(int(query.get("after", ["0"])[0]), 0, 2**63 - 1)
                return 200, self.events(owner, after, allowed_device_ids)
            rid = path.removeprefix("/api/work/")
            rows = self.hub._q("SELECT payload FROM workflow_runs WHERE id=? AND owner=?", (rid, owner))
            if rows:
                run = self.active.get(rid) or json.loads(rows[0][0])
                if not in_scope(run, allowed_device_ids):
                    # 越权 run 与不存在同形，先于 method 分支（cancel 也不改状态/不写事件）
                    return 404, {"error": "workflow not found"}
                if method == "GET":
                    return 200, report(run)
                if method == "POST" and body == {"action": "cancel"}:
                    if rid in self.active and run["state"] != "cancelling":
                        run["state"] = "cancelling"
                        for step in run["steps"]:
                            step.pop("_next", None)
                        self.save(run, "cancelling")
                    return 200, report(run)
        except (ValueError, TypeError, IndexError) as exc:
            return 400, {"error": str(exc)[:200]}
        return 404, {"error": "workflow not found"}

    def submit(self, owner, body, *, preview=False, allowed_device_ids=None,
               temp_token_id=None):
        if not isinstance(body, dict) or set(body) - {
            "name",
            "key",
            "steps",
            "delay",
            "interval",
            "count",
            "ttl",
        }:
            raise ValueError("unexpected workflow fields")
        key = token(body.get("key"))
        digest = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
        prior = self.hub._q(
            "SELECT payload FROM workflow_runs WHERE owner=? AND request_key=?", (owner, key)
        )
        if prior:
            existing = json.loads(prior[0][0])
            if digest != existing["digest"]:
                return 409, {"error": "request key reused with different data"}
            if not in_scope(existing, allowed_device_ids):
                return 404, {"error": "workflow not found"}
            active = self.active.get(existing["id"])
            if (temp_token_id is None and not preview and active
                    and active.get("_temp_token_id") is not None):
                # The account owner resubmitted the same work and now vouches for it.
                active["_temp_token_id"] = None
                self.save(active, "owner_adopted")
            return 200, report(active or existing)
        if sum(r["owner"] == owner for r in self.active.values()) >= 64:
            return 429, {"error": "too many active workflows"}
        steps = body.get("steps")
        if not isinstance(steps, list) or not 1 <= len(steps) <= 32:
            raise ValueError("expected 1 to 32 steps")
        name = body.get("name", key)
        if not isinstance(name, str) or not 1 <= len(name.strip()) <= 100:
            raise ValueError("invalid name")
        count = number(body.get("count", 1), 1, 365)
        interval = number(body.get("interval", 0), 60 if count > 1 else 0, 31536000)
        due = time.time() + number(body.get("delay", 0), 0, 31536000)
        ttl = number(body.get("ttl", 86400), 1, 604800)
        run = dict(
            id="run-" + secrets.token_hex(12),
            owner=owner,
            name=name,
            key=key,
            digest=digest,
            state="waiting",
            created=time.time(),
            due=due,
            ttl=ttl,
            steps=[],
            history=[],
            count=count,
            interval=interval,
            iteration=1,
            _temp_token_id=temp_token_id,
        )
        known = set()
        for row in steps:
            if not isinstance(row, dict) or set(row) - {
                "id",
                "device_id",
                "recipe",
                "after",
                "when",
                "retries",
                "digest",
                "limits",
            }:
                raise ValueError("unexpected step fields")
            sid, did, recipe = (token(row.get(k)) for k in ("id", "device_id", "recipe"))
            after = row.get("after", [])
            when = row.get("when", "success")
            if (
                sid in known
                or not NAME.fullmatch(recipe)
                or not isinstance(after, list)
                or len(after) > 31
                or any(not isinstance(k, str) or k not in known for k in after)
            ):
                raise ValueError("unique step id and earlier dependencies required")
            if when not in ("success", "failure", "always") or (when == "failure" and not after):
                raise ValueError("invalid dependency condition")
            known.add(sid)
            if allowed_device_ids is not None and did not in set(allowed_device_ids):
                # 越权设备与设备不存在同形；此处尚未写任何 run/event
                return 404, {"error": "device missing or disabled"}
            target = self.target(owner, did, recipe)
            if not target:
                return 404, {"error": "device missing or disabled"}
            identity, info = target
            spec = self.spec(info, recipe)
            if not spec or row.get("digest", spec["digest"]) != spec["digest"]:
                raise ValueError(f"unknown or changed recipe: {recipe}")
            retries = number(row.get("retries", 0), 0, 3)
            if (retries or count > 1) and spec.get("repeatable") is not True:
                raise ValueError("device has not declared this recipe repeatable")
            limits = row.get("limits", {})
            if (
                not isinstance(limits, dict)
                or (limits and recipe != "health")
                or set(limits) - {"min_disk_gb", "max_memory_percent", "max_cpu_percent"}
            ):
                raise ValueError("invalid health check limits")
            for metric, value in limits.items():
                number(value, 0, 10**7 if metric == "min_disk_gb" else 100)
            run["steps"].append(
                dict(
                    id=sid,
                    limits=limits,
                    device_id=did,
                    recipe=recipe,
                    version=spec.get("version"),
                    digest=spec["digest"],
                    after=after,
                    when=when,
                    retries=retries,
                    attempts=0,
                    _identity=identity,
                    state="waiting",
                )
            )
        if preview:
            return 200, {"valid": True}
        self.save(run, "submitted", name)
        self.active[run["id"]] = run
        self.start()
        return 200, report(run)

    def target(self, owner, did, recipe):
        rows = self.hub._q(
            "SELECT key_hash, info_json FROM devices WHERE device_id=? AND owner_id=? AND enabled=1",
            (did, owner),
        )
        if not rows:
            return None
        key, blob = rows[0]
        info = json.loads(blob)
        context = info.get("execution")
        context = context if isinstance(context, dict) else {}
        identity = (
            [key]
            if recipe == "health"
            else [key, info.get("hostname"), context.get("user"), context.get("elevated")]
        )
        return hashlib.sha256(json.dumps(identity).encode()).hexdigest(), info

    @staticmethod
    def spec(info, recipe):
        if recipe == "health":
            return dict(version="1", digest="health-v1", repeatable=True)
        catalog = info.get("recipes")
        spec = catalog.get(recipe) if isinstance(catalog, dict) else None
        if (
            isinstance(spec, dict)
            and re.fullmatch("[0-9a-f]{64}", str(spec.get("digest")))
            and type(spec.get("timeout")) is int
            and 1 <= spec["timeout"] <= 86400
        ):
            return spec

    async def _drive(self):
        while True:
            for rid, run in list(self.active.items()):
                if rid not in self.pending and (
                    run["state"] == "cancelling"
                    or run["due"] <= time.time()
                    or not self.authorized(run)
                ):
                    self.pending[rid] = asyncio.create_task(self._tick(run))
            await asyncio.sleep(0.5)

    async def _tick(self, run):
        try:
            user = users.get_by_id(self.hub.db_path, run["owner"])
            disabled = not user or not user["enabled"]
            authorized = self.authorized(run)
            states = {s["id"]: s["state"] for s in run["steps"]}
            ready = []
            for s in run["steps"]:
                if s["state"] in DONE:
                    continue
                if disabled:
                    s.update(state="unknown" if s.get("job_id") else "blocked", error="account disabled")
                elif run["state"] == "cancelling":
                    if s.get("job_id"):
                        ready.append(s)
                    else:
                        s["state"] = "cancelled"
                elif s.get("job_id"):
                    if s.get("_next", 0) <= time.time() or time.time() > s["_deadline"]:
                        ready.append(s)
                elif not authorized:
                    # A job already running on the device (above) is followed to its end.
                    self.deny(run, s)
                elif time.time() > run["due"] + run["ttl"]:
                    s.update(state="timeout", error="queue deadline exceeded")
                elif (
                    s["state"] == "offline"
                    and not self.hub.conns.get(s["device_id"])
                    and s.get("_check", 0) > time.time()
                ):
                    continue
                elif all(states[k] in DONE for k in s["after"]):
                    deps = [states[k] for k in s["after"]]
                    if s["when"] == "success" and any(x != "ok" for x in deps):
                        s["state"] = "blocked"
                    elif s["when"] == "failure" and not any(x in ("failed", "timeout") for x in deps):
                        s["state"] = "skipped"
                    elif s.get("_next", 0) <= time.time():
                        ready.append(s)
            if ready:
                if run["state"] == "waiting":
                    run["state"] = "running"
                    self.save(run, "running")
                await asyncio.gather(*(self._step(run, s) for s in ready))
            if all(s["state"] in DONE for s in run["steps"]):
                self._finish(run, disabled)
            elif any(states[s["id"]] != s["state"] for s in run["steps"] if s not in ready):
                self.save(run, "progress")
        except Exception:
            LOG.exception("Workflow %s tick failed", run["id"])
        finally:
            self.pending.pop(run["id"], None)

    @staticmethod
    def deny(run, s):
        s.update(state="blocked", error=users.temp_token_stopped(run["_temp_token_id"]), _revoked=True)

    def _finish(self, run, disabled):
        statuses = {s["state"] for s in run["steps"]}
        revoked = any(s.get("_revoked") for s in run["steps"])
        cancelling = run["state"] == "cancelling"
        outcome = (
            "unknown"
            if "unknown" in statuses
            else "cancelled"
            if "cancelled" in statuses
            else "blocked"
            if revoked
            else "failed"
            if statuses - {"ok", "skipped"}
            else "ok"
        )
        run["history"].append(
            dict(
                iteration=run["iteration"],
                state=outcome,
                time=time.time(),
                summary=summary(run)["summary"],
            )
        )
        if not disabled and not cancelling and not revoked and outcome != "unknown" and run["iteration"] < run["count"]:
            run.update(
                iteration=run["iteration"] + 1, state="waiting", due=time.time() + run["interval"]
            )
            for s in run["steps"]:
                for field in (
                    "error",
                    "output",
                    "job_id",
                    "exit_code",
                    "_next",
                    "_deadline",
                    "task_id",
                    "_cancel_next",
                    "_check",
                    "_start",
                ):
                    s.pop(field, None)
                s.update(state="waiting", attempts=0)
            self.save(run, "iteration_" + outcome)
            return
        run["state"] = outcome
        self.save(run, outcome, run["name"])
        self.active.pop(run["id"], None)
        if revoked:
            self.hub.log_temp_token_stop(run["owner"], run["_temp_token_id"], run["id"])

    async def _step(self, run, s):
        async with self.slots:
            before = s["state"]
            try:
                await self._advance(run, s)
            except Exception as exc:
                LOG.exception("Workflow step failed")
                s.update(state="unknown", error=type(exc).__name__)
            if s.pop("_sent", False) or s["state"] != before:
                self.save(run, "step_" + s["state"], s["id"])

    async def _advance(self, run, s):
        owner, did = run["owner"], s["device_id"]
        job = s.get("job_id")
        # Slot acquisition can yield to cancellation, revocation or a queue deadline.
        user = users.get_by_id(self.hub.db_path, owner)
        if not user or not user["enabled"]:
            s.update(state="unknown" if job else "blocked", error="account disabled")
            return
        if not job and time.time() > run["due"] + run["ttl"]:
            s.update(state="timeout", error="queue deadline exceeded")
            return
        if not job and run["state"] != "cancelling" and not self.authorized(run):
            self.deny(run, s)
            return
        target = self.target(owner, did, s["recipe"])
        if not target or target[0] != s["_identity"]:
            s.update(state="unknown" if job else "blocked", error="device disabled or identity changed")
            return
        info = target[1]
        now = time.time()
        if job and now > s["_deadline"]:
            s.update(state="unknown", error="job result unavailable")
            return
        conn = self.hub.conns.get(did)
        if not conn or conn.owner_id != owner or now - conn.last_seen > 90:
            if not job:
                s.update(state="offline", _check=now + 10)
            else:
                s["_next"] = now + 2
            return
        if job:
            if now < s.get("_next", 0) and run["state"] != "cancelling":
                return
            if run["state"] == "cancelling":
                if now < s.get("_cancel_next", 0):
                    return
                s["_cancel_next"] = now + 5
                code, reply = await self.hub.dispatch_task(did, "cancel_job", {"job_id": job}, owner)
                result = reply.get("result", {})
            else:
                code, result = await self.hub.poll_job(did, owner, job)
            if code != 200 or not result or result.get("status") == "running":
                s["_next"] = now + min(10, 1 + int(max(0, now - s["_start"]) / 30))
                return
            if not result.get("ok") or result.get("job_id") != job:
                s.update(state="unknown", error="device lost job state")
                return
            status = result.get("status")
            if status == "failed" and s["attempts"] <= s["retries"] and run["state"] != "cancelling":
                s.pop("job_id")
                s.update(state="retry", _next=now + 2 ** s["attempts"])
                return
            s.update(
                state={
                    "finished": "ok",
                    "failed": "failed",
                    "timeout": "timeout",
                    "cancelled": "cancelled",
                }.get(status, "unknown"),
                exit_code=result.get("exit_code"),
                output={k: str(result.get(k, ""))[:4096] for k in ("stdout", "stderr")},
            )
            return
        if run["state"] == "cancelling":
            s.update(state="cancelled")
            return
        spec = self.spec(info, s["recipe"])
        if not spec or spec["digest"] != s["digest"]:
            s.update(state="blocked", error="recipe changed")
            return
        if s["recipe"] == "health":
            keys = ("client_version", "health", "disk_free_gb", "platform", "arch", "cpu_count")
            health = info.get("health") or {}
            violations = []
            for limit, threshold in s.get("limits", {}).items():
                value = (
                    info.get("disk_free_gb")
                    if limit == "min_disk_gb"
                    else health.get(limit.removeprefix("max_"))
                )
                if type(value) not in (int, float):
                    violations.append(limit + ": unavailable")
                elif value < threshold if limit == "min_disk_gb" else value > threshold:
                    violations.append(f"{limit}: {value} (limit {threshold})")
            if violations and s["attempts"] < s["retries"]:
                s.update(state="retry", attempts=s["attempts"] + 1, _next=now + 20)
                return
            s.update(
                state="failed" if violations else "ok",
                attempts=s["attempts"] + 1,
                output={k: info[k] for k in keys if k in info},
            )
            if violations:
                s["error"] = ", ".join(violations)
            return
        s.update(state="sending", _sent=True)
        self.save(run, "sending", s["id"])
        code, reply = await self.hub.dispatch_task(
            did, "start_job", {"recipe": s["recipe"], "digest": s["digest"]}, owner
        )
        result = reply.get("result") or {}
        if code == 409 and not reply.get("task_id"):
            s.update(state="offline")
        elif result.get("error_code") == "concurrency_limit":
            s.update(state="busy", _next=now + 2)
        elif code != 200 or not result:
            s.update(state="unknown", error="submission unconfirmed", task_id=reply.get("task_id"))
        elif not result.get("ok") or not result.get("job_id"):
            s.update(state="failed", error=str(result.get("error", "launch rejected"))[:300])
        else:
            s.update(
                state="running",
                task_id=reply["task_id"],
                job_id=result["job_id"],
                attempts=s["attempts"] + 1,
                _deadline=now + spec["timeout"] + 600,
                _start=now,
            )
