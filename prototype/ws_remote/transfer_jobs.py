"""Durable device-to-device jobs. The Hub handles signalling and opaque relay frames."""

import asyncio
import hashlib
import ipaddress
import json
import logging
import os
import re
import secrets
import sqlite3
import time
from contextlib import closing
from dataclasses import dataclass, field

import user_store as users
from transfer_paths import ROUTES, Pair, Routes


def endpoint(value, devices):
    if not isinstance(value, dict):
        raise ValueError("expected {device_id, path}")
    name, path = value.get("device_id"), value.get("path")
    if (
        not isinstance(name, str)
        or not name
        or not isinstance(path, str)
        or not path.strip()
        or len(path) > 4096
        or "\0" in path
    ):
        raise ValueError("invalid device or path")
    aliases = {"home": ("家里的电脑", "家里电脑"), "company": ("公司的电脑", "公司电脑")}
    key = name.casefold()
    matches = [d for d in devices if d["device_id"] == name] or [
        d for d in devices if d["display_name"].casefold() == key
    ]
    if not matches:
        matches = [
            d
            for d in devices
            if d["display_name"] in aliases.get(key, ())
            or (key == "mac" and d["platform"].lower() in ("mac", "macos", "darwin"))
        ]
    if len(matches) != 1 or not matches[0]["enabled"]:
        raise ValueError(f"设备不存在、已停用或重名，请用设备 ID：{name[:80]}")
    return {"device_id": matches[0]["device_id"], "path": path}


def public(job):
    return {k: v for k, v in job.items() if not k.startswith("_")}


def job_devices(job):
    """A job touches exactly these devices: source + target device ids."""
    return {
        d["device_id"]
        for d in (job.get("source"), job.get("target"))
        if isinstance(d, dict) and isinstance(d.get("device_id"), str)
    }


def in_scope(job, allowed_device_ids):
    """allowed_device_ids=None keeps the pre-0.9.0 behaviour (no extra narrowing)."""
    if allowed_device_ids is None:
        return True
    return job_devices(job) <= set(allowed_device_ids)


def stun_url():
    """Only a deployment-supplied STUN endpoint may be advertised to peers."""
    url = os.environ.get("TW_STUN_URL", "").strip()
    match = re.fullmatch(r"stun:[a-zA-Z0-9.-]{1,253}(?::([0-9]{1,5}))?", url)
    return url if match and 0 < int(match[1] or 3478) <= 65535 else None


def candidate_stats(msg):
    """Summarize the UDP candidates in memory. Never persist addresses or SDP."""
    stats = dict(host4=0, global6=0, local6=0, srflx=0, stun="unknown", mapping="unknown")
    if msg.get("stun") in ("configured", "off"):
        stats["stun"] = msg["stun"]
    sdp = msg["signal"].get("sdp")
    mappings = set()
    for line in sdp.splitlines() if isinstance(sdp, str) else ():
        if not line.startswith("a=candidate:"):
            continue
        c = line.split()
        if len(c) < 8 or c[2].lower() != "udp" or c[6] != "typ":
            continue
        try:
            ip = ipaddress.ip_address(c[4])
            port = int(c[5])
            if not 0 < port <= 65535:
                continue
            if c[7] == "host":
                key = "host4" if ip.version == 4 else "global6" if ip.is_global else "local6"
                stats[key] += 1
            elif c[7] == "srflx" and ip.version == 4:
                stats["srflx"] += 1
                attrs = dict(zip(c[8::2], c[9::2]))
                related = ipaddress.ip_address(attrs.get("raddr", ""))
                original = int(attrs.get("rport", "0"))
                if related.is_unspecified or not 0 < original <= 65535:
                    continue
                if original != port:
                    mappings.add("translated")
                elif related == ip and ip.is_global:
                    mappings.add("public")
                elif related != ip:
                    mappings.add("port_preserved")
        except ValueError:
            # The endpoint owns SDP validation. Diagnostics must not affect forwarding.
            continue
    if msg.get("mapping") in ("stable", "varies"):
        stats["mapping"] = msg["mapping"]
    elif len(mappings) == 1:
        stats["mapping"] = mappings.pop()
    if stats["stun"] == "unknown" and stats["srflx"]:
        stats["stun"] = "configured"
    return stats


@dataclass
class Attempt:
    job: dict
    peers: dict
    mode: str
    nonce: str = field(default_factory=lambda: secrets.token_hex(16))
    last: float = field(default_factory=time.monotonic)
    ready: set = field(default_factory=set)
    signaled: set = field(default_factory=set)
    handshake_start: float | None = None
    v2: bool = False
    pair: Pair | None = None
    reuse_id: str | None = None
    reserved: set = field(default_factory=set)
    preferred: str | None = None
    data_start: float | None = None
    reused: bool = False
    quic: bool = False
    path_sent: bool = False

    def configure(self, routes):
        self.v2 = self.mode != "cleanup" and all(
            c.info.get("file_protocol") == 2 for c in self.peers.values()
        )
        if not self.v2:
            return {}
        if self.mode != "direct":
            return {"protocol": 2}
        self.pair = routes.pair(self.peers)
        self.quic = not self.job.get("_webrtc") and all(
            c.info.get("file_quic") == 1 for c in self.peers.values()
        )
        transport = "quic" if self.quic else "webrtc"
        self.job["diagnostics"]["transport"] = transport
        if self.job.get("_webrtc"):
            self.job["diagnostics"]["quic_failure"] = self.job["_webrtc"]
        self.reuse_id, self.preferred, streams = self.pair.acquire(
            self.peers["source"].device_id, time.monotonic(), fresh=self.job.get("_fresh", False), transport=transport
        )
        return dict(protocol=2, transport=transport, pair_id=self.pair.id, reuse_id=self.reuse_id,
                    preferred=self.preferred, streams=streams)

    def sample(self, msg):
        diag = self.job["diagnostics"]
        first = msg.get("first_payload_ms")
        if type(first) is int and 0 <= first < 2**53:
            diag["first_payload_ms"] = first
        packets, retries = msg.get("packets"), msg.get("retransmits")
        if (type(packets) is int and type(retries) is int
                and 0 <= retries <= packets < 2**63 and packets):
            diag.update(packets=packets, retransmits=retries,
                        retransmit_ppm=round(retries * 1_000_000 / packets))
        rtt = msg.get("rtt_ms")
        if type(rtt) is int and 0 <= rtt <= 60000:
            diag["rtt_ms"] = rtt

    def complete_stats(self):
        if not self.pair or self.data_start is None:
            return
        elapsed = time.monotonic() - self.data_start
        j = self.job
        diag = j["diagnostics"]
        diag["data_ms"] = round(elapsed * 1000)
        if j.get("wire_bytes", 0) >= 256 * 1024 and not j.get("limit_bps") and elapsed > 0:
            diag["goodput_bps"] = round(j["wire_bytes"] / elapsed)

    def finish_handshake(self, error=None):
        if self.mode != "direct":
            return
        diag = self.job["diagnostics"]
        if "handshake_ms" in diag:
            if error:
                diag["reason"] = "interrupted"
            return
        if self.handshake_start is not None:
            diag["handshake_ms"] = round((time.monotonic() - self.handshake_start) * 1000)
        if not error:
            return
        if "TimeoutError" not in error:
            diag["reason"] = "network"
        elif len(self.signaled) < 2:
            diag["reason"] = "signal_timeout"
        else:
            mapped = sum(bool(diag[r]["srflx"]) for r in self.signaled)
            diag["reason"] = ("no_mapping", "one_mapping", "ice_timeout")[mapped]

    async def send(self, role, op, /, **kw):
        await asyncio.wait_for(
            self.peers[role].ws.send(
                json.dumps(dict(type="xfer", id=self.job["id"], attempt=self.nonce, op=op, **kw))
            ),
            10,
        )


class TransferJobs:
    def __init__(self, hub):
        self.hub = hub
        self.live = {}
        self.attempts = {}
        self.routes = Routes()
        self.loop = None
        self.wake = asyncio.Event()
        hub._x("""CREATE TABLE IF NOT EXISTS transfer_jobs(
            id TEXT PRIMARY KEY,owner INTEGER NOT NULL,state TEXT NOT NULL,updated REAL NOT NULL,
            request_key TEXT, pending INTEGER NOT NULL,payload TEXT NOT NULL)""")
        hub._x("CREATE INDEX IF NOT EXISTS transfer_owner ON transfer_jobs(owner,updated)")
        for (payload,) in hub._q("SELECT payload FROM transfer_jobs WHERE pending=1"):
            j = json.loads(payload)
            self.live[j["id"]] = j
            if j["state"] == "running":
                self.save(j, state="queued", speed_bps=0, error="Hub restarted", _started=False)

    def start(self):
        if not self.loop or self.loop.done():
            self.loop = asyncio.create_task(self.drive())
        self.wake.set()

    async def close(self):
        if self.loop:
            self.loop.cancel()
            await asyncio.gather(self.loop, return_exceptions=True)
            self.loop = None
        for a in list(self.attempts.values()):
            await self.stop(a)

    def save(self, j, **changes):
        j.update(changes, updated=time.time())
        pending = (
            j["state"] in ("queued", "running", "paused")
            or j["cleanup_pending"]
            or j.get("_retain", 0) > 0
        )
        self.hub._x(
            "UPDATE transfer_jobs SET state=?,updated=?,pending=?,payload=? WHERE id=?",
            (j["state"], j["updated"], int(pending), json.dumps(j), j["id"]),
        )
        if not pending:
            self.live.pop(j["id"], None)

    def authorized(self, j):
        """A queued job submitted by a temporary token needs that token to start."""
        tid = j.get("_temp_token_id")
        return tid is None or users.temp_token_usable(self.hub.db_path, tid, "transfer")

    def adopt(self, jobs, temp_token_id):
        """The account owner resubmitted these jobs and now vouches for them."""
        for j in jobs if temp_token_id is None else ():
            live = self.live.get(j["id"])
            if live and live.get("_temp_token_id") is not None:
                self.save(live, _temp_token_id=None)

    def identity(self, owner, did):
        rows = self.hub._q(
            "SELECT key_hash FROM devices WHERE device_id=? AND owner_id=? AND enabled=1", (did, owner)
        )
        return rows[0][0] if rows else None

    def submit(self, owner, body, allowed_device_ids=None, temp_token_id=None):
        devices = self.hub.list_devices(owner)
        if allowed_device_ids is not None:
            # 越权设备等同于不存在：endpoint() 抛「设备不存在…」，与设备不存在同形
            allowed = set(allowed_device_ids)
            devices = [d for d in devices if d["device_id"] in allowed]
        source = endpoint(body.get("source"), devices)
        targets = body.get("targets")
        if not isinstance(targets, list) or not 1 <= len(targets) <= 32:
            raise ValueError("expected 1–32 targets")
        targets = [endpoint(t, devices) for t in targets]
        if source in targets or len({(t["device_id"], t["path"]) for t in targets}) != len(targets):
            raise ValueError("duplicate target or same source and target")
        route = body.get("route", "auto")
        key = body.get("key") or None
        limit = body.get("limit_bps", 0)
        if (
            route not in ("auto", "direct", "relay")
            or type(limit) is not int
            or limit < 0
            or limit > 2**50
        ):
            raise ValueError("invalid route or limit_bps")
        if key is not None and (not isinstance(key, str) or len(key) > 128):
            raise ValueError("invalid key")
        common = dict(
            source=source,
            overwrite=body.get("overwrite") is True,
            limit_bps=limit,
            requested_route=route,
            ack_risk=body.get("ack_risk") is True,
        )
        digest = hashlib.sha256(json.dumps([common, targets], sort_keys=True).encode()).hexdigest()
        if key:
            old = self.hub._q(
                "SELECT payload FROM transfer_jobs WHERE owner=? AND request_key=? ORDER BY rowid",
                (owner, key),
            )
            if old:
                jobs = [json.loads(row[0]) for row in old]
                if jobs[0]["_digest"] != digest:
                    raise ValueError("request key reused with different data")
                self.adopt(jobs, temp_token_id)
                return jobs
        jobs = []
        now = time.time()
        for t in targets:
            existing = next(
                (
                    j
                    for j in self.live.values()
                    if j["_owner"] == owner
                    and j["target"] == t
                    and j["state"] in ("running", "queued", "paused")
                ),
                None,
            )
            if existing:
                if not key and existing["_digest"] == digest and existing["source"] == source:
                    jobs.append(existing)
                    continue
                raise ValueError("目标已有传输任务")
            ids = {d["device_id"]: self.identity(owner, d["device_id"]) for d in (source, t)}
            jobs.append(
                dict(
                    common,
                    id="tx-" + secrets.token_hex(12),
                    target=t,
                    state="queued",
                    key=key,
                    route=None,
                    bytes=0,
                    total=0,
                    speed_bps=0,
                    relay_bytes=0,
                    error="",
                    verified=False,
                    attempts=0,
                    cleanup_pending=False,
                    created=now,
                    updated=now,
                    _owner=owner,
                    _identities=ids,
                    _digest=digest,
                    _expires=now + 86400,
                    _temp_token_id=temp_token_id,
                )
            )
        with closing(sqlite3.connect(self.hub.db_path)) as db, db:
            for j in jobs:
                if j["id"] not in self.live:
                    db.execute(
                        "INSERT INTO transfer_jobs VALUES(?,?,?,?,?,1,?)",
                        (j["id"], owner, "queued", now, key, json.dumps(j)),
                    )
        self.live.update((j["id"], j) for j in jobs)
        self.adopt(jobs, temp_token_id)
        self.start()
        return jobs

    def route(self, owner, method, path, body, allowed_device_ids=None, temp_token_id=None):
        parts = path.strip("/").split("/")[2:]
        if method == "POST" and not isinstance(body, dict):
            return 400, {"error": "invalid request"}
        try:
            if not parts:
                if method == "POST":
                    return 200, {"transfers": [
                        public(j) for j in self.submit(
                            owner, body, allowed_device_ids=allowed_device_ids,
                            temp_token_id=temp_token_id)]}
                if method == "GET":
                    limit = 100 if allowed_device_ids is None else 500
                    rows = self.hub._q(
                        "SELECT payload FROM transfer_jobs WHERE owner=? "
                        "ORDER BY updated DESC,rowid DESC LIMIT %d" % limit,
                        (owner,),
                    )
                    jobs = [json.loads(r[0]) for r in rows]
                    if allowed_device_ids is not None:
                        jobs = [j for j in jobs if in_scope(j, allowed_device_ids)][:100]
                    return 200, {"transfers": [public(j) for j in jobs]}
            if parts:
                rows = self.hub._q(
                    "SELECT payload FROM transfer_jobs WHERE owner=? AND id=?", (owner, parts[0])
                )
                if rows:
                    j = self.live.get(parts[0]) or json.loads(rows[0][0])
                    if not in_scope(j, allowed_device_ids):
                        # 越权任务与不存在同形，且先于任何状态机分支（不改状态）
                        return 404, {"error": "transfer not found"}
                    if len(parts) == 1 and method == "GET":
                        return 200, public(j)
                    if len(parts) == 2 and method == "POST":
                        action = parts[1]
                        states = {
                            "pause": ("running", "queued"),
                            "resume": ("paused",),
                            "cancel": ("queued", "running", "paused", "failed"),
                            "retry": ("failed",),
                        }
                        if j["state"] not in states.get(action, ()) or j["cleanup_pending"]:
                            return 409, {"error": "invalid transfer state"}
                        if action == "retry" and any(
                            other["target"] == j["target"]
                            and other["state"] in ("queued", "running", "paused")
                            for other in self.live.values()
                        ):
                            return 409, {"error": "目标已有传输任务"}
                        self.live[j["id"]] = j
                        if action == "cancel":
                            self.save(
                                j,
                                state="canceled",
                                cleanup_pending=bool(j["attempts"]),
                                _retain=0,
                                speed_bps=0,
                            )
                        elif action == "pause":
                            self.save(j, state="paused", speed_bps=0)
                        else:
                            j.pop("fallback", None)
                            j.pop("diagnostics", None)
                            self.save(
                                j,
                                state="queued",
                                error="",
                                route=None,
                                _relay=False,
                                _retry=0,
                                _fresh=False,
                                _webrtc=False,
                                _due=0,
                                _retain=0,
                                _expires=time.time() + 86400,
                                # Whoever restarts the job vouches for it from here on.
                                _temp_token_id=temp_token_id,
                                _started=False,
                            )
                        self.start()
                        return 200, public(j)
            return 404, {"error": "transfer not found"}
        except ValueError as e:
            return 400, {"error": str(e)}

    def failed(self, j, error):
        self.save(
            j,
            state="failed",
            error=error[:400],
            speed_bps=0,
            _retain=time.time() + 86400 if j["attempts"] else 0,
        )

    def interrupted(self, a, error):
        j = a.job
        if j["state"] != "running":
            return
        a.finish_handshake(error)
        if a.pair:
            selected = j["route"] if j["route"] in ROUTES else a.preferred
            a.pair.penalize(a.peers["source"].device_id, selected)
        # A cached path may have expired at either end. Try fresh ICE once
        # before falling back. Never reuse the failed channel on this attempt.
        if a.reused and not j.get("_fresh"):
            self.save(j, state="queued", _fresh=True, speed_bps=0, error=error[:200])
            self.wake.set()
            return
        if a.quic:
            # A fresh nonce and a new ready/go exchange keep both ends on the
            # same protocol, even if only one native helper failed.
            reason = j["diagnostics"].get("reason", "network")
            self.save(j, state="queued", _webrtc=reason, _fresh=False,
                      speed_bps=0, error="QUIC unavailable")
            self.wake.set()
            return
        if a.mode == "direct" and j["requested_route"] == "auto":
            self.save(j, state="queued", _relay=True, speed_bps=0, fallback=error[:200])
        elif j.get("_retry", 0) < 3:
            n = j.get("_retry", 0) + 1
            self.save(
                j, state="queued", speed_bps=0, error=error[:200], _retry=n, _due=time.time() + 2**n
            )
        else:
            self.failed(j, error)
        self.wake.set()

    async def stop(self, a):
        if self.attempts.pop(a.nonce, None) is None:
            return
        keep = bool(a.pair and a.job["state"] == "completed" and a.job.get("verified"))
        sent = await asyncio.gather(
            *(a.send(role, "stop", keep=keep) for role in a.peers), return_exceptions=True
        )
        if keep and not any(isinstance(value, BaseException) for value in sent):
            a.pair.remember(a.peers["source"].device_id, a.job["route"], a.job["diagnostics"],
                            a.reuse_id if a.reused else a.nonce, time.monotonic())

    async def tick(self):
        self.routes.prune(self.hub.conns)
        now = time.time()
        for a in list(self.attempts.values()):
            j = a.job
            cleaning = a.mode == "cleanup"
            disconnected = any(self.hub.conns.get(c.device_id) is not c for c in a.peers.values())
            if disconnected or time.monotonic() - a.last > 120:
                if not cleaning:
                    self.interrupted(a, "connection lost or timed out")
                await self.stop(a)
            elif not (j["cleanup_pending"] if cleaning else j["state"] == "running"):
                await self.stop(a)
        busy = {a.job["id"] for a in self.attempts.values()}
        for j in list(self.live.values()):
            if j["id"] in busy:
                continue
            if j.get("_retain", 0) and now > j["_retain"]:
                self.save(j, cleanup_pending=True, _retain=0)
            if j["state"] == "queued" and now > j["_expires"]:
                self.save(j, state="failed", error="queue expired", cleanup_pending=bool(j["attempts"]))
            cleaning = j["cleanup_pending"]
            if (not cleaning and j["state"] != "queued") or now < j.get("_due", 0):
                continue
            roles = ["target"] if cleaning else ["target", "source"]
            ids = {r: j[r]["device_id"] for r in roles}
            peers = {r: self.hub.conns.get(d) for r, d in ids.items()}
            # A transfer already under way may switch route or reconnect to finish.
            # It must not wait for an offline device after its token is gone.
            if (not cleaning and not (j.get("_started") and all(peers.values()))
                    and not self.authorized(j)):
                tid = j["_temp_token_id"]
                self.failed(j, users.temp_token_stopped(tid))
                self.hub.log_temp_token_stop(j["_owner"], tid, j["id"])
                continue
            if not all(peers.values()):
                continue
            if any(
                sum(c in a.peers.values() for a in self.attempts.values()) >= 2 for c in peers.values()
            ):
                continue
            if any(
                c.owner_id != j["_owner"]
                or self.identity(j["_owner"], c.device_id) != j["_identities"][c.device_id]
                for c in peers.values()
            ):
                if not cleaning:
                    self.failed(j, "device identity changed")
                continue
            if any(c.info.get("file_jobs") != 1 for c in peers.values()):
                if not cleaning:
                    self.failed(j, "两端都需要 0.7.0 或更新的客户端")
                continue
            if cleaning:
                mode = "cleanup"
            elif peers["target"] is peers["source"]:
                mode = "local"
            elif j["requested_route"] == "relay" or j.get("_relay"):
                mode = "relay"
            elif all(c.info.get("file_p2p") for c in peers.values()):
                mode = "direct"
                j["diagnostics"] = {}
            else:
                j["diagnostics"] = {"reason": "unavailable"}
                if j["requested_route"] == "direct":
                    self.failed(j, "P2P unavailable")
                    continue
                mode = "relay"
            if mode == "local":
                peers.pop("source")
            a = Attempt(j, peers, mode)
            opts = a.configure(self.routes)
            if not cleaning:
                for field_name in ("wire_bytes", "delta_bytes", "batches", "chunk_size", "window"):
                    j.pop(field_name, None)
            self.attempts[a.nonce] = a
            if not cleaning:
                self.save(
                    j, state="running", attempts=j["attempts"] + 1, error="", route=mode, speed_bps=0,
                    _started=True,
                )
            try:
                stun = stun_url() if mode == "direct" else None
                for role in peers:
                    await a.send(
                        role,
                        "start",
                        role=role,
                        mode=mode,
                        source=j["source"]["path"],
                        target=j["target"]["path"],
                        overwrite=j["overwrite"],
                        limit_bps=j["limit_bps"],
                        ack_risk=j["ack_risk"],
                        **opts,
                        **({"stun_url": stun} if stun else {}),
                    )
            except Exception as exc:
                if not cleaning:
                    self.interrupted(a, "start interrupted: " + type(exc).__name__)
                await self.stop(a)

    async def drive(self):
        while True:
            self.wake.clear()
            try:
                await self.tick()
            except Exception:
                logging.exception("transfer scheduler")
            try:
                await asyncio.wait_for(self.wake.wait(), 0.5)
            except asyncio.TimeoutError:
                pass

    async def receive(self, conn, msg):
        binary = isinstance(msg, bytes)
        nonce = msg[:16].hex() if binary else msg.get("attempt")
        a = self.attempts.get(nonce) if isinstance(nonce, str) else None
        if not a:
            return
        role = next((r for r, c in a.peers.items() if c is conn), None)
        if not role:
            return
        j = a.job
        a.last = time.monotonic()
        op = None if binary else msg.get("op")
        if a.mode == "cleanup":
            if op in ("clean", "error"):
                if op == "clean":
                    self.save(j, cleanup_pending=False, cleanup_error="")
                else:
                    self.save(j, _due=time.time() + 30, cleanup_error=str(msg.get("error"))[:200])
                await self.stop(a)
            return
        if j["state"] != "running":
            return
        other = "source" if role == "target" else "target"
        try:
            if binary:
                if a.mode == "relay" and len(msg) <= 768 * 1024:
                    await asyncio.wait_for(a.peers[other].ws.send(msg), 20)
                    j["relay_bytes"] += len(msg)
                return
            if op == "ready":
                if role not in a.ready:
                    a.ready.add(role)
                    if a.reuse_id and msg.get("reserved") is True:
                        a.reserved.add(role)
                    if len(a.ready) == len(a.peers):
                        if a.mode == "direct":
                            a.handshake_start = time.monotonic()
                            if a.pair:
                                a.reused = len(a.reserved) == 2
                                j["diagnostics"]["reused"] = a.reused
                                if a.preferred:
                                    j["diagnostics"]["preferred"] = a.preferred
                        for r in a.peers:
                            await a.send(r, "go", reuse=a.reused)
            elif op == "signal" and other in a.peers and isinstance(msg.get("signal"), dict):
                if (a.quic and not a.reused and role == "target" and not a.path_sent
                        and len(a.signaled) == 2 and msg["signal"].get("type") == "quic-path"
                        and len(json.dumps(msg["signal"])) < 4096):
                    a.path_sent = True
                    await a.send(other, "signal", signal=msg["signal"])
                    return
                if role in a.signaled or len(json.dumps(msg["signal"])) > 40000:
                    self.interrupted(a, "invalid signal")
                    return
                a.signaled.add(role)
                if a.mode == "direct":
                    j["diagnostics"][role] = candidate_stats(msg)
                await a.send(other, "signal", signal=msg["signal"])
            elif op == "connected" and a.mode == "direct" and (a.reused or len(a.signaled) == 2):
                a.finish_handshake()
                diag = j["diagnostics"]
                if a.quic and msg.get("quic_path") in ("native", "ice"):
                    diag["quic_path"] = msg["quic_path"]
                if a.pair and type(msg.get("streams")) is int and 1 <= msg["streams"] <= 4:
                    diag["streams"] = msg["streams"]
                if other in diag and msg.get("remote_mapping") in ("stable", "varies"):
                    diag[other]["mapping"] = msg["remote_mapping"]
                rtt = msg.get("rtt_ms")
                if type(rtt) is int and 0 <= rtt <= 60000:
                    diag["rtt_ms"] = min(diag.get("rtt_ms", rtt), rtt)
            elif op == "error":
                reason = str(msg.get("error", "device failed"))[:400]
                if msg.get("network"):
                    self.interrupted(a, reason)
                elif msg.get("space"):
                    self.save(j, state="paused", error=reason, speed_bps=0)
                else:
                    self.failed(j, reason)
            elif role == "target" and op in ("progress", "done"):
                a.finish_handshake()
                if a.data_start is None:
                    a.data_start = time.monotonic()
                for k in (
                    "bytes",
                    "total",
                    "speed_bps",
                    "chunk_size",
                    "window",
                    "files",
                    "resumed_bytes",
                    "skipped",
                    "wire_bytes",
                    "delta_bytes",
                    "batches",
                ):
                    if type(msg.get(k)) is int and 0 <= msg[k] < 2**63:
                        j[k] = msg[k]
                if a.mode == "direct" and msg.get("route") in ("p2p", "p2p-lan", "p2p-ipv6"):
                    j["route"] = msg["route"]
                if op == "done":
                    if a.pair and isinstance(msg.get("sample"), dict):
                        a.sample(msg["sample"])
                    a.complete_stats()
                    self.save(j, state="completed", verified=True, speed_bps=0)
                else:
                    self.save(j)
            if j["state"] != "running":
                self.wake.set()
        except Exception:
            self.interrupted(a, "link interrupted")
