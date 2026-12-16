"""Bounded streaming over an authenticated device pair, local queue, or encrypted Hub relay."""

import asyncio
import errno
import hashlib
import json
import math
import struct
import time
import zlib
from collections import deque

import peer_transport
import quic_transport
import transfer_batch
from transfer_files import Destination, Source


def capabilities():
    info = {"file_jobs": 1, "file_protocol": 2, "file_p2p": peer_transport.available()}
    if info["file_p2p"] and quic_transport.helper():
        info["file_quic"] = 1
    return info


async def io(fn, *args):
    # Do not let cleanup race a worker thread still writing or publishing a file.
    task = asyncio.create_task(asyncio.to_thread(fn, *args))
    try:
        return await asyncio.shield(task)
    except asyncio.CancelledError:
        await asyncio.gather(task, return_exceptions=True)
        raise


class NetworkError(Exception):
    pass


class Pipe:
    """One ordered link. Control headers and data are carried together, without Base64."""

    def __init__(self, link):
        self.link = link
        self.first_payload = None

    async def send(self, op, data=b"", **fields):
        if op == "data" and self.first_payload is None:
            self.first_payload = time.monotonic()
        head = json.dumps(dict(op=op, **fields), separators=(",", ":")).encode()
        if len(head) > 65535:
            raise ValueError("file metadata too large")
        try:
            await peer_transport.timed(self.link.send(struct.pack(">H", len(head)) + head + data), 60)
        except Exception as exc:
            raise NetworkError("link write failed") from exc

    async def slow(self, fn, *args):
        work = asyncio.create_task(io(fn, *args))
        try:
            while not work.done():
                done, _ = await asyncio.wait([work], timeout=15)
                if not done:
                    await self.send("busy")
            return work.result()
        finally:
            if not work.done():
                work.cancel()
                await asyncio.gather(work, return_exceptions=True)

    async def recv(self, *expected):
        while True:
            head, data = await self._frame()
            if head["op"] == "busy":
                continue
            if head["op"] not in expected:
                raise ValueError("unexpected file message")
            return head, data

    async def _frame(self):
        try:
            frame = await peer_transport.timed(self.link.recv(), 90)
        except Exception as exc:
            raise NetworkError("link read interrupted") from exc
        n = int.from_bytes(frame[:2], "big") + 2
        head = json.loads(frame[2:n])
        return head, frame[n:]


class Local:
    route = "local"

    def __init__(self, send, recv):
        self.send = send.put
        self.recv = recv.get


class Relay:
    """Per-attempt keys, negotiated on authenticated Hub signalling. No persisted relay files."""

    route = "relay"

    @classmethod
    async def create(cls, job):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric.x25519 import (
            X25519PrivateKey,
            X25519PublicKey,
        )
        from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF

        self = cls()
        self.job = job
        private = X25519PrivateKey.generate()
        await job.signal({"key": private.public_key().public_bytes_raw().hex()})
        public = bytes.fromhex((await peer_transport.timed(job.signals.get(), 15))["key"])
        shared = private.exchange(X25519PublicKey.from_public_bytes(public))
        key = HKDF(algorithm=hashes.SHA256(), length=64, salt=job.token, info=b"tw-file-1").derive(
            shared
        )
        keys = [ChaCha20Poly1305(key[:32]), ChaCha20Poly1305(key[32:])]
        self.tx, self.rx = keys if job.sender else keys[::-1]
        self.sent = self.received = 0
        return self

    async def send(self, data):
        self.sent += 1
        token = self.job.token
        await self.job.ws.send(token + self.tx.encrypt(self.sent.to_bytes(12, "big"), data, token))

    async def recv(self):
        self.received += 1
        return self.rx.decrypt(
            self.received.to_bytes(12, "big"), await self.job.frames.get(), self.job.token
        )

    async def close(self):
        pass


def pack(data):
    digest = hashlib.sha256(data).hexdigest()
    if len(data) > 4096 and len(zlib.compress(data[:4096], 1)) < 3600:
        result = zlib.compress(data, 1)
        if len(result) < len(data) * 0.95:
            return result, digest, True
    return data, digest, False


def unpack(meta, data):
    if meta["compressed"]:
        stream = zlib.decompressobj()
        data = stream.decompress(data, 1048577)
        if not stream.eof or stream.unused_data:
            raise ValueError("invalid compressed block")
    if not 0 < len(data) <= 1048576 or hashlib.sha256(data).hexdigest() != meta["sha"]:
        raise NetworkError("block digest mismatch")
    return data


class Window:
    """Keep a bounded number of blocks in flight. Back off when ACK latency grows."""

    def __init__(self, route, limit, *, stats=None):
        self.maximum = 524288 if route == "relay" else 1048576
        self.chunk = 65536
        self.count = 3
        self.pending = deque()
        self.rtt = min(2, max(.001, ((stats or {}).get("rtt_ms") or 0) / 1000))
        self.low_delay = route.startswith('p2p') and self.rtt <= 0.010
        self.rate = 0
        self.last_ack = None
        self.sent_bytes = 0
        self.acked_bytes = 0
        self.next_update = 0
        self.budget = 8 * 1024**2
        if limit:
            self.chunk = min(self.chunk, max(1, limit // 4))
        self.limit = limit
        self.next_send = 0.0

    async def push(self, pipe, offset, data):
        if self.limit:
            await asyncio.sleep(max(0, self.next_send - time.monotonic()))
            self.next_send = max(self.next_send, time.monotonic()) + len(data) / self.limit
        payload, sha, compressed = await io(pack, data)
        self.sent_bytes += len(data)
        self.pending.append((offset + len(data), time.monotonic(), len(data)))
        await pipe.send(
            "data",
            payload,
            offset=offset,
            sha=sha,
            compressed=compressed,
            chunk_size=self.chunk,
            window=self.count,
        )

    async def ack(self, pipe):
        response, _ = await pipe.recv("ack")
        end, start, size = self.pending.popleft()
        if response["offset"] != end:
            raise NetworkError("invalid acknowledgement")
        self.observe(size, start, time.monotonic())

    def observe(self, size, start, now):
        # Sample delivered bytes per ACK interval, not block size divided by
        # its full time in the queue. Change the window only once per flight.
        elapsed = max(now - start, .0001)
        interval = max(.0001, now - max(start, self.last_ack or start))
        self.last_ack = now
        self.acked_bytes += size
        rate = min(size / interval, self.limit or 1e10)
        self.rate = .8 * self.rate + .2 * rate if self.rate else rate
        if self.acked_bytes < self.next_update:
            return
        self.next_update = self.sent_bytes
        # Large queues on short direct links inflate SCTP RTT and the cost of
        # scanning unacknowledged packets. Keep only a short delivery interval
        # queued there and use the larger budget on longer paths.
        desired = self.rate * (.014 if self.low_delay else .04)
        if elapsed > max(.75, 4 * self.rtt + .4):
            self.chunk = max(32768, self.chunk // 2)
            self.count = max(2, self.count // 2)
        else:
            if desired > self.chunk * 1.4:
                self.chunk = min(self.maximum, self.chunk * 2)
            elif desired < self.chunk * .45:
                self.chunk = max(32768, self.chunk // 2)
            target = (1 if self.low_delay else 2) + math.ceil(2 * self.rate * self.rtt / self.chunk)
            self.count = min(self.count + 2, max(self.count - 1, target))
        if self.limit:
            self.chunk = min(self.chunk, max(1, self.limit // 4))
        self.count = min(self.count, 10, self.budget // self.chunk)


class Job:
    def __init__(self, endpoint, msg):
        self.started = time.monotonic()
        self.pool = endpoint.pool
        self.v2 = msg.get("protocol") == 2
        self.keep = self.reuse = False
        self.link = None
        self.ws = endpoint.ws
        self.files = endpoint.files
        self.policy = endpoint.policy
        self.args = msg
        self.token = bytes.fromhex(msg["attempt"])
        self.id = msg["id"]
        self.sender = msg["role"] == "source"
        self.mode = msg["mode"]
        self.stun = peer_transport.stun_url(msg.get("stun_url", ""))
        self.signals = asyncio.Queue(8)
        self.frames = asyncio.Queue(12)
        self.go = asyncio.Event()
        self.task = None

    async def report(self, op, **fields):
        await self.ws.send(json.dumps(dict(type="xfer", op=op, attempt=self.token.hex(), **fields)))

    def metrics(self, pipe):
        sample = self.link.sample() if self.mode == "direct" else {}
        if pipe.first_payload is not None:
            sample["first_payload_ms"] = round((pipe.first_payload - self.started) * 1000)
        return sample

    async def signal(self, data):
        await self.report("signal", signal=data, stun="configured" if self.stun else "off")

    def authorize(self):
        if self.policy is None:
            return
        roles = ("source", "target") if self.mode == "local" else (self.args["role"],)
        for r in roles:
            args = dict(
                op="read" if r == "source" else "begin",
                path=self.args[r],
                ack_risk=self.args["ack_risk"],
            )
            verdict = self.policy.check("transfer", args)
            self.policy.audit(self.id, "transfer", args, verdict, {"ok": verdict["action"] == "allow"})
            if verdict["action"] != "allow":
                raise PermissionError(verdict.get("reason", "policy denied"))

    async def source(self, pipe):
        if self.v2:
            return await transfer_batch.source(self, pipe)
        src = Source(self.files, self.args["source"])
        if self.mode == "local":
            target = self.destination().path
            if src.path == target or src.path in target.parents or target in src.path.parents:
                raise ValueError("source and destination overlap")
        manifest = await pipe.slow(src.manifest)
        total = sum(e["size"] for e in manifest if e["kind"] == "file")
        await pipe.send("manifest", total=total, entries=len(manifest))
        flow = Window(pipe.link.route, self.args["limit_bps"])
        for entry in manifest:
            await pipe.send("begin", entry=entry)
            state, _ = await pipe.recv("state")
            if state["complete"]:
                await io(src.verify, entry)
                continue
            offset = state["offset"]
            if not 0 <= offset <= entry["size"]:
                raise ValueError("invalid resume offset")
            if offset and await pipe.slow(src.prefix, entry, offset) != state["prefix"]:
                await pipe.send("reset")
                offset = 0
            while offset < entry["size"]:
                while len(flow.pending) >= flow.count:
                    await flow.ack(pipe)
                size = min(entry["size"] - offset, flow.chunk)
                if flow.limit:
                    size = min(size, max(1, flow.limit // 4))
                data = await io(src.read, entry, offset, size)
                if not data:
                    raise ValueError("source truncated")
                await flow.push(pipe, offset, data)
                offset += len(data)
            while flow.pending:
                await flow.ack(pipe)
            await io(src.verify, entry)
            await pipe.send("commit")
            await pipe.recv("committed")
        for entry in manifest:
            if entry["kind"] == "dir":
                await io(src.verify, entry)
        await pipe.send("finish")
        # The target's verified completion closes both ends from the Hub.
        if self.mode != "local":
            await asyncio.Future()

    def destination(self):
        return Destination(self.files, self.args["target"], self.id, self.args["overwrite"])

    async def target(self, pipe):
        if self.v2:
            return await transfer_batch.target(self, pipe)
        dst = self.destination()
        header, _ = await pipe.recv("manifest")
        stats = dict(
            bytes=0,
            total=header["total"],
            resumed_bytes=0,
            files=0,
            skipped=0,
            route=pipe.link.route,
            speed_bps=0,
        )
        await self.report("progress", **stats)
        measured = 0
        last = time.monotonic()
        for index in range(header["entries"]):
            msg, _ = await pipe.recv("begin")
            entry = msg["entry"]
            if (entry["relative"] == "") != (index == 0):
                raise ValueError("invalid manifest root")
            if index == 0 and entry["kind"] == "file" and header["entries"] != 1:
                raise ValueError("invalid file manifest")
            state = await pipe.slow(dst.begin, entry)
            await pipe.send("state", **state)
            if entry["kind"] == "dir":
                if time.monotonic() - last >= 1:
                    await self.report("progress", **stats)
                    last = time.monotonic()
                continue
            base = stats["bytes"]
            if state["complete"]:
                stats["skipped"] += 1
            else:
                offset = state["offset"]
                stats["resumed_bytes"] += offset
                while True:
                    meta, data = await pipe.recv("reset", "data", "commit")
                    if meta["op"] == "reset":
                        await io(dst.reset, entry)
                        stats["resumed_bytes"] -= offset
                        offset = 0
                        continue
                    if meta["op"] == "commit":
                        await pipe.slow(dst.commit, entry)
                        await pipe.send("committed")
                        break
                    if meta["offset"] != offset:
                        raise ValueError("unexpected block offset")
                    block = await io(unpack, meta, data)
                    offset = await io(dst.append, entry, offset, block)
                    await pipe.send("ack", offset=offset)
                    stats.update(
                        bytes=base + offset, chunk_size=meta["chunk_size"], window=meta["window"]
                    )
                    measured += len(block)
                    now = time.monotonic()
                    if now - last >= 0.5:
                        stats["speed_bps"] = int(measured / (now - last))
                        await self.report("progress", **stats)
                        measured = 0
                        last = now
            stats["files"] += 1
            stats["bytes"] = base + entry["size"]
            if time.monotonic() - last >= 0.5:
                stats["speed_bps"] = int(measured / (time.monotonic() - last))
                await self.report("progress", **stats)
                measured = 0
                last = time.monotonic()
        await pipe.recv("finish")
        if stats["bytes"] != stats["total"] or not header["entries"]:
            raise ValueError("invalid final size")
        await io(dst.cleanup)
        await self.report("done", **stats)

    async def keepalive(self):
        while True:
            await asyncio.sleep(20)
            await self.report("alive")

    async def run(self):
        link = None
        heartbeat = asyncio.create_task(self.keepalive())
        try:
            self.authorize()
            if self.mode == "cleanup":
                await io(self.destination().cleanup)
                await self.report("clean")
                return
            paired = self.mode == "direct" and self.v2
            if paired and self.args.get("reuse_id"):
                link = self.pool.reserve(self.args["pair_id"], self.args["reuse_id"])
                if link:
                    try:
                        link.activate(self.token.hex())
                    except ConnectionError:
                        await link.close()
                        link = None
            await self.report("ready", reserved=link is not None)
            await peer_transport.timed(self.go.wait(), 30)
            if self.mode == "local":
                a, b = asyncio.Queue(12), asyncio.Queue(12)
                source = asyncio.create_task(self.source(Pipe(Local(a, b))))
                target = asyncio.create_task(self.target(Pipe(Local(b, a))))
                try:
                    await asyncio.gather(source, target)
                finally:
                    for t in (source, target):
                        if not t.done():
                            t.cancel()
                    await asyncio.gather(source, target, return_exceptions=True)
                return
            try:
                if self.mode == "direct":
                    if not self.reuse:
                        if link:
                            await link.close()
                            link = None
                        connect = (quic_transport.connect if paired and self.args.get("transport") == "quic"
                                   else peer_transport.connect)
                        link = await connect(
                            self.sender, self.signal, self.signals.get, timeout=8, stun_server=self.stun,
                            tunnel_id=self.token.hex() if paired else None,
                            streams=self.args.get("streams", 1) if paired else 1,
                            preferred=self.args.get("preferred") if paired else None,
                        )
                    elif link is None or not link.healthy:
                        raise ConnectionError("reserved connection expired")
                    self.link = link
                elif self.mode == "relay":
                    link = await Relay.create(self)
                else:
                    raise ValueError("unknown transport")
            except Exception as exc:
                raise NetworkError(f"{self.mode} connection failed: {type(exc).__name__}") from exc
            if self.mode == "direct":
                await self.report("connected", **link.stats)
            await (self.source if self.sender else self.target)(Pipe(link))
            # Hold a completed receiver until the Hub has acknowledged verified
            # completion. Both sides are released by the same stop decision.
            if paired:
                await peer_transport.timed(asyncio.Future(), 30)
        except Exception as exc:
            await self.report(
                "error",
                error=str(exc)[:350] or type(exc).__name__,
                network=isinstance(exc, (NetworkError, asyncio.TimeoutError)),
                space=isinstance(exc, OSError) and exc.errno == errno.ENOSPC,
            )
        finally:
            heartbeat.cancel()
            await asyncio.gather(heartbeat, return_exceptions=True)
            if link is not None:
                if self.keep and self.v2 and self.mode == "direct":
                    await self.pool.release(self.args["pair_id"], link)
                else:
                    await link.close()


class Endpoint:
    """One per paired WebSocket. Disconnect invalidates all session tokens."""

    def __init__(self, ws, files, policy):
        self.ws = ws
        self.files = files
        self.policy = policy
        self.jobs = {}
        self.pool = peer_transport.Pool()

    async def stop(self, token, *, keep=False):
        job = self.jobs.pop(token, None)
        if job:
            job.keep = keep
            if not job.task.done():
                job.task.cancel()
            await asyncio.gather(job.task, return_exceptions=True)

    async def receive(self, msg):
        if isinstance(msg, bytes):
            job = self.jobs.get(msg[:16])
            if job and job.mode == "relay" and not job.task.done():
                if job.frames.full():
                    await job.report("error", network=True, error="relay queue overflow")
                else:
                    job.frames.put_nowait(msg[16:])
            return
        token = bytes.fromhex(msg["attempt"])
        op = msg["op"]
        if op == "start":
            job = Job(self, msg)
            self.jobs[token] = job
            job.task = asyncio.create_task(job.run())
        elif op == "stop":
            await self.stop(token, keep=msg.get("keep") is True)
        elif job := self.jobs.get(token):
            if op == "go":
                job.reuse = msg.get("reuse") is True
                job.go.set()
            if op == "signal" and not job.signals.full():
                job.signals.put_nowait(msg["signal"])

    async def close(self):
        await asyncio.gather(*(self.stop(t) for t in list(self.jobs)))
        await self.pool.close()
