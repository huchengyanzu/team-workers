"""Transient ICE route history. No addresses, credentials or file paths are stored."""

import secrets
import time
from dataclasses import dataclass, field

ROUTES = ("p2p-lan", "p2p-ipv6", "p2p")
HISTORY_SECONDS = 600
IDLE_SECONDS = 90


@dataclass
class Quality:
    goodput: float = 0
    rtt: float = 0
    retransmit: float = 0
    updated: float = 0

    def observe(self, diag, now):
        # Do not estimate capacity from a skip, a tiny control frame or a user cap.
        for key, stat in (
            ("goodput", "goodput_bps"),
            ("rtt", "rtt_ms"),
            ("retransmit", "retransmit_ppm"),
        ):
            if stat in diag:
                prior = getattr(self, key)
                sample = diag[stat]
                setattr(self, key, 0.65 * prior + 0.35 * sample if prior else sample)
        self.updated = now

    def score(self):
        # Discount queueing and retransmission cost, keeping a nonzero estimate
        # for paths with an RTT sample but no representative bulk transfer yet.
        return (self.goodput or 512 * 1024) / (
            (1 + self.rtt / 250) * (1 + 8 * self.retransmit / 1_000_000)
        )


@dataclass
class Pair:
    connections: tuple
    id: str = field(default_factory=lambda: secrets.token_hex(16))
    history: dict = field(default_factory=dict)
    idle: dict = field(default_factory=dict)
    last: float = field(default_factory=time.monotonic)

    def expire(self, now):
        for token, (expires, _, _, _) in list(self.idle.items()):
            if now >= expires:
                del self.idle[token]
        for k, quality in list(self.history.items()):
            if now - quality.updated >= HISTORY_SECONDS:
                del self.history[k]

    def acquire(self, source, now, *, fresh=False, transport="webrtc"):
        self.expire(now)
        self.last = now
        options = {route: q for (did, route), q in self.history.items() if did == source}
        best = max(options, key=lambda k: options[k].score(), default=None)
        if transport == "webrtc" and best and options[best].retransmit >= 100_000 and len(options) == 1:
            # Don't pin a congested tunnel. Allow ICE to race other candidates.
            return None, None, 1
        desired = 1 if transport == "quic" or (best and options[best].retransmit > 30_000) else 2
        if fresh:
            return None, best, desired
        for token, (_, route, streams, engine) in reversed(self.idle.items()):
            if engine == transport and (not best or best == route) and streams == desired:
                del self.idle[token]
                return token, route, streams
        return None, best, desired

    def remember(self, source, route, diag, token, now):
        if route not in ROUTES:
            return
        self.last = now
        self.history.setdefault((source, route), Quality()).observe(diag, now)
        self.idle[token] = now + IDLE_SECONDS, route, diag.get("streams", 2), diag.get("transport", "webrtc")
        while len(self.idle) > 2:
            self.idle.pop(next(iter(self.idle)))

    def penalize(self, source, route):
        # Never penalize another pair for a failure. On the next cold
        # connection let ICE try its default order if no other path is known.
        self.history.pop((source, route), None)
        for token, (_, cached, _, _) in list(self.idle.items()):
            if cached == route:
                del self.idle[token]


class Routes:
    def __init__(self):
        self.pairs = {}

    def prune(self, conns):
        now = time.monotonic()
        for key, pair in list(self.pairs.items()):
            if now - pair.last >= HISTORY_SECONDS or any(
                conns.get(did) is not conn for did, conn in zip(key, pair.connections)
            ):
                del self.pairs[key]

    def pair(self, peers):
        conns = sorted(peers.values(), key=lambda c: c.device_id)
        key = tuple(c.device_id for c in conns)
        old = self.pairs.get(key)
        if old is None or any(a is not b for a, b in zip(conns, old.connections)):
            if len(self.pairs) >= 512:
                del self.pairs[min(self.pairs, key=lambda k: self.pairs[k].last)]
            self.pairs[key] = Pair(tuple(conns))
        return self.pairs[key]
