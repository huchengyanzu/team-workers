"""Drive the Hub with two in-memory peers and a real job database."""

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

from server import DeviceConn, Hub
from transfer_jobs import candidate_stats, stun_url


HOST = (
    "v=0\r\na=ice-pwd:private\r\n"
    "a=candidate:a 1 udp 123 10.1.2.3 4488 typ host\r\n"
    "a=candidate:b 1 udp 123 fd00::2 4489 typ host\r\n"
    "a=candidate:c 1 udp 123 2001:4860::abcd 4490 typ host\r\n"
)
MAPPED = "a=candidate:d 1 udp 123 192.0.2.1 5100 typ srflx raddr 10.1.2.3 rport 4488\r\n"


class Telemetry(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, TW_STUN_URL="stun:example.test:3478"))
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.hub = Hub(str(Path(tmp) / "hub.db"), "")
        self.jobs = self.hub.file_jobs
        self.enterContext(patch.object(self.jobs, "start"))  # tick explicitly
        for name in ("alpha", "beta"):
            did, _ = self.hub.create_device(name, "test", 1)
            peer = DeviceConn(did, AsyncMock(), info={"file_jobs": 1, "file_p2p": True}, owner_id=1)
            self.hub.conns[did] = peer

    async def start(self, route="auto"):
        job, = self.jobs.submit(1, {
            "source": {"device_id": "alpha", "path": "test"},
            "targets": [{"device_id": "beta", "path": "out"}],
            "route": route,
            "stun_url": "stun:ignored.test",
        })
        await self.jobs.tick()
        self.path = "/api/transfers/" + job["id"]
        self.job = job
        await self.ready()

    async def ready(self):
        self.a, = self.jobs.attempts.values()
        for role in self.a.peers:
            start = self.last(role)
            self.assertEqual(start["op"], "start")
            expected = stun_url() if self.a.mode == "direct" else None
            self.assertEqual(start.get("stun_url"), expected)
            if not expected:
                self.assertNotIn("stun_url", start)
        for role in self.a.peers:
            await self.send(role, "ready")

    def last(self, role):
        return json.loads(self.a.peers[role].ws.send.await_args.args[0])

    async def send(self, role, op, **msg):
        await self.jobs.receive(self.a.peers[role], dict(attempt=self.a.nonce, op=op, **msg))

    async def timeout(self):
        await self.send("target", "error", network=True, error="direct connection failed: TimeoutError")

    def test_mapping_and_untrusted_fields(self):
        def stats(sdp, **extra):
            return candidate_stats(dict(signal=dict(sdp=sdp), **extra))

        self.assertEqual(stats(HOST + MAPPED), {
            "host4": 1, "local6": 1, "global6": 1, "srflx": 1,
            "stun": "configured", "mapping": "translated",
        })
        self.assertEqual(stats(MAPPED.replace("5100", "4488"))["mapping"], "port_preserved")
        self.assertEqual(stats(MAPPED, mapping="varies")["mapping"], "varies")
        self.assertEqual(stats(None, mapping=["host"], stun={})["mapping"], "unknown")
        self.assertEqual(stats(HOST, stun="off")["stun"], "off")
        self.assertEqual(stats(HOST)["stun"], "unknown")

    async def test_fallback_retains_summaries_only(self):
        await self.start()
        await self.send("source", "signal", signal={"sdp": HOST + MAPPED}, mapping="stable")
        await self.send("target", "signal", signal={"sdp": HOST}, stun="configured")
        await self.timeout()
        await self.jobs.tick()
        self.assertEqual(self.job["route"], "relay")
        await self.ready()
        await self.send("target", "signal", signal={"key": "ephemeral"})
        await self.send("target", "done")
        payload = self.hub._q("SELECT payload FROM transfer_jobs")[0][0]
        for private in ("10.1.2.3", "192.0.2.1", "fd00::", "ice-pwd", "example.test", "ephemeral"):
            self.assertNotIn(private, payload)
        diag = json.loads(payload)["diagnostics"]
        self.assertEqual(diag["reason"], "one_mapping")
        self.assertEqual(diag["source"]["mapping"], "stable")
        self.assertEqual(diag["target"]["stun"], "configured")
        self.assertGreaterEqual(diag["handshake_ms"], 0)

    async def test_legacy_peer_and_malformed_candidates(self):
        os.environ["TW_STUN_URL"] = ""
        await self.start()
        broken = {"sdp": "a=candidate:bad 1 udp 123 invalid 555 typ host"}
        await self.send("source", "signal", signal=broken)
        self.assertEqual(self.last("target")["signal"], broken)
        await self.send("target", "signal", signal={"sdp": HOST})
        await self.timeout()
        self.assertEqual(self.job["diagnostics"]["reason"], "no_mapping")

    async def test_missing_signal_and_retry(self):
        await self.start()
        await self.timeout()
        self.assertEqual(self.job["diagnostics"]["reason"], "signal_timeout")
        await self.jobs.tick()
        await self.ready()
        await self.send("target", "error", error="file conflict")
        code, job = self.jobs.route(1, "POST", self.path + "/retry", {})
        self.assertEqual(code, 200)
        for name in ("diagnostics", "fallback"):
            self.assertNotIn(name, job)
        self.assertIsNone(job["route"])

    async def test_connected_then_interrupted(self):
        await self.start()
        for role in self.a.peers:
            await self.send(role, "signal", signal={"sdp": HOST + MAPPED})
        await self.send("source", "connected", remote_mapping="stable", rtt_ms=52)
        await self.send("target", "connected", remote_mapping="varies", rtt_ms=24)
        diag = self.job["diagnostics"]
        self.assertEqual(diag["source"]["mapping"], "varies")
        self.assertEqual(diag["target"]["mapping"], "stable")
        self.assertEqual(diag["rtt_ms"], 24)
        ms = diag["handshake_ms"]
        await self.send("target", "progress", route="p2p")
        await self.timeout()
        self.assertEqual(diag["handshake_ms"], ms)
        self.assertEqual(diag["reason"], "interrupted")

    async def test_ignore_invalid_connection_metadata(self):
        await self.start()
        for role in self.a.peers:
            await self.send(role, "signal", signal={"sdp": HOST + MAPPED})
        for invalid in (True, 0.5, -1, 60001, {}, "bad"):
            await self.send("source", "connected", remote_mapping=invalid, rtt_ms=invalid)
        diag = self.job["diagnostics"]
        self.assertNotIn("rtt_ms", diag)
        self.assertEqual(diag["target"]["mapping"], "translated")

    async def test_old_progress_and_explicit_direct(self):
        await self.start("direct")
        await self.send("target", "progress", route="p2p-lan")
        self.assertIn("handshake_ms", self.job["diagnostics"])

    async def test_both_mapped(self):
        await self.start()
        for role in self.a.peers:
            await self.send(role, "signal", signal={"sdp": HOST + MAPPED})
        await self.timeout()
        self.assertEqual(self.job["diagnostics"]["reason"], "ice_timeout")

    async def test_forced_relay_has_no_stun(self):
        await self.start("relay")
        self.assertNotIn("diagnostics", self.job)

    async def test_unavailable(self):
        next(iter(self.hub.conns.values())).info["file_p2p"] = False
        await self.start()
        self.assertEqual(self.job["diagnostics"]["reason"], "unavailable")

    def test_stun_from_deployment_only(self):
        self.assertEqual(stun_url(), "stun:example.test:3478")
        for invalid in ("", "stun:example.test:0", "stun:example.test:65536", "turn:example.test"):
            os.environ["TW_STUN_URL"] = invalid
            self.assertIsNone(stun_url())
