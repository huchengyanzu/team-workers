"""Transfer v2 interoperability, reuse and delivery-rate regression tests."""

import asyncio
import os
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import test_transfer_jobs
import transfer_device as td
from transfer_paths import Pair, Routes


class Cancellation(unittest.IsolatedAsyncioTestCase):
    async def test_stop_concurrent_with_send_completion(self):
        async def send(_):
            # A stop message becomes runnable on the same tick as the send.
            asyncio.get_running_loop().call_soon(job.cancel)

        async def transfer():
            await td.Pipe(SimpleNamespace(send=send)).send("manifest")
            await asyncio.sleep(.02)

        job = asyncio.create_task(transfer())
        with self.assertRaises(asyncio.CancelledError):
            await job


class RateControl(unittest.TestCase):
    def train(self, rate, latency, *, route="p2p", limit=0):
        flow = td.Window(route, limit, stats={"rtt_ms": latency * 1000})
        now = 0
        for i in range(48):
            size = flow.chunk
            flow.sent_bytes += size
            now += size / rate
            flow.observe(size, now - (latency + size / rate), now)
            self.assertLessEqual(flow.count * flow.chunk, flow.budget)
        return flow

    def test_bandwidth_delay_cap_and_backoff(self):
        slow = self.train(256_000, 0.02)
        local = self.train(10_000_000, 0.001)
        self.assertEqual(local.count, 2)
        self.assertLessEqual(local.chunk, 256 * 1024)
        fast = self.train(32_000_000, 0.02)
        distant = self.train(32_000_000, 0.2)
        self.assertLess(slow.chunk, fast.chunk)
        self.assertLess(fast.count, distant.count)
        self.assertLessEqual(self.train(50_000_000, 0.1, route="relay").chunk, 512 * 1024)
        self.assertLessEqual(self.train(256_000, 0.02, limit=4096).chunk, 1024)
        prior = distant.count, distant.chunk
        distant.observe(distant.chunk, 20, 22)
        self.assertLess(distant.count, prior[0])
        self.assertLess(distant.chunk, prior[1])

    def test_history_direction_and_penalties(self):
        pair = Pair(())
        pair.remember(
            "a", "p2p-ipv6", dict(goodput_bps=5000000, rtt_ms=200, retransmit_ppm=90000), "slow", 0
        )
        pair.remember(
            "a", "p2p", dict(goodput_bps=4000000, rtt_ms=30, retransmit_ppm=1000), "fast", 1
        )
        self.assertEqual(pair.acquire("a", 2), ("fast", "p2p", 2))
        # Acquired links are not available for simultaneous transfers.
        self.assertEqual(pair.acquire("a", 3), (None, "p2p", 2))
        pair.penalize("a", "p2p")
        self.assertEqual(pair.acquire("a", 95), (None, "p2p-ipv6", 1))
        self.assertEqual(pair.acquire("b", 95), (None, None, 2))
        self.assertEqual(pair.acquire("a", 601), (None, None, 2))

    def test_impaired_route_drops_to_one_stream_and_fresh_preserves_idle(self):
        pair = Pair(())
        pair.remember("a", "p2p", {"retransmit_ppm": 40000}, "two", 0)
        self.assertEqual(pair.acquire("a", 1), (None, "p2p", 1))
        pair.remember("a", "p2p", {"streams": 1}, "one", 2)
        self.assertEqual(pair.acquire("a", 3, fresh=True), (None, "p2p", 1))
        self.assertEqual(pair.acquire("a", 4), ("one", "p2p", 1))
        pair.remember("a", "p2p", {"retransmit_ppm": 300000}, "bad", 5)
        self.assertEqual(pair.acquire("a", 6), (None, None, 1))

    def test_new_websocket_never_inherits_history(self):
        routes = Routes()
        a, b = SimpleNamespace(device_id="a"), SimpleNamespace(device_id="b")
        first = routes.pair({"source": a, "target": b})
        self.assertIs(first, routes.pair({"source": b, "target": a}))
        again = routes.pair({"source": SimpleNamespace(device_id="a"), "target": b})
        self.assertNotEqual(first.id, again.id)
        routes.prune({"a": a, "b": b})
        self.assertFalse(routes.pairs)


@unittest.skipUnless(td.peer_transport.available(), "requires WebRTC")
class Reuse(unittest.IsolatedAsyncioTestCase):
    asyncSetUp = test_transfer_jobs.Jobs.asyncSetUp
    submit = test_transfer_jobs.Jobs.submit
    status = test_transfer_jobs.Jobs.status
    wait = test_transfer_jobs.Jobs.wait

    async def small(self):
        asyncio.get_running_loop().set_debug(False)
        self.source.write_bytes(os.urandom(24000))
        first = await self.wait(self.submit())
        self.assertFalse(first["diagnostics"]["reused"])
        self.assertEqual(first["diagnostics"]["streams"], 2)
        return first

    async def test_verified_warm_avoids_ice(self):
        await self.small()
        with patch.object(td.peer_transport, "connect", side_effect=AssertionError("cold ICE")):
            again = await self.wait(self.submit(target="new"))
        self.assertTrue(again["diagnostics"]["reused"])
        self.assertEqual(again["relay_bytes"], 0)
        self.assertGreaterEqual(again["diagnostics"]["first_payload_ms"], 0)
        self.assertGreater(again["diagnostics"]["packets"], 0)
        self.assertEqual(again["wire_bytes"], self.source.stat().st_size)
        self.assertEqual((self.root / "new").read_bytes(), self.source.read_bytes())
        self.assertNotIn("reuse_id", again)
        self.assertNotIn("pair_id", again)

    async def test_single_cache_miss_does_not_split_protocol(self):
        await self.small()
        reserve = td.peer_transport.Pool.reserve
        calls = []

        def miss(pool, pair_id, link_id):
            calls.append(link_id)
            if len(calls) > 1:
                return reserve(pool, pair_id, link_id)

        with patch.object(td.peer_transport.Pool, "reserve", miss):
            again = await self.wait(self.submit(target="new"))
        self.assertEqual(len(calls), 2)
        self.assertEqual(again["attempts"], 1)
        self.assertFalse(again["diagnostics"]["reused"])
        self.assertIn("preferred", again["diagnostics"])
        self.assertEqual(again["relay_bytes"], 0)

    async def test_old_endpoint_uses_v1(self):
        for peer in self.hub.conns.values():
            peer.info.pop("file_protocol", None)
            break
        self.source.write_bytes(b"v1 supported")
        with patch.object(td.transfer_batch, "source", side_effect=AssertionError("v2 used")):
            first = await self.wait(self.submit())
            self.assertNotIn("reused", first["diagnostics"])
            self.assertEqual(self.dest.read_bytes(), b"v1 supported")

    async def test_reuse_break_retries_fresh_ice_first(self):
        await self.small()
        original = td.Job.source

        async def lose(job, pipe):
            if job.reuse:
                raise td.NetworkError("lost pooled route")
            await original(job, pipe)

        with patch.object(td.Job, "source", lose):
            result = await self.wait(self.submit(target="restored"))
        self.assertEqual(result["attempts"], 2)
        self.assertEqual(result["relay_bytes"], 0)
        self.assertFalse(result["diagnostics"]["reused"])
        self.assertEqual((self.root / "restored").read_bytes(), self.source.read_bytes())
