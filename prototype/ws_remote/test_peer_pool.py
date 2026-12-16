"""Loopback-only tests for v2 SCTP streams and per-WebSocket tunnel lifetimes."""

import asyncio
import socket
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import peer_transport as peer


def fragment(nonce, seq, data):
    return peer._FRAME.pack(bytes.fromhex(nonce), seq) + peer._LENGTH.pack(len(data)) + data


class StreamTests(unittest.IsolatedAsyncioTestCase):
    def test_preference_keeps_alternate_candidates(self):
        hosts = [
            ("192.168.0.7", "host", 126),
            ("fd00::5", "host", 126),
            ("8.8.8.8", "srflx", 100),
        ]
        for index, route in enumerate(["p2p-lan", "p2p-ipv6", "p2p"]):
            candidates = [
                SimpleNamespace(host=h, type=t, priority=(p << 24) + 255) for h, t, p in hosts
            ]
            peer._prefer(SimpleNamespace(local_candidates=candidates), route)
            self.assertEqual(len(candidates), 3)
            self.assertIs(max(candidates, key=lambda c: c.priority), candidates[index])

    def test_only_grow_selected_buffer_and_tolerate_os_limits(self):
        pair = Mock()
        sock = pair.protocol.transport.get_extra_info.return_value
        conn = SimpleNamespace(_nominated={1: pair})
        sock.getsockopt.return_value = 8 << 20
        peer._buffer_selected(conn)
        sock.setsockopt.assert_not_called()
        sock.getsockopt.return_value = 1 << 18
        sock.setsockopt.side_effect = OSError("kernel cap")
        peer._buffer_selected(conn)
        sock.setsockopt.assert_called_once_with(
            socket.SOL_SOCKET, socket.SO_RCVBUF, peer._RECEIVE_BUFFER
        )

    def test_reordering_has_strict_limits(self):
        tid = "1" * 32
        for frame in (fragment(tid, peer._MAX_FRAMES, b""), fragment(tid, 1, b"x"), b"bad"):
            link = peer._Link(Mock(), tid, 2)
            link._receive(fragment(tid, 1, b"b"))
            self.assertFalse(link._failed)
            link._receive(frame)
            self.assertTrue(link._failed)

    async def test_ordering_stale_frames_and_partial_bound(self):
        tid = "1" * 32
        link = peer._Link(Mock(), tid, 2)
        link._receive(fragment("2" * 32, 0, b"old"))
        link._receive(fragment(tid, 1, b"second"))
        self.assertTrue(link._inbox.empty())
        link._receive(fragment(tid, 0, b"first"))
        self.assertEqual(await link.recv(), b"first")
        self.assertEqual(await link.recv(), b"second")
        self.assertEqual(link._queued, 0)
        with patch.object(peer, "_MAX_QUEUED", 2):
            link._receive(fragment(tid, 3, b"ab"))
            link._receive(fragment(tid, 2, b"c"))
            self.assertTrue(link._failed)


@unittest.skipUnless(peer.available(), "requires aiortc")
class PoolTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.enterContext(patch("aioice.ice.get_host_addresses", return_value=["127.0.0.1"]))
        self.one = peer.Pool()
        self.two = peer.Pool()
        self.addAsyncCleanup(self.one.close)
        self.addAsyncCleanup(self.two.close)
        self.tid = "a" * 32

    async def pair(self, streams=2, nonce=None):
        first, second = asyncio.Queue(), asyncio.Queue()
        opts = {"stun_server": "", "tunnel_id": nonce or self.tid, "streams": streams, "timeout": 4}
        a, b = await asyncio.gather(
            peer.connect(True, first.put, second.get, **opts),
            peer.connect(False, second.put, first.get, **opts),
        )
        self.addAsyncCleanup(a.close)
        self.addAsyncCleanup(b.close)
        return a, b

    async def test_reuse_reverse_direction_requires_fresh_attempt(self):
        # Skip per-packet asyncio traceback capture for bulk WebRTC traffic.
        asyncio.get_running_loop().set_debug(False)
        a, b = await self.pair(4)
        self.assertEqual(a.stats["streams"], 4)
        self.assertIsInstance(a.stats["rtt_ms"], int)
        self.assertEqual(len(a._channels), 4)
        sent = [b"A" * peer._FRAGMENT * 4, b"", b"end"]
        for item in sent:
            await a.send(item)
        self.assertEqual([await asyncio.wait_for(b.recv(), 5) for _ in sent], sent)
        self.assertGreater(a.sample()["packets"], 0)
        self.assertGreaterEqual(a.sample()["retransmits"], 0)
        reader = asyncio.create_task(a.recv())
        await asyncio.sleep(0)
        await self.one.release("pair", a)
        await self.two.release("pair", b)
        with self.assertRaises(ConnectionError):
            await asyncio.wait_for(reader, 1)
        self.assertIsNone(self.one.reserve("other", self.tid))
        self.assertIsNone(self.one.reserve("pair", "c" * 32))
        self.assertIs(self.one.reserve("pair", self.tid), a)
        self.assertIs(self.two.reserve("pair", self.tid), b)
        self.assertIsNone(self.one.reserve("pair", self.tid))
        a.activate("b" * 32)
        b.activate("b" * 32)
        self.assertEqual(a.sample()["packets"], 0)
        with self.assertRaises(ConnectionError):
            a.activate("c" * 32)
        a._receive(fragment(self.tid, 0, b"stale from A"))
        await b.send(b"reverse")
        self.assertEqual(await asyncio.wait_for(a.recv(), 2), b"reverse")
        self.assertEqual(a._queued, 0)

    async def test_loss_sample_counts_real_sctp_retransmit(self):
        a, b = await self.pair()
        # Drop one outgoing datagram at the local DTLS boundary, then let
        # aiortc's reliable sender repair the missing fragment on its own.
        transport = a._pc.sctp.transport
        original = transport._send_data
        count = 0

        async def omit_one(payload):
            nonlocal count
            count += 1
            if count != 3:
                await original(payload)

        with patch.object(transport, "_send_data", omit_one):
            payload = b"A" * (peer._FRAGMENT * 2)
            await a.send(payload)
            self.assertEqual(await asyncio.wait_for(b.recv(), 5), payload)
        sample = a.sample()
        self.assertGreater(sample["retransmits"], 0)
        self.assertLess(sample["retransmits"], sample["packets"])

    async def test_invalid_parameters_precede_network(self):
        for nonce, streams in [(None, 2), ("bad", 1), (self.tid, 0), (self.tid, True), (self.tid, 5)]:
            with self.assertRaises(ValueError):
                await peer.connect(True, None, None, tunnel_id=nonce, streams=streams)

    async def test_expiry_and_disconnect_close_idle_tunnels(self):
        a, b = await self.pair()
        pool = peer.Pool(ttl=0.02)
        await pool.release("pair", a)
        await self.two.release("pair", b)
        await asyncio.sleep(0.1)
        self.assertIsNone(pool.reserve("pair", self.tid))
        await pool.close()
        await self.two.close()
        self.assertEqual(a._pc.connectionState, "closed")
        self.assertEqual(b._pc.connectionState, "closed")
        self.assertIsNone(self.two.reserve("pair", self.tid))
        self.assertFalse(pool._closing)

    async def test_eviction_oldest_first_and_no_late_release(self):
        a, _ = await self.pair()
        c, _ = await self.pair(nonce="d" * 32)
        pool = peer.Pool(limit=1)
        await pool.release("pair", a)
        await pool.release("pair", c)
        self.assertIsNone(pool.reserve("pair", self.tid))
        self.assertIs(pool.reserve("pair", c.tunnel_id), c)
        await pool.close()
        self.assertEqual(a._pc.connectionState, "closed")
        await pool.release("pair", c)
        self.assertEqual(c._pc.connectionState, "closed")
