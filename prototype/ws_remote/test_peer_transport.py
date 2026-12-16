"""Loopback ICE/DTLS/SCTP tests. No Hub, remote devices or public STUN needed."""

import asyncio
import json
import os
import socket
import unittest
from unittest.mock import AsyncMock, Mock, patch

import peer_transport as peer


class OptionalPeerTests(unittest.IsolatedAsyncioTestCase):
    async def test_unavailable_fails_before_signalling(self):
        with patch.object(peer, "RTCPeerConnection", None):
            self.assertFalse(peer.available())
            with self.assertRaises(ConnectionError):
                await peer.connect(True, None, None)

    async def test_shutdown_timeout_aborts_only_current_datagram_transport(self):
        pc = Mock()
        pc.close = AsyncMock(side_effect=asyncio.TimeoutError)
        protocol = Mock()
        pc.sctp.transport.transport._connection._protocols = [protocol]
        link = peer._Link(pc)
        await asyncio.gather(link.close(), link.close())
        pc.close.assert_awaited_once()
        protocol.transport.abort.assert_called_once()

    def test_windows_ipv6_address(self):
        send = Mock()
        peer._send_ipv6(send, b"a", ("::1", 32))
        send.assert_called_with(b"a", ("::1", 32, 0, 0))
        peer._send_ipv6(send, b"b", ("fe80::1", 45, 0, 6))
        send.assert_called_with(b"b", ("fe80::1", 45, 0, 6))

    def test_reject_unexpected_signal_or_non_data_media(self):
        for bad in (
            None,
            {"type": "answer", "sdp": ""},
            {"type": "offer", "sdp": "m=audio 9"},
            {"type": "offer", "sdp": "x" * 32769},
            {"type": "offer", "sdp": "m=application 9\r\na=candidate:1 1 udp 1 invalid 9 typ host"},
            {"type": "offer", "sdp": "m=application 9\r\na=candidate:1 1 udp 1 127.0.0.1 9 typ relay"},
        ):
            with self.subTest(bad=str(bad)[:40]), self.assertRaises(ValueError):
                peer._description(bad, "offer")


@unittest.skipUnless(peer.available(), "install requirements-p2p.txt to exercise WebRTC")
class PeerTransportTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, TW_STUN_URL=""))
        # Force actual UDP sockets on loopback even on hosts with no default route.
        self.enterContext(patch("aioice.ice.get_host_addresses", return_value=["127.0.0.1"]))
        self.offer = asyncio.Queue()
        self.answer = asyncio.Queue()

    async def pair(self):
        self.signals = []

        async def signal(queue, data):
            self.signals.append(data["type"])
            await queue.put(json.loads(json.dumps(data)))

        async def open_side(first, send, recv):
            link = await peer.connect(first, lambda m: signal(send, m), recv.get, timeout=3)
            self.addAsyncCleanup(link.close)
            return link

        return await asyncio.gather(
            open_side(True, self.offer, self.answer), open_side(False, self.answer, self.offer)
        )

    def test_only_use_configured_stun(self):
        self.assertEqual(peer._servers(), [])
        os.environ["TW_STUN_URL"] = "stun:example.invalid:3478"
        self.assertEqual(peer._servers()[0].urls, os.environ["TW_STUN_URL"])
        os.environ["TW_STUN_URL"] = "turn:example.invalid"
        with self.assertRaises(ValueError):
            peer._servers()

    def test_hub_default_and_explicit_local_override(self):
        os.environ.pop("TW_STUN_URL")
        host = "stun:example.invalid:3478"
        self.assertEqual(peer.stun_url(host), host)
        for value in [None, {}, "stun:", "turn:a", "stun:a:0", "stun:a:65536", "stun:user@host"]:
            self.assertEqual(peer.stun_url(value), "")
        os.environ["TW_STUN_URL"] = ""
        self.assertFalse(peer.stun_url(host))
        os.environ["TW_STUN_URL"] = "stun:localhost:1234"
        self.assertEqual(peer.stun_url(host), "stun:localhost:1234")

    def test_route_reports_mapping_and_latency_without_addresses(self):
        pc = Mock()
        conn = pc.sctp.transport.transport._connection
        pair = Mock(selected=True, current_round_trip_time=0.014)
        pair.local_candidate.host = "10.0.0.1"
        pair.remote_candidate = Mock(host="8.8.8.8", port=1234, type="prflx")
        conn.get_statistics.return_value = [pair]
        for port, expected in [(1234, "stable"), (1235, "varies")]:
            conn.remote_candidates = [Mock(host="8.8.8.8", port=port, type="srflx")]
            stats = {}
            self.assertEqual(peer._route(pc, stats), "p2p")
            self.assertEqual(stats, dict(remote_mapping=expected, rtt_ms=14))

    async def test_local_stun_is_only_used_for_gathering(self):
        from aioice import stun

        requests = []

        class LocalStun(asyncio.DatagramProtocol):
            def datagram_received(self, data, addr):
                msg = stun.parse_message(data)
                requests.append(msg.message_method)
                reply = stun.Message(
                    stun.Method.BINDING, stun.Class.RESPONSE, transaction_id=msg.transaction_id
                )
                reply.attributes["XOR-MAPPED-ADDRESS"] = addr
                transport.sendto(bytes(reply), addr)

        transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
            LocalStun, local_addr=("127.0.0.1", 0)
        )
        try:
            os.environ["TW_STUN_URL"] = f"stun:127.0.0.1:{transport.get_extra_info('sockname')[1]}"
            a, b = await self.pair()
        finally:
            transport.close()
        self.assertEqual(requests, [stun.Method.BINDING] * 2)
        await a.send(b"independent")
        self.assertEqual(await asyncio.wait_for(b.recv(), 2), b"independent")

    async def test_ipv6(self):
        try:
            with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
                sock.bind(("::1", 0))
        except OSError:
            self.skipTest("IPv6 loopback unavailable")
        with patch("aioice.ice.get_host_addresses", return_value=["::1"]):
            a, b = await self.pair()
        self.assertEqual(a.route, "p2p-ipv6")
        await a.send(b"ipv6")
        self.assertEqual(await asyncio.wait_for(b.recv(), 2), b"ipv6")

    async def test_ordered_binary_boundaries_and_duplex(self):
        # Match the deployed loop. Per-packet traceback capture in debug mode
        # overwhelms the Windows UDP receive queue for multi-MiB loopback bursts.
        asyncio.get_running_loop().set_debug(False)
        a, b = await self.pair()
        self.assertEqual(a.route, "p2p-lan")
        self.assertEqual(b.route, a.route)
        self.assertEqual(a._pc.sctp.transport.state, "connected")
        blocks = [
            bytes([i]) * size
            for i, size in enumerate(
                (
                    0,
                    1,
                    peer._FRAGMENT - 1,
                    peer._FRAGMENT,
                    peer._FRAGMENT + 1,
                    peer._MAX_MESSAGE,
                    peer._MAX_MESSAGE,
                    64,
                )
            )
        ]
        await asyncio.wait_for(asyncio.gather(*(a.send(data) for data in blocks), b.send(b"duplex")), 15)
        self.assertEqual(await asyncio.wait_for(a.recv(), 2), b"duplex")
        for expected in blocks:
            self.assertEqual(await asyncio.wait_for(b.recv(), 10), expected)
        self.assertEqual(self.signals, ["offer", "answer"])
        with self.assertRaises(ValueError):
            await a.send(bytes(peer._MAX_MESSAGE + 1))
        await asyncio.gather(a.close(), a.close())
        with self.assertRaises(ConnectionError):
            await asyncio.wait_for(b.recv(), 2)

    async def test_bad_frame_wakes_receiver(self):
        a, b = await self.pair()
        a._channel.send(b"bad")
        with self.assertRaises(ConnectionError):
            await asyncio.wait_for(b.recv(), 2)

    async def test_cancelled_offer_closes_transport(self):
        pc = peer.RTCPeerConnection(peer.RTCConfiguration(iceServers=[]))
        with patch.object(peer, "RTCPeerConnection", return_value=pc):
            task = asyncio.create_task(peer.connect(True, self.offer.put, self.answer.get))
            await asyncio.wait_for(self.offer.get(), 2)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
        self.assertEqual(pc.connectionState, "closed")
        self.assertEqual(pc.sctp.transport.transport.state, "closed")

    async def test_cancel_during_stun_drains_outstanding_probes(self):
        os.environ["TW_STUN_URL"] = "stun:example.invalid:3478"
        probing = asyncio.Event()
        completed = asyncio.Event()

        async def fake_stun(protocol, server):
            probing.set()
            await asyncio.sleep(0.05)
            completed.set()
            raise OSError("no STUN response")

        with patch("aioice.ice.server_reflexive_candidate", new=fake_stun):
            task = asyncio.create_task(peer.connect(True, self.offer.put, self.answer.get))
            await asyncio.wait_for(probing.wait(), 2)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
        self.assertTrue(completed.is_set())
        self.assertTrue(self.offer.empty())

    async def test_signalling_timeout(self):
        with self.assertRaises(asyncio.TimeoutError):
            await peer.connect(False, self.answer.put, self.offer.get, timeout=0.05)
