"""End-to-end transfer negotiation. TW_TEST_QUIC points to a local test build."""
import asyncio
import os
import unittest
from pathlib import Path
from unittest.mock import patch

import quic_transport as quic
import test_transfer_jobs
import transfer_device as td


class Channel(unittest.IsolatedAsyncioTestCase):
    def test_opt_out(self):
        with patch.dict(os.environ, TW_QUIC="off", TW_QUIC_HELPER=__file__):
            self.assertIsNone(quic.helper())

    async def test_reject_incorrect_proof(self):
        link = quic.Link(None, "11" * 16)
        proc = unittest.mock.Mock()
        proc.stdout = asyncio.StreamReader()
        proc.stdout.feed_data(b"READY\n" + bytes(32))
        link.proc = proc
        with self.assertRaisesRegex(ConnectionError, "invalid QUIC peer"):
            await link._authenticate(False, b"temporary")


class Devices:
    submit = test_transfer_jobs.Jobs.submit
    status = test_transfer_jobs.Jobs.status
    wait = test_transfer_jobs.Jobs.wait

    async def asyncSetUp(self):
        asyncio.get_running_loop().set_debug(False)
        self.enterContext(patch.dict(os.environ, TW_STUN_URL=""))
        await test_transfer_jobs.Jobs.asyncSetUp(self)


@unittest.skipUnless(td.peer_transport.available(), "requires WebRTC")
class Fallback(Devices, unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        for conn in self.hub.conns.values():
            conn.info["file_quic"] = 1

    async def test_one_legacy_client(self):
        next(iter(self.hub.conns.values())).info.pop("file_quic")
        with patch.object(quic, "connect") as connect:
            done = await self.wait(self.submit(route="direct"))
            connect.assert_not_called()
        self.assertEqual(done["attempts"], 1)
        self.assertEqual(done["relay_bytes"], 0)
        self.assertEqual(self.source.read_bytes(), self.dest.read_bytes())

    async def test_quic_failure_still_direct(self):
        with patch.object(quic, "connect", side_effect=TimeoutError()):
            done = await self.wait(self.submit(route="direct"))
        self.assertEqual(done["attempts"], 2)
        self.assertEqual(done["diagnostics"]["transport"], "webrtc")
        self.assertTrue(done["diagnostics"]["quic_failure"])
        self.assertEqual(done["relay_bytes"], 0)
        self.assertEqual(self.source.read_bytes(), self.dest.read_bytes())

    async def test_auto_uses_relay_last(self):
        with patch.object(quic, "connect", side_effect=ConnectionError()), patch.object(
            td.peer_transport, "connect", side_effect=TimeoutError()
        ):
            done = await self.wait(self.submit())
        self.assertEqual(done["attempts"], 3)
        self.assertEqual(done["route"], "relay")
        self.assertGreater(done["relay_bytes"], 0)
        self.assertEqual(self.source.read_bytes(), self.dest.read_bytes())


@unittest.skipUnless(os.getenv("TW_TEST_QUIC"), "set TW_TEST_QUIC to an absolute helper path")
class Native(Devices, unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.enterContext(patch.dict(os.environ, TW_QUIC_HELPER=os.environ["TW_TEST_QUIC"]))
        self.assertTrue(quic.helper())
        await super().asyncSetUp()
        for conn in self.hub.conns.values():
            self.assertEqual(conn.info.get("file_quic"), 1)

    def verified(self, done):
        self.assertTrue(done["verified"])
        self.assertEqual(done["diagnostics"]["transport"], "quic")
        self.assertEqual(done["relay_bytes"], 0)
        self.assertEqual(self.source.read_bytes(), self.dest.read_bytes())

    async def test_reuse_and_delta(self):
        first = await self.wait(self.submit())
        self.verified(first)
        self.assertFalse(first["diagnostics"]["reused"])
        data = self.source.read_bytes()
        self.source.write_bytes(bytes([data[0] ^ 1]) + data[1:])
        again = await self.wait(self.submit(overwrite=True))
        self.verified(again)
        self.assertTrue(again["diagnostics"]["reused"])
        self.assertEqual(again["wire_bytes"], 65536)

    async def test_nominated_port(self):
        with patch.object(quic, "_needs_bridge", return_value=True):
            done = await self.wait(self.submit(route="direct"))
        self.verified(done)
        self.assertEqual(done["diagnostics"]["quic_path"], "ice")

    async def test_interrupted_quic_resumes_over_webrtc(self):
        ack = td.Window.ack

        async def drop(flow, pipe):
            await ack(flow, pipe)
            if isinstance(pipe.link, quic.Link):
                raise td.NetworkError("interrupted after first ACK")

        with patch.object(td.Window, "ack", drop):
            done = await self.wait(self.submit(limit_bps=700000))
        self.assertGreater(done["resumed_bytes"], 0)
        self.assertEqual(done["attempts"], 2)
        self.assertEqual(done["diagnostics"]["transport"], "webrtc")
        self.assertEqual(done["relay_bytes"], 0)
        self.assertEqual(self.source.read_bytes(), self.dest.read_bytes())

    async def test_cancel(self):
        tid = self.submit(limit_bps=200000)
        active = await self.wait(tid, "running", lambda j: j["bytes"] > 0)
        self.assertEqual(active["diagnostics"]["transport"], "quic")
        self.status(tid, "cancel")
        await self.wait(tid, "canceled", lambda j: not j["cleanup_pending"])
        self.assertFalse(self.dest.exists())
        self.assertFalse(list(self.root.rglob("*.part")))

    @unittest.skipUnless(os.getenv("TW_TEST_QUIC_OTHER"), "requires second implementation")
    async def test_mixed_helpers_both_directions(self):
        launch = quic.Link._launch
        other = Path(os.environ["TW_TEST_QUIC_OTHER"])
        for role in ("listen", "connect"):
            async def mixed(link, binary, op, *args):
                await launch(link, other if op == role else binary, op, *args)

            self.source.write_bytes(os.urandom(2 * 1024 * 1024 + 11))
            with patch.object(quic.Link, "_launch", mixed), patch.object(
                td.peer_transport.Pool, "reserve", return_value=None
            ):
                self.verified(await self.wait(self.submit(route="direct", overwrite=True)))
