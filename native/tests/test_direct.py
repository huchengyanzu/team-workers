"""P2P interop on two local processes. No public STUN or external services."""
import os
import tempfile
import unittest

from local_pair import Pair, ROOT
from test_transfers import submit, wait

HELPER = ROOT / "native/quic-rust/target/release" / (
    "team-workers-quic.exe" if os.name == "nt" else "team-workers-quic")


class Direct(unittest.TestCase):
    def exchange(self, transport, other="rust", hub="rust"):
        with tempfile.TemporaryDirectory() as tmp, Pair(tmp, hub=hub) as p:
            p.env.update(TW_QUIC="off" if transport == "webrtc" else "on",
                         TW_QUIC_HELPER=str(HELPER))
            a, x, _ = p.start("a")
            b, y, _ = p.start("b", implementation=other)
            data = os.urandom(1024 * 1024 + 811)
            (x / "file").write_bytes(data)
            for i, (s, src, t, dst) in enumerate([
                    (a, x / "file", b, y / "first"),
                    (a, x / "file", b, y / "second"),
                    (b, y / "second", a, x / "back")]):
                job = wait(p, submit(p, s, src, t, dst, route="direct"), seconds=20)
                self.assertTrue(job["route"].startswith("p2p"), job)
                self.assertEqual(job["relay_bytes"], 0)
                self.assertEqual(job["diagnostics"]["transport"], transport, job)
                if i == 1:
                    self.assertTrue(job["diagnostics"]["reused"], job)
                self.assertEqual(dst.read_bytes(), data)

    def test_native_quic(self):
        self.exchange("quic")

    @unittest.skipUnless(HELPER.is_file(), "build native/quic-rust in release mode first")
    def test_python_quic(self):
        self.exchange("quic", "python")

    def test_native_webrtc(self):
        self.exchange("webrtc")

    def test_python_webrtc(self):
        self.exchange("webrtc", "python", hub="python")
