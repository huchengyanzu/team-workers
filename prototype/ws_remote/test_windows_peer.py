"""Exercise Windows loopback identity with a second, unprivileged Python process. No GUI."""

import asyncio
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import desktop_session as ds


@unittest.skipUnless(sys.platform == "win32", "requires the Windows TCP owner table")
class WindowsPeerTests(unittest.IsolatedAsyncioTestCase):
    async def test_both_directions_identify_the_peer(self):
        conn = asyncio.get_running_loop().create_future()

        def accept(reader, writer):
            conn.set_result((reader, writer))

        server = await asyncio.start_server(accept, "127.0.0.1", 0)
        self.addAsyncCleanup(server.wait_closed)
        self.addCleanup(server.close)
        # A Windows venv executable is a redirector with its own PID.
        # Use the underlying interpreter as the simulated single-file app.
        binary = getattr(sys, "_base_executable", sys.executable)
        child = await asyncio.create_subprocess_exec(
            binary,
            "-I",
            "-c",
            "import socket,sys; s=socket.create_connection(('127.0.0.1', int(sys.argv[1])), 10); s.recv(1)",
            str(server.sockets[0].getsockname()[1]),
        )
        try:
            _, writer = await asyncio.wait_for(conn, 5)
            self.addAsyncCleanup(writer.wait_closed)
            self.addCleanup(writer.close)
            own = writer.get_extra_info("sockname")[1]
            peer = writer.get_extra_info("peername")[1]
            self.assertEqual(ds.win_tcp_owner_pid(own, peer), child.pid)
            self.assertEqual(ds.win_tcp_owner_pid(peer, own), ds.os.getpid())
            session = ds.execution_context()["session_id"]
            with (
                patch.object(sys, "frozen", True, create=True),
                patch.object(sys, "executable", binary),
            ):
                self.assertEqual(ds.peer_session(writer, background=session == 0), session)
                self.assertIsNone(ds.peer_session(writer, background=session != 0))
        finally:
            server.close()
            if conn.done() and not conn.cancelled():
                conn.result()[1].close()
            await asyncio.wait_for(child.wait(), 12)
        self.assertEqual(child.returncode, 0)
