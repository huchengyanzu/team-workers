"""Exercise the actual device helpers, without a Hub, a production account or a network peer."""

import asyncio
import hashlib
import json
import os
import random
import socket
import tempfile
import time
import unittest
from pathlib import Path

from transport import CHUNK, HERE, MIB, prepare_fixture

BIN = HERE.parent / "packaging/dist/quic-dev"
LOOPBACK = "127.0.0.1"


def binary(name):
    supplied = os.getenv(f"TW_QUIC_{name.upper()}_BIN")
    if supplied:
        return Path(supplied).resolve(strict=True)
    path = BIN / name
    if not path.is_file():
        raise unittest.SkipTest(f"Build {path} to exercise this pairing")
    return path


async def stop(proc):
    if proc.returncode is None:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
    # A cancelled writer can leave a full stdout pipe. Drain it before wait().
    await asyncio.wait_for(proc.communicate(), 5)


async def copy_in(writer, path):
    with path.open("rb") as stream:
        while block := stream.read(CHUNK):
            writer.write(block)
            await writer.drain()


async def copy_out(reader, path, size):
    with path.open("xb") as stream:
        while size:
            data = await reader.read(min(CHUNK, size))
            if not data:
                raise EOFError(f"helper stream ended with {size} bytes outstanding")
            stream.write(data)
            size -= len(data)
        stream.flush()
        os.fsync(stream.fileno())


class Interop(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        # Avoid timing per-chunk asyncio debug instrumentation.
        asyncio.get_running_loop().set_debug(False)
        tmp = tempfile.TemporaryDirectory(prefix="tw-test-interop-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    async def spawn(self, name, *args):
        proc = await asyncio.create_subprocess_exec(
            binary(name),
            *args,
            cwd=self.root,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=None,
        )
        self.addAsyncCleanup(stop, proc)
        return proc

    async def listen(self, name, bind=LOOPBACK):
        prepare_fixture(self.root, b"", export_der=True)
        listener = await self.spawn(name, "listen", bind, self.root)
        line = await asyncio.wait_for(listener.stdout.readline(), 5)
        self.assertRegex(line, rb"^PORT [1-9][0-9]{0,4}\n$")
        port = line.decode("ascii").split()[1]
        self.assertLessEqual(int(port), 65535)
        return listener, port

    async def pair(self, client, server, *, wrong_cert=False, bind=LOOPBACK, host=LOOPBACK):
        binary(client)
        binary(server)
        listener, port = await self.listen(server, bind)
        # A connecting device has the intended listener's public certificate only.
        trusted = self.root / "client"
        trusted.mkdir()
        expected = self.root / "cert.der"
        if wrong_cert:
            unrelated = self.root / "unrelated"
            unrelated.mkdir()
            prepare_fixture(unrelated, b"", export_der=True)
            expected = unrelated / "cert.der"
        (trusted / "cert.der").write_bytes(expected.read_bytes())
        start = time.perf_counter()
        dialer = await self.spawn(client, "connect", host, port, trusted)
        if wrong_cert:
            # Do not close or write to stdin: either could cause an unrelated
            # pre-READY failure that masks an accidentally trusted certificate.
            async with asyncio.timeout(8):
                self.assertEqual(await dialer.stdout.readline(), b"")
                self.assertNotEqual(await dialer.wait(), 0)
            return
        async with asyncio.timeout(8):
            self.assertEqual(await dialer.stdout.readline(), b"READY\n")
            # One byte must be enough to open the bidirectional QUIC stream.
            dialer.stdin.write(b"\x00")
            await dialer.stdin.drain()
            self.assertEqual(await listener.stdout.readline(), b"READY\n")
            self.assertEqual(await listener.stdout.readexactly(1), b"\x00")
            listener.stdin.write(b"\xff")
            await listener.stdin.drain()
            self.assertEqual(await dialer.stdout.readexactly(1), b"\xff")
        return dialer, listener, (time.perf_counter() - start) * 1000

    async def transfer(self, client, server):
        dialer, listener, ready_ms = await self.pair(client, server)
        mib = int(os.getenv("TW_QUIC_INTEROP_MIB", "8"))
        self.assertTrue(1 <= mib <= 1024)
        source = self.root / "payload"
        dest = self.root / "received"
        rng = random.Random(80)
        digest = hashlib.sha256()
        with source.open("wb") as file:
            for _ in range(mib):
                block = rng.randbytes(MIB)
                file.write(block)
                digest.update(block)
        start = time.perf_counter()
        async with asyncio.timeout(30 + mib), asyncio.TaskGroup() as tg:
            tg.create_task(copy_in(dialer.stdin, source))
            tg.create_task(copy_out(listener.stdout, dest, source.stat().st_size))
        elapsed = time.perf_counter() - start
        with dest.open("rb") as file:
            self.assertEqual(hashlib.file_digest(file, "sha256").digest(), digest.digest())

        # Keep the same stream open. Exercise both directions concurrently with
        # different payloads, including a short final chunk and control-like bytes.
        async def exchange(tx, rx, seed):
            payload = b"READY\nPORT 1\n" + random.Random(seed).randbytes(2 * MIB + seed)

            async def send():
                for pos in range(0, len(payload), 65537):
                    tx.stdin.write(payload[pos : pos + 65537])
                    await tx.stdin.drain()

            async with asyncio.TaskGroup() as tg:
                tg.create_task(send())
                received = await rx.stdout.readexactly(len(payload))
            self.assertEqual(hashlib.sha256(received).digest(), hashlib.sha256(payload).digest())

        async with asyncio.timeout(15), asyncio.TaskGroup() as tg:
            tg.create_task(exchange(dialer, listener, 1))
            tg.create_task(exchange(listener, dialer, 2))

        # Both application streams are idle and all bytes have been accounted for.
        dialer.stdin.close()
        listener.stdin.close()
        async with asyncio.timeout(5):
            for proc in (dialer, listener):
                self.assertEqual(await proc.stdout.read(), b"")
                await proc.wait()
        print(
            json.dumps(
                {
                    "client": client,
                    "server": server,
                    "sha256": digest.hexdigest(),
                    "bytes": dest.stat().st_size,
                    "setup_ms": round(ready_ms, 2),
                    "copy_s": round(elapsed, 4),
                    "mib_s": round(mib / elapsed, 2),
                }
            ),
            flush=True,
        )

    async def cancel(self, client, server):
        dialer, listener, _ = await self.pair(client, server)
        # Stop the receiver while data is still in flight, leaving the sender's
        # stdin open. Both helpers must shut down without another local command.
        dialer.stdin.write(b"x" * (4 * MIB))
        self.assertEqual(await asyncio.wait_for(listener.stdout.readexactly(1), 5), b"x")
        listener.stdin.close()
        async with asyncio.timeout(8):
            await listener.stdout.read()
            await listener.wait()
            await dialer.wait()

    async def idle(self, name):
        listener, _ = await self.listen(name)
        listener.stdin.close()
        await asyncio.wait_for(listener.wait(), 4)

    async def test_apple_to_rust(self):
        await self.transfer("apple", "rust")

    async def test_rust_to_apple(self):
        await self.transfer("rust", "apple")

    async def test_apple_to_apple(self):
        await self.transfer("apple", "apple")

    async def test_rust_to_rust(self):
        await self.transfer("rust", "rust")

    async def test_apple_rejects_untrusted_peer(self):
        await self.pair("apple", "rust", wrong_cert=True)

    async def test_rust_rejects_untrusted_peer(self):
        await self.pair("rust", "apple", wrong_cert=True)

    async def final_bytes(self, client, server):
        dialer, listener, _ = await self.pair(client, server)
        payload = random.Random(15).randbytes(128 * 1024 + 7)
        async with asyncio.timeout(5):
            dialer.stdin.write(payload)
            await dialer.stdin.drain()
            dialer.stdin.close()
            data = await listener.stdout.read()
            self.assertEqual(len(data), len(payload))
            self.assertEqual(hashlib.sha256(data).digest(), hashlib.sha256(payload).digest())

    async def test_apple_eof_keeps_tail(self):
        await self.final_bytes("apple", "rust")

    async def test_rust_eof_keeps_tail(self):
        await self.final_bytes("rust", "apple")

    async def test_cancel_rust_receiver(self):
        await self.cancel("apple", "rust")

    async def test_cancel_apple_receiver(self):
        await self.cancel("rust", "apple")

    @unittest.skipUnless(socket.has_ipv6, "requires IPv6 loopback")
    async def test_ipv6_apple_to_rust(self):
        await self.pair("apple", "rust", bind="::1", host="::1")

    @unittest.skipUnless(socket.has_ipv6, "requires IPv6 loopback")
    async def test_ipv6_rust_to_apple(self):
        await self.pair("rust", "apple", bind="::1", host="::1")

    async def test_close_waiting_apple(self):
        await self.idle("apple")

    async def test_close_waiting_rust(self):
        await self.idle("rust")


if __name__ == "__main__":
    unittest.main()
