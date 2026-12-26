#!/usr/bin/env python3
"""安装包下载：分块发送、内存有界、HEAD 无响应体、异常时断开而非补写响应。"""
import asyncio
import hashlib
import tempfile
import tracemalloc
import unittest
from pathlib import Path
from unittest.mock import patch

import server
from server import Hub, HttpApi

NAME = "team-workers-device-linux"
SIZE = 48 * 1024 * 1024


class Downloads(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        (root / "ui" / "downloads").mkdir(parents=True)
        self.package = root / "ui" / "downloads" / NAME
        block = bytes(range(256)) * 4096
        with open(self.package, "wb") as f:
            for _ in range(SIZE // len(block)):
                f.write(block)
        self.digest = hashlib.sha256(block * (SIZE // len(block))).hexdigest()
        ui = patch.object(server, "UI_DIR", root / "ui")
        ui.start()
        self.addCleanup(ui.stop)
        db = str(root / "hub.db")
        self.api = HttpApi(Hub(db, "t"), db, "t")
        self.http = await asyncio.start_server(self.api.handle, "127.0.0.1", 0)
        self.addAsyncCleanup(self.stop)
        self.port = self.http.sockets[0].getsockname()[1]

    async def stop(self):
        self.http.close()
        await self.http.wait_closed()

    async def request(self, method="GET", name=NAME):
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
        writer.write(f"{method} /downloads/{name} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        await writer.drain()
        head = (await reader.readuntil(b"\r\n\r\n")).decode()
        return reader, writer, head

    async def fetch(self):
        reader, writer, head = await self.request()
        digest, total = hashlib.sha256(), 0
        while chunk := await reader.read(65536):
            digest.update(chunk)
            total += len(chunk)
        writer.close()
        return head, digest.hexdigest(), total

    async def test_parallel_downloads_are_complete_with_bounded_memory(self):
        tracemalloc.start()
        self.addCleanup(tracemalloc.stop)
        results = await asyncio.gather(*(self.fetch() for _ in range(4)))
        peak = tracemalloc.get_traced_memory()[1]
        for head, digest, total in results:
            self.assertIn("200", head.splitlines()[0])
            self.assertEqual(head.lower().count("content-length:"), 1)
            self.assertIn(f"Content-Length: {SIZE}\r\n", head)
            self.assertIn(f'filename="{NAME}"', head)
            self.assertEqual((digest, total), (self.digest, SIZE))
        self.assertLess(peak, SIZE // 2)

    async def test_head_has_length_without_body(self):
        reader, writer, head = await self.request("HEAD")
        self.assertIn(f"Content-Length: {SIZE}\r\n", head)
        self.assertEqual(await reader.read(), b"")
        writer.close()

    async def test_missing_and_unlisted_names_are_404(self):
        for name in ("device-remote.zip", "../hub.db", "hub.db"):
            _, writer, head = await self.request(name=name)
            self.assertIn("404", head.splitlines()[0])
            writer.close()

    async def test_stalled_client_is_released(self):
        with patch.object(HttpApi, "_SEND_TIMEOUT", 0.2):
            reader, writer, _ = await self.request()
            await asyncio.sleep(1)
            total = 0
            try:
                while chunk := await reader.read(65536):
                    total += len(chunk)
            except ConnectionError:
                pass
            self.assertLess(total, SIZE)
            writer.close()


if __name__ == "__main__":
    unittest.main()
