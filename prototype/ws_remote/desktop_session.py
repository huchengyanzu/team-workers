"""One attended WinDesk session attached to an existing Session 0 device.

No device credentials, generic RPC, or command execution in the assistant.
The background client owns the Hub connection and existing loopback listener.
"""

import asyncio
import concurrent.futures
import json
import os
import struct
import sys

from exec_server import win_current_sid, win_process_sid, win_tcp_owner_pid
from execution_context import execution_context, desktop_state
from windesk_protocol import BLOCK, valid

PROTOCOL = "tw-window/1"
ENDPOINT = "/api/local/window-session"
MAX_REQUEST = 2048
MAX_RESPONSE = BLOCK + 8192
UPGRADED = (
    f"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: {PROTOCOL}\r\n\r\n"
).encode("ascii")
ENDED = {"ok": False, "error": "SHARING_ENDED"}


def peer_session(writer, *, background):
    """Check the established socket in the peer direction, on both ends."""
    if sys.platform != "win32" or not getattr(sys, "frozen", False):
        return None
    import ctypes as c
    from ctypes import wintypes as w

    own = writer.get_extra_info("sockname")
    peer = writer.get_extra_info("peername")
    if not own or not peer or own[0] != "127.0.0.1" or peer[0] != own[0]:
        return None
    pid = win_tcp_owner_pid(own[1], peer[1])
    if not pid or pid == os.getpid():
        return None
    kernel = c.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.restype = w.HANDLE
    handle = kernel.OpenProcess(0x1000, False, pid)
    if not handle:
        return None
    try:
        proc = w.HANDLE(handle)
        session = w.DWORD()
        if not kernel.ProcessIdToSessionId(pid, c.byref(session)) or (session.value == 0) != background:
            return None
        path = c.create_unicode_buffer(32768)
        length = w.DWORD(len(path))
        if not kernel.QueryFullProcessImageNameW(proc, 0, path, c.byref(length)):
            return None
        if not os.path.samefile(path.value, sys.executable):
            return None
        if win_process_sid(pid) != win_current_sid() or pid != win_tcp_owner_pid(own[1], peer[1]):
            return None
        return session.value
    finally:
        kernel.CloseHandle(w.HANDLE(handle))


async def _read(reader, limit):
    (length,) = struct.unpack(">I", await reader.readexactly(4))
    if not 0 < length <= limit:
        raise ValueError("Invalid window session frame length")
    obj = json.loads((await reader.readexactly(length)).decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("Invalid window session frame")
    return obj


async def _write(writer, obj):
    data = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    writer.write(struct.pack(">I", len(data)) + data)
    await writer.drain()


class _Link:
    """Serialized request/reply pairs. A timeout invalidates the entire link."""

    def __init__(self, reader, writer, session):
        self.reader = reader
        self.writer = writer
        self.session = session
        self.loop = asyncio.get_running_loop()
        self.lock = asyncio.Lock()
        self.inflight = False
        self.state = "selecting"

    async def exchange(self, args):
        async with self.lock:
            if self.writer.is_closing():
                return ENDED.copy()
            try:
                await _write(self.writer, args)
                reply = await asyncio.wait_for(_read(self.reader, MAX_RESPONSE), 8)
                if type(reply.get("ok")) is not bool:
                    raise ValueError("Malformed window result")
                if self.writer.is_closing():
                    return ENDED.copy()
                return reply
            except (
                OSError,
                EOFError,
                ValueError,
                RecursionError,
                asyncio.TimeoutError,
                asyncio.CancelledError,
            ):
                self.writer.close()
                raise


class DesktopBroker:
    """Only used by a Windows Session 0 client with its local UI enabled."""

    installed = True

    def __init__(self):
        self.link = None
        self.changed = asyncio.Event()

    def info(self, context):
        link = self.link
        return {
            "version": 1,
            "installed": True,
            "interactive": bool(link and link.state == "sharing"),
            "assistant": link.state if link else "waiting",
            "desktop_session_id": link.session if link else None,
            "desktop_state": (context or {}).get("desktop_state") or desktop_state(link.session if link else 0),
        }

    def open_local(self):
        return {"error": "请在登录桌面启动 Team Workers 桌面助手"}

    def close(self):
        link, self.link = self.link, None
        if link:
            link.writer.close()
            self.changed.set()

    def _observe(self, link, reply):
        if self.link is not link:
            return False
        phase = reply.get("state")
        if not reply.get("ok") or phase not in ("selecting", "sharing"):
            self.close()
            return False
        if phase != link.state:
            link.state = phase
            self.changed.set()
        return True

    async def attach(self, reader, writer, session, device_id):
        # Caller already verified the loopback peer, ownership and device generation.
        if self.link is not None or not session:
            return False
        link = _Link(reader, writer, session)
        self.link = link
        self.changed.set()
        try:
            writer.write(UPGRADED)
            await _write(writer, {"device_id": device_id})
            while self.link is link and not writer.is_closing():
                if not link.inflight and not self._observe(link, await link.exchange({"op": "status"})):
                    break
                await asyncio.sleep(1)
        except (EOFError, OSError, ValueError, RecursionError, asyncio.TimeoutError):
            pass
        finally:
            if self.link is link:
                self.close()
        return True

    def request(self, args):
        """Called from the existing MCP worker thread. Never queue or replay input."""
        if not valid(args):
            return {"ok": False, "error": "invalid WinDesk request"}
        link = self.link
        if not link:
            if args["op"] == "status":
                return {"ok": True, "state": "waiting", **self.info(None)}
            return {"ok": False, "error": "NOT_SHARED"}
        future = asyncio.run_coroutine_threadsafe(self._request(link, args), link.loop)
        try:
            return future.result(timeout=9)
        except (
            concurrent.futures.TimeoutError,
            concurrent.futures.CancelledError,
            OSError,
            EOFError,
            ValueError,
            RecursionError,
        ):
            future.cancel()
            link.loop.call_soon_threadsafe(link.writer.close)
            return ENDED.copy()

    async def _request(self, link, args):
        if self.link is not link:
            return ENDED.copy()
        # A short internal status poll can finish first. Never queue a second user operation.
        if link.inflight:
            return {"ok": False, "error": "WinDesk busy"}
        if args["op"] != "status" and link.state != "sharing":
            return {"ok": False, "error": "NOT_SHARED"}
        link.inflight = True
        try:
            reply = await link.exchange(args)
            if self.link is not link:
                return ENDED.copy()
            if args["op"] == "status":
                self._observe(link, reply)
                reply.update(self.info(None))
            return reply
        finally:
            link.inflight = False


async def run_assistant(desk, port):
    """Interactive local invocation only. Never connect to the Hub or read device.json."""
    context = execution_context()
    if context.get("session_id") == 0:
        raise RuntimeError("后台会话无法显示窗口，请从本机浏览器的设备配置页打开桌面助手")
    if context.get("elevated"):
        raise RuntimeError("助手不能在管理员终端启动。请用同一账号的非提权浏览器打开设备配置页，点击“打开桌面助手”")
    if "desktop" not in context.get("modes", []) or not desk.installed:
        raise RuntimeError("请在已登录的普通 Windows 桌面使用包含助手的设备端发行包")
    reader, writer = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port), 4)
    try:
        if await asyncio.to_thread(peer_session, writer, background=True) != 0:
            raise RuntimeError("后台必须使用同一 Windows 账号和同一设备程序，且位于 Session 0")
        writer.write(
            (
                f"POST {ENDPOINT} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                f"Connection: Upgrade\r\nUpgrade: {PROTOCOL}\r\nX-Local-Config: 1\r\nContent-Length: 0\r\n\r\n"
            ).encode("ascii")
        )
        await writer.drain()
        headers = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
        if headers != UPGRADED:
            raise RuntimeError("后台尚未上线、版本不匹配或已有桌面助手")
        hello = await asyncio.wait_for(_read(reader, MAX_REQUEST), 4)
        device_id = hello.get("device_id")
        if (
            not isinstance(device_id, str)
            or not device_id
            or len(device_id) > 128
            or not device_id.isprintable()
        ):
            raise RuntimeError("后台返回的设备标识无效")
        opened = desk.open_local(device_id=device_id)
        if not opened.get("ok"):
            raise RuntimeError(opened.get("error", "无法打开窗口选择器"))
        print(
            "Team Workers ·", device_id, "请在 WinDesk 选择测试窗口。关闭此助手将停止共享。", flush=True
        )
        while True:
            args = await asyncio.wait_for(_read(reader, MAX_REQUEST), 12)
            if not valid(args):
                raise ValueError("Invalid WinDesk request")
            reply = await asyncio.to_thread(desk.request, args)
            await _write(writer, reply)
            if args["op"] == "status" and reply.get("state") not in ("selecting", "sharing"):
                break
    finally:
        desk.close()
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass
