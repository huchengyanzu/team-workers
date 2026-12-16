"""Bounded, reliable WebRTC data channels for authenticated file transfers.

The caller binds both signalling callbacks to the paired devices and the
current task. Only SDP travels via the callbacks. The peer has no file or
command API, and each new link gets a new ICE session and DTLS certificate.
"""

import asyncio
import ipaddress
import os
import re
import socket
import struct
import sys
from collections import OrderedDict
from functools import partial

try:
    from aiortc import (
        RTCConfiguration,
        RTCIceServer,
        RTCPeerConnection,
        RTCSessionDescription,
    )
except (ImportError, OSError):  # optional dependencies or missing native libraries
    RTCPeerConnection = None

_MAX_MESSAGE = (1 << 20) + 8192
_FRAGMENT = 48 * 1024  # fit both peers' 64 KiB SCTP message limit, including header
_LENGTH = struct.Struct("!I")
_HIGH_WATER = 1024 * 1024
_MAX_QUEUED = 16 * _MAX_MESSAGE
_MAX_SDP = 32768
_FRAME = struct.Struct("!16sQ")  # v2 only: Hub attempt nonce and per-fragment ordinal
_MAX_STREAMS = 4
_MAX_FRAMES = 1024
_RECEIVE_BUFFER = 4 << 20


async def timed(awaitable, seconds):
    """Keep external stop requests even when I/O finishes on the same loop tick."""
    if hasattr(asyncio, "timeout"):
        async with asyncio.timeout(seconds):
            return await awaitable
    # Python 3.10 wait_for can consume cancellation if its child just finished.
    task = asyncio.ensure_future(awaitable)
    try:
        done, _ = await asyncio.wait([task], timeout=seconds)
        if not done:
            raise asyncio.TimeoutError
        return task.result()
    finally:
        if not task.done():
            task.cancel()
        await asyncio.gather(task, return_exceptions=True)


def available():
    return RTCPeerConnection is not None


def stun_url(default=""):
    """A local setting (including explicit opt-out) wins over this paired Hub."""
    url = os.environ.get("TW_STUN_URL", default)
    if not isinstance(url, str):
        return ""
    url = url.strip()
    match = re.fullmatch(r"stun:([a-zA-Z0-9.-]{1,253})(?::([0-9]{1,5}))?", url)
    if not match or not 1 <= int(match[2] or 3478) <= 65535:
        return ""
    return url


def _servers(default=None):
    url = os.environ.get("TW_STUN_URL", "").strip() if default is None else default
    if not url:
        return []
    if not stun_url(url):
        raise ValueError("TW_STUN_URL must be a STUN URI")
    return [RTCIceServer(urls=url)]


def _description(signal, expected):
    if not isinstance(signal, dict) or signal.get("type") != expected:
        raise ValueError("unexpected peer signal")
    sdp = signal.get("sdp")
    if not isinstance(sdp, str) or not sdp.isascii() or len(sdp) > _MAX_SDP:
        raise ValueError("invalid SDP")
    lines = sdp.splitlines()
    media = [line for line in lines if line.startswith("m=")]
    if len(media) != 1 or not media[0].startswith("m=application "):
        raise ValueError("expected a single data channel")
    candidates = [line.split() for line in lines if line.startswith("a=candidate:")]
    if not 1 <= len(candidates) <= 64:
        raise ValueError("invalid candidate count")
    for c in candidates:
        if (
            len(c) < 8
            or c[2].lower() != "udp"
            or c[7] not in ("host", "srflx")
            or not 1 <= int(c[5]) <= 65535
        ):
            raise ValueError("expected a direct UDP candidate")
        addr = ipaddress.ip_address(c[4])
        if addr.is_multicast or addr.is_unspecified:
            raise ValueError("invalid candidate address")
    return RTCSessionDescription(type=expected, sdp=sdp)


def _send_ipv6(send, data, addr):
    # Python 3.11's Windows Proactor needs flowinfo and scope_id for WSASendTo.
    return send(data, (*addr, 0, 0) if len(addr) == 2 else addr)


def _windows_ipv6(gatherer):
    # Adapt only this connection's UDP endpoints, leaving the application event
    # loop and its subprocess support intact. aioice uses (host, port) pairs.
    if sys.platform != "win32" or not isinstance(asyncio.get_running_loop(), asyncio.ProactorEventLoop):
        return
    for protocol in getattr(getattr(gatherer, "_connection", gatherer), "_protocols", ()):
        transport = protocol.transport
        if transport.get_extra_info("socket").family == socket.AF_INET6:
            transport.sendto = partial(_send_ipv6, transport.sendto)


def _route(pc, stats):
    # aiortc does not include data-only channels in RTCPeerConnection.getStats.
    # Use the selected ICE pair when available, never report candidate IPs.
    conn = getattr(pc.sctp.transport.transport, "_connection", None)
    return ice_route(conn, stats)


def ice_route(conn, stats):
    for pair in getattr(conn, "get_statistics", lambda: ())():
        if pair.selected:
            local = ipaddress.ip_address(pair.local_candidate.host)
            remote = ipaddress.ip_address(pair.remote_candidate.host)
            rtt = pair.current_round_trip_time
            if rtt is not None:
                stats["rtt_ms"] = round(rtt * 1000)
            # Compare the mapping advertised by STUN with the actual peer seen
            # by ICE. Multiple interfaces may have unrelated mappings.
            if remote.version == 4 and remote.is_global:
                mappings = {(c.host, c.port) for c in conn.remote_candidates if c.type == "srflx"}
                if (pair.remote_candidate.host, pair.remote_candidate.port) in mappings:
                    stats["remote_mapping"] = "stable"
                elif len(mappings) == 1 and next(iter(mappings))[0] == str(remote):
                    stats["remote_mapping"] = "varies"
            if remote.version == 6:
                return "p2p-ipv6"
            if local.is_private and remote.is_private and pair.remote_candidate.type == "host":
                return "p2p-lan"
    return "p2p"


def _prefer(connection, preferred):
    """Raise an observed route in the ICE checklist without dropping alternatives."""
    if preferred not in ("p2p-ipv6", "p2p-lan", "p2p"):
        return
    for candidate in connection.local_candidates:
        address = ipaddress.ip_address(candidate.host)
        if address.version == 6:
            route = "p2p-ipv6"
        elif address.is_private and candidate.type == "host":
            route = "p2p-lan"
        else:
            route = "p2p"
        # Leave ICE local preference and component bits intact.
        preference = 126 if route == preferred else min(125, candidate.priority >> 24)
        candidate.priority = (preference << 24) | (candidate.priority & 0xFFFFFF)


def _buffer_selected(connection):
    # aioice sets 256 KiB on every candidate. Bursts on a fast link can drop
    # locally before the event loop drains them, causing SCTP retransmissions.
    # Grow only the nominated socket and accept the OS limit on a best-effort basis.
    for pair in getattr(connection, "_nominated", {}).values():
        try:
            sock = pair.protocol.transport.get_extra_info("socket")
            if (
                sock is not None
                and sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF) < _RECEIVE_BUFFER
            ):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, _RECEIVE_BUFFER)
        except (AttributeError, OSError):
            pass


def _attempt(value):
    if not isinstance(value, str) or not re.fullmatch("[0-9a-f]{32}", value):
        raise ValueError("invalid transfer attempt")
    return bytes.fromhex(value)


class Pool:
    """Idle links for exactly one authenticated Hub WebSocket.

    A ready/go exchange reserves both ends before the next attempt may send.
    Links can never be checked out concurrently, even in the opposite direction.
    """

    def __init__(self, *, ttl=90, limit=4):
        if limit < 1 or ttl <= 0:
            raise ValueError("pool limit and timeout must be positive")
        self._ttl = ttl
        self._limit = limit
        self._idle = OrderedDict()
        self._closing = set()
        self._closed = False

    def _discard(self, key):
        if key in self._idle:
            link, timer = self._idle.pop(key)
            timer.cancel()
            link._on_failure = None
            task = asyncio.create_task(link.close())
            self._closing.add(task)
            task.add_done_callback(self._closing.discard)

    def reserve(self, pair_id, reuse_id):
        key = pair_id, reuse_id
        slot = self._idle.get(key)
        if slot is None:
            return None
        link, timer = slot
        if timer.when() <= asyncio.get_running_loop().time() or not link.healthy:
            self._discard(key)
            return None
        self._idle.pop(key)
        timer.cancel()
        link._on_failure = None
        return link

    async def release(self, pair_id, link):
        if self._closed or not pair_id or not link.tunnel_id or not link.healthy:
            await link.close()
            return
        key = pair_id, link.tunnel_id
        self._discard(key)
        link._park()
        link._on_failure = partial(self._discard, key)
        timer = asyncio.get_running_loop().call_later(self._ttl, self._discard, key)
        self._idle[key] = link, timer
        while len(self._idle) > self._limit:
            self._discard(next(iter(self._idle)))

    async def close(self):
        self._closed = True
        for key in list(self._idle):
            self._discard(key)
        if self._closing:
            await asyncio.gather(*self._closing, return_exceptions=True)


class _Link:
    route = "p2p"

    def __init__(self, pc, tunnel_id=None, streams=1):
        self._pc = pc
        self.tunnel_id = tunnel_id
        self._token = _attempt(tunnel_id) if tunnel_id else None
        self._on_failure = None
        self._opened = asyncio.Event()
        self._writable = asyncio.Event()
        self._sender = asyncio.Lock()
        self._inbox = asyncio.Queue()
        self._queued = 0
        self._partial = bytearray()
        self._remaining = 0
        self._failed = False
        self._closed = None
        self._pending = {}
        self._send_seq = self._recv_seq = 0
        self._packets = self._retransmits = 0
        self.stats = {"streams": streams}
        self._channels = [
            pc.createDataChannel(
                "file-v2" if tunnel_id else "file-v1", negotiated=True, id=i, ordered=True
            )
            for i in range(streams)
        ]
        self._channel = self._channels[0]  # legacy channel
        self._limit = _HIGH_WATER // streams
        for channel in self._channels:
            channel.bufferedAmountLowThreshold = self._limit // 2
            channel.on("open", self._check_open)
            channel.on("bufferedamountlow", self._writable.set)
            channel.on("message", self._receive)
            channel.on("close", self._fail)

        # aiortc getStats() currently omits SCTP DATA retransmits. Count actual
        # send attempts on this association alone, never control or ACK chunks.
        send_chunk = getattr(pc.sctp, "_send_chunk", None)
        if send_chunk is not None:

            async def tracked(chunk, *args, **kwargs):
                count = getattr(chunk, "_sent_count", 0)
                if count:
                    self._packets += 1
                    self._retransmits += int(count > 1)
                await send_chunk(chunk, *args, **kwargs)

            pc.sctp._send_chunk = tracked

        @pc.on("connectionstatechange")
        def state():
            if pc.connectionState in ("closed", "failed"):
                self._fail()

    def sample(self):
        srtt = getattr(self._pc.sctp, "_srtt", None)
        rtt = round(srtt * 1000) if srtt is not None else self.stats.get("rtt_ms")
        return {"rtt_ms": rtt, "retransmits": self._retransmits, "packets": self._packets}

    def _park(self):
        # Hub confirmed that both sides have finished. Do not expose a previous
        # attempt's buffers to a new reader, even if a late SCTP message arrives.
        self._token = None
        self._pending.clear()
        self._partial.clear()
        self._remaining = self._queued = 0
        self._inbox.put_nowait(None)
        self._inbox = asyncio.Queue()
        self._send_seq = self._recv_seq = 0
        self._writable.set()

    def activate(self, attempt_hex):
        if not self.tunnel_id or self._token is not None or not self.healthy:
            raise ConnectionError("peer tunnel not idle")
        self._token = _attempt(attempt_hex)
        # Retain the initial ICE RTT for window sizing. A previous bulk
        # transfer's smoothed SCTP RTT includes its local queueing delay.
        if self.stats.get("rtt_ms") is None:
            self.stats.update(rtt_ms=self.sample()["rtt_ms"])
        self._packets = self._retransmits = 0

    @property
    def healthy(self):
        return (
            not self._failed
            and self._pc.connectionState == "connected"
            and all(c.readyState == "open" for c in self._channels)
        )

    def _check_open(self):
        if all(c.readyState == "open" for c in self._channels):
            self._opened.set()

    def _fail(self):
        if not self._failed:
            self._failed = True
            self._opened.set()
            self._writable.set()
            self._inbox.put_nowait(None)
            if self._on_failure is not None:
                self._on_failure()

    def _check(self):
        if not self.healthy or (self.tunnel_id and self._token is None):
            raise ConnectionError("peer channel closed")

    def _receive(self, frame):
        if self._failed or (self.tunnel_id and self._token is None):
            return
        if not isinstance(frame, bytes):
            return self._fail()
        if self.tunnel_id:
            if len(frame) < _FRAME.size:
                return self._fail()
            token, seq = _FRAME.unpack_from(frame)
            if token != self._token:
                return
            if seq < self._recv_seq or seq >= self._recv_seq + _MAX_FRAMES or seq in self._pending:
                return self._fail()
            frame = frame[_FRAME.size :]
        else:
            seq = self._recv_seq
        if not _LENGTH.size <= len(frame) <= _LENGTH.size + _FRAGMENT:
            return self._fail()
        self._queued += len(frame) - _LENGTH.size
        if self._queued > _MAX_QUEUED:
            return self._fail()
        self._pending[seq] = frame
        # Independent ordered SCTP streams may deliver fragments out of order.
        while self._recv_seq in self._pending:
            frame = self._pending.pop(self._recv_seq)
            self._recv_seq += 1
            remaining = _LENGTH.unpack_from(frame)[0]
            if (
                remaining > _MAX_MESSAGE
                or len(frame) != _LENGTH.size + min(_FRAGMENT, remaining)
                or (self._remaining and remaining != self._remaining)
            ):
                return self._fail()
            self._partial.extend(frame[_LENGTH.size :])
            self._remaining = max(0, remaining - _FRAGMENT)
            if not self._remaining:
                if self._inbox.qsize() >= _MAX_FRAMES:
                    return self._fail()
                self._inbox.put_nowait(bytes(self._partial))
                self._partial.clear()

    async def recv(self):
        inbox = self._inbox
        data = await inbox.get()
        if data is None or inbox is not self._inbox:
            inbox.put_nowait(None)
            raise ConnectionError("peer channel closed")
        self._queued -= len(data)
        return data

    async def send(self, data: bytes):
        if not isinstance(data, bytes) or len(data) > _MAX_MESSAGE:
            raise ValueError("expected binary data within the peer message limit")
        token = self._token
        async with self._sender:
            try:
                for pos in range(0, max(1, len(data)), _FRAGMENT):
                    self._check()
                    channel = self._channels[self._send_seq % len(self._channels)]
                    while channel.bufferedAmount >= self._limit:
                        self._writable.clear()
                        await self._writable.wait()
                        self._check()
                    if token != self._token:
                        raise ConnectionError("expired transfer attempt")
                    header = _FRAME.pack(token, self._send_seq) if token else b""
                    channel.send(header + _LENGTH.pack(len(data) - pos) + data[pos : pos + _FRAGMENT])
                    self._send_seq += 1
            except BaseException:
                # A fragmented message cannot be resumed in the same stream.
                self._fail()
                raise

    async def _shutdown(self):
        # A failed Windows UDP transport can leave aiortc waiting for shutdown.
        # Free the device command loop so that the Hub can start the fallback.
        try:
            await asyncio.wait_for(self._pc.close(), 3)
        except asyncio.TimeoutError:
            for protocol in getattr(self._pc.sctp.transport.transport._connection, "_protocols", ()):
                protocol.transport.abort()

    async def close(self):
        self._fail()
        if self._closed is None:
            self._closed = asyncio.create_task(self._shutdown())
        await asyncio.shield(self._closed)


async def connect(
    initiator: bool,
    signal_send,
    signal_recv,
    *,
    timeout=8,
    stun_server=None,
    tunnel_id=None,
    preferred=None,
    streams=1,
):
    """Return a duplex link or raise for caller-managed fallback to the Hub."""
    if not available():
        raise ConnectionError("optional WebRTC transport unavailable")
    if tunnel_id is not None:
        _attempt(tunnel_id)
    if type(streams) is not int or not 1 <= streams <= (_MAX_STREAMS if tunnel_id else 1):
        raise ValueError("invalid peer stream count")
    servers = _servers(stun_server)
    pc = RTCPeerConnection(RTCConfiguration(iceServers=servers))
    link = _Link(pc, tunnel_id, streams)

    async def handshake():
        # Both peers gather concurrently. Drain any STUN probes before close.
        gatherer = pc.sctp.transport.transport.iceGatherer
        # Bound gathering per ICE connection. A single disconnected virtual
        # adapter must not hold all usable host and mapped candidates for 5 s.
        conn = gatherer._connection
        if servers and hasattr(conn, "get_component_candidates"):
            conn.get_component_candidates = partial(conn.get_component_candidates, timeout=1.25)
        gathering = asyncio.create_task(gatherer.gather())
        try:
            await asyncio.shield(gathering)
        except asyncio.CancelledError:
            await asyncio.gather(gathering, return_exceptions=True)
            raise
        _windows_ipv6(gatherer)
        _prefer(conn, preferred)
        if not gatherer.getLocalCandidates():
            raise ConnectionError("no ICE candidates")
        if not initiator:
            await pc.setRemoteDescription(_description(await signal_recv(), "offer"))
        await pc.setLocalDescription(await (pc.createOffer() if initiator else pc.createAnswer()))
        desc = pc.localDescription
        await signal_send({"type": desc.type, "sdp": desc.sdp})
        if initiator:
            await pc.setRemoteDescription(_description(await signal_recv(), "answer"))
        await link._opened.wait()
        link._check()
        _buffer_selected(conn)
        link.route = _route(pc, link.stats)

    try:
        await timed(handshake(), timeout)
    except BaseException:
        await link.close()
        raise
    return link
