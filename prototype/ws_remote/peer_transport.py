"""One reliable WebRTC binary channel for one authenticated transfer.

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
    for protocol in getattr(gatherer._connection, "_protocols", ()):
        transport = protocol.transport
        if transport.get_extra_info("socket").family == socket.AF_INET6:
            transport.sendto = partial(_send_ipv6, transport.sendto)


def _route(pc, stats):
    # aiortc does not include data-only channels in RTCPeerConnection.getStats.
    # Use the selected ICE pair when available, never report candidate IPs.
    conn = getattr(pc.sctp.transport.transport, "_connection", None)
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


class _Link:
    route = "p2p"

    def __init__(self, pc):
        self._pc = pc
        self._channel = pc.createDataChannel("file-v1", negotiated=True, id=0, ordered=True)
        self._channel.bufferedAmountLowThreshold = _HIGH_WATER // 2
        self._opened = asyncio.Event()
        self._writable = asyncio.Event()
        self._sender = asyncio.Lock()
        self._inbox = asyncio.Queue()
        self._queued = 0
        self._partial = bytearray()
        self._remaining = 0
        self._failed = False
        self._closed = None
        self._channel.on("open", self._opened.set)
        self._channel.on("bufferedamountlow", self._writable.set)
        self._channel.on("message", self._receive)
        self._channel.on("close", self._fail)

        @pc.on("connectionstatechange")
        def state():
            if pc.connectionState in ("closed", "failed"):
                self._fail()

    def _fail(self):
        if not self._failed:
            self._failed = True
            self._opened.set()
            self._writable.set()
            self._inbox.put_nowait(None)

    def _check(self):
        if self._failed or self._channel.readyState != "open":
            raise ConnectionError("peer channel closed")

    def _receive(self, frame):
        if self._failed:
            return
        if not isinstance(frame, bytes) or len(frame) < _LENGTH.size:
            return self._fail()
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
            self._queued += len(self._partial)
            if self._queued > _MAX_QUEUED or self._inbox.qsize() >= 1024:
                return self._fail()
            self._inbox.put_nowait(bytes(self._partial))
            self._partial.clear()

    async def recv(self):
        data = await self._inbox.get()
        if data is None:
            self._inbox.put_nowait(None)
            raise ConnectionError("peer channel closed")
        self._queued -= len(data)
        return data

    async def send(self, data: bytes):
        if not isinstance(data, bytes) or len(data) > _MAX_MESSAGE:
            raise ValueError("expected binary data within the peer message limit")
        async with self._sender:
            try:
                for pos in range(0, max(1, len(data)), _FRAGMENT):
                    self._check()
                    while self._channel.bufferedAmount >= _HIGH_WATER:
                        self._writable.clear()
                        await self._writable.wait()
                        self._check()
                    self._channel.send(_LENGTH.pack(len(data) - pos) + data[pos : pos + _FRAGMENT])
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


async def connect(initiator: bool, signal_send, signal_recv, *, timeout=8, stun_server=None):
    """Return a duplex link or raise for caller-managed fallback to the Hub."""
    if not available():
        raise ConnectionError("optional WebRTC transport unavailable")
    servers = _servers(stun_server)
    pc = RTCPeerConnection(RTCConfiguration(iceServers=servers))
    link = _Link(pc)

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
        link.stats = {}
        link.route = _route(pc, link.stats)

    try:
        await asyncio.wait_for(handshake(), timeout)
    except BaseException:
        await link.close()
        raise
    return link
