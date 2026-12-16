"""QUIC file channel. The helper only sees one pinned stream, never a user path."""

import asyncio
import base64
import datetime
import hmac
import ipaddress
import os
import platform
import socket
import struct
import subprocess
import sys
import tempfile
from functools import partial
from pathlib import Path

import peer_transport as peer

_HEADER = struct.Struct("!16sI")
_MAX_FRAME = 1048576 + 65537


def helper():
    """Only an installed helper or an explicitly configured source build."""
    if os.environ.get("TW_QUIC", "").lower() in ("0", "off", "false"):
        return None
    if sys.platform == "darwin" and int(platform.mac_ver()[0].split(".")[0]) < 15:
        return None
    name = "team-workers-quic" + (".exe" if os.name == "nt" else "")
    binary = Path(getattr(sys, "_MEIPASS", Path(__file__).parent)) / name
    if not getattr(sys, "frozen", False) and os.environ.get("TW_QUIC_HELPER"):
        binary = Path(os.environ["TW_QUIC_HELPER"])
    return binary if binary.is_absolute() and binary.is_file() and os.access(binary, os.X_OK) else None


def _issue(root):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization as ser
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import pkcs12

    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    cert = (x509.CertificateBuilder().issuer_name(name).subject_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
            .sign(key, hashes.SHA256()))
    der = cert.public_bytes(ser.Encoding.DER)
    # The directory is private and short-lived. macOS imports PKCS#12 in memory.
    # Writing both formats on macOS also allows testing the Quinn implementation.
    if sys.platform == "darwin":
        (root / "loopback.p12").write_bytes(pkcs12.serialize_key_and_certificates(
            b"tw-file", key, cert, None, ser.BestAvailableEncryption(b"loopback")))
    (root / "key.der").write_bytes(
        key.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
    (root / "cert.der").write_bytes(der)
    return der


def _read_offer(msg):
    from aioice import Candidate

    if not isinstance(msg, dict) or msg.get("type") != "quic-1":
        raise ValueError("missing QUIC offer")
    for field in ("username", "password"):
        if not isinstance(msg.get(field), str) or not 1 <= len(msg[field]) <= 256:
            raise ValueError("invalid ICE credentials")
    lines = msg["sdp"].splitlines()
    if not 1 <= len(lines) <= 64:
        raise ValueError("invalid candidate count")
    for line in lines:
        if not line.startswith("a=candidate:"):
            raise ValueError("invalid ICE message")
        c = Candidate.from_sdp(line[12:])
        addr = ipaddress.ip_address(c.host)
        if (c.component != 1 or c.transport.lower() != "udp" or c.type not in ("host", "srflx")
                or not 0 < c.port <= 65535 or addr.is_unspecified or addr.is_multicast):
            raise ValueError("invalid UDP candidate")
        yield c


async def _negotiate(ice, send, receive, preferred):
    gathering = asyncio.create_task(ice.gather_candidates())
    try:
        await asyncio.shield(gathering)
    except asyncio.CancelledError:
        await asyncio.gather(gathering, return_exceptions=True)
        raise
    peer._windows_ipv6(ice)
    peer._prefer(ice, preferred)
    if not ice.local_candidates:
        raise ConnectionError("no ICE candidates")
    await send(dict(type="quic-1", username=ice.local_username, password=ice.local_password,
                    sdp="\r\n".join("a=candidate:" + c.to_sdp() for c in ice.local_candidates)))
    offer = await receive()
    candidates = list(_read_offer(offer))
    ice.remote_username, ice.remote_password = offer["username"], offer["password"]
    for candidate in candidates:
        await ice.add_remote_candidate(candidate)
    await ice.add_remote_candidate(None)
    await ice.connect()
    peer._buffer_selected(ice)
    return next(pair for pair in ice.get_statistics() if pair.selected)


class _Bridge(asyncio.DatagramProtocol):
    """Keep the nominated UDP port across NAT. Bridge encrypted packets locally."""

    def __init__(self, ice, port):
        self.ice = ice
        self.local = ("127.0.0.1", port) if port else None
        self.tx = asyncio.Queue(512)
        self.transport = None

    async def start(self):
        transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
            lambda: self, local_addr=("127.0.0.1", 0))
        self.transport = transport
        sock = transport.get_extra_info("socket")
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        except OSError:
            pass
        return sock.getsockname()[1]

    def datagram_received(self, data, addr):
        if self.local is None:
            self.local = addr
        if addr == self.local and not self.tx.full():
            self.tx.put_nowait(data)

    async def outbound(self):
        while True:
            await self.ice.send(await self.tx.get())

    async def inbound(self):
        while True:
            packet = await self.ice.recv()
            if self.local is not None:
                self.transport.sendto(packet, self.local)


def _needs_bridge(pair):
    # A new UDP port cannot assume the public mapping of a nominated ICE port.
    remote = pair.remote_candidate
    local_ip = ipaddress.ip_address(pair.local_candidate.host)
    remote_ip = ipaddress.ip_address(remote.host)
    return remote.type != "host" or local_ip.is_global != remote_ip.is_global or (
        remote_ip.version == 4 and remote_ip.is_global)


class Link:
    def __init__(self, ice, tunnel_id):
        self.ice = ice
        self.tunnel_id = tunnel_id
        self.token = peer._attempt(tunnel_id)
        self.proc = self.bridge = self._closed = self._on_failure = None
        self.pumps = []
        self.stats = {"streams": 1}
        self.route = "p2p"

    @property
    def healthy(self):
        return (self._closed is None and self.proc is not None and self.proc.returncode is None
                and not self.proc.stdout.at_eof() and all(not p.done() for p in self.pumps))

    def _park(self):
        self.token = None

    def activate(self, attempt):
        if self.token is not None or not self.healthy:
            raise ConnectionError("QUIC channel expired")
        self.token = peer._attempt(attempt)

    def sample(self):
        return {"rtt_ms": self.stats.get("rtt_ms")}

    async def send(self, data):
        if not self.token or not 0 < len(data) <= _MAX_FRAME:
            raise ValueError("invalid QUIC frame")
        self.proc.stdin.write(_HEADER.pack(self.token, len(data)))
        self.proc.stdin.write(data)
        await self.proc.stdin.drain()

    async def recv(self):
        header = await self.proc.stdout.readexactly(_HEADER.size)
        token, size = _HEADER.unpack(header)
        if token != self.token or not 0 < size <= _MAX_FRAME:
            raise ConnectionError("invalid QUIC frame")
        return await self.proc.stdout.readexactly(size)

    async def _launch(self, binary, *args):
        self.proc = await asyncio.create_subprocess_exec(
            str(binary), *map(str, args), stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )

    async def _authenticate(self, client, der):
        # The client pins the server key. Prove possession of the current
        # Hub-issued attempt secret before the listener processes file frames.
        if await self.proc.stdout.readline() != b"READY\n":
            raise ConnectionError("QUIC channel not ready")
        for sender in (True, False):
            mac = hmac.digest(self.token, (b"source" if sender else b"target") + der, "sha256")
            if client == sender:
                self.proc.stdin.write(mac)
                await self.proc.stdin.drain()
            elif not hmac.compare_digest(await self.proc.stdout.readexactly(len(mac)), mac):
                raise ConnectionError("invalid QUIC peer")

    async def _start_bridge(self, port):
        self.bridge = _Bridge(self.ice, port)
        local_port = await self.bridge.start()
        self.pumps = [asyncio.create_task(fn()) for fn in (self.bridge.inbound, self.bridge.outbound)]
        for pump in self.pumps:
            pump.add_done_callback(self._failed)
        return local_port

    def _failed(self, task):
        if self._closed is None:
            if self.proc and self.proc.returncode is None:
                try:
                    self.proc.terminate()
                except ProcessLookupError:
                    pass
            if self._on_failure:
                self._on_failure()

    async def handshake(self, binary, client, send, receive, preferred):
        pair = await _negotiate(self.ice, send, receive, preferred)
        self.route = peer.ice_route(self.ice, self.stats)
        with tempfile.TemporaryDirectory(prefix="tw-quic-") as tmp:
            root = Path(tmp)
            if client:
                signal = await receive()
                if signal.get("type") != "quic-path" or type(signal.get("port")) is not int:
                    raise ValueError("invalid QUIC endpoint")
                port = signal["port"]
                if not 0 <= port < 65536:
                    raise ValueError("invalid port")
                der = base64.b64decode(signal["cert"], validate=True)
                (root / "cert.der").write_bytes(der)
                bridge = port == 0
                if bridge:
                    host, port = "127.0.0.1", await self._start_bridge(None)
                else:
                    host = pair.remote_candidate.host
                await self._launch(binary, "connect", host, port, root)
            else:
                bridge = _needs_bridge(pair)
                host = "127.0.0.1" if bridge else pair.local_candidate.host
                der = _issue(root)
                await self._launch(binary, "listen", host, root)
                line = await self.proc.stdout.readline()
                if not line.startswith(b"PORT ") or not 0 < (port := int(line[5:])) < 65536:
                    raise ConnectionError("QUIC listener unavailable")
                if bridge:
                    await self._start_bridge(port)
                await send(dict(type="quic-path", port=0 if bridge else port,
                                cert=base64.b64encode(der).decode("ascii")))
            await self._authenticate(client, der)
            self.stats["quic_path"] = "ice" if bridge else "native"
            if not bridge:
                await self.ice.close()
                self.ice = None

    async def _shutdown(self):
        for task in self.pumps:
            task.cancel()
        if self.pumps:
            await asyncio.gather(*self.pumps, return_exceptions=True)
        if self.bridge and self.bridge.transport:
            self.bridge.transport.close()
        if self.proc:
            self.proc.stdin.close()
            if self.proc.returncode is None:
                try:
                    self.proc.kill()
                except ProcessLookupError:
                    pass
            # Consume unread stdout so wait() cannot deadlock on a paused pipe.
            await asyncio.gather(self.proc.stdout.read(), self.proc.wait(), return_exceptions=True)
        if self.ice:
            await self.ice.close()

    async def close(self):
        if not self._closed:
            self._closed = asyncio.create_task(self._shutdown())
        await asyncio.shield(self._closed)


async def connect(initiator, signal_send, signal_recv, *, timeout, stun_server, tunnel_id,
                  preferred=None, streams=1):
    import aioice

    binary = helper()
    if not binary:
        raise ConnectionError("QUIC helper unavailable")
    url = peer.stun_url(stun_server)
    stun = None
    if url:
        host, _, port = url[5:].partition(":")
        stun = (host, int(port or "3478"))

    class Connection(aioice.Connection):
        def data_received(self, data, component):
            if self._queue.qsize() < 512:
                super().data_received(data, component)

    ice = Connection(ice_controlling=initiator, stun_server=stun)
    if stun:
        ice.get_component_candidates = partial(ice.get_component_candidates, timeout=1.25)
    link = Link(ice, tunnel_id)
    try:
        await peer.timed(link.handshake(binary, initiator, signal_send, signal_recv, preferred), timeout)
    except BaseException:
        await link.close()
        raise
    return link
