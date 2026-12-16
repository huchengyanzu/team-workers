"""Compare in-memory transfers over 127.0.0.1. See benchmarks/README.md."""

import argparse
import asyncio
import datetime
import hashlib
import importlib.util
import json
import os
import platform
import random
import secrets
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
PEER = HERE.parent / "prototype" / "ws_remote" / "peer_transport.py"
CHUNK = 256 * 1024
MIB = 1024 * 1024
NATIVE = ("tcp", "quic", "tcp-file", "quic-file")


def load_peer(path):
    # Also accepts a trusted, saved baseline module from another revision.
    spec = importlib.util.spec_from_file_location("peer_transport", path)
    peer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(peer)
    if not peer.available():
        raise RuntimeError("Install requirements-p2p.txt in the benchmark environment")
    return peer


async def webrtc(peer, payload, streams=None):
    """A fresh data channel per round. Signalling stays entirely in memory."""
    offer, answer = asyncio.Queue(), asyncio.Queue()
    output = bytearray()
    options = {"tunnel_id": secrets.token_hex(16), "streams": streams} if streams else {}
    begin = time.perf_counter()
    links = await asyncio.gather(
        peer.connect(True, offer.put, answer.get, **options),
        peer.connect(False, answer.put, offer.get, **options),
        return_exceptions=True,
    )
    ready = time.perf_counter()
    try:
        for link in links:
            if isinstance(link, BaseException):
                raise link
        sender, receiver = links

        async def send():
            for offset in range(0, len(payload), CHUNK):
                await sender.send(payload[offset : offset + CHUNK])

        async def receive():
            while len(output) < len(payload):
                data = await receiver.recv()
                if not data:
                    raise ValueError("Empty frame before end of stream")
                output.extend(data)

        cpu = time.process_time()
        start = time.perf_counter()
        await asyncio.gather(send(), receive())
        end = time.perf_counter()
        consumed = time.process_time() - cpu
        digest = hashlib.sha256(output).hexdigest()
        hashed = time.perf_counter()
        return dict(
            handshake_ms=(ready - begin) * 1000,
            transfer_ms=(end - start) * 1000,
            cpu_ms=consumed * 1000,
            sha256_ms=(hashed - end) * 1000,
            bytes=len(output),
            sha256=digest,
            **(sender.sample() if hasattr(sender, "sample") else {}),
        )
    finally:
        await asyncio.gather(*(x.close() for x in links if not isinstance(x, BaseException)))


def measure(row, expected_size, expected_digest):
    if row["bytes"] != expected_size or row["sha256"] != expected_digest:
        raise ValueError("Received payload failed size or SHA-256 verification")
    return dict(
        row,
        mbps=expected_size * 8 / (1000 * row["transfer_ms"]),
        cpu_pct=100 * row["cpu_ms"] / row["transfer_ms"],
        verified_ms=row["handshake_ms"] + row["transfer_ms"] + row["sha256_ms"],
    )


def summarize(rows):
    return {
        key: round(statistics.median(row[key] for row in rows), 3)
        for key in (
            "handshake_ms",
            "transfer_ms",
            "mbps",
            "cpu_ms",
            "cpu_pct",
            "sha256_ms",
            "verified_ms",
        )
    }


def prepare_fixture(directory, payload, *, export_der=False):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import pkcs12

    sample = directory / "sample"
    sample.write_bytes(payload)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .issuer_name(name)
        .subject_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .sign(key, hashes.SHA256())
    )
    # Transient PKCS#12 lives only in this process-private directory. Pin the
    # exact leaf certificate in the client and import the identity in memory.
    identity = directory / "loopback.p12"
    identity.write_bytes(
        pkcs12.serialize_key_and_certificates(
            b"localhost", key, cert, None, serialization.BestAvailableEncryption(b"loopback")
        )
    )

    if export_der:
        (directory / "cert.der").write_bytes(cert.public_bytes(serialization.Encoding.DER))
        with (directory / "key.der").open("xb") as f:
            if os.name == "posix":
                os.fchmod(f.fileno(), 0o600)
            f.write(
                key.private_bytes(
                    serialization.Encoding.DER,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
            )
    return sample, identity


def build_swift(directory):
    binary = directory / "native"
    subprocess.run(
        ["swiftc", "-O", str(HERE / "native_transport.swift"), "-o", str(binary)],
        check=True,
        timeout=120,
    )
    return binary


def native_runner(directory, payload):
    binary = build_swift(directory)
    sample, identity = prepare_fixture(directory, payload)

    def run(mode):
        with tempfile.TemporaryDirectory(dir=directory) as work:
            raw = subprocess.check_output(
                [binary, mode, sample, identity, str(CHUNK)], cwd=work, timeout=60
            )
            row = json.loads(raw)
            if mode.endswith("-file"):
                with (Path(work) / "received").open("rb") as f:
                    if hashlib.file_digest(f, "sha256").hexdigest() != row["sha256"]:
                        raise ValueError("Unexpected file contents after native transfer")
            return row

    return run


async def benchmark(args):
    payload = random.Random(args.seed).randbytes(args.mib * MIB)
    digest = hashlib.sha256(payload).hexdigest()
    results = {}
    report = {
        "platform": platform.platform(),
        "python": platform.python_version(),
        "bytes": len(payload),
        "sha256": digest,
        "chunk_bytes": CHUNK,
        "seed": args.seed,
        "rounds": args.rounds,
        "results": results,
    }
    with tempfile.TemporaryDirectory(prefix="tw-bench-") as tmp:
        native = None
        baseline = None
        protocols = args.protocols.copy()
        if args.baseline is not None:
            baseline = load_peer(args.baseline.resolve())
            report["baseline_sha256"] = hashlib.sha256(args.baseline.read_bytes()).hexdigest()
            protocols.insert(0, "baseline")
        if any(p.startswith("webrtc") for p in args.protocols):
            peer = load_peer(args.peer.resolve())
            from importlib.metadata import version

            report.update(
                peer_sha256=hashlib.sha256(args.peer.read_bytes()).hexdigest(),
                aiortc=version("aiortc"),
                aioice=version("aioice"),
            )
        if any(p in NATIVE for p in args.protocols):
            native = native_runner(Path(tmp), payload)

        async def sample(mode):
            if mode == "baseline" or mode.startswith("webrtc"):
                streams = int(mode[-1]) if "-" in mode else None
                with (
                    patch.dict(os.environ, TW_STUN_URL=""),
                    patch("aioice.ice.get_host_addresses", return_value=["127.0.0.1"]),
                ):
                    raw = await asyncio.wait_for(
                        webrtc(baseline if mode == "baseline" else peer, payload, streams), 90
                    )
            else:
                raw = native(mode)
            return measure(raw, len(payload), digest)

        for protocol in protocols:
            await sample(protocol)  # Exclude one complete warm-up round.
            results[protocol] = {"samples": []}
        for index in range(args.rounds):
            # Rotate the first position to distribute transient background load.
            first = index % len(protocols)
            for protocol in protocols[first:] + protocols[:first]:
                results[protocol]["samples"].append(await sample(protocol))
        for group in results.values():
            group["median"] = summarize(group["samples"])
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", type=Path, default=PEER, help="trusted peer_transport.py file")
    parser.add_argument(
        "--baseline", type=Path, help="also run this trusted 0.7.1 peer_transport.py in each round"
    )
    parser.add_argument(
        "--seed", type=int, default=710, help="use 80 to match the bulk file benchmark"
    )
    parser.add_argument("--mib", type=int, default=8)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument(
        "--protocols",
        choices=["webrtc", "webrtc-1", "webrtc-2", "webrtc-4", *NATIVE],
        nargs="+",
        default=["webrtc", "tcp", "quic"],
    )
    args = parser.parse_args()
    if not 1 <= args.mib <= 256 or not 1 <= args.rounds <= 50:
        parser.error("Expect 1-256 MiB and 1-50 rounds")
    if len(set(args.protocols)) != len(args.protocols):
        parser.error("Pass each protocol once")
    if any(p in NATIVE for p in args.protocols) and sys.platform != "darwin":
        parser.error("Native benchmarks require macOS 15+. Use --protocols webrtc elsewhere.")
    print(json.dumps(asyncio.run(benchmark(args)), indent=2))


if __name__ == "__main__":
    main()
