"""Test HTTPS and WSS with a loopback TLS terminator and a process-local trust root."""
import asyncio
import datetime
import importlib.util
import ipaddress
import json
import sqlite3
import ssl
import subprocess
import tempfile
import unittest
from contextlib import closing, suppress

from local_pair import Pair, binary


def certificates(base):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    pem = serialization.Encoding.PEM
    now = datetime.datetime.now(datetime.timezone.utc)
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Disposable test CA")])
    ca = ec.generate_private_key(ec.SECP256R1())
    key = ec.generate_private_key(ec.SECP256R1())

    def issue(name, public, is_ca):
        builder = (x509.CertificateBuilder().serial_number(x509.random_serial_number())
                   .issuer_name(issuer).subject_name(name).public_key(public)
                   .not_valid_before(now - datetime.timedelta(minutes=1))
                   .not_valid_after(now + datetime.timedelta(hours=1))
                   .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), True))
        if not is_ca:
            address = x509.IPAddress(ipaddress.ip_address("127.0.0.1"))
            builder = builder.add_extension(x509.SubjectAlternativeName([address]), False)
        return builder.sign(ca, hashes.SHA256()).public_bytes(pem)

    root = base / "root.pem"
    leaf = base / "leaf.pem"
    private = base / "server.key"
    root.write_bytes(issue(issuer, ca.public_key(), True))
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    leaf.write_bytes(issue(name, key.public_key(), False))
    private.write_bytes(key.private_bytes(pem, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    private.chmod(0o600)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(leaf, private)
    return ctx, str(root)


async def proxy(ctx, port):
    async def copy(reader, writer):
        while block := await reader.read(65536):
            writer.write(block)
            await writer.drain()

    async def handle(reader, writer):
        upstream, dest = await asyncio.open_connection("127.0.0.1", port)
        tasks = [asyncio.create_task(copy(reader, dest)), asyncio.create_task(copy(upstream, writer))]
        try:
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            for stream in (dest, writer):
                stream.close()
                with suppress(OSError):
                    await stream.wait_closed()

    return await asyncio.start_server(handle, "127.0.0.1", 0, ssl=ctx)


@unittest.skipUnless(importlib.util.find_spec("cryptography"), "requires the P2P test dependencies")
class TLS(unittest.TestCase):
    def test_rust_client_and_device_behind_tls(self):
        with tempfile.TemporaryDirectory() as tmp, Pair(tmp) as p:
            ctx, ca = certificates(p.base)
            p.env.pop("SSL_CERT_DIR", None)
            p.env.update(SSL_CERT_FILE=ca, NO_PROXY="127.0.0.1", no_proxy="127.0.0.1")

            async def run():
                async with await proxy(ctx, p.http) as http, await proxy(ctx, p.ws) as ws:
                    base = f"https://127.0.0.1:{http.sockets[0].getsockname()[1]}"
                    url = f"wss://127.0.0.1:{ws.sockets[0].getsockname()[1]}/ws"
                    did, _, proc = await asyncio.to_thread(p.start, "secure", config={"server_url": url})
                    env = dict(p.env, REMOTE_TOKEN=p.token, REMOTE_SERVER=base)
                    cmd = [binary("client"), "--json", "exec", did, "--", "echo", "tls-ok"]
                    result = await asyncio.to_thread(subprocess.run, cmd, env=env, cwd=tmp,
                                                     capture_output=True, timeout=15)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(json.loads(result.stdout)["result"]["stdout"].strip(), "tls-ok")
                    # Removing the temporary CA must fail before submitting a second task.
                    del env["SSL_CERT_FILE"]
                    bad = await asyncio.to_thread(subprocess.run, cmd, env=env, cwd=tmp,
                                                  capture_output=True, timeout=15)
                    self.assertNotEqual(bad.returncode, 0)
                    self.assertNotIn(p.token.encode(), bad.stderr + bad.stdout)
                    with closing(sqlite3.connect(p.db)) as db:
                        self.assertEqual(db.execute("SELECT COUNT(*) FROM tasks").fetchone()[0], 1)
                    proc.terminate()
                    await asyncio.to_thread(proc.wait, timeout=5)

            asyncio.run(run())
