"""Verify the trial harness independently of a local Swift, Rust or Go installation."""

import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import quic_comparison as compare


class ComparisonTests(unittest.TestCase):
    def test_fixture_uses_same_key_and_certificate(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.serialization import pkcs12

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _, identity = compare.prepare_fixture(root, b"sample", export_der=True)
            key, cert, _ = pkcs12.load_key_and_certificates(identity.read_bytes(), b"loopback")
            self.assertEqual(
                cert.public_bytes(serialization.Encoding.DER), (root / "cert.der").read_bytes()
            )
            raw = serialization.load_der_private_key((root / "key.der").read_bytes(), None)
            self.assertEqual(raw.public_key(), key.public_key())

    def test_parent_rejects_false_success_and_cleans_up(self):
        data = b"fixture"
        digest = hashlib.sha256(data).hexdigest()

        def fake_trial(args, work):
            (Path(work) / "received").write_bytes(b"corrupt")
            return {"bytes": len(data), "sha256": digest}, 0, 0

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sample = root / "sample"
            sample.write_bytes(data)
            with (
                patch.object(compare.sys, "platform", "win32"),
                patch.object(compare, "windows_trial", fake_trial),
                self.assertRaisesRegex(ValueError, "digest mismatch"),
            ):
                compare.trial("ignored", "rust", sample, None, digest)
            self.assertEqual(list(root.iterdir()), [sample])

    def test_rotation_and_warmup(self):
        names = ["apple", "go", "rust"]
        calls = []

        def measure(binary, name, *args):
            calls.append(name)
            return {"verified_ms": len(calls)}

        with patch.object(compare, "trial", measure):
            result = compare.benchmark(1, 3, dict.fromkeys(names, Path(__file__)))
        self.assertEqual(calls, names + names + names[1:] + names[:1] + names[2:] + names[:2])
        self.assertEqual(result["results"]["apple"]["median"]["verified_ms"], 9)
        self.assertEqual(len(result["results"]["go"]["samples"]), 3)
