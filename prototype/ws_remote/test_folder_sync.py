"""Folder CLI acceptance and transfer protocol failure tests, using isolated devices."""
import base64
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
import zlib

import test_operations
from file_tools import FileTools
from transfer import transfer, CHUNK, unpack_chunk


class FolderCLI(unittest.IsolatedAsyncioTestCase):
    asyncSetUp = test_operations.Operations.asyncSetUp
    cli = test_operations.Operations.cli

    async def test_diff_relay_download(self):
        project = self.root / "project"
        (project / "resources/空").mkdir(parents=True)
        packet = b"abc" * CHUNK + os.urandom(1500)
        (project / "resources/config").write_bytes(packet)
        (project / "empty").write_bytes(b"")
        dst = self.root / "published"
        preview = await self.cli("diff", project, dst, "--to", "alpha")
        self.assertEqual(preview["added"], ["empty", "resources/config"])
        self.assertFalse(dst.exists())
        first = await self.cli("sync", project, dst, "--to", "alpha", "--compress")
        self.assertEqual(first["copied"], 2)
        self.assertLess(first["payload_bytes"], len(packet))
        self.assertTrue((dst / "resources/空").is_dir())
        self.assertEqual((dst / "resources/config").read_bytes(), packet)
        second = await self.cli("sync", project, dst, "--to", "alpha")
        self.assertEqual(second["copied"], 0)
        self.assertEqual(second["unchanged"], preview["added"])
        relay = await self.cli("sync", "published", "beta-dir", "--from", "alpha", "--to", "beta",
                               "--compress", "--include", "resources/config", "--include", "empty")
        self.assertEqual(relay["copied"], 2)
        self.assertFalse((self.root / "beta-dir/resources/空").exists())
        local = self.root / "local"
        await self.cli("sync", "beta-dir", local, "--from", "beta", "--include", "resources")
        self.assertEqual((local / "resources/config").read_bytes(), packet)
        self.assertFalse((local / "empty").exists())
        self.assertEqual(self.hub._q("select count(*) from tasks")[0][0], 0)

    async def test_conflict_preflight_and_update(self):
        src = self.root / "a"
        dst = self.root / "b"
        src.mkdir()
        dst.mkdir()
        (src / "new").write_text("new")
        (src / "old").write_text("one")
        (dst / "old").write_text("two")
        (dst / "keep").write_text("safe")
        preview = await self.cli("diff", src, dst, "--to", "alpha")
        self.assertEqual(preview["updated"], ["old"])
        self.assertEqual(preview["only_destination"], ["keep"])
        await self.cli("sync", src, dst, "--to", "alpha", code=1)
        self.assertFalse((dst / "new").exists())
        self.assertEqual((dst / "old").read_text(), "two")
        await self.cli("sync", src, dst, "--to", "alpha", "--overwrite")
        self.assertEqual((dst / "old").read_text(), "one")
        self.assertEqual((dst / "keep").read_text(), "safe")
        await self.cli("sync", src, dst, "--to", "alpha", "--to-hostname", "wrong-host", code=1)
        await self.cli("sync", src, dst, "--to", "alpha", "--include", "../x", code=1)

    async def test_skips_links_and_rejects_destination_link(self):
        src = self.root / "source"
        dst = self.root / "destination"
        src.mkdir()
        dst.mkdir()
        (src / "allowed").write_bytes(b"data")
        try:
            (src / "link").symlink_to(self.root, target_is_directory=True)
        except OSError:
            self.skipTest("OS does not permit symlink creation")
        (dst / "allowed").symlink_to(src / "allowed")
        preview = await self.cli("diff", src, dst, "--from", "alpha")
        self.assertEqual(preview["skipped"], ["link"])
        self.assertEqual(preview["conflicts"], ["allowed"])
        await self.cli("sync", src, dst, "--from", "alpha", "--overwrite", code=1)
        self.assertTrue((dst / "allowed").is_symlink())

    async def test_resume(self):
        project = self.root / "src"
        project.mkdir()
        content = os.urandom(CHUNK + 101)
        (project / "out").write_bytes(content)
        digest = hashlib.sha256(content).hexdigest()
        destination = self.root / "release"
        destination.mkdir()
        key = hashlib.sha256(b"out" + digest.encode()).hexdigest()
        part = destination / (".tw-" + key + ".part")
        part.write_bytes(content[:173])
        reply = await self.cli("sync", project, destination, "--to", "alpha", "--compress")
        self.assertEqual(reply["resumed_bytes"], 173)
        self.assertEqual((destination / "out").read_bytes(), content)
        self.assertFalse(part.exists())


class FolderWire(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.files = FileTools([str(self.root)])

    def send(self, op, relative="", **kw):
        return transfer(self.files, dict(path=str(self.root), relative=relative, op=op, **kw))

    def test_paths(self):
        for relative in ("/a", "C:/temp", "a:b", "CON.txt", "PRN", "foo/../x", ".",
                         "x.", "abc  ", "../..", "a\\b", "a//b"):
            with self.subTest(relative=relative):
                self.assertFalse(self.send("mkdir", relative)["ok"])
        self.assertFalse(transfer(self.files, dict(path=str(self.root.parent), op="scan", relative=""))["ok"])
        (self.root / "one").write_bytes(b"1")
        os.link(self.root / "one", self.root / "two")
        self.assertFalse(self.send("stat", "two")["ok"])

    def test_linked_parent_and_explicit_root(self):
        (self.root / "real").mkdir()
        try:
            (self.root / "alias").symlink_to(self.root / "real", target_is_directory=True)
        except OSError:
            self.skipTest("OS does not permit symlink creation")
        self.assertFalse(self.send("mkdir", "alias/other")["ok"])
        self.assertFalse(transfer(FileTools(), dict(path=str(self.root / "alias/new"),
                                                    op="mkdir", relative=""))["ok"])
        self.assertEqual(list((self.root / "real").iterdir()), [])

    def test_virtual_root(self):
        host = FileTools(["/project"], virtual_root=str(self.root))
        reply = transfer(host, dict(path="/project", op="mkdir", relative="build"))
        self.assertTrue(reply["ok"], reply)
        self.assertTrue((self.root / "project/build").is_dir())
        self.assertFalse(transfer(host, dict(path="/outside", op="mkdir", relative="build"))["ok"])

    def test_pagination_and_directory_change(self):
        for i in range(267):
            (self.root / f"{i:03}").touch()
        page = self.send("scan")
        names = []
        while True:
            self.assertTrue(page["ok"])
            names.extend(e["name"] for e in page["entries"])
            if not page["more"]:
                break
            page = self.send("scan", after=names[-1], version=page["version"])
        self.assertEqual(names, [f"{i:03}" for i in range(267)])
        self.assertFalse(self.send("scan", after="100", version="bad")["ok"])

    def test_compression_bounds(self):
        raw = zlib.compress(b"w" * CHUNK)
        self.assertEqual(len(unpack_chunk(base64.b64encode(raw).decode(), "zlib")), CHUNK)
        for payload in (raw[:10], raw + raw, b"invalid", zlib.compress(b"w" * (CHUNK + 20))):
            with self.assertRaises(ValueError):
                unpack_chunk(base64.b64encode(payload).decode(), "zlib")

    def test_changed_destination(self):
        path = self.root / "locked"
        path.write_bytes(b"one")
        entry = self.send("stat", "locked")
        path.write_bytes(b"other")
        reply = self.send("begin", "locked", expected_version=entry["version"], overwrite=True,
                          size=0, sha256=hashlib.sha256(b"").hexdigest())
        self.assertFalse(reply["ok"])
        self.assertEqual(path.read_bytes(), b"other")
