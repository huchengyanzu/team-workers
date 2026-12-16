"""File protocol invariants exercised on disk without network or device accounts."""

import errno
import hashlib
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from file_tools import FileTools
from transfer_files import Destination, MAX_BLOCK, Source


class TransferFilesTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.files = FileTools([str(self.root)])
        self.source = self.root / "input"
        self.data = b"some test bytes"
        self.source.write_bytes(self.data)
        self.src = Source(self.files, "input")
        (self.entry,) = self.src.manifest()
        self.out = self.root / "target"

    def target(self, task="tx-0123456789abcdef01234567", overwrite=False):
        return Destination(self.files, "target", task, overwrite)

    def test_reconstruct_pause_resume_skip(self):
        self.data = os.urandom(MAX_BLOCK + 127)
        self.source.write_bytes(self.data)
        (entry,) = self.src.manifest()
        first = self.target()
        self.assertFalse(first.begin(entry)["complete"])
        self.assertEqual(first.append(entry, 0, self.src.read(entry, 0, MAX_BLOCK)), MAX_BLOCK)
        self.assertFalse(self.out.exists())
        second = self.target()
        state = second.begin(entry)
        self.assertEqual(state["offset"], MAX_BLOCK)
        self.assertEqual(state["prefix"], self.src.prefix(entry, MAX_BLOCK))
        tail = self.src.read(entry, MAX_BLOCK, MAX_BLOCK)
        self.assertEqual(len(tail), 127)
        second.append(entry, MAX_BLOCK, tail)
        self.src.verify(entry)
        second.commit(entry)
        self.assertEqual(self.out.read_bytes(), self.data)
        self.assertTrue(self.target().begin(entry)["complete"])
        self.assertEqual(self.target().cleanup(), 0)
        self.assertFalse(list(self.root.rglob("*.part")))

    def test_recursive_folder_empty_files_and_directories(self):
        src = self.root / "原文件夹"
        (src / "子目录" / "empty").mkdir(parents=True)
        (src / "zero").touch()
        (src / "子目录" / "a b").write_bytes(self.data)
        (src / (".tw-" + "a" * 64 + ".part")).write_bytes(b"unrelated staged file")
        sender = Source(self.files, str(src))
        dest = self.target()
        items = sender.manifest()
        self.assertEqual(len(items), 5)
        self.assertEqual(items[0]["relative"], "")
        for entry in items:
            state = dest.begin(entry)
            if entry["kind"] == "dir":
                self.assertTrue(state["complete"])
            else:
                if entry["size"]:
                    dest.append(entry, 0, sender.read(entry, 0, entry["size"]))
                dest.commit(entry)
        self.assertTrue((self.out / "子目录" / "empty").is_dir())
        self.assertEqual((self.out / "子目录" / "a b").read_bytes(), self.data)
        self.assertEqual((self.out / "zero").stat().st_size, 0)

    def test_cancel_only_affected_parts_after_restart(self):
        self.out.mkdir()
        rel = dict(self.entry, relative="nested/demo")
        dest = self.target("task_a")
        other = self.target("task_b")
        self.assertFalse(dest.begin(rel)["complete"])
        self.assertFalse(other.begin(rel)["complete"])
        dest.append(rel, 0, self.data[:4])
        other.append(rel, 0, self.data[:3])
        (self.out / "previous").write_text("keep")
        unrelated = self.out / (".tw-" + "a" * 64 + ".part")
        unrelated.touch()
        self.assertEqual(self.target("task_a").cleanup(), 1)
        self.assertEqual(self.target("task_a").cleanup(), 0)
        self.assertEqual(self.target("task_b").begin(rel)["offset"], 3)
        self.assertEqual(self.target("task_b").cleanup(), 1)
        self.assertTrue(unrelated.is_file())
        self.assertEqual((self.out / "previous").read_text(), "keep")

    def test_prefix_conflict_and_bad_content_preserve_target(self):
        self.out.write_bytes(b"keep until ready")
        with self.assertRaisesRegex(ValueError, "overwrite"):
            self.target().begin(self.entry)
        dest = self.target(overwrite=True)
        dest.begin(self.entry)
        dest.append(self.entry, 0, bytes(len(self.data)))
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            dest.commit(self.entry)
        self.assertEqual(self.out.read_bytes(), b"keep until ready")
        bad = dest.begin(self.entry)
        self.assertNotEqual(self.src.prefix(self.entry, bad["offset"]), bad["prefix"])
        reset = dest.reset(self.entry)
        self.assertEqual(reset["offset"], 0)
        self.assertEqual(reset["prefix"], hashlib.sha256().hexdigest())
        dest.append(self.entry, 0, self.data)
        dest.commit(self.entry)
        self.assertEqual(self.out.read_bytes(), self.data)

    def test_source_replacement_rejected_for_read_prefix_and_verify(self):
        temp = self.root / "replacement"
        temp.write_bytes(bytes(len(self.data)))
        os.replace(temp, self.source)
        with self.assertRaisesRegex(ValueError, "source changed"):
            self.src.verify(self.entry)
        with self.assertRaisesRegex(ValueError, "source changed"):
            self.src.read(self.entry, 0, 1)
        with self.assertRaisesRegex(ValueError, "source changed"):
            self.src.prefix(self.entry, 1)

    def test_invalid_lengths_and_replays(self):
        with self.assertRaises(ValueError):
            self.src.read(self.entry, 0, MAX_BLOCK + 1)
        dest = self.target()
        dest.begin(self.entry)
        for offset, block in [(0, b""), (0, self.data + b"a"), (1, b"a"), (-1, b"a")]:
            with self.assertRaises(ValueError):
                dest.append(self.entry, offset, block)
        self.assertEqual(dest.append(self.entry, 0, b"so"), 2)
        self.assertEqual(dest.append(self.entry, 0, b"so"), 2)
        with self.assertRaises(ValueError):
            dest.append(self.entry, 0, b"no")

    def test_reject_target_change_during_transfer(self):
        self.out.write_bytes(b"existing")
        dest = self.target(overwrite=True)
        dest.begin(self.entry)
        dest.append(self.entry, 0, self.data)
        self.out.write_bytes(b"changed independently")
        with self.assertRaisesRegex(ValueError, "destination changed"):
            dest.commit(self.entry)
        self.assertEqual(dest.cleanup(), 1)
        self.assertEqual(self.out.read_bytes(), b"changed independently")

    def test_native_sizes_are_not_limited_by_the_legacy_api(self):
        dest = self.target()
        with patch("transfer_files.shutil.disk_usage", return_value=SimpleNamespace(free=2**50)):
            self.assertEqual(dest.begin(dict(self.entry, size=2**40))["offset"], 0)
        with self.assertRaises(ValueError):
            dest.begin(dict(self.entry, size=2**63))
        self.assertEqual(dest.cleanup(), 1)

    def test_space_shortage_keeps_existing_partial(self):
        dest = self.target()
        dest.begin(self.entry)
        dest.append(self.entry, 0, self.data[:4])
        with patch("transfer_files.shutil.disk_usage", return_value=SimpleNamespace(free=0)):
            with self.assertRaises(OSError) as exc:
                self.target().begin(self.entry)
            self.assertEqual(exc.exception.errno, errno.ENOSPC)
        self.assertEqual(self.target().begin(self.entry)["offset"], 4)

    def test_reject_escape_and_special_components(self):
        with self.assertRaises(ValueError):
            Destination(self.files, str(self.root.parent / "outside"), "a")
        with self.assertRaises(ValueError):
            Source(self.files, "../input")
        for rel in ("../escape", "/abs", r"C:\file", "bad//path", "NUL.txt", ".", "a/../bad"):
            with self.subTest(relative=rel), self.assertRaises(ValueError):
                self.target().begin(dict(self.entry, relative=rel))
        self.assertFalse(self.out.exists())

    @unittest.skipIf(
        os.name == "nt", "creating symlinks requires elevated privileges on some Windows hosts"
    )
    def test_reject_links_and_swapped_parent(self):
        link = self.root / "link"
        link.symlink_to(self.source)
        with self.assertRaises(ValueError):
            Source(self.files, str(link))
        dest = self.target()
        dest.begin(self.entry)
        self.out.symlink_to(self.source)
        with self.assertRaises(ValueError):
            dest.append(self.entry, 0, self.data)
        self.assertEqual(self.source.read_bytes(), self.data)
        self.out.unlink()
        self.assertEqual(dest.cleanup(), 1)

    @unittest.skipIf(os.name == "nt", "virtual roots run inside Linux containers")
    def test_virtual_root(self):
        files = FileTools(["/work"], virtual_root=str(self.root))
        (self.root / "work").mkdir()
        dest = Destination(files, "/work/copy", "test")
        dest.begin(self.entry)
        dest.append(self.entry, 0, self.data)
        dest.commit(self.entry)
        self.assertEqual((self.root / "work/copy").read_bytes(), self.data)
        with self.assertRaises(ValueError):
            Destination(files, "/another/copy", "test")
