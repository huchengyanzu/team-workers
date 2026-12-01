"""默认配置固定在用户私有目录，可信旧配置通过 load_config 迁移。"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

PROTOTYPE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(PROTOTYPE_DIR, "ws_remote"))
sys.path.insert(0, PROTOTYPE_DIR)

import device  # noqa: E402


class ConfigPathTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.exe_dir = self.root / "app"
        self.exe_dir.mkdir(mode=0o700)
        self.exe = str(self.exe_dir / "team-workers-device-win.exe")
        self.cwd = self.root / "some-cwd"
        self.cwd.mkdir(mode=0o700)

    def tearDown(self):
        self.tmp.cleanup()

    @staticmethod
    def write_legacy(path, device_id):
        path.write_text(json.dumps({"device_id": device_id}), encoding="utf-8")
        if os.name == "posix":
            path.chmod(0o600)

    def default_path(self, *, cwd=None, app_mode=False):
        return Path(device.resolve_default_config(self.exe, app_mode=app_mode,
                                                  cwd=self.cwd if cwd is None else cwd))

    def test_default_is_absolute_in_user_data_dir(self):
        path = self.default_path()
        self.assertTrue(path.is_absolute())
        self.assertEqual(path, device.user_data_dir() / "device.json")

    def test_exe_config_migrates_before_cwd_and_private_config_wins_on_restart(self):
        self.write_legacy(self.exe_dir / "device.json", "from-exe")
        self.write_legacy(self.cwd / "device.json", "from-cwd")
        with mock.patch.object(Path, "home", return_value=self.root):
            target = self.default_path()
            self.assertEqual(target, device.user_data_dir() / "device.json")
            self.assertNotIn(target.parent, (self.exe_dir, self.cwd))
            legacy = (self.exe_dir, self.cwd)
            self.assertEqual(device.load_config(target, legacy_dirs=legacy), {"device_id": "from-exe"})
            self.assertEqual(json.loads(target.read_text()), {"device_id": "from-exe"})
            if os.name == "posix":
                self.assertEqual(target.stat().st_mode & 0o777, 0o600)
                self.assertEqual(target.parent.stat().st_mode & 0o777, 0o700)
            self.write_legacy(self.exe_dir / "device.json", "later")
            self.assertEqual(device.load_config(target, legacy_dirs=legacy), {"device_id": "from-exe"})

    def test_cwd_legacy_config_migrates_to_private_path(self):
        self.write_legacy(self.cwd / "device.json", "dev-old")
        with mock.patch.object(Path, "home", return_value=self.root):
            target = self.default_path()
            self.assertEqual(target, device.user_data_dir() / "device.json")
            self.assertEqual(device.load_config(target, legacy_dirs=(self.exe_dir, self.cwd)),
                             {"device_id": "dev-old"})
            self.assertEqual(json.loads(target.read_text()), {"device_id": "dev-old"})

    def test_cwd_change_does_not_move_private_config(self):
        other_cwd = self.root / "another"
        other_cwd.mkdir()
        (other_cwd / "device.json").write_text("{}")
        expected = device.user_data_dir() / "device.json"
        self.assertEqual(self.default_path(), expected)
        self.assertEqual(self.default_path(cwd=other_cwd), expected)

    def test_legacy_team_workers_name_migrates_from_exe_dir(self):
        self.write_legacy(self.exe_dir / "team-workers-device.json", "dev-home")
        with mock.patch.object(Path, "home", return_value=self.root):
            target = self.default_path()
            self.assertEqual(target, device.user_data_dir() / "device.json")
            self.assertEqual(device.load_config(target, legacy_dirs=(self.exe_dir,)), {"device_id": "dev-home"})
            self.assertEqual(json.loads(target.read_text()), {"device_id": "dev-home"})

    @unittest.skipUnless(os.name == "posix", "POSIX 文件权限")
    def test_group_writable_legacy_file_is_not_migrated(self):
        legacy = self.exe_dir / "device.json"
        legacy.write_text('{"device_id":"untrusted"}')
        legacy.chmod(0o620)
        with mock.patch.object(Path, "home", return_value=self.root):
            target = self.default_path()
            self.assertEqual(device.load_config(target, legacy_dirs=(self.exe_dir,)), {})
            self.assertFalse(target.exists())

    def test_app_mode_uses_same_private_path(self):
        self.assertEqual(self.default_path(app_mode=True), device.user_data_dir() / "device.json")


if __name__ == "__main__":
    unittest.main(verbosity=2)
