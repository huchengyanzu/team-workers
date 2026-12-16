"""No login settings, desktop or real user windows are touched by these tests."""

import importlib.util
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
from contextlib import redirect_stdout

import device
from execution_context import _lock_state
from desktop_session import DesktopBroker
from windesk import WinDesk

MODULE = Path(__file__).resolve().parents[2] / "skill/device-remote/scripts/visual_test.py"
spec = importlib.util.spec_from_file_location("visual_test", MODULE)
visual = importlib.util.module_from_spec(spec)
spec.loader.exec_module(visual)


class Standby(unittest.TestCase):
    def test_close_panel_without_contacting_device(self):
        with (
            patch("sys.argv", ["device", "--desktop-standby"]),
            patch.object(WinDesk, "standby", return_value=False),
            patch.object(device, "load_config") as config,
            patch.object(device, "run_assistant") as assistant,
            patch.object(device, "run") as hub,
        ):
            device.main()
            config.assert_not_called()
            assistant.assert_not_called()
            hub.assert_not_called()

    def test_picker_requires_success_and_explicit_choice(self):
        desk = WinDesk()
        desk.installed = True
        with (
            patch("windesk.execution_context", return_value={"modes": ["desktop"]}),
            patch("windesk.subprocess.run") as run,
        ):
            for rc, result, expected in (
                (0, b"", False),
                (1, b"select", False),
                (0, b"select\r\n", True),
            ):
                run.return_value = Mock(returncode=rc, stdout=result)
                self.assertIs(desk.standby(), expected)
                self.assertEqual(run.call_args.args[0], [str(desk.exe), "--standby"])

    def test_login_roles_have_separate_commands(self):
        api = device.DeviceWebApi(device.DeviceState(desk=DesktopBroker(), config_path="my device.json"), 18775, None)
        self.assertEqual(api._win_startup_name("assistant"), "TeamWorkersDesktop")
        self.assertTrue(api._win_run_command("assistant").endswith(" --desktop-standby --web-port 18775"))
        self.assertNotIn("--config", api._win_run_command("assistant"))
        self.assertEqual(api._win_startup_name("device"), "TeamWorkersDevice")
        self.assertIn('--config "my device.json" --web-port 18775 --no-browser', api._win_run_command("device"))
        self.assertNotIn("desktop", api._win_run_command("device").split("--config")[-1])

    def test_lock_state(self):
        self.assertEqual(_lock_state([1, 0, 4, 0, 0], 4), "locked")
        self.assertEqual(_lock_state([1, 0, 4, 0, 1], 4), "unlocked")
        self.assertEqual(_lock_state([1, 0, 4, 4, 1], 4), "disconnected")
        for header in ([], [1, 0, 5, 0, 1], [1, 0, 4, 0, 2]):
            self.assertEqual(_lock_state(header, 4), "unknown")


@unittest.skipUnless(importlib.util.find_spec("PIL"), "optional renderer dependency")
class VisualTests(unittest.TestCase):
    def setUp(self):
        from PIL import Image

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name) / "baseline.png"
        self.image = Image.new("RGBA", (10, 10), (1, 2, 3, 255))
        self.image.save(self.base)

    def test_exact_and_missing(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(visual.verify(self.image.save, self.base)["changed_pixels"], 0)
            with self.assertRaises(ValueError):
                visual.verify(lambda path: None, self.base)

    def test_rgb_alpha_and_size(self):
        self.image.putpixel((2, 7), (4, 2, 3, 255))
        self.image.putpixel((4, 1), (1, 2, 3, 250))
        with redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit):
                visual.verify(self.image.save, self.base)
            report = visual.verify(self.image.save, self.base, tolerance=3, max_pixels=1)
            self.assertEqual(report["bounds"], (4, 1, 5, 2))
            self.assertEqual(report["changed_pixels"], 1)
            with self.assertRaises(SystemExit):
                visual.verify(self.image.resize((10, 9)).save, self.base)
