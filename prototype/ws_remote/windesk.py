"""Attended, single-window WinDesk transport for the Windows device."""

import json
import subprocess
import sys
import threading
import time
from pathlib import Path

from execution_context import execution_context

from windesk_protocol import valid, MAX_REPLY, BLOCK


class WinDesk:
    def __init__(self, *, local_ui=True):
        self.local_ui = local_ui
        self.exe = Path(getattr(sys, "_MEIPASS", Path(__file__).parent)) / "TeamWorkers.Desktop.exe"
        self.installed = sys.platform == "win32" and self.exe.is_file()
        self._proc = None
        self._busy = threading.Lock()
        self._state = threading.Lock()
        self._image = None

    def info(self, context):
        interactive = self.local_ui and self.installed and "desktop" in context.get("modes", [])
        return {
            "version": 1 if self.installed else 0,
            "installed": self.installed,
            "interactive": interactive,
            "desktop_state": context.get("desktop_state", "unknown"),
        }

    def standby(self):
        if not self.info(execution_context())["interactive"]:
            raise RuntimeError("请在普通 Windows 登录桌面打开助手")
        # Nothing connects to the background process while this form is idle.
        result = subprocess.run(
            [str(self.exe), "--standby"], stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, cwd=str(self.exe.parent),
        )
        return result.returncode == 0 and result.stdout.strip() == b"select"

    def _probe(self):
        try:
            result = subprocess.run(
                [str(self.exe), "--probe"],
                cwd=str(self.exe.parent),
                capture_output=True,
                check=True,
                timeout=3,
            )
            state = result.stdout.decode("ascii", "replace").strip()
            if state in ("idle", "locked"):
                return state
        except (OSError, subprocess.SubprocessError):
            pass
        return "unavailable"

    def open_local(self, *, device_id=None):
        if not self.info(execution_context())["interactive"]:
            return {"error": "请使用内置 WinDesk 的 Windows 普通交互会话"}
        with self._state:
            if self._proc and self._proc.poll() is None:
                return {"ok": True, "already_open": True}
            self._image = None
            try:
                self._proc = subprocess.Popen(
                    [str(self.exe)] + (["--device", device_id] if device_id else []),
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    cwd=str(self.exe.parent),
                )
            except OSError:
                return {"error": "无法打开 WinDesk"}
            return {"ok": True}

    def close(self, expected=None):
        with self._state:
            if expected is not None and self._proc is not expected:
                return
            proc, self._proc = self._proc, None
            self._image = None
            if proc and proc.poll() is None:
                try:
                    proc.kill()
                except OSError:
                    pass

    def request(self, args):
        if not valid(args):
            return {"ok": False, "error": "invalid WinDesk request"}
        if not self._busy.acquire(False):
            return {"ok": False, "error": "WinDesk busy"}
        try:
            info = self.info(execution_context())
            with self._state:
                proc = self._proc
                if not proc or proc.poll() is not None or not info["interactive"]:
                    self._image = None
                    proc = None
            if proc is None:
                if args["op"] == "status":
                    state = self._probe() if info["interactive"] else "unavailable"
                    return {"ok": True, "state": state, **info}
                return {"ok": False, "error": "NOT_SHARED"}
            timer = threading.Timer(7, self.close, (proc,))
            timer.daemon = True
            timer.start()
            try:
                # Every block rechecks that the local sharing window is still open.
                query = {"op": "status"} if args["op"] == "chunk" else args
                proc.stdin.write(json.dumps(query).encode() + b"\n")
                proc.stdin.flush()
                line = proc.stdout.readline(MAX_REPLY + 1)
                if not line.endswith(b"\n") or len(line) > MAX_REPLY:
                    raise ValueError()
                result = json.loads(line)
                with self._state:
                    if self._proc is not proc or proc.poll() is not None:
                        return {"ok": False, "error": "SHARING_ENDED"}
                    return self._reply(args, result, info)
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                self.close(proc)
                return {
                    "ok": False,
                    "error": "WinDesk interrupted. Check state before any further action.",
                }
            finally:
                timer.cancel()
        finally:
            self._busy.release()

    def _reply(self, args, result, info):
        if result.get("ok") is not True:
            return {"ok": False, "error": result.get("error", "WINDOW_ERROR")}
        if args["op"] == "status":
            return {**info, **result}
        if args["op"] == "chunk":
            if not self._image or result.get("state") != "sharing":
                return {"ok": False, "error": "SHARING_ENDED"}
            frame, image, expires = self._image
            start = args["index"] * BLOCK
            if time.monotonic() >= expires or frame != args["frame"] or start >= len(image):
                return {"ok": False, "error": "NEW_FRAME_REQUIRED"}
            if start + BLOCK >= len(image):
                self._image = None
            return {
                "ok": True,
                "frame": frame,
                "index": args["index"],
                "image": image[start : start + BLOCK],
            }
        self._image = None
        if args["op"] == "shot":
            image = result["shot"].pop("image")
            result["shot"]["image"] = image[:BLOCK]
            result["blocks"] = (len(image) + BLOCK - 1) // BLOCK
            if len(image) > BLOCK:
                self._image = result["frame"], image, time.monotonic() + 30
        return result
