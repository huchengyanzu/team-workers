#!/usr/bin/env python3
"""设备端本地 Web 配置服务（仅限服务属主，仅绑定 127.0.0.1）。

安全口径：
  - 只监听回环地址，不对外暴露；公网不可达
  - 由操作系统核对客户端连接属主，并防 CSRF：POST 必须带 X-Local-Config: 1 且 Origin 校验
    （跨站简单请求无法带自定义头，会触发预检并被拒绝）
  - 私钥在页面只回显掩码，完整值只在配置时写入，不通过 GET 下发

接口：
  GET  /                     -> ui/device.html
  GET  /theme.css            -> ui/theme.css
  GET  /api/local/config     -> {configured, server_url, device_id, key_masked,
                                 display_name, platform, allowlist}
  POST /api/local/config     -> 保存配置（body 同上，key 为空表示保持原值）
  GET  /api/local/status     -> {status, error, server_url, device_id, last_change}
  GET  /api/local/info       -> 本机信息
  GET  /api/local/browse?path= -> 列子目录（供配置页选择器点选；无 path 返回候选根目录）
  GET  /api/local/autostart  -> {enabled, supported, platform}
  POST /api/local/autostart  -> {enabled: true/false} 开关开机自启动（CSRF 同 config）
  POST /api/local/window-session -> 同一账号的桌面助手连接 Session 0 后台
  POST /api/local/windesk    -> 打开本机测试窗口选择框（仅当前系统用户）
  POST /api/local/exit       -> 请求设备端进程优雅退出（CSRF 同 config）
"""

from __future__ import annotations

import asyncio
import json
import tempfile
import socket
import struct
import os
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qs, urlparse
from exec_server import (private_directory, user_data_dir, win_current_sid,
                         win_process_sid, win_tcp_owner_pid, write_private_text)
from desktop_session import DesktopBroker, ENDPOINT, PROTOCOL, peer_session


def _resource_dir() -> Path:
    """兼容 PyInstaller 单文件：运行时资源在 sys._MEIPASS；源码运行用本文件目录。"""
    meipass = getattr(sys, "_MEIPASS", None)
    return Path(meipass) if meipass else Path(__file__).resolve().parent


THIS_DIR = _resource_dir()
UI_DIR = THIS_DIR / "ui"

HTTP_REASON = {200: "OK", 400: "Bad Request", 403: "Forbidden",
               404: "Not Found", 409: "Conflict", 413: "Payload Too Large", 500: "Internal Server Error"}
MAX_BODY = 128 * 1024


def mask_key(key: str) -> str:
    if not key:
        return ""
    return "********"


def same_user_connection(local, peer) -> bool:
    """查询客户端一侧的已建立 TCP 四元组。内核信息缺失时拒绝请求。"""
    if not local or not peer or local[0] != "127.0.0.1" or peer[0] != "127.0.0.1":
        return False
    server_port, client_port = int(local[1]), int(peer[1])
    if sys.platform.startswith("linux"):
        uid = os.geteuid()
        # IPv6 双栈客户端也可连接 IPv4 回环服务。
        v4 = socket.inet_aton(peer[0])
        for table, packed in (("tcp", v4), ("tcp6", bytes(10) + b"\xff\xff" + v4)):
            address = "".join(f"{word:08X}" for (word,) in struct.iter_unpack("=I", packed))
            client = f"{address}:{client_port:04X}"
            server = f"{address}:{server_port:04X}"
            try:
                with open("/proc/self/net/" + table, encoding="ascii") as rows:
                    for row in rows:
                        fields = row.split()
                        if fields[1:4] == [client, server, "01"]:
                            return int(fields[7]) == uid
            except FileNotFoundError:
                continue
    elif sys.platform == "darwin":
        endpoint = f"n127.0.0.1:{client_port}->127.0.0.1:{server_port}"
        result = subprocess.run(
            ["/usr/sbin/lsof", "-nP", "-a", "-u", str(os.geteuid()), "-iTCP:" + str(server_port),
             "-sTCP:ESTABLISHED", "-F", "un"], capture_output=True, timeout=5, check=False)
        uid_line = b"u" + str(os.geteuid()).encode()
        owner = False
        for line in result.stdout.splitlines():
            if line.startswith(b"p"):
                owner = False
            elif line.startswith(b"u"):
                owner = line == uid_line
            elif line == endpoint.encode() and owner:
                return result.returncode == 0
        return False
    elif os.name == "nt":
        # 仅查询本机 TCP 表和本机进程令牌。PID 已重用或进程已退出均不授权。
        pid = win_tcp_owner_pid(server_port, client_port)
        if not pid:
            return False
        return win_process_sid(pid) == win_current_sid()
    return False


@dataclass
class DeviceState:
    """设备端运行时状态，Web 与 WebSocket 循环共享。"""
    config: dict = field(default_factory=dict)
    config_path: str = ""
    status: str = "unconfigured"   # unconfigured/connecting/online/offline/auth_failed
    error: str = ""
    last_change: float = 0.0
    conn: object = None            # 当前 ws，配置变更时关闭以触发重连
    generation: int = 0            # 配置版本，供主循环感知变更
    shutdown: bool = False         # 用户在配置页点了“退出程序”

    desk: object = None

    def public(self) -> dict:
        cfg = self.config
        return {
            "configured": bool(cfg.get("server_url") and cfg.get("device_id") and cfg.get("key")),
            "server_url": cfg.get("server_url", ""),
            "device_id": cfg.get("device_id", ""),
            "key_masked": mask_key(cfg.get("key", "")),
            "display_name": cfg.get("display_name", ""),
            "platform": cfg.get("platform", ""),
            "allowlist": cfg.get("allowlist", []),
            "new_install_with_tools": bool(not cfg and getattr(sys, "frozen", False)),
            "allowed_roots": cfg.get("allowed_roots", []),
        }


class DeviceWebApi:
    def __init__(self, state: DeviceState, port: int, collect_info):
        self.state = state
        self.port = port
        self.collect_info = collect_info

    def _origin_ok(self, headers: dict) -> bool:
        origin = headers.get("origin", "")
        if not origin:
            return True  # 本机 curl/脚本无 Origin
        return origin in {f"http://127.0.0.1:{self.port}", f"http://localhost:{self.port}"}

    def _write(self, writer, status: int, body: bytes, ctype: str) -> None:
        head = (
            f"HTTP/1.1 {status} {HTTP_REASON.get(status, 'OK')}\r\n"
            f"Content-Type: {ctype}\r\nContent-Length: {len(body)}\r\n"
            "Connection: close\r\nCache-Control: no-store\r\n"
            "X-Content-Type-Options: nosniff\r\n"
            "Referrer-Policy: no-referrer\r\n\r\n"
        )
        writer.write(head.encode("utf-8") + body)

    async def handle(self, reader, writer) -> None:
        try:
            raw = await reader.readline()
            line = raw.decode("utf-8", "replace").strip()
            if not line:
                return
            parts = line.split()
            if len(parts) < 2:
                return
            target = urlparse(parts[1])
            method, path = parts[0].upper(), target.path
            query = parse_qs(target.query)
            headers = {}
            while True:
                h = await reader.readline()
                if h in (b"\r\n", b"\n", b""):
                    break
                if b":" in h:
                    k, v = h.decode("utf-8", "replace").split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            if path.startswith("/api/local/"):
                if headers.get("host", "").lower() not in (
                        f"127.0.0.1:{self.port}", f"localhost:{self.port}"):
                    self._json(writer, 403, {"error": "invalid local host"})
                    return
                try:
                    owner = await asyncio.to_thread(same_user_connection,
                                                    writer.get_extra_info("sockname"),
                                                    writer.get_extra_info("peername"))
                except (OSError, ValueError, subprocess.SubprocessError):
                    owner = False
                if not owner:
                    self._json(writer, 403, {"error": "仅设备服务的系统属主可访问本机配置"})
                    return
            length = int(headers.get("content-length", "0") or 0)
            if length < 0 or length > MAX_BODY:
                self._write(writer, 413, b'{"error":"body too large"}', "application/json")
                return
            body_bytes = await reader.readexactly(length) if length else b""
            try:
                body = json.loads(body_bytes) if body_bytes else {}
            except json.JSONDecodeError:
                body = {}
            if not isinstance(body, dict):
                body = {}

            if method == "GET" and path in ("/", "/device.html"):
                p = UI_DIR / "device.html"
                if p.is_file():
                    self._write(writer, 200, p.read_bytes(), "text/html; charset=utf-8")
                else:
                    self._write(writer, 404, b"device.html missing", "text/plain; charset=utf-8")
                return
            if method == "GET" and path == "/theme.css":
                p = UI_DIR / "theme.css"
                if p.is_file():
                    self._write(writer, 200, p.read_bytes(), "text/css; charset=utf-8")
                else:
                    self._write(writer, 404, b"", "text/css; charset=utf-8")
                return
            if method == "GET" and path == "/api/local/config":
                self._json(writer, 200, self.state.public())
                return
            if method == "GET" and path == "/api/local/status":
                self._json(writer, 200, {
                    # state/status 双字段兼容不同版本页面
                    "state": self.state.status,
                    "status": self.state.status,
                    "last_error": self.state.error,
                    "error": self.state.error,
                    "connected_at": self.state.last_change,
                    "server_url": self.state.config.get("server_url", ""),
                    "device_id": self.state.config.get("device_id", ""),
                    "last_change": self.state.last_change,
                })
                return
            if method == "GET" and path == "/api/local/info":
                self._json(writer, 200, await asyncio.to_thread(self.collect_info))
                return
            if method == "GET" and path == "/api/local/browse":
                self._json(writer, 200, self._browse(query.get("path", [""])[0]))
                return
            if method == "GET" and path == "/api/local/autostart":
                self._json(writer, 200, await asyncio.to_thread(self._autostart_status))
                return
            if method == "POST" and path == "/api/local/autostart":
                if not self._origin_ok(headers) or headers.get("x-local-config") != "1":
                    self._json(writer, 403, {"error": "CSRF check failed"})
                    return
                target = body.get("target", "device")
                if (type(body.get("enabled")) is not bool or target not in ("device", "assistant")
                        or (target == "assistant" and not self._has_assistant())):
                    self._json(writer, 400, {"error": "无效的登录启动设置"})
                    return
                result = await asyncio.to_thread(self._set_autostart, body["enabled"], target)
                self._json(writer, 200 if result["ok"] else 409, result)
                return
            if method == "POST" and path == ENDPOINT:
                if ("origin" in headers or headers.get("x-local-config") != "1" or length
                        or headers.get("upgrade") != PROTOCOL or headers.get("connection", "").lower() != "upgrade"):
                    self._json(writer, 403, {"error": "local assistant required"})
                    return
                state = self.state
                conn, generation = state.conn, state.generation
                if (not isinstance(state.desk, DesktopBroker) or state.status != "online" or conn is None
                        or state.config.get("policy_mode", "off") != "off" or state.config.get("host_root")):
                    self._json(writer, 409, {"error": "background unavailable"})
                    return
                session = await asyncio.to_thread(peer_session, writer, background=False)
                if not session:
                    self._json(writer, 403, {"error": "desktop identity mismatch"})
                    return
                if (conn is not state.conn or state.generation != generation or state.shutdown
                        or not await state.desk.attach(reader, writer, session, state.config["device_id"])):
                    self._json(writer, 409, {"error": "assistant unavailable"})
                return
            if method == "POST" and path == "/api/local/windesk":
                if not self._origin_ok(headers) or headers.get("x-local-config") != "1":
                    self._json(writer, 403, {"error": "CSRF check failed"})
                    return
                if (not self.state.desk or self.state.status != "online" or self.state.conn is None
                        or self.state.config.get("policy_mode", "off") != "off" or self.state.config.get("host_root")):
                    self._json(writer, 409, {"error": "请先连接 Windows 设备端"})
                    return
                if self._has_assistant():
                    if self.state.desk.link:
                        result = {"ok": True, "already_open": True}
                    else:
                        result = await asyncio.to_thread(self._desktop_launcher)
                else:
                    result = self.state.desk.open_local()
                self._json(writer, 200 if result.get("ok") else 409, result)
                return
            if method == "POST" and path == "/api/local/exit":
                if not self._origin_ok(headers) or headers.get("x-local-config") != "1":
                    self._json(writer, 403, {"error": "CSRF check failed"})
                    return
                self.state.shutdown = True
                self._json(writer, 200, {"ok": True})
                return
            if method == "POST" and path == "/api/local/config":
                if not self._origin_ok(headers) or headers.get("x-local-config") != "1":
                    self._json(writer, 403, {"error": "CSRF check failed"})
                    return
                self._save_config(body)
                self._json(writer, 200, {"ok": True, "config": self.state.public()})
                return
            self._json(writer, 404, {"error": "not found"})
        except Exception as exc:
            self._json(writer, 500, {"error": str(exc)})
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    @staticmethod
    def _candidate_roots() -> list[dict]:
        """无路径时给出的起始候选：Windows 列盘符，Unix 列用户主目录与根。"""
        out: list[dict] = []
        home = Path(os.path.expanduser("~"))
        if os.name == "nt":
            # 列 A-Z 盘中存在的
            import string
            for letter in string.ascii_uppercase:
                d = Path(f"{letter}:\\")
                try:
                    if d.exists():
                        out.append({"name": f"{letter}:\\", "path": str(d)})
                except OSError:
                    continue
            out.append({"name": "用户主目录 " + str(home), "path": str(home)})
        else:
            out.append({"name": "用户主目录 ~", "path": str(home)})
            out.append({"name": "根目录 /", "path": "/"})
        return out

    def _browse(self, raw_path: str) -> dict:
        """列出某目录下的子目录，供配置页选择器逐级点选。只读本机文件系统。"""
        if not raw_path:
            return {"ok": True, "path": "", "parent": None,
                    "dirs": self._candidate_roots(), "roots": True}
        try:
            p = Path(os.path.expanduser(raw_path))
            if not p.is_dir():
                return {"ok": False, "error": "不是目录: " + raw_path, "dirs": []}
            p = p.resolve()
            dirs = []
            try:
                for child in sorted(p.iterdir(), key=lambda x: x.name.lower()):
                    try:
                        if child.is_dir() and not child.is_symlink():
                            dirs.append({"name": child.name, "path": str(child)})
                    except OSError:
                        continue
                    if len(dirs) >= 500:
                        break
            except OSError as exc:
                return {"ok": False, "error": "列目录失败: %s" % exc, "dirs": []}
            parent = str(p.parent) if p.parent != p else None
            return {"ok": True, "path": str(p), "parent": parent, "dirs": dirs, "roots": False}
        except (OSError, RuntimeError) as exc:
            return {"ok": False, "error": "路径解析失败: %s" % exc, "dirs": []}

    # ---------- 开机自启动（仅操作当前用户级启动项，无需管理员权限） ----------
    _AUTOSTART_LABEL = "com.teamworkers.device"

    def _mac_plist(self) -> Path:
        return Path.home() / "Library" / "LaunchAgents" / (self._AUTOSTART_LABEL + ".plist")

    def _has_assistant(self):
        return isinstance(self.state.desk, DesktopBroker)

    def _launch_command(self) -> list[str]:
        # A source checkout must launch the script, not an empty Python interpreter.
        args = [sys.executable]
        if not getattr(sys, "frozen", False):
            args.append(str(Path(__file__).with_name("device.py").absolute()))
        if self.state.config_path:
            args.extend(["--config", self.state.config_path])
        return args + ["--web-port", str(self.port), "--no-browser"]

    _WIN_RUN = r"Software\Microsoft\Windows\CurrentVersion\Run"
    _WIN_LAUNCHER = r"Software\Classes\teamworkers-desktop"

    def _desktop_launcher(self):
        """Register only the fixed, visible window chooser on explicit local request."""
        if sys.platform != "win32" or not getattr(sys, "frozen", False):
            return {"ok": False, "error": "请使用 Windows 设备端发行包"}
        import winreg
        # The URI is deliberately not interpolated into the command. The browser
        # asks Windows to open the app in the user's own interactive session.
        cmd = subprocess.list2cmdline([sys.executable, "--desktop-assistant", "--web-port", str(self.port)])
        title = "URL:Team Workers Desktop"
        try:
            with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, self._WIN_LAUNCHER, 0,
                                    winreg.KEY_READ | winreg.KEY_WRITE) as root:
                try:
                    owner = winreg.QueryValueEx(root, "")[0]
                except FileNotFoundError:
                    owner = None
                if owner not in (None, title):
                    return {"ok": False, "error": "桌面助手链接已被其他应用占用"}
                winreg.SetValueEx(root, "", 0, winreg.REG_SZ, title)
                with winreg.CreateKeyEx(root, r"shell\open\command", 0, winreg.KEY_SET_VALUE) as key:
                    winreg.SetValueEx(key, "", 0, winreg.REG_SZ, cmd)
                winreg.SetValueEx(root, "URL Protocol", 0, winreg.REG_SZ, "")
        except OSError as exc:
            return {"ok": False, "error": f"无法为当前用户启用桌面助手链接：{exc}"}
        return {"ok": True, "open_in_browser": True}

    @staticmethod
    def _win_startup_name(target):
        return {"device": "TeamWorkersDevice", "assistant": "TeamWorkersDesktop"}[target]

    def _win_run_command(self, target) -> str:
        if target == "assistant":
            return subprocess.list2cmdline(
                [sys.executable, "--desktop-standby", "--web-port", str(self.port)])
        # A fixed port prevents a login instance from connecting to the Hub
        # a second time when a Session 0 instance already owns this endpoint.
        return subprocess.list2cmdline(self._launch_command())

    def _win_enabled(self, target):
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, self._WIN_RUN, 0, winreg.KEY_READ) as key:
                return bool(winreg.QueryValueEx(key, self._win_startup_name(target))[0])
        except FileNotFoundError:
            return False

    def _autostart_status(self) -> dict:
        if sys.platform == "darwin":
            # Keep launchd's XML parser out of the Windows application startup path.
            import plistlib
            from xml.parsers.expat import ExpatError

            plist = self._mac_plist()
            enabled = plist.is_file()
            hint = "下次登录时生效，不会中断当前连接。"
            if enabled:
                try:
                    job = plistlib.loads(plist.read_bytes())
                    args = job.get("ProgramArguments") or []
                    if (job.get("Label") != self._AUTOSTART_LABEL or not job.get("RunAtLoad")
                            or not args or not Path(args[0]).is_file()):
                        raise ValueError()
                    if job.get("KeepAlive"):
                        hint = "检测到旧版常驻启动项。关闭自启后，下次登录不再启动，当前进程不受影响。"
                except (OSError, ValueError, TypeError, AttributeError, ExpatError, plistlib.InvalidFileException):
                    hint = "启动项已损坏或程序已移动。关闭后重新开启即可更新路径。"
            return {"enabled": enabled, "supported": True, "platform": "mac", "hint": hint}
        if sys.platform == "win32":
            broker = self._has_assistant()
            return {"enabled": self._win_enabled("device"), "supported": True, "platform": "win",
                    "assistant_enabled": self._win_enabled("assistant") if broker else None,
                    "hint": ("只管理当前用户登录时启动设备端。已运行的后台及系统服务不受影响。"
                             if broker else "登录后自动在后台启动设备端，不打开浏览器。")}
        return {"enabled": False, "supported": False, "platform": "other",
                "hint": "当前平台请使用系统启动项管理登录自启。"}

    def _set_mac_login(self, enabled):
        import plistlib

        # launchctl unload can terminate the very process answering this request.
        # Login agents are read at the next login. Never restart the live client.
        plist = self._mac_plist()
        if not enabled:
            plist.unlink(missing_ok=True)
            return
        data = plistlib.dumps({
            "Label": self._AUTOSTART_LABEL, "ProgramArguments": self._launch_command(),
            "RunAtLoad": True, "KeepAlive": False,
            "EnvironmentVariables": {"TEAM_WORKERS_NO_BROWSER": "1"},
        })
        plist.parent.mkdir(parents=True, exist_ok=True)
        stream = tempfile.NamedTemporaryFile(dir=plist.parent, delete=False)
        tmp = Path(stream.name)
        try:
            with stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            tmp.replace(plist)
        finally:
            tmp.unlink(missing_ok=True)

    def _set_autostart(self, enabled: bool, target="device") -> dict:
        try:
            if sys.platform == "darwin" and target == "device":
                self._set_mac_login(enabled)
            elif sys.platform == "win32" and (target == "device" or
                                              (target == "assistant" and self._has_assistant())):
                import winreg
                with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, self._WIN_RUN, 0,
                                        winreg.KEY_SET_VALUE) as key:
                    name = self._win_startup_name(target)
                    if enabled:
                        winreg.SetValueEx(key, name, 0, winreg.REG_SZ, self._win_run_command(target))
                    else:
                        try:
                            winreg.DeleteValue(key, name)
                        except FileNotFoundError:
                            pass
            else:
                return {"ok": False, "error": "当前模式不支持该启动项"}
            status = self._autostart_status()
            field = "assistant_enabled" if target == "assistant" else "enabled"
            if status[field] != enabled:
                return {"ok": False, "error": "启动项未生效，请检查系统登录项设置", **status}
            return {"ok": True, **status}
        except OSError as exc:
            return {"ok": False, "error": f"设置启动项失败：{exc}"}

    def _json(self, writer, status: int, obj: dict) -> None:
        self._write(writer, status, json.dumps(obj, ensure_ascii=False).encode("utf-8"),
                    "application/json; charset=utf-8")

    def _save_config(self, body: dict) -> None:
        cfg = dict(self.state.config)
        for k in ("server_url", "device_id", "display_name", "platform"):
            if k in body:
                cfg[k] = str(body[k])[:256].strip()
        # key 为空表示保持原值（页面只拿到掩码，不可能回传完整 key）
        previous_url = self.state.config.get("server_url")
        re_pair = (cfg.get("server_url", "") != (previous_url or "")
                   and bool(previous_url or self.state.config.get("key")))
        if re_pair:
            cfg["key"] = ""
        elif body.get("key"):
            cfg["key"] = str(body["key"])[:512].strip()
        allowlist = body.get("allowlist")
        if isinstance(allowlist, list):
            cfg["allowlist"] = [str(x).strip() for x in allowlist if str(x).strip()][:64]
        roots = body.get("allowed_roots")
        if isinstance(roots, list):
            cfg["allowed_roots"] = [str(x)[:512].strip() for x in roots if str(x).strip()][:32]

        url = cfg.get("server_url", "")
        if url and not (url.startswith("ws://") or url.startswith("wss://")):
            raise ValueError("server_url must start with ws:// or wss://")
        if not self.state.config_path:
            raise ValueError("config path not set")
        p = Path(self.state.config_path)
        private_directory(p.parent, managed=p.parent == user_data_dir())
        write_private_text(p, json.dumps(cfg, ensure_ascii=False, indent=2))
        self.state.config = cfg
        self.state.generation += 1
        self.state.status = "connecting" if self.state.public()["configured"] else "unconfigured"
        self.state.error = "服务器地址已变更，请重新配对" if re_pair else ""
        self.state.last_change = time.time()
        # 关闭当前连接，让主循环用新配置重连
        conn = self.state.conn
        if conn is not None:
            try:
                import asyncio
                asyncio.create_task(conn.close(code=4004, reason="config changed"))
            except Exception:
                pass
