#!/usr/bin/env python3
"""team-workers 远程控制服务端（公网加固版原型）。

职责：
  1) WebSocket 中心：设备长链注册、心跳、结果回传、离线检测
  2) REST API：控制端列设备 / 下发任务 / 查任务结果（X-Control-Token 兼容 agent skill）
  3) Web 管理台：账号密码 + 图形验证码 + 防暴破登录；设备管理 / 用户管理 / 概览 / 操作日志
  4) SQLite：users / devices / tasks / logs_YYYYMM（按月分表）

多用户权限：
  - 用户存 users 表（admin/user 两种角色），每个用户独立 control_token
  - 设备与任务带 owner_id；所有 API 按 owner 隔离，用户只能看/控自己的设备
  - 审计日志按月分表，用操作者和目标所属用户的 ID 隔离可见范围；管理员可看全量日志
  - 旧单管理员（settings 表）首次启动自动迁移为 users 表的 admin，现有设备归其所有

公网安全口径：
  - 口令 PBKDF2-HMAC-SHA256 加盐，常量时间比对；验证码一次性、内存限容量
  - 登录失败按 (IP,账号) 与 IP 双维度指数退避锁定；会话 HttpOnly+SameSite+可选 Secure
  - 所有 SQL 参数化；动态表名仅来自内部正则校验后的 YYYYMM
  - 操作日志按月分表，记录登录/设备变更/指令下发/配置变更

运行：
  python3 server.py --host 0.0.0.0 --ws-port 8765 --http-port 8766 --db ./hub.db \
      --admin-user admin --admin-pass '<强口令>' --cookie-secure
  # 重置管理员口令：python3 server.py --db ./hub.db --reset-admin-pass '<新口令>'

设计边界见 docs/design/websocket-remote-skill-design.md。
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import time
from contextlib import closing
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, quote, urlparse

from websockets.exceptions import ConnectionClosed
from websockets.asyncio.server import serve as ws_serve

from plans import Plans
from tw_version import VERSION
from windesk_protocol import valid as valid_windesk
from workflows import Workflows
from transfer_jobs import TransferJobs
from security import (
    AuditLogger, CaptchaStore, LoginGuard, PasswordHasher, SessionStore, ResetCodeGuard,
)
import assist
import user_store as US
import mailer

DEFAULT_TRUSTED_PROXIES = frozenset(map(ipaddress.ip_address, ("127.0.0.1", "::1")))

HEARTBEAT_TIMEOUT = 90  # 秒：超过此值无心跳视为离线
TASK_TIMEOUT = 15       # 秒：同步等待任务结果的超时
MAX_BODY = 256 * 1024   # HTTP 请求体上限（防内存耗尽）
THIS_DIR = Path(__file__).resolve().parent
UI_DIR = THIS_DIR / "ui"

HTTP_REASON = {
    200: "OK", 302: "Found", 400: "Bad Request", 401: "Unauthorized",
    403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed",
    413: "Payload Too Large", 503: "Service Unavailable",
    409: "Conflict", 429: "Too Many Requests", 500: "Internal Server Error",
}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def new_id(prefix: str) -> str:
    return prefix + "-" + secrets.token_hex(6)


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def _chunks(seq, size: int = 500):
    """把列表按 SQLite 变量上限分块（本期不限制勾选设备数量）。"""
    for i in range(0, len(seq), size):
        yield seq[i:i + size]


@dataclass(frozen=True)
class AuthScope:
    """临时控制 Token 的授权范围：仅可访问指定设备，直到 expires_at。"""
    temp_token_id: int
    user_id: int
    allowed_device_ids: frozenset[str]
    expires_at: str
    issued_at: str
    # 该枚临时 Token 已开启的权限组（fail-closed：缺省为空 = 无任何能力）
    permissions: frozenset[str] = frozenset()

    def allows(self, device_id: str) -> bool:
        return device_id in self.allowed_device_ids


def client_ip(headers: dict, peer_ip: str = "", trusted_proxies=DEFAULT_TRUSTED_PROXIES) -> str:
    try:
        peer = ipaddress.ip_address(peer_ip)
    except ValueError:
        return "-"
    if peer in trusted_proxies:
        try:
            return str(ipaddress.ip_address(headers.get("x-real-ip", "")))
        except ValueError:
            pass
    return str(peer)


def parse_cookies(raw: str) -> dict:
    out = {}
    for part in (raw or "").split(";"):
        if "=" in part:
            k, v = part.strip().split("=", 1)
            out[k] = v
    return out


# --------------------------------------------------------------------------
# HTTP 响应
# --------------------------------------------------------------------------
@dataclass
class Response:
    status: int = 200
    body: bytes = b""
    ctype: str = "application/json; charset=utf-8"
    headers: dict = field(default_factory=dict)
    # 大文件只记录路径，发送时分块读取，不整包进内存
    file: Path | None = None


def json_resp(status: int, obj, headers: dict | None = None) -> Response:
    return Response(
        status,
        json.dumps(obj, ensure_ascii=False).encode("utf-8"),
        "application/json; charset=utf-8",
        headers or {},
    )


def text_resp(status: int, text: str, ctype: str, headers: dict | None = None) -> Response:
    return Response(status, text.encode("utf-8"), ctype, headers or {})


def redirect(path: str, headers: dict | None = None) -> Response:
    h = {"Location": path}
    h.update(headers or {})
    return Response(302, b"", "text/plain; charset=utf-8", h)


def cookie_header(name: str, value: str, secure: bool, max_age: int | None = None) -> str:
    parts = [f"{name}={value}", "Path=/", "HttpOnly", "SameSite=Strict"]
    if secure:
        parts.append("Secure")
    if max_age is not None:
        parts.append(f"Max-Age={max_age}")
    return "; ".join(parts)


# --------------------------------------------------------------------------
# 管理员账号（落 settings 表，重启后保持）
# --------------------------------------------------------------------------
def ensure_admin(db_path: str, user: str, password: str | None) -> str | None:
    """首次初始化管理员。返回生成随机口令（仅当未提供时），否则 None。"""
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    generated = None
    with closing(sqlite3.connect(db_path)) as c, c:
        c.execute("CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        row = c.execute("SELECT value FROM settings WHERE key='admin_user'").fetchone()
        if row:
            return None  # 已初始化，不覆盖主人设置的口令
        if password is None:
            password = secrets.token_urlsafe(14)
            generated = password
        salt, digest = PasswordHasher.make(password)
        c.executemany(
            "INSERT OR REPLACE INTO settings(key,value) VALUES(?,?)",
            [("admin_user", user), ("admin_salt", salt), ("admin_hash", digest)],
        )
    return generated


def get_admin(db_path: str) -> tuple[str, str, str]:
    with closing(sqlite3.connect(db_path)) as c, c:
        rows = dict(c.execute(
            "SELECT key,value FROM settings WHERE key IN ('admin_user','admin_salt','admin_hash')"
        ).fetchall())
    return rows.get("admin_user", "admin"), rows.get("admin_salt", ""), rows.get("admin_hash", "")


def check_password_strength(password: str) -> str:
    """返回空串表示合格，否则返回中文错误说明。12 位起，大小写/数字/特殊符号齐全。"""
    if len(password) < 12:
        return "密码至少 12 位"
    checks = (
        (any(c.islower() for c in password), "小写字母"),
        (any(c.isupper() for c in password), "大写字母"),
        (any(c.isdigit() for c in password), "数字"),
        (any(not c.isalnum() for c in password), "特殊符号"),
    )
    missing = [name for ok, name in checks if not ok]
    if missing:
        return "密码需包含：" + "、".join(missing)
    return ""


def reset_admin_password(db_path: str, new_password: str) -> None:
    salt, digest = PasswordHasher.make(new_password)
    with closing(sqlite3.connect(db_path)) as c, c:
        c.execute("CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        c.execute("UPDATE settings SET value=? WHERE key='admin_salt'", (salt,))
        c.execute("UPDATE settings SET value=? WHERE key='admin_hash'", (digest,))


# --------------------------------------------------------------------------
# 设备连接
# --------------------------------------------------------------------------
@dataclass
class DeviceConn:
    device_id: str
    ws: object
    platform: str = ""
    info: dict | None = None
    last_seen: float = 0.0
    owner_id: int = 0
    inflight: set[str] = field(default_factory=set)


class Hub:
    def __init__(self, db_path: str, control_token: str):
        self.db_path = db_path
        self.control_token = control_token
        self.conns: dict[str, DeviceConn] = {}
        self.transfers = {}
        self.pending: dict[str, asyncio.Future] = {}
        self.audit = AuditLogger(db_path)
        self._init_db()
        self.workflows = Workflows(self)
        self.file_jobs = TransferJobs(self)

    # ---------- 存储 ----------
    def _init_db(self) -> None:
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        # 确保 users 表与 devices/tasks.owner_id 列存在（多用户模型）
        US.init_schema(self.db_path)
        with closing(sqlite3.connect(self.db_path)) as c, c:
            c.executescript(
                """
                CREATE TABLE IF NOT EXISTS devices (
                    device_id TEXT PRIMARY KEY,
                    display_name TEXT NOT NULL,
                    platform TEXT NOT NULL DEFAULT '',
                    key_hash TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'offline',
                    info_json TEXT NOT NULL DEFAULT '{}',
                    last_seen TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    owner_id INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS tasks (
                    task_id TEXT PRIMARY KEY,
                    device_id TEXT NOT NULL,
                    tool TEXT NOT NULL,
                    args_json TEXT NOT NULL,
                    state TEXT NOT NULL,
                    result_json TEXT NOT NULL DEFAULT '',
                    error TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    finished_at TEXT NOT NULL DEFAULT '',
                    owner_id INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_tasks_created ON tasks(created_at);
                """
            )
            # 跨账号协助下发的任务记录来源授权，被授权人只能查看自己下发的任务
            if "grant_id" not in {r[1] for r in c.execute("PRAGMA table_info(tasks)")}:
                c.execute("ALTER TABLE tasks ADD COLUMN grant_id INTEGER NOT NULL DEFAULT 0")

    def _q(self, sql: str, args=()):
        with closing(sqlite3.connect(self.db_path)) as c, c:
            return c.execute(sql, args).fetchall()

    def log_temp_token_stop(self, owner_id: int, token_id: int, target: str) -> None:
        """来源 token 失效，后台任务停止继续下发时留痕。"""
        user = US.get_by_id(self.db_path, owner_id)
        self.audit.log("temp_token_job_stopped", actor=user["username"] if user else "-",
                       actor_id=owner_id, target=target, target_owner_id=owner_id,
                       detail=US.temp_token_detail(token_id), result="blocked")

    def _x(self, sql: str, args=()):
        with closing(sqlite3.connect(self.db_path)) as c, c:
            c.execute(sql, args)

    # ---------- 设备（按 owner 隔离） ----------
    def create_device(self, display_name: str, platform: str, owner_id: int) -> tuple[str, str] | None:
        """同 owner 下显示名唯一；重名返回 None（不抛异常）。"""
        # 规范化：strip 后比较（大小写敏感），并落库规范化名，保证比对口径一致
        name = display_name.strip()[:128]
        device_id = new_id("dev")
        key = secrets.token_urlsafe(32)
        # 查+写置于同一写事务：BEGIN IMMEDIATE 先取写锁，串行化并发同名请求
        with closing(sqlite3.connect(self.db_path)) as c, c:
            c.execute("BEGIN IMMEDIATE")
            dup = c.execute(
                "SELECT 1 FROM devices WHERE owner_id=? AND display_name=? LIMIT 1",
                (owner_id, name),
            ).fetchone()
            if dup:
                return None  # 无写入，with 退出释放锁
            c.execute(
                "INSERT INTO devices(device_id,display_name,platform,key_hash,status,last_seen,created_at,owner_id) "
                "VALUES(?,?,?,?,'offline',?,?,?)",
                (device_id, name, platform[:64], hash_key(key),
                 now_iso(), now_iso(), owner_id),
            )
        return device_id, key

    def delete_device(self, device_id: str, owner_id: int) -> bool:
        rows = self._q("SELECT 1 FROM devices WHERE device_id=? AND owner_id=?", (device_id, owner_id))
        if not rows:
            return False
        self._x("DELETE FROM devices WHERE device_id=? AND owner_id=?", (device_id, owner_id))
        self._x("DELETE FROM tasks WHERE device_id=? AND owner_id=?", (device_id, owner_id))
        self._disconnect_device(device_id, 4003, "deleted")
        return True

    def device_by_key(self, device_id: str, key: str) -> dict | None:
        rows = self._q(
            "SELECT device_id,display_name,platform,enabled,owner_id FROM devices WHERE device_id=? AND key_hash=?",
            (device_id, hash_key(key)),
        )
        if not rows or not rows[0][3]:
            return None
        return {"device_id": rows[0][0], "display_name": rows[0][1],
                "platform": rows[0][2], "owner_id": rows[0][4] or 0}

    def device_owner_id(self, device_id: str) -> int:
        rows = self._q("SELECT owner_id FROM devices WHERE device_id=?", (device_id,))
        return (rows[0][0] or 0) if rows else 0

    def list_devices(self, owner_id: int, device_ids: list[str] | None = None) -> list[dict]:
        """列本人设备；传 device_ids 时仅列指定设备（默认 None 等价旧行为）。"""
        sql = ("SELECT device_id,display_name,platform,status,info_json,last_seen,enabled "
               "FROM devices WHERE owner_id=?")
        args: list = [owner_id]
        if device_ids is not None:
            ids = sorted(set(device_ids))
            if not ids:
                return []
            # IN 按 ≤500 分块再 OR 合并，避免超出 SQLite 变量上限
            parts = []
            for chunk in _chunks(ids, 500):
                parts.append("device_id IN (%s)" % ",".join("?" for _ in chunk))
                args.extend(chunk)
            sql += " AND (" + " OR ".join(parts) + ")"
        sql += " ORDER BY created_at"
        rows = self._q(sql, args)
        out = []
        for r in rows:
            device_id, name, platform, _status, info_json, last_seen, enabled = r
            conn = self.conns.get(device_id)
            live = bool(conn) and (time.time() - conn.last_seen <= HEARTBEAT_TIMEOUT)
            out.append({
                "device_id": device_id,
                "display_name": name,
                "platform": platform,
                "status": "online" if live and enabled else "offline",
                "info": json.loads(info_json or "{}"),
                "last_seen": last_seen,
                "enabled": bool(enabled),
            })
        return out

    def overview(self, owner_id: int, log_scope: dict | None = None,
                 device_ids: list[str] | None = None) -> dict:
        """概览；传 device_ids 时设备/今日任务/最近日志均只统计勾选设备。"""
        devices = self.list_devices(owner_id, device_ids=device_ids)
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        clauses = ["owner_id=?", "created_at LIKE ?"]
        args: list = [owner_id, today + "%"]
        if device_ids is not None:
            ids = sorted(set(device_ids))
            if not ids:
                tasks = 0
            else:
                parts = []
                for chunk in _chunks(ids, 500):
                    parts.append("device_id IN (%s)" % ",".join("?" for _ in chunk))
                    args.extend(chunk)
                clauses.append("(" + " OR ".join(parts) + ")")
                tasks = self._q(
                    "SELECT COUNT(*) FROM tasks WHERE " + " AND ".join(clauses), args
                )[0][0]
        else:
            tasks = self._q(
                "SELECT COUNT(*) FROM tasks WHERE " + " AND ".join(clauses), args
            )[0][0]
        return {
            "devices_total": len(devices),
            "devices_online": sum(1 for d in devices if d["status"] == "online"),
            "tasks_today": tasks,
            # 概览上的最近日志同样受权限约束，不能把别人的操作暴露给普通用户
            "last_logs": self.audit.query(page_size=8, scope=log_scope)["rows"],
        }

    def update_device_state(self, device_id: str, status: str, info: dict | None) -> None:
        if info is None and status == "offline":
            self._x("UPDATE devices SET status='offline' WHERE device_id=?", (device_id,))
            return
        info_json = json.dumps(info or {}, ensure_ascii=False)
        self._x(
            "UPDATE devices SET status=?, info_json=?, last_seen=? WHERE device_id=?",
            (status, info_json, now_iso(), device_id),
        )

    def set_device_enabled(self, device_id: str, enabled: bool, owner_id: int) -> bool:
        rows = self._q("SELECT 1 FROM devices WHERE device_id=? AND owner_id=?", (device_id, owner_id))
        if not rows:
            return False
        self._x("UPDATE devices SET enabled=? WHERE device_id=? AND owner_id=?",
                (1 if enabled else 0, device_id, owner_id))
        if not enabled:
            self._disconnect_device(device_id, 4001, "disabled")
        return True

    def reset_device_key(self, device_id: str, owner_id: int) -> str | None:
        if not self._q("SELECT 1 FROM devices WHERE device_id=? AND owner_id=?", (device_id, owner_id)):
            return None
        key = secrets.token_urlsafe(32)
        self._x("UPDATE devices SET key_hash=? WHERE device_id=? AND owner_id=?",
                (hash_key(key), device_id, owner_id))
        self._disconnect_device(device_id, 4002, "key reset")
        return key

    def rename_device(self, device_id: str, new_name: str, owner_id: int) -> tuple[bool, str, str]:
        """返回 (ok, old_name, reason)；reason: '' 成功 / 'not_found' / 'duplicate'。"""
        name = new_name.strip()[:128]
        with closing(sqlite3.connect(self.db_path)) as c, c:
            c.execute("BEGIN IMMEDIATE")  # 查+写同一写事务，串行化并发同名改名
            row = c.execute(
                "SELECT display_name FROM devices WHERE device_id=? AND owner_id=?",
                (device_id, owner_id),
            ).fetchone()
            if not row:
                return False, "", "not_found"
            old_name = row[0]
            # 排除自身：改为自己当前名（trim 后相同）属幂等，不算重名
            dup = c.execute(
                "SELECT 1 FROM devices WHERE owner_id=? AND display_name=? AND device_id<>? LIMIT 1",
                (owner_id, name, device_id),
            ).fetchone()
            if dup:
                return False, old_name, "duplicate"
            cur = c.execute(
                "UPDATE devices SET display_name=? WHERE device_id=? AND owner_id=?",
                (name, device_id, owner_id),
            )
            if cur.rowcount != 1:
                return False, old_name, "not_found"
        return True, old_name, ""

    # ---------- 任务 ----------
    def create_task(self, device_id: str, tool: str, arguments: dict, owner_id: int,
                    grant_id: int = 0) -> str:
        task_id = new_id("task")
        self._x(
            "INSERT INTO tasks(task_id,device_id,tool,args_json,state,created_at,owner_id,grant_id) "
            "VALUES(?,?,?,?,'queued',?,?,?)",
            (task_id, device_id, tool, json.dumps(arguments, ensure_ascii=False), now_iso(),
             owner_id, grant_id),
        )
        return task_id

    def set_task_state(self, task_id: str, state: str, result: dict | None = None,
                       error: str = "", device_id: str | None = None) -> bool:
        """更新任务状态；传 device_id 时先校验任务归属，防止设备回填他人任务结果。"""
        if device_id is not None:
            rows = self._q("SELECT device_id FROM tasks WHERE task_id=?", (task_id,))
            if not rows or rows[0][0] != device_id:
                return False
        result_json = json.dumps(result, ensure_ascii=False) if result is not None else ""
        self._x(
            "UPDATE tasks SET state=?, result_json=?, error=?, finished_at=? WHERE task_id=?",
            (state, result_json, error, "" if state == "dispatched" else now_iso(), task_id),
        )
        return True

    def get_task(self, task_id: str) -> dict | None:
        rows = self._q(
            "SELECT task_id,device_id,tool,state,result_json,error FROM tasks WHERE task_id=?", (task_id,)
        )
        if not rows:
            return None
        r = rows[0]
        return {
            "task_id": r[0], "device_id": r[1], "tool": r[2], "state": r[3],
            "result": json.loads(r[4]) if r[4] else None, "error": r[5],
        }

    # ---------- WebSocket 设备通道 ----------
    def _disconnect_device(self, device_id: str, code: int, reason: str) -> None:
        conn = self.conns.pop(device_id, None)
        if conn is not None:
            asyncio.create_task(conn.ws.close(code=code, reason=reason))
            self.update_device_state(device_id, "offline", None)
            self.workflows.presence(conn, "offline")
            self.audit.log("device_offline", actor=device_id, ip="-", target=device_id,
                           actor_id=0, target_owner_id=conn.owner_id)

    async def device_handler(self, ws) -> None:
        conn = None
        try:
            raw = await asyncio.wait_for(ws.recv(), timeout=15)
            auth = json.loads(raw)
            if auth.get("type") != "auth":
                await ws.send(json.dumps({"type": "auth_ack", "ok": False, "reason": "first frame must be auth"}))
                return
            device = self.device_by_key(auth.get("device_id", ""), auth.get("key", ""))
            if not device:
                await ws.send(json.dumps({"type": "auth_ack", "ok": False, "reason": "invalid device or key"}))
                return
            device_id = device["device_id"]
            platform = auth.get("platform", device["platform"] or "")
            info = auth.get("info") if isinstance(auth.get("info"), dict) else {}
            previous = self.conns.get(device_id)
            conn = DeviceConn(
                device_id=device_id, ws=ws, platform=platform,
                info=info, last_seen=time.time(), owner_id=device.get("owner_id", 0),
            )
            self.conns[device_id] = conn
            if previous is not None:
                asyncio.create_task(previous.ws.close(code=4000, reason="replaced"))
            self.update_device_state(device_id, "online", info)
            self.audit.log("device_online", actor=device_id, ip="-", target=device_id,
                           detail="platform=%s" % platform, actor_id=0, target_owner_id=conn.owner_id)
            self.workflows.presence(conn, "online")
            await ws.send(json.dumps({"type": "auth_ack", "ok": True, "device_id": device_id}))

            async for raw in ws:
                if self.conns.get(device_id) is not conn:
                    break
                if isinstance(raw, bytes):
                    await self.file_jobs.receive(conn, raw)
                    continue
                try:
                    msg = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                if not isinstance(msg, dict):
                    continue
                if msg.get("type") == "xfer":
                    await self.file_jobs.receive(conn, msg)
                elif msg.get("type") == "heartbeat":
                    if isinstance(msg.get("info"), dict) and msg["info"]:
                        conn.info = msg["info"]
                    conn.last_seen = time.time()
                    self.update_device_state(device_id, "online", conn.info)
                elif msg.get("type") == "result":
                    task_id = msg.get("task_id")
                    if not isinstance(task_id, str) or not task_id:
                        continue
                    result = {k: v for k, v in msg.items() if k not in ("type", "task_id")}
                    if task_id.startswith("block-"):
                        slot = self.transfers.get(task_id)
                        if slot and slot[0] is conn and not slot[1].done():
                            slot[1].set_result(result)
                        continue
                    ok = result.get("ok", True)
                    state = "done" if ok else "failed"
                    # 越权保护：设备只能回传自己任务的结果，不得篡改他人任务
                    if task_id not in conn.inflight or not self.set_task_state(
                            task_id, state, result=result, device_id=device_id):
                        self.audit.log("task_result_rejected", actor=device_id, ip="-",
                                      target=str(task_id), result="fail", actor_id=0,
                                      target_owner_id=conn.owner_id, detail="task does not belong to this device")
                        continue
                    conn.inflight.discard(task_id)
                    fut = self.pending.get(task_id)
                    if fut and not fut.done():
                        fut.set_result(result)
        except Exception:
            pass
        finally:
            if conn is not None:
                for tid in list(conn.inflight):
                    self.set_task_state(tid, "failed", error="connection lost; execution unknown",
                                        device_id=conn.device_id)
                    waiter = self.pending.get(tid)
                    if waiter and not waiter.done():
                        waiter.set_exception(ConnectionError("device disconnected"))
            for source, future in list(self.transfers.values()):
                if source is conn and not future.done():
                    future.set_exception(ConnectionError("device disconnected"))
            if conn is not None and self.conns.get(device_id) is conn:
                del self.conns[device_id]
                self.update_device_state(device_id, "offline", None)
                self.workflows.presence(conn, "offline")
                self.audit.log("device_offline", actor=device_id, ip="-", target=device_id,
                               actor_id=0, target_owner_id=conn.owner_id)

    # ---------- 指令下发 ----------
    async def transfer(self, device_id: str, arguments: dict, owner_id: int):
        """Relay a bounded block without storing file bytes in tasks or audit logs."""
        if not US.owns_device(self.db_path, owner_id, device_id):
            return 404, {"error": "device not found"}
        conn = self.conns.get(device_id)
        if not conn or time.time() - conn.last_seen > HEARTBEAT_TIMEOUT:
            return 409, {"error_code": "device_offline", "error": "device offline"}
        if (conn.info or {}).get("transfer_version") != 1:
            return 400, {"error": "upgrade the device to use resumable transfers"}
        return await self._relay(conn, "transfer", arguments)

    async def windesk(self, device_id, arguments, owner):
        if not US.owns_device(self.db_path, owner, device_id):
            return 404, {"error": "device not found"}
        conn = self.conns.get(device_id)
        if not conn or conn.owner_id != owner or time.time() - conn.last_seen > HEARTBEAT_TIMEOUT:
            return 409, {"error_code": "device_offline", "error": "device offline"}
        cap = (conn.info or {}).get("windesk")
        if not isinstance(cap, dict) or cap.get("version") != 1 or not cap.get("installed"):
            return 409, {"error_code": "windesk_unavailable",
                         "error": "WinDesk requires a Windows device with the bundled helper"}
        if arguments["op"] != "status" and not cap.get("interactive"):
            if cap.get("assistant") == "waiting":
                return 409, {"error_code": "assistant_waiting", "error": "Start the local desktop assistant"}
            if cap.get("assistant") == "selecting":
                return 409, {"error_code": "window_pending", "error": "Select a test window locally"}
            return 409, {"error_code": "desktop_unavailable", "error": "WinDesk requires an interactive desktop"}
        return await self._relay(conn, "windesk", arguments)

    async def poll_job(self, device_id, owner, job_id):
        conn = self.conns.get(device_id)
        if not conn or conn.owner_id != owner or not US.owns_device(self.db_path, owner, device_id):
            return 409, {"error": "device unavailable"}
        return await self._relay(conn, "query_job", {"job_id": job_id})

    async def _relay(self, conn, tool, arguments):
        if sum(item[0] is conn for item in self.transfers.values()) >= 4:
            return 429, {"error": "too many transfers"}
        request_id = new_id("block")
        fut = asyncio.get_running_loop().create_future()
        self.transfers[request_id] = (conn, fut)
        try:
            await conn.ws.send(json.dumps({"type": "command", "task_id": request_id,
                                           "tool": tool, "arguments": arguments}, ensure_ascii=False))
            result = await asyncio.wait_for(fut, timeout=75 if tool == "transfer" else 10)
            return 200, result
        except (OSError, asyncio.TimeoutError, ConnectionClosed):
            if tool == "windesk":
                return 503, {"error": "WinDesk interrupted, check state before proceeding"}
            return 503, {"error": "transfer interrupted, retry to resume"}
        finally:
            self.transfers.pop(request_id, None)

    async def dispatch_task(self, device_id: str, tool: str, arguments: dict,
                            owner_id: int,
                            allowed_device_ids: list[str] | None = None,
                            grant_id: int = 0) -> tuple[int, dict]:
        # 越权保护：设备不归调用者 → 当作不存在（不泄露设备是否属于他人）
        if not US.owns_device(self.db_path, owner_id, device_id):
            return 404, {"error": "设备不存在：%s" % device_id}
        # 纵深防御：临时 token 授权范围之外的设备同样按不存在处理
        if allowed_device_ids is not None and device_id not in allowed_device_ids:
            return 404, {"error": "设备不存在：%s" % device_id}
        conn = self.conns.get(device_id)
        if not conn or time.time() - conn.last_seen > HEARTBEAT_TIMEOUT:
            return 409, {"error_code": "device_offline", "error": "设备离线：%s" % device_id}
        mode = arguments.get("mode", "current")
        context = (conn.info or {}).get("execution")
        if mode != "current" and (not isinstance(context, dict) or mode not in ("admin", "desktop", "normal")
                                  or mode not in context.get("modes", [])):
            return 400, {"error": "device execution mode unavailable"}
        task_id = self.create_task(device_id, tool, arguments, owner_id, grant_id)
        fut = asyncio.get_running_loop().create_future()
        self.pending[task_id] = fut
        conn.inflight.add(task_id)
        self.set_task_state(task_id, "dispatched")
        try:
            await conn.ws.send(json.dumps({
                "type": "command", "task_id": task_id, "tool": tool, "arguments": arguments,
            }, ensure_ascii=False))
            result = await asyncio.wait_for(fut, timeout=TASK_TIMEOUT)
            return 200, {"task_id": task_id, "state": "done", "result": result}
        except asyncio.TimeoutError:
            # Only the HTTP wait expired. Execution may still be running.
            return 200, {"task_id": task_id, "state": "timeout",
                         "hint": "用 GET /api/tasks/%s 查询结果（长任务）" % task_id}
        except (ConnectionClosed, OSError):
            conn.inflight.discard(task_id)
            self.set_task_state(task_id, "failed", error="connection lost; execution unknown")
            return 503, {"task_id": task_id, "error": "connection lost; execution unknown"}
        finally:
            self.pending.pop(task_id, None)


# --------------------------------------------------------------------------
# HTTP API（含登录）
# --------------------------------------------------------------------------
class HttpApi:
    TOOLS = ("exec", "start_job", "query_job", "cancel_job",
             "file_read", "file_write", "file_list")
    # 固定虚拟摘要：临时 token 未命中路径执行一次 compare_digest 平衡耗时
    _DUMMY_TEMP_DIGEST = hashlib.sha256(b"tw_invalid_dummy_digest").hexdigest()
    # 按小时授权，一位小数：0.5=30 分钟、0.1=6 分钟；零时长由 _parse_hours 拒绝
    _HOURS_RE = re.compile(r"^(?:0|[1-9][0-9]*)(\.[0-9])?$")
    # 临时 token 总闸规则表：权限组 → 允许的 (method, 路径)。fail-closed，未列出即拒绝。
    # 尾缀 "/*" 表示「必须带 /<id> 后缀」，不会命中无 id 的集合路径。
    _PERMISSION_RULES = (
        # basic 只读且不含任务输出；命令与 file_* 工具能取得设备登录用户的全部能力，单列 exec
        ("basic", (("GET", "/api/overview"), ("GET", "/api/devices"),
                   ("GET", "/api/logs"), ("GET", "/api/log-actions"))),
        ("exec", (("POST", "/api/tasks"), ("GET", "/api/tasks/*"))),
        ("transfer", (("POST", "/api/transfer"), ("GET", "/api/transfers"),
                      ("POST", "/api/transfers"), ("GET", "/api/transfers/*"),
                      ("POST", "/api/transfers/*"))),
        ("workflow", (("POST", "/api/work/preview"), ("GET", "/api/work"),
                      ("POST", "/api/work"), ("GET", "/api/work/*"),
                      ("POST", "/api/work/*"), ("GET", "/work.html"))),
        ("plans", (("POST", "/api/plans"), ("GET", "/api/plans/*"),
                   ("POST", "/api/plans/*"))),
        ("windesk", (("POST", "/api/windesk"),)),
    )

    def __init__(self, hub: Hub, db_path: str, control_token: str,
                 secure_cookie: bool = False, trusted_proxies=DEFAULT_TRUSTED_PROXIES):
        self.hub = hub
        self.plans = Plans(hub)
        self.db_path = db_path
        self.control_token = control_token
        self.secure_cookie = secure_cookie
        self.trusted_proxies = frozenset(ipaddress.ip_address(addr) for addr in trusted_proxies)
        self.captcha = CaptchaStore()
        self.sessions = SessionStore()
        self.guard = LoginGuard()
        self.reset_guard = ResetCodeGuard()
        self._assist_paths: set[tuple] = set()  # 协助期间已记录过的 (授权, 操作, 路径)
        self._temp_denied_at: dict[str, float] = {}  # 401 失败审计按 IP 每秒最多 1 条

    # ---------- 鉴权 ----------
    def _token_user(self, headers: dict) -> dict | None:
        """控制端 token → 用户。每个用户一个独立 token，天然隔离。"""
        u = US.get_by_token(self.db_path, headers.get("x-control-token", ""))
        return u if (u and u["enabled"]) else None

    def _authenticate(self, headers: dict, cookies: dict) -> tuple[dict | None, str, dict | None, AuthScope | None]:
        sid = cookies.get("session", "")
        session = self.sessions.get(sid)
        if session is not None:
            # 旧会话没有不可变的账号标识，邮箱不足以证明账号仍是同一个。
            uid = session.get("user_id")
            user = US.get_by_id(self.db_path, uid) if uid else None
            if user and user["enabled"]:
                return user, "session", session, None
            self.sessions.destroy(sid)
        user = self._token_user(headers)
        if user:
            return user, "token", None, None
        value = headers.get("x-control-token", "")
        if not isinstance(value, str):
            value = ""
        token_hash = hashlib.sha256(value.encode("utf-8")).hexdigest()
        # 未命中路径固定执行一次常量时间比对，平衡命中/未命中时序
        hmac.compare_digest(token_hash, self._DUMMY_TEMP_DIGEST)
        if value.startswith("tw_"):
            row = US.get_temp_token_by_hash(self.db_path, token_hash)
            now = now_iso()
            # 状态判定与列表共用 US.temp_token_status（revoked → expired → active）
            if row and US.temp_token_status(row, now) == "active":
                u = US.get_by_id(self.db_path, row["user_id"])
                if u and u["enabled"]:
                    scope = AuthScope(
                        temp_token_id=row["id"], user_id=u["id"],
                        allowed_device_ids=frozenset(row.get("allowed_device_ids") or ()),
                        expires_at=row["expires_at"], issued_at=row.get("created_at") or "",
                        permissions=frozenset(row.get("permissions") or ()),
                    )
                    US.touch_temp_token_last_used(self.db_path, row["id"])
                    return u, "temp_token", None, scope
        return None, "", None, None

    @staticmethod
    def _actor(user: dict) -> str:
        return user["username"]

    def _require_admin(self, user: dict) -> bool:
        return user["role"] == "admin"

    def _log_scope(self, user: dict, scope: AuthScope | None = None) -> dict | None:
        """构造审计日志可见范围；单参调用保持既有行为（兼容 test_log_scope.py）。"""
        if scope is not None:
            # 管理员下发的临时 token 也不得获得 None（全量）范围
            return {"user_id": user["id"], "targets": sorted(scope.allowed_device_ids)}
        return None if self._require_admin(user) else {"user_id": user["id"]}

    def _check_device_access(self, user: dict, scope: AuthScope | None, device_id: str) -> bool:
        """临时 token 路径的设备访问校验：本人 + 授权范围 + 设备启用。"""
        if not US.owns_device(self.db_path, user["id"], device_id):
            return False
        if scope is None:
            return True
        if not scope.allows(device_id):
            return False
        # 设备禁用后不可操作；重新启用后恢复（不修改 token 授权清单）
        try:
            with closing(sqlite3.connect(self.db_path)) as c, c:
                row = c.execute(
                    "SELECT enabled FROM devices WHERE device_id=? AND owner_id=?",
                    (device_id, user["id"]),
                ).fetchone()
        except sqlite3.Error:
            return False
        return bool(row and row[0] == 1)

    # ---------- 跨账号协助 ----------
    def _assist_access(self, user_id: int, device_id, permission: str,
                       audit) -> tuple[dict | None, Response | None]:
        """设备不归本人时查对方的授权。返回 (授权, 拒绝响应)；两者皆空则按原逻辑处理。"""
        if not isinstance(device_id, str) or US.owns_device(self.db_path, user_id, device_id):
            return None, None
        grant, known = assist.access(self.db_path, user_id, device_id, permission)
        if grant or not known:
            return grant, None
        label = US.TEMP_PERMISSION_LABELS[permission]
        audit("assist_denied", target=device_id, target_owner_id=self.hub.device_owner_id(device_id),
              detail="permission=" + permission, result="reject")
        return None, json_resp(403, {"error": "对方没有授权「%s」" % label})

    @staticmethod
    def _assist_detail(grant: dict, tool: str, arguments: dict) -> str:
        """写给设备主人看的操作内容：命令行或文件路径，不含文件内容和命令输出。"""
        command = arguments.get("command")
        if isinstance(command, list):
            what = " ".join(str(x) for x in command)
        else:
            what = " ".join(str(arguments[k]) for k in ("path", "relative", "recipe", "job_id")
                            if arguments.get(k))
        return ("grant#%d %s %s" % (grant["id"], tool, what))[:600].rstrip()

    def _assist_first_use(self, grant: dict, op: str, arguments: dict) -> bool:
        """分块读写只在每个文件首次访问时记一条，不依赖控制端是否先发 stat/begin。"""
        key = (grant["id"], op, str(arguments.get("path")), str(arguments.get("relative")))
        if key in self._assist_paths:
            return False
        if len(self._assist_paths) >= 10000:
            self._assist_paths.clear()
        self._assist_paths.add(key)
        return True

    def _shared_devices(self, user_id: int) -> list[dict]:
        """别人授权给我的设备，附授权信息；主人账号内的其他设备不会出现。"""
        shared = assist.shared_devices(self.db_path, user_id)
        out = []
        for owner_id in dict.fromkeys(s["owner_id"] for s in shared.values()):
            ids = [d for d, s in shared.items() if s["owner_id"] == owner_id]
            for device in self.hub.list_devices(owner_id, device_ids=ids):
                s = shared[device["device_id"]]
                out.append(dict(device, shared={k: s[k] for k in ("owner", "expires_at", "permissions")}))
        return out

    def _uses_shared_device(self, user_id: int, body: dict) -> bool:
        """后台编排接口是否点名了借用的设备（用于给出明确提示，不作为权限依据）。"""
        rows = [body.get("source")]
        for key in ("targets", "steps", "items"):
            if isinstance(body.get(key), list):
                rows.extend(body[key])
        named = {r["device_id"] for r in rows
                 if isinstance(r, dict) and isinstance(r.get("device_id"), str)}
        if not named:
            return False
        shared = self._shared_devices(user_id)
        if not shared:
            return False
        own = {v for d in self.hub.list_devices(user_id) for v in (d["device_id"], d["display_name"])}
        return bool((named - own) & {v for d in shared for v in (d["device_id"], d["display_name"])})

    def _assist_route(self, method: str, path: str, body: dict, user_id: int, audit) -> Response:
        """协助请求与授权的管理接口，仅限网页会话（调用方已校验）。"""
        no_store = {"Cache-Control": "no-store"}
        if path == "/api/assist" and method == "GET":
            return json_resp(200, assist.overview(self.db_path, user_id), no_store)
        if path == "/api/assist/requests" and method == "POST":
            note = body.get("note", "")
            perms = assist.clean_permissions(body.get("permissions", []))
            if not isinstance(note, str) or len(note) > 200 or perms is None:
                return json_resp(400, {"error": "说明最多 200 字，且只能请求列出的权限"})
            created = assist.create_request(self.db_path, user_id, note.strip(), perms)
            if created is None:
                return json_resp(429, {"error": "待处理的协助请求过多，请先取消不需要的"})
            rid, code, expires_at = created
            audit("assist_requested", target="assist#%d" % rid, detail="permissions=" + ",".join(perms))
            return json_resp(200, {"id": rid, "code": code, "expires_at": expires_at}, no_store)
        if path == "/api/assist/lookup" and method == "POST":
            found, err = assist.lookup(self.db_path, body.get("code"), user_id)
            return json_resp(200, found, no_store) if found else json_resp(404, {"error": err})
        if path == "/api/assist/decline" and method == "POST":
            done, err = assist.decline(self.db_path, body.get("code"), user_id)
            if not done:
                return json_resp(404, {"error": err})
            audit("assist_declined", target="assist#%d" % done["id"], target_owner_id=done["requester_id"])
            return json_resp(200, {"ok": True})
        if path == "/api/assist/accept" and method == "POST":
            ids = body.get("device_ids")
            if (not isinstance(ids, list) or not 1 <= len(ids) <= 32
                    or any(type(x) is not str or not 0 < len(x) <= 128 for x in ids)):
                return json_resp(400, {"error": "请选择要授权的设备"})
            perms = assist.clean_permissions(body.get("permissions"))
            if perms is None:
                return json_resp(400, {"error": US.PERM_FORMAT_ERR})
            seconds, err = self._parse_hours(body.get("hours"))
            if err or seconds > assist.MAX_GRANT_SECONDS:
                return json_resp(400, {"error": err or "单次协助最长 24 小时"})
            ids = sorted(set(ids))
            grant, err = assist.accept(self.db_path, body.get("code"), user_id, ids, perms, seconds)
            if not grant:
                return json_resp(404, {"error": err})
            audit("assist_granted", target="grant#%d" % grant["id"], target_owner_id=grant["grantee_id"],
                  detail="to=%s devices=%s permissions=%s expires=%s" % (
                      grant["grantee"], ",".join(ids), ",".join(perms), grant["expires_at"]))
            return json_resp(200, {"ok": True, "id": grant["id"], "grantee": grant["grantee"],
                                   "expires_at": grant["expires_at"], "permissions": perms})
        kind, _, raw = path[len("/api/assist/"):].partition("/")
        if method == "DELETE" and kind in ("requests", "grants") and re.fullmatch(r"[0-9]{1,18}", raw):
            if kind == "requests":
                if not assist.cancel_request(self.db_path, int(raw), user_id):
                    return json_resp(404, {"error": "请求不存在或已处理"})
                audit("assist_canceled", target="assist#" + raw)
                return json_resp(200, {"ok": True})
            ended = assist.end_grant(self.db_path, int(raw), user_id)
            if not ended:
                return json_resp(404, {"error": "授权不存在或已结束"})
            audit("assist_ended", target="grant#" + raw, target_owner_id=ended["other_id"])
            return json_resp(200, {"ok": True})
        return json_resp(404, {"error": "not found"})

    def _audit_temp_token_denied(self, ip: str) -> None:
        """401 失败审计按 IP 每秒最多 1 条，防止日志刷爆。"""
        now = time.monotonic()
        last = self._temp_denied_at.get(ip)
        if last is not None and now - last < 1.0:
            return
        self._temp_denied_at[ip] = now
        if len(self._temp_denied_at) > 1024:
            for key in [k for k, v in self._temp_denied_at.items() if now - v >= 1.0]:
                self._temp_denied_at.pop(key, None)
        self.hub.audit.log("temp_token_use_denied", actor="-", ip=ip, result="fail")

    @classmethod
    def _parse_hours(cls, value) -> tuple[int | None, str]:
        """解析小时字符串为整数秒；纯字符串整数运算，禁 float；仅做可表示性护栏。"""
        if type(value) is not str or len(value) > 20 or not cls._HOURS_RE.fullmatch(value):
            return None, "hours 格式不正确"
        whole, _, frac = value.partition(".")
        duration_seconds = int(whole) * 3600 + (int(frac) if frac else 0) * 360
        if duration_seconds <= 0:
            return None, "hours 格式不正确"
        max_seconds = int((datetime.max.replace(tzinfo=timezone.utc)
                           - datetime.now(timezone.utc)).total_seconds())
        if duration_seconds > max_seconds:
            return None, "时长超出系统可表示范围"
        return duration_seconds, ""

    def _owned_device_ids(self, owner_id: int, device_ids: list[str]) -> set[str]:
        """按 ≤500 分块查询本人名下设备 ID（不泄露他人设备存在性）。"""
        owned: set[str] = set()
        for chunk in _chunks(device_ids, 500):
            try:
                with closing(sqlite3.connect(self.db_path)) as c, c:
                    rows = c.execute(
                        "SELECT device_id FROM devices WHERE owner_id=? AND device_id IN (%s)"
                        % ",".join("?" for _ in chunk),
                        (owner_id, *chunk),
                    ).fetchall()
            except sqlite3.Error:
                continue
            owned.update(r[0] for r in rows)
        return owned

    @classmethod
    def _permission_for(cls, method: str, path: str) -> str | None:
        """把 (method, path) 归到权限组；未列入规则表返回 None（= 永远拒绝）。"""
        for group, rules in cls._PERMISSION_RULES:
            for rule_method, rule_path in rules:
                if method != rule_method:
                    continue
                if rule_path.endswith("/*"):
                    # 必须带 "/" 后缀：/api/tasks/* → 只匹配 /api/tasks/<id>，不匹配 /api/tasks
                    if path.startswith(rule_path[:-1]):
                        return group
                elif path == rule_path:
                    return group
        return None

    def _temp_token_allowed(self, method: str, path: str,
                            scope: AuthScope | None = None) -> bool:
        """临时 token 总闸（fail-closed）：按该枚 token 已开启的权限组判定。

        GET /api/session 恒放行（临时 token 需要能查询自身权限与到期时间）。
        方法名保持不变，便于既有测试 patch.object 覆盖。
        """
        if method == "GET" and path == "/api/session":
            return True
        group = self._permission_for(method, path)
        if group is None:
            return False
        perms = scope.permissions if scope is not None else frozenset()
        return group in perms

    @staticmethod
    def _scope_device_ids(scope: AuthScope | None) -> list[str] | None:
        """临时 token 的设备白名单；会话/主 token 返回 None（= 不做额外收敛）。"""
        return sorted(scope.allowed_device_ids) if scope is not None else None

    def _static(self, name: str) -> Response:
        allowed = {"login.html", "admin.html", "work.html", "assist.html", "theme.css", "favicon.png"}
        if name not in allowed:
            return json_resp(404, {"error": "not found"})
        path = UI_DIR / name
        if not path.is_file():
            return json_resp(500, {"error": "ui asset missing: " + name})
        if name.endswith(".html"):
            ctype = "text/html; charset=utf-8"
        elif name.endswith(".png"):
            ctype = "image/png"
        else:
            ctype = "text/css; charset=utf-8"
        return Response(200, path.read_bytes(), ctype,
                        {"Cache-Control": "no-store"})

    # 分发包下载：白名单固定文件名，防目录穿越；二进制用 application/octet-stream
    _DOWNLOADS = {
        "team-workers-device-win.exe", "team-workers-device-mac", "team-workers-device-linux",
        "team-workers-device-linux-desktop.zip",
        "team-workers-device.app.zip", "device-remote.zip", "windows-setup.ps1", "windows-launch.ps1", "windows-assist.ps1",
    }

    def _download(self, name: str) -> Response:
        # 只取最后一段文件名，且必须在白名单内（杜绝 ../ 穿越）
        name = Path(name).name
        if name not in self._DOWNLOADS:
            return json_resp(404, {"error": "not found"})
        path = UI_DIR / "downloads" / name
        if not path.is_file():
            return json_resp(404, {"error": "package not found"})
        if name.endswith(".ps1"):
            ctype = "text/plain; charset=utf-8"
        elif name.endswith(".zip"):
            ctype = "application/zip"
        else:
            ctype = "application/octet-stream"
        return Response(200, b"", ctype, {
            "Content-Disposition": 'attachment; filename="%s"' % name,
            "Cache-Control": "public, max-age=300",
        }, file=path)

    # ---------- 请求入口 ----------
    async def handle(self, reader, writer) -> None:
        try:
            resp, head_only = await self._respond(reader, writer)
            if resp is not None:
                await self._send(writer, resp, head_only=head_only)
        except Exception:
            # 响应头可能已发出，不能再补 500；直接断开，客户端按 Content-Length 识别不完整
            writer.transport.abort()
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def _respond(self, reader, writer) -> tuple[Response | None, bool]:
        """读取并处理一个请求；返回 (响应, 是否 HEAD)。空请求返回 None。"""
        method = ""
        try:
            line = (await asyncio.wait_for(reader.readline(), timeout=10)).decode("utf-8", "replace").strip()
            if not line:
                return None, False
            parts = line.split()
            if len(parts) < 2:
                return None, False
            method, target = parts[0].upper(), parts[1]
            headers: dict[str, str] = {}
            while True:
                h = await reader.readline()
                if h in (b"\r\n", b"\n", b""):
                    break
                if b":" in h:
                    k, v = h.decode("utf-8", "replace").split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            length = int(headers.get("content-length", "0") or 0)
            limit = 768 * 1024 if target == "/api/transfer" and method == "POST" else MAX_BODY
            if length < 0 or length > limit:
                resp = json_resp(413, {"error": "body too large"})
            else:
                body_bytes = await asyncio.wait_for(reader.readexactly(length), 60) if length else b""
                try:
                    body = json.loads(body_bytes) if body_bytes else {}
                except json.JSONDecodeError:
                    body = {}
                if not isinstance(body, dict):
                    body = {}
                u = urlparse(target)
                peer = writer.get_extra_info("peername")
                resp = await self.route(method, u.path, parse_qs(u.query), body,
                                        headers, parse_cookies(headers.get("cookie", "")),
                                        peer_ip=peer[0] if peer else "")
        except Exception as exc:
            resp = json_resp(500, {"error": str(exc)})
        return resp, method == "HEAD"

    _SEND_CHUNK = 256 * 1024
    _SEND_TIMEOUT = 60  # 单块写出上限：对端停止接收时释放连接与文件句柄

    async def _send(self, writer, resp: Response, *, head_only: bool = False) -> None:
        if resp.file is None:
            self._write_head(writer, resp, len(resp.body))
            if not head_only:
                writer.write(resp.body)
            return
        try:
            f = await asyncio.to_thread(open, resp.file, "rb")
        except OSError:
            await self._send(writer, json_resp(404, {"error": "package not found"}),
                             head_only=head_only)
            return
        with f:
            # 以已打开的句柄为准：发布时替换文件不影响正在进行的下载
            remaining = os.fstat(f.fileno()).st_size
            self._write_head(writer, resp, remaining)
            while remaining and not head_only:
                chunk = await asyncio.to_thread(f.read, min(self._SEND_CHUNK, remaining))
                if not chunk:
                    raise OSError("file truncated while sending")
                remaining -= len(chunk)
                writer.write(chunk)
                await asyncio.wait_for(writer.drain(), self._SEND_TIMEOUT)

    def _write_head(self, writer, resp: Response, length: int) -> None:
        reason = HTTP_REASON.get(resp.status, "OK")
        head = (
            f"HTTP/1.1 {resp.status} {reason}\r\n"
            f"Content-Type: {resp.ctype}\r\n"
            f"Content-Length: {length}\r\n"
            "Connection: close\r\n"
            "X-Content-Type-Options: nosniff\r\n"
            "Referrer-Policy: no-referrer\r\n"
        )
        for k, v in resp.headers.items():
            head += f"{k}: {v}\r\n"
        writer.write(head.encode("utf-8") + b"\r\n")

    # ---------- 路由 ----------
    async def route(self, method: str, path: str, query: dict, body: dict,
                    headers: dict, cookies: dict, *, peer_ip: str = "") -> Response:
        ip = client_ip(headers, peer_ip, self.trusted_proxies)

        # ===== 公开资源（免登录）=====
        # 浏览器默认请求 /favicon.ico；统一用新图标 PNG 返回（浏览器接受 image/png）
        if method == "GET" and path == "/favicon.ico":
            return self._static("favicon.png")
        if method == "GET" and path in ("/", "/login.html", "/assist.html", "/theme.css", "/favicon.png"):
            return self._static("login.html" if path == "/" else path.lstrip("/"))
        if method in ("GET", "HEAD") and path.startswith("/downloads/"):
            return self._download(path[len("/downloads/"):])
        if method == "GET" and path == "/api/captcha.svg":
            cid, svg = self.captcha.issue()
            return text_resp(200, svg, "image/svg+xml; charset=utf-8", {
                "Cache-Control": "no-store",
                "Set-Cookie": cookie_header("captcha_id", cid, self.secure_cookie, 180),
            })
        if method == "POST" and path == "/api/login":
            return await self._login(body, ip, cookies)

        # ===== 邮箱自助注册（免登录）=====
        if method == "POST" and path == "/api/register/send-code":
            email = str(body.get("email", "")).strip().lower()
            code, err = US.issue_email_code(self.db_path, email, "register")
            if err:
                # 不泄露邮箱是否已注册等细节差异最小化；此处错误文案本身不含敏感信息
                self.hub.audit.log("register_code_fail", actor=email or "-", ip=ip,
                                   detail=err, result="fail")
                return json_resp(400, {"ok": False, "error": err})
            accepted = json_resp(200, {"ok": True, "message": "验证码已发送到邮箱"})
            if code is None:
                return accepted
            if not mailer.email_configured():
                self.hub.audit.log("register_mail_unconfigured", actor=email, ip=ip, result="fail")
                return accepted
            try:
                sent = await asyncio.get_running_loop().run_in_executor(
                    None, mailer.send_email, email,
                    "team-workers 注册验证码",
                    "您好，\n\n您正在注册 team-workers，验证码为：%s\n\n"
                    "验证码 5 分钟内有效，请尽快填写。若非本人操作请忽略此邮件。" % code,
                    mailer.verification_code_html(code, "您好，您正在注册 team-workers 账号，请使用下方验证码完成注册。"),
                )
            except Exception:
                sent = False
            if sent:
                self.hub.audit.log("register_code_sent", actor=email, ip=ip, result="ok")
            else:
                self.hub.audit.log("register_mail_fail", actor=email, ip=ip, result="fail")
            return accepted

        if method == "POST" and path == "/api/register/verify":
            email = str(body.get("email", "")).strip().lower()
            code = str(body.get("code", "")).strip()
            password = str(body.get("password", ""))
            strength = check_password_strength(password)
            if strength:
                return json_resp(400, {"ok": False, "error": strength})
            user, err = US.register_with_email(
                self.db_path, email, code, password, role="user"
            )
            if err:
                self.hub.audit.log("register_fail", actor=email or "-",
                                   ip=ip, detail=err, result="fail")
                return json_resp(400, {"ok": False, "error": err})
            self.hub.audit.log("register_ok", actor=email, actor_id=user["id"], ip=ip, result="ok")
            # token 仅此一次返回，用户需保存；不写入任何日志
            return json_resp(200, {
                "ok": True, "email": email,
                "control_token": user["control_token"],
                "message": "注册成功，请保存你的控制 token（仅显示一次）",
            })

        # ===== 找回密码（免登录）=====
        if method == "POST" and path == "/api/forgot/send-code":
            return await self._forgot_send_code(body, ip, cookies)
        if method == "POST" and path == "/api/forgot/reset":
            return await self._forgot_reset(body, ip)

        # ===== 需鉴权 =====
        user, via, session, scope = self._authenticate(headers, cookies)
        if not user:
            token_header = headers.get("x-control-token", "")
            if isinstance(token_header, str) and token_header.startswith("tw_"):
                self._audit_temp_token_denied(ip)
            if path.endswith(".html"):
                return redirect("/login.html")
            return json_resp(401, {"error": "未登录或凭证无效"})
        actor = self._actor(user)
        src_ip = session["ip"] if session else ip
        owner_id = user["id"]
        temp_token_id = scope.temp_token_id if scope is not None else None

        def audit(action: str, *, detail: str = "", **fields) -> None:
            # 账号相同，靠 detail 前缀 temp_token#<id> 区分是哪枚临时 token 操作的
            self.hub.audit.log(action, actor=actor, actor_id=owner_id, ip=src_ip,
                               detail=US.temp_token_detail(temp_token_id, detail), **fields)

        # 总闸（fail-closed）：临时 token 只能访问其已开启权限组覆盖的路径，
        # 必须在 /api/transfers、/api/work、/api/plans、/api/transfer、/api/windesk
        # 以及管理台等全部分支之前拦截。403 不写业务审计。
        if scope is not None and not self._temp_token_allowed(method, path, scope):
            if path.startswith("/api/admin/") or path == "/admin.html":
                return json_resp(403, {"error": "管理台操作请用会话登录"})
            if path.startswith("/api/temp-tokens"):
                return json_resp(403, {"error": "请用管理台登录后管理临时 Token"})
            group = self._permission_for(method, path)
            if group is not None:
                return json_resp(403, {
                    "error": "该临时 Token 未开启「%s」权限" % US.TEMP_PERMISSION_LABELS[group]})
            return json_resp(403, {"error": "临时 Token 无权访问该接口"})

        if method == "POST" and path == "/api/logout" and session:
            self.sessions.destroy(cookies.get("session", ""))
            audit("logout")
            return json_resp(200, {"ok": True}, {
                "Set-Cookie": cookie_header("session", "", self.secure_cookie, 0),
            })
        if method == "POST" and path == "/api/change-password":
            # 改密只允许会话登录（token 调用方不能改口令）
            if not session:
                return json_resp(403, {"ok": False, "error": "请用管理台登录后修改密码"})
            old_pwd = str(body.get("old_password", ""))
            new_pwd = str(body.get("new_password", ""))
            if not PasswordHasher.verify(old_pwd, user["salt"], user["password_hash"]):
                audit("password_change",
                      detail="旧密码错误", result="fail")
                return json_resp(401, {"ok": False, "error": "当前密码不正确"})
            strength = check_password_strength(new_pwd)
            if strength:
                return json_resp(400, {"ok": False, "error": strength})
            US.set_password(self.db_path, owner_id, new_pwd)
            self.sessions.destroy_by_user(owner_id)
            audit("password_change", result="ok")
            return json_resp(200, {"ok": True, "message": "密码已修改，请用新密码重新登录"}, {
                "Set-Cookie": cookie_header("session", "", self.secure_cookie, 0),
            })
        if method == "GET" and path == "/api/session":
            data = {"username": actor, "email": user["username"],
                    "id": user["id"], "role": user["role"],
                    "via": via, "hub_version": VERSION}
            if scope is not None:
                data.update({
                    "scoped": True,
                    "expires_at": scope.expires_at,
                    "device_count": len(scope.allowed_device_ids),
                    "permissions": US.ordered_permissions(scope.permissions),
                })
            return json_resp(200, data)
        if method == "GET" and path == "/work.html":
            return self._static("work.html")
        if path == "/api/assist" or path.startswith("/api/assist/"):
            if via != "session":
                return json_resp(403, {"error": "请登录网页后管理协助授权"})
            return self._assist_route(method, path, body, owner_id, audit)
        if (scope is None and method == "POST"
                and path in ("/api/transfers", "/api/work", "/api/work/preview", "/api/plans")
                and self._uses_shared_device(owner_id, body)):
            return json_resp(400, {"error": "别人授权的设备不支持设备间传输、工作流和计划，"
                                            "请直接执行命令，或用 upload / download 传文件"})
        if path == "/api/transfers" or path.startswith("/api/transfers/"):
            if method == "POST" and via == "session" and headers.get("x-work-request") != "1":
                return json_resp(403, {"error": "missing work request header"})
            status, result = self.hub.file_jobs.route(
                owner_id, method, path, body,
                allowed_device_ids=self._scope_device_ids(scope), temp_token_id=temp_token_id)
            # 临时 Token 的 404（越权与"不存在"同形）不落业务审计；session/主 token 行为不变
            if method == "POST" and not (scope is not None and status == 404):
                audit("transfer_job", target=result.get("id", "-"), target_owner_id=owner_id,
                      result="ok" if status == 200 else "fail", detail=path[:100])
            return json_resp(status, result)
        if path == "/api/work" or path.startswith("/api/work/"):
            if method == "POST" and via == "session" and headers.get("x-work-request") != "1":
                return json_resp(403, {"error": "missing work request header"})
            status, result = self.hub.workflows.route(
                owner_id, method, path, query, body,
                allowed_device_ids=self._scope_device_ids(scope), temp_token_id=temp_token_id)
            # 临时 Token 的 404（越权与"不存在"同形）不落业务审计；session/主 token 行为不变
            if method == "POST" and not (scope is not None and status == 404):
                audit("workflow", target=result.get("id", "-"), target_owner_id=owner_id,
                      result="ok" if status == 200 else "fail", detail=path[:100])
            return json_resp(status, result)
        if method == "GET" and path == "/admin.html":
            return self._static("admin.html")

        if method == "GET" and path == "/api/overview":
            return json_resp(200, self.hub.overview(
                owner_id, self._log_scope(user, scope),
                device_ids=sorted(scope.allowed_device_ids) if scope else None))
        if method == "GET" and path == "/api/devices":
            devices = self.hub.list_devices(
                owner_id, device_ids=sorted(scope.allowed_device_ids) if scope else None)
            # 临时 Token 不能使用别人授权的设备：授权不可转授
            if scope is None:
                devices += self._shared_devices(owner_id)
            return json_resp(200, {"devices": devices, "hub_version": VERSION})
        # ===== 临时 Token 管理（仅本人会话登录，不要求 admin） =====
        if path == "/api/temp-tokens" and method == "POST":
            if via != "session":
                return json_resp(403, {"error": "请用管理台登录后管理临时 Token"})
            device_ids = body.get("device_ids")
            if (not isinstance(device_ids, list) or not device_ids
                    or any(type(x) is not str or not x or len(x) > 128 for x in device_ids)):
                audit("temp_token_issued", target="-", result="reject",
                      detail="invalid device_ids")
                return json_resp(400, {"error": "device_ids 格式不正确"})
            perms, perr = US.normalize_permissions(body.get("permissions"))
            if perr:
                audit("temp_token_issued", target="-", result="reject",
                      detail="empty permissions" if perr == US.PERM_EMPTY_ERR
                      else "invalid permissions")
                return json_resp(400, {"error": perr})
            duration, err = self._parse_hours(body.get("hours"))
            if err:
                audit("temp_token_issued", target="-", result="reject", detail=err)
                return json_resp(400, {"error": err})
            ids = sorted(set(device_ids))
            owned = self._owned_device_ids(owner_id, ids)
            if len(owned) != len(ids):
                # 含非本人/不存在设备：统一 404，不回显具体 ID
                audit("temp_token_issued", target="-", result="reject",
                      detail="duration_s=%d count=%d ip=%s" % (duration, len(ids), src_ip))
                return json_resp(404, {"error": "设备不存在"})
            tid, token, _prefix, expires_at = US.issue_temp_token(
                self.db_path, owner_id, ids, duration, ip_created=src_ip,
                permissions=perms)
            audit("temp_token_issued", target="temp_token#%s" % tid,
                  detail="devices=%s duration_s=%d expires=%s count=%d ip=%s permissions=%s" % (
                      ",".join(ids), duration, expires_at, len(ids), src_ip,
                      ",".join(perms)),
                  result="ok")
            return json_resp(200, {
                "ok": True, "id": tid, "control_token": token,
                "expires_at": expires_at, "duration_seconds": duration,
                "device_count": len(ids), "permissions": perms,
                "hint": "临时 Token 仅显示这一次，请立即保存",
            }, {"Cache-Control": "no-store"})
        if path == "/api/temp-tokens" and method == "GET":
            if via != "session":
                return json_resp(403, {"error": "请用管理台登录后管理临时 Token"})
            return json_resp(200, {
                "tokens": US.list_temp_tokens(self.db_path, owner_id),
                "server_time": now_iso(),
            }, {"Cache-Control": "no-store"})
        if path.startswith("/api/temp-tokens/") and method == "DELETE":
            if via != "session":
                return json_resp(403, {"error": "请用管理台登录后管理临时 Token"})
            seg = path.split("/")
            if len(seg) != 4 or not seg[3].isdigit():
                return json_resp(400, {"error": "invalid temp token id"})
            tid = int(seg[3])
            try:
                with closing(sqlite3.connect(self.db_path)) as c, c:
                    row = c.execute("SELECT user_id FROM temp_tokens WHERE id=?", (tid,)).fetchone()
            except sqlite3.Error:
                row = None
            if row is None:
                return json_resp(404, {"error": "temp token not found"})
            if row[0] != owner_id:
                audit("temp_token_revoke_denied", target="temp_token#%d" % tid,
                      result="fail", detail="非本人撤销临时 Token 被拒绝")
                return json_resp(403, {"error": "只能撤销自己的临时 Token"})
            revoked_at = US.revoke_temp_token(self.db_path, tid, owner_id)
            if revoked_at is None:
                return json_resp(404, {"error": "temp token not found"})
            audit("temp_token_revoked", target="temp_token#%d" % tid, result="ok")
            return json_resp(200, {"ok": True, "id": tid, "revoked_at": revoked_at})
        if path.startswith("/api/temp-tokens/") and method == "PATCH":
            # 权限动态可变：仅本人会话、仅 active token，只改 permissions；
            # 不改 expires_at / 设备清单 / 明文 Token。下一请求即按新权限判定。
            if via != "session":
                return json_resp(403, {"error": "请用管理台登录后管理临时 Token"})
            seg = path.split("/")
            if len(seg) != 4 or not seg[3].isdigit():
                return json_resp(400, {"error": "invalid temp token id"})
            tid = int(seg[3])
            try:
                with closing(sqlite3.connect(self.db_path)) as c, c:
                    row = c.execute(
                        "SELECT user_id,permissions,revoked_at,expires_at "
                        "FROM temp_tokens WHERE id=?", (tid,),
                    ).fetchone()
            except sqlite3.Error:
                row = None
            if row is None:
                return json_resp(404, {"error": "temp token not found"})
            if row[0] != owner_id:
                audit("temp_token_permissions_update_denied", target="temp_token#%d" % tid,
                      result="fail", detail="非本人修改临时 Token 权限被拒绝")
                return json_resp(403, {"error": "只能修改自己的临时 Token"})
            if set(body) - {"permissions"}:
                return json_resp(400, {"error": "仅支持修改 permissions"})
            perms, perr = US.normalize_permissions(body.get("permissions"))
            if perr:
                return json_resp(400, {"error": perr})
            if US.temp_token_status(
                    {"revoked_at": row[2], "expires_at": row[3]}, now_iso()) != "active":
                return json_resp(409, {"error": "临时 Token 已撤销或已过期，无法修改权限"})
            updated = US.update_temp_token_permissions(self.db_path, tid, owner_id, perms)
            if updated is None:
                # 并发窗口：查完到写之间被撤销/过期
                return json_resp(409, {"error": "临时 Token 已撤销或已过期，无法修改权限"})
            old = US.ordered_permissions(US.parse_permissions(row[1]))
            audit("temp_token_permissions_updated", target="temp_token#%d" % tid,
                  detail="old=%s new=%s" % (",".join(old) or "-", ",".join(perms) or "-"),
                  result="ok")
            return json_resp(200, {
                "ok": True, "id": tid, "permissions": updated["permissions"],
                "expires_at": updated["expires_at"], "status": "active",
            }, {"Cache-Control": "no-store"})
        if method == "POST" and path == "/api/admin/devices":
            name = str(body.get("display_name", "")).strip()[:128]
            if not name:
                return json_resp(400, {"error": "显示名不能为空"})
            plat = str(body.get("platform", ""))[:64]
            created = self.hub.create_device(name, plat, owner_id)
            if created is None:
                # 失败的创建同样留痕（参照 task_rejected 风格）
                audit("device_create", target="-",
                      detail=("name=%s platform=%s reject_reason=duplicate" % (name, plat))[:1000],
                      result="reject")
                return json_resp(409, {"error": "该显示名已被使用"})
            device_id, key = created
            audit("device_create", target=device_id, target_owner_id=owner_id,
                  detail="name=%s platform=%s" % (name, plat))
            return json_resp(200, {"device_id": device_id, "key": key})
        if path.startswith("/api/admin/devices/") and method == "POST":
            seg = path.split("/")
            if len(seg) < 5:
                return json_resp(404, {"error": "not found"})
            device_id, op = seg[4], seg[-1]
            device_owner = self.hub.device_owner_id(device_id)
            if op == "enabled":
                enabled = bool(body.get("enabled"))
                ok = self.hub.set_device_enabled(device_id, enabled, owner_id)
                if ok:
                    audit("device_enable" if enabled else "device_disable",
                          target=device_id, target_owner_id=device_owner)
                return (json_resp(200, {"ok": True}) if ok
                        else json_resp(404, {"error": "device not found"}))
            if op == "key":
                key = self.hub.reset_device_key(device_id, owner_id)
                audit("device_key_reset", target=device_id, target_owner_id=device_owner,
                      result="ok" if key else "fail")
                return (json_resp(200, {"key": key}) if key
                        else json_resp(404, {"error": "device not found"}))
            if op == "rename":
                name = str(body.get("display_name", "")).strip()
                if (not name or len(name) > 128
                        or any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in name)):
                    return json_resp(400, {"error": "显示名不能为空或过长"})
                ok, old_name, reason = self.hub.rename_device(device_id, name, owner_id)
                if reason == "duplicate":
                    audit("device_rename", target=device_id, target_owner_id=device_owner,
                          detail=("from=%s to=%s reason=duplicate" % (old_name, name))[:1000],
                          result="reject")
                    return json_resp(409, {"error": "该显示名已被使用"})
                if not ok or reason == "not_found":
                    audit("device_rename", target=device_id, target_owner_id=device_owner,
                          detail=("from=%s to=%s" % (old_name, name))[:1000],
                          result="fail")
                    return json_resp(404, {"error": "device not found"})
                audit("device_rename", target=device_id, target_owner_id=device_owner,
                      detail=("from=%s to=%s" % (old_name, name))[:1000],
                      result="ok")
                return json_resp(200, {"ok": True, "display_name": name})
        if path.startswith("/api/admin/devices/") and method == "DELETE":
            device_id = path.split("/")[4]
            device_owner = self.hub.device_owner_id(device_id)
            ok = self.hub.delete_device(device_id, owner_id)
            audit("device_delete", target=device_id, target_owner_id=device_owner,
                  result="ok" if ok else "fail")
            return (json_resp(200, {"ok": True}) if ok
                    else json_resp(404, {"error": "device not found"}))
        if path == "/api/plans" and method == "POST":
            status, result = self.plans.preview(
                owner_id, body, allowed_device_ids=self._scope_device_ids(scope))
            # 临时 Token 的 404（越权与"不存在"同形）不落业务审计；session/主 token 行为不变
            if not (scope is not None and status == 404):
                audit("plan_preview", target=result.get("plan_id", "-"), target_owner_id=owner_id,
                      result="ok" if status == 200 else "fail", detail=result.get("digest", ""))
            return json_resp(status, result)
        if path.startswith("/api/plans/") and method in ("GET", "POST"):
            plan_id = path[len("/api/plans/"):]
            status, result = self.plans.access(
                owner_id, plan_id, body if method == "POST" else None,
                allowed_device_ids=self._scope_device_ids(scope), temp_token_id=temp_token_id)
            # 临时 Token 的 404（越权与"不存在"同形）不落业务审计；session/主 token 行为不变
            if method == "POST" and not (scope is not None and status == 404):
                audit("plan_decision", target=plan_id[:64], target_owner_id=owner_id,
                      result="ok" if status == 200 else "fail", detail=result.get("state", "rejected"))
            return json_resp(status, result)
        if method == "POST" and path == "/api/windesk":
            if via not in ("token", "temp_token"):
                return json_resp(403, {"error": "control token required"})
            device_id = body.get("device_id")
            # 临时 token：越权/停用设备按不存在处理，先于参数校验（不泄露设备存在性）
            if scope is not None and (not isinstance(device_id, str)
                                      or not self._check_device_access(user, scope, device_id)):
                return json_resp(404, {"error": "device not found"})
            arguments = body.get("arguments")
            if not isinstance(device_id, str) or len(device_id) > 128 or not valid_windesk(arguments):
                return json_resp(400, {"error": "invalid WinDesk request"})
            grant, denied = (None, None) if scope else self._assist_access(
                owner_id, device_id, "windesk", audit)
            if denied:
                return denied
            run_as = grant["owner_id"] if grant else owner_id
            status, result = await self.hub.windesk(device_id, arguments, run_as)
            if arguments["op"] != "chunk" or not result.get("ok"):
                audit("windesk", target=device_id, target_owner_id=run_as,
                      detail=("grant#%d " % grant["id"] if grant else "") + "op=" + arguments["op"], result="ok" if result.get("ok") else "fail")
            return json_resp(status, result)
        if method == "POST" and path == "/api/transfer":
            device_id = str(body.get("device_id", ""))[:128]
            # 临时 token：越权/停用设备按不存在处理，先于参数校验（不泄露设备存在性）
            if scope is not None and not self._check_device_access(user, scope, device_id):
                return json_resp(404, {"error": "device not found"})
            arguments = body.get("arguments")
            if not isinstance(arguments, dict) or arguments.get("op") not in (
                    "stat", "read", "begin", "append", "commit", "scan", "mkdir"):
                return json_resp(400, {"error": "invalid transfer operation"})
            grant, denied = (None, None) if scope else self._assist_access(
                owner_id, device_id, "transfer", audit)
            if denied:
                return denied
            run_as = grant["owner_id"] if grant else owner_id
            status, result = await self.hub.transfer(device_id, arguments, run_as)
            first = bool(grant) and self._assist_first_use(grant, arguments["op"], arguments)
            if (first or arguments["op"] in ("stat", "begin", "commit", "scan", "mkdir")
                    or not result.get("ok")):
                audit("file_transfer", target=device_id, target_owner_id=run_as,
                      detail=self._assist_detail(grant, arguments["op"], arguments) if grant
                      else "op=" + arguments["op"], result="ok" if result.get("ok") else "fail")
            return json_resp(status, result)
        if method == "POST" and path == "/api/tasks":
            device_id = str(body.get("device_id", ""))[:128]
            device_owner = self.hub.device_owner_id(device_id)
            tool = str(body.get("tool", ""))
            arguments = body.get("arguments") or {}
            # 临时 token 越权设备按不存在处理，且不写 task_rejected 审计
            if scope is not None and not self._check_device_access(user, scope, device_id):
                return json_resp(404, {"error": "设备不存在：%s" % device_id})
            if tool not in self.TOOLS or not isinstance(arguments, dict):
                audit("task_rejected", target=device_id, target_owner_id=device_owner,
                      detail="tool=%s" % tool, result="reject")
                return json_resp(400, {"error": "tool not in whitelist"})
            timeout = arguments.get("timeout")
            if timeout is not None and (type(timeout) not in (float, int) or not 0 < timeout <= 86400):
                return json_resp(400, {"error": "timeout must be in (0, 86400] seconds"})
            grant, denied = (None, None) if scope else self._assist_access(
                owner_id, device_id, "exec", audit)
            if denied:
                return denied
            status, result = await self.hub.dispatch_task(
                device_id, tool, arguments, grant["owner_id"] if grant else owner_id,
                allowed_device_ids=sorted(scope.allowed_device_ids) if scope else None,
                grant_id=grant["id"] if grant else 0)
            audit("task_dispatch", target=device_id, target_owner_id=device_owner,
                  detail=self._assist_detail(grant, tool, arguments) if grant else "tool=%s" % tool,
                  result="ok" if status == 200 else ("offline" if status == 409 else "fail"))
            return json_resp(status, result)
        if method == "GET" and path.startswith("/api/tasks/"):
            task_id = quote(path.split("/")[3], safe="")
            if not US.owns_task(self.db_path, owner_id, task_id):
                borrowed = assist.task_access(self.db_path, owner_id, task_id) if scope is None else ""
                if borrowed == "ended":
                    return json_resp(403, {"error": "对方的授权已结束，不能再查看任务结果"})
                if not borrowed:
                    return json_resp(404, {"error": "task not found"})
            # 临时 token 只能查被授权设备上的任务，越权按不存在处理
            if scope is not None:
                did = US.task_device_id(self.db_path, task_id)
                if not did or not scope.allows(did):
                    return json_resp(404, {"error": "task not found"})
            task = self.hub.get_task(task_id)
            return (json_resp(200, task) if task else json_resp(404, {"error": "task not found"}))
        # ===== 用户管理（仅 admin） =====
        is_user_api = (path == "/api/admin/users" or path.startswith("/api/admin/users/"))
        if is_user_api and not self._require_admin(user):
            audit("user_denied", target=path, result="fail")
            return json_resp(403, {"error": "仅管理员可管理用户"})
        if is_user_api and method not in ("GET", "HEAD") and via != "session":
            audit("user_denied", target=path, result="fail")
            return json_resp(403, {"error": "请用管理台登录后管理用户"})
        if method == "GET" and path == "/api/admin/users":
            rows = US.list_users(self.db_path)
            for r in rows:
                # 凭证隔离：仅本人可见自己 token 的掩码；其他人（含超管）一律不返回。
                if r["id"] == user["id"]:
                    t = r["control_token"]
                    r["control_token"] = t[:6] + "…" + t[-4:] if len(t) > 12 else "***"
                else:
                    r["control_token"] = ""
            return json_resp(200, {"users": rows})
        if method == "GET" and path.startswith("/api/admin/users/") and path.endswith("/token"):
            # 读取完整 token：仅限本人。超管也不得查看其他人的凭证。
            seg = path.split("/")
            try:
                uid = int(seg[4])
            except (ValueError, IndexError):
                return json_resp(400, {"error": "invalid user id"})
            if uid != user["id"]:
                audit("user_token_view_denied",
                      target=str(uid), result="fail",
                      detail="非本人读取 token 被拒绝")
                return json_resp(403, {"error": "只能查看自己的控制 Token"})
            target_user = US.get_by_id(self.db_path, uid)
            if not target_user:
                return json_resp(404, {"error": "user not found"})
            audit("user_token_view",
                  target=target_user["username"])
            return json_resp(200, {"ok": True, "email": target_user["username"],
                                   "control_token": target_user["control_token"]})
        if method == "POST" and path == "/api/admin/users":
            # 邮箱即账号（兼容旧字段 username）
            email = str(body.get("email", body.get("username", ""))).strip().lower()
            password = str(body.get("password", ""))
            # 超管唯一：任何新建用户都只能是普通用户，忽略请求里的 role 防提权。
            role = "user"
            strength = check_password_strength(password)
            if strength:
                return json_resp(400, {"ok": False, "error": strength})
            new_user, err = US.create_user(self.db_path, email, password, role)
            if err:
                return json_resp(400, {"ok": False, "error": err})
            audit("user_create",
                  target=email, detail="role=%s" % role)
            return json_resp(200, {"ok": True, "user": {
                "id": new_user["id"], "email": email,
                "role": new_user["role"], "control_token": new_user["control_token"],
            }, "hint": "control_token 仅显示这一次，请交给该用户保存"})
        if path.startswith("/api/admin/users/") and method == "POST":
            seg = path.split("/")
            if len(seg) < 5:
                return json_resp(404, {"error": "not found"})
            try:
                uid = int(seg[4])
            except ValueError:
                return json_resp(400, {"error": "invalid user id"})
            op = seg[-1]
            target_user = US.get_by_id(self.db_path, uid)
            if not target_user:
                return json_resp(404, {"error": "user not found"})
            if op == "password":
                if uid == owner_id:
                    return json_resp(403, {"error": "请通过 /api/change-password 验证当前密码后修改"})
                new_pwd = str(body.get("new_password", ""))
                strength = check_password_strength(new_pwd)
                if strength:
                    return json_resp(400, {"ok": False, "error": strength})
                US.set_password(self.db_path, uid, new_pwd)
                self.sessions.destroy_by_user(uid)
                audit("user_password_set",
                      target=target_user["username"])
                return json_resp(200, {"ok": True})
            if op == "token":
                # 重置 token：仅限本人。超管也不得重置其他人的凭证。
                if uid != user["id"]:
                    audit("user_token_reset_denied",
                          target=str(uid), result="fail",
                          detail="非本人重置 token 被拒绝")
                    return json_resp(403, {"error": "只能重置自己的控制 Token"})
                token = US.reset_token(self.db_path, uid)
                audit("user_token_reset",
                      target=target_user["username"])
                return json_resp(200, {"ok": True, "control_token": token,
                                       "hint": "仅显示这一次"})
            if op == "enabled":
                enabled = bool(body.get("enabled"))
                # 禁止禁用唯一的超管（否则系统无人可管理）
                if not enabled and target_user["role"] == "admin":
                    admins = [u for u in US.list_users(self.db_path)
                              if u["role"] == "admin" and u["enabled"]]
                    if len(admins) <= 1:
                        return json_resp(400, {"ok": False,
                                               "error": "不能禁用唯一的管理员账号"})
                US.set_enabled(self.db_path, uid, enabled)
                if not enabled:
                    self.sessions.destroy_by_user(uid)
                audit("user_enable" if enabled else "user_disable", target=target_user["username"])
                return json_resp(200, {"ok": True})
        if path.startswith("/api/admin/users/") and method == "DELETE":
            try:
                uid = int(path.split("/")[4])
            except (ValueError, IndexError):
                return json_resp(400, {"error": "invalid user id"})
            ok, err = US.delete_user(self.db_path, uid)
            if ok:
                self.sessions.destroy_by_user(uid)
            audit("user_delete",
                  target=str(uid), result="ok" if ok else "fail", detail=err)
            return (json_resp(200, {"ok": True}) if ok
                    else json_resp(400, {"ok": False, "error": err}))

        if method == "GET" and path == "/api/logs":
            try:
                page = int(query.get("page", ["1"])[0])
            except ValueError:
                page = 1
            result_filter = query.get("result", [""])[0]
            # 页面下拉传 success/fail；审计库存 ok/fail/blocked/reject/offline
            if result_filter == "success":
                result_filter = "ok"
            try:
                rows = self.hub.audit.query(
                    month=query.get("month", [""])[0],
                    day=query.get("day", [""])[0],
                    actor=query.get("actor", [""])[0],
                    action=query.get("action", [""])[0],
                    result=result_filter,
                    page=page,
                    scope=self._log_scope(user, scope),
                )
            except ValueError as exc:
                return json_resp(400, {"error": str(exc)})
            return json_resp(200, rows)
        if method == "GET" and path == "/api/log-actions":
            # 动作下拉候选：只汇总当前用户可见日志中的 action（供前端 datalist 用）
            actions = self.hub.audit.distinct_actions(self._log_scope(user, scope))
            return json_resp(200, {"actions": actions})
        return json_resp(404, {"error": "not found"})

    async def _login(self, body: dict, ip: str, cookies: dict) -> Response:
        # 邮箱即账号（兼容旧字段 username 作为回退）
        email = str(body.get("email", body.get("username", "")))[:254].strip().lower()
        password = str(body.get("password", ""))
        captcha_text = str(body.get("captcha", ""))
        # 验证码先行：一次性消费，防止绕过锁定无限试口令
        if not self.captcha.verify(cookies.get("captcha_id", ""), captcha_text):
            return json_resp(400, {"ok": False, "error": "验证码错误或已过期"})
        allowed, hint = self.guard.check(ip, email)
        if not allowed:
            self.hub.audit.log("login_blocked", actor=email, ip=ip, detail=hint, result="blocked")
            return json_resp(429, {
                "ok": False, "error": hint, "locked": True,
                "locked_until": self.guard.remaining_lock(ip, email),  # 剩余秒数，前端倒计时
            })
        ok, user = US.verify_login(self.db_path, email, password)
        if not ok:
            _cnt, left, msg = self.guard.record_fail(ip, email)
            self.hub.audit.log("login_fail", actor=email, ip=ip, detail=msg, result="fail")
            return json_resp(401, {
                "ok": False, "error": msg, "attempts_left": left,
                "locked_until": self.guard.remaining_lock(ip, email) or None,
            })
        self.guard.record_success(ip, email)
        sid, _ = self.sessions.create(user["username"], ip, user["id"])
        self.hub.audit.log("login_success", actor=email, actor_id=user["id"], ip=ip)
        return json_resp(200, {"ok": True, "email": email, "username": user["username"],
                               "role": user["role"]}, {
            "Set-Cookie": cookie_header("session", sid, self.secure_cookie),
        })

    # ---------- 找回密码 ----------
    _FORGOT_UNIFIED = {
        "ok": True,
        "message": "如果该邮箱已注册，验证码邮件已发出，请查收（5 分钟内有效）。",
    }

    async def _forgot_send_code(self, body: dict, ip: str, cookies: dict) -> Response:
        """发重置验证码。图形验证码先行；邮箱存在与否对外统一响应，防枚举。"""
        captcha_text = str(body.get("captcha", ""))
        if not self.captcha.verify(cookies.get("captcha_id", ""), captcha_text):
            return json_resp(400, {"ok": False, "error": "图形验证码不正确，请重新输入"})

        email = str(body.get("email", ""))[:254].strip().lower()
        if not US.valid_email(email):
            return json_resp(400, {"ok": False, "error": "请输入有效的邮箱地址"})

        allowed, _hint = self.reset_guard.check(ip, email)
        if not allowed:
            self.hub.audit.log("password_reset_rate_limited", actor=email or "-",
                               ip=ip, detail="ip/email window exceeded", result="blocked")
            return json_resp(200, dict(self._FORGOT_UNIFIED))

        code, err = US.issue_reset_code(self.db_path, email)
        if err and "频繁" in err:
            return json_resp(429, {"ok": False, "error": err})

        if not mailer.email_configured():
            self.hub.audit.log("password_reset_mail_unconfigured", actor=email or "-",
                               ip=ip, result="fail")
            return json_resp(503, {"ok": False,
                                   "error": "服务端邮件未配置，请联系管理员"})

        if code:
            sent = await asyncio.get_running_loop().run_in_executor(
                None, mailer.send_email, email,
                "team-workers 重置登录密码验证码",
                "您好，\n\n您正在重置 team-workers 账号的登录密码，验证码为：%s\n\n"
                "验证码 5 分钟内有效，请尽快填写。若非本人操作请忽略此邮件，您的密码不会被修改。\n\n"
                "如您怀疑控制 token 泄露，可在登录后于管理台轮换。\n\n—— team-workers" % code,
                mailer.verification_code_html(
                    code, "您好，您正在重置 team-workers 账号的登录密码，请使用下方验证码完成验证。",
                    "若非本人操作请忽略此邮件，您的密码不会被修改。如怀疑控制 token 泄露，可在登录后于管理台轮换。",
                ),
            )
            self.hub.audit.log("password_reset_code_sent", actor=email, ip=ip,
                               detail="delivered" if sent else "mail_fail",
                               result="ok" if sent else "fail")
            if not sent:
                return json_resp(502, {"ok": False, "error": "验证码邮件发送失败，请稍后重试"})
        else:
            # 未注册/禁用：执行等价 CPU 工作压平时序差，不发信、不暴露状态
            PasswordHasher.make(email)
            self.hub.audit.log("password_reset_code_sent", actor=email or "-", ip=ip,
                               detail="noop_unknown_or_disabled", result="ok")

        self.reset_guard.record(ip, email)
        return json_resp(200, dict(self._FORGOT_UNIFIED))

    async def _forgot_reset(self, body: dict, ip: str) -> Response:
        """校验重置验证码并改密；成功后销毁该用户全部会话（不碰 control_token）。"""
        email = str(body.get("email", ""))[:254].strip().lower()
        code = str(body.get("code", "")).strip()
        new_pwd = str(body.get("new_password", ""))

        strength = check_password_strength(new_pwd)
        if strength:
            return json_resp(400, {"ok": False, "error": strength})
        if not US.valid_email(email) or not code:
            return json_resp(400, {"ok": False, "error": "参数不正确"})

        ok, err, username = US.reset_password_with_code(self.db_path, email, code, new_pwd)
        if not ok:
            self.hub.audit.log("password_reset_fail", actor=email or "-", ip=ip,
                               detail=err, result="fail")
            status = 429 if ("频繁" in err or "过多" in err) else 400
            return json_resp(status, {"ok": False, "error": err})

        user = US.get_by_username(self.db_path, username)
        n = self.sessions.destroy_by_user(user["id"]) if user else 0
        self.hub.audit.log("password_reset_ok", actor=email, actor_id=user["id"] if user else 0, ip=ip,
                           detail="sessions_destroyed=%d" % n, result="ok")
        return json_resp(200, {
            "ok": True,
            "message": "密码已重置，请用新密码重新登录",
            "hint": "如怀疑控制 token 泄露，请在管理台轮换",
        })


# --------------------------------------------------------------------------
# 启动
# --------------------------------------------------------------------------
async def serve(args) -> None:
    ensure_admin(args.db, args.admin_user, args.admin_pass)
    US.init_schema(args.db)
    US.migrate_legacy_admin(args.db, args.control_token)
    # 邮箱即账号：把唯一的超管账号迁成指定邮箱（幂等，按角色找，不依赖旧用户名）
    admin_email = getattr(args, "admin_email", "") or ""
    if admin_email:
        migrated = US.migrate_admin_to_email(args.db, admin_email)
        if migrated:
            print("ADMIN_USER_MIGRATED -> " + admin_email, flush=True)
    admins = US.list_users(args.db)
    print("USERS=%d (admins: %s)" % (
        len(admins), ",".join(u["username"] for u in admins if u["role"] == "admin")), flush=True)

    hub = Hub(args.db, args.control_token)
    api = HttpApi(hub, args.db, args.control_token, secure_cookie=args.cookie_secure,
                  trusted_proxies=getattr(args, "trusted_proxy", None) or DEFAULT_TRUSTED_PROXIES)

    async with ws_serve(hub.device_handler, args.host, args.ws_port):
        http_server = await asyncio.start_server(api.handle, args.host, args.http_port)
        scheme = "wss" if args.cookie_secure else "ws"
        print("WS   %s://%s:%d" % (scheme, args.host, args.ws_port), flush=True)
        print("WEB  http://%s:%d/login.html" % (args.host, args.http_port), flush=True)
        print("管理员口令和控制令牌请通过安全渠道交付。", flush=True)
        async with http_server:
            hub.workflows.start()
            hub.file_jobs.start()
            try:
                await asyncio.Future()
            finally:
                await hub.file_jobs.close()
                await hub.workflows.close()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--ws-port", type=int, default=8765)
    ap.add_argument("--http-port", type=int, default=8766)
    ap.add_argument("--db", default="./hub.db")
    ap.add_argument("--admin-user", default="admin", help="旧管理员用户名（迁移用，默认 admin）")
    ap.add_argument("--admin-email", default=os.environ.get("ADMIN_EMAIL", ""),
                    help="超管登录邮箱；启动时把 --admin-user 账号迁成此邮箱（幂等）")
    ap.add_argument("--admin-pass", default=os.environ.get("ADMIN_PASSWORD"))
    ap.add_argument("--control-token", default=os.environ.get("CONTROL_TOKEN") or secrets.token_urlsafe(24))
    ap.add_argument("--trusted-proxy", action="append", type=ipaddress.ip_address,
                    metavar="IP", help="可信反向代理的直连 IP（可重复，覆盖默认的 127.0.0.1 和 ::1），须由该代理覆盖 X-Real-IP")
    ap.add_argument("--cookie-secure", action="store_true", help="HTTPS 反代后开启 Secure Cookie")
    ap.add_argument("--reset-admin-pass", metavar="NEWPASS", help="重置管理员口令后退出")
    args = ap.parse_args()

    if args.reset_admin_pass:
        Path(args.db).parent.mkdir(parents=True, exist_ok=True)
        # 同步更新 users 表里的管理员口令（多用户模型），并兼容旧 settings
        init_ok = False
        US.init_schema(args.db)
        with closing(sqlite3.connect(args.db)) as c, c:
            rows = c.execute("SELECT id FROM users WHERE role='admin'").fetchall()
        for (uid,) in rows:
            US.set_password(args.db, uid, args.reset_admin_pass)
            init_ok = True
        if not init_ok:
            reset_admin_password(args.db, args.reset_admin_pass)
        print("admin password reset OK (users=%d)" % len(rows), flush=True)
        return
    try:
        asyncio.run(serve(args))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
