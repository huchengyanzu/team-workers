"""跨账号临时协助：设备始终归对方账号，对方按设备、权限和时长授权给请求者。

流程：请求者生成一次性链接 → 设备主人登录自己的账号打开并同意 → 请求者用自己的
控制 Token 操作被授权的设备 → 到期、任一方结束或账号停用后立即失去访问权。

链接密钥只存 SHA-256 摘要。每次请求都现查授权，不缓存，因此收回即时生效。
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone

# 查看总是包含；工作流、计划和设备间传输会在授权结束后继续调度，不对外开放
PERMISSIONS = ("basic", "exec", "transfer", "windesk")
REQUEST_TTL_SECONDS = 24 * 3600
MAX_GRANT_SECONDS = 24 * 3600
MAX_PENDING = 20
CODE = re.compile(r"[A-Za-z0-9_-]{43}")
BAD_CODE = "链接无效、已使用或已过期，请让对方重新生成"
OWN_CODE = "这是你自己发起的请求，请把链接发给设备的主人"


def _iso(seconds: int = 0) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat(timespec="seconds")


def _hash(code) -> str:
    if not isinstance(code, str) or not CODE.fullmatch(code):
        return ""
    return hashlib.sha256(code.encode()).hexdigest()


def create_tables(c: sqlite3.Connection) -> None:
    c.executescript("""
        CREATE TABLE IF NOT EXISTS assist_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            code_hash TEXT NOT NULL UNIQUE,
            requester_id INTEGER NOT NULL,
            note TEXT NOT NULL DEFAULT '',
            permissions TEXT NOT NULL,
            state TEXT NOT NULL DEFAULT 'pending',
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_assist_requester ON assist_requests(requester_id, state);
        CREATE TABLE IF NOT EXISTS device_grants (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner_id INTEGER NOT NULL,
            grantee_id INTEGER NOT NULL,
            device_ids TEXT NOT NULL,
            permissions TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            ended_at TEXT,
            ended_by INTEGER
        );
        CREATE INDEX IF NOT EXISTS idx_grants_grantee ON device_grants(grantee_id, ended_at, expires_at);
        CREATE INDEX IF NOT EXISTS idx_grants_owner ON device_grants(owner_id, ended_at, expires_at);
    """)


def _connect(db_path: str):
    c = sqlite3.connect(db_path)
    c.row_factory = sqlite3.Row
    return closing(c)


def clean_permissions(value) -> list[str] | None:
    """固定顺序，总是含 basic；类型错误或含未知项返回 None。"""
    if not isinstance(value, list) or any(type(p) is not str or p not in PERMISSIONS for p in value):
        return None
    return [p for p in PERMISSIONS if p == "basic" or p in value]


# ---------- 请求 ----------
def create_request(db_path: str, requester_id: int, note: str,
                   permissions: list[str]) -> tuple[int, str, str] | None:
    """返回 (编号, 链接密钥, 到期时间)；待处理请求过多时返回 None。"""
    code = secrets.token_urlsafe(32)
    now, expires = _iso(), _iso(REQUEST_TTL_SECONDS)
    with _connect(db_path) as c, c:
        c.execute("BEGIN IMMEDIATE")
        pending = c.execute(
            "SELECT COUNT(*) FROM assist_requests WHERE requester_id=? AND state='pending' AND expires_at>?",
            (requester_id, now)).fetchone()[0]
        if pending >= MAX_PENDING:
            return None
        cur = c.execute(
            "INSERT INTO assist_requests(code_hash,requester_id,note,permissions,created_at,expires_at) "
            "VALUES(?,?,?,?,?,?)",
            (_hash(code), requester_id, note, json.dumps(permissions), now, expires))
        return cur.lastrowid, code, expires


def _pending(c: sqlite3.Connection, code, viewer_id: int):
    row = c.execute(
        "SELECT r.*,u.username AS requester FROM assist_requests r JOIN users u ON u.id=r.requester_id "
        "WHERE r.code_hash=? AND r.state='pending' AND r.expires_at>? AND u.enabled=1",
        (_hash(code), _iso())).fetchone()
    if row is None:
        return None, BAD_CODE
    if row["requester_id"] == viewer_id:
        return None, OWN_CODE
    return row, ""


def lookup(db_path: str, code, viewer_id: int) -> tuple[dict | None, str]:
    with _connect(db_path) as c:
        row, err = _pending(c, code, viewer_id)
    if row is None:
        return None, err
    return {"requester": row["requester"], "note": row["note"],
            "permissions": json.loads(row["permissions"]),
            "created_at": row["created_at"], "expires_at": row["expires_at"]}, ""


def accept(db_path: str, code, owner_id: int, device_ids: list[str],
           permissions: list[str], seconds: int) -> tuple[dict | None, str]:
    """同一事务内核对链接与设备归属、作废链接并写入授权；链接只能成功使用一次。"""
    with _connect(db_path) as c, c:
        c.execute("BEGIN IMMEDIATE")
        row, err = _pending(c, code, owner_id)
        if row is None:
            return None, err
        owned = c.execute(
            "SELECT COUNT(*) FROM devices WHERE owner_id=? AND enabled=1 AND device_id IN (%s)"
            % ",".join("?" for _ in device_ids), (owner_id, *device_ids)).fetchone()[0]
        if owned != len(device_ids):
            return None, "设备不存在或已停用"
        c.execute("UPDATE assist_requests SET state='accepted' WHERE id=?", (row["id"],))
        expires = _iso(seconds)
        cur = c.execute(
            "INSERT INTO device_grants(owner_id,grantee_id,device_ids,permissions,created_at,expires_at) "
            "VALUES(?,?,?,?,?,?)",
            (owner_id, row["requester_id"], json.dumps(device_ids), json.dumps(permissions),
             _iso(), expires))
        return {"id": cur.lastrowid, "grantee_id": row["requester_id"],
                "grantee": row["requester"], "expires_at": expires}, ""


def decline(db_path: str, code, owner_id: int) -> tuple[dict | None, str]:
    with _connect(db_path) as c, c:
        c.execute("BEGIN IMMEDIATE")
        row, err = _pending(c, code, owner_id)
        if row is None:
            return None, err
        c.execute("UPDATE assist_requests SET state='declined' WHERE id=?", (row["id"],))
        return {"id": row["id"], "requester_id": row["requester_id"]}, ""


def cancel_request(db_path: str, request_id: int, requester_id: int) -> bool:
    with _connect(db_path) as c, c:
        return c.execute(
            "UPDATE assist_requests SET state='cancelled' WHERE id=? AND requester_id=? AND state='pending'",
            (request_id, requester_id)).rowcount == 1


# ---------- 授权 ----------
_ACTIVE = ("SELECT g.*,o.username AS owner FROM device_grants g "
           "JOIN users o ON o.id=g.owner_id JOIN users u ON u.id=g.grantee_id "
           "WHERE g.grantee_id=? AND g.ended_at IS NULL AND g.expires_at>? "
           "AND o.enabled=1 AND u.enabled=1 ORDER BY g.expires_at DESC")


def _active(c: sqlite3.Connection, grantee_id: int) -> list[dict]:
    """有效授权；只保留此刻仍归授权人且启用的设备。"""
    out = []
    for row in c.execute(_ACTIVE, (grantee_id, _iso())).fetchall():
        ids = json.loads(row["device_ids"])
        live = {r[0] for r in c.execute(
            "SELECT device_id FROM devices WHERE owner_id=? AND enabled=1 AND device_id IN (%s)"
            % ",".join("?" for _ in ids), (row["owner_id"], *ids))}
        if live:
            out.append(dict(row, device_ids=[d for d in ids if d in live],
                            permissions=json.loads(row["permissions"])))
    return out


def access(db_path: str, grantee_id: int, device_id: str,
           permission: str) -> tuple[dict | None, bool]:
    """返回 (含该权限的授权, 是否对该设备有任何授权)。"""
    with _connect(db_path) as c:
        grants = [g for g in _active(c, grantee_id) if device_id in g["device_ids"]]
    return next((g for g in grants if permission in g["permissions"]), None), bool(grants)


def shared_devices(db_path: str, grantee_id: int) -> dict[str, dict]:
    """device_id → 授权人、合并后的权限和最晚到期时间。"""
    out: dict[str, dict] = {}
    with _connect(db_path) as c:
        grants = _active(c, grantee_id)
    for g in grants:
        for did in g["device_ids"]:
            seen = out.setdefault(did, {"owner_id": g["owner_id"], "owner": g["owner"],
                                        "expires_at": g["expires_at"], "permissions": []})
            seen["permissions"] = [p for p in PERMISSIONS
                                   if p in seen["permissions"] or p in g["permissions"]]
    return out


def end_grant(db_path: str, grant_id: int, user_id: int) -> dict | None:
    """授权人收回或被授权人提前结束；其他人与不存在同形，已结束的不重复处理。"""
    with _connect(db_path) as c, c:
        row = c.execute(
            "SELECT owner_id,grantee_id FROM device_grants WHERE id=? AND ? IN (owner_id,grantee_id) "
            "AND ended_at IS NULL AND expires_at>?", (grant_id, user_id, _iso())).fetchone()
        if row is None:
            return None
        c.execute("UPDATE device_grants SET ended_at=?,ended_by=? WHERE id=?",
                  (_iso(), user_id, grant_id))
        return {"other_id": row["grantee_id"] if user_id == row["owner_id"] else row["owner_id"]}


def task_access(db_path: str, grantee_id: int, task_id: str) -> str:
    """借用设备上的任务：'' 不是本人经授权下发的，'ended' 授权已结束，'ok' 可查看。"""
    with _connect(db_path) as c:
        row = c.execute(
            "SELECT t.device_id FROM tasks t JOIN device_grants g ON g.id=t.grant_id "
            "WHERE t.task_id=? AND g.grantee_id=?", (task_id, grantee_id)).fetchone()
    if row is None:
        return ""
    return "ok" if access(db_path, grantee_id, row["device_id"], "exec")[0] else "ended"


def overview(db_path: str, user_id: int) -> dict:
    """我的待处理请求、别人授权给我的、我授权给别人的（含最近结束的 20 条）。"""
    now = _iso()
    with _connect(db_path) as c:
        requests = [dict(r, permissions=json.loads(r["permissions"])) for r in c.execute(
            "SELECT id,note,permissions,created_at,expires_at FROM assist_requests "
            "WHERE requester_id=? AND state='pending' AND expires_at>? ORDER BY id DESC",
            (user_id, now))]
        sides = {}
        for side, mine, other in (("received", "grantee_id", "owner_id"),
                                  ("given", "owner_id", "grantee_id")):
            items = []
            for r in c.execute(
                    f"SELECT g.*,u.username AS other,u.enabled AS other_enabled FROM device_grants g "
                    f"JOIN users u ON u.id=g.{other} WHERE g.{mine}=? "
                    "ORDER BY (g.ended_at IS NULL AND g.expires_at>?) DESC, g.id DESC LIMIT 100",
                    (user_id, now)):
                active = r["ended_at"] is None and r["expires_at"] > now
                if not active and sum(not i["active"] for i in items) >= 20:
                    break
                names = dict(c.execute(
                    "SELECT device_id,display_name FROM devices WHERE owner_id=? AND device_id IN (%s)"
                    % ",".join("?" for _ in json.loads(r["device_ids"])),
                    (r["owner_id"], *json.loads(r["device_ids"]))).fetchall())
                items.append({
                    "id": r["id"], "with": r["other"], "active": active,
                    "devices": [{"device_id": d, "display_name": names.get(d, "已删除的设备")}
                                for d in json.loads(r["device_ids"])],
                    "permissions": json.loads(r["permissions"]), "created_at": r["created_at"],
                    "expires_at": r["expires_at"], "ended_at": r["ended_at"],
                    "ended_by_me": r["ended_by"] == user_id if r["ended_at"] else None,
                })
            sides[side] = items
    return {"requests": requests, **sides, "server_time": now}


# ---------- 账号联动（在 user_store 的事务内调用） ----------
def end_for_user(c: sqlite3.Connection, user_id: int) -> None:
    """停用账号：其作为任一方的授权和待处理请求全部结束，重新启用后不恢复。"""
    c.execute("UPDATE device_grants SET ended_at=? WHERE ? IN (owner_id,grantee_id) AND ended_at IS NULL",
              (_iso(), user_id))
    c.execute("UPDATE assist_requests SET state='cancelled' WHERE requester_id=? AND state='pending'",
              (user_id,))


def delete_for_user(c: sqlite3.Connection, user_id: int) -> None:
    c.execute("DELETE FROM device_grants WHERE ? IN (owner_id,grantee_id)", (user_id,))
    c.execute("DELETE FROM assist_requests WHERE requester_id=?", (user_id,))
