#!/usr/bin/env python3
"""多用户存储：users 表 + 设备/任务归属 + 从旧 settings 单管理员迁移。

设计：
  - 用户存 users 表（不再是 settings 里的固定 key），可增删多个用户
  - 每个用户一个独立 control_token（skill 用它）；老全局 token 归迁移出的管理员
  - devices / tasks 带 owner_id；列设备、下发任务、查任务都按 owner_id 过滤
  - role: admin | user；admin 可管理用户，普通用户只能操作自己的设备
  - 所有 SQL 参数化；口令 PBKDF2 加盐（复用 security.PasswordHasher）

迁移（幂等）：
  - 若 users 表为空但 settings 里有旧 admin_user/salt/hash，则建管理员账号，
    control_token = 传入的 legacy_token（保证现有 skill 的 REMOTE_TOKEN 不失效）；
    现有 devices/tasks 的 owner_id 全部指向该管理员。
  - 已迁移过则什么都不做，绝不覆盖现有口令/token。
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import secrets
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import assist
from security import PasswordHasher, now_iso


@contextlib.contextmanager
def _connect(db_path: str):
    """确保连接用后关闭（长驻服务里避免连接累积）。"""
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(db_path)
    try:
        with c:
            yield c
    finally:
        c.close()


def init_schema(db_path: str) -> None:
    """建 users/email_codes/temp_tokens 表，为旧表补列（幂等）。"""
    with _connect(db_path) as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                salt TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user',
                control_token TEXT NOT NULL UNIQUE,
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS email_codes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL,
                code_hash TEXT NOT NULL,
                purpose TEXT NOT NULL DEFAULT 'register',
                expires_at TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                used INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_email_codes_email ON email_codes(email, purpose, used);
            CREATE TABLE IF NOT EXISTS temp_tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                token_hash TEXT NOT NULL UNIQUE,
                token_prefix TEXT NOT NULL,
                user_id INTEGER NOT NULL,
                allowed_device_ids TEXT NOT NULL,
                duration_seconds INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                revoked_at TEXT,
                last_used_at TEXT,
                ip_created TEXT NOT NULL DEFAULT '',
                permissions TEXT NOT NULL DEFAULT '[]'
            );
            CREATE INDEX IF NOT EXISTS idx_temp_tokens_user ON temp_tokens(user_id, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_temp_tokens_expires ON temp_tokens(expires_at);
            CREATE INDEX IF NOT EXISTS idx_temp_tokens_user_active ON temp_tokens(user_id, revoked_at, expires_at);
            """
        )
        assist.create_tables(c)
        # 旧库补 temp_tokens.permissions 列（SQLite 无 ADD COLUMN IF NOT EXISTS）。
        # 补列后旧行取默认值 '[]'（无权限，fail-closed）；重复调用幂等。
        tcols = {r[1] for r in c.execute("PRAGMA table_info(temp_tokens)").fetchall()}
        if "permissions" not in tcols:
            c.execute("ALTER TABLE temp_tokens ADD COLUMN permissions TEXT NOT NULL DEFAULT '[]'")
        # 旧库补 email 列（唯一索引不能在含 NULL 的旧行上直接建，用普通索引去重由应用层保证）
        ucols = {r[1] for r in c.execute("PRAGMA table_info(users)").fetchall()}
        if "email" not in ucols:
            c.execute("ALTER TABLE users ADD COLUMN email TEXT NOT NULL DEFAULT ''")
        # email 唯一索引：仅对非空邮箱生效，避免旧用户空串冲突
        c.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email ON users(email) WHERE email<>''")
        # SQLite 没有 ADD COLUMN IF NOT EXISTS：表不存在则跳过（由 Hub._init_db 建表），
        # 表存在但没有 owner_id 列才 ALTER。这样 init_schema 独立调用也不报错。
        for table in ("devices", "tasks"):
            exists = c.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
            ).fetchone()
            if not exists:
                continue
            cols = {r[1] for r in c.execute("PRAGMA table_info(%s)" % table).fetchall()}
            if "owner_id" not in cols:
                c.execute("ALTER TABLE %s ADD COLUMN owner_id INTEGER NOT NULL DEFAULT 0" % table)


def migrate_legacy_admin(db_path: str, legacy_token: str) -> None:
    """把旧 settings 单管理员迁成 users 表首用户；已有用户则跳过（幂等）。"""
    init_schema(db_path)
    with _connect(db_path) as c:
        if c.execute("SELECT COUNT(*) FROM users").fetchone()[0] > 0:
            return
        row = c.execute(
            "SELECT value FROM settings WHERE key='admin_user'"
        ).fetchone()
        if not row:
            return
        username = row[0]
        vals = dict(c.execute(
            "SELECT key,value FROM settings WHERE key IN ('admin_salt','admin_hash')"
        ).fetchall())
        salt = vals.get("admin_salt", "")
        digest = vals.get("admin_hash", "")
        if not salt or not digest:
            return
        token = legacy_token or secrets.token_urlsafe(32)
        cur = c.execute(
            "INSERT INTO users(username,salt,password_hash,role,control_token,enabled,created_at) "
            "VALUES(?,?,?,'admin',?,1,?)",
            (username[:128], salt, digest, token, now_iso()),
        )
        admin_id = cur.lastrowid
        # 现有设备/任务归到管理员（owner_id 仍为 0 的）；表可能尚未由 Hub 建立
        for table in ("devices", "tasks"):
            exists = c.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
            ).fetchone()
            if exists:
                c.execute("UPDATE %s SET owner_id=? WHERE owner_id=0" % table, (admin_id,))


def migrate_admin_to_email(db_path: str, new_email: str) -> bool:
    """把当前唯一的 admin 账号迁成邮箱身份（幂等）。超管唯一，按角色找而非按用户名。"""
    new_email = valid_email(new_email)
    if not new_email:
        return False
    init_schema(db_path)
    with _connect(db_path) as c:
        rows = c.execute("SELECT id,username FROM users WHERE role='admin'").fetchall()
        if not rows:
            return False
        uid, current = rows[0][0], rows[0][1]
        # 已经是目标邮箱则无需迁移
        if current.lower() == new_email:
            return False
        clash = c.execute("SELECT id FROM users WHERE (username=? OR email=?) AND id<>?",
                          (new_email, new_email, uid)).fetchone()
        if clash:
            return False
        c.execute("UPDATE users SET username=?, email=? WHERE id=?", (new_email, new_email, uid))
        try:
            c.execute("UPDATE sessions SET username=? WHERE username=?", (new_email, current))
        except sqlite3.OperationalError:
            pass
    return True


def migrate_username_to_email(db_path: str, old_username: str, new_email: str) -> bool:
    """把指定账号的 username 改成邮箱（并补 email 列）。幂等。

    返回 True 表示本次确实改了。用于把旧的用户名账号切换成邮箱身份。
    若新邮箱已被别的账号占用则拒绝迁移（返回 False），避免唯一约束冲突。
    """
    new_email = valid_email(new_email)
    if not new_email:
        return False
    init_schema(db_path)
    with _connect(db_path) as c:
        row = c.execute("SELECT id,email FROM users WHERE username=?", (old_username,)).fetchone()
        if not row:
            # 已经是新邮箱则视为已迁移
            row2 = c.execute("SELECT id FROM users WHERE username=? OR email=?",
                             (new_email, new_email)).fetchone()
            return False
        uid = row[0]
        # 目标邮箱被其它账号占用则不迁移
        clash = c.execute("SELECT id FROM users WHERE (username=? OR email=?) AND id<>?",
                          (new_email, new_email, uid)).fetchone()
        if clash:
            return False
        c.execute("UPDATE users SET username=?, email=? WHERE id=?", (new_email, new_email, uid))
        # session 表若存了旧用户名，一并更新（避免已登录会话失效）
        try:
            c.execute("UPDATE sessions SET username=? WHERE username=?", (new_email, old_username))
        except sqlite3.OperationalError:
            pass  # session 未必是 SQLite 表（内存存储），忽略
    return True


# ---------- 查询 ----------
def get_by_username(db_path: str, username: str) -> dict | None:
    with _connect(db_path) as c:
        cur = c.execute("SELECT * FROM users WHERE username=?", (username,))
        return _row_named(cur, cur.fetchone())


def get_by_id(db_path: str, uid: int) -> dict | None:
    with _connect(db_path) as c:
        cur = c.execute("SELECT * FROM users WHERE id=?", (uid,))
        return _row_named(cur, cur.fetchone())


def get_by_token(db_path: str, token: str) -> dict | None:
    if not token:
        return None
    with _connect(db_path) as c:
        cur = c.execute("SELECT * FROM users WHERE control_token=?", (token,))
        return _row_named(cur, cur.fetchone())


def get_by_email(db_path: str, email: str) -> dict | None:
    if not email:
        return None
    with _connect(db_path) as c:
        cur = c.execute("SELECT * FROM users WHERE email=?", (email,))
        return _row_named(cur, cur.fetchone())


def list_users(db_path: str) -> list[dict]:
    with _connect(db_path) as c:
        cur = c.execute("SELECT id,username,email,role,control_token,enabled,created_at FROM users ORDER BY id")
        rows = cur.fetchall()
    return [
        {"id": r[0], "username": r[1], "email": r[2] or r[1], "role": r[3],
         "control_token": r[4], "enabled": bool(r[5]), "created_at": r[6]}
        for r in rows
    ]


def _row(r) -> dict | None:
    """把 SELECT * 结果按 cursor.description 动态转 dict（加列后不会错位）。"""
    if not r:
        return None
    # r 来自 fetchone()；列顺序由查询决定，这里用调用方传入元组无法拿到 description，
    # 因此 get_by_* 会改用 _row_named(cursor, row)。保留此函数兼容 tuple(8列) 旧调用。
    keys = ("id", "username", "salt", "password_hash", "role", "control_token",
            "enabled", "created_at", "email")
    d = {k: r[i] for i, k in enumerate(keys) if i < len(r)}
    d["enabled"] = bool(d.get("enabled"))
    return d


def _row_named(cur: sqlite3.Cursor, r) -> dict | None:
    """按 cursor.description 把一行转成 dict（列增减安全）。"""
    if not r:
        return None
    d = {col[0]: r[i] for i, col in enumerate(cur.description)}
    if "enabled" in d:
        d["enabled"] = bool(d["enabled"])
    return d


# ---------- 校验 ----------
def valid_email(value: str) -> str:
    """规范化邮箱（去空白、转小写），格式不合法返回空串。"""
    v = (value or "").strip().lower()
    if "@" not in v or v.startswith("@") or v.endswith("@") or len(v) > 254 or " " in v:
        return ""
    return v


def verify_login(db_path: str, email: str, password: str) -> tuple[bool, dict | None]:
    """邮箱登录（username 列存的就是邮箱，兼容旧数据按 email 列查）。"""
    email = valid_email(email)
    if not email:
        return False, None
    u = get_by_email(db_path, email) or get_by_username(db_path, email)
    if not u or not u["enabled"]:
        return False, None
    if not PasswordHasher.verify(password, u["salt"], u["password_hash"]):
        return False, None
    return True, u


def token_matches(user: dict, token: str) -> bool:
    """常量时间比对 control token（token 是秘密）。"""
    return bool(token) and hmac.compare_digest(token, user["control_token"])


# ---------- 临时控制 Token ----------
# 库中只存 SHA-256 摘要；明文仅在 issue_temp_token 返回一次。
# last_used_at 写入按 token_id 做进程内单调时钟节流，避免每请求争写锁。
_TEMP_TOKEN_LAST_USED: dict[int, float] = {}
_TEMP_TOKEN_TOUCH_MAX = 4096

# 临时 token 权限开关：固定元组顺序 = 规范化顺序 = UI 展示顺序。
# 库内以 JSON 字符串数组存储（如 '["basic","transfer"]'），旧行默认 '[]' = 无任何权限。
TEMP_PERMISSIONS = ("basic", "exec", "transfer", "workflow", "plans", "windesk")
TEMP_PERMISSION_LABELS = {
    "basic": "基础查看",
    "exec": "执行命令",
    "transfer": "文件传输",
    "workflow": "工作流",
    "plans": "计划审批",
    "windesk": "桌面 WinDesk",
}
PERM_EMPTY_ERR = "请至少选择 1 项权限"
PERM_FORMAT_ERR = "permissions 格式不正确"


def normalize_permissions(value) -> tuple[list[str] | None, str]:
    """签发与编辑共用唯一校验入口：任意输入 → (规范化权限 list, 错误文案)。

    - None / [] → (None, PERM_EMPTY_ERR)：至少要选 1 项。
    - 非 list、含非 str 元素、含未知枚举 → (None, PERM_FORMAT_ERR)。
    - 重复项静默去重；输出按 TEMP_PERMISSIONS 固定顺序。
    """
    if value is None:
        return None, PERM_EMPTY_ERR
    if type(value) is not list:
        return None, PERM_FORMAT_ERR
    if not value:
        return None, PERM_EMPTY_ERR
    picked: set[str] = set()
    for item in value:
        if type(item) is not str:
            return None, PERM_FORMAT_ERR
        if item not in TEMP_PERMISSIONS:
            return None, PERM_FORMAT_ERR
        picked.add(item)
    return [p for p in TEMP_PERMISSIONS if p in picked], ""


def parse_permissions(value) -> list[str]:
    """库内 TEXT/JSON 字符串/任意输入 → 规范化权限 list（容错 fail-closed，不抛异常）。

    坏 JSON、非 list、未知枚举、非 str 元素、None 一律丢弃；结果去重并固定顺序。
    """
    if value is None:
        return []
    data = value
    if isinstance(value, (str, bytes, bytearray)):
        try:
            data = json.loads(value)
        except (ValueError, TypeError):
            return []
    if isinstance(data, (set, frozenset, tuple)):
        data = list(data)
    if not isinstance(data, list):
        return []
    picked = {x for x in data if type(x) is str and x in TEMP_PERMISSIONS}
    return [p for p in TEMP_PERMISSIONS if p in picked]


def ordered_permissions(perms) -> list[str]:
    """把 frozenset/任意可迭代 → 固定顺序的规范化权限 list。"""
    if perms is None:
        return []
    if isinstance(perms, (set, frozenset, tuple)):
        perms = list(perms)
    elif isinstance(perms, (str, bytes, bytearray)):
        return parse_permissions(perms)
    elif not isinstance(perms, list):
        try:
            perms = list(perms)
        except TypeError:
            return []
    return parse_permissions(list(perms))


def issue_temp_token(db_path: str, user_id: int, allowed_device_ids,
                     duration_seconds: int, ip_created: str = "",
                     permissions=None) -> tuple[int, str, str, str]:
    """签发限定设备、按小时到期的临时 token。

    返回 (id, token 明文, token_prefix, expires_at)；明文绝不落库。
    permissions 为权限开关集合（未传/非法/空 → 落库 '[]'，fail-closed 无任何权限；
    业务侧校验由 server 用 normalize_permissions 完成，这里只做净化不报错）。
    """
    token = "tw_" + secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    token_prefix = token[:10]
    devices = sorted({str(x) for x in (allowed_device_ids or [])})
    allowed_json = json.dumps(devices, ensure_ascii=False)
    perms = normalize_permissions(permissions)[0] or []
    permissions_json = json.dumps(perms, ensure_ascii=False)
    created_at = now_iso()
    expires_at = (
        datetime.now(timezone.utc) + timedelta(seconds=int(duration_seconds))
    ).isoformat(timespec="seconds")
    with _connect(db_path) as c:
        cur = c.execute(
            "INSERT INTO temp_tokens(token_hash,token_prefix,user_id,allowed_device_ids,"
            "duration_seconds,created_at,expires_at,revoked_at,last_used_at,ip_created,permissions) "
            "VALUES(?,?,?,?,?,?,?,NULL,NULL,?,?)",
            (token_hash, token_prefix, int(user_id), allowed_json, int(duration_seconds),
             created_at, expires_at, ip_created or "", permissions_json),
        )
        tid = cur.lastrowid
    return tid, token, token_prefix, expires_at


def get_temp_token_by_hash(db_path: str, token_hash: str) -> dict | None:
    """按 SHA-256 摘要取单行；不做过期/撤销判定（由鉴权层统一处理，避免状态 oracle）。"""
    if not token_hash:
        return None
    with _connect(db_path) as c:
        cur = c.execute("SELECT * FROM temp_tokens WHERE token_hash=?", (token_hash,))
        d = _row_named(cur, cur.fetchone())
    if d is not None:
        try:
            devices = json.loads(d["allowed_device_ids"])
            d["allowed_device_ids"] = [str(x) for x in devices] if isinstance(devices, list) else []
        except (ValueError, TypeError):
            d["allowed_device_ids"] = []
        # 旧库未补列时 .get 得 None → []（无权限 fail-closed），不抛 KeyError
        d["permissions"] = parse_permissions(d.get("permissions"))
    return d


def temp_token_status(row, now: str | None = None) -> str:
    """临时 token 状态的单一事实来源：revoked | expired | active。

    row 可为 dict 或含 revoked_at / expires_at 键的映射；now 默认 now_iso()，
    与鉴权过期谓词 expires_at > now_iso() 同源（UTC ISO 秒，字典序即时间序）。
    """
    now = now or now_iso()
    revoked_at = row.get("revoked_at") if hasattr(row, "get") else None
    expires_at = row.get("expires_at") if hasattr(row, "get") else None
    if revoked_at:
        return "revoked"
    if not expires_at or expires_at <= now:
        return "expired"
    return "active"


def temp_token_usable(db_path: str, token_id: int, permission: str) -> bool:
    """后台任务下发前的复核：来源 token 仍有效，且仍开启对应权限组。

    记录不存在（账号删除时一并清理）按失效处理（fail-closed）。
    """
    with _connect(db_path) as c:
        row = c.execute(
            "SELECT revoked_at,expires_at,permissions FROM temp_tokens WHERE id=?",
            (int(token_id),),
        ).fetchone()
    if not row:
        return False
    return (temp_token_status({"revoked_at": row[0], "expires_at": row[1]}) == "active"
            and permission in parse_permissions(row[2]))


def temp_token_detail(token_id: int | None, detail: str = "") -> str:
    """审计 detail 前缀：区分同一账号下由哪枚临时 token 发起；主 token/会话原样返回。"""
    return detail if token_id is None else ("temp_token#%d %s" % (token_id, detail)).rstrip()


def temp_token_stopped(token_id: int) -> str:
    """来源 token 失效后写入任务的统一原因。"""
    return "临时 Token #%d 已失效或权限已收回，未继续下发" % token_id


def list_temp_tokens(db_path: str, user_id: int) -> list[dict]:
    """列出本人临时 token（不含摘要/明文），附设备数、状态与剩余秒数。"""
    now = now_iso()
    try:
        now_dt = datetime.fromisoformat(now)
    except (ValueError, TypeError):
        now_dt = datetime.now(timezone.utc)
    with _connect(db_path) as c:
        cur = c.execute(
            "SELECT id,token_prefix,created_at,expires_at,duration_seconds,allowed_device_ids,"
            "revoked_at,last_used_at,ip_created,permissions FROM temp_tokens WHERE user_id=? "
            "ORDER BY created_at DESC, id DESC",
            (user_id,),
        )
        rows = cur.fetchall()
    out = []
    for r in rows:
        try:
            devices = json.loads(r[5])
            devices = [str(x) for x in devices] if isinstance(devices, list) else []
        except (ValueError, TypeError):
            devices = []
        item = {
            "id": r[0], "token_prefix": r[1], "created_at": r[2], "expires_at": r[3],
            "duration_seconds": r[4], "allowed_device_ids": devices,
            "device_count": len(devices), "revoked_at": r[6], "last_used_at": r[7],
            "ip_created": r[8], "permissions": parse_permissions(r[9]),
        }
        status = temp_token_status(item, now)
        remaining = 0
        if status == "active":
            try:
                remaining = max(0, int((datetime.fromisoformat(item["expires_at"]) - now_dt).total_seconds()))
            except (ValueError, TypeError):
                remaining = 0
        item["status"] = status
        item["remaining_seconds"] = remaining
        out.append(item)
    return out


def update_temp_token_permissions(db_path: str, token_id: int, user_id: int,
                                  permissions) -> dict | None:
    """修改本人名下 active 临时 token 的权限开关（原子 CAS）。

    - 入参经 parse_permissions 净化；为空 → None（fail-closed 兜底，不写库）。
    - 仅 id + user_id 匹配、未撤销（revoked_at IS NULL）、未过期（expires_at > now）可改；
      rowcount != 1 → None（不存在/非本人/已撤销/已过期一律 None，不区分原因）。
    - 只改 permissions 一列，不动 expires_at/created_at/allowed_device_ids/
      token_hash/token_prefix/last_used_at/revoked_at。
    - 成功返回 {"id","permissions","expires_at","revoked_at"}（permissions 规范化 list）。
    """
    perms = parse_permissions(permissions)
    if not perms:
        return None
    now = now_iso()
    with _connect(db_path) as c:
        cur = c.execute(
            "UPDATE temp_tokens SET permissions=? "
            "WHERE id=? AND user_id=? AND revoked_at IS NULL AND expires_at > ?",
            (json.dumps(perms, ensure_ascii=False), int(token_id), int(user_id), now),
        )
        if cur.rowcount != 1:
            return None
        row = c.execute(
            "SELECT id,permissions,expires_at,revoked_at FROM temp_tokens WHERE id=? AND user_id=?",
            (int(token_id), int(user_id)),
        ).fetchone()
    if not row:
        return None
    return {
        "id": row[0], "permissions": parse_permissions(row[1]),
        "expires_at": row[2], "revoked_at": row[3],
    }


def revoke_temp_token(db_path: str, token_id: int, user_id: int) -> str | None:
    """撤销本人名下指定临时 token；幂等返回 revoked_at，非本人/不存在返回 None。"""
    now = now_iso()
    with _connect(db_path) as c:
        c.execute(
            "UPDATE temp_tokens SET revoked_at=? WHERE id=? AND user_id=? AND revoked_at IS NULL",
            (now, token_id, user_id),
        )
        row = c.execute(
            "SELECT revoked_at FROM temp_tokens WHERE id=? AND user_id=?", (token_id, user_id)
        ).fetchone()
    return row[0] if row else None


def revoke_temp_tokens_by_user(db_path: str, user_id: int,
                               conn: sqlite3.Connection | None = None) -> int:
    """撤销指定用户全部未撤销的临时 token，返回影响行数。

    传入 conn 时直接复用调用方事务（禁用用户联动）；否则独立事务。
    """
    now = now_iso()
    sql = "UPDATE temp_tokens SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL"
    if conn is not None:
        return conn.execute(sql, (now, user_id)).rowcount
    with _connect(db_path) as c:
        return c.execute(sql, (now, user_id)).rowcount


def delete_temp_tokens_by_user(db_path: str, user_id: int,
                               conn: sqlite3.Connection | None = None) -> int:
    """物理删除指定用户的临时 token，返回影响行数（不依赖 FK CASCADE）。"""
    sql = "DELETE FROM temp_tokens WHERE user_id=?"
    if conn is not None:
        return conn.execute(sql, (user_id,)).rowcount
    with _connect(db_path) as c:
        return c.execute(sql, (user_id,)).rowcount


def task_device_id(db_path: str, task_id: str) -> str | None:
    """查 task 所属 device_id；任务不存在返回 None。"""
    if not task_id:
        return None
    with _connect(db_path) as c:
        if not c.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='tasks'"
        ).fetchone():
            return None
        row = c.execute("SELECT device_id FROM tasks WHERE task_id=?", (task_id,)).fetchone()
    return row[0] if row else None


def touch_temp_token_last_used(db_path: str, token_id: int,
                               min_interval_seconds: int = 60) -> None:
    """按单调时钟节流更新 last_used_at；异常静默吞掉，不影响鉴权。"""
    now = time.monotonic()
    last = _TEMP_TOKEN_LAST_USED.get(token_id)
    if last is not None and now - last < min_interval_seconds:
        return
    _TEMP_TOKEN_LAST_USED[token_id] = now
    if len(_TEMP_TOKEN_LAST_USED) > _TEMP_TOKEN_TOUCH_MAX:
        for k in sorted(_TEMP_TOKEN_LAST_USED, key=_TEMP_TOKEN_LAST_USED.get)[:_TEMP_TOKEN_TOUCH_MAX // 4]:
            _TEMP_TOKEN_LAST_USED.pop(k, None)
    try:
        with _connect(db_path) as c:
            c.execute("UPDATE temp_tokens SET last_used_at=? WHERE id=?", (now_iso(), token_id))
    except Exception:
        pass


# ---------- 变更 ----------
def create_user(db_path: str, email: str, password: str, role: str = "user") -> tuple[dict | None, str]:
    """邮箱即身份：username 列与 email 列都存邮箱。返回 (user, error)。"""
    email = valid_email(email)
    if not email:
        return None, "邮箱格式不正确"
    if role not in ("admin", "user"):
        return None, "角色只能是 admin 或 user"
    if get_by_email(db_path, email) or get_by_username(db_path, email):
        return None, "该邮箱已被注册"
    salt, digest = PasswordHasher.make(password)
    token = secrets.token_urlsafe(32)
    try:
        with _connect(db_path) as c:
            cur = c.execute(
                "INSERT INTO users(username,salt,password_hash,role,control_token,enabled,created_at,email) "
                "VALUES(?,?,?,?,?,1,?,?)",
                (email, salt, digest, role, token, now_iso(), email),
            )
            uid = cur.lastrowid
    except sqlite3.IntegrityError:
        return None, "该邮箱已被注册"
    return get_by_id(db_path, uid), ""


def set_password(db_path: str, uid: int, new_password: str) -> None:
    salt, digest = PasswordHasher.make(new_password)
    with _connect(db_path) as c:
        c.execute("UPDATE users SET salt=?, password_hash=? WHERE id=?", (salt, digest, uid))


def reset_token(db_path: str, uid: int) -> str:
    token = secrets.token_urlsafe(32)
    with _connect(db_path) as c:
        c.execute("UPDATE users SET control_token=? WHERE id=?", (token, uid))
    return token


def set_enabled(db_path: str, uid: int, enabled: bool) -> None:
    with _connect(db_path) as c:
        c.execute("UPDATE users SET enabled=? WHERE id=?", (1 if enabled else 0, uid))
        if not enabled:
            # 同事务撤销该用户全部临时 token，避免禁用后仍有临时凭证可用
            revoke_temp_tokens_by_user(db_path, uid, conn=c)
            assist.end_for_user(c, uid)


def delete_user(db_path: str, uid: int) -> tuple[bool, str]:
    """删除用户；仍有设备/任务归属时拒绝（需先转移或删除）。不能删最后一个 admin。"""
    with _connect(db_path) as c:
        u = c.execute("SELECT role FROM users WHERE id=?", (uid,)).fetchone()
        if not u:
            return False, "用户不存在"
        if u[0] == "admin":
            admins = c.execute(
                "SELECT COUNT(*) FROM users WHERE role='admin' AND enabled=1"
            ).fetchone()[0]
            if admins <= 1:
                return False, "不能删除唯一的管理员"
        if c.execute("SELECT COUNT(*) FROM devices WHERE owner_id=?", (uid,)).fetchone()[0]:
            return False, "该用户仍有设备，请先删除或转移设备"
        c.execute("DELETE FROM users WHERE id=?", (uid,))
        delete_temp_tokens_by_user(db_path, uid, conn=c)
        assist.delete_for_user(c, uid)
    return True, ""


# ---------- 归属 ----------
def owns_device(db_path: str, uid: int, device_id: str) -> bool:
    with _connect(db_path) as c:
        r = c.execute(
            "SELECT 1 FROM devices WHERE device_id=? AND owner_id=?", (device_id, uid)
        ).fetchone()
    return bool(r)


def owns_task(db_path: str, uid: int, task_id: str) -> bool:
    with _connect(db_path) as c:
        r = c.execute(
            "SELECT 1 FROM tasks WHERE task_id=? AND owner_id=?", (task_id, uid)
        ).fetchone()
    return bool(r)


# ---------- 邮箱注册 ----------
# 验证码：6 位数字，5 分钟有效，最多尝试 5 次，一次性；只存 hash 不存明文。
CODE_TTL_SECONDS = 300
CODE_MAX_ATTEMPTS = 5
SEND_COOLDOWN_SECONDS = 60


def _code_hash(email: str, code: str) -> str:
    return hashlib.sha256(("%s|%s" % (email.lower().strip(), code)).encode("utf-8")).hexdigest()


def issue_email_code(db_path: str, email: str, purpose: str = "register") -> tuple[str | None, str]:
    """生成验证码返回明文（供发邮件），库里只存 hash。返回 (code, error)。

    已注册（含禁用）只记录冷却，返回 (None, "") 供投递层跳过发送。
    所有有效邮箱共用相同的冷却与对外成功响应。
    """
    email = valid_email(email)
    if not email:
        return None, "邮箱格式不正确"
    with _connect(db_path) as c:
        c.execute("BEGIN IMMEDIATE")
        now = datetime.now(timezone.utc)
        recent = c.execute(
            "SELECT created_at FROM email_codes WHERE email=? AND purpose=? "
            "ORDER BY id DESC LIMIT 1", (email, purpose)
        ).fetchone()
        if recent:
            try:
                created = datetime.fromisoformat(recent[0])
                if (now - created).total_seconds() < SEND_COOLDOWN_SECONDS:
                    left = int(SEND_COOLDOWN_SECONDS - (now - created).total_seconds())
                    return None, "发送太频繁，请 %d 秒后重试" % left
            except (ValueError, TypeError):
                pass
        registered = c.execute(
            "SELECT 1 FROM users WHERE email=? OR username=? LIMIT 1", (email, email)
        ).fetchone() is not None
        code = "%06d" % secrets.randbelow(1_000_000)
        expires = (now + timedelta(seconds=CODE_TTL_SECONDS)).isoformat()
        c.execute(
            "INSERT INTO email_codes(email,code_hash,purpose,expires_at,attempts,used,created_at) "
            "VALUES(?,?,?,?,0,?,?)",
            (email, _code_hash(email, code), purpose, expires, int(registered), now.isoformat()),
        )
    return (None if registered else code), ""


def verify_email_code(db_path: str, email: str, code: str, purpose: str = "register") -> tuple[bool, str]:
    """校验验证码（不消费；成功后由 register_with_email 标记 used）。返回 (ok, error)。"""
    email = (email or "").strip().lower()
    code = (code or "").strip()
    now = datetime.now(timezone.utc)
    with _connect(db_path) as c:
        row = c.execute(
            "SELECT id,code_hash,expires_at,attempts,used FROM email_codes "
            "WHERE email=? AND purpose=? AND used=0 ORDER BY id DESC LIMIT 1",
            (email, purpose),
        ).fetchone()
        if not row:
            return False, "验证码不存在或已使用，请重新获取"
        cid, code_hash, expires, attempts, used = row
        try:
            if now > datetime.fromisoformat(expires):
                return False, "验证码已过期，请重新获取"
        except (ValueError, TypeError):
            return False, "验证码已失效，请重新获取"
        if attempts >= CODE_MAX_ATTEMPTS:
            return False, "尝试次数过多，请重新获取验证码"
        if not hmac.compare_digest(code_hash, _code_hash(email, code)):
            c.execute("UPDATE email_codes SET attempts=attempts+1 WHERE id=?", (cid,))
            return False, "验证码错误"
    return True, ""


def register_with_email(db_path: str, email: str, code: str,
                        password: str, role: str = "user") -> tuple[dict | None, str]:
    """邮箱即身份：校验验证码并创建用户，成功后验证码标记 used。返回 (user, error)。"""
    email = valid_email(email)
    if not email:
        return None, "邮箱格式不正确"
    if role not in ("user",):  # 自助注册只能建普通用户，不能自建 admin
        return None, "注册角色不合法"
    ok, err = verify_email_code(db_path, email, code, "register")
    if not ok:
        return None, err
    if get_by_email(db_path, email) or get_by_username(db_path, email):
        return None, "该邮箱已被注册"
    salt, digest = PasswordHasher.make(password)
    token = secrets.token_urlsafe(32)
    try:
        with _connect(db_path) as c:
            cur = c.execute(
                "INSERT INTO users(username,salt,password_hash,role,control_token,enabled,created_at,email) "
                "VALUES(?,?,?,'user',?,1,?,?)",
                (email, salt, digest, token, now_iso(), email),
            )
            uid = cur.lastrowid
            # 标记该邮箱已发的验证码全部作废，防止重放
            c.execute("UPDATE email_codes SET used=1 WHERE email=? AND purpose='register'", (email,))
    except sqlite3.IntegrityError:
        return None, "该邮箱已被注册"
    return get_by_id(db_path, uid), ""


# ---------- 邮箱找回密码 ----------
# 复用 email_codes 表的 purpose='reset'，零 schema 变更。
# 注册只给未注册邮箱投递，找回只给已注册且启用的邮箱投递。

def issue_reset_code(db_path: str, email: str) -> tuple[str | None, str]:
    """仅当 email 已注册且 enabled 时生成并入库 reset 验证码，返回 (明文码, '')。

    未注册/禁用 → (None, '') 表示伪成功（调用方据此执行等价耗时处理但不发信）；
    冷却中 → (None, '发送太频繁，请 N 秒后重试')。
    验证码参数复用 register 常量：6 位 / TTL 300s / 冷却 60s，只存 hash。
    """
    email = valid_email(email)
    if not email:
        return None, "邮箱格式不正确"
    u = get_by_email(db_path, email)
    if not u or not u.get("enabled"):
        return None, ""
    now = datetime.now(timezone.utc)
    with _connect(db_path) as c:
        recent = c.execute(
            "SELECT created_at,attempts FROM email_codes WHERE email=? AND purpose='reset' AND used=0 "
            "ORDER BY id DESC LIMIT 1", (email,)
        ).fetchone()
        if recent:
            try:
                created = datetime.fromisoformat(recent[0])
                age = (now - created).total_seconds()
                exhausted = recent[1] >= CODE_MAX_ATTEMPTS
                if age < SEND_COOLDOWN_SECONDS and not exhausted:
                    left = int(SEND_COOLDOWN_SECONDS - age)
                    return None, "发送太频繁，请 %d 秒后重试" % left
            except (ValueError, TypeError):
                pass
        code = "%06d" % secrets.randbelow(1_000_000)
        expires = (now + timedelta(seconds=CODE_TTL_SECONDS)).isoformat()
        c.execute(
            "INSERT INTO email_codes(email,code_hash,purpose,expires_at,attempts,used,created_at) "
            "VALUES(?,?,?,?,0,0,?)",
            (email, _code_hash(email, code), "reset", expires, now.isoformat()),
        )
    return code, ""


_UNIFIED_RESET_ERR = "验证码错误或已过期，请重新获取"


def reset_password_with_code(db_path: str, email: str, code: str,
                             new_password: str) -> tuple[bool, str, str]:
    """单事务（BEGIN IMMEDIATE）完成：校验 reset 码 → 改密 → 标记 used。

    返回 (ok, error, username)。所有验证码类失败统一返回 _UNIFIED_RESET_ERR，
    绝不暴露「邮箱未注册/账号禁用」。只 UPDATE users.salt/password_hash，
    不碰 role / control_token / enabled。并发重放靠事务串行化，仅一个成功。
    """
    email = valid_email(email)
    code = (code or "").strip()
    if not email or len(code) != 6 or not code.isdigit():
        return False, _UNIFIED_RESET_ERR, ""
    now = datetime.now(timezone.utc)
    with _connect(db_path) as c:
        c.execute("BEGIN IMMEDIATE")
        row = c.execute(
            "SELECT id,code_hash,expires_at,attempts FROM email_codes "
            "WHERE email=? AND purpose='reset' AND used=0 ORDER BY id DESC LIMIT 1", (email,)
        ).fetchone()
        if not row:
            return False, _UNIFIED_RESET_ERR, ""
        cid, code_hash, expires, attempts = row
        try:
            if now > datetime.fromisoformat(expires):
                return False, _UNIFIED_RESET_ERR, ""
        except (ValueError, TypeError):
            return False, _UNIFIED_RESET_ERR, ""
        if attempts >= CODE_MAX_ATTEMPTS:
            return False, _UNIFIED_RESET_ERR, ""
        if not hmac.compare_digest(code_hash, _code_hash(email, code)):
            c.execute("UPDATE email_codes SET attempts=attempts+1 WHERE id=?", (cid,))
            return False, _UNIFIED_RESET_ERR, ""
        u = c.execute(
            "SELECT id,username,enabled FROM users WHERE email=? OR username=?",
            (email, email),
        ).fetchone()
        if not u or not u[2]:
            return False, _UNIFIED_RESET_ERR, ""
        salt, digest = PasswordHasher.make(new_password)
        c.execute("UPDATE users SET salt=?,password_hash=? WHERE id=?", (salt, digest, u[0]))
        c.execute("UPDATE email_codes SET used=1 WHERE email=? AND purpose='reset'", (email,))
        return True, "", u[1]
