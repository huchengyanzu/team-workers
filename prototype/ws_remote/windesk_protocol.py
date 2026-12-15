"""WinDesk v1 wire contract."""

import base64
import re

BLOCK = 384 * 1024
MAX_REPLY = 20 * 1024 * 1024
TOOL = {
    "name": "windesk",
    "description": "Check local sharing, request an encrypted PNG or operate one named button on the shared test window. Never retry input.",
    "inputSchema": {
        "type": "object",
        "properties": {
            "op": {"enum": ["status", "shot", "chunk", "invoke", "click"]},
            "frame": {"type": "string", "pattern": "^[a-f0-9]{32}$"},
            "key": {
                "type": "string",
                "description": "Base64 RSA-2048 modulus for shot, SHA-256 of button name for input.",
            },
            **{k: {"type": "integer"} for k in ("x", "y", "limit", "index")},
        },
        "required": ["op"],
        "additionalProperties": False,
    },
}


def valid(a):
    if not isinstance(a, dict):
        return False
    op = a.get("op")
    if op == "status":
        return set(a) == {"op"}
    if op == "shot":
        key = a.get("key")
        return (
            set(a) == {"op", "key", "limit"}
            and type(a["limit"]) is int
            and 96 <= a["limit"] <= 4096
            and isinstance(key, str)
            and len(key) == 344
            and re.fullmatch(r"[A-Za-z0-9+/]{342}==", key)
            and len(base64.b64decode(key, validate=True)) == 256
        )
    if not isinstance(a.get("frame"), str) or not re.fullmatch("[a-f0-9]{32}", a["frame"]):
        return False
    if op == "chunk":
        return set(a) == {"op", "frame", "index"} and type(a["index"]) is int and 1 <= a["index"] < 64
    if not isinstance(a.get("key"), str) or not re.fullmatch("[a-f0-9]{64}", a["key"]):
        return False
    if op == "invoke":
        return set(a) == {"op", "frame", "key"}
    return (
        op == "click"
        and set(a) == {"op", "frame", "key", "x", "y"}
        and all(type(a[k]) is int and 0 <= a[k] < 20000 for k in ("x", "y"))
    )
