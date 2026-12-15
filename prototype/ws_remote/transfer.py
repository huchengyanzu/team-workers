"""Streaming file operations. Paths use the same policy as legacy file tools."""
import base64
import hashlib
import os
import re
import stat
import threading
from pathlib import Path

CHUNK = 512 * 1024
MAX_SIZE = 128 * 1024**3
_locks = [threading.Lock() for _ in range(32)]


def _digest(stream):
    h = hashlib.sha256()
    for block in iter(lambda: stream.read(1024 * 1024), b""):
        h.update(block)
    return h.hexdigest()


def _regular(path):
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise ValueError("expected a regular, unlinked file")
    return st


def _open_part(path):
    st = _regular(path)
    fd = os.open(path, os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
    if not os.path.samestat(st, os.fstat(fd)):
        os.close(fd)
        raise ValueError("staging file changed")
    return os.fdopen(fd, "r+b")


def _integer(value, name):
    if type(value) is not int or not 0 <= value <= MAX_SIZE:
        raise ValueError("invalid " + name)
    return value


def transfer(files, args):
    try:
        path, error = files._resolve(args.get("path"))
        if error or path is None:
            raise ValueError(error or "invalid path")
        with _locks[hash(path) % len(_locks)]:
            return {"ok": True, **_step(path, args)}
    except (OSError, ValueError, TypeError) as exc:
        return {"ok": False, "error": str(exc)}


def _step(path: Path, args):
    op = args.get("op")
    if op in ("stat", "read"):
        st = path.stat()
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("not a regular file")
        size = _integer(st.st_size, "size")
        version = f"{st.st_dev}:{st.st_ino}:{size}:{st.st_mtime_ns}"
        with path.open("rb") as f:
            if op == "stat":
                return {"size": size, "version": version, "sha256": _digest(f)}
            offset = _integer(args.get("offset"), "offset")
            if args.get("version") != version or offset >= size:
                raise ValueError("source changed or offset out of range")
            f.seek(offset)
            data = f.read(min(size - offset, CHUNK))
            return {"offset": offset, "content_b64": base64.b64encode(data).decode("ascii"),
                    "sha256": hashlib.sha256(data).hexdigest()}

    if op not in ("begin", "append", "commit"):
        raise ValueError("invalid transfer operation")
    size = _integer(args.get("size"), "size")
    digest = args.get("sha256")
    if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
        raise ValueError("invalid sha256")
    if path.exists():
        if not path.is_file():
            raise ValueError("destination is not a file")
        if op in ("begin", "commit") and path.stat().st_size == size:
            with path.open("rb") as f:
                if _digest(f) == digest:
                    return {"offset": size, "sha256": digest, "complete": True}
        if args.get("overwrite") is not True:
            raise ValueError("destination exists, use --overwrite")
    key = hashlib.sha256(os.fsencode(path.name) + digest.encode()).hexdigest()
    part = path.with_name(".tw-" + key + ".part")
    if op == "begin":
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.close(os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        except FileExistsError:
            pass
        with _open_part(part) as f:
            if args.get("restart") is True:
                f.truncate(0)
            offset = os.fstat(f.fileno()).st_size
            if offset > size:
                raise ValueError("invalid partial length, use --restart")
            return {"offset": offset, "prefix": _digest(f)}
    with _open_part(part) as f:
        received = f.seek(0, os.SEEK_END)
        if op == "append":
            offset = _integer(args.get("offset"), "offset")
            raw = args.get("content_b64")
            if not isinstance(raw, str) or len(raw) > (CHUNK + 2) // 3 * 4:
                raise ValueError("invalid chunk")
            data = base64.b64decode(raw, validate=True)
            end = offset + len(data)
            if not 0 < len(data) <= CHUNK or end > size:
                raise ValueError("invalid chunk length")
            if hashlib.sha256(data).hexdigest() != args.get("chunk_sha256"):
                raise ValueError("bad chunk sha256")
            if offset == received:
                f.write(data)
            elif end == received:
                f.seek(offset)
                if f.read() != data:
                    raise ValueError("conflicting retry")
            else:
                raise ValueError("unexpected offset")
            return {"offset": end}
        f.seek(0)
        if received != size or _digest(f) != digest:
            raise ValueError("size or SHA-256 mismatch")
        os.fsync(f.fileno())
        verified = os.fstat(f.fileno())
    if not os.path.samestat(verified, _regular(part)):
        raise ValueError("staging file changed")
    if args.get("overwrite") is True:
        os.replace(part, path)
    else:
        os.link(part, path)
        part.unlink()
    return {"offset": size, "sha256": digest, "complete": True}
