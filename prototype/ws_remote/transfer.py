"""Streaming file operations. Paths use the same policy as legacy file tools."""
import base64
import hashlib
import heapq
import os
import re
import stat
import sys
import threading
import zlib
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


def _kind(st):
    if getattr(st, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        return "blocked"
    if stat.S_ISDIR(st.st_mode):
        return "dir"
    return "file" if stat.S_ISREG(st.st_mode) and st.st_nlink == 1 else "blocked"


def _version(st):
    return f"{st.st_dev}:{st.st_ino}:{st.st_size}:{st.st_mtime_ns}"


def is_staging(name):
    return re.fullmatch(r"\.tw-[0-9a-f]{64}\.part|\..+\.[0-9a-f]{64}\.tw-part", name) is not None


def check_name(name):
    """Portable single path component, including protection against Windows aliases."""
    if (not isinstance(name, str) or not name or name.endswith((" ", "."))
            or any(c in '<>:"/\\|?*' or ord(c) < 32 for c in name)
            or re.fullmatch(r"CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:LPT|COM)[0-9¹²³]",
                            name.split(".", 1)[0].rstrip(), flags=re.I)
            or is_staging(name)):
        raise ValueError(f"unsupported path component: {name!r}")


def _project_root(files, path, *, allow_file=False):
    if not isinstance(path, str) or not path:
        raise ValueError("missing project directory")
    raw = Path(path).expanduser()
    if ".." in raw.parts:
        raise ValueError("folder path contains ..")
    if getattr(files, "virtual_root", None):
        if not files._in_virtual_root(str(raw)):
            raw = Path(files.virtual_root) / str(raw).lstrip(os.sep)
    elif not raw.is_absolute() and getattr(files, "roots", None):
        raw = Path(files.roots[0]) / raw
    # macOS exposes system-owned aliases for the temporary directory and /var.
    if sys.platform == "darwin" and raw.parts[:2] in (("/", "tmp"), ("/", "var")):
        alias = Path(*raw.parts[:2])
        canonical = Path("/private") / alias.name
        if alias.is_symlink() and alias.resolve() == canonical:
            raw = canonical.joinpath(*raw.parts[2:])
            if not getattr(files, "virtual_root", None):
                path = str(raw)
    resolved, error = files._resolve(path)
    if error or resolved is None:
        raise ValueError(error or "invalid project directory")
    for part in (raw, *raw.parents):
        try:
            kind = _kind(part.lstat())
            if kind != "dir" and not (allow_file and part == raw and kind == "file"):
                raise ValueError(f"expected an unlinked project directory: {part}")
        except FileNotFoundError:
            pass
    return resolved


def _tree_path(directory, args):
    rel = args.get("relative")
    if not isinstance(rel, str) or (not rel and args.get("op") not in ("scan", "mkdir")):
        raise ValueError("missing relative path")
    if not directory.name:
        raise ValueError("select a project folder, not a filesystem root")
    path = directory
    for name in rel.split("/") if rel else ():
        check_name(name)
        path = path / name
        try:
            if _kind(path.lstat()) == "blocked":
                raise ValueError(f"unsupported link or special file: {path}")
        except FileNotFoundError:
            pass
    if path.resolve(strict=False) != path:
        raise ValueError("folder changed")
    return path


def _scan(path, args):
    after = args.get("after", "")
    if not isinstance(after, str):
        raise ValueError("invalid directory cursor")
    try:
        st = path.lstat()
    except FileNotFoundError:
        return {"exists": False, "entries": []}
    if _kind(st) != "dir":
        raise ValueError(f"expected a directory: {path}")
    if after and args.get("version") != _version(st):
        raise ValueError("directory changed during scan")
    # Keep the reply below the websocket frame size even for long Unicode names.
    with os.scandir(path) as scan:
        names = heapq.nsmallest(129, (e.name for e in scan if e.name > after))
    rows = []
    for name in names[:128]:
        entry = (path / name).lstat()
        rows.append({"name": name, "type": _kind(entry), "size": entry.st_size})
    if _version(st) != _version(path.lstat()):
        raise ValueError("directory changed during scan")
    return {"exists": True, "version": _version(st), "entries": rows, "more": len(names) > 128}


def unpack_chunk(raw, encoding):
    if not isinstance(raw, str) or len(raw) > (CHUNK + 2) // 3 * 4:
        raise ValueError("invalid chunk")
    data = base64.b64decode(raw, validate=True)
    if encoding == "zlib":
        stream = zlib.decompressobj()
        try:
            data = stream.decompress(data, CHUNK + 1)
        except zlib.error as exc:
            raise ValueError("invalid compressed chunk") from exc
        if not stream.eof or stream.unconsumed_tail or stream.unused_data:
            raise ValueError("invalid compressed chunk")
    elif encoding != "raw":
        raise ValueError("unsupported chunk encoding")
    if not 0 < len(data) <= CHUNK:
        raise ValueError("invalid chunk size")
    return data


def transfer(files, args):
    try:
        requested = args.get("path")
        if "relative" in args or args.get("op") in ("scan", "mkdir"):
            path = _tree_path(_project_root(files, requested), args)
        else:
            path, error = files._resolve(requested)
            if error or path is None:
                raise ValueError(error or "invalid path")
        with _locks[hash(path) % len(_locks)]:
            return {"ok": True, **_step(path, args)}
    except (OSError, ValueError, TypeError, RuntimeError) as exc:
        return {"ok": False, "error": str(exc)}


def _step(path: Path, args):
    op = args.get("op")
    if op == "scan":
        return _scan(path, args)
    if op == "mkdir":
        path.mkdir(parents=True, exist_ok=True)
        return {}
    if op in ("stat", "read"):
        st = path.stat()
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("not a regular file")
        size = _integer(st.st_size, "size")
        version = _version(st)
        with path.open("rb") as f:
            if op == "stat":
                return {"size": size, "version": version, "sha256": _digest(f)}
            offset = _integer(args.get("offset"), "offset")
            if args.get("version") != version or offset >= size:
                raise ValueError("source changed or offset out of range")
            f.seek(offset)
            data = f.read(min(size - offset, CHUNK))
            payload = zlib.compress(data) if args.get("compress") is True else data
            encoding = "zlib" if len(payload) < len(data) else "raw"
            if encoding == "raw":
                payload = data
            return {"offset": offset, "content_b64": base64.b64encode(payload).decode("ascii"),
                    "encoding": encoding, "sha256": hashlib.sha256(data).hexdigest()}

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
        if "relative" in args and args.get("expected_version") != _version(path.lstat()):
            raise ValueError("destination changed during sync")
    elif args.get("expected_version") is not None:
        raise ValueError("destination removed during sync")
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
            data = unpack_chunk(args.get("content_b64"), args.get("encoding", "raw"))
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
