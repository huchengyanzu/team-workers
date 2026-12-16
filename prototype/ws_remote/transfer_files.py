"""Synchronous, sandboxed file operations shared by local, peer and relay transfers."""

import errno
import hashlib
import os
import re
import shutil

from transfer import (
    _digest,
    _kind,
    _locks,
    _open_part,
    _project_root,
    _regular,
    _tree_path,
    _version,
    check_name,
    is_staging,
)

MAX_BLOCK = 1024 * 1024
# Compare fixed-offset pages. At most 32 KiB of signatures per 64 MiB page.
DELTA_BLOCK = 64 * 1024
DELTA_PAGE = 1024 * DELTA_BLOCK
EMPTY = hashlib.sha256(b"").hexdigest()


def _integer(value, name):
    # Native transfers use signed 64-bit file offsets. The old Base64 API keeps its own limit.
    if type(value) is not int or not 0 <= value < 2**63:
        raise ValueError(f"invalid {name}")
    return value


def _version_tag(st):
    return f"{_version(st)}:{st.st_ctime_ns}"


def _root(files, name):
    path = _project_root(files, name, allow_file=True)
    check_name(path.name)
    return path


def _fingerprints(stream, offset, size):
    """Read one bounded page. A short final source block is matched by length."""
    stream.seek(offset)
    remaining = min(DELTA_PAGE, size - offset)
    while remaining:
        length = min(DELTA_BLOCK, remaining)
        data = stream.read(length)
        yield hashlib.sha256(data).digest() if len(data) == length else None
        remaining -= length


class _Endpoint:
    def __init__(self, files, path):
        self.files = files
        self.name = path
        self.path = _root(files, path)

    def _file(self, entry):
        if _root(self.files, self.name) != self.path:
            raise ValueError("transfer root changed")
        return _tree_path(self.path, {"relative": entry["relative"], "op": "scan"})


class Source(_Endpoint):
    def manifest(self):
        result = []
        pending = [""]
        while pending:
            relative = pending.pop()
            entry = {"relative": relative}
            path = self._file(entry)
            st = path.lstat()
            kind = _kind(st)
            entry.update(kind=kind, version=_version_tag(st), size=0)
            if kind == "dir":
                for name in sorted(os.listdir(path), reverse=True):
                    if is_staging(name):
                        continue
                    check_name(name)
                    pending.append(f"{relative}/{name}" if relative else name)
            elif kind == "file":
                entry["size"] = _integer(st.st_size, "size")
                with self._open(entry) as stream:
                    entry["sha256"] = _digest(stream)
            else:
                raise ValueError(f"unsupported file: {path}")
            self.verify(entry)
            result.append(entry)
        return result

    def verify(self, entry):
        st = self._file(entry).lstat()
        if _kind(st) != entry["kind"] or _version_tag(st) != entry["version"]:
            raise ValueError("source changed during transfer")

    def _open(self, entry):
        path = self._file(entry)
        if entry["kind"] != "file" or _version_tag(_regular(path)) != entry["version"]:
            raise ValueError("source changed during transfer")
        stream = path.open("rb")
        if _version_tag(os.fstat(stream.fileno())) != entry["version"]:
            stream.close()
            raise ValueError("source changed during transfer")
        return stream

    def read(self, entry, offset, length):
        if (
            not 0 < _integer(length, "length") <= MAX_BLOCK
            or _integer(offset, "offset") > entry["size"]
        ):
            raise ValueError("invalid read range")
        with self._open(entry) as stream:
            stream.seek(offset)
            data = stream.read(length)
            if _version_tag(os.fstat(stream.fileno())) != entry["version"]:
                raise ValueError("source changed during read")
            return data

    def signatures(self, entry, offset):
        if _integer(offset, "offset") >= entry["size"]:
            raise ValueError("invalid signature offset")
        with self._open(entry) as stream:
            page = list(_fingerprints(stream, offset, entry["size"]))
        self.verify(entry)
        if None in page:
            raise ValueError("source truncated")
        return b"".join(page)

    def prefix(self, entry, length):
        if _integer(length, "length") > entry["size"]:
            raise ValueError("invalid prefix length")
        h = hashlib.sha256()
        with self._open(entry) as stream:
            while length:
                block = stream.read(min(length, MAX_BLOCK))
                if not block:
                    raise ValueError("source truncated")
                h.update(block)
                length -= len(block)
        self.verify(entry)
        return h.hexdigest()


def _existing(path):
    try:
        return _version_tag(_regular(path))
    except FileNotFoundError:
        return None


def _space(path, remaining):
    if remaining > shutil.disk_usage(path).free:
        raise OSError(errno.ENOSPC, "Not enough space to finish transfer")


class Destination(_Endpoint):
    def __init__(self, files, path, task_id, overwrite=False):
        super().__init__(files, path)
        if not isinstance(task_id, str) or not task_id:
            raise ValueError("invalid transfer ID")
        self.overwrite = overwrite is True
        scope = hashlib.sha256(task_id.encode() + b"\0" + os.fsencode(self.path)).hexdigest()[:32]
        self.prefix = ".tw-" + scope
        self._active = None

    def _part(self, relative):
        # Keep parts at the transfer root so cleanup never traverses unrelated subtrees.
        directory = self.path if relative else self.path.parent
        key = hashlib.sha256(relative.encode()).hexdigest()[:32]
        return directory / (self.prefix + key + ".part")

    def begin(self, entry):
        self._active = None
        path = self._file(entry)
        size = _integer(entry["size"], "size")
        if entry["kind"] == "dir" and size == 0:
            path.mkdir(parents=True, exist_ok=True)
            return dict(offset=0, prefix=EMPTY, complete=True)
        digest = entry.get("sha256")
        if (
            entry["kind"] != "file"
            or not isinstance(digest, str)
            or not re.fullmatch("[0-9a-f]{64}", digest)
        ):
            raise ValueError("invalid file manifest")
        path.parent.mkdir(parents=True, exist_ok=True)
        part = self._part(entry["relative"])
        with _locks[hash(path) % len(_locks)]:
            original = _existing(path)
            if original is not None:
                if path.stat().st_size == size:
                    with path.open("rb") as stream:
                        if _digest(stream) == entry["sha256"] and _existing(path) == original:
                            return dict(offset=size, prefix=entry["sha256"], complete=True)
                if not self.overwrite:
                    raise ValueError("destination exists, use --overwrite")
            try:
                os.close(os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
            except FileExistsError:
                pass
            with _open_part(part) as f:
                offset = os.fstat(f.fileno()).st_size
                if offset > size:
                    f.truncate(0)
                    offset = 0
                _space(part.parent, size - offset)
                self._active = (entry.copy(), original)
                return dict(offset=offset, prefix=_digest(f), complete=False)

    def _staged(self, entry):
        if self._active is None or self._active[0] != entry:
            raise ValueError("file transfer not started")
        path = self._file(entry)
        return path, self._part(entry["relative"])

    def has_basis(self):
        return self.overwrite and self._active is not None and self._active[1] is not None

    def _basis(self, path):
        if not self.has_basis() or _existing(path) != self._active[1]:
            raise ValueError("destination changed during transfer")
        stream = path.open("rb")
        if _version_tag(os.fstat(stream.fileno())) != self._active[1]:
            stream.close()
            raise ValueError("destination changed during transfer")
        return stream

    def matches(self, entry, offset, signatures):
        """Return only equality bits, never content or hashes of the old destination."""
        path, _ = self._staged(entry)
        length = min(DELTA_PAGE, entry["size"] - _integer(offset, "offset"))
        count = (length + DELTA_BLOCK - 1) // DELTA_BLOCK
        if length <= 0 or len(signatures) != count * 32:
            raise ValueError("invalid signature page")
        with self._basis(path) as stream:
            return bytes(
                old == signatures[i * 32 : (i + 1) * 32]
                for i, old in enumerate(_fingerprints(stream, offset, entry["size"]))
            )

    def reuse(self, entry, offset, length):
        """Copy an equal span from the original file into the contiguous, resumable part."""
        path, part = self._staged(entry)
        if not 0 < _integer(length, "length") <= DELTA_PAGE or (
            _integer(offset, "offset") + length > entry["size"]
        ):
            raise ValueError("invalid reuse range")
        with (
            _locks[hash(path) % len(_locks)],
            self._basis(path) as old,
            _open_part(part) as f,
        ):
            if f.seek(0, os.SEEK_END) != offset:
                raise ValueError("unexpected offset")
            old.seek(offset)
            while length:
                block = old.read(min(length, MAX_BLOCK))
                if not block:
                    raise ValueError("destination truncated")
                f.write(block)
                length -= len(block)
            return f.tell()

    def reset(self, entry):
        path, part = self._staged(entry)
        with _locks[hash(path) % len(_locks)], _open_part(part) as f:
            f.truncate(0)
            _space(part.parent, entry["size"])
        return dict(offset=0, prefix=EMPTY, complete=False)

    def append(self, entry, offset, data):
        path, part = self._staged(entry)
        end = _integer(offset, "offset") + len(data)
        if not 0 < len(data) <= MAX_BLOCK or end > entry["size"]:
            raise ValueError("invalid block length")
        with _locks[hash(path) % len(_locks)], _open_part(part) as f:
            received = f.seek(0, os.SEEK_END)
            if offset == received:
                f.write(data)
            elif end == received:
                f.seek(offset)
                if f.read() != data:
                    raise ValueError("conflicting retry")
            else:
                raise ValueError("unexpected offset")
        return end

    def commit(self, entry):
        path, part = self._staged(entry)
        with _locks[hash(path) % len(_locks)]:
            with _open_part(part) as f:
                st = os.fstat(f.fileno())
                if st.st_size != entry["size"] or _digest(f) != entry["sha256"]:
                    raise ValueError("size or SHA-256 mismatch")
                os.fsync(f.fileno())
            if _version_tag(st) != _version_tag(_regular(part)):
                raise ValueError("staging file changed")
            if self._file(entry) != path or _existing(path) != self._active[1]:
                raise ValueError("destination changed during transfer")
            if self._active[1] is not None:
                os.replace(part, path)
            elif os.name == "nt":
                # Windows rename refuses to replace a competing file, including on FAT volumes.
                os.rename(part, path)
            else:
                os.link(part, path)
                part.unlink()
            self._active = None
            return dict(offset=entry["size"], prefix=entry["sha256"], complete=True)

    def cleanup(self):
        self._active = None
        path = self._file({"relative": ""})
        if path.is_dir():
            parts = [p for p in path.glob(self.prefix + "*.part") if is_staging(p.name)]
        else:
            parts = [self._part("")]
        removed = 0
        for part in parts:
            try:
                _regular(part)
                part.unlink()
                removed += 1
            except FileNotFoundError:
                pass
        return removed
