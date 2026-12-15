"""Compare and copy explicit project trees using the normal device transfer API."""
from __future__ import annotations

import hashlib
import importlib.util
import re
import sys
import time
import unicodedata
from pathlib import Path

# The Skill ZIP bundles the exact same transport used by the device.
_transport = Path(__file__).with_name("folder_transport.py")
if not _transport.is_file():
    _transport = Path(__file__).resolve().parents[3] / "prototype/ws_remote/transfer.py"
_spec = importlib.util.spec_from_file_location("folder_transport", _transport)
wire = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(wire)


def register(sub):
    for name, description in (("diff", "只读比较目录内容"), ("sync", "增量复制目录，保留目标独有文件")):
        parser = sub.add_parser(name, help=description, description=description)
        parser.add_argument("source", help="源项目目录")
        parser.add_argument("destination", help="目标项目目录")
        parser.add_argument("--from", dest="source_id", help="源设备 ID 或唯一名称，省略表示本机")
        parser.add_argument("--to", dest="destination_id", help="目标设备 ID 或唯一名称，省略表示本机")
        parser.add_argument("--from-hostname", help="核对源设备主机名")
        parser.add_argument("--to-hostname", help="核对目标设备主机名")
        parser.add_argument("--include", action="append", default=[], help="指定相对文件或子目录，用 / 分隔，可重复")
        if name == "sync":
            parser.add_argument("--overwrite", action="store_true", help="允许更新同名内容不同的文件")
            parser.add_argument("--compress", action="store_true", help="传输时逐块自动压缩与解压")
            parser.add_argument("--restart", action="store_true", help="放弃未完成文件的分块进度")
            parser.add_argument("--quiet", action="store_true")
            parser.add_argument("--ack-risk", action="store_true", help="转交已批准的容器写入确认")


class _Local:
    """Resolve only the explicit local project root. The transport checks all children."""
    @staticmethod
    def _resolve(path):
        return Path(path).expanduser().resolve(), ""


class Endpoint:
    def __init__(self, api, args, selector, hostname, root):
        if not root or selector == "" or (hostname is not None and not selector):
            raise ValueError("请指定目录并为主机名指定对应的设备")
        self.api, self.args = api, args
        device = api.resolve_device(args.base, args.token, selector, hostname) if selector else None
        self.target = api._device_target(device) if device else {"device_id": None}
        self.target["path"] = root

    def send(self, op, relative, **fields):
        args, api = self.args, self.api
        did = self.target["device_id"]
        payload = dict(path=self.target["path"], op=op, relative=relative, **fields)
        if op in ("mkdir", "begin", "append", "commit"):
            payload["ack_risk"] = args.ack_risk
        if did:
            code, reply = api.request_json(args.base, "POST", "/api/transfer", args.token,
                                           body={"device_id": did, "arguments": payload}, timeout=90)
            if code != 200:
                raise api._http_error(code, reply)
        else:
            reply = wire.transfer(_Local(), payload)
        if not isinstance(reply, dict) or reply.get("ok") is not True:
            reason = reply.get("error") if isinstance(reply, dict) else "invalid transfer response"
            raise ValueError(f"{did or 'local'} {op} {relative!r}: {reason}")
        return reply

    def entries(self, directory):
        after, version, items = "", None, []
        while True:
            page = self.send("scan", directory, after=after, version=version)
            if page.get("exists") is not True:
                if after or page.get("exists") is not False:
                    raise ValueError("目录扫描中断")
                return None
            version = page.get("version")
            rows = page.get("entries")
            if not isinstance(rows, list) or len(rows) > 128 or (not rows and page.get("more")):
                raise ValueError("目录清单无效")
            for row in rows:
                name = row.get("name") if isinstance(row, dict) else None
                if not isinstance(name, str) or name <= after:
                    raise ValueError("目录游标无效")
                after = name
                items.append((name, row.get("type")))
            if not page.get("more"):
                return items

    def metadata(self, relative):
        info = self.send("stat", relative)
        if (type(info.get("size")) is not int or not 0 <= info["size"] <= wire.MAX_SIZE
                or not isinstance(info.get("version"), str)
                or not re.fullmatch("[a-f0-9]{64}", str(info.get("sha256")))):
            raise ValueError(f"无效的文件信息: {relative}")
        return info


def _key(path):
    return unicodedata.normalize("NFC", path).casefold()


def _matches(name, include):
    return not include or any(name == f or name.startswith(f + "/") or f.startswith(name + "/") for f in include)


def _manifest(endpoint, include, *, source):
    found, seen, blocked = {}, set(), []
    todo = [""]
    while todo:
        directory = todo.pop()
        entries = endpoint.entries(directory)
        if entries is None:
            if source or directory:
                raise ValueError(f"找不到源目录或目录已变化: {directory or endpoint.target['path']}")
            continue
        found[directory] = "dir"
        for name, kind in entries:
            relative = f"{directory}/{name}" if directory else name
            if not _matches(relative, include):
                continue
            # Ignore staging names so interrupted transfers can be resumed.
            if wire.is_staging(name):
                continue
            wire.check_name(name)
            if _key(relative) in seen:
                raise ValueError(f"大小写或 Unicode 文件名冲突: {relative}")
            seen.add(_key(relative))
            if kind == "dir":
                todo.append(relative)
            elif kind == "file":
                found[relative] = "file"
            elif kind == "blocked":
                blocked.append(relative)
            else:
                raise ValueError(f"未知文件类型: {relative}")
    if source:
        for path in include:
            if path not in found:
                raise ValueError(f"指定路径不存在或不是独立文件或目录: {path}")
    return found, blocked


def _diff(src, dst, include):
    for path in include:
        for name in path.split("/"):
            wire.check_name(name)
    left, skipped = _manifest(src, include, source=True)
    right, blocked = _manifest(dst, include, source=False)
    names = {_key(path): path for path in [*right, *blocked]}
    result = dict(mkdir=[], added=[], updated=[], unchanged=[], skipped=skipped,
                  only_destination=sorted(right.keys() - left.keys()), conflicts=[])
    copies = []
    for path, kind in sorted(left.items()):
        existing = names.get(_key(path))
        if existing is not None and (existing != path or right.get(path) != kind):
            result["conflicts"].append(path)
        elif kind == "dir":
            if existing is None:
                result["mkdir"].append(path)
        else:
            source = src.metadata(path)
            dest = dst.metadata(path) if existing is not None else None
            if dest and (source["sha256"], source["size"]) == (dest["sha256"], dest["size"]):
                result["unchanged"].append(path)
                continue
            result["updated" if dest else "added"].append(path)
            copies.append((path, source, dest))
    result["bytes"] = sum(meta["size"] for _, meta, _ in copies)
    return result, copies


def _copy(src, dst, path, source, dest, progress):
    args = dst.args
    size, digest = source["size"], source["sha256"]
    meta = dict(size=size, sha256=digest, overwrite=bool(dest and args.overwrite),
                expected_version=dest["version"] if dest else None)
    state = dst.send("begin", path, restart=args.restart, **meta)
    offset = resumed = state.get("offset")
    if type(offset) is not int or not 0 <= offset <= size:
        raise ValueError("分块偏移量无效")
    sent = 0
    if not state.get("complete"):
        while offset < size:
            block = src.send("read", path, version=source["version"], offset=offset, compress=args.compress)
            encoding = block.get("encoding", "raw")
            data = wire.unpack_chunk(block.get("content_b64"), encoding)
            if (block.get("offset") != offset or len(data) > size - offset
                    or hashlib.sha256(data).hexdigest() != block.get("sha256")):
                raise ValueError(f"分块校验失败: {path}")
            reply = dst.send("append", path, offset=offset, content_b64=block["content_b64"],
                             chunk_sha256=block["sha256"], encoding=encoding, **meta)
            offset += len(data)
            sent += (len(block["content_b64"]) // 4 * 3 - block["content_b64"].count("="))
            if reply.get("offset") != offset:
                raise ValueError(f"目标分块偏移错误: {path}")
            progress(offset)
        state = dst.send("commit", path, **meta)
    if not state.get("complete") or state.get("sha256") != digest or state.get("offset") != size:
        raise ValueError(f"文件校验失败: {path}")
    return resumed, sent


def run(args, api):
    started = time.monotonic()
    src = Endpoint(api, args, args.source_id, args.from_hostname, args.source)
    dst = Endpoint(api, args, args.destination_id, args.to_hostname, args.destination)
    if src.target["device_id"] == dst.target["device_id"]:
        raise ValueError("请通过 --from 或 --to 指定设备，两端须不同")
    result, copies = _diff(src, dst, args.include)
    result.update(source=src.target, destination=dst.target, copied=0, resumed_bytes=0, payload_bytes=0)
    if args.cmd == "sync":
        if result["conflicts"]:
            raise ValueError(f"名称、类型或链接冲突，未写入: {result['conflicts'][:8]}")
        if result["updated"] and not args.overwrite:
            raise ValueError(f"同名内容不同，未写入。允许覆盖时指定 --overwrite: {result['updated'][:8]}")
        for path in result["mkdir"]:
            dst.send("mkdir", path)
        for i, (path, source, dest) in enumerate(copies, 1):
            def progress(count):
                if not args.quiet and not args.json:
                    print(f"\r[{i}/{len(copies)}] {path} {count}/{source['size']} bytes",
                          end="", file=sys.stderr, flush=True)
            progress(0)
            resumed, sent = _copy(src, dst, path, source, dest, progress)
            if not args.quiet and not args.json:
                print(file=sys.stderr)
            result["copied"] += 1
            result["resumed_bytes"] += resumed
            result["payload_bytes"] += sent
    result.update(ok=True, elapsed_ms=int((time.monotonic() - started) * 1000))
    api.dump_json(result)
