"""Negotiated file protocol v2. Aggregate small files and reuse verified destination blocks."""

import asyncio
import json
import time
from copy import copy

from transfer_files import DELTA_BLOCK, DELTA_PAGE, Source, _integer

MAX_ENTRIES = 128
MAX_METADATA = 48 * 1024
MAX_BATCH = 512 * 1024


def _groups(manifest):
    """Batch adjacent small files and directories. Large files stream independently."""
    entries = []
    size = metadata = 0
    for entry in manifest:
        # Inodes and timestamps are local source invariants, not wire metadata.
        wire = {k: v for k, v in entry.items() if k != "version"}
        cost = len(json.dumps(wire, separators=(",", ":"))) + 1
        if entries and (
            len(entries) >= MAX_ENTRIES
            or entry["size"] > DELTA_BLOCK
            or size + entry["size"] > MAX_BATCH
            or metadata + cost > MAX_METADATA
        ):
            yield entries
            entries = []
            size = metadata = 0
        entries.append((entry, wire))
        metadata += cost
        size += entry["size"]
        if size > DELTA_BLOCK and len(entries) == 1:
            yield entries
            entries = []
            size = metadata = 0
    if entries:
        yield entries


def _plan(src, group, states, small):
    """Validate resume prefixes before sending any payload or requesting local copies."""
    resets = []
    payload = bytearray() if small else None
    for i, ((entry, _), state) in enumerate(zip(group, states, strict=True)):
        if state["complete"]:
            src.verify(entry)
            continue
        offset = _integer(state["offset"], "resume offset")
        if offset > entry["size"] or entry["kind"] != "file":
            raise ValueError("invalid resume offset")
        if offset and src.prefix(entry, offset) != state["prefix"]:
            resets.append(i)
            state["offset"] = offset = 0
        if small and offset < entry["size"]:
            data = src.read(entry, offset, entry["size"] - offset)
            if len(data) != entry["size"] - offset:
                raise ValueError("source truncated")
            payload.extend(data)
    return resets, payload


def _spans(matches, length):
    """Coalesce adjacent equal or changed blocks. Both ends derive identical offsets."""
    if len(matches) != (length + DELTA_BLOCK - 1) // DELTA_BLOCK:
        raise ValueError("invalid match count")
    start = 0
    for i, match in enumerate(matches):
        if match not in (0, 1):
            raise ValueError("invalid match bit")
        if i + 1 == len(matches) or match != matches[i + 1]:
            end = min((i + 1) * DELTA_BLOCK, length)
            yield start, end, bool(match)
            start = end


async def _pages(pipe, size, delta, *, src=None, dst=None, entry=None, offset=0):
    """One control round trip per delta page. Ordinary transfers stream without pages."""
    if not delta:
        yield [(0, size, False)]
        return
    for pos in range(0, size, DELTA_PAGE):
        page = min(size - pos, DELTA_PAGE)
        if src is not None:
            signatures = await pipe.slow(src.signatures, entry, offset + pos)
            await pipe.send("signatures", signatures)
            _, matches = await pipe.recv("matches")
        else:
            _, signatures = await pipe.recv("signatures")
            matches = await pipe.slow(dst.matches, entry, offset + pos, signatures)
            await pipe.send("matches", matches)
        yield [(pos + a, pos + b, same) for a, b, same in _spans(matches, page)]


def _verify(src, entries):
    for entry in entries:
        src.verify(entry)


async def source(job, pipe):
    from transfer_device import Window, io

    src = Source(job.files, job.args["source"])
    if job.mode == "local":
        dest = job.destination().path
        if src.path == dest or src.path in dest.parents or dest in src.path.parents:
            raise ValueError("source and destination overlap")
    manifest = await pipe.slow(src.manifest)
    total = sum(e["size"] for e in manifest)
    await pipe.send("manifest", total=total, entries=len(manifest))
    flow = Window(pipe.link.route, job.args["limit_bps"], stats=getattr(pipe.link, "stats", {}))
    for group in _groups(manifest):
        await pipe.send("group", entries=[wire for _, wire in group])
        reply, _ = await pipe.recv("states")
        states = reply["states"]
        entry = group[0][0]
        small = entry["size"] <= DELTA_BLOCK
        resets, payload = await pipe.slow(_plan, src, group, states, small)
        if all(s["complete"] for s in states):
            continue
        await pipe.send("layout", resets=resets)
        offset = 0 if small else states[0]["offset"]
        size = len(payload) if small else entry["size"] - offset
        async for page in _pages(
            pipe,
            size,
            not small and reply["delta"],
            src=src,
            entry=entry,
            offset=offset,
        ):
            for pos, end, same in page:
                if same:
                    continue
                while pos < end:
                    while len(flow.pending) >= flow.count:
                        await flow.ack(pipe)
                    length = min(end - pos, flow.chunk)
                    if flow.limit:
                        length = min(length, max(1, flow.limit // 4))
                    if small:
                        data = bytes(payload[pos : pos + length])
                    else:
                        data = await io(src.read, entry, offset + pos, length)
                    if len(data) != length:
                        raise ValueError("source truncated")
                    await flow.push(pipe, pos, data)
                    pos += length
            while flow.pending:
                await flow.ack(pipe)
        await pipe.slow(_verify, src, [e for e, _ in group])
        await pipe.send("commit")
        await pipe.recv("committed")
    await pipe.slow(_verify, src, [e for e in manifest if e["kind"] == "dir"])
    # Carry the final counters with the ordered end marker. Sending them over
    # a separate socket can race the receiver's completion notification.
    await pipe.send("finish", sample=job.metrics(pipe))
    if job.mode != "local":
        await asyncio.Future()


def _prepare(dst, entries, index, remaining, total):
    """Each file retains its own original/stage identity until its atomic commit."""
    if not isinstance(entries, list) or not 1 <= len(entries) <= min(MAX_ENTRIES, remaining):
        raise ValueError("invalid group size")
    size = 0
    names = set()
    for i, entry in enumerate(entries):
        relative = entry["relative"]
        if (
            not isinstance(relative, str)
            or (relative == "") != (index + i == 0)
            or relative in names
        ):
            raise ValueError("invalid manifest path")
        names.add(relative)
        if not relative and entry["kind"] == "file" and remaining != 1:
            raise ValueError("invalid file manifest")
        length = _integer(entry["size"], "size")
        size += length
        if size > total or (len(entries) > 1 and (length > DELTA_BLOCK or size > MAX_BATCH)):
            raise ValueError("invalid group length")
    prepared = []
    for entry in entries:
        file = copy(dst)
        prepared.append((file, entry, file.begin(entry)))
    return prepared


def _layout(prepared, resets):
    if not isinstance(resets, list) or len(resets) > len(prepared):
        raise ValueError("invalid reset")
    for i in resets:
        if type(i) != int or not 0 <= i < len(prepared):
            raise ValueError("invalid reset index")
        dst, entry, state = prepared[i]
        if state["complete"] or not state["offset"]:
            raise ValueError("invalid reset state")
        state.update(dst.reset(entry))
    return [(d, e, s["offset"]) for d, e, s in prepared if not s["complete"]]


def _append(pending, pos, block):
    """Map one aggregate frame to contiguous per-file stages, preserving partial resume."""
    block = memoryview(block)
    for dst, entry, offset in pending:
        length = entry["size"] - offset
        if pos >= length:
            pos -= length
            continue
        n = min(len(block), length - pos)
        dst.append(entry, offset + pos, block[:n])
        if n == len(block):
            return
        block = block[n:]
        pos = 0
    raise ValueError("unexpected batch offset")


def _commit(pending):
    for dst, entry, _ in pending:
        dst.commit(entry)


async def target(job, pipe):
    from transfer_device import io, unpack

    dst = job.destination()
    header, _ = await pipe.recv("manifest")
    count = _integer(header["entries"], "manifest count")
    stats = {
        "bytes": 0,
        "total": _integer(header["total"], "manifest size"),
        "resumed_bytes": 0,
        "files": 0,
        "skipped": 0,
        "route": pipe.link.route,
        "speed_bps": 0,
        "batches": 0,
        "delta_bytes": 0,
        "wire_bytes": 0,
        "window": 0,
        "chunk_size": 0,
    }
    await job.report("progress", **stats)
    measured = 0
    last = time.monotonic()

    async def progress():
        nonlocal measured, last
        now = time.monotonic()
        if now - last >= 0.5:
            stats["speed_bps"] = int(measured / (now - last))
            await job.report("progress", **stats)
            measured = 0
            last = now

    index = 0
    while index < count:
        message, _ = await pipe.recv("group")
        prepared = await pipe.slow(
            _prepare,
            dst,
            message["entries"],
            index,
            count - index,
            stats["total"] - stats["bytes"],
        )
        index += len(prepared)
        file, entry, _ = prepared[0]
        small = entry["size"] <= DELTA_BLOCK
        delta = not small and file.has_basis()
        states = [s for _, _, s in prepared]
        await pipe.send("states", states=states, delta=delta)
        if small:
            stats["batches"] += 1
        for _, e, s in prepared:
            if e["kind"] == "file" and s["complete"]:
                stats["skipped"] += 1
                stats["bytes"] += e["size"]
        if not all(s["complete"] for s in states):
            msg, _ = await pipe.recv("layout")
            pending = await pipe.slow(_layout, prepared, msg["resets"])
            resumed = sum(off for _, _, off in pending)
            stats["resumed_bytes"] += resumed
            stats["bytes"] += resumed
            size = sum(e["size"] for _, e, _ in pending) - resumed
            async for page in _pages(pipe, size, delta, dst=file, entry=entry, offset=resumed):
                for pos, end, same in page:
                    if same:
                        await pipe.slow(file.reuse, entry, resumed + pos, end - pos)
                        stats["bytes"] += end - pos
                        stats["delta_bytes"] += end - pos
                        await progress()
                        continue
                    while pos < end:
                        meta, data = await pipe.recv("data")
                        if meta["offset"] != pos:
                            raise ValueError("unexpected block offset")
                        block = await io(unpack, meta, data)
                        if len(block) > end - pos:
                            raise ValueError("unexpected block length")
                        await io(_append, pending, pos, block)
                        pos += len(block)
                        await pipe.send("ack", offset=pos)
                        stats["bytes"] += len(block)
                        stats["wire_bytes"] += len(data)
                        stats.update(chunk_size=meta["chunk_size"], window=meta["window"])
                        measured += len(block)
                        await progress()
            await pipe.recv("commit")
            await pipe.slow(_commit, pending)
            await pipe.send("committed")
        stats["files"] += sum(e["kind"] == "file" for _, e, _ in prepared)
        await progress()
    finish, _ = await pipe.recv("finish")
    if not count or stats["bytes"] != stats["total"]:
        raise ValueError("invalid final size")
    await io(dst.cleanup)
    await job.report("done", sample=finish.get("sample"), **stats)
