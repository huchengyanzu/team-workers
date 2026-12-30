"""Prepare verified, offline per-architecture runtime archives for the Rust device."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import tarfile
import tempfile
import zipfile
import json
import hashlib
import gzip
import copy
from prepare_tools import BASE, fetch

TARGETS = {
    "aarch64-apple-darwin": "darwin-arm64",
    "x86_64-apple-darwin": "darwin-x86_64",
    "x86_64-pc-windows-gnu": "win32-x86_64",
    "x86_64-unknown-linux-gnu": "linux-x86_64",
    "aarch64-unknown-linux-gnu": "linux-arm64",
}


def normalize(info):
    info.uid = info.gid = info.mtime = 0
    info.uname = info.gname = ""
    info.pax_headers = {}
    info.mode = 0o755 if info.isdir() or info.mode & 0o111 else 0o644
    return info


def build(target, out):
    key = TARGETS[target]
    pair = json.loads((BASE / "runtimes.lock.json").read_text())[key]
    cache = Path(os.environ.get("TW_RUNTIME_CACHE", BASE / "dist/runtime-cache")).resolve()
    cache.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out) as temp:
        versions = {}
        archive = Path(temp) / "runtime.tar.gz"
        # Stream the verified members directly. Linux terminfo contains names
        # which collide on case-insensitive macOS volumes.
        with gzip.GzipFile(str(archive), "wb", compresslevel=5, mtime=0) as gz, tarfile.open(fileobj=gz, mode="w|") as dst:
            for tool, entry in pair.items():
                path = fetch(entry, cache)
                versions[tool] = path.name.split("-")[1].split("+")[0].removeprefix("v")
                if path.suffix == ".zip":
                    with zipfile.ZipFile(path) as z:
                        for item in z.infolist():
                            if item.is_dir():
                                continue
                            info = tarfile.TarInfo("node/" + item.filename.split("/", 1)[1])
                            info.size = item.file_size
                            with z.open(item) as src:
                                dst.addfile(info, src)
                else:
                    with tarfile.open(path, mode="r|*") as src:
                        for item in src:
                            info = normalize(copy.copy(item))
                            if tool == "node":
                                info.name = "node/" + info.name.partition("/")[2]
                            if info.islnk() and tool == "node":
                                info.linkname = "node/" + info.linkname.partition("/")[2]
                            if not (info.isfile() or info.isdir() or info.islnk() or info.issym()):
                                raise ValueError(info.name)
                            dst.addfile(info, src.extractfile(item) if item.isfile() else None)
        with archive.open("rb") as f:
            sha = hashlib.file_digest(f, "sha256").hexdigest()
        archive.replace(out / (target + ".tar.gz"))
        (out / (target + ".json")).write_text(json.dumps(dict(versions=versions, sha256=sha)))
        print(target, versions, sha, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=BASE.parent / "target/runtime-bundles")
    parser.add_argument("--target", choices=TARGETS)
    args = parser.parse_args()
    args.output.mkdir(exist_ok=True, parents=True)
    with ThreadPoolExecutor(3) as pool:
        list(pool.map(lambda t: build(t, args.output), [args.target] if args.target else TARGETS))
