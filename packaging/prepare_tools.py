"""Stage only the native Python and Node.js distributions. Downloads happen at build time."""

import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import sys
import tempfile
from urllib.parse import unquote, urlsplit
from urllib.request import urlopen

BASE = Path(__file__).resolve().parent


def verified(path, digest):
    if not path.is_file():
        return False
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest() == digest


def fetch(entry, cache):
    name = unquote(Path(urlsplit(entry["url"]).path).name)
    path = cache / name
    if not path.exists():
        with tempfile.TemporaryDirectory(dir=cache) as tmp:
            download = Path(tmp) / name
            with urlopen(entry["url"], timeout=120) as src, download.open("wb") as dest:
                shutil.copyfileobj(src, dest)
            if not verified(download, entry["sha256"]):
                raise ValueError(f"SHA256 mismatch: {name}")
            download.replace(path)
    elif not verified(path, entry["sha256"]):
        raise ValueError(f"SHA256 mismatch: {path}. Remove the damaged cache entry and rebuild.")
    return path


def prepare():
    arch = platform.machine().lower()
    target = sys.platform + "-" + {"amd64": "x86_64", "aarch64": "arm64"}.get(arch, arch)
    lock = json.loads((BASE / "runtimes.lock.json").read_text())
    if target not in lock or (sys.platform == "linux" and platform.libc_ver()[0] != "glibc"):
        raise SystemExit(f"No bundled runtime for {target} ({platform.libc_ver()[0]})")
    cache = Path(os.environ.get("TW_RUNTIME_CACHE", BASE / "dist/runtime-cache")).resolve()
    cache.mkdir(parents=True, exist_ok=True)
    pair = lock[target]
    key = hashlib.sha256(json.dumps(pair, sort_keys=True).encode()).hexdigest()[:16]
    out = BASE / "dist/toolchain" / target / key
    out.mkdir(parents=True, exist_ok=True)
    manifest = {"target": target, "files": {}, "versions": {}}
    for tool, entry in pair.items():
        path = fetch(entry, cache)
        manifest["files"][path.name] = entry["sha256"]
        manifest["versions"][tool] = path.name.split("-")[1].split("+")[0].removeprefix("v")
        shutil.copyfile(path, out / path.name)
    (out / "manifest.json").write_text(json.dumps(manifest, sort_keys=True))
    return out


if __name__ == "__main__":
    print(prepare())
