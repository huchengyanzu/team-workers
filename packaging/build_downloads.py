"""Assemble a credential-free Rust download directory on macOS.

The Rust device ships with offline Python and Node.js distributions.
"""
import argparse
import hashlib
import json
from pathlib import Path
import mmap
import plistlib
import shutil
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
PACK = ROOT / "packaging"
ASSETS = PACK / "native"
CATALOG = json.loads((ROOT / "native/hub/src/downloads.json").read_text())
TARGETS = {"mac": "aarch64-apple-darwin", "intel": "x86_64-apple-darwin",
           "linux-x64": "x86_64-unknown-linux-gnu", "linux-arm64": "aarch64-unknown-linux-gnu",
           "windows-x64": "x86_64-pc-windows-gnu"}


def run(*argv):
    subprocess.run(argv, check=True)


def digest(path):
    with path.open('rb') as fp:
        return hashlib.file_digest(fp, "sha256").hexdigest()


def copy(src, dst, mode=0o644):
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, dst)
    dst.chmod(mode)
    return dst


def sign(path):
    run("codesign", "--force", "--sign", "-", "--timestamp=none", path)
    run("codesign", "--verify", "--all-architectures", "--strict", path)


def package(folder, output, app=False):
    # Only files explicitly copied by this script can be included.
    if not app:
        copy(ROOT / "LICENSE", folder / "LICENSE")
        manifest = "".join(f"{digest(p)}  {p.relative_to(folder)}\n"
                           for p in sorted(folder.rglob("*")) if p.is_file())
        (folder / "SHA256SUMS").write_text(manifest)
    with zipfile.ZipFile(output, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        for path in sorted(folder.rglob("*")):
            if path.is_symlink() or path.name in ("device.json", "config.local.json", ".env"):
                raise ValueError(f"unsafe package input: {path}")
            arc = str(path.relative_to(folder.parent))
            if path.is_dir():
                entry = zipfile.ZipInfo(arc + "/")
                entry.external_attr = (0o40755 << 16) | 0x10
                z.writestr(entry, b"")
            else:
                item = zipfile.ZipInfo(arc)
                item.create_system = 3
                item.external_attr = (0o100755 if path.stat().st_mode & 0o111 else 0o100644) << 16
                item.compress_type = zipfile.ZIP_DEFLATED
                z.writestr(item, path.read_bytes())
    with zipfile.ZipFile(output) as z:
        if z.testzip() is not None:
            raise ValueError(f"corrupt archive: {output}")


def verify_device(binary, triple, runtimes):
    # Refuse a stale thin build or a device compiled for another runtime archive.
    metadata = (runtimes / (triple + ".json")).read_bytes()
    payload = runtimes / (triple + ".tar.gz")
    if digest(payload) != json.loads(metadata)["sha256"]:
        raise ValueError(f"corrupt runtime: {triple}")
    with binary.open("rb") as fp, mmap.mmap(fp.fileno(), 0, access=mmap.ACCESS_READ) as image:
        with payload.open("rb") as src:
            start = image.find(src.read(256))
        if (start < 0 or image.find(metadata) < 0
                or hashlib.sha256(image[start:start + payload.stat().st_size]).hexdigest() != json.loads(metadata)["sha256"]):
            raise ValueError(f"rebuild {binary} with TW_RUNTIME_DIR={runtimes}")


def mac_app(mac, temp):
    app = temp / "team-workers-device.app"
    contents = app / "Contents"
    copy(mac, contents / "MacOS/team-workers-device-mac", 0o755)
    copy(PACK / "icon.icns", contents / "Resources/icon.icns")
    version = subprocess.check_output([mac, "--version"], text=True).split()[-1]
    (contents / "Info.plist").write_bytes(plistlib.dumps({
        "CFBundleIdentifier": "com.teamworkers.device", "CFBundlePackageType": "APPL",
        "CFBundleExecutable": "team-workers-device-mac", "CFBundleIconFile": "icon.icns",
        "CFBundleDisplayName": "team-workers 设备端 (Rust)", "CFBundleName": "team-workers Device",
        "CFBundleShortVersionString": version, "CFBundleVersion": "17",
        "NSLocalNetworkUsageDescription": "开启局域网直连后，发布本机服务并接受已授权控制端的加密连接。",
        "NSBonjourServices": ["_tw-control._udp"],
        "CFBundleInfoDictionaryVersion": "6.0", "LSMinimumSystemVersion": "11.0",
    }))
    sign(app)
    return app


def assemble(out, temp, target, assist, runtimes):
    def binary(key, kind):
        triple = TARGETS[key]
        release = target / triple / "release"
        if key == "mac" and not release.exists():
            release = target / "release"
        return release / ("team-workers-" + kind + (".exe" if key == "windows-x64" else ""))

    def universal(kind, dst):
        run("lipo", "-create", binary("mac", kind), binary("intel", kind), "-output", dst)
        if set(subprocess.check_output(["lipo", "-archs", dst], text=True).split()) != {"x86_64", "arm64"}:
            raise ValueError("incomplete universal binary")
        dst.chmod(0o755)
        sign(dst)
        return dst

    for key, triple in TARGETS.items():
        verify_device(binary(key, "device"), triple, runtimes)
    mac = universal("device", out / "team-workers-rust-mac")
    client = universal("client", temp / "client")
    app = mac_app(mac, temp)
    package(app, out / "team-workers-rust-macos.app.zip", app=True)
    copy(binary("windows-x64", "device"), out / "team-workers-rust-win.exe", 0o755)
    copy(assist, out / "team-workers-rust-assist.exe", 0o755)
    linux = temp / "team-workers-linux"
    nas = temp / "team-workers-nas"
    for key, arch, uname in (("linux-x64", "amd64", "x86_64"), ("linux-arm64", "arm64", "aarch64")):
        device = copy(binary(key, "device"), out / ("team-workers-rust-" + key), 0o755)
        copy(device, linux / "bin" / uname / "team-workers-device", 0o755)
        copy(device, nas / "bin" / arch / "team-workers-device", 0o755)
    for file in ("team-workers.desktop", "README.md"):
        copy(ASSETS / "linux" / file, linux / file)
    copy(PACK / "linux/team-workers-device.png", linux / "team-workers-device.png")
    package(linux, out / "team-workers-rust-linux-desktop.zip")
    for file in ("Dockerfile", "compose.yaml", ".dockerignore", "README.md", "device.example.json"):
        copy(ASSETS / "nas" / file, nas / file)
    package(nas, out / "team-workers-rust-nas.zip")
    skill = temp / "device-remote"
    (skill / "scripts").mkdir(parents=True)
    for file in ("README.md", "SKILL.md", "config.example.json"):
        copy(ASSETS / "skill" / file, skill / file)
    copy(client, skill / "bin/macos/team-workers-client", 0o755)
    for key in ("windows-x64", "linux-x64", "linux-arm64"):
        src = binary(key, "client")
        copy(src, skill / "bin" / key / src.name, 0o755)
    package(skill, out / "device-remote-rust.zip")
    expected = {item["file"] for item in CATALOG if item["kind"] != "suite"}
    if {p.name for p in out.iterdir()} != expected:
        raise ValueError("catalog mismatch")
    for file in sorted(expected):
        path = out / file
        path.chmod(0o755 if path.stat().st_mode & 0o111 else 0o644)
        (out / (file + ".sha256")).write_text(f"{digest(path)}  {file}\n")
        print(file, path.stat().st_size)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", type=Path, default=ROOT / "target")
    parser.add_argument("--runtimes", type=Path, default=ROOT / "target/runtime-bundles")
    parser.add_argument("--assist", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    if args.output.exists():
        parser.error("use a new output directory")
    with tempfile.TemporaryDirectory(dir=args.output.parent) as path:
        dest = Path(path) / "downloads"
        dest.mkdir()
        assemble(dest, Path(path), args.target_dir, args.assist, args.runtimes)
        dest.rename(args.output)


if __name__ == "__main__":
    main()
