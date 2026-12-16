"""Build the device's single-platform QUIC helper, printing its path on stdout."""
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def build():
    out = ROOT / "packaging/dist/quic"
    out.mkdir(parents=True, exist_ok=True)
    binary = out / ("team-workers-quic.exe" if os.name == "nt" else "team-workers-quic")
    prebuilt = os.environ.get("TW_QUIC_PREBUILT")
    if prebuilt:
        # Trusted cross-build output, used only at packaging time.
        source = Path(prebuilt).resolve(strict=True)
        if source != binary:
            shutil.copy2(source, binary)
    elif sys.platform == "darwin":
        subprocess.run(["swiftc", "-O", "-target", platform.machine() + "-apple-macosx15.0",
                        str(ROOT / "native/quic-apple/main.swift"), "-o", str(binary)],
                       check=True, stdout=sys.stderr)
    else:
        subprocess.run(["cargo", "build", "--locked", "--release", "--target-dir", str(out)],
                       cwd=ROOT / "native/quic-rust", check=True, stdout=sys.stderr)
        shutil.copy2(out / "release" / binary.name, binary)
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise RuntimeError("Missing executable QUIC helper")
    return binary


if __name__ == "__main__":
    print(build())
