"""Build a credential-free Skill archive for a specific public HTTPS origin."""

import argparse
from pathlib import Path
import re
from urllib.parse import urlsplit
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "skill" / "device-remote"
FILES = (
    "README.md",
    "SKILL.md",
    "scripts/remote.py",
    "scripts/transfer_cli.py",
    "TRANSFER.md",
    "scripts/folder_sync.py",
    "SYNC.md",
    "WORK.md",
    "scripts/work.py",
    "scripts/windesk_client.py",
    "scripts/visual_test.py",
    "WINDESK.md",
)


def build(origin, out):
    parts = urlsplit(origin)
    if (
        parts.scheme != "https"
        or not parts.hostname
        or parts.username is not None
        or parts.path not in ("", "/")
        or parts.query
        or parts.fragment
        or not re.fullmatch(r"[A-Za-z0-9.-]+(:[0-9]+)?", parts.netloc)
        or parts.port == 0
    ):
        raise ValueError("expected an HTTPS origin without credentials or path")
    base = "https://" + parts.netloc
    out.parent.mkdir(parents=True, exist_ok=True)
    with ZipFile(out, "w", ZIP_DEFLATED) as archive:
        # Preserve LF and POSIX executable mode even when the archive is built on Windows.
        entry = ZipInfo("device-remote/scripts/transfer")
        entry.create_system = 3
        entry.external_attr = 0o100755 << 16
        archive.writestr(entry, (SOURCE / "scripts/transfer").read_text(encoding="utf-8"))
        archive.write(SOURCE / "scripts/transfer.cmd", "device-remote/scripts/transfer.cmd")
        for name in FILES:
            text = (SOURCE / name).read_text(encoding="utf-8")
            if name == "scripts/remote.py":
                marker = 'DEFAULT_BASE = ""'
                if text.count(marker) != 1:
                    raise ValueError("missing or ambiguous server default")
                text = text.replace(marker, f'DEFAULT_BASE = "{base}"')
            if name.endswith(".py"):
                compile(text, name, "exec")
            text = text.replace("hub.example.com", parts.netloc)
            archive.writestr("device-remote/" + name, text)
        archive.writestr(
            "device-remote/scripts/folder_transport.py",
            (ROOT / "prototype/ws_remote/transfer.py").read_bytes(),
        )
    print(out)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", required=True)
    parser.add_argument("--output", type=Path, default=ROOT / "packaging" / "dist" / "device-remote.zip")
    args = parser.parse_args()
    build(args.server, args.output)
