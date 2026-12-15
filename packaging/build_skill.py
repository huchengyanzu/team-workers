"""Build a credential-free Skill archive for a specific public HTTPS origin."""
import argparse
from pathlib import Path
import re
from urllib.parse import urlsplit
from zipfile import ZipFile, ZIP_DEFLATED

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "skill" / "device-remote"
FILES = ("README.md", "SKILL.md", "scripts/remote.py")


def build(origin, out):
    parts = urlsplit(origin)
    if (parts.scheme != "https" or not parts.hostname or parts.username is not None
            or parts.path not in ("", "/") or parts.query or parts.fragment
            or not re.fullmatch(r"[A-Za-z0-9.-]+(:[0-9]+)?", parts.netloc)
            or parts.port == 0):
        raise ValueError("expected an HTTPS origin without credentials or path")
    base = "https://" + parts.netloc
    out.parent.mkdir(parents=True, exist_ok=True)
    with ZipFile(out, "w", ZIP_DEFLATED) as archive:
        for name in FILES:
            text = (SOURCE / name).read_text(encoding="utf-8")
            if name.endswith(".py"):
                marker = 'DEFAULT_BASE = ""'
                if text.count(marker) != 1:
                    raise ValueError("missing or ambiguous server default")
                text = text.replace(marker, f'DEFAULT_BASE = "{base}"')
                compile(text, name, "exec")
            text = text.replace("hub.example.com", parts.netloc)
            archive.writestr("device-remote/" + name, text)
    print(out)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", required=True)
    args = parser.parse_args()
    build(args.server, ROOT / "packaging" / "dist" / "device-remote.zip")
