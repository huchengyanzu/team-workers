"""Assemble a clean Hub update without environment, state, or stale clients."""
import argparse
from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "prototype" / "ws_remote"
MODULES = ("server", "transfer_jobs", "transfer_paths", "plans", "windesk_protocol", "workflows", "recipes", "tw_version", "user_store", "assist", "mailer", "security")
ASSETS = ("admin.html", "work.html", "assist.html", "login.html", "theme.css", "favicon.png")
WINDOWS = ("windows-setup.ps1", "windows-launch.ps1", "windows-assist.ps1")


def build(output):
    files = {name + ".py": SOURCE / (name + ".py") for name in MODULES}
    files.update({"ui/" + name: SOURCE / "ui" / name for name in ASSETS})
    files.update({"ui/downloads/" + name: ROOT / "packaging" / name for name in WINDOWS})
    files["requirements.txt"] = ROOT / "requirements.txt"
    output.parent.mkdir(parents=True, exist_ok=True)
    with ZipFile(output, "w", ZIP_DEFLATED) as z:
        for name, src in files.items():
            data = src.read_bytes()
            if name.endswith(".py"):
                compile(data, name, "exec")
            z.writestr(name, data)
    print(output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "packaging/dist/team-workers-hub.zip")
    build(parser.parse_args().output)
