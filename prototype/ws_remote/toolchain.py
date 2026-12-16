"""Offline, per-user Python and Node runtimes for packaged devices."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import zipfile

from exec_server import private_directory, user_data_dir


def bundle():
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS) / "toolchain"
    return None


def versions():
    source = bundle()
    return json.loads((source / "manifest.json").read_bytes())["versions"] if source else {}


def unpack(archive, digest, stage):
    with archive.open("rb") as data:
        if hashlib.file_digest(data, "sha256").hexdigest() != digest:
            raise ValueError(f"Invalid embedded archive: {archive.name}")
        data.seek(0)
        if archive.suffix == ".zip":
            with zipfile.ZipFile(data) as z:
                z.extractall(stage)
        else:
            with tarfile.open(fileobj=data) as t:
                t.extractall(stage, filter="data")
    if archive.name.startswith("node-"):
        next(stage.glob("node-v*")).rename(stage / "node")


class Toolchain:
    def __init__(self, root, manifest):
        self.versions = manifest["versions"]
        win = os.name == "nt"
        py = root / "python" / ("python.exe" if win else "bin/python3")
        node = root / "node" / ("node.exe" if win else "bin/node")
        npm = root / "node" / ("node_modules" if win else "lib/node_modules") / "npm/bin"
        self.paths = [str(py.parent), str(node.parent)]
        self.commands = {
            "python": (str(py),),
            "python3": (str(py),),
            "pip": (str(py), "-m", "pip"),
            "pip3": (str(py), "-m", "pip"),
            "node": (str(node),),
            "npm": (str(node), str(npm / "npm-cli.js")),
            "npx": (str(node), str(npm / "npx-cli.js")),
        }
        for path in (py, node, npm / "npm-cli.js", npm / "npx-cli.js"):
            if not path.is_file():
                raise FileNotFoundError(path)

    def environment(self, env):
        env = env.copy()
        env["PATH"] = os.pathsep.join(self.paths + ([env["PATH"]] if env.get("PATH") else []))
        for name in ("PYTHONHOME", "PYTHONPATH", "VIRTUAL_ENV"):
            env.pop(name, None)
        if sys.platform == "linux" and getattr(sys, "frozen", False):
            env.pop("LD_LIBRARY_PATH", None)
            if env.get("LD_LIBRARY_PATH_ORIG"):
                env["LD_LIBRARY_PATH"] = env["LD_LIBRARY_PATH_ORIG"]
        env["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
        env["NPM_CONFIG_UPDATE_NOTIFIER"] = "false"
        return env

    def check(self):
        env = self.environment(os.environ)

        def run(*argv):
            return subprocess.check_output(argv, env=env, text=True, timeout=90).strip()

        result = {
            name: run(*self.commands[name], "--version")
            for name in ("python", "pip", "node", "npm", "npx")
        }
        for name, expected in self.versions.items():
            if result[name].removeprefix("Python ").removeprefix("v") != expected:
                raise RuntimeError(f"Unexpected {name}: {result[name]}")
        run(*self.commands["python"], "-I", "-c", "import ssl,sqlite3,venv,ctypes")
        with tempfile.TemporaryDirectory() as tmp:
            run(*self.commands["python"], "-I", "-m", "venv", tmp)
            py = Path(tmp) / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
            result["venv"] = run(str(py), "-I", "-m", "pip", "--version").split(" from ")[0]
        result["pip"] = result["pip"].split(" from ")[0]
        return result


def install(source, cache):
    contents = (source / "manifest.json").read_bytes()
    manifest = json.loads(contents)
    private_directory(cache)
    root = cache / hashlib.sha256(contents).hexdigest()[:16]
    if not root.exists():
        with tempfile.TemporaryDirectory(dir=cache) as tmp:
            stage = Path(tmp)
            for name, digest in manifest["files"].items():
                unpack(source / name, digest, stage)
            Toolchain(stage, manifest)
            try:
                stage.rename(root)
            except OSError:
                if not root.is_dir():
                    raise
    return Toolchain(root, manifest)


def bundled_tools():
    source = bundle()
    if source is None:
        return None
    home = user_data_dir()
    private_directory(home)
    return install(source, home / "runtimes")
