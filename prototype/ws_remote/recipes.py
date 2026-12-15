"""Device-local, versioned build and test recipes. Never accept command text from a workflow."""

import hashlib
import json
import re
from pathlib import Path

NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")


def _entries(cfg):
    entries = cfg.get("recipes") or {}
    if not isinstance(entries, dict) or len(entries) > 64:
        return
    for name, entry in entries.items():
        if not NAME.fullmatch(name) or name == "health" or not isinstance(entry, dict):
            continue
        cmd = entry.get("command")
        if (
            not isinstance(cmd, list)
            or not cmd
            or not all(isinstance(a, str) and "\0" not in a for a in cmd)
        ):
            continue
        if set(entry) - {"command", "version", "script_sha256", "timeout", "repeatable"}:
            continue
        version, limit = entry.get("version", "1"), entry.get("timeout", 3600)
        if not isinstance(version, str) or not NAME.fullmatch(version):
            continue
        if type(limit) != int or not 1 <= limit <= 86400:
            continue
        digest = hashlib.sha256(json.dumps(entry, sort_keys=True).encode()).hexdigest()
        spec = {
            "version": version,
            "digest": digest,
            "repeatable": entry.get("repeatable") is True,
            "timeout": limit,
        }
        checks = entry.get("script_sha256")
        if isinstance(checks, dict) and len(checks) == 1:
            path, checksum = next(iter(checks.items()))
            if (
                path in cmd
                and Path(path).is_absolute()
                and isinstance(checksum, str)
                and re.fullmatch("[0-9a-f]{64}", checksum)
            ):
                spec["artifact"] = {"path": path, "sha256": checksum}
        yield name, spec


def recipe_catalog(cfg):
    return dict(_entries(cfg))


def resolve_recipe(cfg, arguments):
    name = arguments.get("recipe")
    spec = recipe_catalog(cfg).get(name) if isinstance(name, str) else None
    if not spec or spec["digest"] != arguments.get("digest"):
        raise ValueError("recipe missing or changed")
    entry = cfg["recipes"][name]
    argv = list(entry["command"])
    if "script_sha256" in entry:
        # Match an absolute script parameter. Its digest is part of the approved recipe.
        checks = entry["script_sha256"]
        if not isinstance(checks, dict) or not checks:
            raise ValueError("invalid script checksums")
        for filename, checksum in checks.items():
            path = Path(filename)
            if filename not in argv or not path.is_absolute() or path.is_symlink() or not path.is_file():
                raise ValueError("invalid script path")
            with path.open("rb") as f:
                digest = hashlib.sha256()
                for chunk in iter(lambda: f.read(65536), b""):
                    digest.update(chunk)
            if digest.hexdigest() != checksum:
                raise ValueError("script checksum changed")
    return {"command": argv, "timeout": spec["timeout"], "mode": "current"}
