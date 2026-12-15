"""Test a packaged client and Skill on an isolated loopback Hub. No real devices or accounts."""

import argparse
import asyncio
import hashlib
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "prototype/ws_remote"))
import server
from tw_version import VERSION


async def smoke(binary, archive, root):
    token = secrets.token_hex(24)
    db = str(root / "local.sqlite")
    server.ensure_admin(db, "local-qa", None)
    server.US.migrate_legacy_admin(db, token)
    hub = server.Hub(db, "")
    api = server.HttpApi(hub, db, "")
    did, key = hub.create_device("test-client", "fixture", 1)
    with ZipFile(archive) as bundle:
        bundle.extractall(root)
    cli = root / "device-remote/scripts/remote.py"
    env = dict(
        os.environ,
        HOME=str(root),
        USERPROFILE=str(root),
        REMOTE_TOKEN=token,
        no_proxy="127.0.0.1",
        PYINSTALLER_RESET_ENVIRONMENT="1",
    )

    async def work(*args):
        proc = await asyncio.create_subprocess_exec(
            sys.executable,
            "-I",
            str(cli),
            "--base",
            url,
            "--json",
            "work",
            *args,
            cwd=root,
            env=env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            out, err = await asyncio.wait_for(proc.communicate(), 20)
        finally:
            if proc.returncode is None:
                proc.kill()
                await proc.wait()
        if proc.returncode:
            raise RuntimeError(err.decode(errors="replace")[:220])
        return json.loads(out)

    web = await asyncio.start_server(api.handle, "127.0.0.1", 0)
    url = "http://127.0.0.1:%d" % web.sockets[0].getsockname()[1]
    async with web, server.ws_serve(hub.device_handler, "127.0.0.1", 0) as socket:
        target = str(root / "sample.py")
        sample = root / "source.py"
        sample.write_text("import time\ntime.sleep(3)\nprint('smoke-ok')\n")
        python = "python" if os.name == "nt" else "python3"
        cfg = root / "local.json"
        cfg.write_text(
            json.dumps(
                dict(
                    device_id=did,
                    key=key,
                    allowlist=[python],
                    allowed_roots=[str(root)],
                    server_url="ws://127.0.0.1:%d" % socket.sockets[0].getsockname()[1],
                    recipes={
                        "sample": {
                            "version": "1",
                            "command": [python, target],
                            "script_sha256": {target: hashlib.sha256(sample.read_bytes()).hexdigest()},
                        }
                    },
                )
            )
        )
        cfg.chmod(0o600)
        client_env = env.copy()
        client_env.pop("REMOTE_TOKEN")
        client = await asyncio.create_subprocess_exec(
            str(binary), "--config", str(cfg), "--no-web", "--once", cwd=root, env=client_env
        )
        try:
            for _ in range(250):
                if did in hub.conns:
                    break
                if client.returncode is not None:
                    raise RuntimeError("client exited before handshake")
                await asyncio.sleep(0.1)
            if did not in hub.conns or hub.conns[did].info.get("client_version") != VERSION:
                raise RuntimeError("client offline or unexpected build version")
            if sys.platform == "win32":
                code, result = await hub.windesk(did, {"op": "status"}, 1)
                if code != 200 or not result.get("installed") or result.get("state") != "unavailable":
                    raise RuntimeError("WinDesk must be installed but inactive in --no-web mode")
            args = ("batch", "sample", did, "--key", "smoke", "--artifact", str(sample))
            started = asyncio.get_running_loop().time()
            run = await work(*args)
            elapsed = asyncio.get_running_loop().time() - started
            rid = run["id"]
            if (await work(*args))["id"] != rid:
                raise RuntimeError("duplicate workflow on submission retry")
            first = await work("show", rid)
            if first["state"] not in ("waiting", "running"):
                raise RuntimeError("expected a live job after CLI exit")
            result = await work("show", rid, "--wait")
            step = result["steps"][0]
            if result["state"] != "ok" or step["output"]["stdout"].strip() != "smoke-ok":
                raise RuntimeError("packaged workflow error")
            if (await work("events"))["events"][-1]["kind"] != "ok":
                raise RuntimeError("missing completion event")
            print(f"PASS version={VERSION}, submit={elapsed:.2f}s, replay, async output, event")
        finally:
            await hub.workflows.close()
            if did in hub.conns:
                await hub.conns[did].ws.close()
            try:
                await asyncio.wait_for(client.wait(), 5)
            except asyncio.TimeoutError:
                client.terminate()
                await client.wait()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("skill", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        asyncio.run(smoke(args.binary.resolve(), args.skill.resolve(), Path(folder).resolve()))
