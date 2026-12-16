"""Test a packaged client and Skill on an isolated loopback Hub. No real devices or accounts."""

import argparse
import asyncio
import hashlib
import json
import os
import platform
from pathlib import Path
import secrets
import socket
import sys
import tempfile
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "prototype/ws_remote"))
import server
from tw_version import VERSION


async def smoke(binary, archive, root, *, session_zero=False):
    if session_zero:
        from execution_context import execution_context

        if execution_context().get("session_id") != 0:
            raise RuntimeError("--session-zero requires an existing Windows Session 0 test environment")
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        options = ("--no-browser", "--web-port", str(port))
    else:
        options = ("--no-web",)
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

    async def command(*args):
        proc = await asyncio.create_subprocess_exec(
            sys.executable,
            "-I",
            "-X",
            "utf8",
            str(cli),
            "--base",
            url,
            "--json",
            *args,
            cwd=root,
            env=env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            out, err = await asyncio.wait_for(proc.communicate(), 70 if args[:2] == ("transfer", "wait") else 20)
        finally:
            if proc.returncode is None:
                proc.kill()
                await proc.wait()
        if proc.returncode:
            raise RuntimeError((err or out).decode(errors="replace")[:600])
        return json.loads(out)

    async def work(*args):
        return await command("work", *args)

    web = await asyncio.start_server(api.handle, "127.0.0.1", 0)
    url = "http://127.0.0.1:%d" % web.sockets[0].getsockname()[1]
    async with web, server.ws_serve(hub.device_handler, "127.0.0.1", 0) as ws_server:
        target = str(root / "sample.py")
        sample = root / "source.py"
        sample.write_text("import time\ntime.sleep(3)\nprint('smoke-ok')\n")
        python = "python" if os.name == "nt" else "python3"
        shell = {"win32": "powershell", "darwin": "zsh"}.get(sys.platform, "bash")
        filename = "test suite.ps1" if os.name == "nt" else "test suite"
        script = root / filename
        script.write_text("Write-Output $args[0]\n" if os.name == "nt" else 'printf "%s\\n" "$1"\n')
        cfg = root / "local.json"
        cfg.write_text(
            json.dumps(
                dict(
                    device_id=did,
                    key=key,
                    allowlist=[python, shell, "node", "npm", "npx", "pip"],
                    allowed_roots=[str(root)],
                    server_url="ws://127.0.0.1:%d" % ws_server.sockets[0].getsockname()[1],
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
        client_env["TW_STUN_URL"] = ""
        client_env["PATH"] = ""
        check = await asyncio.create_subprocess_exec(
            str(binary), "--runtime-check", cwd=root, env=client_env, stdout=asyncio.subprocess.PIPE
        )
        output, _ = await asyncio.wait_for(check.communicate(), 180)
        if check.returncode:
            raise RuntimeError("Offline runtime check failed")
        versions = json.loads(output)
        print("PASS offline runtime check", versions, flush=True)
        client = await asyncio.create_subprocess_exec(
            str(binary), "--config", str(cfg), *options, "--once", cwd=root, env=client_env
        )
        try:
            for _ in range(1200):
                if did in hub.conns:
                    break
                if client.returncode is not None:
                    raise RuntimeError("client exited before handshake")
                await asyncio.sleep(0.1)
            if did not in hub.conns or hub.conns[did].info.get("client_version") != VERSION:
                raise RuntimeError(f"client offline or unexpected build version (expected {VERSION})")
            if not hub.conns[did].info.get("file_p2p"):
                raise RuntimeError("The release package did not load the WebRTC dependencies")
            if sys.platform == "win32":
                code, result = await hub.windesk(did, {"op": "status"}, 1)
                expected = "waiting" if session_zero else "unavailable"
                if code != 200 or not result.get("installed") or result.get("state") != expected:
                    raise RuntimeError(f"Expected WinDesk state {expected}")
                if session_zero:
                    info = hub.conns[did].info
                    if info["execution"]["session_id"] != 0 or info["windesk"]["interactive"]:
                        raise RuntimeError("Unexpected desktop capabilities in Session 0")
                    reader, writer = await asyncio.open_connection("127.0.0.1", port)
                    try:
                        writer.write(
                            f"GET /api/local/info HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode()
                        )
                        await writer.drain()
                        header = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
                        body = json.loads(await asyncio.wait_for(reader.read(), 5))
                        if b" 200 " not in header or body["windesk"]["assistant"] != "waiting":
                            raise RuntimeError("Local UI does not report a waiting assistant")
                    finally:
                        writer.close()
                        await writer.wait_closed()
                    print("PASS Session 0, local UI and Hub waiting for assistant")
            capabilities = (await command("context", did))["cli"]
            if capabilities["preferred"] != shell or capabilities["python"] != python:
                raise RuntimeError(f"Unexpected CLI capabilities: {capabilities}")
            if capabilities.get("enabled") != sorted([python, "node", "npm", "npx", "pip"]):
                raise RuntimeError(f"Unexpected enabled runtimes: {capabilities}")
            for app in ("node", "npm", "npx", "pip"):
                output = await command("exec", did, "--", app, "--version")
                if not output["stdout"].strip().startswith(versions[app]):
                    raise RuntimeError(f"Unexpected {app}: {output}")
            js = root / "test node.mjs"
            js.write_text("console.log(process.argv[2]);")
            script_result = await command("exec", "--script", did, "--", str(js), "JS & spaces")
            if script_result["stdout"].strip() != "JS & spaces":
                raise RuntimeError(f"Node script failed: {script_result}")
            print("PASS bundled CLI via Hub with empty PATH")
            literal = "spaces & $HOME ; *"
            echo = await command("exec", "--shell", "auto", did, "--", str(script), literal)
            if echo["stdout"].strip() != literal:
                raise RuntimeError("Shell changed the script argument")
            argv = [str(sample.with_name("argv.py")), "", "x y", 'a"b', "中文"]
            Path(argv[0]).write_text("import json,sys;print(json.dumps(sys.argv[1:]))")
            passed = await command("exec", "--script", "--argv-json", json.dumps(argv), did)
            if json.loads(passed["stdout"]) != argv[1:]:
                raise RuntimeError("Script arguments changed")
            print(f"PASS preferred shell {shell}, Python and JSON argv")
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
            # A second packaged, unprivileged client. Both endpoints use temporary roots.
            peer_id, peer_key = hub.create_device("other-client", "fixture", 1)
            peer_cfg = root / "peer.json"
            peer_cfg.write_text(json.dumps(dict(
                device_id=peer_id, key=peer_key, allowed_roots=[str(root)], allowlist=[],
                server_url="ws://127.0.0.1:%d" % ws_server.sockets[0].getsockname()[1],
            )))
            peer_cfg.chmod(0o600)
            peer = await asyncio.create_subprocess_exec(
                str(binary), "--config", str(peer_cfg), "--no-web", "--once", cwd=root, env=client_env
            )
            try:
                for _ in range(1200):
                    if peer_id in hub.conns or peer.returncode is not None:
                        break
                    await asyncio.sleep(0.1)
                if peer_id not in hub.conns:
                    raise RuntimeError("Second packaged device offline")
                data = os.urandom(2 * 1024 * 1024 + 11)
                (root / "binary fixture").write_bytes(data)
                for mode in ("relay", "direct"):
                    submitted = await command("transfer", "--route", mode, did + ":binary fixture", peer_id + ":" + mode)
                    tid = submitted["transfers"][0]["id"]
                    done = await command("transfer", "wait", tid, "--timeout", "50")
                    if not done["verified"] or (root / mode).read_bytes() != data:
                        raise RuntimeError("Transfer failed " + mode)
                    if (mode == "direct") != (done["relay_bytes"] == 0):
                        raise RuntimeError("Unexpected route")
                    if mode == "direct" and (sys.platform != "darwin" or int(platform.mac_ver()[0].split(".")[0]) >= 15):
                        if done["diagnostics"].get("transport") != "quic" or not done["diagnostics"].get("quic_path"):
                            raise RuntimeError(f"Packaged QUIC unavailable {done['diagnostics']}")
                    print("PASS packaged transfer", done["route"], done["bytes"], done["relay_bytes"],flush=True)
                # Modify one byte without shifting the rest of the file.
                changed = bytes([data[0] ^ 1]) + data[1:]
                (root / "binary fixture").write_bytes(changed)
                updates = await command("transfer", "--route", "direct", "--overwrite",
                                        did + ":binary fixture", peer_id + ":direct")
                done = await command("transfer", "wait", updates["transfers"][0]["id"], "--timeout", "50")
                if (not done["verified"] or (root / "direct").read_bytes() != changed or
                        done["wire_bytes"] != 65536 or done["delta_bytes"] != len(data) - 65536):
                    raise RuntimeError("Packaged delta transfer failed")
                print("PASS packaged delta", done["wire_bytes"], done["diagnostics"], flush=True)
            finally:
                if peer_id in hub.conns:
                    await hub.conns[peer_id].ws.close()
                try:
                    await asyncio.wait_for(peer.wait(), 10)
                except asyncio.TimeoutError:
                    peer.terminate()
                    await peer.wait()
        finally:
            await hub.file_jobs.close()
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
    parser.add_argument(
        "--session-zero",
        action="store_true",
        help="Test a Windows background client without opening a desktop",
    )
    args = parser.parse_args()
    # Shared Windows TEMP directories may allow other users to replace children.
    # Keep the isolated device profile under the current account on that platform.
    with tempfile.TemporaryDirectory(dir=Path.home() if os.name == "nt" else None) as folder:
        asyncio.run(
            smoke(
                args.binary.resolve(),
                args.skill.resolve(),
                Path(folder).resolve(),
                session_zero=args.session_zero,
            )
        )
