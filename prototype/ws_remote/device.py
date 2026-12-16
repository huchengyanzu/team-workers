#!/usr/bin/env python3
"""WebSocket 远程控制设备端原型。

职责：读本地配置（server_url + device_id + key）→ 连服务端 WebSocket → 启动即上线 →
收到 command 帧后调用本地 exec_server 的 McpServer.dispatch() 执行（复用现有 4 工具与
三平台分支）→ 把结果回传。断线指数退避重连，心跳保活。

配置示例（device.json）：
  {
    "server_url": "ws://127.0.0.1:8765",
    "device_id": "dev-xxxx",
    "key": "创建设备时下发的私钥",
    "display_name": "我的 Mac",
    "platform": "mac",
    "allowlist": ["echo", "pwd", "ls", "whoami", "cat", "sleep"]
  }

本文件是原型，不是产品。执行内核完全复用 prototype/exec_server.py，不重新实现工具。
"""

from __future__ import annotations

import asyncio
import argparse
import json
import webbrowser
import os
import platform
import subprocess
import sys
import time
from pathlib import Path

import websockets
from websockets.asyncio.client import connect as ws_connect

# 复用现有执行内核：源码运行时 exec_server.py 在上级 prototype/；
# PyInstaller 单文件打包时它作为数据文件解到 _MEIPASS 顶层，已在 sys.path。
_MEIPASS = getattr(sys, "_MEIPASS", None)
THIS_DIR = Path(_MEIPASS) if _MEIPASS else Path(__file__).resolve().parent
PROTOTYPE_DIR = THIS_DIR if _MEIPASS else THIS_DIR.parent
if str(PROTOTYPE_DIR) not in sys.path:
    sys.path.insert(0, str(PROTOTYPE_DIR))
from exec_server import (Executor, McpServer, check_parent_directories, private_directory, private_path,
                         user_data_dir, windows_trusted_path, write_private_text)  # noqa: E402
from device_health import sampler
import toolchain
import transfer_device
from windesk_protocol import TOOL
from windesk import WinDesk
from desktop_session import DesktopBroker, run_assistant
from tw_version import VERSION
from recipes import recipe_catalog, resolve_recipe
from device_web import DeviceState, DeviceWebApi  # noqa: E402
from transfer import transfer
from execution_context import execution_context, mode_error
from file_tools import FileTools  # noqa: E402
from docker_policy import DockerPolicy  # noqa: E402


def collect_info(desk=None) -> dict:
    info = {
        "client_version": VERSION,
        "transfer_version": 1,
        **transfer_device.capabilities(),
        "execution": execution_context(),
        "platform": platform.system(),
        "arch": platform.machine(),
        "hostname": platform.node(),
        "python": platform.python_version(),
    }
    if desk and desk.installed:
        info["windesk"] = desk.info(info["execution"])
    info["cpu_count"] = os.cpu_count()
    health, info["dependencies"] = sampler.snapshot()
    if versions := toolchain.versions():
        info["bundled"] = versions
        info["dependencies"] = {**info["dependencies"], "Python": True, "Node.js": True}
    info["health"] = health
    if "disk_free_bytes" in health:
        info["disk_free_gb"] = round(health["disk_free_bytes"] / 1024**3, 1)
    return info


def heartbeat_info(cfg, desk=None, executor=None):
    info = collect_info(desk) if desk else collect_info()
    if cfg.get("platform"):
        info["label"] = cfg["platform"]
    info["recipes"] = recipe_catalog(cfg)
    if executor is not None:
        info["cli"] = executor.cli_capabilities()
    return info


def build_server(allowlist: list[str] | None, desk=None):
    executor = Executor(allowlist=allowlist, toolchain=toolchain.bundled_tools())
    return McpServer(executor, windesk=(TOOL, desk.request) if desk and desk.installed else None)


async def run(state: DeviceState, once: bool = False) -> None:
    """连接主循环。配置热更新：device_web 保存配置后会关闭当前 ws，
    本循环感知 generation 变化后用新配置重连；执行内核随 allowlist 重建。"""
    backoff = 1.0
    server = None
    generation = None
    while True:
        cfg = dict(state.config)
        if not cfg.get("server_url") or not cfg.get("device_id") or not cfg.get("key"):
            state.status = "unconfigured"
            await asyncio.sleep(1.0 if not once else 0.2)
            if once:
                return
            continue
        desk = state.desk if cfg.get("policy_mode", "off") == "off" and not cfg.get("host_root") else None
        gen_at_start = state.generation
        if server is None or generation != gen_at_start:
            if server is not None:
                await asyncio.to_thread(server.executor.shutdown)
            server = await asyncio.to_thread(build_server, cfg.get("allowlist"), desk)
            generation = gen_at_start
        files = FileTools(cfg.get("allowed_roots") or [], virtual_root=cfg.get("host_root"))
        policy_mode = cfg.get("policy_mode") or "off"
        # 默认 off：完全不实例化策略，三端行为与引入本特性前逐字节一致
        # （不建审计目录、不写日志、不做任何路径映射之外的判断）。
        if policy_mode == "off":
            policy = None
        else:
            # audit_path 由 device.json（entrypoint 生成）提供，原样透传给 DockerPolicy；
            # 不回退到容器内 $HOME 临时层，保证审计随 /config 卷持久化。
            try:
                policy = DockerPolicy(policy_mode, audit_path=cfg.get("audit_path"))
            except Exception:
                state.status = "offline"
                state.error = "设备策略不可用，已暂停接收任务"
                if once:
                    return
                await asyncio.sleep(5)
                continue
        info = await asyncio.to_thread(heartbeat_info, cfg, desk, server.executor)
        state.status = "connecting"
        try:
            # proxy=None：显式禁用系统代理。设备直连公网服务端，不走本机代理；
            # 否则在设置了 HTTP(S)/SOCKS 代理的终端里，websockets 会读代理环境变量，
            # SOCKS 代理还需要未打包的 python-socks 依赖，导致启动即崩溃。
            async with ws_connect(cfg["server_url"], open_timeout=10,
                                  ping_interval=20, ping_timeout=20,
                                  proxy=None) as ws:
                if state.generation != gen_at_start:
                    continue
                state.conn = ws
                await ws.send(json.dumps({
                    "type": "auth", "device_id": cfg["device_id"], "key": cfg["key"],
                    "platform": cfg.get("platform", info["platform"]), "info": info,
                }, ensure_ascii=False))
                raw = await asyncio.wait_for(ws.recv(), timeout=10)
                ack = json.loads(raw)
                if not ack.get("ok"):
                    reason = ack.get("reason", "unknown")
                    state.status = "auth_failed"
                    state.error = reason
                    print("[device] auth 失败：%s；本地配置页保持可用，请在页面更新凭证后保存" % reason, flush=True)
                    state.conn = None
                    # 关键：不退出主循环。保留本地配置页，用户可进页面改私钥/设备ID并保存。
                    # 分段 sleep：用户一保存（generation 变化）立即重连，无需等满间隔；
                    # 未改动时每 10 秒才重试一次，避免快速刷屏。
                    backoff = 10.0
                    waited = 0.0
                    while waited < backoff and state.generation == gen_at_start:
                        await asyncio.sleep(0.5)
                        waited += 0.5
                else:
                    state.status = "online"
                    state.error = ""
                    print("[device] 已上线：%s（%s）" % (cfg["device_id"], cfg["server_url"]), flush=True)
                    backoff = 1.0

                    async def heartbeat():
                        while True:
                            if isinstance(desk, DesktopBroker):
                                try:
                                    await asyncio.wait_for(desk.changed.wait(), timeout=20)
                                except asyncio.TimeoutError:
                                    pass
                                desk.changed.clear()
                            else:
                                await asyncio.sleep(20)
                            try:
                                await ws.send(json.dumps({
                                    "type": "heartbeat", "info": await asyncio.to_thread(heartbeat_info, cfg, desk, server.executor),
                                }, ensure_ascii=False))
                            except Exception:
                                return

                    active = set()

                    async def handle_command(msg):
                        task_id = msg.get("task_id")
                        tool = msg.get("tool")
                        arguments = msg.get("arguments") or {}
                        if not isinstance(arguments, dict):
                            # 畸形帧归一化为 {}：避免 .get 抛异常打断主循环；
                            # 同时让策略按空参判红（exec 无 command），不降级 allow 绕过。
                            arguments = {}

                        if tool == "windesk" and (not desk or not str(task_id).startswith("block-")):
                            await ws.send(json.dumps({"type":"result", "task_id":task_id,
                                                      "ok":False, "error":"WinDesk unavailable"}))
                            return
                        if tool == "start_job" and "recipe" in arguments:
                            try:
                                arguments = await asyncio.to_thread(resolve_recipe, cfg, arguments)
                            except (OSError, ValueError, TypeError):
                                await ws.send(json.dumps({"type": "result", "task_id": task_id,
                                    "ok": False, "error": "本地任务模板已变更或校验失败"}))
                                return

                        # ---- 设备端本地策略钩子（服务端无感；容器端异常 fail-closed）----
                        # 容器节点持有宿主 root，策略不可用时宁可拒绝/要求确认也不能放行：
                        # 任何异常/空返回都不得降级为 allow。三端 policy=None 不进此分支。
                        if policy is None:
                            verdict = {"action": "allow", "risk": "green"}
                        else:
                            try:
                                verdict = policy.check(tool, arguments)
                                if not isinstance(verdict, dict):
                                    raise ValueError("策略返回格式异常: %r" % (verdict,))
                            except Exception as exc:
                                # 策略异常绝不降级 allow：先签发一次性确认令牌按红级拦截；
                                # 连令牌都签不出时才直接 deny。
                                try:
                                    verdict = policy.issue_confirm_token(
                                        tool, arguments,
                                        "策略检查异常，按高危拦截: %s" % exc)
                                except Exception as exc2:
                                    verdict = {"action": "deny", "risk": "red",
                                               "reason": "策略异常且无法签发确认令牌，拒绝执行: %s" % exc2}
                        # 空 action 同样不得降级 allow：容器节点持有宿主 root，
                        # 策略结果缺失一律视为高危拦截（签令牌时已带 action，
                        # 此处仅防御 check 将来实现回归返回空 dict 的情况）。
                        action = verdict.get("action") or "deny"
                        result = None
                        if action not in ("allow", "ack_required", "confirm_required"):
                            result = {"ok": False,
                                      "error": verdict.get("reason") or "策略拒绝",
                                      "error_code": "policy_denied"}
                        elif action == "confirm_required":
                            # red 且无有效 confirm_token：回传一次性令牌，跳过执行
                            result = {"ok": False, "error_code": "confirm_required",
                                      "error": verdict.get("reason") or "高危操作需二次确认",
                                      "confirm_token": verdict.get("confirm_token"),
                                      "preview": verdict.get("preview"),
                                      "expires_at": verdict.get("expires_at")}
                        elif action == "ack_required":
                            result = {"ok": False, "error_code": "ack_required",
                                      "error": verdict.get("reason") or "需确认风险"}

                        context = None
                        if result is None and tool in ("exec", "start_job"):
                            context = execution_context()
                            error = mode_error(arguments.get("mode", "current"), context)
                            if error:
                                result = {"ok": False, "error": error, "error_code": "mode_unavailable"}
                        if result is None:
                            if tool == "transfer":
                                result = await asyncio.to_thread(transfer, files, arguments)
                            elif tool in ("file_read", "file_write", "file_list"):
                                # 文件工具：走独立实现（路径白名单 + base64）
                                try:
                                    if tool == "file_read":
                                        result = files.read(arguments.get("path", ""))
                                    elif tool == "file_write":
                                        result = files.write(
                                            arguments.get("path", ""),
                                            arguments.get("content_b64", ""),
                                            bool(arguments.get("overwrite", False)),
                                        )
                                    else:
                                        result = files.list_dir(arguments.get("path", ""))
                                except Exception as exc:
                                    result = {"ok": False, "error": "文件工具异常: %s" % exc}
                            else:
                                # 转成现有 exec_server 认识的工具调用，复用 dispatch
                                rpc = {
                                    "jsonrpc": "2.0", "id": task_id, "method": "tools/call",
                                    "params": {"name": tool, "arguments": arguments},
                                }
                                # 关键：执行内核是同步的（subprocess.wait 等直系进程），
                                # 绝不能在 async 主循环里直接调用——否则任何慢命令/卡顿都会
                                # 冻结 event loop，心跳与 websocket keepalive pong 发不出，
                                # 服务端 20s 收不到 pong 即判 1011 离线（已实测复现）。
                                # 丢进线程池：exec 阻塞只占工作线程，心跳/收发帧照常运行。
                                loop = asyncio.get_running_loop()
                                resp = await loop.run_in_executor(None, server.dispatch, rpc) or {}
                                if "error" in resp:
                                    result = {"ok": False, "error": resp["error"]}
                                else:
                                    content = (resp.get("result") or {}).get("content") or []
                                    if content and content[0].get("type") == "text":
                                        try:
                                            result = json.loads(content[0]["text"])
                                        except json.JSONDecodeError:
                                            result = {"ok": True, "output": content[0]["text"]}
                                    else:
                                        result = {"ok": False, "error": "工具返回格式异常"}

                        if context is not None:
                            result["execution"] = context
                        # ---- 本地审计 + 风险字段合并（失败均不影响主流程）----
                        try:
                            if isinstance(result, dict):
                                result["risk"] = verdict.get("risk")
                        except Exception:
                            pass
                        try:
                            if policy is not None:
                                policy.audit(task_id, tool, arguments, verdict, result)
                        except Exception:
                            pass

                        await ws.send(json.dumps({
                            "type": "result", "task_id": task_id, **result,
                        }, ensure_ascii=False))
                        if tool != "transfer" or arguments.get("op") in ("stat", "commit") or not result.get("ok"):
                            print("[device] 任务 %s 完成：ok=%s" % (task_id, result.get("ok")), flush=True)

                    def command_done(work):
                        active.discard(work)
                        if not work.cancelled() and work.exception() is not None:
                            print("[device] command interrupted:", type(work.exception()).__name__, flush=True)

                    transfers = transfer_device.Endpoint(ws, files, policy)
                    hb = asyncio.create_task(heartbeat())
                    try:
                        async for raw in ws:
                            if isinstance(raw, bytes):
                                await transfers.receive(raw)
                                continue
                            try:
                                msg = json.loads(raw)
                            except json.JSONDecodeError:
                                continue
                            if isinstance(msg, dict) and msg.get("type") == "xfer":
                                await transfers.receive(msg)
                                continue
                            if not isinstance(msg, dict) or msg.get("type") != "command":
                                continue
                            # Long foreground commands must not block cancellations or file transfers.
                            if msg.get("tool") in ("exec", "windesk"):
                                if len(active) >= 8:
                                    await ws.send(json.dumps({"type": "result", "task_id": msg.get("task_id"),
                                                              "ok": False, "error": "device busy"}))
                                    continue
                                work = asyncio.create_task(handle_command(msg))
                                active.add(work)
                                work.add_done_callback(command_done)
                            else:
                                await handle_command(msg)
                    finally:
                        state.conn = None
                        if desk:
                            desk.close()
                        hb.cancel()
                        await transfers.close()
                        for work in active:
                            work.cancel()
                        await asyncio.gather(hb, *active, return_exceptions=True)
        except (OSError, websockets.exceptions.WebSocketException) as exc:
            state.status = "offline"
            state.error = "%s: %s" % (type(exc).__name__, exc)
            print("[device] 连接断开：%s；%g 秒后重连" % (type(exc).__name__, backoff), flush=True)
            if once:
                return
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 30.0)
        except KeyboardInterrupt:
            return
        finally:
            state.conn = None
        if state.generation != gen_at_start:
            backoff = 1.0  # 配置变更：立即用新配置重连
            continue
        if once:
            return


# 默认配置文件候选名（按优先级）。device.json 是标准名；team-workers-device.json
# 是早期交付时给 Windows 设备用的实际文件名（家里电脑 Downloads 下就是这个名字）。
_CONFIG_NAMES = ("device.json", "team-workers-device.json")


def resolve_default_config(exe_path: str, app_mode: bool, cwd: Path | None = None) -> str:
    """新配置使用稳定的用户私有目录；已有安装的启动迁移由 load_config 处理。"""
    return str(user_data_dir() / "device.json")


def load_config(path: Path, legacy_dirs=()) -> dict:
    private_directory(path.parent, managed=path.parent == user_data_dir())
    if path.exists() or path.is_symlink():
        private_path(path)
        return json.loads(path.read_text(encoding="utf-8-sig"))
    for base in legacy_dirs:
        for name in _CONFIG_NAMES:
            old = base / name
            if not old.is_file():
                continue
            # 旧路径可能位于共享目录。只迁移可验证的属主文件，不从共享可写目录导入配置。
            try:
                if os.name != "nt":
                    check_parent_directories(old)
                    if old.lstat().st_mode & 0o022:
                        raise PermissionError(f"旧配置可被其他用户写入，请重新配对: {old}")
                else:
                    windows_trusted_path(old, file=True)
                private_path(old)
            except (PermissionError, subprocess.SubprocessError):
                print(f"[device] 无法验证旧配置的属主或权限，跳过迁移，请重新配对: {old}", file=sys.stderr)
                continue
            cfg = json.loads(old.read_text(encoding="utf-8-sig"))
            write_private_text(path, json.dumps(cfg, ensure_ascii=False, indent=2))
            return cfg
    return {}


def main() -> None:
    # 从 .app 启动时没有命令行参数，这里给一套适合桌面程序的默认值：
    # 配置写用户目录、固定本机配置页端口、自动开浏览器（开机自启经 TEAM_WORKERS_NO_BROWSER=1 关掉）。
    _exe = str(Path(sys.executable).resolve())
    app_mode = (bool(getattr(sys, "frozen", False)) and sys.platform == "darwin"
                and ".app/Contents/" in _exe)

    ap = argparse.ArgumentParser()
    ap.add_argument("--version", action="version", version="team-workers-device " + VERSION)
    ap.add_argument("--config", default=None, help="设备配置文件路径")
    ap.add_argument("--once", action="store_true", help="只连接一次，断开即退出（测试用）")
    ap.add_argument("--web-port", type=int, default=0,
                    help="本地配置页端口；0=自动选 18770（被占用则 18771…），-1=禁用")
    ap.add_argument("--desktop-version", action="store_true",
                    help="显示内置 Windows 桌面助手的 .NET 运行时版本并退出")
    ap.add_argument("--desktop-standby", action="store_true",
                    help="登录后打开本机待命面板，点击选择后才连接后台")
    ap.add_argument("--desktop-assistant", action="store_true",
                    help="普通 Windows 桌面用户主动连接本机 Session 0 设备端，仅共享所选测试窗口")
    ap.add_argument("--no-web", action="store_true", help="禁用本地配置页")
    # 三端统一：启动即自动打开本地配置页；开机自启用 --no-browser / TEAM_WORKERS_NO_BROWSER=1 抑制。
    ap.add_argument("--open-browser", action="store_true",
                    default=(not os.environ.get("TEAM_WORKERS_NO_BROWSER")),
                    help="配置页就绪后用系统默认浏览器自动打开本地配置页（默认开启）")
    ap.add_argument("--no-browser", action="store_true",
                    help="不自动打开浏览器（开机自启/后台运行时用）")
    ap.add_argument("--runtime-check", action="store_true", help="离线检查内置 Python、venv、pip、Node.js、npm 和 npx")
    args = ap.parse_args()
    if args.runtime_check:
        tools = toolchain.bundled_tools()
        if tools is None:
            ap.error("源码运行时不含内置工具，请使用设备端发行包")
        print(json.dumps(tools.check()))
        return
    if args.desktop_version:
        helper = WinDesk()
        if not helper.installed:
            ap.error("此设备包未包含 Windows 桌面助手")
        runtime = subprocess.check_output([str(helper.exe), "--runtime-version"], timeout=45)
        print(runtime.decode("ascii").strip())
        return
    if args.desktop_assistant or args.desktop_standby:
        if args.config or args.no_web or args.once or not 0 <= args.web_port <= 65535:
            ap.error("桌面助手只接受后台的本机端口 --web-port")
        try:
            assistant = WinDesk()
            if args.desktop_standby and not assistant.standby():
                return
            asyncio.run(run_assistant(assistant, args.web_port or 18770))
        except (EOFError, KeyboardInterrupt):
            print("桌面助手已断开，共享结束。")
        except RuntimeError as exc:
            raise SystemExit(str(exc)) from exc
        except (OSError, ValueError, asyncio.TimeoutError) as exc:
            raise SystemExit(f"桌面助手未连上本机设备端，请检查端口 {args.web_port or 18770}。{exc}") from exc
        return
    default_config = resolve_default_config(_exe, app_mode)
    if args.web_port == -1:
        args.no_web = True
    elif not 0 <= args.web_port <= 65535:
        ap.error("本机端口应为 1 至 65535，0 自动选择，-1 禁用")
    if args.no_browser:
        args.open_browser = False

    # 双保险：websockets 已显式 proxy=None，这里再清掉环境变量，
    # 防止任何底层库隐式读取系统代理导致 wss 握手异常。
    for _proxy_var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
                       "http_proxy", "https_proxy", "all_proxy"):
        os.environ.pop(_proxy_var, None)

    cfg_path = Path(args.config or default_config).absolute()
    # utf-8-sig 容忍 Windows 记事本/PowerShell 保存的 BOM（否则 json.loads 报 Unexpected UTF-8 BOM）
    legacy = () if args.config or app_mode else (Path(_exe).parent, Path.cwd())
    config = load_config(cfg_path, legacy)
    desk = WinDesk(local_ui=not args.no_web)
    if desk.installed and desk.local_ui and execution_context().get("session_id") == 0:
        desk = DesktopBroker()
    state = DeviceState(desk=desk, config=config, config_path=str(cfg_path),
                        last_change=time.time() if config else 0.0)
    web = None
    web_port = 0
    if not args.no_web:
        web_port = args.web_port
        if web_port == 0:
            for candidate in range(18770, 18780):
                import socket
                s = socket.socket()
                try:
                    s.bind(("127.0.0.1", candidate))
                    web_port = candidate
                    break
                except OSError:
                    continue
                finally:
                    s.close()
        web = DeviceWebApi(state, web_port, lambda: collect_info(state.desk))
    try:
        async def _main():
            server = None
            if web:
                server = await asyncio.start_server(web.handle, "127.0.0.1", web_port)
                print("[device] 本地配置页 http://127.0.0.1:%d/ （仅当前系统用户）" % web_port,
                      flush=True)
                if args.open_browser:
                    # 服务已监听，异步打开默认浏览器，避免阻塞主循环/Dock 卡在启动态
                    try:
                        loop = asyncio.get_running_loop()
                        await loop.run_in_executor(
                            None, webbrowser.open, "http://127.0.0.1:%d/" % web_port)
                    except Exception as exc:
                        print("[device] 自动打开浏览器失败，请手动访问 http://127.0.0.1:%d/ (%s)"
                              % (web_port, exc), flush=True)
            run_task = asyncio.create_task(run(state, once=args.once))

            async def _watch_shutdown():
                # 配置页“退出程序”只置标志，由这里取消主循环，保证连接与端口优雅收尾
                while not state.shutdown:
                    await asyncio.sleep(0.2)
                run_task.cancel()

            watcher = asyncio.create_task(_watch_shutdown())
            try:
                await run_task
            except asyncio.CancelledError:
                pass
            finally:
                watcher.cancel()
                if server:
                    server.close()
                    await server.wait_closed()
                if state.shutdown:
                    print("[device] 已按用户请求退出", flush=True)
        asyncio.run(_main())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
