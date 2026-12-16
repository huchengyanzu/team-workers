"""Submit device-to-device jobs. The controller never opens the files or relays blocks."""

import argparse
import re
import time

API = "/api/transfers"
MUTATIONS = ("pause", "resume", "cancel", "retry")
ACTIONS = ("status", "wait", *MUTATIONS)


def register(sub):
    p = sub.add_parser(
        "transfer",
        help="提交或管理设备间文件传输，一次提交立即返回任务编号",
        usage="transfer [选项] 源设备:路径 目标设备:路径 [目标设备:路径 ...]\n"
        "       transfer list\n"
        "       transfer {" + ",".join(ACTIONS) + "} ID",
        epilog='示例  transfer "company:D:/项目 1/" "home:D:/项目 1/"',
    )
    p.add_argument("items", nargs="+", metavar="端点或操作")
    p.add_argument("--base", default=argparse.SUPPRESS, help="Hub 地址")
    p.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="输出完整 JSON")
    p.add_argument("--key", help="提交幂等键，网络异常后可使用相同键重试")
    p.add_argument("--route", choices=("auto", "direct", "relay"), help="默认自动选路")
    p.add_argument("--limit-bps", type=int, help="每个任务的传输上限，单位为字节/秒")
    p.add_argument("--overwrite", action="store_true", help="允许覆盖目标已有文件")
    p.add_argument("--ack-risk", action="store_true", help="确认已获授权的 NAS 写入")
    p.add_argument("--timeout", type=int, help="wait 最多等待的秒数，超时后不取消传输")


def endpoint(value, aliases):
    device, sep, path = value.partition(":")
    if not sep or not device.strip() or not path.strip() or "\x00" in value:
        raise ValueError("请按 设备:路径 指定源和目标，包含空格时用引号括起整个端点")
    device = device.strip()
    if not isinstance(aliases, dict):
        raise ValueError("transfer_aliases 应为别名到设备 ID 的映射")
    if device in aliases:
        device = aliases[device]
        if not isinstance(device, str) or not re.fullmatch(r"dev-[a-zA-Z0-9_-]+", device):
            raise ValueError("transfer_aliases 必须指向设备 ID")
    return {"device_id": device, "path": path}


def submit_body(args):
    if len(args.items) < 2:
        raise ValueError("请指定源和至少一个目标")
    source, *targets = [endpoint(item, args.transfer_aliases) for item in args.items]
    body = {
        "source": source,
        "targets": targets,
        "route": args.route or "auto",
        "overwrite": args.overwrite,
    }
    if args.key is not None:
        if not args.key.strip():
            raise ValueError("--key 不能为空")
        body["key"] = args.key
    if args.limit_bps is not None:
        if args.limit_bps < 1:
            raise ValueError("--limit-bps 需要正整数")
        body["limit_bps"] = args.limit_bps
    if args.ack_risk:
        body["ack_risk"] = True
    return body


def summary(job):
    parts = [job["id"], job["state"]]
    for field in ("source", "target"):
        end = job.get(field)
        if end:
            parts.append(f"{end['device_id']}:{end['path']}")
    if job.get("route"):
        parts.append(job["route"])
    if job.get("total") or job["state"] == "completed":
        parts.append(f"{job.get('bytes', 0)}/{job['total']} B")
    if job.get("speed_bps"):
        parts.append(f"{job['speed_bps']:.0f} B/s")
    diag = job.get("diagnostics") or {}
    if job.get("route", "").startswith("p2p"):
        if diag.get("transport") == "quic":
            parts.append("QUIC · ICE" if diag.get("quic_path") == "ice" else "QUIC")
        elif diag.get("transport") == "webrtc":
            parts.append("QUIC 回退至 WebRTC" if diag.get("quic_failure") else "WebRTC")
    if diag.get("reused"):
        parts.append("已复用直连")
    if job.get("delta_bytes"):
        parts.append(f"复用目标文件 {job['delta_bytes']} B")
    if job.get("batches"):
        parts.append(f"小文件批次 {job['batches']}")
    if job.get("verified"):
        parts.append("校验通过")
    if job.get("cleanup_pending"):
        parts.append("缓存待清理")
    if job.get("error"):
        parts.append(job["error"])
    return "  ".join(parts)


def run(args, api):
    def request(path, body=None, timeout=30):
        status, obj = api.request_json(
            args.base, "GET" if body is None else "POST", path, args.token, body=body, timeout=timeout
        )
        if not 200 <= status < 300:
            raise api._http_error(status, obj)
        jobs = obj.get("transfers") if path == API and isinstance(obj, dict) else [obj]
        if not isinstance(jobs, list) or any(
            not isinstance(job, dict)
            or not isinstance(job.get("id"), str)
            or not job["id"]
            or job.get("state") not in ("queued", "running", "paused", "completed", "failed", "canceled")
            for job in jobs
        ):
            raise api.RemoteError("Hub 返回了无效的传输回执，请检查两端版本")
        if path == API and body and len(jobs) != len(body["targets"]):
            raise api.RemoteError("任务数与目标数量不一致，请用 transfer list 核对提交结果")
        if path != API and obj["id"] != args.items[1]:
            raise api.RemoteError("Hub 返回的任务编号不匹配")
        return obj

    action = args.items[0]
    if args.timeout is not None and (action != "wait" or args.timeout < 1):
        raise ValueError("--timeout 仅用于 wait，需要正整数秒")
    if action in ("list", *ACTIONS):
        if (
            args.key is not None
            or args.route
            or args.overwrite
            or args.ack_risk
            or args.limit_bps is not None
        ):
            raise ValueError("任务管理操作不接受传输提交选项")
        if action == "list":
            if len(args.items) != 1:
                raise ValueError("用法 transfer list")
            result = request(API)
        else:
            if len(args.items) != 2 or not re.fullmatch(r"[a-zA-Z0-9_-]+", args.items[1]):
                raise ValueError(f"用法 transfer {action} ID")
            path = API + "/" + args.items[1]
            if action in MUTATIONS:
                result = request(path + "/" + action, {})
            elif action == "status":
                result = request(path)
            else:
                deadline = time.monotonic() + args.timeout if args.timeout else None
                delay = 1
                while True:
                    remaining = deadline - time.monotonic() if deadline else 30
                    if remaining <= 0:
                        raise api.RemoteError("等待超时，未取消任务，可用 transfer status 查询")
                    result = request(path, timeout=min(30, remaining))
                    if result["state"] in ("completed", "failed", "canceled"):
                        break
                    time.sleep(max(0, min(delay, deadline - time.monotonic())) if deadline else delay)
                    delay = min(delay * 2, 10)
    else:
        result = request(API, submit_body(args))
    if args.json:
        api.dump_json(result)
    else:
        rows = result.get("transfers", [result])
        print("\n".join(summary(job) for job in rows) or "暂无传输任务")
    if action == "wait" and (result["state"] != "completed" or result.get("verified") is not True):
        raise SystemExit(1)
