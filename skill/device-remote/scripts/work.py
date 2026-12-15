"""Durable workflows for locally registered recipes."""

import hashlib
from types import SimpleNamespace
import json
import re
import time
from pathlib import Path


def register(sub):
    group = sub.add_parser("work", help="异步任务、巡检与通知").add_subparsers(
        dest="action", required=True
    )
    group.add_parser("list")
    group.add_parser("catalog")
    group.add_parser("submit", help="提交 JSON 工作流，立即返回编号").add_argument("file")
    group.add_parser("cancel").add_argument("run_id")
    show = group.add_parser("show")
    show.add_argument("run_id")
    show.add_argument("--wait", action="store_true")
    events = group.add_parser("events")
    events.add_argument("--after", type=int, default=0)
    events.add_argument("--follow", action="store_true")
    visual = group.add_parser("visual", help="提交已登记的 visual. 应用离屏测试，按任务编号取结果")
    visual.add_argument("app")
    visual.add_argument("devices", nargs="+")
    visual.add_argument("--key", required=True)
    batch = group.add_parser("batch", help="按设备批量提交同名本地模板")
    batch.add_argument("recipe")
    batch.add_argument("devices", nargs="+")
    batch.add_argument("--key", required=True)
    batch.add_argument("--artifact", help="先分发与设备登记 SHA-256 一致的文件，不覆盖不同内容")
    for k, default in [("count", 1), ("delay", 0), ("interval", 0), ("ttl", 86400), ("retries", 0)]:
        batch.add_argument("--" + k, type=int, default=default)


def run(args, api):
    def request(path, body=None):
        status, obj = api.request_json(
            args.base, "GET" if body is None else "POST", path, args.token, body=body
        )
        if status != 200:
            raise api.RemoteError(str(obj.get("error", status)))
        return obj

    path = "/api/work"
    body = None
    if args.action == "catalog":
        devices = request("/api/devices")["devices"]
        api.dump_json(
            [
                {
                    "device_id": d["device_id"],
                    "name": d["display_name"],
                    "status": d["status"],
                    "recipes": d["info"].get("recipes", {}),
                }
                for d in devices
            ]
        )
        return
    if args.action == "events":
        after = args.after
        while True:
            obj = request(path + "/events?after=" + str(after))
            if not args.follow:
                api.dump_json(obj)
                return
            for event in obj["events"]:
                print(json.dumps(event, ensure_ascii=False), flush=True)
            after = obj["cursor"]
            if len(obj["events"]) < 100:
                time.sleep(2)
    if args.action == "submit":
        try:
            body = json.loads(Path(args.file).read_text(encoding="utf-8-sig"))
        except (OSError, ValueError) as exc:
            raise api.RemoteError(f"读取工作流失败 {exc}") from exc
        if not isinstance(body, dict):
            raise api.RemoteError("工作流应为 JSON 对象")
    if args.action == "visual":
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,56}", args.app):
            raise api.RemoteError("无效的图形测试名称")
        args.recipe = "visual." + args.app
        args.delay, args.ttl, args.interval, args.count = 0, 86400, 0, 1
        args.retries, args.artifact = 0, None
    if args.action in ("batch", "visual"):
        if not 1 <= len(args.devices) <= 32:
            raise api.RemoteError("每次提交 1 到 32 台设备")
        if len(set(args.devices)) != len(args.devices):
            raise api.RemoteError("设备列表重复")
        body = {k: getattr(args, k) for k in ("key", "delay", "ttl", "interval", "count")}
        body.update(
            name=args.recipe,
            steps=[
                dict(id="step-" + str(i + 1), device_id=device, recipe=args.recipe, retries=args.retries)
                for i, device in enumerate(args.devices)
            ],
        )
        if args.artifact:
            prior = stage_artifact(args, body, api, request)
            if prior:
                api.dump_json(prior)
                return
    if args.action in ("cancel", "show"):
        if not re.fullmatch(r"run-[0-9a-f]{24}", args.run_id):
            raise api.RemoteError("无效工作流编号")
        path += "/" + args.run_id
        if args.action == "cancel":
            body = {"action": "cancel"}
    obj = request(path, body)
    while getattr(args, "wait", False) and obj["state"] in ("waiting", "running", "cancelling"):
        time.sleep(1)
        obj = request(path)
    api.dump_json(obj)
    if obj.get("state") in ("failed", "unknown", "cancelled") and args.action == "show":
        raise SystemExit(1)


def stage_artifact(args, body, api, request):
    """Check the full set before distributing. Submit only after all transfers succeed."""
    digest = hashlib.sha256()
    with Path(args.artifact).open("rb") as source:
        for block in iter(lambda: source.read(524288), b""):
            digest.update(block)
    hosts = {d["device_id"]: d for d in request("/api/devices")["devices"]}
    uploads = []
    for row in body["steps"]:
        did = row["device_id"]
        host = hosts.get(did, {})
        info = host.get("info", {})
        spec = info.get("recipes", {}).get(args.recipe, {})
        artifact = spec.get("artifact", {})
        if (
            host.get("status") != "online"
            or artifact.get("sha256") != digest.hexdigest()
            or not artifact.get("path")
            or not spec.get("digest")
        ):
            raise api.RemoteError(f"{did} 离线或未登记该文件的校验值")
        row["digest"] = spec["digest"]
        uploads.append(
            SimpleNamespace(
                base=args.base,
                token=args.token,
                device_id=did,
                expect_hostname=info.get("hostname"),
                cmd="upload",
                local_file=args.artifact,
                path=artifact["path"],
                restart=False,
                overwrite=False,
                ack_risk=False,
                quiet=True,
                json=True,
            )
        )
    validation = request("/api/work/preview", body)
    if validation.get("id"):
        return validation
    if validation.get("valid") is not True:
        raise api.RemoteError("服务端没有验证工作流")
    for upload in uploads:
        reply = api.cmd_transfer(upload, emit=False)
        if reply.get("sha256") != digest.hexdigest():
            raise api.RemoteError("源文件已改变，未提交任务")
