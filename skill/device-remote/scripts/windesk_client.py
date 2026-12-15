"""WinDesk v3 encrypted PNG client for an attended application session."""

import base64
import hashlib
import os
from pathlib import Path
import struct
import tempfile


def need(condition, code):
    if not condition:
        raise ValueError(code)


def shot_key():
    from cryptography.hazmat.primitives.asymmetric import rsa

    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private, base64.b64encode(
        private.public_key().public_numbers().n.to_bytes(256, "big")
    ).decode()


def unpack(private, result):
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives import hashes, padding as block
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    key = private.decrypt(
        base64.b64decode(result["envelope"], validate=True),
        padding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None),
    )
    need(len(key) == 80, "ENVELOPE")
    dec = Cipher(algorithms.AES(key[:32]), modes.CBC(key[32:48])).decryptor()
    plain = dec.update(base64.b64decode(result["image"], validate=True)) + dec.finalize()
    unpad = block.PKCS7(128).unpadder()
    data = unpad.update(plain) + unpad.finalize()
    need(
        hashlib.sha256(data).digest() == key[48:]
        and data.startswith(b"\x89PNG\r\n\x1a\n")
        and struct.unpack(">II", data[16:24]) == (result["width"], result["height"])
        and data.endswith(b"IEND\xaeB\x60\x82"),
        "IMAGE_INVALID",
    )
    return data


def save_new(out, data):
    with tempfile.NamedTemporaryFile(dir=out.parent, prefix=".windesk-", delete=False) as f:
        try:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
            os.link(f.name, out)
        finally:
            os.unlink(f.name)


def register(sub):
    desk = sub.add_parser("windesk", help="Windows 本机授权的单窗口图形验证")
    operations = desk.add_subparsers(dest="operation", required=True)
    for op in ("status", "shot", "invoke", "click"):
        cmd = operations.add_parser(op)
        cmd.add_argument("device")
        cmd.add_argument("--expect-hostname")
        if op == "shot":
            cmd.add_argument("--out", required=True, type=Path)
            cmd.add_argument("--max-width", type=int, default=1600)
        if op in ("invoke", "click"):
            cmd.add_argument("--frame", required=True)
            cmd.add_argument("--name", required=True)
        if op == "click":
            cmd.add_argument("--x", required=True, type=int)
            cmd.add_argument("--y", required=True, type=int)


def run(args, api):
    dev = api.resolve_device(args.base, args.token, args.device, args.expect_hostname)
    device_id = dev["device_id"]

    def send(**arguments):
        status, result = api.request_json(
            args.base,
            "POST",
            "/api/windesk",
            args.token,
            {"device_id": device_id, "arguments": arguments},
            timeout=15,
        )
        if status != 200:
            raise api._http_error(status, result)
        if not isinstance(result, dict) or result.get("ok") is not True:
            error = result.get("error") if isinstance(result, dict) else None
            raise api.RemoteError(str(error or "WinDesk 无效响应"), kind="rejected")
        return result

    op = args.operation
    if op == "status":
        result = send(op=op)
    elif op == "shot":
        try:
            out = args.out.expanduser().absolute()
            need(
                out.suffix.lower() == ".png" and out.parent.is_dir() and not os.path.lexists(out),
                "OUTPUT_NEW_PNG_ONLY",
            )
            private, key = shot_key()
            result = send(op=op, key=key, limit=args.max_width)
            frame = result["frame"]
            shot = result.pop("shot")
            blocks = result["blocks"]
            need(type(blocks) is int and 1 <= blocks <= 64, "BLOCKS")
            chunks = [shot["image"]]
            for i in range(1, blocks):
                chunk = send(op="chunk", frame=frame, index=i)
                need(chunk["index"] == i and chunk["frame"] == frame, "STALE_FRAME")
                chunks.append(chunk["image"])
            shot["image"] = "".join(chunks)
            data = unpack(private, shot)
            save_new(out, data)
            result.update({k: shot[k] for k in ("width", "height", "clientWidth", "clientHeight")})
            result["path"] = str(out)
        except ImportError as exc:
            raise api.RemoteError("截图需要在控制端安装 cryptography") from exc
        except (ValueError, TypeError, KeyError, struct.error, OSError) as exc:
            raise api.RemoteError("截图校验或保存失败 (%s)" % exc) from exc
    else:
        if not args.name.strip() or len(args.name) > 180 or not args.name.isprintable():
            raise api.RemoteError("请指定按钮的完整可访问名称")
        point = {"x": args.x, "y": args.y} if op == "click" else {}
        result = send(
            op=op, key=hashlib.sha256(args.name.encode()).hexdigest(), frame=args.frame, **point
        )
    api.dump_json({**result, "device_id": device_id})
