"""居民与工作人员在本机完成认领、披露和核验。"""

import argparse
from dataclasses import dataclass
import getpass
import http.client
import os
from pathlib import Path
import secrets
import sys

from . import files
from .contracts import Refusal, canonical, fields, identifier, integer, parse, password, refuse, secret
from .httpd import REQUEST_LIMIT

REPLY_LIMIT = 1_048_576


@dataclass(frozen=True)
class SessionFile:
    person: str
    bearer: str
    expires: int
    port: int

    def record(self):
        return {"person": self.person, "bearer": self.bearer, "expires": self.expires, "port": self.port}


class Client:
    """终端只将会话用于对应本机回环实例。"""

    def __init__(self, port, bearer=None):
        self.port = integer(port, "服务端口", low=1, high=65_535)
        self.bearer = bearer

    def post(self, route, data):
        raw = canonical(data).encode()
        if len(raw) > REQUEST_LIMIT:
            refuse("client_limit", "终端请求过大")
        headers = {"Accept": "application/json", "Content-Type": "application/json"}
        if self.bearer is not None:
            headers["Authorization"] = "Bearer " + self.bearer
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=9)
        try:
            conn.request("POST", route, body=raw, headers=headers)
            response = conn.getresponse()
            status = response.status
            if response.headers.get_content_type() != "application/json":
                refuse("response", "本机服务未返回 JSON")
            document = parse(files.limited(response, REPLY_LIMIT))
        except (OSError, http.client.HTTPException) as exc:
            raise Refusal("unreachable", "本机服务连接失败，请保留请求编号", 503) from exc
        finally:
            conn.close()
        if status == 200 and isinstance(document, dict) and set(document) == {"data"}:
            return document["data"]
        if isinstance(document, dict):
            error = document.get("error")
            if (isinstance(error, dict) and isinstance(error.get("code"), str)
                    and isinstance(error.get("message"), str)):
                refuse(error["code"], error["message"], status)
        refuse("response", "无法读取本机服务响应")

    def call(self, action, request, body):
        return self.post("/v1/call", {"action": action, "request": request, "body": body})


def load_session(path, port):
    info = files.read_document(path, maximum=4096)
    fields(info, ("person", "bearer", "expires", "port"))
    if integer(info["port"], "服务端口", low=1, high=65_535) != port or not secret(info["bearer"]):
        refuse("session_file", "文件不属于该端口或会话凭据有误")
    return SessionFile(identifier(info["person"]), info["bearer"], integer(info["expires"]), port)


def ask(label):
    if not sys.stdin.isatty():
        refuse("terminal_required", "口令需从交互式终端输入")
    return password(getpass.getpass(label))


def login(args):
    if args.session.exists() or args.session.is_symlink():
        refuse("file_exists", "会话文件已存在，请选择新的位置", 409)
    principal = identifier(args.person)
    client = Client(args.port)
    response = client.post("/v1/session", {"code": principal, "password": ask("口令：")})
    if response.get("person") != principal or not secret(response.get("session")):
        refuse("response", "服务未返回有效的会话")
    session = SessionFile(principal, response["session"], integer(response["expires"]), client.port)
    try:
        path = files.write_document(args.session, session.record())
    except (Refusal, OSError):
        try:
            Client(args.port, session.bearer).call("signout", "terminate-" + secrets.token_hex(8), {})
        except Refusal:
            pass
        raise
    return {"person": principal, "expires": session.expires, "path": str(path)}


def options():
    parser = argparse.ArgumentParser(description="赶集后续身份核验终端")
    parser.add_argument("--port", type=int, default=8071)
    parser.add_argument("--session", type=Path)
    modes = parser.add_subparsers(dest="mode", required=True)
    mode = modes.add_parser("login")
    mode.add_argument("person")
    modes.add_parser("recheck")
    modes.add_parser("logout")
    modes.add_parser("change-password")
    job = modes.add_parser("call", help="办理一项 JSON 操作")
    job.add_argument("action")
    job.add_argument("request")
    job.add_argument("document")
    card = modes.add_parser("print-card", help="打印到独占文件，不输出卡值")
    card.add_argument("request")
    card.add_argument("consultation")
    card.add_argument("topic")
    card.add_argument("output", type=Path)
    adjust = modes.add_parser("replace-card", help="用原卡更正咨询，并另存新卡")
    adjust.add_argument("request")
    adjust.add_argument("card", type=Path)
    adjust.add_argument("topic")
    adjust.add_argument("output", type=Path)
    claim = modes.add_parser("claim-card", help="从本机卡片认领一次咨询")
    claim.add_argument("request")
    claim.add_argument("card", type=Path)
    transfer = modes.add_parser("save-evidence", help="将签章核验文件写入独占路径")
    transfer.add_argument("action", choices=("view-certificate", "export-audit", "view-disclosure"))
    transfer.add_argument("request")
    transfer.add_argument("document", type=Path)
    transfer.add_argument("output", type=Path)
    mark = modes.add_parser("mark-material", help="计算本机文件摘要，不向服务上传原件")
    mark.add_argument("material", type=Path)
    return parser


def terminal(args):
    if args.mode == "mark-material":
        return files.document_digest(args.material)
    if args.session is None:
        refuse("session_required", "请使用 --session 指定会话文件")
    if args.mode == "login":
        return login(args)
    saved = load_session(args.session, args.port)
    client = Client(args.port, saved.bearer)
    if args.mode == "recheck":
        return client.post("/v1/recheck", {"password": ask("重新核验口令：")})
    if args.mode == "change-password":
        old = ask("原口令：")
        new = ask("新口令：")
        if ask("再次输入新口令：") != new:
            refuse("password_mismatch", "两次输入的口令不同")
        result = client.post("/v1/change-password", {"previous": old, "new": new})
        if load_session(args.session, args.port) == saved:
            args.session.unlink()
        return result
    if args.mode == "logout":
        try:
            result = client.call("signout", "end-" + secrets.token_hex(8), {})
        except Refusal as exc:
            if exc.status != 401:
                raise
            result = {"already_inactive": True}
        if load_session(args.session, args.port) == saved:
            args.session.unlink()
        return result
    if args.mode == "print-card":
        if args.output.exists() or args.output.is_symlink():
            refuse("file_exists", "卡片输出文件已经存在", 409)
        result = client.call("record-consultation", args.request, {
            "code": args.consultation, "topic": args.topic,
        })
        files.write_document(args.output, result)
        return {"consultation": result["consultation"], "expires": result["card_until"], "path": str(args.output)}
    if args.mode == "replace-card":
        if args.output.exists() or args.output.is_symlink():
            refuse("file_exists", "卡片输出文件已经存在", 409)
        card = files.read_document(args.card, maximum=4096)
        result = client.call("revise-consultation", args.request, {
            "consultation": card["consultation"], "topic": args.topic, "previous_card": card["claim_card"],
        })
        files.write_document(args.output, result)
        return {"consultation": result["consultation"], "expires": result["card_until"], "path": str(args.output)}
    if args.mode == "claim-card":
        card = files.read_document(args.card, maximum=4096)
        return client.call("claim-consultation", args.request, {
            "consultation": card["consultation"], "claim_card": card["claim_card"],
        })
    if args.mode == "save-evidence":
        if args.output.exists() or args.output.is_symlink():
            refuse("file_exists", "证据输出已经存在", 409)
        query = files.read_document(args.document, maximum=REQUEST_LIMIT)
        result = client.call(args.action, args.request, query)
        if args.action == "view-certificate":
            fields(result, ("payload", "signature", "status"))
            wire = {"payload": result["payload"], "signature": result["signature"]}
        elif args.action == "view-disclosure":
            fields(result, ("payload", "signature", "status"), ("successor",))
            wire = {"payload": result["payload"], "signature": result["signature"]}
        else:
            fields(result, ("bundle", "signature"))
            wire = result
        path = files.write_document(args.output, wire)
        return {"action": args.action, "path": str(path)}
    if args.mode == "call":
        if args.document == "-":
            data = parse(files.limited(sys.stdin.buffer, REQUEST_LIMIT))
        else:
            data = files.read_document(args.document, maximum=REQUEST_LIMIT)
        if args.action in {"record-consultation", "revise-consultation"}:
            refuse("private_output_required", "卡片需通过私用文件输出")
        return client.call(args.action, args.request, data)
    raise RuntimeError("未知本机业务操作")


def main(argv=None):
    args = options().parse_args(argv)
    os.umask(0o077)
    try:
        print(canonical(terminal(args)))
        return 0
    except Refusal as exc:
        print(canonical({"error": {"code": exc.code, "message": exc.message}}), file=sys.stderr)
        return 2
    except (OSError, KeyError) as exc:
        print(f"无法读取本机操作文件（{type(exc).__name__}）", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
