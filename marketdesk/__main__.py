"""本机登记、服务运行和审计核对。"""

import argparse
import getpass
import logging
import os
from pathlib import Path
import sqlite3
import sys

from . import archives, demo, files
from .contracts import Refusal, canonical, integer, refuse
from .httpd import Server
from .service import Desk
from .store import Store


def options():
    parser = argparse.ArgumentParser(description="赶集后续材料身份核验")
    parser.add_argument("--db", type=Path, default=Path("marketdesk.sqlite3"))
    parser.add_argument("--key", type=Path, default=Path("marketdesk.signer"))
    commands = parser.add_subparsers(dest="operation", required=True)
    commands.add_parser("initialize", help="创建本地数据库")
    commands.add_parser("create-key", help="生成独占的服务签章文件")
    manifest = commands.add_parser("import-registry", help="导入本机实名登记")
    manifest.add_argument("document", type=Path)
    status = commands.add_parser("set-status", help="停用或启用窗口、账号")
    status.add_argument("kind", choices=("person", "office"))
    status.add_argument("code")
    status.add_argument("decision", choices=("disable", "enable"))
    reset = commands.add_parser("reset-password", help="重置指定账号的管理登记口令")
    reset.add_argument("person")
    live = commands.add_parser("serve", help="启动本机回环 JSON 服务")
    live.add_argument("--port", type=int, default=8071)
    commands.add_parser("inspect", help="离线核对审计链、授权和签章事实")
    commands.add_parser("clean", help="终止已过期授权并清理登录错误计数")
    verify = commands.add_parser("verify", help="离线核对签章文件及其最新状态")
    verify.add_argument("certificate", type=Path)
    archive = commands.add_parser("archive", help="生成新的只读核验副本")
    archive.add_argument("output", type=Path)
    check = commands.add_parser("inspect-archive", help="复核独占副本的审计链与签章")
    check.add_argument("archive", type=Path)
    audit = commands.add_parser("verify-export", help="核对机构审计摘要的签章及来源")
    audit.add_argument("certificate", type=Path)
    disclosure = commands.add_parser("verify-disclosure", help="核对居民披露核对说明的签章及来源")
    disclosure.add_argument("certificate", type=Path)
    report = commands.add_parser("registry-report", help="复核机构账号与暂停影响")
    report.add_argument("report", choices=("staff", "outages"))
    report.add_argument("document", type=Path)
    commands.add_parser("demo", help="运行合成业务")
    return parser


def reset(service, principal):
    if not sys.stdin.isatty():
        refuse("terminal_required", "请使用交互式终端")
    entered = getpass.getpass("新口令：")
    if entered != getpass.getpass("再次输入："):
        refuse("password_mismatch", "两次输入的口令不相同")
    return service.reset(principal, entered)


def serve(service, port):
    integer(port, "监听端口", high=65_535)
    if not service.inspect()["ok"]:
        refuse("integrity", "登记数据需要先离线对账")
    with Server(port, service) as server:
        print(f"正在监听 http://127.0.0.1:{server.server_port}", file=sys.stderr, flush=True)
        server.serve_forever()


def execute(args):
    command = args.operation
    if command == "create-key":
        return {"key_path": str(files.create_key(args.key))}
    if command == "demo":
        return demo.run()
    database = Store(args.db)
    if command == "initialize":
        database.initialize()
        return {"database": str(database.path)}
    key = files.load_key(args.key)
    if command == "archive":
        return archives.produce(database, key, args.output)
    if command == "inspect-archive":
        return archives.check(args.archive, key)
    desk = Desk(database, key)
    if command == "import-registry":
        return desk.import_registry(files.read_document(args.document))
    if command == "set-status":
        return desk.status(args.kind, args.code, args.decision == "enable")
    if command == "reset-password":
        return reset(desk, args.person)
    if command in {"verify", "verify-export", "verify-disclosure"}:
        if command == "verify":
            verifier = desk.verify
        elif command == "verify-export":
            verifier = desk.verify_export
        else:
            verifier = desk.verify_disclosure
        return verifier(files.read_document(args.certificate))
    if command == "registry-report":
        return desk.registry_report(args.report, files.read_document(args.document))
    if command == "inspect":
        return desk.inspect()
    if command == "clean":
        return desk.clean()
    if command == "serve":
        return serve(desk, args.port)
    raise RuntimeError("未知服务操作")


def main(argv=None):
    args = options().parse_args(argv)
    os.umask(0o077)
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s")
    try:
        result = execute(args)
        if result is not None:
            print(canonical(result))
        if (args.operation in {"inspect", "inspect-archive"} and not result["ok"]) or (
                args.operation in {"verify", "verify-export", "verify-disclosure"} and not result["valid"]):
            return 3
        return 0
    except Refusal as error:
        print(canonical({"error": {"code": error.code, "message": error.message}}), file=sys.stderr)
        return 2
    except (OSError, RuntimeError, sqlite3.Error) as error:
        print(f"本机服务操作未完成（{type(error).__name__}）", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
