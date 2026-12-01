"""本机登记、维护和启动命令。"""

import argparse
import getpass
import logging
import os
from pathlib import Path
import sqlite3
import sys

from . import demo, evidence, keyfile, recovery, registry
from .contracts import Problem, stable_json
from .http import Server
from .service import Service
from .storage import Database


def arguments():
    parser = argparse.ArgumentParser(description="快维案件代理身份与交接服务")
    parser.add_argument("--db", type=Path, default=Path("patent-gate.sqlite3"), help="本地事务数据库")
    parser.add_argument("--key", type=Path, default=Path("patent-gate.signer"), help="本地签发密钥")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init", help="创建数据库结构")
    commands.add_parser("create-key", help="新建独占签发密钥文件")
    imported = commands.add_parser("import-roster", help="在单一事务中登记本地名册")
    imported.add_argument("manifest", type=Path)
    activation = commands.add_parser("activation", help="切换名册对象状态")
    activation.add_argument("resource", choices=("organisation", "desk", "person"))
    activation.add_argument("identifier")
    activation.add_argument("state", choices=("enable", "disable"))
    reset = commands.add_parser("reset-password", help="从终端安全输入新口令并作废原会话")
    reset.add_argument("person")
    history = commands.add_parser("session-history", help="离线查询指定人员的会话历史")
    history.add_argument("person")
    history.add_argument("--after", default=0, type=int)
    history.add_argument("--limit", default=40, type=int)
    commands.add_parser("cleanup", help="清理过期的身份核验节流计数")
    commands.add_parser("inspect", help="离线校验审计链和查询待处理记录")
    serve = commands.add_parser("serve", help="启动回环地址 JSON 服务")
    serve.add_argument("--port", type=int, default=8053)
    backup = commands.add_parser("backup", help="备份至新的本机文件")
    backup.add_argument("destination", type=Path)
    snapshot = commands.add_parser("verify-backup", help="核对快照内容、结构与审计链")
    snapshot.add_argument("snapshot", type=Path)
    restore = commands.add_parser("restore", help="从经过核验的快照恢复至新的本机文件")
    restore.add_argument("snapshot", type=Path)
    restore.add_argument("destination", type=Path)
    bundle = commands.add_parser("verify-bundle", help="离线核对机构回执包")
    bundle.add_argument("bundle", type=Path)
    commands.add_parser("demo", help="在临时数据库演示一次完整案件交接")
    return parser


def serve(port, service):
    if not 0 <= port <= 65_535:
        raise Problem("invalid_port", "端口须为 0 至 65535 内的整数")
    if not service.inspect()["audit"]["valid"]:
        raise Problem("audit_invalid", "审计链校验失败，请核对数据库后再启动")
    with Server(port, service) as server:
        print(f"已监听 http://127.0.0.1:{server.server_port}", file=sys.stderr, flush=True)
        server.serve_forever()


def run(args):
    if args.command == "create-key":
        keyfile.create(args.key)
        return {"key_path": str(args.key.absolute())}
    if args.command == "demo":
        return demo.run()
    database = Database(args.db)
    if args.command == "init":
        database.initialize()
        return {"database_path": str(database.path)}
    if args.command == "backup":
        return recovery.backup(database, args.destination)
    if args.command == "verify-backup":
        return recovery.inspect(args.snapshot)
    if args.command == "restore":
        return recovery.restore(args.snapshot, args.destination)
    if args.command == "verify-bundle":
        return evidence.verify(keyfile.load(args.key), registry.manifest(args.bundle))
    service = Service(database, keyfile.load(args.key))
    if args.command == "import-roster":
        return service.roster(registry.manifest(args.manifest, private=True))
    if args.command == "activation":
        return service.activation(args.resource, args.identifier, args.state == "enable")
    if args.command == "reset-password":
        if not sys.stdin.isatty():
            raise Problem("terminal_required", "重置口令需使用交互式终端")
        entered = getpass.getpass("新口令：")
        if entered != getpass.getpass("再次输入："):
            raise Problem("password_mismatch", "两次口令输入不同")
        return service.reset(args.person, entered)
    if args.command == "session-history":
        return service.person_history(args.person, args.after, args.limit)
    if args.command == "inspect":
        return service.inspect()
    if args.command == "cleanup":
        return service.cleanup()
    if args.command == "serve":
        return serve(args.port, service)
    raise RuntimeError("未知命令")


def main(argv=None):
    parser = arguments()
    args = parser.parse_args(argv)
    os.umask(0o077)
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s")
    try:
        result = run(args)
        if result is not None:
            print(stable_json(result))
            if ((args.command == "inspect" and not result["audit"]["valid"])
                    or (args.command == "verify-bundle" and not result["valid"])):
                return 3
        return 0
    except Problem as exc:
        print(stable_json({"error": {"code": exc.code, "message": exc.message}}), file=sys.stderr)
        return 2
    except (OSError, sqlite3.Error, RuntimeError) as exc:
        print(f"本机服务操作失败（{type(exc).__name__}）", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
