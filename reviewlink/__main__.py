"""服务器管理和材料发收入口。"""

import argparse
import logging
import os
from pathlib import Path
import sqlite3
import sys

from . import demo, enrollment, transfer_client, verification
from .application import Application
from .domain import checkpoints, manifest_proof, trace
from .domain.database import Database
from .protocol import credentials, files, settings, wire
from .protocol.values import MAX_FRAME, Problem, canonical, fail, read_json


def server_args(commands):
    admin = commands.add_parser("admin", help="操作本机数据库和评阅传输服务")
    admin.add_argument("--config", type=Path, required=True)
    actions = admin.add_subparsers(dest="action", required=True)
    for mode in ("initialise", "serve", "inspect", "sweep"):
        actions.add_parser(mode)
    for mode in ("enroll", "change", "verify-receipt", "verify-export", "verify-trace", "verify-scope", "peers"):
        one = actions.add_parser(mode)
        one.add_argument("document", type=Path)
    received = actions.add_parser("verify-received")
    received.add_argument("source", type=Path)
    received.add_argument("receipt", type=Path)
    received.add_argument("--scope", type=Path)
    issue = actions.add_parser("provision", help="签发专用接入文件并登记客户端")
    issue.add_argument("peer")
    issue.add_argument("organisation")
    issue.add_argument("role", choices=sorted(credentials.ROLES))
    issue.add_argument("output", type=Path)
    issue.add_argument("--port", type=int)
    for mode in ("checkpoint", "certify-checkpoint", "verify-checkpoint"):
        copy = actions.add_parser(mode)
        copy.add_argument("snapshot", type=Path)
        copy.add_argument("seal", type=Path)


def client_args(commands):
    caller = commands.add_parser("peer", help="按已登记的客户端身份办事")
    caller.add_argument("--config", type=Path, required=True)
    actions = caller.add_subparsers(dest="action", required=True)
    call = actions.add_parser("call", help="提交私有 JSON 办理文件")
    call.add_argument("operation")
    call.add_argument("request")
    call.add_argument("body")
    call.add_argument("--output", type=Path)
    upload = actions.add_parser("upload", help="通过 TLS 上送本机材料，支持从原声明继续")
    upload.add_argument("release")
    upload.add_argument("asset")
    upload.add_argument("kind")
    upload.add_argument("title")
    upload.add_argument("request")
    upload.add_argument("source", type=Path)
    download = actions.add_parser("receive", help="续传并保存实收凭据")
    download.add_argument("grant")
    download.add_argument("asset")
    download.add_argument("delivery")
    download.add_argument("target", type=Path)
    download.add_argument("receipt", type=Path)


def options():
    parser = argparse.ArgumentParser(description="影视实践材料的评阅传输服务")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("demo", help="用短期证书和合成材料演示传输")
    one = commands.add_parser("new-secret", help="创建 32 字节专用安全材料")
    one.add_argument("output", type=Path)
    server_args(commands)
    client_args(commands)
    return parser


def input_body(path):
    if path != "-":
        return read_json(files.private_bytes(path, MAX_FRAME))
    raw = sys.stdin.buffer.read(MAX_FRAME + 1)
    if len(raw) > MAX_FRAME:
        fail("file_size", "办理正文过大")
    return read_json(raw)


def start(host, application):
    if not application.inspect()["ok"]:
        fail("integrity", "存储一致性核对失败，服务未启动")
    with wire.Server(host.port, application, host.context()) as server:
        print(f"回环评阅服务端口 {server.server_address[1]}", file=sys.stderr, flush=True)
        server.serve_forever(poll_interval=0.2)


def administer(args):
    conf = settings.host(args.config)
    db = Database(conf.database)
    action = args.action
    if action == "initialise":
        db.initialise()
        return {"database": str(db.path)}
    application = Application(db, settings.keyfile(conf.audit_key))
    if action == "serve":
        return start(conf, application)
    if action == "inspect":
        return application.inspect()
    if action == "sweep":
        return application.sweep()
    if action == "verify-received":
        scope = files.load(args.scope) if args.scope is not None else None
        return verification.verify_received(application, args.source, files.load(args.receipt), scope)
    if action == "provision":
        return enrollment.issue(application, conf, args.output, args.peer, args.organisation, args.role, args.port)
    if action in {"enroll", "change", "verify-receipt", "verify-export", "verify-trace", "verify-scope", "peers"}:
        document = files.load(args.document)
        if action == "enroll":
            return application.register(document)
        if action == "change":
            return application.change(document)
        if action in {"peers", "verify-trace", "verify-scope"}:
            with db.transaction() as connection:
                if action == "verify-scope":
                    return manifest_proof.verify(connection, application.log.key, document)
                return enrollment.inventory(connection, document) if action == "peers" else trace.verify(
                    connection, application.log, document,
                )
        return application.verify(document, exported=action == "verify-export")
    if action == "verify-checkpoint":
        return checkpoints.verify(application, args.snapshot, files.load(args.seal))
    if args.seal.exists() or args.seal.is_symlink():
        fail("file_exists", "已存在签章文件，未覆盖")
    if action == "checkpoint":
        seal = checkpoints.create(application, args.snapshot)
    else:
        seal = checkpoints.certify(application, args.snapshot)
    files.save_json(args.seal, seal)
    return {"snapshot": str(args.snapshot), "seal": str(args.seal), "sha256": seal["checkpoint"]["sha256"]}


def operate(args):
    client = settings.client(args.config)
    if args.action == "upload":
        return transfer_client.send_asset(client, args.release, args.asset, args.kind,
                                          args.title, args.source, args.request)
    if args.action == "receive":
        return transfer_client.receive_asset(client, args.grant, args.asset, args.delivery, args.target, args.receipt)
    if args.operation in {"next-block", "export-receipts", "view-receipt", "export-trace", "sign-receipt", "export-manifest-scope"} and not args.output:
        fail("private_output", "请将材料块或实收凭据保存到私有输出文件")
    if args.output and (args.output.exists() or args.output.is_symlink()):
        fail("file_exists", "已存在输出文件，未覆盖")
    response = client.call(args.operation, input_body(args.body), args.request)
    if args.output:
        return {"output": str(files.save_json(args.output, response))}
    return response


def main(argv=None):
    args = options().parse_args(argv)
    os.umask(0o077)
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s")
    try:
        if args.command == "demo":
            result = demo.run()
        elif args.command == "new-secret":
            result = {"output": str(files.save(args.output, credentials.make_secret()))}
        elif args.command == "admin":
            result = administer(args)
        else:
            result = operate(args)
        if result is not None:
            print(canonical(result).decode("utf-8"))
        if args.command == "admin" and args.action.startswith("verify-") and not result["valid"]:
            return 3
        if args.command == "admin" and args.action == "inspect" and not result["ok"]:
            return 3
        return 0
    except Problem as error:
        print(canonical({"code": error.code, "message": error.message}).decode("utf-8"), file=sys.stderr)
        return 2
    except (OSError, sqlite3.Error, RuntimeError, KeyError) as error:
        print(f"本机操作未完成（{type(error).__name__}）", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
