"""用临时证书和合成材料演示两种结局的传输。"""

from contextlib import contextmanager
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
import time

from .application import Application
from .domain.database import Database
from .protocol import credentials, files, wire
from .protocol.values import CHUNK_SIZE, Problem, sha
from .transfer_client import receive_asset, send_asset

PEERS = [
    ("school-media", "campus-film", "publisher"),
    ("industry-reviewer", "guest-film", "reviewer"),
    ("campus-audit", "campus-film", "auditor"),
]


def demonstration_certificate(folder, host=wire.SERVICE_NAME, prefix="demo"):
    folder = Path(folder)
    certificate, tls_key = folder / f"{prefix}.crt", folder / f"{prefix}.key"
    result = subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
         "-keyout", str(tls_key), "-out", str(certificate), "-nodes", "-days", "2",
         "-subj", f"/CN={host}", "-addext", f"subjectAltName=DNS:{host}",
         "-addext", "extendedKeyUsage=serverAuth"],
        stdin=subprocess.DEVNULL, capture_output=True, timeout=12, check=False,
    )
    if result.returncode:
        raise RuntimeError("无法生成短期演示证书")
    os.chmod(tls_key, 0o600)
    return certificate, tls_key


@contextmanager
def listener(application, certificate, tls_key):
    with wire.Server(0, application, wire.listener_context(str(certificate), str(tls_key))) as service:
        running = Thread(target=service.serve_forever, kwargs={"poll_interval": 0.03}, daemon=True)
        running.start()
        try:
            yield service.server_address[1]
        finally:
            service.shutdown()
            running.join(timeout=3)


def enroll(application):
    keys = {}
    for code, organisation, role in PEERS:
        material = credentials.make_secret()
        application.register({"code": code, "organisation": organisation, "role": role,
                              "material": credentials.encode_secret(material)})
        keys[code] = material
    return keys


def expect(condition, message):
    if not condition:
        raise RuntimeError(message)


def run_application(folder, application, clients, now):
    publish, reviewer, auditor = clients
    publish.call("create-release", {"project": "short-film", "release": "rough-cut",
                                   "title": "河畔短片的合成评阅材料"})
    media = b"synthetic-review-data\n" * 2600
    report = "这是假设的实践报告。".encode("utf-8")
    for code, kind, payload in (("rough-media", "work", media), ("report-text", "practice_report", report)):
        data = files.save(folder / (code + ".local"), payload)
        send_asset(publish, "rough-cut", code, kind, code, data, "upload-" + code)
    frozen = publish.call("seal-release", {"release": "rough-cut"})
    publish.call("issue-grant", {"grant": "outside-screening", "release": "rough-cut",
                                "reviewer": "industry-reviewer", "assets": ["rough-media", "report-text"],
                                "starts": now, "ends": now + 300})
    scope = reviewer.call("view-grant", {"grant": "outside-screening"})
    expect(len(scope["assets"]) == 2, "授权材料范围不符")
    brief = reviewer.call("start-delivery", {"grant": "outside-screening", "asset": "rough-media", "delivery": "view-media"})
    packet = reviewer.call("next-block", {"delivery": "view-media", "offset": 0})
    # 模拟本机已经持久化数据但还没有向服务确认时退出。
    target = folder / "received.local"
    partial = target.with_name(target.name + ".view-media.part")
    from .protocol.values import unb64
    files.save(partial, unb64(packet["data"]))
    expect(brief["confirmed"] == 0 and len(partial.read_bytes()) == CHUNK_SIZE, "确认边界不正确")
    result = receive_asset(reviewer, "outside-screening", "rough-media", "view-media", target, folder / "media.receipt.json")
    expect(target.read_bytes() == media, "续传文件不完整")
    reviewer.call("start-delivery", {"grant": "outside-screening", "asset": "report-text", "delivery": "view-report"})
    reviewer.call("next-block", {"delivery": "view-report", "offset": 0})
    revoked = publish.call("revoke-grant", {"grant": "outside-screening", "reason": "评阅窗口提早结束"})
    expect(revoked["closed"] == ["view-report"], "错误终止已经实收的交付")
    try:
        reviewer.call("ack-block", {"delivery": "view-report", "offset": 0, "digest": sha(report)})
    except Problem as error:
        expect(error.code == "grant_inactive", "撤回后的拒绝原因错误")
    else:
        raise RuntimeError("撤回后仍确认了传输")
    old = files.load(folder / "media.receipt.json")
    status = application.verify(old)
    expect(status["valid"] and status["grant_status"] == "revoked", "旧实收凭据无法核验")
    export = auditor.call("export-receipts", {"start": now, "end": now + 5})
    audit_export = application.verify(export, exported=True)
    audit = application.inspect()
    expect(audit["ok"] and audit_export["count"] == 1, "审计未能区分已收与撤回")
    return {"manifest": frozen["digest"], "delivery": result, "revoked": revoked,
            "receipt": status, "verified_export": audit_export, "consistent": audit["ok"]}


def run():
    with TemporaryDirectory(prefix="reviewlink-demo-") as directory:
        folder = Path(directory)
        certificate, tls_key = demonstration_certificate(folder)
        db = Database(folder / "demo.sqlite")
        db.initialise()
        now = int(time.time())
        clock = lambda: now
        application = Application(db, credentials.make_secret(), clock=clock)
        keys = enroll(application)
        with listener(application, certificate, tls_key) as port:
            context = wire.caller_context(str(certificate))
            clients = [wire.Client(port, context, code, keys[code], clock=clock) for code, _, _ in PEERS]
            return run_application(folder, application, clients, now)
