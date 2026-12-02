"""制作可独立核对的受限业务快照，保留安全的审计截面。"""

from contextlib import closing
import hashlib
import hmac
import os
from pathlib import Path
import sqlite3
from tempfile import NamedTemporaryFile
import time

from ..protocol import files
from ..protocol.credentials import mac
from ..protocol.values import digest, fail, fields, integer
from .database import VERSION
from . import reconcile

MAX_BACKUP_SECONDS = 25


def _copy(db, path):
    deadline = time.monotonic() + MAX_BACKUP_SECONDS

    def progress(status, remaining, total):
        if time.monotonic() >= deadline:
            fail("checkpoint_busy", "源库较忙，未能在时限内冻结快照")

    with closing(sqlite3.connect(path)) as target:
        db.backup(target, pages=128, progress=progress, sleep=0.05)
        mode = target.execute("PRAGMA journal_mode=DELETE").fetchone()[0]
        if mode != "delete":
            fail("checkpoint_journal", "无法获得单文件快照")


def snapshot_hash(path):
    raw = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(raw, "rb") as source:
        original = files.private_handle(source.fileno())
        checksum = hashlib.file_digest(source, "sha256").hexdigest()
        latest = os.fstat(source.fileno())
        if identity(latest) != identity(original):
            fail("checkpoint_changed", "快照在读取时发生变化")
    return original, checksum


def identity(stat):
    return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns


def content(path, log):
    path = Path(path).absolute()
    original, checksum = snapshot_hash(path)
    try:
        with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro&immutable=1", uri=True)) as db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA query_only=ON")
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version != VERSION:
                fail("schema", "快照结构不受支持")
            report = reconcile.check(db, log)
    except sqlite3.Error:
        fail("checkpoint_sqlite", "无法只读复核快照")
    if identity(path.stat(follow_symlinks=False)) != identity(original):
        fail("checkpoint_changed", "快照文件在核对时被替换")
    return report | {"sha256": checksum, "size": original.st_size}


def create(application, path):
    target = Path(path).absolute()
    if target.exists() or target.is_symlink():
        fail("file_exists", "快照目的文件已存在")
    with NamedTemporaryFile(dir=target.parent, prefix=".review-snapshot-", delete=False) as staging:
        local = Path(staging.name)
    try:
        with closing(application.db.connect()) as source:
            _copy(source, local)
        report = content(local, application.log)
        if not report["ok"]:
            fail("checkpoint_integrity", "数据库未通过快照一致性核对")
        with local.open("rb") as copy:
            os.fsync(copy.fileno())
        files.link_new(local, target)
        return certificate(application, report)
    finally:
        local.unlink(missing_ok=True)


def certificate(application, report):
    if not report["ok"]:
        fail("checkpoint_integrity", "快照未通过一致性核对")
    payload = {"format": 1, "sha256": report["sha256"], "size": report["size"],
               "head": report["activity"]["head"], "events": report["activity"]["count"]}
    return {"checkpoint": payload, "seal": mac(application.log.key, payload, b"checkpoint")}


def verify(application, path, raw):
    fields(raw, ("checkpoint", "seal"))
    payload = fields(raw["checkpoint"], ("format", "sha256", "size", "head", "events"))
    integer(payload["format"], "格式", 1, 1)
    signature = digest(raw["seal"])
    if not hmac.compare_digest(signature, mac(application.log.key, payload, b"checkpoint")):
        return {"valid": False, "reason": "seal"}
    report = content(path, application.log)
    if not report["ok"]:
        return {"valid": False, "reason": "integrity", "report": report}
    if certificate(application, report)["checkpoint"] != payload:
        return {"valid": False, "reason": "snapshot_changed"}
    return {"valid": True, "checkpoint": payload, "counts": report["counts"]}


def certify(application, path):
    return certificate(application, content(path, application.log))
