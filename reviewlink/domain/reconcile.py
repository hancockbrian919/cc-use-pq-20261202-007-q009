"""核对库内实收、授权与日志之间的关系。"""

import hmac

from ..protocol.credentials import mac, row_for
from ..protocol.values import CHUNK_SIZE, Problem, canonical, read_json, sha
from . import access, history, releases, receipts


def issue(section, record, code):
    return {"section": section, "record": record, "code": code}


def assets(db):
    for row in db.execute("SELECT * FROM releases ORDER BY code"):
        author = row_for(db, row["publisher"])
        if author["organisation"] != row["organisation"] or author["role"] != "publisher":
            yield issue("release", row["code"], "publisher")
        if row["status"] not in {"draft", "sealed", "closed"}:
            yield issue("release", row["code"], "phase")
        closed = row["closed"]
        if (closed is None) != (row["status"] != "closed") or closed is not None and closed < row["created"]:
            yield issue("release", row["code"], "closed")
        if row["sealed"] is not None:
            before = releases.manifest(db, row)
            if row["manifest_hash"] != sha(canonical(before)) or not row["created"] <= row["sealed"] <= (closed or row["sealed"]):
                yield issue("release", row["code"], "manifest")
        elif row["status"] == "sealed" or row["manifest_hash"] is not None:
            yield issue("release", row["code"], "missing_manifest")
    for item in db.execute("SELECT a.*,r.sealed FROM assets a JOIN releases r ON a.release=r.code ORDER BY a.release,a.code"):
        code = item["release"] + "/" + item["code"]
        offset, computed, invalid = releases.actual_digest(db, item)
        if invalid or offset > item["length"]:
            yield issue("asset", code, invalid or "length")
        if item["sealed"] is not None and (offset != item["length"] or computed != item["digest"]):
            yield issue("asset", code, "frozen_digest")


def grants(db):
    for grant in db.execute("SELECT * FROM grants ORDER BY code"):
        target = releases.release_for(db, grant["release"])
        viewer = row_for(db, grant["reviewer"])
        removed = grant["removed"]
        if (target["sealed"] is None or target["publisher"] != grant["issuer"] or viewer["role"] != "reviewer"
                or viewer["version"] < grant["reviewer_version"] or not target["sealed"] <= grant["created"] <= grant["starts"] < grant["ends"]):
            yield issue("grant", grant["code"], "authority")
        if (removed is None) != (grant["cause"] is None) or removed is not None and removed < grant["created"]:
            yield issue("grant", grant["code"], "revocation")
        names = [row["asset"] for row in db.execute("SELECT asset FROM grant_assets WHERE grant_code=?", (grant["code"],))]
        if not names or any(releases.asset_for(db, target["code"], name) is None for name in names):
            yield issue("grant", grant["code"], "scope")


def deliveries(db, key):
    for row in db.execute("SELECT * FROM deliveries ORDER BY code"):
        grant = access.grant_for(db, row["grant_code"])
        item = releases.asset_for(db, row["release"], row["asset"])
        receipt = receipts.existing(db, row["code"])
        if (grant["release"] != row["release"] or grant["reviewer"] != row["reviewer"]
                or grant["reviewer_version"] != row["version"] or not access.belongs(db, grant["code"], row["asset"])
                or not grant["starts"] <= row["created"] < row["until"] <= grant["ends"]):
            yield issue("delivery", row["code"], "authority")
        if not row["created"] <= row["touched"] < row["until"]:
            yield issue("delivery", row["code"], "last_progress")
        if row["closed"] is not None and row["closed"] < row["touched"]:
            yield issue("delivery", row["code"], "progress_after_close")
        cursor = row["cursor"]
        if not 0 <= cursor <= item["length"] or cursor != item["length"] and cursor % CHUNK_SIZE:
            yield issue("delivery", row["code"], "cursor")
        pending = row["pending_offset"]
        if pending is not None:
            block = releases.block_for(db, row["release"], row["asset"], pending)
            if pending != cursor or row["status"] != "open" or not block or block["digest"] != row["pending_hash"]:
                yield issue("delivery", row["code"], "pending")
        elif row["pending_hash"] is not None:
            yield issue("delivery", row["code"], "pending")
        if row["status"] == "open":
            if row["closed"] is not None or row["reason"] is not None or grant["removed"] is not None:
                yield issue("delivery", row["code"], "open")
        elif row["status"] in {"closed", "completed"}:
            if row["closed"] is None or row["closed"] < row["created"]:
                yield issue("delivery", row["code"], "closed")
        else:
            yield issue("delivery", row["code"], "phase")
        if (row["status"] == "completed") != (receipt is not None):
            yield issue("delivery", row["code"], "missing_receipt")
        if receipt:
            yield from receipt_issues(db, key, row, grant, item, receipt)


def receipt_issues(db, key, row, grant, asset, saved):
    target = releases.release_for(db, row["release"])
    at = saved["signed_at"]
    payload = {
        "version": 1, "delivery": row["code"], "grant": grant["code"], "project": target["project"],
        "release": target["code"], "manifest": target["manifest_hash"], "asset": asset["code"],
        "digest": asset["digest"], "length": asset["length"], "recipient": row["reviewer"],
        "credential_version": row["version"], "signed_at": at,
    }
    try:
        valid = read_json(saved["envelope"]) == payload and hmac.compare_digest(saved["seal"], mac(key, payload, b"receipt"))
    except (Problem, TypeError, ValueError):
        valid = False
    if not valid:
        yield issue("receipt", row["code"], "seal")
    if (saved["organisation"] != target["organisation"] or saved["recipient"] != row["reviewer"]
            or saved["release"] != target["code"] or saved["asset"] != asset["code"]
            or row["cursor"] != asset["length"] or row["closed"] != at or not row["created"] <= at < row["until"]
            or grant["removed"] is not None and at > grant["removed"]):
        yield issue("receipt", row["code"], "facts")


def check(db, audit):
    structural = db.execute("PRAGMA integrity_check(1)").fetchone()[0] == "ok"
    references = db.execute("PRAGMA foreign_key_check").fetchone() is None
    findings = []
    try:
        timeline = audit.verify(db)
    except (Problem, TypeError, ValueError):
        timeline = {"valid": False, "reason": "event_payload"}
    if structural and references:
        checks = [assets(db), grants(db), deliveries(db, audit.key)]
        if timeline["valid"]:
            checks.extend((history.credentials(db), history.lifecycle(db), history.approvals(db), history.exchanges(db)))
        for checker in checks:
            for item in checker:
                if len(findings) == 60:
                    break
                findings.append(item)
    summary = {table: db.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
               for table in ("releases", "assets", "grants", "deliveries", "receipts")}
    return {"ok": structural and references and not findings and timeline["valid"],
            "sqlite": structural, "references": references, "issues": findings, "activity": timeline, "counts": summary}
