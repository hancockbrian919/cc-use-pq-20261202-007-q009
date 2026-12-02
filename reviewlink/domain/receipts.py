"""签发可验证的实收凭据，并冻结有界审计导出。"""

import hmac

from ..protocol.credentials import mac
from ..protocol.values import (
    MAX_ID, canonical, digest, fail, fields, forbidden, ident, integer, read_json, unseen,
)
from . import access, deliveries, releases

MAX_REPORT = 60
MAX_PERIOD = 31 * 86_400


def existing(db, code):
    return db.execute("SELECT * FROM receipts WHERE delivery=?", (code,)).fetchone()


def proof(row):
    return {"seq": row["seq"], "envelope": read_json(row["envelope"]), "seal": row["seal"]}


def sign_off(db, peer, at, raw, audit):
    fields(raw, ("delivery", "digest"))
    row = deliveries.mine(db, peer, raw["delivery"])
    supplied = digest(raw["digest"])
    item = releases.asset_for(db, row["release"], row["asset"])
    if supplied != item["digest"]:
        fail("recipient_digest", "客户端计算的材料摘要不匹配")
    held = existing(db, row["code"])
    if held:
        return proof(held)
    release, item = deliveries.ability(db, peer, at, row)
    if row["cursor"] != item["length"] or row["pending_offset"] is not None:
        fail("unconfirmed", "客户端尚未确认所有数据块")
    envelope = {
        "version": 1, "delivery": row["code"], "grant": row["grant_code"], "project": release["project"],
        "release": release["code"], "manifest": release["manifest_hash"], "asset": item["code"],
        "digest": item["digest"], "length": item["length"], "recipient": peer.code,
        "credential_version": peer.version, "signed_at": at,
    }
    seal = mac(audit.key, envelope, b"receipt")
    db.execute(
        """INSERT INTO receipts(delivery,organisation,recipient,release,asset,signed_at,envelope,seal)
           VALUES(?,?,?,?,?,?,?,?)""",
        (row["code"], release["organisation"], peer.code, release["code"], item["code"], at, canonical(envelope), seal),
    )
    db.execute("UPDATE deliveries SET status='completed',closed=? WHERE code=?", (at, row["code"]))
    audit.append(db, at, "delivery_finished", release["organisation"], row["code"], owner=peer.code,
                          details={"asset": item["code"], "release": release["code"], "manifest": release["manifest_hash"]})
    return proof(existing(db, row["code"]))


def accessible(row, peer):
    return row["recipient"] == peer.code if peer.role == "reviewer" else row["organisation"] == peer.organisation


def view(db, peer, at, raw, audit):
    fields(raw, ("delivery",))
    row = existing(db, ident(raw["delivery"], "传输编号"))
    if not row or not accessible(row, peer):
        unseen()
    return proof(row)


def verify(db, key, raw):
    fields(raw, ("seq", "envelope", "seal"))
    seq = integer(raw["seq"], "回执号", 1, MAX_ID)
    seal = digest(raw["seal"])
    envelope = raw["envelope"]
    if not isinstance(envelope, dict) or not hmac.compare_digest(mac(key, envelope, b"receipt"), seal):
        return {"valid": False, "reason": "seal"}
    saved = db.execute("SELECT * FROM receipts WHERE seq=?", (seq,)).fetchone()
    if not saved or saved["envelope"] != canonical(envelope) or saved["seal"] != seal:
        return {"valid": False, "reason": "not_recorded"}
    release = releases.release_for(db, saved["release"])
    grant = access.grant_for(db, envelope["grant"])
    return {"valid": True, "seq": seq, "release_status": release["status"], "grant_status": (
        "revoked" if grant["removed"] is not None else "retained"
    )}


def selection(raw):
    fields(raw, ("start", "end"), ("release",))
    start = integer(raw["start"], "开始时间")
    end = integer(raw["end"], "结束时间", start + 1, start + MAX_PERIOD)
    return start, end, ident(raw["release"]) if "release" in raw else None


def matching(db, org, scope, watermark):
    start, end, release = selection(scope)
    args = [org, start, end, watermark]
    condition = ""
    if release:
        condition = "AND release=?"
        args.append(release)
    return db.execute(
        f"""SELECT * FROM receipts WHERE organisation=? AND signed_at>=?
            AND signed_at<? AND seq<=? {condition} ORDER BY seq LIMIT ?""",
        (*args, MAX_REPORT + 1),
    ).fetchall()


def export(db, peer, at, raw, audit):
    if peer.role != "auditor":
        forbidden()
    _, _, release = selection(raw)
    if release:
        releases.owned(db, peer, release)
    watermark = db.execute("SELECT COALESCE(max(seq),0) FROM receipts").fetchone()[0]
    rows = matching(db, peer.organisation, raw, watermark)
    if len(rows) > MAX_REPORT:
        fail("export_capacity", "凭据太多，请缩小导出范围")
    payload = {"format": 1, "scope": raw, "at": at, "watermark": watermark,
               "organisation": peer.organisation, "receipts": [proof(row) for row in rows]}
    seal = mac(audit.key, payload, b"export")
    audit.append(db, at, "receipt_exported", peer.organisation, peer.code,
                 details={"scope": raw, "count": len(rows), "watermark": watermark})
    return {"bundle": payload, "seal": seal}


def verify_export(db, key, raw):
    fields(raw, ("bundle", "seal"))
    bundle = fields(raw["bundle"], ("format", "scope", "at", "watermark", "organisation", "receipts"))
    if not hmac.compare_digest(digest(raw["seal"]), mac(key, bundle, b"export")):
        return {"valid": False, "reason": "seal"}
    organisation = ident(bundle["organisation"])
    mark = integer(bundle["watermark"], "冻结水位", maximum=MAX_ID)
    expected = [proof(item) for item in matching(db, organisation, bundle["scope"], mark)]
    if expected != bundle["receipts"] or any(not verify(db, key, item)["valid"] for item in expected):
        return {"valid": False, "reason": "records"}
    return {"valid": True, "count": len(expected), "organisation": organisation}
