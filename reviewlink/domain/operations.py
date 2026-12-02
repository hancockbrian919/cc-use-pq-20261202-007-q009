"""面向材料管理员的阶段盘点和限域交付对账。"""

from ..protocol.values import MAX_ID, fields, forbidden, ident, integer
from . import access, releases


def summaries(db, peer, at, raw, audit):
    if peer.role == "reviewer":
        forbidden()
    fields(raw, ("release",), ("after", "limit"))
    row = releases.owned(db, peer, raw["release"])
    release = row["code"]
    after = ident(raw["after"], "游标") if "after" in raw else ""
    size = integer(raw.get("limit", 8), "页长", 1, 8)
    assigned = db.execute(
        "SELECT * FROM grants WHERE release=? AND code>? ORDER BY code LIMIT ?", (release, after, size + 1)
    ).fetchall()
    entries = [grant_summary(db, grant, at) for grant in assigned[:size]]
    return {
        "release": release, "manifest": row["manifest_hash"], "state": row["status"],
        "assignments": entries, "next": assigned[size - 1]["code"] if len(assigned) > size else None,
    }


def grant_summary(db, grant, at):
    target = db.execute("SELECT asset FROM grant_assets WHERE grant_code=? ORDER BY asset", (grant["code"],))
    statuses = db.execute(
        """SELECT d.asset,d.status,d.until,d.cursor,d.code,r.seq FROM deliveries d
           LEFT JOIN receipts r ON r.delivery=d.code WHERE d.grant_code=? ORDER BY d.created,d.code""",
        (grant["code"],),
    ).fetchall()
    latest, receipts = {}, {}
    for delivery in statuses:
        latest[delivery["asset"]] = delivery
        if delivery["seq"] is not None:
            receipts[delivery["asset"]] = delivery
    entries = []
    for selected in target:
        asset = selected["asset"]
        previous = receipts.get(asset)
        attempt = latest.get(asset)
        state = classify(attempt, previous, at)
        entries.append({"asset": asset, "state": state, "last_delivery": attempt["code"] if attempt else None,
                        "received": previous["seq"] if previous else None, "confirmed": attempt["cursor"] if attempt else 0})
    return {"grant": grant["code"], "reviewer": grant["reviewer"], "grant_status": access.phase(grant, at),
            "assets": entries, "complete": bool(entries) and all(item["received"] is not None for item in entries)}


def classify(latest, receipt, at):
    if receipt:
        return "received"
    if latest is None:
        return "not_requested"
    if latest["status"] == "open":
        return "stopped" if at >= latest["until"] else "receiving"
    return "stopped"


def receipt_index(db, peer, at, raw, audit):
    fields(raw, optional=("after", "limit", "release"))
    after = integer(raw.get("after", 0), "游标", maximum=MAX_ID)
    size = integer(raw.get("limit", 35), "页长", 1, 80)
    condition = ["recipient=?" if peer.role == "reviewer" else "organisation=?", "seq>?"]
    args = [peer.code if peer.role == "reviewer" else peer.organisation, after]
    if "release" in raw:
        condition.append("release=?")
        args.append(ident(raw["release"]))
    found = db.execute(
        f"""SELECT seq,delivery,release,asset,signed_at,recipient
            FROM receipts WHERE {' AND '.join(condition)} ORDER BY seq LIMIT ?""",
        (*args, size + 1),
    ).fetchall()
    return {"items": [dict(row) for row in found[:size]], "next": found[size - 1]["seq"] if len(found) > size else None}


def stalled(db, peer, at, raw, audit):
    if peer.role == "reviewer":
        forbidden()
    fields(raw, ("release",), ("quiet_seconds", "after", "limit"))
    row = releases.owned(db, peer, raw["release"])
    past = integer(raw.get("quiet_seconds", 300), "停滞时长", 1, 86_400)
    after = ident(raw["after"]) if "after" in raw else ""
    size = integer(raw.get("limit", 30), "页长", 1, 50)
    found = db.execute(
        """SELECT * FROM deliveries WHERE release=? AND code>? AND status='open' AND touched<=?
            ORDER BY code LIMIT ?""",
        (row["code"], after, at - past, size + 1),
    ).fetchall()
    return {"release": row["code"], "quiet_seconds": past,
            "items": [{"delivery": d["code"], "asset": d["asset"], "reviewer": d["reviewer"], "grant": d["grant_code"],
                       "confirmed": d["cursor"], "touched": d["touched"], "state": "elapsed" if at >= d["until"] else "quiet"}
                      for d in found[:size]],
            "next": found[size - 1]["code"] if len(found) > size else None}


def readiness(db, peer, at, raw, audit):
    fields(raw, ("release",))
    releases.writer(peer)
    row = releases.owned(db, peer, raw["release"], "publish")
    entries = []
    items = db.execute("SELECT * FROM assets WHERE release=? ORDER BY code", (row["code"],)).fetchall()
    missing = sorted({"work", "practice_report"} - {item["kind"] for item in items})
    for item in items:
        cursor, calculated, invalid = releases.actual_digest(db, item)
        if invalid:
            outcome = invalid
        elif cursor != item["length"]:
            outcome = "partial"
        elif calculated != item["digest"]:
            outcome = "asset_digest"
        else:
            outcome = "complete"
        entries.append({"asset": item["code"], "received": cursor, "declared": item["length"],
                        "kind": item["kind"], "state": outcome})
    publishable = row["status"] == "draft" and not missing and all(x["state"] == "complete" for x in entries)
    return {"release": row["code"], "state": row["status"], "ready": publishable,
            "missing_types": missing, "assets": entries}
