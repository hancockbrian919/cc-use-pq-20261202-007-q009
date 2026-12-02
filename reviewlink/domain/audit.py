"""记录材料提交、授权变化与实际交付，限定查询受众。"""

import hmac

from ..protocol.values import MAX_ID, canonical, choose, fields, integer, read_json

BEGINNING = "0" * 64

EVENTS = {
    "peer_registered", "peer_changed", "release_created", "asset_declared", "asset_discarded",
    "release_sealed", "release_closed", "grant_added", "grant_removed",
    "delivery_started", "delivery_finished", "delivery_closed", "receipt_exported",
}


def signature(secret, event):
    return hmac.digest(secret, b"reviewlink/activity/v1\0" + canonical(event), "sha256").hex()


def value(row):
    keys = ("number", "at", "kind", "organisation", "owner", "subject", "previous")
    return {name: row[name] for name in keys} | {"details": read_json(row["details"])}


class Audit:
    def __init__(self, key):
        self.key = key

    def append(self, db, at, kind, organisation, subject, *, owner=None, details=None):
        tip = db.execute("SELECT number,seal FROM activity ORDER BY number DESC LIMIT 1").fetchone()
        number = tip["number"] + 1 if tip else 1
        previous = tip["seal"] if tip else BEGINNING
        payload = {"number": number, "at": at, "kind": kind, "organisation": organisation,
                   "owner": owner, "subject": subject, "previous": previous, "details": details or {}}
        seal = signature(self.key, payload)
        db.execute(
            "INSERT INTO activity VALUES(?,?,?,?,?,?,?,?,?)",
            (number, at, kind, organisation, owner, subject, canonical(payload["details"]), previous, seal),
        )
        return number

    def verify(self, db):
        previous, expected = BEGINNING, 1
        for row in db.execute("SELECT * FROM activity ORDER BY number"):
            if row["number"] != expected or row["previous"] != previous or row["kind"] not in EVENTS:
                return {"valid": False, "at": expected, "reason": "order"}
            if not hmac.compare_digest(row["seal"], signature(self.key, value(row))):
                return {"valid": False, "at": expected, "reason": "seal"}
            previous, expected = row["seal"], expected + 1
        return {"valid": True, "count": expected - 1, "head": previous}


def listing(db, peer, document):
    fields(document, optional=("after", "limit", "kind"))
    after = integer(document.get("after", 0), "游标", maximum=MAX_ID)
    size = integer(document.get("limit", 30), "页长", 1, 80)
    where = ["number>?"]
    args = [after]
    if peer.role == "reviewer":
        where.append("owner=?")
        args.append(peer.code)
    else:
        where.append("organisation=?")
        args.append(peer.organisation)
    if "kind" in document:
        where.append("kind=?")
        args.append(choose(document["kind"], EVENTS, "事件"))
    found = db.execute(
        f"SELECT * FROM activity WHERE {' AND '.join(where)} ORDER BY number LIMIT ?", (*args, size + 1),
    ).fetchall()
    items = []
    for row in found[:size]:
        event = value(row)
        event.pop("previous")
        items.append(event)
    return {"events": items, "next": items[-1]["number"] if len(found) > size else None}
