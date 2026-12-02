"""为本机构出具可重新核对的成果交付记录。"""

from collections import Counter
import hmac

from ..protocol.credentials import mac
from ..protocol.values import MAX_ID, digest, fail, fields, forbidden, ident, integer
from . import releases

MAX_EVENTS = 80
CATEGORIES = {"release_created", "asset_declared", "asset_discarded", "release_sealed",
              "release_closed", "grant_added", "grant_removed", "delivery_started",
              "delivery_finished", "delivery_closed"}


def collect(db, organisation, release, first, watermark):
    from .audit import value
    result = []
    for row in db.execute(
        """SELECT * FROM activity WHERE organisation=? AND number>? AND number<=?
           ORDER BY number""", (organisation, first, watermark),
    ):
        if row["kind"] not in CATEGORIES:
            continue
        event = value(row)
        if (event["details"].get("release") or release_from_direct(event)) != release:
            continue
        projection = {k: event[k] for k in ("number", "kind", "at", "subject", "owner", "details")}
        result.append(projection)
        if len(result) > MAX_EVENTS:
            fail("trace_capacity", "记录较多，请缩小事件区间")
    return result


def release_from_direct(event):
    if event["kind"].startswith("release_") or event["kind"].startswith("asset_"):
        return event["subject"]
    return None


def assemble(db, release, first, watermark):
    events = collect(db, release["organisation"], release["code"], first, watermark)
    by_kind = Counter(event["kind"] for event in events)
    return {"release": release["code"], "organisation": release["organisation"], "after": first,
            "through": watermark, "events": events, "counts": dict(sorted(by_kind.items()))}


def export(db, peer, at, raw, audit):
    if peer.role != "auditor":
        forbidden()
    fields(raw, ("release",), ("after", "through"))
    target = releases.owned(db, peer, raw["release"])
    maximum = db.execute("SELECT COALESCE(max(number),0) FROM activity").fetchone()[0]
    first = integer(raw.get("after", 0), "起始事件之后", maximum=maximum)
    tail = integer(raw.get("through", maximum), "最后事件", first, maximum)
    result = assemble(db, target, first, tail)
    return {"trace": result, "seal": mac(audit.key, result, b"trace")}


def verify(db, audit, raw):
    fields(raw, ("trace", "seal"))
    payload = fields(raw["trace"], ("release", "organisation", "after", "through", "events", "counts"))
    seal = digest(raw["seal"])
    if not hmac.compare_digest(mac(audit.key, payload, b"trace"), seal):
        return {"valid": False, "reason": "seal"}
    target = releases.release_for(db, ident(payload["release"]))
    if target is None or target["organisation"] != payload["organisation"]:
        return {"valid": False, "reason": "release"}
    first = integer(payload["after"], "起点", maximum=MAX_ID)
    last = integer(payload["through"], "终点", first, MAX_ID)
    if last and not db.execute("SELECT 1 FROM activity WHERE number=?", (last,)).fetchone():
        return {"valid": False, "reason": "boundary"}
    if assemble(db, target, first, last) != payload:
        return {"valid": False, "reason": "trace"}
    return {"valid": True, "counts": payload["counts"], "release": target["code"]}
