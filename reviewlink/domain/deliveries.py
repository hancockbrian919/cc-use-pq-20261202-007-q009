"""按当前授权推进分块实收，区分发出数据和客户端确认。"""

from ..protocol.values import CHUNK_SIZE, b64, digest, fail, fields, forbidden, ident, integer, sha, unseen
from . import access, releases

MAX_DURATION = 20 * 60


def by_code(db, code):
    return db.execute("SELECT * FROM deliveries WHERE code=?", (ident(code, "传输编号"),)).fetchone()


def mine(db, peer, code):
    row = by_code(db, code)
    if not row or row["reviewer"] != peer.code or peer.role != "reviewer":
        unseen()
    return row


def ability(db, peer, at, row):
    grant = access.grant_for(db, row["grant_code"])
    release = access.current(db, grant, peer, at)
    if not access.belongs(db, grant["code"], row["asset"]):
        unseen()
    if row["version"] != peer.version or row["status"] != "open" or not row["created"] <= at < row["until"]:
        fail("delivery_inactive", "该传输不能继续，可查询已确认进度")
    return release, releases.asset_for(db, row["release"], row["asset"])


def preview(row, item, at):
    return {"delivery": row["code"], "grant": row["grant_code"], "release": row["release"],
            "asset": row["asset"], "length": item["length"], "digest": item["digest"],
            "confirmed": row["cursor"], "pending_offset": row["pending_offset"],
            "until": row["until"], "reason": row["reason"],
            "status": "expired" if row["status"] == "open" and at >= row["until"] else row["status"]}


def start(db, peer, at, raw, audit):
    if peer.role != "reviewer":
        forbidden()
    fields(raw, ("grant", "asset", "delivery"))
    code = ident(raw["delivery"], "传输编号")
    item = ident(raw["asset"], "材料")
    grant = access.grant_for(db, raw["grant"])
    if not grant:
        unseen()
    release = access.current(db, grant, peer, at)
    if not access.belongs(db, grant["code"], item):
        unseen()
    asset = releases.asset_for(db, release["code"], item)
    prior = by_code(db, code)
    if prior:
        if prior["reviewer"] != peer.code:
            unseen()
        if prior["grant_code"] != grant["code"] or prior["asset"] != item or prior["version"] != peer.version:
            fail("delivery_exists", "传输编号已用于另一办理")
        return preview(prior, asset, at)
    open_row = db.execute("SELECT * FROM deliveries WHERE grant_code=? AND asset=? AND status='open'",
                          (grant["code"], item)).fetchone()
    if open_row:
        if at < open_row["until"]:
            fail("delivery_open", "该材料已有传输，请使用其原编号继续")
        terminate(db, open_row, at, "elapsed", audit)
    until = min(at + MAX_DURATION, grant["ends"])
    db.execute(
        """INSERT INTO deliveries(code,grant_code,release,asset,reviewer,version,created,until,touched,status)
           VALUES(?,?,?,?,?,?,?,?,?,'open')""",
        (code, grant["code"], release["code"], item, peer.code, peer.version, at, until, at),
    )
    audit.append(db, at, "delivery_started", release["organisation"], code, owner=peer.code,
                 details={"grant": grant["code"], "asset": item, "release": release["code"]})
    return preview(by_code(db, code), asset, at)


def status(db, peer, at, raw, audit):
    fields(raw, ("delivery",))
    if peer.role == "reviewer":
        row = mine(db, peer, raw["delivery"])
    else:
        row = by_code(db, raw["delivery"])
        if not row:
            unseen()
        releases.owned(db, peer, row["release"])
    return preview(row, releases.asset_for(db, row["release"], row["asset"]), at)


def next_block(db, peer, at, raw, audit):
    fields(raw, ("delivery", "offset"))
    row = mine(db, peer, raw["delivery"])
    _, item = ability(db, peer, at, row)
    offset = integer(raw["offset"], "起始字节", maximum=item["length"])
    if offset != row["cursor"]:
        fail("resume_offset", "请从最近确认的偏移继续传输")
    if offset == item["length"]:
        return {"complete": True, "offset": offset}
    block = releases.block_for(db, row["release"], row["asset"], offset)
    if not block or len(block["data"]) != min(CHUNK_SIZE, item["length"] - offset) or sha(block["data"]) != block["digest"]:
        fail("archive_integrity", "服务器块数据与冻结清单不符")
    if row["pending_offset"] is None:
        db.execute("UPDATE deliveries SET pending_offset=?,pending_hash=?,touched=? WHERE code=?",
                   (offset, block["digest"], at, row["code"]))
    elif row["pending_offset"] != offset or row["pending_hash"] != block["digest"]:
        fail("archive_integrity", "待确认位置与实际冻结材料不一致")
    return {"complete": False, "offset": offset, "digest": block["digest"], "data": b64(block["data"])}


def acknowledge(db, peer, at, raw, audit):
    fields(raw, ("delivery", "offset", "digest"))
    row = mine(db, peer, raw["delivery"])
    _, item = ability(db, peer, at, row)
    offset = integer(raw["offset"], "数据块位置", maximum=item["length"] - 1)
    supplied = digest(raw["digest"])
    if offset < row["cursor"]:
        old = releases.block_for(db, row["release"], row["asset"], offset)
        if not old or old["digest"] != supplied:
            fail("ack_mismatch", "确认与原已接受数据块不相符")
        return {"confirmed": row["cursor"], "repeat": True}
    if offset != row["pending_offset"] or supplied != row["pending_hash"]:
        fail("ack_mismatch", "只接受当前已发送数据块的确认")
    cursor = offset + min(CHUNK_SIZE, item["length"] - offset)
    db.execute("UPDATE deliveries SET cursor=?,pending_offset=NULL,pending_hash=NULL,touched=? WHERE code=?", (cursor, at, row["code"]))
    return {"confirmed": cursor, "repeat": False}


def terminate(db, row, at, reason, audit):
    if row["status"] != "open":
        return False
    db.execute("UPDATE deliveries SET status='closed',closed=?,reason=?,pending_offset=NULL,pending_hash=NULL WHERE code=?",
               (at, reason, row["code"]))
    release = releases.release_for(db, row["release"])
    audit.append(db, at, "delivery_closed", release["organisation"], row["code"], owner=row["reviewer"],
                 details={"grant": row["grant_code"], "release": row["release"], "confirmed": row["cursor"], "cause": reason})
    return True


def terminate_many(db, at, predicate, args, reason, audit):
    rows = db.execute(f"SELECT * FROM deliveries WHERE status='open' AND ({predicate}) ORDER BY code", args).fetchall()
    return [row["code"] for row in rows if terminate(db, row, at, reason, audit)]


def abandon(db, peer, at, raw, audit):
    fields(raw, ("delivery",))
    row = mine(db, peer, raw["delivery"])
    if row["version"] != peer.version:
        unseen()
    if row["status"] == "completed":
        fail("completed", "已签收的交付不能取消")
    changed = terminate(db, row, at, "recipient_cancelled", audit)
    return {"delivery": row["code"], "changed": changed}
