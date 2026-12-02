"""按发布机构和当前授权列出可用版本，并标明在途状态。"""

from ..protocol.values import choose, fields, ident, integer, unseen
from . import access, releases


def page(raw):
    return (ident(raw["after"], "游标") if "after" in raw else "",
            integer(raw.get("limit", 25), "页长", 1, 50))


def result(rows, size, convert):
    return {"items": [convert(row) for row in rows[:size]],
            "next": rows[size - 1]["code"] if len(rows) > size else None}


def list_releases(db, peer, at, raw, audit):
    fields(raw, optional=("after", "limit", "project", "status"))
    if peer.role == "reviewer":
        unseen()
    after, size = page(raw)
    args = [peer.organisation, after]
    query = ["organisation=?", "code>?"]
    if "project" in raw:
        query.append("project=?")
        args.append(ident(raw["project"]))
    if "status" in raw:
        query.append("status=?")
        args.append(choose(raw["status"], {"draft", "sealed", "closed"}))
    rows = db.execute(
        f"SELECT * FROM releases WHERE {' AND '.join(query)} ORDER BY code LIMIT ?", (*args, size + 1),
    ).fetchall()
    return result(rows, size, lambda row: {
        key: row[key] for key in ("code", "project", "status", "title", "manifest_hash", "created", "sealed", "closed")
    })


def inspect_release(db, peer, at, raw, audit):
    fields(raw, ("release",))
    row = releases.owned(db, peer, raw["release"])
    snapshot = releases.manifest(db, row)
    uploads = db.execute("SELECT code,received FROM assets WHERE release=?", (row["code"],)).fetchall()
    return {"manifest": snapshot, "status": row["status"], "frozen": row["manifest_hash"],
            "uploads": {x["code"]: x["received"] for x in uploads} if row["status"] == "draft" else {}}


def list_grants(db, peer, at, raw, audit):
    fields(raw, optional=("after", "limit", "release"))
    after, size = page(raw)
    selector, args = ["g.code>?"], [after]
    if "release" in raw:
        selector.append("g.release=?")
        args.append(ident(raw["release"]))
    if peer.role == "reviewer":
        selector.extend(("g.reviewer=?", "g.reviewer_version=?", "r.status='sealed'",
                         "g.starts<=?", "g.ends>?", "g.removed IS NULL"))
        args.extend((peer.code, peer.version, at, at))
    else:
        selector.append("r.organisation=?")
        args.append(peer.organisation)
    found = db.execute(
        f"""SELECT g.*,r.title,r.manifest_hash,r.status AS release_state FROM grants g JOIN releases r ON r.code=g.release
            WHERE {' AND '.join(selector)} ORDER BY g.code LIMIT ?""", (*args, size + 1),
    ).fetchall()
    return result(found, size, lambda row: {
        "code": row["code"], "release": row["release"], "starts": row["starts"], "ends": row["ends"],
        "title": row["title"], "manifest": row["manifest_hash"], "status": access.phase(row, at),
        "reviewer": row["reviewer"], "release_state": row["release_state"],
    })


def list_deliveries(db, peer, at, raw, audit):
    fields(raw, optional=("after", "limit", "grant", "status"))
    after, size = page(raw)
    query, args = ["d.code>?"], [after]
    if "grant" in raw:
        query.append("d.grant_code=?")
        args.append(ident(raw["grant"]))
    if "status" in raw:
        target = choose(raw["status"], {"open", "completed", "closed", "expired"})
        if target == "expired":
            query.append("d.status='open' AND d.until<=?")
            args.append(at)
        elif target == "open":
            query.append("d.status='open' AND d.until>?")
            args.append(at)
        else:
            query.append("d.status=?")
            args.append(target)
    query.append("d.reviewer=?" if peer.role == "reviewer" else "r.organisation=?")
    args.append(peer.code if peer.role == "reviewer" else peer.organisation)
    rows = db.execute(
        f"""SELECT d.*,a.length,a.digest FROM deliveries d JOIN releases r ON r.code=d.release
            JOIN assets a ON a.release=d.release AND a.code=d.asset
            WHERE {' AND '.join(query)} ORDER BY d.code LIMIT ?""", (*args, size + 1),
    ).fetchall()
    from .deliveries import preview
    return result(rows, size, lambda row: preview(row, row, at))
