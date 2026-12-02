"""记录明确到版本、受邀人和材料的评阅授权。"""

from ..protocol.credentials import row_for
from ..protocol.values import canonical, fail, fields, ident, ids, integer, note, sha, unseen
from . import releases

MAX_WINDOW = 30 * 86400


def grant_for(db, code):
    return db.execute("SELECT * FROM grants WHERE code=?", (ident(code, "授权"),)).fetchone()


def belongs(db, code, asset):
    return bool(db.execute("SELECT 1 FROM grant_assets WHERE grant_code=? AND asset=?", (code, asset)).fetchone())


def phase(row, at):
    if row["removed"] is not None:
        return "revoked"
    if at < row["starts"]:
        return "scheduled"
    if at >= row["ends"]:
        return "expired"
    return "available"


def current(db, row, peer, at):
    if row["reviewer"] != peer.code:
        unseen()
    release = releases.release_for(db, row["release"])
    if release["status"] != "sealed" or row["reviewer_version"] != peer.version or phase(row, at) != "available":
        fail("grant_inactive", "授权窗口已结束、尚未生效或已撤回")
    return release


def issue(db, peer, at, raw, audit):
    releases.writer(peer)
    fields(raw, ("grant", "release", "reviewer", "assets", "starts", "ends"))
    target = releases.owned(db, peer, raw["release"], "publish")
    if target["status"] != "sealed":
        fail("release_unavailable", "只能为当前已冻结版本授权")
    reviewer = row_for(db, ident(raw["reviewer"], "受邀人员"))
    if not reviewer or reviewer["role"] != "reviewer" or not reviewer["active"]:
        fail("reviewer_unavailable", "受邀人员尚未登记或停用")
    chosen = sorted(ids(raw["assets"]))
    for code in chosen:
        if not releases.asset_for(db, target["code"], code):
            unseen()
    starts = integer(raw["starts"], "授权开始", at, at + MAX_WINDOW)
    ends = integer(raw["ends"], "授权截止", starts + 1, starts + MAX_WINDOW)
    code = ident(raw["grant"], "授权")
    if grant_for(db, code):
        fail("grant_exists", "授权编号已使用")
    db.execute(
        "INSERT INTO grants(code,release,reviewer,reviewer_version,issuer,starts,ends,created) VALUES(?,?,?,?,?,?,?,?)",
        (code, target["code"], reviewer["code"], reviewer["version"], peer.code, starts, ends, at),
    )
    db.executemany("INSERT INTO grant_assets VALUES(?,?)", ((code, item) for item in chosen))
    audit.append(db, at, "grant_added", target["organisation"], code, owner=reviewer["code"],
                 details={"release": target["code"], "starts": starts, "ends": ends,
                          "count": len(chosen), "scope_hash": sha(canonical(chosen))})
    return {"grant": code, "assets": chosen, "reviewer": reviewer["code"], "release": target["code"], "starts": starts, "ends": ends}


def remove(db, row, at, cause, audit):
    if row["removed"] is not None:
        return False
    target = releases.release_for(db, row["release"])
    db.execute("UPDATE grants SET removed=?,cause=? WHERE code=?", (at, cause, row["code"]))
    audit.append(db, at, "grant_removed", target["organisation"], row["code"], owner=row["reviewer"],
                 details={"release": row["release"], "cause": cause})
    return True


def revoke(db, peer, at, raw, audit):
    releases.writer(peer)
    fields(raw, ("grant", "reason"))
    row = grant_for(db, raw["grant"])
    if not row:
        unseen()
    releases.owned(db, peer, row["release"], "publish")
    return row, remove(db, row, at, note(raw["reason"], "撤权原因"), audit)


def revoke_all(db, at, predicate, args, cause, audit):
    statements = db.execute(f"SELECT * FROM grants WHERE removed IS NULL AND ({predicate}) ORDER BY code", args).fetchall()
    return [row["code"] for row in statements if remove(db, row, at, cause, audit)]


def describe(db, peer, at, raw, audit):
    fields(raw, ("grant",))
    row = grant_for(db, raw["grant"])
    if not row:
        unseen()
    if peer.role == "reviewer":
        release = current(db, row, peer, at)
    else:
        release = releases.owned(db, peer, row["release"])
    permitted = db.execute(
        """SELECT a.* FROM assets a JOIN grant_assets g ON a.code=g.asset
           WHERE a.release=? AND g.grant_code=? ORDER BY a.code""",
        (row["release"], row["code"]),
    ).fetchall()
    result = {name: row[name] for name in ("code", "release", "starts", "ends", "reviewer")}
    return result | {
        "status": phase(row, at), "assets": [releases.asset_info(it) for it in permitted],
        "manifest": release["manifest_hash"], "project": release["project"],
        "release_title": release["title"],
    }
