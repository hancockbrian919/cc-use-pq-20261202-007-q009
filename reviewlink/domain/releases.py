"""按申请成果的版本管理传输清单、分块上送和发布冻结。"""

import hashlib

from ..protocol.values import (
    CHUNK_SIZE, MAX_ASSET, MAX_OBJECTS, MAX_RELEASE, canonical, choose, digest,
    fail, fields, forbidden, ident, integer, note, sha, unb64, unseen,
)

KINDS = {"work", "practice_report", "storyboard", "production_log", "credit_statement"}


def release_for(db, code):
    return db.execute("SELECT * FROM releases WHERE code=?", (ident(code, "成果版本"),)).fetchone()


def asset_for(db, release, code):
    return db.execute("SELECT * FROM assets WHERE release=? AND code=?", (release, ident(code, "材料"))).fetchone()


def owned(db, peer, code, status=None):
    row = release_for(db, code)
    if not row or row["organisation"] != peer.organisation or peer.role == "reviewer":
        unseen()
    if (status == "draft" or status == "publish") and row["publisher"] != peer.code:
        forbidden()
    if status == "draft" and row["status"] != "draft":
        fail("release_frozen", "材料版本已冻结或撤下")
    return row


def writer(peer):
    if peer.role != "publisher":
        forbidden()


def create(db, peer, at, raw, audit):
    writer(peer)
    fields(raw, ("release", "project", "title"))
    code = ident(raw["release"], "成果版本")
    project = ident(raw["project"], "申请")
    title = note(raw["title"], "标题", 110)
    if release_for(db, code):
        fail("release_exists", "成果版本已登记")
    db.execute("INSERT INTO releases(code,project,publisher,organisation,title,status,created) VALUES(?,?,?,?,?,'draft',?)",
               (code, project, peer.code, peer.organisation, title, at))
    audit.append(db, at, "release_created", peer.organisation, code, details={"project": project, "publisher": peer.code})
    return {"release": code, "project": project, "status": "draft"}


def asset_info(row):
    return {name: row[name] for name in ("code", "kind", "title", "length", "digest")}


def manifest(db, row):
    assets = db.execute("SELECT * FROM assets WHERE release=? ORDER BY code", (row["code"],)).fetchall()
    return {"format": 1, "release": row["code"], "project": row["project"],
            "publisher": row["publisher"], "organisation": row["organisation"],
            "title": row["title"], "assets": [asset_info(item) for item in assets]}


def declare(db, peer, at, raw, audit):
    writer(peer)
    fields(raw, ("release", "asset", "title", "kind", "length", "digest"))
    row = owned(db, peer, raw["release"], "draft")
    code = ident(raw["asset"], "材料")
    title = note(raw["title"], "材料名")
    kind = choose(raw["kind"], KINDS, "材料类型")
    length = integer(raw["length"], "材料长度", 1, MAX_ASSET)
    expected = digest(raw["digest"])
    if asset_for(db, row["code"], code):
        fail("asset_exists", "本版本已登记同编号材料")
    count, size = db.execute("SELECT count(*),COALESCE(sum(length),0) FROM assets WHERE release=?",
                             (row["code"],)).fetchone()
    if count >= MAX_OBJECTS or size + length > MAX_RELEASE:
        fail("release_capacity", "成果版本的材料数量或大小超限")
    db.execute("INSERT INTO assets(release,code,kind,title,length,digest) VALUES(?,?,?,?,?,?)",
               (row["code"], code, kind, title, length, expected))
    audit.append(db, at, "asset_declared", peer.organisation, row["code"],
                 details={"asset": code, "kind": kind, "length": length})
    return asset_info(asset_for(db, row["code"], code))


def block_for(db, release, asset, offset):
    return db.execute("SELECT * FROM blocks WHERE release=? AND asset=? AND offset=?",
                      (release, asset, offset)).fetchone()


def chunk(db, peer, at, raw, audit):
    writer(peer)
    fields(raw, ("release", "asset", "offset", "data", "digest"))
    row = owned(db, peer, raw["release"], "draft")
    item = asset_for(db, row["code"], raw["asset"])
    if not item:
        unseen()
    offset = integer(raw["offset"], "起始字节", maximum=item["length"] - 1)
    provided = digest(raw["digest"])
    content = unb64(raw["data"])
    target = min(CHUNK_SIZE, item["length"] - offset)
    if offset % CHUNK_SIZE or len(content) != target:
        fail("block_shape", "必须使用对齐的完整数据块，最后一块可以较短")
    if provided != sha(content):
        fail("block_digest", "数据块与声明摘要不符")
    if offset < item["received"]:
        old = block_for(db, row["code"], item["code"], offset)
        if not old or old["digest"] != provided:
            fail("block_conflict", "相同偏移已按不同内容写入")
        return {"next": item["received"], "repeat": True}
    if offset != item["received"]:
        fail("block_order", "请从服务器确认的字节位置继续")
    db.execute("INSERT INTO blocks VALUES(?,?,?,?,?)", (row["code"], item["code"], offset, provided, content))
    advanced = offset + len(content)
    db.execute("UPDATE assets SET received=? WHERE release=? AND code=?", (advanced, row["code"], item["code"]))
    return {"next": advanced, "repeat": False}


def upload_status(db, peer, at, raw, audit):
    writer(peer)
    fields(raw, ("release", "asset"))
    row = owned(db, peer, raw["release"], "publish")
    data = asset_for(db, row["code"], raw["asset"])
    if not data:
        unseen()
    return {"release": row["code"], "asset": data["code"], "next": data["received"], "length": data["length"],
            "status": row["status"]}


def actual_digest(db, item):
    cursor = 0
    hash_value = hashlib.sha256()
    invalid = None
    for block in db.execute("SELECT * FROM blocks WHERE release=? AND asset=? ORDER BY offset",
                            (item["release"], item["code"])):
        data = block["data"]
        if (cursor != block["offset"] or len(data) != min(CHUNK_SIZE, item["length"] - cursor)
                or not data or sha(data) != block["digest"]):
            invalid = "block_integrity"
            break
        hash_value.update(data)
        cursor += len(data)
    if not invalid and cursor != item["received"]:
        invalid = "cursor"
    return cursor, hash_value.hexdigest(), invalid


def discard_asset(db, peer, at, raw, audit):
    writer(peer)
    fields(raw, ("release", "asset"))
    row = owned(db, peer, raw["release"], "draft")
    item = asset_for(db, row["code"], raw["asset"])
    if not item:
        unseen()
    db.execute("DELETE FROM blocks WHERE release=? AND asset=?", (row["code"], item["code"]))
    db.execute("DELETE FROM assets WHERE release=? AND code=?", (row["code"], item["code"]))
    removed = {"asset": item["code"], "discarded_bytes": item["received"]}
    audit.append(db, at, "asset_discarded", peer.organisation, row["code"], details=removed)
    return removed


def seal(db, peer, at, raw, audit):
    writer(peer)
    fields(raw, ("release",))
    row = owned(db, peer, raw["release"], "draft")
    items = db.execute("SELECT * FROM assets WHERE release=? ORDER BY code", (row["code"],)).fetchall()
    if not {"work", "practice_report"} <= {item["kind"] for item in items}:
        fail("incomplete_manifest", "正式版本至少需要作品和实践报告")
    for item in items:
        if item["length"] != item["received"]:
            fail("upload_incomplete", "还有材料没有收完")
        _, computed, error = actual_digest(db, item)
        if error or item["digest"] != computed:
            fail("asset_integrity", "上送内容与声明摘要不一致")
    frozen = manifest(db, row)
    proof = sha(canonical(frozen))
    db.execute("UPDATE releases SET status='sealed',sealed=?,manifest_hash=? WHERE code=?", (at, proof, row["code"]))
    audit.append(db, at, "release_sealed", peer.organisation, row["code"],
                 details={"digest": proof, "assets": len(items)})
    return {"manifest": frozen, "digest": proof, "sealed": at}


def close(db, peer, at, raw, audit):
    writer(peer)
    fields(raw, ("release", "reason"))
    row = owned(db, peer, raw["release"], "publish")
    why = note(raw["reason"], "撤下原因")
    if row["status"] == "closed":
        return row, False
    db.execute("UPDATE releases SET status='closed',closed=?,closing_reason=? WHERE code=?", (at, why, row["code"]))
    audit.append(db, at, "release_closed", peer.organisation, row["code"], details={"reason": why})
    return row, True
