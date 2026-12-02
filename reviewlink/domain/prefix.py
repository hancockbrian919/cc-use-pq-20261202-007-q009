"""核验恢复时已经确认的材料前缀，支持分页而不披露未授权数据。"""

from ..protocol.values import CHUNK_SIZE, fail, fields, integer
from . import access, deliveries, releases

MAX_PAGE = 80


def describe(db, peer, at, raw, audit):
    fields(raw, ("delivery", "offset"), ("limit",))
    transfer = deliveries.mine(db, peer, raw["delivery"])
    grant = access.grant_for(db, transfer["grant_code"])
    release = access.current(db, grant, peer, at)
    if transfer["version"] != peer.version or not access.belongs(db, grant["code"], transfer["asset"]):
        fail("delivery_inactive", "当前凭证不能核对该前缀")
    if transfer["status"] != "completed":
        deliveries.ability(db, peer, at, transfer)
    cursor = transfer["cursor"]
    start = integer(raw["offset"], "前缀偏移", maximum=cursor)
    if start % CHUNK_SIZE and start != cursor:
        fail("resume_offset", "前缀偏移必须对齐数据块")
    size = integer(raw.get("limit", 45), "页长", 1, MAX_PAGE)
    found = db.execute(
        """SELECT offset,digest,length(data) AS size FROM blocks
           WHERE release=? AND asset=? AND offset>=? AND offset<? ORDER BY offset LIMIT ?""",
        (release["code"], transfer["asset"], start, cursor, size),
    ).fetchall()
    next_offset = start
    items = []
    for row in found:
        if row["offset"] != next_offset or not 0 < row["size"] <= CHUNK_SIZE or row["offset"] + row["size"] > cursor:
            fail("archive_integrity", "已确认的前缀没有连续存储")
        next_offset += row["size"]
        items.append(dict(row))
    if next_offset < cursor and len(items) < size:
        fail("archive_integrity", "已确认的前缀缺少数据块")
    return {"cursor": cursor, "manifest": release["manifest_hash"], "items": items,
            "offset": start, "next": next_offset if next_offset < cursor else None}
