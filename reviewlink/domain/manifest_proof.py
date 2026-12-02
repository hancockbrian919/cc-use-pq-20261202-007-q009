"""冻结评阅所见清单以及可核验的授权范围。"""

import hmac

from ..protocol.credentials import mac
from ..protocol.values import digest, fail, fields, ident, integer, unseen
from . import access, releases


def selected(db, release, grant):
    rows = db.execute(
        """SELECT a.* FROM assets a JOIN grant_assets g ON a.code=g.asset
           WHERE a.release=? AND g.grant_code=? ORDER BY a.code""",
        (release["code"], grant["code"]),
    )
    return [releases.asset_info(row) for row in rows]


def assemble(db, release, grant, at):
    return {
        "format": 1, "project": release["project"], "release": release["code"],
        "manifest": release["manifest_hash"], "grant": grant["code"],
        "recipient": grant["reviewer"], "credential_version": grant["reviewer_version"],
        "at": at, "assets": selected(db, release, grant),
    }


def export(db, peer, at, raw, audit):
    fields(raw, ("grant",))
    grant = access.grant_for(db, raw["grant"])
    if not grant:
        unseen()
    if peer.role == "reviewer":
        release = access.current(db, grant, peer, at)
    else:
        release = releases.owned(db, peer, grant["release"])
        if access.phase(grant, at) != "available" or release["status"] != "sealed":
            fail("grant_inactive", "只能冻结当前评阅人的清单")
    document = assemble(db, release, grant, at)
    return {"scope": document, "seal": mac(audit.key, document, b"manifest-scope")}


def verify(db, key, raw):
    fields(raw, ("scope", "seal"))
    document = fields(raw["scope"], ("format", "project", "release", "manifest", "grant",
                                    "recipient", "credential_version", "at", "assets"))
    signature = digest(raw["seal"])
    if not hmac.compare_digest(signature, mac(key, document, b"manifest-scope")):
        return {"valid": False, "reason": "seal"}
    grant = access.grant_for(db, ident(document["grant"], "授权"))
    release = releases.release_for(db, ident(document["release"], "版本"))
    if not grant or not release or grant["release"] != release["code"]:
        return {"valid": False, "reason": "boundary"}
    at = integer(document["at"], "截面时刻")
    if (not grant["starts"] <= at < grant["ends"] or release["sealed"] is None
            or release["sealed"] > at or grant["removed"] is not None and at > grant["removed"]):
        return {"valid": False, "reason": "authority"}
    if assemble(db, release, grant, at) != document:
        return {"valid": False, "reason": "assets"}
    return {"valid": True, "release": release["code"], "grant": grant["code"], "count": len(document["assets"])}
