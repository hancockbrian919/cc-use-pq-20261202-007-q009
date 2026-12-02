"""验证实际业务记录和受保护的活动凭证相互支持。"""

from ..protocol.values import canonical, read_json, sha


def collect(db, kind):
    return {
        row["subject"]: row
        for row in db.execute("SELECT * FROM activity WHERE kind=? ORDER BY number", (kind,))
    }


def discrepancy(section, subject, reason):
    return {"section": section, "record": subject, "code": reason}


def lifecycle(db):
    opened = collect(db, "release_created")
    sealed = collect(db, "release_sealed")
    closed = collect(db, "release_closed")
    for row in db.execute("SELECT * FROM releases ORDER BY code"):
        code = row["code"]
        initial = opened.get(code)
        if not initial or initial["at"] != row["created"] or initial["organisation"] != row["organisation"]:
            yield discrepancy("activity", code, "release_creation")
        final = sealed.get(code)
        if row["sealed"] is not None and (
            not final or final["at"] != row["sealed"] or final["organisation"] != row["organisation"]
            or read_json(final["details"]).get("digest") != row["manifest_hash"]
        ):
            yield discrepancy("activity", code, "release_seal")
        if row["closed"] is not None:
            removed = closed.get(code)
            if (not removed or removed["at"] != row["closed"] or removed["organisation"] != row["organisation"]
                    or read_json(removed["details"]).get("reason") != row["closing_reason"]):
                yield discrepancy("activity", code, "release_closure")


def approvals(db):
    issued = collect(db, "grant_added")
    removed = collect(db, "grant_removed")
    for row in db.execute("SELECT g.*,r.organisation FROM grants g JOIN releases r ON r.code=g.release ORDER BY g.code"):
        code = row["code"]
        first = issued.get(code)
        if not grant_event(first, row, "created"):
            yield discrepancy("activity", code, "grant_issue")
        else:
            details = read_json(first["details"])
            if details.get("starts") != row["starts"] or details.get("ends") != row["ends"]:
                yield discrepancy("activity", code, "grant_window")
            bound = [value["asset"] for value in db.execute(
                "SELECT asset FROM grant_assets WHERE grant_code=? ORDER BY asset", (code,),
            )]
            if details.get("scope_hash") != sha(canonical(bound)) or details.get("count") != len(bound):
                yield discrepancy("activity", code, "grant_scope")
        if row["removed"] is not None:
            last = removed.get(code)
            if not grant_event(last, row, "removed") or read_json(last["details"]).get("cause") != row["cause"]:
                yield discrepancy("activity", code, "grant_revocation")


def grant_event(event, row, timestamp):
    return bool(event and event["at"] == row[timestamp] and event["owner"] == row["reviewer"]
                and event["organisation"] == row["organisation"]
                and read_json(event["details"]).get("release") == row["release"])


def exchanges(db):
    started = collect(db, "delivery_started")
    finished = collect(db, "delivery_finished")
    stopped = collect(db, "delivery_closed")
    for row in db.execute(
        """SELECT d.*,r.organisation,r.manifest_hash FROM deliveries d
           JOIN releases r ON r.code=d.release ORDER BY d.code"""
    ):
        code = row["code"]
        if not grant_event(started.get(code), row, "created"):
            yield discrepancy("activity", code, "delivery_start")
        if row["status"] == "completed":
            final = finished.get(code)
            if not grant_event(final, row, "closed"):
                yield discrepancy("activity", code, "delivery_completion")
            else:
                contents = read_json(final["details"])
                if contents.get("asset") != row["asset"] or contents.get("manifest") != row["manifest_hash"]:
                    yield discrepancy("activity", code, "delivery_manifest")
        if row["status"] == "closed":
            last = stopped.get(code)
            if not grant_event(last, row, "closed"):
                yield discrepancy("activity", code, "delivery_stop")
            else:
                contents = read_json(last["details"])
                if contents.get("cause") != row["reason"] or contents.get("confirmed") != row["cursor"]:
                    yield discrepancy("activity", code, "delivery_checkpoint")


def credentials(db):
    registered = collect(db, "peer_registered")
    revised = collect(db, "peer_changed")
    for peer in db.execute("SELECT * FROM peers ORDER BY code"):
        code = peer["code"]
        first = registered.get(code)
        if not first or first["organisation"] != peer["organisation"] or read_json(first["details"]).get("role") != peer["role"]:
            yield discrepancy("activity", code, "peer_registration")
        current = revised.get(code)
        if current:
            actual = read_json(current["details"])
            if (current["organisation"] != peer["organisation"] or actual.get("version") != peer["version"]
                    or actual.get("active") != bool(peer["active"])):
                yield discrepancy("activity", code, "peer_version")
        elif peer["version"] != 1 or not peer["active"]:
            yield discrepancy("activity", code, "peer_history")
