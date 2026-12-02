"""调度经过认证的办理并按事务提交跨职责的变化。"""

from dataclasses import dataclass
import time

from .domain import access, audit, catalogue, deliveries, manifest_proof, operations, prefix, receipts, reconcile, releases, trace
from .domain.database import operation
from .protocol import credentials
from .protocol.values import Problem, canonical, fail, integer, read_json, sha


def revoke(db, peer, at, body, log):
    row, changed = access.revoke(db, peer, at, body, log)
    closed = deliveries.terminate_many(db, at, "grant_code=?", (row["code"],), "grant_revoked", log) if changed else []
    return {"grant": row["code"], "changed": changed, "closed": closed}


def close_release(db, peer, at, body, log):
    row, changed = releases.close(db, peer, at, body, log)
    if not changed:
        return {"release": row["code"], "changed": False, "closed": [], "revoked": []}
    revoked = access.revoke_all(db, at, "release=?", (row["code"],), "release_closed", log)
    closed = deliveries.terminate_many(db, at, "release=?", (row["code"],), "release_closed", log)
    return {"release": row["code"], "changed": True, "closed": closed, "revoked": revoked}


def activity(db, peer, at, body, log):
    return audit.listing(db, peer, body)


@dataclass(frozen=True)
class Rule:
    function: object
    recall: bool = False


ACTIONS = {
    "create-release": Rule(releases.create, True),
    "declare-asset": Rule(releases.declare, True),
    "discard-asset": Rule(releases.discard_asset, True),
    "upload-block": Rule(releases.chunk),
    "upload-status": Rule(releases.upload_status),
    "seal-release": Rule(releases.seal, True),
    "close-release": Rule(close_release, True),
    "list-releases": Rule(catalogue.list_releases),
    "view-release": Rule(catalogue.inspect_release),
    "issue-grant": Rule(access.issue, True),
    "revoke-grant": Rule(revoke, True),
    "view-grant": Rule(access.describe),
    "list-grants": Rule(catalogue.list_grants),
    "start-delivery": Rule(deliveries.start),
    "delivery-status": Rule(deliveries.status),
    "next-block": Rule(deliveries.next_block),
    "ack-block": Rule(deliveries.acknowledge),
    "abandon-delivery": Rule(deliveries.abandon, True),
    "list-deliveries": Rule(catalogue.list_deliveries),
    "sign-receipt": Rule(receipts.sign_off),
    "view-receipt": Rule(receipts.view),
    "export-receipts": Rule(receipts.export, True),
    "activity": Rule(activity),
    "confirm-prefix": Rule(prefix.describe),
    "export-trace": Rule(trace.export),
    "export-manifest-scope": Rule(manifest_proof.export),
    "receipt-index": Rule(operations.receipt_index),
    "delivery-summary": Rule(operations.summaries),
    "release-readiness": Rule(operations.readiness),
    "stalled-deliveries": Rule(operations.stalled),
}


class Application:
    def __init__(self, database, key, clock=time.time):
        if not isinstance(key, bytes) or len(key) != 32:
            raise ValueError("服务器凭据密钥必须为 32 字节")
        self.db, self.clock = database, clock
        self.log = audit.Audit(key)

    def at(self):
        return integer(int(self.clock()), "服务器时刻")

    def register(self, raw):
        with self.db.transaction(write=True) as db:
            at = self.at()
            peer = credentials.register(db, raw)
            self.log.append(db, at, "peer_registered", peer.organisation, peer.code, details={"role": peer.role})
            return {"peer": peer.code, "version": peer.version, "role": peer.role}

    def change(self, raw):
        with self.db.transaction(write=True) as db:
            at = self.at()
            answer = credentials.change(db, raw)
            if not answer["changed"]:
                return answer | {"revoked": [], "closed": []}
            code = answer["code"]
            self.log.append(db, at, "peer_changed", answer["organisation"], code,
                            details={"version": answer["version"], "active": answer["active"]})
            revoked = access.revoke_all(db, at, "(reviewer=? OR issuer=?)", (code, code), "peer_changed", self.log)
            closed = deliveries.terminate_many(
                db, at, "grant_code IN (SELECT code FROM grants WHERE reviewer=? OR issuer=?)",
                (code, code), "peer_changed", self.log,
            )
            return answer | {"revoked": revoked, "closed": closed}

    def sweep(self):
        with self.db.transaction(write=True) as db:
            at = self.at()
            closed = deliveries.terminate_many(db, at, "until<=?", (at,), "elapsed", self.log)
            removed_messages = credentials.sweep(db, at)
            return {"closed": closed, "messages_removed": removed_messages}

    def handle(self, raw):
        problem = None
        with self.db.transaction(write=True) as db:
            at = self.at()
            peer = credentials.authenticate(db, raw, at)
            try:
                with operation(db):
                    response = self.dispatch(db, peer, at, raw)
            except Problem as error:
                problem = error
        if problem:
            raise problem
        return response

    def dispatch(self, db, peer, at, raw):
        action, request, body = raw["action"], raw["request"], raw["body"]
        route = ACTIONS.get(action)
        if route is None:
            fail("action", "未知操作")
        if not route.recall:
            return route.function(db, peer, at, body, self.log)
        fingerprint = sha(canonical(body))
        key = (peer.code, peer.version, action, request)
        attempt = db.execute(
            "SELECT body_hash,output FROM decisions WHERE peer=? AND version=? AND operation=? AND request=?", key,
        ).fetchone()
        if attempt:
            if attempt["body_hash"] != fingerprint:
                fail("request_reused", "同一办理编号不能提交不同正文")
            return read_json(attempt["output"])
        value = route.function(db, peer, at, body, self.log)
        db.execute("INSERT INTO decisions VALUES(?,?,?,?,?,?)", (*key, fingerprint, canonical(value)))
        return value

    def verify(self, raw, *, exported=False):
        verifier = receipts.verify_export if exported else receipts.verify
        with self.db.transaction() as db:
            return verifier(db, self.log.key, raw)

    def inspect(self):
        with self.db.transaction() as db:
            return reconcile.check(db, self.log)
