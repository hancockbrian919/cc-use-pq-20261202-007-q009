"""在本机核对接收材料、电子回执及当时可见的清单。"""

import os

from .domain import manifest_proof, receipts
from .protocol import files
from .protocol.values import MAX_ASSET, fail


def local_digest(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as source:
        before = files.private_handle(source.fileno())
        length, computed = files.hash_file(source, MAX_ASSET)
        after = os.fstat(source.fileno())
        if before.st_mtime_ns != after.st_mtime_ns or before.st_size != after.st_size:
            fail("file_changed", "本机材料在核对时发生变化")
    return length, computed


def verify_received(application, source, signed, scope=None):
    with application.db.transaction() as db:
        original = receipts.verify(db, application.log.key, signed)
        if not original["valid"]:
            return original
        document = signed["envelope"]
        if scope is not None:
            admitted = manifest_proof.verify(db, application.log.key, scope)
            if not admitted["valid"]:
                return {"valid": False, "reason": "scope_" + admitted["reason"]}
            if not _covered(document, scope["scope"]):
                return {"valid": False, "reason": "coverage"}
    actual = local_digest(source)
    if actual != (document["length"], document["digest"]):
        return {"valid": False, "reason": "asset_digest", "seq": signed["seq"]}
    return original | {"asset": document["asset"], "digest": actual[1], "length": actual[0]}


def _covered(receipt, scope):
    for field in ("release", "grant", "manifest", "recipient", "credential_version", "project"):
        if receipt[field] != scope[field]:
            return False
    if scope["at"] > receipt["signed_at"]:
        return False
    return any(entry["code"] == receipt["asset"] and entry["length"] == receipt["length"]
               and entry["digest"] == receipt["digest"] for entry in scope["assets"])
