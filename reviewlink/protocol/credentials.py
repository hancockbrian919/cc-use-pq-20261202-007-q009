"""隔离节点凭据和消息认证，限定时间窗内的一次传输。"""

import hmac
import secrets

from ..protocol.values import Peer, b64, canonical, choose, digest, fail, fields, ident, integer, sha, unb64

CLOCK_SKEW = 120
ROLES = {"publisher", "reviewer", "auditor"}


def make_secret():
    return secrets.token_bytes(32)


def key_from_text(text):
    key = unb64(text, 32)
    if len(key) != 32:
        fail("credential", "凭证必须包含 32 字节的共享材料")
    return key


def encode_secret(key):
    return b64(key)


def row_for(db, code):
    return db.execute("SELECT * FROM peers WHERE code=?", (code,)).fetchone()


def mac(key, envelope, purpose):
    message = b"reviewlink/" + purpose + b"/v1\0" + canonical(envelope)
    return hmac.digest(key, message, "sha256").hex()


def make_message(key, peer, at, action, body, request):
    envelope = {"protocol": 1, "peer": peer, "time": at, "reference": sha(secrets.token_bytes(32)),
                "action": action, "request": request, "body": body}
    return envelope | {"proof": mac(key, envelope, b"request")}


def authenticate(db, document, at):
    fields(document, ("protocol", "peer", "time", "reference", "action", "request", "body", "proof"))
    integer(document["protocol"], "协议版本", 1, 1)
    who = ident(document["peer"], "客户端编号")
    timestamp = integer(document["time"], "发信时刻")
    ref = digest(document["reference"])
    supplied = digest(document["proof"])
    ident(document["action"], "操作")
    ident(document["request"], "办理编号")
    fields(document["body"], optional=document["body"].keys() if isinstance(document["body"], dict) else ())
    saved = row_for(db, who)
    unsigned = {key: value for key, value in document.items() if key != "proof"}
    expected = mac(saved["material"] if saved else bytes(32), unsigned, b"request")
    if not hmac.compare_digest(supplied, expected) or not saved or not saved["active"] or abs(at - timestamp) > CLOCK_SKEW:
        fail("authenticate", "消息认证失败")
    seen = db.execute("SELECT 1 FROM messages WHERE peer=? AND version=? AND reference=?",
                      (who, saved["version"], ref)).fetchone()
    if seen:
        fail("replayed", "该传输信封已处理，请以新信封查询原办理")
    db.execute("INSERT INTO messages VALUES(?,?,?,?)", (who, saved["version"], ref, at))
    return Peer(who, saved["role"], saved["organisation"], saved["version"])


def sweep(db, at):
    cutoff = at - 2 * CLOCK_SKEW
    result = db.execute("DELETE FROM messages WHERE received<?", (cutoff,))
    return result.rowcount


def register(db, raw):
    fields(raw, ("code", "organisation", "role", "material"))
    peer, institution = ident(raw["code"]), ident(raw["organisation"], "机构")
    role, key = choose(raw["role"], ROLES, "客户端岗位"), key_from_text(raw["material"])
    if row_for(db, peer):
        fail("peer_exists", "客户端身份已存在")
    if db.execute("SELECT 1 FROM peers WHERE material=?", (key,)).fetchone():
        fail("credential_in_use", "共享材料必须独立签发")
    db.execute("INSERT INTO peers(code,organisation,role,material) VALUES(?,?,?,?)", (peer, institution, role, key))
    return Peer(peer, role, institution, 1)


def change(db, raw):
    fields(raw, ("code", "mode"), ("material",))
    code = ident(raw["code"])
    mode = choose(raw["mode"], {"disable", "enable", "rotate"}, "变更方式")
    saved = row_for(db, code)
    if not saved:
        fail("peer_missing", "客户端身份不存在")
    is_rotation = mode == "rotate"
    if is_rotation != ("material" in raw):
        fail("credential", "轮换凭证必须提供新材料")
    target = saved["active"] if is_rotation else int(mode == "enable")
    material = key_from_text(raw["material"]) if is_rotation else saved["material"]
    if is_rotation and db.execute("SELECT 1 FROM peers WHERE material=?", (material,)).fetchone():
        fail("credential_in_use", "轮换必须使用未登记的新凭证")
    altered = is_rotation or saved["active"] != target
    version = saved["version"] + int(altered)
    if altered:
        db.execute("UPDATE peers SET active=?,material=?,version=? WHERE code=?", (target, material, version, code))
    return {"code": code, "organisation": saved["organisation"], "role": saved["role"],
            "active": bool(target), "version": version, "changed": altered}
