"""为本机管理者签发独立接入配置及核对登记状态。"""

from pathlib import Path

from .protocol import credentials, files
from .protocol.values import Problem, boolean, fail, fields, ident, integer


def issue(application, host, path, code, organisation, role, port=None):
    code = ident(code, "客户端")
    organisation = ident(organisation, "机构")
    saved_port = host.port if port is None else integer(port, "端口", 1, 65535)
    if not saved_port:
        fail("configuration", "临时监听端口必须明确写入客户端配置")
    config_path = Path(path).absolute()
    expected = {"peer": code, "authority": str(host.certificate), "port": saved_port}
    if config_path.exists() or config_path.is_symlink():
        saved = fields(files.load(config_path), ("peer", "authority", "port", "material"))
        if any(saved[key] != value for key, value in expected.items()):
            fail("configuration", "现有配置与拟登记的端点或身份不符")
        key = credentials.key_from_text(saved["material"])
    else:
        key = credentials.make_secret()
        files.save_json(config_path, expected | {"material": credentials.encode_secret(key)})
    expected_registration = {"code": code, "organisation": organisation, "role": role,
                             "material": credentials.encode_secret(key)}
    try:
        registered = application.register(expected_registration)
    except Problem as error:
        if error.code != "peer_exists":
            raise
        with application.db.transaction() as db:
            prior = credentials.row_for(db, code)
            if (prior["organisation"], prior["role"], prior["material"]) != (organisation, role, key):
                fail("registrant_mismatch", "现配置与原登记身份或当前凭证不相符")
        registered = {"peer": code, "version": prior["version"], "role": prior["role"]}
    return registered | {"configuration": str(config_path)}


def inventory(db, raw):
    fields(raw, optional=("organisation", "after", "limit", "active"))
    conditions = ["p.code>?"]
    args = [ident(raw["after"]) if "after" in raw else ""]
    if "organisation" in raw:
        conditions.append("p.organisation=?")
        args.append(ident(raw["organisation"], "机构"))
    if "active" in raw:
        conditions.append("p.active=?")
        args.append(int(boolean(raw["active"])))
    size = integer(raw.get("limit", 30), "页长", 1, 50)
    rows = db.execute(
        f"""SELECT p.code,p.organisation,p.role,p.active,p.version,
                   (SELECT count(*) FROM grants g WHERE p.code=g.reviewer AND g.removed IS NULL) AS unrevoked
            FROM peers p WHERE {' AND '.join(conditions)} ORDER BY p.code LIMIT ?""",
        (*args, size + 1),
    ).fetchall()
    return {"peers": [dict(row) | {"active": bool(row["active"])} for row in rows[:size]],
            "next": rows[size - 1]["code"] if len(rows) > size else None}
