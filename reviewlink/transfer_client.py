"""通过受保护的通信协议断点上送或下载本机材料。"""

import os
from pathlib import Path

from .protocol import files
from .protocol.values import CHUNK_SIZE, MAX_ASSET, Problem, b64, fail, ident, sha, unb64


def send_asset(client, release, asset, kind, title, source, request):
    descriptor = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as document:
        files.private_handle(document.fileno())
        length, digest = files.hash_file(document, MAX_ASSET)
        description = {"release": release, "asset": asset, "kind": kind, "title": title,
                       "length": length, "digest": digest}
        declared = client.call("declare-asset", description, request)
        return upload_blocks(client, release, declared, document)


def upload_blocks(client, release, declared, document):
    body = {"release": release, "asset": declared["code"]}
    current = client.call("upload-status", body)
    if current["length"] != declared["length"] or current["status"] != "draft":
        fail("upload_state", "远端上送已冻结或长度与本地材料不一致")
    offset = current["next"]
    document.seek(offset)
    while offset < current["length"]:
        amount = min(CHUNK_SIZE, current["length"] - offset)
        chunk = document.read(amount)
        if len(chunk) != amount:
            fail("file_changed", "上送时本机文件长度发生变化")
        answer = client.call("upload-block", body | {"offset": offset, "digest": sha(chunk), "data": b64(chunk)})
        if not offset + amount <= answer["next"] <= current["length"]:
            fail("reply", "服务器上送进度与各块不一致")
        offset = answer["next"]
        document.seek(offset)
    if files.hash_file(document, MAX_ASSET) != (declared["length"], declared["digest"]):
        fail("file_changed", "上送时本机文件发生变化，请核对远端版本的声明")
    return declared | {"uploaded": offset}


def handle_completed(client, chosen, proof_file, target):
    code = chosen["delivery"]
    fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as document:
        files.private_handle(document.fileno())
        if files.hash_file(document, MAX_ASSET) != (chosen["length"], chosen["digest"]):
            fail("local_integrity", "已有落盘文件与该传输的冻结摘要不一致")
    receipt = client.call("view-receipt", {"delivery": code})
    put_receipt(proof_file, receipt)
    return receipt


def put_receipt(path, receipt):
    if path.exists() or path.is_symlink():
        if files.load(path) != receipt:
            fail("file_exists", "已有不同收货凭据，未覆盖")
        return
    files.save_json(path, receipt)


def receive_asset(client, grant, asset, delivery, target, proof_file):
    code = ident(delivery)
    target, proof_file = Path(target).absolute(), Path(proof_file).absolute()
    temporary = target.with_name(target.name + "." + code + ".part")
    if len({temporary, target, proof_file}) < 3:
        fail("file_paths", "材料、凭据和续传文件须使用不同路径")
    query = {"delivery": code}
    try:
        current = client.call("delivery-status", query)
    except Problem as error:
        if error.code != "not_visible":
            raise
        current = client.call("start-delivery", query | {"grant": grant, "asset": asset})
    if current["grant"] != grant or current["asset"] != asset:
        fail("delivery_conflict", "传输编号不属于所选授权和材料")
    if current["status"] == "completed" and target.is_file() and not target.is_symlink():
        receipt = handle_completed(client, current, proof_file, target)
        return {"asset": asset, "bytes": current["length"], "receipt": receipt["seq"]}
    if current["status"] not in {"open", "completed"}:
        fail("delivery_inactive", "当前传输已关闭，原本地续传文件已保留")
    if target.exists() or target.is_symlink():
        fail("file_exists", "已有输出文件，未覆盖")
    with files.partial(temporary) as file:
        offset = current["confirmed"]
        if os.fstat(file.fileno()).st_size < offset:
            fail("local_partial", "本机缺少已确认的材料前缀")
        if current["status"] == "open":
            validate_prefix(client, query, file, offset)
            file.truncate(offset)
            download_blocks(client, query, file, offset, current["length"])
        size, digest = files.hash_file(file, MAX_ASSET)
        if (size, digest) != (current["length"], current["digest"]):
            fail("local_integrity", "本机材料与冻结摘要不一致")
        receipt = client.call("sign-receipt", query | {"digest": digest})
        files.link_new(temporary, target)
        put_receipt(proof_file, receipt)
    temporary.unlink()
    return {"asset": asset, "bytes": size, "receipt": receipt["seq"]}


def download_blocks(client, query, file, offset, length):
    while offset < length:
        block = client.call("next-block", query | {"offset": offset})
        chunk = unb64(block["data"])
        count = min(CHUNK_SIZE, length - offset)
        if block["offset"] != offset or len(chunk) != count or sha(chunk) != block["digest"]:
            fail("block_integrity", "收到的数据块与服务确认不符")
        file.seek(offset)
        if file.write(chunk) != count:
            fail("file_write", "未能写完整材料块")
        file.flush()
        os.fsync(file.fileno())
        action = query | {"offset": offset, "digest": block["digest"]}
        answer = client.call("ack-block", action)
        if answer["confirmed"] != offset + count:
            fail("reply", "服务确认的位置与本机进度不一致")
        offset = answer["confirmed"]


def validate_prefix(client, query, file, expected):
    offset = 0
    file.seek(0)
    while offset < expected:
        reply = client.call("confirm-prefix", query | {"offset": offset})
        if reply["cursor"] != expected or reply["offset"] != offset or not reply["items"]:
            fail("partial_state", "远端确认进度已变化，请重新查询")
        for block in reply["items"]:
            if block["offset"] != offset or not 0 < block["size"] <= CHUNK_SIZE or offset + block["size"] > expected:
                fail("reply", "服务器前缀说明不连续")
            content = file.read(block["size"])
            if len(content) != block["size"] or sha(content) != block["digest"]:
                fail("local_partial", "本机已确认前缀发生变化，原文件已保留")
            offset += block["size"]
        if reply["next"] != (offset if offset < expected else None):
            fail("reply", "服务器前缀分页位置不连续")
