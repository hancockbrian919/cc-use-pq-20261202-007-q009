"""协议数据类型、长度限制和可稳定签名的 JSON。"""

import base64
import binascii
from dataclasses import dataclass
import hashlib
import json
import re

MAX_FRAME = 96 * 1024
CHUNK_SIZE = 32 * 1024
MAX_ASSET = 24 * 1024 * 1024
MAX_RELEASE = 64 * 1024 * 1024
MAX_OBJECTS = 32
MAX_ID = 9_223_372_036_854_775_807
MAX_TIME = 4_102_444_800
ID = re.compile(r"[a-z][a-z0-9_-]{2,55}\Z", re.ASCII)
DIGEST = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)


class Problem(Exception):
    def __init__(self, code, message):
        self.code = code
        self.message = message
        super().__init__(message)


def fail(code, message):
    raise Problem(code, message)


def unseen():
    fail("not_visible", "没有可访问的记录")


def forbidden():
    fail("forbidden", "当前凭证不具有该项办理权限")


def fields(value, required=(), optional=()):
    if not isinstance(value, dict):
        fail("fields", "需要 JSON 对象")
    keys = value.keys()
    if not set(required) <= keys or not keys <= set(required) | set(optional):
        fail("fields", "字段与协议约定不符")
    return value


def ident(value, label="编号"):
    if not isinstance(value, str) or not ID.fullmatch(value):
        fail("identifier", label + "须为 3 至 56 位小写标识")
    return value


def digest(value):
    if not isinstance(value, str) or not DIGEST.fullmatch(value):
        fail("digest", "摘要须为小写 SHA-256 十六进制")
    return value


def integer(value, label="数值", minimum=0, maximum=MAX_TIME):
    if type(value) is not int or not minimum <= value <= maximum:
        fail("number", label + "超出允许范围")
    return value


def choose(value, allowed, label="选项"):
    if not isinstance(value, str) or value not in allowed:
        fail("choice", label + "不受支持")
    return value


def note(value, label="说明", limit=160):
    if not isinstance(value, str):
        fail("text", label + "须为文本")
    value = value.strip()
    if not value or len(value) > limit or any(ord(ch) < 32 or 127 <= ord(ch) <= 159 for ch in value):
        fail("text", label + "为空、过长或含控制字符")
    try:
        value.encode("utf-8")
    except UnicodeError:
        fail("text", label + "无法转换为 UTF-8")
    return value


def boolean(value):
    if type(value) is not bool:
        fail("boolean", "需要布尔值")
    return value


def ids(value, limit=MAX_OBJECTS):
    if not isinstance(value, list) or not 1 <= len(value) <= limit:
        fail("list", "所选材料数量超限")
    names = [ident(item) for item in value]
    if len(set(names)) != len(names):
        fail("duplicate", "材料编号重复")
    return names


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False,
                      separators=(",", ":")).encode("utf-8")


def read_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                fail("json", "JSON 包含重复字段")
            result[key] = value
        return result

    try:
        result = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs)
        canonical(result)
        return result
    except (UnicodeError, ValueError, RecursionError):
        fail("json", "无法解析严格的 UTF-8 JSON")


def b64(raw):
    return base64.b64encode(raw).decode("ascii")


def unb64(text, maximum=CHUNK_SIZE):
    if not isinstance(text, str) or len(text) > 4 * ((maximum + 2) // 3):
        fail("encoding", "数据块编码长度超限")
    try:
        result = base64.b64decode(text, validate=True)
    except (ValueError, binascii.Error):
        fail("encoding", "数据块须为标准 Base64")
    if len(result) > maximum or b64(result) != text:
        fail("encoding", "数据块的长度或编码无效")
    return result


@dataclass(frozen=True)
class Peer:
    code: str
    role: str
    organisation: str
    version: int
