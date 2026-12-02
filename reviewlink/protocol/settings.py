"""读入服务器与收件端的本机配置。"""

from dataclasses import dataclass
from pathlib import Path
import ssl

from . import files
from .credentials import key_from_text
from .values import fail, fields, ident, integer
from .wire import Client, caller_context, listener_context


def relative(root, value, title):
    if not isinstance(value, str) or not value or "\0" in value:
        fail("path", title + "须为有效路径")
    local = Path(value)
    return local if local.is_absolute() else root / local


def keyfile(path):
    value = files.private_bytes(path, 32)
    if len(value) != 32:
        fail("key_size", "审计密钥须为原始 32 字节")
    return value


def public_certificate(path):
    resolved = Path(path)
    if not resolved.is_file():
        fail("certificate", "信任证书无法读取")
    return str(resolved)


@dataclass(frozen=True)
class Host:
    port: int
    database: Path
    audit_key: Path
    certificate: Path
    tls_key: Path

    def context(self):
        files.private_bytes(self.tls_key, 32_768)
        try:
            return listener_context(public_certificate(self.certificate), str(self.tls_key))
        except ssl.SSLError:
            fail("tls_config", "证书与本机私钥无法一起使用")


def host(path):
    data = fields(files.load(path), ("port", "database", "audit_key", "certificate", "tls_key"))
    base = Path(path).absolute().parent
    return Host(
        integer(data["port"], "端口", 0, 65535),
        relative(base, data["database"], "数据文件"),
        relative(base, data["audit_key"], "审计密钥"),
        relative(base, data["certificate"], "证书"),
        relative(base, data["tls_key"], "TLS 私钥"),
    )


def client(path):
    data = fields(files.load(path), ("peer", "material", "port", "authority"))
    root = Path(path).absolute().parent
    authority = public_certificate(relative(root, data["authority"], "信任证书"))
    try:
        context = caller_context(authority)
    except ssl.SSLError:
        fail("tls_config", "信任证书格式不受支持")
    return Client(integer(data["port"], "端口", 1, 65535), context,
                  ident(data["peer"], "客户端"), key_from_text(data["material"]))
