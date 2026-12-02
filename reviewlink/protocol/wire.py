"""有界 TLS 帧、回环监听和经认证的通信客户端。"""

import logging
import secrets
import socket
from socketserver import BaseRequestHandler, TCPServer, ThreadingMixIn
import ssl
import struct
from threading import BoundedSemaphore
import time

from .credentials import make_message
from .values import MAX_FRAME, Problem, canonical, fail, fields, read_json

HOST = "127.0.0.1"
SERVICE_NAME = "reviewlink.local"
DEADLINE = 8
LOGGER = logging.getLogger(__name__)


def configure(context):
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.options |= ssl.OP_NO_COMPRESSION
    return context


def listener_context(certificate, private):
    context = configure(ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))
    context.load_cert_chain(certificate, private)
    return context


def caller_context(ca):
    context = configure(ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))
    context.load_verify_locations(cafile=ca)
    return context


def read_exact(sock, length, deadline):
    data = bytearray()
    while len(data) < length:
        wait = deadline - time.monotonic()
        if wait <= 0:
            fail("transport_timeout", "接收超过时限")
        sock.settimeout(wait)
        piece = sock.recv(length - len(data))
        if not piece:
            fail("transport_eof", "帧还未收完整，连接已关闭")
        data.extend(piece)
    return data


def read_frame(sock):
    expiry = time.monotonic() + DEADLINE
    size = struct.unpack("!I", read_exact(sock, 4, expiry))[0]
    if not 1 <= size <= MAX_FRAME:
        fail("frame_size", "帧大小超过协议限制")
    return read_json(read_exact(sock, size, expiry))


def send_frame(sock, body):
    data = canonical(body)
    if not 1 <= len(data) <= MAX_FRAME:
        fail("frame_size", "帧大小超过协议限制")
    sock.settimeout(DEADLINE)
    sock.sendall(struct.pack("!I", len(data)) + data)


class Handler(BaseRequestHandler):
    def handle(self):
        server = self.server
        self.request.settimeout(DEADLINE)
        try:
            encrypted = server.context.wrap_socket(self.request, server_side=True)
        except (OSError, ssl.SSLError):
            return
        with encrypted:
            reference = None
            try:
                raw = read_frame(encrypted)
                if isinstance(raw, dict):
                    candidate = raw.get("reference")
                    if isinstance(candidate, str) and len(candidate) == 64:
                        reference = candidate
                result = server.application.handle(raw)
                reply = {"reference": reference, "result": result}
            except Problem as error:
                reply = {"reference": reference, "failure": {"code": error.code, "message": error.message}}
            except OSError:
                return
            except Exception as error:
                LOGGER.error("本机存储或处理异常：%s", type(error).__name__)
                reply = {"reference": reference, "failure": {"code": "internal", "message": "服务器暂时无法办理"}}
            try:
                send_frame(encrypted, reply)
            except (OSError, Problem):
                return


class Server(ThreadingMixIn, TCPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 12

    def __init__(self, port, application, context):
        self.application, self.context = application, context
        self.capacity = BoundedSemaphore(12)
        super().__init__((HOST, port), Handler)

    def process_request(self, request, address):
        if not self.capacity.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.capacity.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.capacity.release()


class Client:
    def __init__(self, port, context, peer, secret, clock=time.time):
        self.port, self.context = port, context
        self.peer, self.secret, self.clock = peer, secret, clock

    def exchange(self, message):
        try:
            with socket.create_connection((HOST, self.port), timeout=DEADLINE) as plain:
                with self.context.wrap_socket(plain, server_hostname=SERVICE_NAME) as chosen:
                    send_frame(chosen, message)
                    response = read_frame(chosen)
        except ssl.SSLCertVerificationError:
            fail("tls_identity", "未能确认传输服务器的证书身份")
        except (OSError, ssl.SSLError):
            fail("transport", "本机通信失败，可查询最近确认状态")
        fields(response, ("reference",), ("result", "failure"))
        if response["reference"] != message["reference"] or len(response) != 2:
            fail("reply", "回包与本次请求不相符")
        if "failure" in response:
            error = fields(response["failure"], ("code", "message"))
            fail(error["code"], error["message"])
        return response["result"]

    def call(self, action, body, request=None):
        message = make_message(self.secret, self.peer, int(self.clock()), action, body,
                               request or ("req-" + secrets.token_hex(12)))
        return self.exchange(message)
