"""读写专用凭据、受保护文件及不可覆盖的输出。"""

from contextlib import contextmanager
import fcntl
import hashlib
import os
from pathlib import Path
import stat
from tempfile import NamedTemporaryFile

from .values import canonical, fail, read_json

MAX_JSON = 512 * 1024


def private_handle(fd):
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        fail("file_mode", "文件须为当前账户专用的普通文件")
    return info


def private_bytes(path, limit=MAX_JSON):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        private_handle(file.fileno())
        content = file.read(limit + 1)
        if len(content) > limit:
            fail("file_size", "文件大小超限")
        return content


def load(path):
    return read_json(private_bytes(path))


def sync_directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def link_new(source, destination):
    try:
        os.link(source, destination, follow_symlinks=False)
    except FileExistsError:
        fail("file_exists", "已存在输出文件，未覆盖")
    sync_directory(destination.parent)


def save(path, data):
    destination = Path(path).absolute()
    staging = None
    try:
        with NamedTemporaryFile(dir=destination.parent, prefix=".reviewlink-", delete=False) as file:
            staging = Path(file.name)
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        link_new(staging, destination)
    finally:
        if staging is not None:
            staging.unlink(missing_ok=True)
    return destination


def save_json(path, data):
    return save(path, canonical(data))


def hash_file(file, limit, *, prefix=None):
    file.seek(0)
    digest = hashlib.sha256()
    remaining = limit if prefix is None else prefix
    size = 0
    while remaining:
        block = file.read(min(128 * 1024, remaining))
        if not block:
            break
        size += len(block)
        remaining -= len(block)
        digest.update(block)
    if prefix is None and file.read(1):
        fail("file_size", "文件大小超限")
    return size, digest.hexdigest()


@contextmanager
def partial(path):
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "r+b", buffering=0) as file:
        private_handle(file.fileno())
        try:
            fcntl.flock(file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            fail("receiving", "另一个本地进程正在写这份材料")
        yield file
