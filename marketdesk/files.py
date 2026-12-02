"""本机签章文件及含隐私的终端输入输出。"""

from hashlib import sha256
import os
from pathlib import Path
import secrets
import stat
from tempfile import NamedTemporaryFile

from .contracts import canonical, parse, refuse

MAX_TEXT_FILE = 1_048_576


def open_input(path, *, private):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    stream = os.fdopen(fd, "rb")
    try:
        permissions = os.fstat(stream.fileno())
        if not stat.S_ISREG(permissions.st_mode):
            refuse("file_type", "输入必须是普通本机文件")
        if private and (permissions.st_uid != os.getuid() or permissions.st_mode & 0o077):
            refuse("file_access", "输入应由当前本机账号独占")
        return stream
    except BaseException:
        stream.close()
        raise


def limited(stream, maximum):
    blob = stream.read(maximum + 1)
    if len(blob) > maximum:
        refuse("file_limit", "输入超过大小上限")
    return blob


def read_document(path, *, private=True, maximum=MAX_TEXT_FILE):
    with open_input(path, private=private) as stream:
        return parse(limited(stream, maximum))


def exclusive(path, data):
    target = Path(path).absolute()
    staged = None
    try:
        with NamedTemporaryFile(dir=target.parent, prefix=".marketdesk-", delete=False) as stream:
            staged = Path(stream.name)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(staged, target, follow_symlinks=False)
        except FileExistsError:
            refuse("file_exists", "目标文件已存在", 409)
    finally:
        if staged is not None:
            staged.unlink(missing_ok=True)
    return target


def write_document(path, data):
    return exclusive(path, canonical(data).encode())


def create_key(path):
    return exclusive(path, secrets.token_bytes(32))


def load_key(path):
    with open_input(path, private=True) as stream:
        contents = limited(stream, 32)
    if len(contents) != 32:
        refuse("key_size", "本机签章文件长度不符")
    return contents


def document_digest(path):
    with open_input(path, private=True) as stream:
        before = os.fstat(stream.fileno())
        manifest = sha256()
        total = 0
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            total += len(chunk)
            if total > 64 * 1_048_576:
                refuse("material_file_limit", "单份材料超过 64 MiB")
            manifest.update(chunk)
        after = os.fstat(stream.fileno())
        if before.st_size != total or after.st_size != total or before.st_mtime_ns != after.st_mtime_ns:
            refuse("material_file_changed", "计算摘要期间文件发生变化", 409)
    return {"digest": manifest.hexdigest(), "bytes": total}
