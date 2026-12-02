"""生成经过核验的只读 SQLite 检查副本。"""

from contextlib import closing
from hashlib import sha256
import os
from pathlib import Path
import sqlite3
from tempfile import NamedTemporaryFile
import time

from . import files, integrity
from .contracts import refuse

COPY_TIMEOUT = 20


def copy_transactions(source, target):
    begin = time.monotonic()

    def clock_limit(status, remaining, total):
        if time.monotonic() - begin > COPY_TIMEOUT:
            refuse("backup_timeout", "复制在时限内未完成，请稍后再试", 503)

    with closing(sqlite3.connect(str(target))) as destination:
        source.backup(destination, pages=128, progress=clock_limit, sleep=0.05)
        mode = destination.execute("PRAGMA journal_mode=DELETE").fetchone()[0]
        if mode != "delete":
            refuse("archive_isolation", "无法生成自包含的数据库副本")


def file_fingerprint(path):
    result = sha256()
    with files.open_input(path, private=True) as stream:
        begin = os.fstat(stream.fileno())
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            result.update(chunk)
        after = os.fstat(stream.fileno())
        if begin.st_size != after.st_size or begin.st_mtime_ns != after.st_mtime_ns:
            refuse("archive_changed", "检查期间副本发生变化", 409)
    return result.hexdigest(), begin


def check(path, key):
    path = Path(path).absolute()
    checksum, start = file_fingerprint(path)
    with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro&immutable=1", uri=True)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        if db.execute("PRAGMA user_version").fetchone()[0] != 1:
            refuse("archive_version", "不支持的副本版本")
        report = integrity.inspect(db, key)
    end = path.stat(follow_symlinks=False)
    if (end.st_ino, end.st_dev, end.st_size, end.st_mtime_ns) != (
        start.st_ino, start.st_dev, start.st_size, start.st_mtime_ns,
    ):
        refuse("archive_changed", "副本在检查中被替换", 409)
    return report | {"sha256": checksum, "bytes": start.st_size}


def produce(store, key, destination):
    target = Path(destination).absolute()
    if target.exists() or target.is_symlink():
        refuse("file_exists", "副本目标已经存在", 409)
    with NamedTemporaryFile(dir=target.parent, prefix=".marketdesk-copy-", delete=False) as stream:
        staged = Path(stream.name)
    try:
        with closing(store.connect()) as source:
            copy_transactions(source, staged)
        result = check(staged, key)
        if not result["ok"]:
            refuse("archive_integrity", "候选副本未通过业务核对")
        with staged.open("rb") as stream:
            os.fsync(stream.fileno())
        try:
            os.link(staged, target)
        except FileExistsError:
            refuse("file_exists", "副本目标已经存在", 409)
        return result | {"path": str(target)}
    finally:
        staged.unlink(missing_ok=True)
