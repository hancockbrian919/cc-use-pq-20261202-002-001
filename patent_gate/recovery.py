"""在本机安全备份并校验 SQLite 快照。"""

from contextlib import closing
import hashlib
import os
from pathlib import Path
import sqlite3
import stat
from tempfile import NamedTemporaryFile
import time

from . import audit
from .contracts import Problem, integer
from .storage import Database, VERSION

COPY_DEADLINE = 20


def regular_private_file(path):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or info.st_mode & 0o077):
        raise Problem("unsafe_snapshot", "快照须为当前本机用户独占的普通文件")
    if info.st_size == 0:
        raise Problem("empty_snapshot", "快照没有数据")
    return info


def hash_file(path):
    checksum = hashlib.sha256()
    with path.open("rb") as stream:
        for part in iter(lambda: stream.read(1 << 20), b""):
            checksum.update(part)
    return checksum.hexdigest()


def inspect(path):
    snapshot = Path(path).absolute()
    before = regular_private_file(snapshot)
    with closing(sqlite3.connect(
        f"{snapshot.as_uri()}?mode=ro&immutable=1", uri=True, isolation_level=None,
    )) as connection:
        connection.row_factory = sqlite3.Row
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        if version != VERSION:
            raise Problem("snapshot_version", "快照结构版本不受支持")
        # SQLite 3.40 的快速检查会误报复合主键的审计受众索引，采用完整检查。
        check = connection.execute("PRAGMA integrity_check(1)").fetchone()
        if check is None or check[0] != "ok":
            raise Problem("snapshot_integrity", "快照未通过数据库完整性检查")
        if connection.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise Problem("snapshot_references", "快照包含不完整的业务引用")
        chain = audit.verify(connection)
        if not chain["valid"]:
            raise Problem("snapshot_audit", "快照未通过审计链校验")
        counts = {
            table: connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            for table in ("cases", "receipts", "people")
        }
    checksum = hash_file(snapshot)
    after = regular_private_file(snapshot)
    if (before.st_ino, before.st_size, before.st_mtime_ns) != (after.st_ino, after.st_size, after.st_mtime_ns):
        raise Problem("snapshot_changed", "快照在检查过程中发生变化")
    return {
        "version": version, "bytes": after.st_size, "sha256": checksum,
        "audit": chain, "counts": counts,
    }


def copy_database(source, destination):
    # 备份 API 从活动数据库读取一致视图，目标使用独立数据库日志。
    started = time.monotonic()

    def progress(status, remaining, total):
        if time.monotonic() - started > COPY_DEADLINE:
            raise Problem("snapshot_timeout", "生成快照超时，请在负载较低时重试", 503)

    with closing(sqlite3.connect(destination, isolation_level=None)) as output:
        source.backup(output, pages=64, progress=progress, sleep=0.05)
        mode = output.execute("PRAGMA journal_mode = DELETE").fetchone()
        if mode != ("delete",):
            raise Problem("snapshot_journal", "快照无法转为独立数据库文件")


def publish_new(target, populate):
    target = Path(target).absolute()
    if target.exists() or target.is_symlink():
        raise Problem("snapshot_exists", "目标已经存在", 409)
    for suffix in ("-wal", "-shm", "-journal"):
        leftover = Path(f"{target}{suffix}")
        if leftover.exists() or leftover.is_symlink():
            raise Problem("snapshot_exists", "目标存在数据库日志，请选择新目标", 409)
    with NamedTemporaryFile(dir=target.parent, prefix=".patent-snapshot-", delete=False) as temp:
        staged = Path(temp.name)
    try:
        populate(staged)
        result = inspect(staged)
        with staged.open("rb") as stream:
            os.fsync(stream.fileno())
        try:
            os.link(staged, target)
        except FileExistsError as exc:
            raise Problem("snapshot_exists", "目标已经存在", 409) from exc
        return result | {"path": str(target)}
    finally:
        staged.unlink(missing_ok=True)


def backup(database, destination):
    if not isinstance(database, Database):
        raise TypeError("应提供可打开的登记数据库")
    with closing(database.connect()) as source:
        return publish_new(destination, lambda staged: copy_database(source, staged))


def freeze_restored_authority(staged, now):
    database = Database(staged)
    with database.transaction(write=True) as connection:
        connection.execute(
            "UPDATE people SET active = 0, epoch = epoch + 1, verifier = randomblob(32), updated_at = ?", (now,),
        )
        connection.execute(
            "UPDATE sessions SET revoked_at = ? WHERE revoked_at IS NULL", (now,),
        )
        connection.execute(
            """UPDATE delegations SET state = 'revoked', revoked_at = ?, revoke_reason = '快照恢复'
               WHERE state IN ('offered','active')""", (now,),
        )
        connection.execute(
            """UPDATE mandates SET state = 'revoked', revoked_at = ?, revoke_reason = '快照恢复'
               WHERE state IN ('offered','active')""", (now,),
        )
        connection.execute(
            """UPDATE handoffs SET state = 'canceled', changed_at = ?, cancel_reason = 'recovery'
               WHERE state = 'issued'""", (now,),
        )
        connection.execute("DELETE FROM signin_attempts")
        for row in connection.execute("SELECT id FROM organisations ORDER BY id"):
            audit.append(connection, now, "registry", "backup_restored", row["id"],
                         audience=(row["id"],), payload={"fresh_authority_required": True})


def restore(snapshot, destination, *, now=None):
    source_path = Path(snapshot).absolute()
    original = inspect(source_path)
    restore_time = integer(int(time.time()) if now is None else now, "恢复时间")

    def populate(staged):
        with closing(sqlite3.connect(
            f"{source_path.as_uri()}?mode=ro&immutable=1", uri=True, isolation_level=None,
        )) as source:
            copy_database(source, staged)
        # SQLite 可以改写文件头，使用冻结的业务和审计内容校验恢复代次。
        current = inspect(staged)
        if (current["audit"] != original["audit"] or current["counts"] != original["counts"]
                or hash_file(source_path) != original["sha256"]):
            raise Problem("snapshot_changed", "快照在恢复过程中发生变化")

        freeze_restored_authority(staged, restore_time)

    return publish_new(destination, populate) | {"fresh_authority_required": True}
