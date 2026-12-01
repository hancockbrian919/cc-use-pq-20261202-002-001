"""本机签发密钥创建及加载。"""

import os
from pathlib import Path
import secrets
import stat

from .contracts import Problem

KEY_SIZE = 32


def create(path):
    target = Path(path)
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as writer:
            writer.write(secrets.token_bytes(KEY_SIZE))
            writer.flush()
            os.fsync(writer.fileno())
    except BaseException:
        target.unlink()
        raise
    return target


def load(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as reader:
        metadata = os.fstat(reader.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid() or metadata.st_mode & 0o077:
            raise Problem("unsafe_key_file", "签发密钥须为当前本机用户独占的普通文件")
        data = reader.read(KEY_SIZE + 1)
    if len(data) != KEY_SIZE:
        raise Problem("invalid_key_file", "签发密钥的文件长度无效")
    return data
