"""Changes of config.yaml from the web interface: one at a time, and never a half written file."""
import logging
import os
import tempfile
import threading

import yaml

from . import config

logger = logging.getLogger(__name__)

_lock = threading.Lock()


def update(change) -> None:
    """Reads config.yaml, lets `change(dict)` edit it and writes it back. Raises when it could not be saved."""
    with _lock:
        with open(config.CONFIG_PATH, "r") as f:
            data = yaml.safe_load(f) or {}
        change(data)
        _write(yaml.dump(data, allow_unicode=True, default_flow_style=False, sort_keys=False).encode())


def replace(content: bytes) -> None:
    """Puts a whole new content in place of config.yaml."""
    with _lock:
        _write(content)


def _write(content: bytes) -> None:
    path = os.path.realpath(config.CONFIG_PATH)
    try:
        _write_aside(path, content)
    except PermissionError:
        _write_in_place(path, content)


def _write_aside(path: str, content: bytes) -> None:
    """A temporary file next to it, then a rename: a reader and a full disk see the old file or the new one."""
    fd, tmp = tempfile.mkstemp(prefix=".config-", suffix=".tmp", dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, "wb") as f:
            _like(path, f.fileno())
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def _like(path: str, fd: int) -> None:
    """The owner, mode and ACL of the file being replaced; PermissionError when this account cannot give them."""
    try:
        old = os.stat(path)
    except FileNotFoundError:
        return                                   # a new file stays private (0600)
    new = os.fstat(fd)
    if (old.st_uid, old.st_gid) != (new.st_uid, new.st_gid):
        os.fchown(fd, old.st_uid, old.st_gid)
    os.fchmod(fd, old.st_mode & 0o7777)
    for name in os.listxattr(path):
        os.setxattr(fd, name, os.getxattr(path, name))


def _write_in_place(path: str, content: bytes) -> None:
    """For a directory this account cannot write to (/etc/sentinel of the package): a copy first, the old content back
    when the write fails."""
    with open(path, "rb") as f:
        before = f.read()
    try:
        fd = os.open(os.path.join(config.DATA_DIR, "config.yaml.before-change"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(before)
    except OSError as e:
        logger.warning("config.yaml: no copy of the previous content could be kept: %s", e)
    try:
        _overwrite(path, content)
    except OSError:
        _overwrite(path, before)                 # fits into the space the file already has
        raise


def _overwrite(path: str, content: bytes) -> None:
    with open(path, "r+b") as f:
        f.write(content)
        f.truncate()
        f.flush()
        os.fsync(f.fileno())
