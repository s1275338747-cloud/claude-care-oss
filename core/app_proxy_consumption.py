"""Persistent single-use guard for session authorizations.

The in-memory ``consumed`` flag only protects one process. This module adds a
second layer: an atomic O_CREAT|O_EXCL record under a per-user runtime
directory, so the same authorization cannot be started twice, across processes
or across restarts.

This is an application-level misuse guard. It is not a sandbox against another
program that already runs as the same user and can rewrite the directory.
"""
import datetime
import hashlib
import json
import os
import stat
import sys
from pathlib import Path

MAX_RECORD_BYTES = 4096


class ConsumptionError(RuntimeError):
    """The consumption record cannot be trusted or cannot be written."""

    def __init__(self, code, detail=""):
        self.code = code
        super().__init__(f"{code}" + (f"：{detail}" if detail else ""))


def default_directory():
    home = Path.home()
    if sys.platform == "darwin":
        return home / "Library" / "Application Support" / "ClaudeCareOSS" / "consumed"
    return home / ".local" / "state" / "claude-care-oss" / "consumed"


class ConsumptionStore:
    def __init__(self, directory=None):
        self._directory = Path(directory) if directory is not None else default_directory()

    @property
    def directory(self):
        return self._directory

    def _ensure(self):
        if os.name != "posix":
            raise ConsumptionError("record_path_unsafe", "实验代理需要 POSIX 用户和目录权限校验")
        directory = self._directory
        try:
            info = directory.lstat()
        except FileNotFoundError:
            # Another claimant can create the directory between lstat and mkdir.
            directory.mkdir(parents=True, mode=0o700, exist_ok=True)
            info = directory.lstat()
        except OSError as exc:
            raise ConsumptionError("record_unavailable", str(exc)) from None
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise ConsumptionError("record_path_unsafe", "消费记录目录不是普通目录")
        if info.st_uid != os.getuid():
            raise ConsumptionError("record_path_unsafe", "消费记录目录不属于当前用户")
        if stat.S_IMODE(info.st_mode) & 0o077:
            raise ConsumptionError("record_path_unsafe", "消费记录目录权限必须为 0700")
        return directory

    def record_path(self, authorization_id):
        if not isinstance(authorization_id, str) or not authorization_id:
            raise ConsumptionError("record_invalid", "授权标识为空")
        # Hashed name: the identifier never reaches the filesystem verbatim, so
        # no traversal or separator character can influence the path.
        return self._ensure() / (hashlib.sha256(authorization_id.encode("utf-8")).hexdigest() + ".json")

    def state(self, authorization_id):
        path = self.record_path(authorization_id)
        try:
            info = path.lstat()
        except FileNotFoundError:
            return "free"
        except OSError as exc:
            raise ConsumptionError("record_unavailable", str(exc)) from None
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise ConsumptionError("record_invalid", "消费记录不是普通文件")
        if info.st_size > MAX_RECORD_BYTES:
            raise ConsumptionError("record_invalid", "消费记录过大")
        try:
            data = json.loads(path.read_bytes())
        except (OSError, ValueError):
            raise ConsumptionError("record_invalid", "消费记录无法解析") from None
        if not isinstance(data, dict) or data.get("authorization_id") != authorization_id:
            raise ConsumptionError("record_invalid", "消费记录与授权不匹配")
        return "consumed"

    def consume(self, authorization_id, *, session_id, now=None):
        """Atomically claim this authorization for one session."""
        path = self.record_path(authorization_id)
        stamp = (now or datetime.datetime.now(datetime.timezone.utc)).isoformat()
        payload = json.dumps({"authorization_id": authorization_id, "session_id": session_id,
                              "consumed_at_utc": stamp}, ensure_ascii=False).encode("utf-8")
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
        flags |= getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(path, flags, 0o600)
        except FileExistsError:
            # Read it back so a corrupt record is reported as corrupt rather
            # than silently treated as a duplicate claim.
            self.state(authorization_id)
            raise ConsumptionError("already_consumed", authorization_id) from None
        except OSError as exc:
            raise ConsumptionError("record_unavailable", str(exc)) from None
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
        except OSError as exc:
            raise ConsumptionError("record_unavailable", str(exc)) from None
        return json.loads(payload)
