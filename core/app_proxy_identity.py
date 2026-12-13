"""Core file identity for the application-scoped proxy prototype.

A hash alone is not an identity: the same bytes can be swapped between the
check and the run. This module records the resolved path, the file's device and
inode, size, mtime and hash, and re-verifies the whole record before launch.
Re-verification narrows the race window; it cannot remove TOCTOU entirely, and
this module never claims otherwise.
"""
import hashlib
import os
import stat
from dataclasses import dataclass
from pathlib import Path


class IdentityError(RuntimeError):
    """The core file is missing, unsafe or no longer the verified file."""


@dataclass(frozen=True)
class CoreIdentity:
    requested_path: str
    resolved_path: str
    version: str
    architecture: str
    sha256: str
    device: int
    inode: int
    size: int
    mtime_ns: int
    package_sha256: str = None
    owner_uid: int = None
    symlinked: bool = False

    def to_dict(self):
        return {key: getattr(self, key) for key in (
            "requested_path", "resolved_path", "version", "architecture", "sha256",
            "device", "inode", "size", "mtime_ns", "package_sha256", "owner_uid", "symlinked")}

    @property
    def fingerprint(self):
        """Fields that must stay identical between check and launch."""
        return (self.resolved_path, self.sha256, self.device, self.inode, self.size, self.mtime_ns)


def _sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _reject_unsafe(info, path, *, uid=None):
    if os.name != "posix":
        raise IdentityError("实验代理需要 POSIX 属主及可执行权限校验")
    if uid is None:
        uid = os.getuid()
    if not stat.S_ISREG(info.st_mode):
        raise IdentityError(f"核心不是普通文件：{path}")
    if not info.st_mode & stat.S_IXUSR:
        raise IdentityError(f"核心没有可执行权限：{path}")
    if info.st_uid != uid:
        raise IdentityError(f"核心属主不是当前用户：{path}")
    if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise IdentityError(f"核心对组或其他用户可写，拒绝使用：{path}")


def read(path, *, version_reader, package_sha256=None, uid=None, architecture="unknown"):
    """Build a full identity record for a core binary.

    ``version_reader`` is injected so this module stays independent of the
    legacy launcher; it must return the version string of the given path.
    """
    requested = Path(path)
    try:
        resolved = requested.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise IdentityError(f"核心路径无法解析：{path}（{exc}）") from None
    try:
        info = resolved.stat()
    except OSError as exc:
        raise IdentityError(f"核心无法读取：{resolved}（{exc}）") from None
    _reject_unsafe(info, resolved, uid=uid)
    version = version_reader(resolved)
    if not isinstance(version, str) or not version:
        raise IdentityError("无法读取核心版本")
    return CoreIdentity(
        requested_path=str(requested), resolved_path=str(resolved), version=version,
        architecture=architecture, sha256=_sha256(resolved), device=info.st_dev,
        inode=info.st_ino, size=info.st_size, mtime_ns=info.st_mtime_ns,
        package_sha256=package_sha256, owner_uid=info.st_uid,
        # A relative path differs textually from its absolute form; only a real
        # link entry counts as symlinked.
        symlinked=os.path.islink(str(requested)))


def differences(expected, current):
    """Human-readable list of changed identity fields; empty means unchanged."""
    if not isinstance(expected, CoreIdentity) or not isinstance(current, CoreIdentity):
        return ["identity_missing"]
    labels = ("resolved_path", "sha256", "device", "inode", "size", "mtime_ns")
    changed = [name for name, value in zip(labels, expected.fingerprint)
               if value != getattr(current, name)]
    if expected.version != current.version:
        changed.append("version")
    return changed


def verify(expected, *, version_reader, package_sha256=None):
    """Re-read the core and fail when anything in the record changed.

    A symlinked core is re-resolved from the requested path, so repointing the
    link is detected as a change rather than silently followed.
    """
    target = expected.requested_path if expected.symlinked else expected.resolved_path
    current = read(target, version_reader=version_reader,
                   package_sha256=package_sha256 if package_sha256 is not None else expected.package_sha256,
                   architecture=expected.architecture)
    changed = differences(expected, current)
    if changed:
        raise IdentityError("核心文件身份已变化：" + "、".join(changed))
    return current
