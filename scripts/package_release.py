#!/usr/bin/env python3
"""Build clean, privacy-safe release ZIP archives for macOS and Windows/source."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parent.parent
TOP_FILES = ("LICENSE", "README.md", "SKILL.md", "nodes.example.json", ".gitignore")
ALLOWED_SUBDIRS = {
    ".github": (".yml", ".yaml"),
    "core": (".py",),
    "macos": (".command", ".sh"),
    "windows": (".bat",),
    "tests": (".py",),
    "scripts": (".py",),
}
FORBIDDEN_NAMES = {"nodes.json", ".DS_Store"}
FORBIDDEN_PARTS = {".git", "__pycache__", "logs", "backups", "bin", ".care-work", ".care-download"}
FIXED_DATE_TIME = (2026, 12, 7, 0, 0, 0)


def read_version(root: Path = ROOT) -> str:
    text = (root / "core" / "runner.py").read_text(encoding="utf-8")
    match = re.search(r'^VERSION = "([0-9A-Za-z.-]+)"$', text, re.M)
    if not match:
        raise ValueError("无法在 core/runner.py 读取 VERSION")
    return match.group(1)


def _ensure_safe_regular_file(root: Path, item: Path) -> None:
    rel = item.relative_to(root)
    cur = root
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"打包源包含符号链接，已拒绝：{rel.as_posix()}")
    st = item.lstat()
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"打包源包含非常规文件，已拒绝：{rel.as_posix()}")


def collect_release_files(root: Path = ROOT) -> list[Path]:
    """Return sorted relative file paths belonging strictly to the clean OSS package."""
    files: list[Path] = []
    for name in TOP_FILES:
        candidate = root / name
        if candidate.is_symlink():
            raise ValueError(f"打包源包含符号链接，已拒绝：{name}")
        if candidate.is_file():
            _ensure_safe_regular_file(root, candidate)
            files.append(Path(name))
    for folder, suffixes in ALLOWED_SUBDIRS.items():
        base = root / folder
        if base.is_symlink():
            raise ValueError(f"打包源目录为符号链接，已拒绝：{folder}")
        if not base.is_dir():
            continue
        for item in sorted(base.rglob("*")):
            if item.is_symlink() and not any(part in FORBIDDEN_PARTS for part in item.relative_to(root).parts):
                raise ValueError(f"打包源包含符号链接，已拒绝：{item.relative_to(root).as_posix()}")
            if any(part in FORBIDDEN_PARTS for part in item.relative_to(root).parts) or item.name in FORBIDDEN_NAMES:
                continue
            if not item.is_dir():
                _ensure_safe_regular_file(root, item)
                if item.suffix in suffixes:
                    files.append(item.relative_to(root))
    return sorted(files)


def _zip_mode(rel: Path) -> int:
    if rel.suffix in (".command", ".sh") or rel.parent.name in ("scripts",):
        return 0o755
    return 0o644


def _read_safe_regular_bytes(root: Path, rel: Path) -> bytes:
    item = root / rel
    _ensure_safe_regular_file(root, item)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(item, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"打包源包含非常规文件，已拒绝：{rel.as_posix()}")
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            return handle.read()
    finally:
        if fd != -1:
            os.close(fd)


def _stage_verified_zip(root: Path, dest: Path, files: list[Path], *, unix_perms: bool = False) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        dir=dest.parent, prefix=f".{dest.name}.", suffix=".tmp", delete=False
    ) as tmp_file:
        tmp = Path(tmp_file.name)
        try:
            with zipfile.ZipFile(tmp_file, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
                for rel in files:
                    data = _read_safe_regular_bytes(root, rel)
                    arcname = f"claude-care-oss/{rel.as_posix()}"
                    info = zipfile.ZipInfo(arcname, date_time=FIXED_DATE_TIME)
                    info.compress_type = zipfile.ZIP_DEFLATED
                    if unix_perms:
                        info.create_system = 3
                        info.external_attr = (stat.S_IFREG | _zip_mode(rel)) << 16
                    zf.writestr(info, data)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
    try:
        verify_archive(tmp, require_macos_exec=unix_perms, expected_files=files)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return tmp


def write_release_zip(root: Path, dest: Path, files: list[Path], *, unix_perms: bool = False) -> Path:
    tmp = _stage_verified_zip(root, dest, files, unix_perms=unix_perms)
    try:
        os.replace(tmp, dest)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return dest


def verify_archive(zip_path: Path, *, require_macos_exec: bool = False,
                   expected_files: list[Path] | None = None) -> list[str]:
    with zipfile.ZipFile(zip_path, "r") as zf:
        bad = zf.testzip()
        if bad is not None:
            raise ValueError(f"压缩包损坏：{bad}")
        names = zf.namelist()
        if len(names) != len(set(names)):
            raise ValueError("压缩包包含重复成员")
        for info in zf.infolist():
            raw_name = info.filename
            if info.is_dir():
                raise ValueError(f"压缩包不应包含独立目录项：{raw_name}")
            if raw_name.startswith(("/", "\\")) or "\\" in raw_name or ":" in raw_name:
                raise ValueError(f"压缩包包含危险路径：{raw_name}")
            parts = raw_name.split("/")
            if len(parts) < 2 or parts[0] != "claude-care-oss":
                raise ValueError("压缩包根目录不正确")
            if any(p in ("", ".", "..") or p in FORBIDDEN_PARTS for p in parts) or parts[-1] in FORBIDDEN_NAMES:
                raise ValueError(f"压缩包包含未清理或越界路径：{raw_name}")
            content = zf.read(info)
            if re.search(rb"(?:/(?:Users|home)/[^/\s]+/|[A-Za-z]:[\\/]Users[\\/][^/\\]+[\\/])", content):
                raise ValueError(f"压缩包包含本机用户路径：{raw_name}")
            if re.search(rb"-----BEGIN (?:OPENSSH |RSA |EC )?PRIVATE KEY-----|github_pat_[a-zA-Z0-9_]{25,}", content):
                raise ValueError(f"压缩包包含疑似凭据：{raw_name}")
            mode = info.external_attr >> 16
            if stat.S_ISLNK(mode):
                raise ValueError(f"压缩包包含符号链接：{raw_name}")
            if raw_name.endswith((".runtime.json", ".pyc", ".pyo")) or ".care-node-" in raw_name:
                raise ValueError(f"压缩包包含运行时残留文件：{raw_name}")
            if require_macos_exec and raw_name.endswith((".command", ".sh")):
                if (mode & 0o111) != 0o111:
                    raise ValueError(f"macOS 启动脚本缺少可执行权限位：{raw_name}")
        if expected_files is not None:
            expected_names = {f"claude-care-oss/{rel.as_posix()}" for rel in expected_files}
            if set(names) != expected_names:
                raise ValueError("压缩包文件清单与受控发行清单不一致")
    return names


def build_releases(root: Path = ROOT, out_dir: Path | None = None) -> tuple[Path, Path]:
    version = read_version(root)
    files = collect_release_files(root)
    target_dir = out_dir or (root.parent / "dist")
    mac_zip = target_dir / f"claude-care-oss-v{version}-macos.zip"
    win_zip = target_dir / f"claude-care-oss-v{version}-windows.zip"
    mac_tmp = _stage_verified_zip(root, mac_zip, files, unix_perms=True)
    win_tmp = None
    try:
        win_tmp = _stage_verified_zip(root, win_zip, files, unix_perms=False)
        os.replace(mac_tmp, mac_zip)
        os.replace(win_tmp, win_zip)
    except BaseException:
        mac_tmp.unlink(missing_ok=True)
        if win_tmp is not None:
            win_tmp.unlink(missing_ok=True)
        raise
    return mac_zip, win_zip


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build clean Claude Care OSS release ZIP packages.")
    parser.add_argument("--out", type=Path, default=None, help="Output directory (defaults to ../dist)")
    args = parser.parse_args(argv)
    mac_zip, win_zip = build_releases(ROOT, args.out)
    print(f"Verified macOS release:   {mac_zip}")
    print(f"Verified Windows release: {win_zip}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
