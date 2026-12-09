#!/usr/bin/env python3
"""Build clean, privacy-safe release ZIP archives for macOS and Windows/source."""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import stat
import sys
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
FORBIDDEN_PARTS = {".git", "__pycache__", "logs", "backups", "bin"}
FIXED_DATE_TIME = (2026, 12, 7, 0, 0, 0)


def read_version(root: Path = ROOT) -> str:
    text = (root / "core" / "runner.py").read_text(encoding="utf-8")
    match = re.search(r'^VERSION = "([0-9A-Za-z.-]+)"$', text, re.M)
    if not match:
        raise ValueError("无法在 core/runner.py 读取 VERSION")
    return match.group(1)


def collect_release_files(root: Path = ROOT) -> list[Path]:
    """Return sorted relative file paths belonging strictly to the clean OSS package."""
    files: list[Path] = []
    for name in TOP_FILES:
        candidate = root / name
        if candidate.is_file():
            files.append(Path(name))
    for folder, suffixes in ALLOWED_SUBDIRS.items():
        base = root / folder
        if not base.is_dir():
            continue
        for item in sorted(base.rglob("*")):
            if not item.is_file():
                continue
            if any(part in FORBIDDEN_PARTS for part in item.parts) or item.name in FORBIDDEN_NAMES:
                continue
            if item.suffix in suffixes:
                files.append(item.relative_to(root))
    return sorted(files)


def _zip_mode(rel: Path) -> int:
    if rel.suffix in (".command", ".sh") or rel.parent.name in ("scripts",):
        return 0o755
    return 0o644


def write_release_zip(root: Path, dest: Path, files: list[Path], *, unix_perms: bool = False) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for rel in files:
            data = (root / rel).read_bytes()
            arcname = f"claude-care-oss/{rel.as_posix()}"
            info = zipfile.ZipInfo(arcname, date_time=FIXED_DATE_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            if unix_perms:
                info.create_system = 3
                info.external_attr = (stat.S_IFREG | _zip_mode(rel)) << 16
            zf.writestr(info, data)
    return dest


def verify_archive(zip_path: Path, *, require_macos_exec: bool = False) -> list[str]:
    with zipfile.ZipFile(zip_path, "r") as zf:
        bad = zf.testzip()
        if bad is not None:
            raise ValueError(f"压缩包损坏：{bad}")
        names = zf.namelist()
        for info in zf.infolist():
            parts = Path(info.filename).parts
            if any(p in FORBIDDEN_PARTS for p in parts) or Path(info.filename).name in FORBIDDEN_NAMES:
                raise ValueError(f"压缩包包含未清理的本地文件：{info.filename}")
            if info.filename.endswith((".runtime.json", ".pyc", ".pyo")) or ".care-node-" in info.filename:
                raise ValueError(f"压缩包包含运行时残留文件：{info.filename}")
            if require_macos_exec and info.filename.endswith((".command", ".sh")):
                mode = info.external_attr >> 16
                if (mode & 0o111) != 0o111:
                    raise ValueError(f"macOS 启动脚本缺少可执行权限位：{info.filename}")
    return names


def build_releases(root: Path = ROOT, out_dir: Path | None = None) -> tuple[Path, Path]:
    version = read_version(root)
    files = collect_release_files(root)
    target_dir = out_dir or (root.parent / "dist")
    mac_zip = target_dir / f"claude-care-oss-v{version}-macos.zip"
    win_zip = target_dir / f"claude-care-oss-v{version}-windows.zip"
    write_release_zip(root, mac_zip, files, unix_perms=True)
    write_release_zip(root, win_zip, files, unix_perms=False)
    verify_archive(mac_zip, require_macos_exec=True)
    verify_archive(win_zip, require_macos_exec=False)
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
