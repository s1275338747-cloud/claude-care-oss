#!/bin/sh
# Shared preflight and TCC-safe staging helper for macOS launchers.
export PATH="/opt/homebrew/bin:/usr/local/bin:/Library/Frameworks/Python.framework/Versions/Current/bin:${PATH:-/usr/bin:/bin}:/usr/sbin:/sbin"
cd -P "$(dirname "$0")/.."
resolved_py=$(command -v python3 2>/dev/null || true)
if [ -z "$resolved_py" ] || { [ "$resolved_py" = "/usr/bin/python3" ] && ! /usr/bin/xcode-select -p >/dev/null 2>&1; } || ! python3 -I -c 'import sys; sys.exit(sys.version_info < (3, 9))' >/dev/null 2>&1; then
    /usr/bin/osascript -e 'display alert "Claude Care OSS" message "需要 Python 3.9 或更新版本。请从 python.org 安装后重新打开工作台。" as critical'
    exit 1
fi
if [ "${1:-}" = "" ]; then
    cur_dir=$(pwd -P)
    case "$cur_dir" in
        "$HOME/Downloads"|"$HOME/Downloads/"*|"$HOME/Documents"|"$HOME/Documents/"*|"$HOME/Desktop"|"$HOME/Desktop/"*|/Volumes/*)
            staged_dir=$(python3 -I -B -c '
import os, re, shutil
from pathlib import Path

src = Path.cwd().resolve()
text = (src / "core" / "runner.py").read_text(encoding="utf-8")
m = re.search(r"^VERSION = \"([0-9A-Za-z.-]+)\"$", text, re.M)
if not m:
    raise SystemExit(0)
dst = Path.home() / "Library" / "Application Support" / "ClaudeCareOSS" / m.group(1)
if src == dst or not (src / "core").is_dir() or not (src / "macos").is_dir():
    raise SystemExit(0)

def tree_entries(root):
    entries = {}
    if not root.is_dir():
        return entries
    for p in sorted(root.rglob("*")):
        if "__pycache__" in p.parts or p.name == ".DS_Store" or p.suffix in (".pyc", ".pyo"):
            continue
        rel = p.relative_to(root).as_posix()
        entries[rel] = None if p.is_dir() else p.read_bytes()
    return entries

needs_sync = (tree_entries(src / "core") != tree_entries(dst / "core")
              or tree_entries(src / "macos") != tree_entries(dst / "macos"))
if needs_sync:
    dst.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(dst.parent, 0o700)
    dst.mkdir(mode=0o700, exist_ok=True)
    os.chmod(dst, 0o700)
    for name in ("LICENSE", "README.md", "SKILL.md", "nodes.example.json", ".gitignore"):
        if (src / name).is_file():
            shutil.copy2(src / name, dst / name)
    for sub in (".github", "core", "macos", "windows", "tests", "scripts"):
        s_sub = src / sub
        if s_sub.is_dir():
            d_sub = dst / sub
            if d_sub.exists():
                shutil.rmtree(d_sub)
            shutil.copytree(s_sub, d_sub, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo", ".DS_Store"))
    if (src / "bin" / "sing-box").is_file() and not (dst / "bin" / "sing-box").is_file():
        (dst / "bin").mkdir(mode=0o700, exist_ok=True)
        shutil.copy2(src / "bin" / "sing-box", dst / "bin" / "sing-box")
        os.chmod(dst / "bin" / "sing-box", 0o755)
    for exe in list((dst / "macos").glob("*.command")) + list((dst / "macos").glob("*.sh")):
        os.chmod(exe, 0o755)
print(dst)
')
            if [ -n "$staged_dir" ] && [ -d "$staged_dir" ]; then
                cd -P "$staged_dir" || exit 1
            fi
            ;;
    esac
fi
