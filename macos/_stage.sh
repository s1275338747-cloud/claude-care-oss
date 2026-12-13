#!/bin/sh
# Shared preflight and TCC-safe staging helper for macOS launchers.
export PATH="/opt/homebrew/bin:/usr/local/bin:/Library/Frameworks/Python.framework/Versions/Current/bin:${PATH:-/usr/bin:/bin}:/usr/sbin:/sbin"
cd -P "$(dirname "$0")/.."
resolved_py=$(command -v python3 2>/dev/null || true)
if [ -z "$resolved_py" ] || { [ "$resolved_py" = "/usr/bin/python3" ] && ! /usr/bin/xcode-select -p >/dev/null 2>&1; } || ! python3 -I -c 'import sys; sys.exit(sys.version_info < (3, 9))' >/dev/null 2>&1; then
    /usr/bin/osascript -e 'display alert "万象格 Claude Care OSS" message "需要 Python 3.9 或更新版本。请从 python.org 安装后重新打开工作台。" as critical'
    exit 1
fi
if [ "${1:-}" = "" ]; then
    cur_dir=$(pwd -P)
    case "$cur_dir" in
        "$HOME/Downloads"|"$HOME/Downloads/"*|"$HOME/Documents"|"$HOME/Documents/"*|"$HOME/Desktop"|"$HOME/Desktop/"*|/Volumes/*)
            staged_dir=$(python3 -I -B -c '
import fcntl, os, re, shutil, stat, tempfile
from pathlib import Path

src = Path.cwd().resolve()
if src.is_symlink() or (src / "core").is_symlink() or (src / "macos").is_symlink():
    raise SystemExit(1)
text = (src / "core" / "runner.py").read_text(encoding="utf-8")
m = re.search(r"^VERSION = \"([0-9A-Za-z.-]+)\"$", text, re.M)
if not m:
    raise SystemExit(0)
base = Path.home() / "Library" / "Application Support" / "ClaudeCareOSS"
dst = base / m.group(1)
if src == dst or not (src / "core").is_dir() or not (src / "macos").is_dir():
    raise SystemExit(0)

TOP_FILES = ("LICENSE", "README.md", "SKILL.md", "nodes.example.json", ".gitignore")
CODE_DIRS = (".github", "core", "macos", "windows", "tests", "scripts")

def read_regular(path):
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise RuntimeError("non-regular")
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            return st.st_mode & 0o777, handle.read()
    finally:
        if fd != -1:
            os.close(fd)

def tree_entries(root, *, reject_symlinks=False):
    entries = {}
    if root.is_symlink():
        if reject_symlinks:
            raise RuntimeError("symlink")
        return entries
    if not root.is_dir():
        return entries
    for p in sorted(root.rglob("*")):
        if "__pycache__" in p.parts or p.name == ".DS_Store" or p.suffix in (".pyc", ".pyo"):
            continue
        if p.is_symlink():
            if reject_symlinks:
                raise RuntimeError("symlink")
            return {"__symlink__": True}
        rel = p.relative_to(root).as_posix()
        st = p.lstat()
        entries[rel] = None if stat.S_ISDIR(st.st_mode) else read_regular(p)
    return entries

def top_entries(root, *, reject_symlinks=False):
    entries = {}
    for name in TOP_FILES:
        p = root / name
        if p.is_symlink():
            if reject_symlinks:
                raise RuntimeError("symlink")
            return {"__symlink__": True}
        if p.is_file():
            entries[name] = read_regular(p)
    return entries

for ancestor in (base, dst):
    if ancestor.is_symlink():
        raise SystemExit(1)

base.mkdir(mode=0o700, parents=True, exist_ok=True)
os.chmod(base, 0o700)
with (base / ".stage.lock").open("a+", encoding="utf-8") as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    src_top = top_entries(src, reject_symlinks=True)
    src_trees = {sub: tree_entries(src / sub, reject_symlinks=True) for sub in CODE_DIRS}
    needs_sync = (
        src_top != top_entries(dst)
        or any(src_trees[sub] != tree_entries(dst / sub) for sub in CODE_DIRS)
    )
    if needs_sync:
        dst.mkdir(mode=0o700, exist_ok=True)
        os.chmod(dst, 0o700)
        with tempfile.TemporaryDirectory(dir=base, prefix=".stage-") as tmp_root:
            stage = Path(tmp_root)
            for sub, entries in src_trees.items():
                if not entries and not (src / sub).is_dir():
                    continue
                target_sub = stage / sub
                target_sub.mkdir(mode=0o700, parents=True, exist_ok=True)
                for rel, val in entries.items():
                    out_path = target_sub / rel
                    if val is None:
                        out_path.mkdir(mode=0o700, parents=True, exist_ok=True)
                    else:
                        mode, payload = val
                        out_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                        with tempfile.NamedTemporaryFile(dir=out_path.parent, delete=False) as tf:
                            tf.write(payload)
                            tmp_name = tf.name
                        os.chmod(tmp_name, mode)
                        os.replace(tmp_name, out_path)
            for exe in list((stage / "macos").glob("*.command")) + list((stage / "macos").glob("*.sh")):
                os.chmod(exe, 0o755)
            moved = []
            try:
                for name in TOP_FILES:
                    d_file = dst / name
                    if d_file.is_symlink():
                        raise RuntimeError("symlink")
                    backup = Path(tmp_root) / f".old-top-{name}"
                    had = d_file.exists()
                    if had:
                        os.replace(d_file, backup)
                        moved.append((d_file, backup, False))
                    if name in src_top:
                        mode, payload = src_top[name]
                        with tempfile.NamedTemporaryFile(dir=dst, prefix=f".{name}.", suffix=".tmp", delete=False) as tf:
                            tf.write(payload)
                            tmp_name = tf.name
                        os.chmod(tmp_name, mode)
                        os.replace(tmp_name, d_file)
                        if not had:
                            moved.append((d_file, None, False))
                for sub in CODE_DIRS:
                    d_sub = dst / sub
                    s_staged = stage / sub
                    if d_sub.is_symlink():
                        raise RuntimeError("symlink")
                    if s_staged.is_dir():
                        backup = Path(tmp_root) / f".old-{sub}"
                        if d_sub.exists():
                            os.replace(d_sub, backup)
                            moved.append((d_sub, backup, True))
                        else:
                            moved.append((d_sub, None, True))
                        os.replace(s_staged, d_sub)
                    elif d_sub.is_dir():
                        backup = Path(tmp_root) / f".old-{sub}"
                        os.replace(d_sub, backup)
                        moved.append((d_sub, backup, True))
            except BaseException:
                for dest_path, backup, is_dir in reversed(moved):
                    if dest_path.exists():
                        if is_dir:
                            shutil.rmtree(dest_path, ignore_errors=True)
                        else:
                            dest_path.unlink(missing_ok=True)
                    if backup is not None and backup.exists():
                        os.replace(backup, dest_path)
                raise
print(dst)
')
            if [ -n "$staged_dir" ] && [ -d "$staged_dir" ]; then
                cd -P "$staged_dir" || exit 1
            fi
            ;;
    esac
fi
