"""Preview, commit and recover byte-preserving edits to user-owned Claude JSON."""
import contextlib
import hashlib
import json
import os
import platform
import re
import secrets
import stat
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

BACKUPS = Path(__file__).resolve().parents[1] / "backups"
PROXY_ENV = {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"}
PROXY_FIELDS = {"proxy", "proxyServer", "proxyBypassRules", "httpProxy", "httpsProxy",
                "proxy-server", "proxy-bypass-list"}
DECODER = json.JSONDecoder()


def targets(*, include_cli=False):
    home = Path.home()
    found = {}
    if include_cli:
        found["settings"] = home / ".claude" / "settings.json"
    if platform.system() == "Darwin":
        base = home / "Library" / "Application Support"
        found["desktop"] = base / "Claude" / "claude_desktop_config.json"
    elif platform.system() == "Windows":
        roaming = Path(os.environ.get("APPDATA") or home / "AppData" / "Roaming")
        found["desktop"] = roaming / "Claude" / "claude_desktop_config.json"
        local = Path(os.environ.get("LOCALAPPDATA") or home / "AppData" / "Local")
        for package in (local / "Packages").glob("Claude_*"):
            found["desktop/" + package.name] = (package / "LocalCache" / "Roaming" / "Claude"
                                                / "claude_desktop_config.json")
    return found


def digest(data):
    return hashlib.sha256(data).hexdigest()


def safe_path(path):
    for part in (path, *path.parents):
        try:
            st = part.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st.st_mode) or getattr(st, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError(f"路径含符号链接或重解析点：{part}")


def read_file(path):
    safe_path(path)
    st = path.stat()
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise ValueError(f"需要独立普通文件：{path}")
    return path.read_bytes()


def unique_keys(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("JSON 含有重复键，无法安全修改")
    return result


def field_action(scope, key, value, desktop):
    env_scope = scope == ("env",) or (
        desktop and len(scope) == 3 and scope[0] == "mcpServers" and scope[2] == "env")
    desktop_root = desktop and not scope
    if env_scope or desktop_root:
        if key.upper() == "NODE_TLS_REJECT_UNAUTHORIZED":
            if str(value) == "0":
                return "repair_tls"
        if key.upper() in PROXY_ENV and isinstance(value, str) and value.strip():
            return "keep_proxy"
    if desktop_root and key in PROXY_FIELDS and value:
        return "keep_proxy"
    return None


def repair(raw, desktop, *, retained_proxy_fields=None):
    """Remove selected members without serializing unrelated JSON or displaying secrets."""
    text = raw.decode("utf-8-sig")
    if not isinstance(json.loads(text, object_pairs_hook=unique_keys), dict):
        raise ValueError("配置顶层必须是 JSON 对象")
    changes = []

    def skip(i):
        while i < len(text) and text[i] in " \n\r\t":
            i += 1
        return i

    def edit_object(start, scope):
        parts = []
        pos = start + 1
        while True:
            key_start = skip(pos)
            if text[key_start] == "}":
                return "{" + ",".join(parts) + text[pos:key_start + 1]
            key, key_end = DECODER.raw_decode(text, key_start)
            value_start = skip(skip(key_end) + 1)
            value, end = DECODER.raw_decode(text, value_start)
            tail = skip(end)
            child = scope + (key,)
            action = field_action(scope, key, value, desktop)
            if action == "repair_tls":
                changes.append(child)
            else:
                if action == "keep_proxy" and retained_proxy_fields is not None:
                    # An option's presence establishes neither ownership nor
                    # obsolescence. Report the known field name only.
                    retained_proxy_fields.add(key)
                rendered = text[value_start:end]
                if isinstance(value, dict) and (child == ("env",) or
                        (desktop and child[0] == "mcpServers" and len(child) <= 3)):
                    rendered = edit_object(value_start, child)
                suffix = text[end:tail] if text[tail] == "," else ""
                parts.append(text[pos:value_start] + rendered + suffix)
            if text[tail] == "}":
                return "{" + ",".join(parts) + text[end:tail + 1]
            pos = tail + 1

    start = skip(0)
    new = edit_object(start, ())
    if not changes:
        return raw, []
    _, end = DECODER.raw_decode(text, start)
    result = text[:start] + new + text[end:]
    json.loads(result)
    return result.encode("utf-8-sig" if raw.startswith(b"\xef\xbb\xbf") else "utf-8"), changes


@dataclass(frozen=True)
class Edit:
    key: str
    path: Path
    before: bytes
    after: bytes
    changes: tuple


def scan(*, report_files=False, retained_proxies=None,
         include_cli=False):
    plan = []
    for key, path in sorted(
            targets(include_cli=include_cli).items()):
        try:
            raw = read_file(path)
        except FileNotFoundError:
            continue
        if report_files:
            print("检查本地配置", path)
        try:
            fields = set()
            after, changes = repair(raw, key.startswith("desktop"), retained_proxy_fields=fields)
        except (ValueError, RecursionError) as exc:
            raise ValueError(f"{path} 无法安全解析：{exc}") from exc
        if changes:
            plan.append(Edit(key, path, raw, after, tuple(changes)))
        if fields:
            if retained_proxies is not None:
                retained_proxies.append({"name": path.name, "fields": sorted(fields)})
            if report_files:
                print("已保留代理与绕过设置", json.dumps(sorted(fields), ensure_ascii=False))
    return plan


def sync_dir(path):
    if os.name == "posix":
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def replace_file(path, data, mode=0o600):
    fd, name = tempfile.mkstemp(prefix=".claude-care-", dir=path.parent)
    temp = Path(name)
    try:
        with os.fdopen(fd, "wb") as f:
            temp.chmod(mode)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, path)
        sync_dir(path.parent)
    finally:
        temp.unlink(missing_ok=True)


@contextlib.contextmanager
def locked():
    safe_path(BACKUPS)
    BACKUPS.mkdir(mode=0o700, exist_ok=True)
    path = BACKUPS / ".lock"
    safe_path(path)
    with path.open("a+b") as lock:
        if os.name == "nt":
            import msvcrt
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield  # File close releases the OS lock on both platforms.


def save_state(directory, records, state):
    data = json.dumps({"version": 1, "state": state, "files": records}, indent=2).encode()
    replace_file(directory / "manifest.json", data)


def history():
    safe_path(BACKUPS)
    for directory in sorted(BACKUPS.glob("txn-*"), reverse=True):
        safe_path(directory)
        manifest = directory / "manifest.json"
        if not manifest.exists():
            raise ValueError(f"备份清单缺失：{manifest}")
        try:
            data = json.loads(read_file(manifest), object_pairs_hook=unique_keys)
        except ValueError as exc:
            raise ValueError(f"备份清单无法读取：{manifest}（{exc}）") from exc
        if not isinstance(data, dict) or type(data.get("version")) is not int or data["version"] != 1 or data.get("state") not in (
            "applying", "applied", "restoring", "restored"
        ) or not isinstance(data.get("files"), list) or not data["files"]:
            raise ValueError(f"备份清单无效：{manifest}")
        for record in data["files"]:
            if (not isinstance(record, dict) or not all(isinstance(record.get(key), str)
                    for key in ("key", "path", "before", "after"))
                    or type(record.get("attempted")) is not bool
                    or (data["state"] == "applied" and not record["attempted"])
                    or not all(re.fullmatch(r"[0-9a-f]{64}", record[key]) for key in ("before", "after"))):
                raise ValueError(f"备份清单记录无效：{manifest}")
        yield directory, data


def restore(directory, records):
    allowed = targets(include_cli=True)
    items = []
    seen = set()
    for i, record in enumerate(records):
        if not record["attempted"]:
            continue  # Another writer may have legitimately changed this unowned target.
        key = record["key"]
        if key not in allowed or key in seen or str(allowed[key]) != record["path"]:
            raise ValueError("备份目标不在当前用户的配置清单内")
        seen.add(key)
        backup = read_file(directory / f"{i:03d}.original")
        if digest(backup) != record["before"]:
            raise ValueError("备份 SHA-256 校验失败")
        path = allowed[key]
        current = digest(read_file(path))
        if current not in (record["before"], record["after"]):
            raise ValueError(f"配置已被其他操作改动，保留现场：{path}")
        items.append((path, backup, record))
    save_state(directory, records, "restoring")
    for path, backup, record in items:
        current = digest(read_file(path))
        if current != record["before"]:
            if current != record["after"]:
                raise ValueError(f"回滚期间文件发生变化：{path}")
            replace_file(path, backup, stat.S_IMODE(path.stat().st_mode))
    if any(digest(read_file(path)) != record["before"] for path, _, record in items):
        raise ValueError("回滚后独立读回 SHA-256 不符，可重试 rollback")
    save_state(directory, records, "restored")
    return len(items)


def optimize(dry_run=False, *, stop_on_cancel=False, authorized_plan=None):
    if any(d["state"] in ("applying", "restoring") for _, d in history()):
        raise ValueError("上次事务未完成，请先执行 rollback")
    plan = scan(report_files=True)
    if authorized_plan is not None and plan != authorized_plan:
        raise ValueError("文件与页面上确认的差异已发生变化，请重新预览")
    if not plan:
        print("无需修改")
        return 0
    for edit in plan:
        print(f"--- {edit.path}  SHA-256 {digest(edit.before)}")
        print(f"+++ 预览  SHA-256 {digest(edit.after)}")
        for path in edit.changes:
            print("- " + json.dumps(path, ensure_ascii=True) + " = <已隐藏>")
    if dry_run:
        return 0
    if authorized_plan is None and input("请先完全退出 Claude；将按以上差异备份并修改文件，输入 YES 确认：").strip() != "YES":
        print("已取消")
        return int(stop_on_cancel)
    with locked():
        if plan != scan() or any(d["state"] in ("applying", "restoring") for _, d in history()):
            raise ValueError("预览后的配置或事务状态已变化，请重新预览")
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        suffix = f"{stamp}-{secrets.token_hex(4)}"
        staging = BACKUPS / (".preparing-" + suffix)
        directory = BACKUPS / ("txn-" + suffix)
        staging.mkdir(mode=0o700)
        records = []
        for i, edit in enumerate(plan):
            backup = staging / f"{i:03d}.original"
            replace_file(backup, edit.before)
            if read_file(backup) != edit.before:
                raise ValueError("备份读回不一致")
            records.append({"key": edit.key, "path": str(edit.path), "before": digest(edit.before),
                            "after": digest(edit.after), "attempted": False})
        save_state(staging, records, "applying")
        staging.rename(directory)
        sync_dir(BACKUPS)
        try:
            for edit, record in zip(plan, records):
                if read_file(edit.path) != edit.before:
                    raise ValueError(f"配置已变化：{edit.path}")
                # Write-ahead claim: a crash during replacement can leave either
                # the original or the previewed bytes. Unclaimed targets stay untouched.
                record["attempted"] = True
                try:
                    save_state(directory, records, "applying")
                    if read_file(edit.path) != edit.before:
                        raise ValueError(f"配置已变化：{edit.path}")
                    mode = stat.S_IMODE(edit.path.stat().st_mode)
                except (Exception, KeyboardInterrupt):
                    record["attempted"] = False
                    raise
                replace_file(edit.path, edit.after, mode)
            for edit in plan:
                actual = read_file(edit.path)
                if digest(actual) != digest(edit.after) or repair(actual, edit.key.startswith("desktop"))[1]:
                    raise ValueError(f"修复后复测失败：{edit.path}")
            save_state(directory, records, "applied")
        except (Exception, KeyboardInterrupt) as cause:
            try:
                restore(directory, records)
            except (ValueError, OSError) as rollback_error:
                raise RuntimeError(f"事务中断（{cause}），恢复待处理（{rollback_error}）：{directory}") from cause
            raise
        print(f"已修改并复测 {len(plan)} 个文件。备份：{directory}")
    return 0


def rollback(authorized_transaction=None):
    if not BACKUPS.exists():
        if authorized_transaction is not None:
            raise ValueError("已预览的备份目录已变化，请重新预览")
        print("没有可回滚的备份")
        return 0
    with locked():
        for directory, data in history():
            if data["state"] != "restored":
                if authorized_transaction is not None and (directory.name, data) != authorized_transaction:
                    raise ValueError("待恢复事务与页面预览不一致，请重新预览")
                count = restore(directory, data["files"])
                print(f"已逐字节恢复 {count} 个文件，SHA-256 校验通过：{directory}")
                return 0
    if authorized_transaction is not None:
        raise ValueError("已预览的事务不再处于待恢复状态")
    print("没有可回滚的备份")
    return 0
