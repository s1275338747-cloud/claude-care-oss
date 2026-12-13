"""Optional, temporary US settings for one authorized macOS desktop session."""

import contextlib
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import uuid


PACIFIC = "America/Los_Angeles"
KEYBOARDS = ("com.apple.keylayout.ABC", "com.apple.keylayout.US")
ISSUES = (OSError, RuntimeError, ValueError, subprocess.SubprocessError)


def _text(*args):
    return subprocess.run(args, check=True, stdin=subprocess.DEVNULL, capture_output=True,
                          timeout=8, encoding="utf-8").stdout.strip()


def _keyboard(source=None):
    """Use Text Input Sources on the helper's main thread, never synthesize keystrokes."""
    if sys.platform != "darwin" or os.geteuid() == 0:
        raise RuntimeError("仅允许当前 Mac 桌面用户选择输入法")
    cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
    tis = ctypes.CDLL("/System/Library/Frameworks/Carbon.framework/Frameworks/HIToolbox.framework/HIToolbox")
    ptr, size = ctypes.c_void_p, ctypes.c_long

    def api(lib, name, result, *args):
        method = getattr(lib, name)
        method.argtypes, method.restype = args, result
        return method

    current = api(tis, "TISCopyCurrentKeyboardInputSource", ptr)
    sources = api(tis, "TISCreateInputSourceList", ptr, ptr, ctypes.c_bool)
    prop = api(tis, "TISGetInputSourceProperty", ptr, ptr, ptr)
    select = api(tis, "TISSelectInputSource", ctypes.c_int32, ptr)
    length = api(cf, "CFArrayGetCount", size, ptr)
    item = api(cf, "CFArrayGetValueAtIndex", ptr, ptr, size)
    boolean = api(cf, "CFBooleanGetValue", ctypes.c_bool, ptr)
    text = api(cf, "CFStringGetCString", ctypes.c_bool, ptr, ptr, size, ctypes.c_uint32)
    release = api(cf, "CFRelease", None, ptr)
    identifier = ptr.in_dll(tis, "kTISPropertyInputSourceID")
    selectable = ptr.in_dll(tis, "kTISPropertyInputSourceIsSelectCapable")

    def input_id(ref):
        raw = prop(ref, identifier) if ref else None
        buf = ctypes.create_string_buffer(512)
        if raw and text(raw, buf, len(buf), 0x08000100):
            return buf.value.decode("utf-8")
        return ""

    def active():
        ref = current()
        try:
            return input_id(ref)
        finally:
            if ref:
                release(ref)

    choices = sources(None, False)
    if not choices:
        raise RuntimeError("无法读取已启用的输入法")
    try:
        enabled = {}
        for i in range(length(choices)):
            ref = item(choices, i)
            can_select = prop(ref, selectable)
            if can_select and boolean(can_select):
                enabled[input_id(ref)] = ref
        before = active()
        if not before or before not in enabled:
            raise RuntimeError("当前输入法无法可靠恢复")
        if source is not None:
            if source not in enabled or select(enabled[source]) != 0:
                raise RuntimeError("无法切换指定输入法")
            for _ in range(20):
                if active() == source:
                    break
                time.sleep(.05)
            else:
                raise RuntimeError("未确认输入法切换")
        return {"current": active(), "target": next((k for k in KEYBOARDS if k in enabled), None)}
    finally:
        release(choices)


def keyboard(source=None):
    args = [sys.executable, "-I", "-B", str(Path(__file__).resolve()), "input"]
    try:
        return json.loads(_text(*args, *([source] if source else [])))
    except ISSUES as exc:
        raise RuntimeError("无法核对当前输入法，未启用美国环境") from exc


def zone():
    name = Path("/etc/localtime").resolve().as_posix().split("/zoneinfo/")[-1]
    if (not re.fullmatch(r"[A-Za-z][A-Za-z0-9_+/-]{0,90}", name)
            or not (Path("/usr/share/zoneinfo") / name).is_file()):
        raise RuntimeError("无法确认当前 Mac 时区")
    return name


def region():
    return _text("/usr/bin/defaults", "read", "-g", "AppleLocale")


def snapshot():
    lang = region()
    match = re.fullmatch(r"([a-z]{2,3}(?:[-_][A-Za-z]{4})?)[_-]([A-Z]{2}|[0-9]{3})(@[^\n]*)?", lang)
    if not match:
        raise RuntimeError("无法保留当前地区格式中的语言设置")
    keys = keyboard()
    if keys.get("target") not in KEYBOARDS or not keys.get("current"):
        raise RuntimeError("请先在系统键盘设置中添加 ABC 或美式输入法")
    target = lang if match[2] == "US" else match[1] + "_US" + (match[3] or "")
    return {"zone": zone(), "region": lang, "keyboard": keys["current"],
            "target_zone": PACIFIC, "target_region": target, "target_keyboard": keys["target"]}


def binding(plan):
    return hashlib.sha256(json.dumps(plan, sort_keys=True).encode()).hexdigest()


def preview():
    if sys.platform != "darwin":
        return None
    try:
        plan = snapshot()
    except ISSUES as exc:
        return {"error": str(exc) if isinstance(exc, RuntimeError) else "暂时无法读取 Mac 地区设置"}
    return {"id": binding(plan), "zone": plan["zone"], "region": plan["region"],
            "layout": plan["target_keyboard"].split(".")[-1], "target_region": plan["target_region"],
            "changes": [k for k in ("zone", "region", "keyboard") if plan[k] != plan["target_" + k]]}


def _set_region(value):
    _text("/usr/bin/defaults", "write", "-g", "AppleLocale", "-string", value)


def _set_zone(value):
    _text("/usr/sbin/systemsetup", "-settimezone", value)


@contextlib.contextmanager
def temporary(before, target, read, write, label, event):
    if read() != before:
        raise RuntimeError(label + "已变化，请重新预览")
    if target == before:
        event("unchanged")
        yield
        return
    try:
        write(target)
        if read() != target:
            raise RuntimeError(label + "切换后读回不一致")
        event("applied")
        yield
    finally:
        try:
            observed = read()
            if observed == target:
                write(before)
                observed = read()
            if observed != before:
                raise RuntimeError(label + "已另行更改或未恢复，请在系统设置中核对")
            event("restored")
        except ISSUES:
            event("review")
            raise


@contextlib.contextmanager
def user_settings(expected, backup_dir, states):
    """Recheck after native approval. Keep a local, owner-only recovery record."""
    plan = snapshot()
    if binding(plan) != expected:
        raise RuntimeError("美国环境预览已变化，未应用。请刷新配置预览")
    from optimizer import replace_file, safe_path
    safe_path(backup_dir)
    backup_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    if backup_dir.is_symlink() or backup_dir.stat().st_uid != os.geteuid():
        raise RuntimeError("美国环境备份目录不安全")
    path = backup_dir / ("mac-region-" + uuid.uuid4().hex + ".json")
    raw = json.dumps({"sha256": expected, "original_and_targets": plan}, ensure_ascii=False).encode()
    replace_file(path, raw)
    if path.read_bytes() != raw:
        raise RuntimeError("美国环境备份读回失败")
    with contextlib.ExitStack() as settings:
        for key, read, write, name in (
                ("region", region, _set_region, "系统地区"),
                ("keyboard", lambda: keyboard()["current"], keyboard, "输入法")):
            settings.enter_context(temporary(plan[key], plan["target_" + key], read, write, name,
                                             lambda value, key=key: states.update({key: value})))
        yield plan


def confirm_user_settings(plan):
    """Verify a fresh snapshot after the daily app opens. Never fight a user's choice."""
    return (zone() == PACIFIC and region() == plan["target_region"]
            and keyboard()["current"] == plan["target_keyboard"])


def system_zone(expected):
    # The privileged writer may only select the fixed target or its own local snapshot.
    before = zone()
    if before != expected:
        raise RuntimeError("系统时区已变化，未应用美国环境")
    def log(value):
        with contextlib.suppress(OSError):
            print("CC-ZONE " + value, flush=True)
    return temporary(before, PACIFIC, zone, _set_zone, "系统时区", log)


if __name__ == "__main__" and sys.argv[1:2] == ["input"] and len(sys.argv) in (2, 3):
    print(json.dumps(_keyboard(*sys.argv[2:])))
