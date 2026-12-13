"""T03-B2 harness (versioned, offline-first).

This is the reviewed copy of the interactive T03-B2 session script. The
throwaway copy under ``.care-work/`` stays git-ignored; everything that needs
review lives here and is covered by ``tests/test_t03b2_harness.py``.

Three modes, deliberately separated:

* ``--preflight``: read-only checks (binary, Claude app, assets, port, running
  Claude, routed VPN). Never starts the proxy, never launches Claude.
* ``--dry-run``: preflight plus the exact run plan as JSON. Still no proxy, no
  Claude, no network change — the config is *not* built because building it
  would probe the live routing table.
* ``--auth`` / ``--no-auth``: the real interactive session. Requires a human in
  a normal Terminal, an owner-approved grant, and an explicit mode choice.

There is no code path that turns an ``--auth`` failure into ``--no-auth``: an
authentication incompatibility is a finding to report, not a silent downgrade.
"""
import argparse
import json
import os
import signal
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / "core"
if str(CORE) not in sys.path:
    sys.path.insert(0, str(CORE))

CLAUDE_APP = Path("/Applications/Claude.app")
TEST_ASSETS = Path.home() / "ClaudeCare-TestAssets"
ASSET_NAMES = ("care-test-small.png", "care-test-medium.png", "care-test-large.png")
MAX_SECONDS = 600
REQUIRED_ASSET_COUNT = 3

CLAUDE_PATTERN = "Claude.app/Contents/(MacOS/Claude|Frameworks/.+Claude Helper)"


class HarnessError(RuntimeError):
    """The harness refuses to continue; nothing has been started."""


# -- pure helpers (unit-tested offline) ------------------------------------

def mode_of(auth, no_auth):
    """Exactly one mode, no implicit default and no fallback."""
    if bool(auth) == bool(no_auth):
        raise HarnessError("请二选一：--auth 或 --no-auth")
    return "auth" if auth else "no-auth"


def redact(text, secrets=()):
    """Replace every supplied secret; order matters only for overlap."""
    result = str(text)
    for secret in secrets:
        if isinstance(secret, str) and secret:
            result = result.replace(secret, "<已隐藏>")
    return result


def redact_report(value, secrets=()):
    """Walk a report and redact every string. Secrets never reach disk."""
    if isinstance(value, dict):
        return {redact(key, secrets): redact_report(item, secrets)
                for key, item in value.items()}
    if isinstance(value, list):
        return [redact_report(item, secrets) for item in value]
    if isinstance(value, tuple):
        return [redact_report(item, secrets) for item in value]
    if isinstance(value, str):
        return redact(value, secrets)
    return value


def split_socks(output):
    """Parse ``lsof -F pn`` output into (pid, remote) rows.

    Split from the subprocess call so the parsing rules can be tested without
    a real Claude process.
    """
    rows, pid = [], None
    for line in str(output).splitlines():
        if line.startswith("p") and line[1:].isdigit():
            pid = int(line[1:])
        elif line.startswith("n") and "->" in line and pid is not None:
            remote = line[1:].split("->", 1)[-1].strip().split(" ")[0]
            rows.append((pid, remote))
    return rows


def classify_rows(claude_rows, core_rows, proxy_port):
    """Three observable buckets; pure function over parsed socket rows."""
    port_marker = f":{proxy_port}"
    claude_to_proxy = [row for row in claude_rows if port_marker in row[1]]
    claude_direct = [row for row in claude_rows
                     if not row[1].startswith(("127.0.0.1:", "[::1]:"))
                     and port_marker not in row[1]]
    core_upstream = [row for row in core_rows if port_marker not in row[1]]
    return claude_to_proxy, claude_direct, core_upstream


def snapshot_diff(before, after):
    """Keys whose value changed between two read-only network snapshots."""
    return sorted(key for key in set(before) | set(after)
                  if before.get(key) != after.get(key))


def parse_uid_table(output):
    """``ps -o uid=`` lines into a list of ints (empty when unreadable)."""
    values = []
    for line in str(output).splitlines():
        text = line.strip()
        if text.isdigit():
            values.append(int(text))
    return values


# -- read-only probes -------------------------------------------------------

def _run(argv, **kwargs):
    return subprocess.run(argv, capture_output=True, text=True,
                          timeout=kwargs.pop("timeout", 15), **kwargs)


def claude_pids(run=_run):
    """Main process and every Electron ``Claude Helper`` (NetworkService) too."""
    result = run(["pgrep", "-f", CLAUDE_PATTERN])
    return sorted({int(item) for item in result.stdout.split() if item.isdigit()})


def verified_pids(pid_list, uid=None, run=_run):
    """Split PIDs into ours / foreign-owner, so we never signal a stranger."""
    uid = os.getuid() if uid is None else int(uid)
    ours, foreign = [], []
    for pid in pid_list:
        result = run(["ps", "-o", "uid=", "-p", str(pid)])
        owners = parse_uid_table(result.stdout)
        if owners == [uid]:
            ours.append(pid)
        else:
            foreign.append(pid)
    return ours, foreign


def socket_rows(pid_list, run=_run):
    if not pid_list:
        return []
    argv = ["lsof", "-nP", "-a", "-iTCP", "-sTCP:ESTABLISHED", "-F", "pn"]
    for pid in pid_list:
        argv += ["-p", str(pid)]
    return split_socks(run(argv).stdout)


def network_snapshot(run=_run):
    """Read-only network facts used to prove the harness changed nothing.

    Only ``route``/``scutil`` queries are used: no interface is created, no
    default route, DNS or proxy setting is written.
    """
    snapshot = {}
    for name, target in (("default_route", "default"), ("vpn_route_1_1_1_1", "1.1.1.1"),
                         ("vpn_route_9_9_9_9", "9.9.9.9")):
        result = run(["route", "-n", "get", target])
        fields = {}
        for line in result.stdout.splitlines():
            parts = line.strip().split(":", 1)
            if len(parts) == 2 and parts[0].strip() in ("gateway", "interface", "destination"):
                fields[parts[0].strip()] = parts[1].strip()
        snapshot[name] = fields
    resolver = run(["scutil", "--dns"])
    snapshot["dns_server_count"] = sum(1 for line in resolver.stdout.splitlines()
                                       if "nameserver[0]" in line)
    return snapshot


def preflight(port=None, root=ROOT, claude=CLAUDE_APP, assets=TEST_ASSETS, run=_run, uid=None):
    """Collect every pre-condition without side effects."""
    checks = []

    def add(name, ok, detail):
        checks.append({"name": name, "ok": bool(ok), "detail": str(detail)})

    add("python", sys.version_info >= (3, 9), sys.version.split()[0])
    if run is _run and sys.platform != "darwin":
        add("platform", False, "此实验脚本依赖 macOS 的 Claude.app、进程和选路工具")
        return {"ok": False, "checks": checks}
    core = Path(root) / "bin" / "sing-box"
    add("core_binary", core.is_file() and os.access(core, os.X_OK), str(core))
    if core.is_file():
        version = run([str(core), "version"]).stdout.splitlines()
        add("core_version", bool(version), version[0] if version else "无输出")
    add("claude_app", Path(claude).is_dir(), str(claude))
    present = [name for name in ASSET_NAMES if (Path(assets) / name).is_file()]
    add("test_assets", len(present) >= REQUIRED_ASSET_COUNT,
        f"{len(present)}/{REQUIRED_ASSET_COUNT}: {', '.join(present) or '无'}")
    running = claude_pids(run=run)
    ours, foreign = verified_pids(running, uid=uid, run=run)
    add("claude_not_running", not ours, f"ours={ours} foreign={foreign}")
    add("claude_owner_verified", not foreign, f"foreign={foreign}")
    if port is not None:
        add("port_hint_valid", 1024 <= int(port) <= 65535, port)
    return {"ok": all(item["ok"] for item in checks), "checks": checks}


# -- real session (unchanged semantics, hardened lifecycle) -----------------

def _load_core_modules():
    import app_proxy_auth as auth
    import app_proxy_consumption as consumption
    import app_proxy_policy as pol
    import app_proxy_runtime as proto
    import app_proxy_watchdog as watchdog
    return auth, consumption, pol, proto, watchdog


def _watch_sockets(report, proto, session, port, window, stop_event):
    deadline = time.monotonic() + window
    started = time.monotonic()
    while time.monotonic() < deadline and not stop_event.is_set():
        time.sleep(2)
        pids_now = claude_pids()
        core_pid = getattr(session.child, "pid", None) or session.core_pid_hint
        to_proxy, direct, upstream = classify_rows(
            socket_rows(pids_now), socket_rows([core_pid] if core_pid else []), port)
        report["observations"].append({
            "elapsed": round(time.monotonic() - started, 1),
            "claude": len(pids_now), "claude_to_proxy": len(to_proxy),
            "claude_direct_non_loopback": len(direct), "core_upstream": len(upstream),
            "direct_sample": [row[1] for row in direct[:3]]})
        if not _stdin_ready():
            continue
        sys.stdin.readline()
        break


def _stdin_ready():
    import select
    try:
        return bool(select.select([sys.stdin], [], [], 0)[0])
    except (OSError, ValueError):
        return False


def run_session(mode, window, root=ROOT, claude=CLAUDE_APP):
    """Interactive run. Every exit path stops the core and records the outcome."""
    auth, consumption, pol, proto, watchdog = _load_core_modules()
    identity, _ = proto.discover_interface()
    policy = pol.profile(pol.CLAUDE_CORE)
    no_auth = mode == "no-auth"
    prototype = proto.prepare(identity=identity, exe=Path(root) / "bin" / "sing-box",
                              policy=policy, auth=not no_auth)
    secrets = [getattr(prototype, "username", ""), getattr(prototype, "password", "")]

    now = datetime.now(timezone.utc)
    grant = auth.Authorization(
        authorization_id=f"{mode}-{now:%Y%m%dT%H%M%S}", session_id=f"session-{mode}",
        scope="real_network", issued_at_utc=now.isoformat(),
        expires_at_utc=(now + timedelta(seconds=MAX_SECONDS + 60)).isoformat(),
        max_duration_seconds=MAX_SECONDS, allow_real_network=True,
        allow_claude_launch=True,
        allowed_targets=("claude.ai", "api.anthropic.com"), allowed_ports=(443,),
        policy_profile="claude_core", config_sha256=prototype.config_sha256,
        core_sha256=prototype.core_sha256, vpn_identity=identity.name)

    store = consumption.ConsumptionStore(Path(root) / ".care-work" / "consumed")
    session = proto.Session(
        prototype, consumption=store,
        watchdog_factory=lambda **kw: watchdog.WatchdogHandle(
            **kw, script=str(Path(root) / "core" / "app_proxy_watchdog.py"),
            log_path=str(Path(root) / f".care-work/core-{mode}.log")))

    report = {"mode": mode, "port": prototype.port, "policy": policy.name,
              "access_control": "local_nonexclusive" if no_auth else "loopback_auth",
              "config_sha256": prototype.config_sha256,
              "core_sha256": prototype.core_sha256,
              "started_at_utc": now.isoformat(), "observations": []}
    stop_event = threading.Event()

    def on_signal(signum, _frame):
        report.setdefault("signals", []).append(signum)
        stop_event.set()

    previous = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
    for sig in previous:
        signal.signal(sig, on_signal)

    before = network_snapshot()
    report["network_before"] = before
    launched = None
    report["claude_pids_before"] = claude_pids()
    try:
        if report["claude_pids_before"]:
            raise HarnessError("Claude 已在运行：请先完全退出，再重新执行")
        session.start(authorization=grant)
        report["core_pid"] = session.child.pid
        supervisor = threading.Thread(
            target=_supervise, args=(session, proto, report, stop_event), daemon=True)
        supervisor.start()
        url = f"http://127.0.0.1:{prototype.port}"
        if not no_auth:
            url = f"http://{prototype.username}:{prototype.password}@127.0.0.1:{prototype.port}"
        clean = proto.ClaudeLauncher._strip_credentials(url)
        report["proxy_url_shape"] = clean
        _print_checklist(prototype.port, report["access_control"])
        launched = proto.ClaudeLauncher(app=claude).launch(url, authorization=grant)
        _watch_sockets(report, proto, session, prototype.port, window, stop_event)
        report["verdict"] = _verdict(report)
    finally:
        report["claude_pids_during"] = claude_pids()
        report["claude_quit_rc"] = _quit_claude(launched)
        for _ in range(20 if launched is not None else 0):
            if not claude_pids():
                break
            time.sleep(0.5)
        report["claude_pids_after"] = claude_pids()
        stop_event.set()
        report["stop"] = session.stop()
        report["port_free"] = proto.port_free(prototype.port)
        report.setdefault("verdict", _verdict(report))
        report["network_after"] = network_snapshot()
        report["network_unchanged"] = not snapshot_diff(report["network_before"],
                                                        report["network_after"])
        if isinstance(session.authorization, auth.Authorization):
            report["authorization_state"] = store.state(session.authorization.authorization_id)
        for sig, handler in previous.items():
            signal.signal(sig, handler)
        out = Path(root) / ".care-work" / f"t03b2-{mode}.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(redact_report(report, secrets), ensure_ascii=False, indent=2),
                       encoding="utf-8")
        print("证据已写入:", out)
        print(json.dumps({key: report.get(key) for key in
                          ("mode", "port", "verdict", "stop", "port_free",
                           "network_unchanged")}, ensure_ascii=False, indent=2))
    return report


def _supervise(session, proto, report, stop_event):
    while not stop_event.is_set():
        try:
            current, _err = proto.discover_interface()
        except Exception:
            current = None
        outcome = session.enforce(current)
        if not outcome.get("valid"):
            report.setdefault("enforce_failures", []).append(outcome)
            return
        session.watchdog.ping() if session.watchdog else None
        stop_event.wait(0.5)


def _verdict(report):
    observations = report.get("observations") or []
    return {"claude_reached_proxy": any(item["claude_to_proxy"] for item in observations),
            "proxy_reached_upstream": any(item["core_upstream"] for item in observations),
            "claude_direct_non_loopback": any(
                item["claude_direct_non_loopback"] for item in observations)}


def _quit_claude(launched):
    # A second, unrelated Desktop process may have appeared during preflight.
    if launched is None or launched.poll() is not None:
        return None
    try:
        launched.terminate()
        return 0
    except OSError:
        return 1


def _print_checklist(port, access_control):
    print(f"""
代理已启动：127.0.0.1:{port}（{access_control}，最长 {MAX_SECONDS} 秒）
本实验只向子进程提供环境变量，尚未证实 Claude 采用该代理。请在 Claude 窗口里依次完成：

  C01  等主界面加载完成（不报网络错误）
  C02  发送一条短消息，看是否正常回复
  C03  确认回复内容来自你的账号（不是报错页）
  C04  打开设置/账户页，确认能加载
  C05  收起窗口后重新打开，确认仍可用
  C06  上传 care-test-small.png（66KB）
  C07  上传 care-test-medium.png（976KB）
  C08  上传 care-test-large.png（2.35MB）
  C09  下载刚上传的附件
  C10  再发一条带附件的消息

图片在 {TEST_ASSETS}
完成或遇到错误后，回到这个终端按回车，脚本会自动收尾。
""")


def build_plan(mode, window, checks):
    return {"mode": mode, "window_seconds": window, "max_seconds": MAX_SECONDS,
            "launch": {"app": str(CLAUDE_APP), "args": [], "delivery": "child_environment",
                       "credentials_embedded": False, "authenticated": mode == "auth"},
            "auth": {"mode": "loopback_auth" if mode == "auth" else "local_nonexclusive",
                     "auto_downgrade": False},
            "preflight": checks,
            "would_start": ["sing-box core via watchdog", "local HTTP proxy", "Claude Desktop"],
            "dry_run_note": "dry-run 不探测真实 VPN、不生成配置、不启动任何进程"}


def main(argv=None):
    parser = argparse.ArgumentParser(description="T03-B2 实机测试编排（离线优先）")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--auth", action="store_true", help="带本地代理认证（AUTH-1）")
    group.add_argument("--no-auth", dest="no_auth", action="store_true",
                       help="无认证回环模式（仅条件性对照，需明确选择）")
    parser.add_argument("--preflight", action="store_true", help="只做只读预检")
    parser.add_argument("--dry-run", action="store_true", help="打印运行计划，不启动任何进程")
    parser.add_argument("--window", type=int, default=480)
    parser.add_argument("--json-out", default=None)
    args = parser.parse_args(argv)

    if args.preflight or args.dry_run:
        checks = preflight(port=None)
        payload = {"preflight": checks}
        if args.dry_run:
            try:
                expected = mode_of(args.auth, args.no_auth)
            except HarnessError:
                expected = None
            payload["plan"] = (build_plan(expected, args.window, checks["checks"])
                               if expected else
                               "未指定 --auth/--no-auth：dry-run 只做预检，不推断模式")
        if args.json_out:
            Path(args.json_out).write_text(
                json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0 if checks["ok"] else 1

    try:
        mode = mode_of(args.auth, args.no_auth)
    except HarnessError as exc:
        print(f"FAIL — {exc}", file=sys.stderr)
        return 2
    if sys.platform != "darwin":
        print("此实验脚本仅支持 macOS", file=sys.stderr)
        return 2
    try:
        run_session(mode, args.window)
    except HarnessError as exc:
        print(f"FAIL — {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
