"""Diagnostics, configuration transactions, and platform-owned TUN supervisors."""

import argparse
import base64
import ctypes
import datetime
import errno
from dataclasses import asdict, dataclass
import hashlib
import hmac
import ipaddress
import contextlib
import http.client
import json
import os
from pathlib import Path
import platform
import re
import secrets
import select
import signal
import socket
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid

CORE = Path(__file__).resolve().parent
sys.path.insert(0, str(CORE))
import runtime
if sys.version_info < (3, 9):
    sys.exit("需要 Python 3.9 或更新版本。https://www.python.org/downloads/")

import config_builder as cfg
import env_check as env

ROOT = CORE.parent
VERSION = "1.0.1-rc4.7"
STATE = Path("/var/run/claude-care-oss")
CONTROL = STATE / "control.sock"


def syntax_check(exe, config, folder):
    with tempfile.TemporaryDirectory(dir=folder) as work:
        path = Path(work) / "check.runtime.json"
        path.write_text(json.dumps(config), encoding="utf-8")
        result = subprocess.run([exe, "check", "-c", str(path)], capture_output=True, timeout=15)
        if result.returncode:
            raise ValueError("sing-box check 失败。请核对节点字段及 README 中的版本。")


def check(nodes, save=False):
    data = env.report(nodes)
    if platform.system() in ("Darwin", "Windows"):
        data["workbench_version"] = VERSION
        data["local_connection"] = local_connection_preview()
    if platform.system() == "Windows":
        try:
            server = cfg.select_node(nodes)["server"].strip().lower().rstrip(".")
            node_config = "placeholder" if server.endswith(".invalid") else "configured"
        except (ValueError, TypeError):
            node_config = "invalid"
        data["desktop_preflight"] = {"node_config": node_config, "node_connectivity": "untested",
                                     "isolation_action": "none"}
        message = {"placeholder": "当前是占位节点，配置校验仅检查模板语法。",
                   "configured": "已读取节点配置，节点连通性需在「配置与隔离」验证。",
                   "invalid": "本地节点配置无效，请检查所选节点。"}
        print("Windows 桌面体检：" + message[node_config] + "体检不会启动隔离。")
    if save:
        path = env.write_report(data, ROOT / "logs")
        if json.loads(path.read_bytes()) != data:
            raise RuntimeError("本机体检报告读回校验失败")
        print("本地报告 ", path)
    exe = runtime.find_sing_box()
    if platform.system() not in ("Darwin", "Windows"):
        print("当前平台支持体检；桌面隔离适用于 macOS 和 Windows。")
    else:
        for mode in (cfg.NORMAL, cfg.TEST):
            syntax_check(exe, cfg.build(nodes, mode, platform.system(), 9090, secrets.token_hex(32)), None)
            print(mode, "sing-box check PASS")
    return data


def prepare(dry_run=False):
    """Save and verify the health check before authorizing a local config transaction."""
    import optimizer
    system = platform.system()
    if system not in ("Darwin", "Windows"):
        raise RuntimeError("此准备入口适用于 macOS 和 Windows 桌面；本平台可运行 check")
    if system == "Darwin" and os.geteuid() == 0:
        raise RuntimeError("请从普通桌面账户运行准备入口")
    path = ROOT / "nodes.json"
    if path.is_symlink():
        raise ValueError("节点文件是符号链接，请检查项目目录")
    if not path.exists():
        path = ROOT / "nodes.example.json"
        print("尚未配置独立节点，先用通用模板检查配置语法。")
    try:
        data = check(cfg.read_nodes(path), save=True)
        if not data["runtime"].get("sing_box_version") or not data["profile"].get("ip"):
            raise RuntimeError("体检未能确认 sing-box 版本或公网出口，请核对本地报告后重试")
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as health_error:
        print("体检未通过，本轮仅预览本地配置。")
        try:
            optimizer.optimize(dry_run=True)
        except (ValueError, RuntimeError, OSError) as preview_error:
            raise RuntimeError(f"体检失败（{health_error}），配置预览也未完成（{preview_error}）") from health_error
        raise
    return optimizer.optimize(dry_run=dry_run, stop_on_cancel=True)


class Controller:
    def __init__(self, port, secret):
        self.port = port
        self.secret = secret

    def request(self, method, path, data=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=2)
        try:
            conn.request(method, path, json.dumps(data) if data is not None else None,
                         {"Authorization": "Bearer " + self.secret, "Content-Type": "application/json"})
            res = conn.getresponse()
            if res.status not in (200, 204):
                raise RuntimeError(f"控制接口响应 {res.status}")
            body = res.read()
            return json.loads(body) if body else None
        finally:
            conn.close()

    def require_mode(self, mode):
        if self.request("GET", "/configs").get("mode") != mode:
            raise RuntimeError(f"无法验证模式 {mode}")

    def switch(self, mode):
        self.request("PATCH", "/configs", {"mode": mode})
        self.require_mode(mode)

    def claude_connections(self):
        snapshot = self.request("GET", "/connections")
        rows = snapshot["connections"] or []
        return [uuid.UUID(row["id"]) for row in rows
                if (row["metadata"].get("processPath", "").startswith(cfg.APP)
                    or cfg.NODE in row["chains"])]

    def drain_claude(self, *, deadline=None):
        def within_window():
            if deadline is not None and time.monotonic() >= deadline:
                raise RuntimeError("清理请求已超过拒绝窗口")
        for _ in range(8):
            within_window()
            ids = self.claude_connections()
            if not ids:
                return
            for ident in ids:
                within_window()
                self.request("DELETE", f"/connections/{ident}")
            time.sleep(0.1)
        raise RuntimeError("Claude 旧连接仍然存在")


class OrdinaryProbeError(RuntimeError):
    _reasons = {
        "unknown_owner": "本次连接命中进程归属不明拒绝规则",
        "policy_reject": "本次连接命中分流拒绝规则",
        "outbound_error": "本次连接的默认出站拨号失败",
        "ordinary_reset": "连接被重置，未取得可归属的拒绝或拨号错误证据",
        "tls_error": "TLS 握手或证书验证失败",
        "ordinary_error": "未获得有效的公网 IPv4 HTTPS 响应",
    }
    _stages = {"resolve": "域名解析", "connect": "建立 TCP 连接", "tls": "TLS 握手",
               "http": "读取 HTTPS 响应", "request": "请求"}

    def __init__(self, cause, number=None, stage="request"):
        self.cause = cause if cause in self._reasons else "ordinary_error"
        self.errno = number if isinstance(number, int) else None
        self.stage = stage if stage in self._stages else "request"
        detail = "" if self.errno is None else f"（errno {self.errno}）"
        super().__init__(f"普通应用 IPv4 对照在{self._stages[self.stage]}阶段失败：{self._reasons[self.cause]}{detail}")


class OrdinaryFlow:
    """Only follow the explicit IPv4 TCP tuple from the active controlled socket."""
    def __init__(self, port, destination, unknown_rule):
        self.port = port
        self.target = f"{destination}:443"
        self.unknown_rule = unknown_rule
        self.flow_id = None
        self.logged_host = None
        self.destination_matched = False
        self.ambiguous = False
        self.cause = None
        self.ready = threading.Event()

    def record(self, line):
        match = re.fullmatch(r"(?:TRACE|DEBUG|INFO|WARN|ERROR|FATAL|PANIC)\[[^\]]+\] "
                             r"\[([0-9]{1,10}) [^\]]+\] (.+)", line)
        if not match:
            return  # A global pre-match line has no connection identity.
        ident, body = match.groups()
        origin = re.fullmatch(r"inbound/(?:tun|http)\[isolated\]: inbound connection from "
                              r"((?:[0-9]{1,3}\.){3}[0-9]{1,3}):([0-9]{1,5})", body)
        if origin:
            if ident == self.flow_id or (int(origin[2]) == self.port and self.flow_id is not None):
                self.ambiguous = True
            elif int(origin[2]) == self.port:
                self.flow_id = ident
                self.logged_host = origin[1]
            return
        if self.ambiguous or ident != self.flow_id:
            return
        dest = re.fullmatch(r"inbound/(?:tun|http)\[isolated\]: (?:\[[^\]]+\] )?inbound connection to (\S+)", body)
        if dest:
            self.destination_matched = dest[1] == self.target
            return
        if not self.destination_matched:
            return
        rejected = re.fullmatch(r"router: (?:pre-)?match\[([0-9]{1,6})\].* => reject", body)
        if rejected:
            self.cause = "unknown_owner" if int(rejected[1]) == self.unknown_rule else "policy_reject"
        elif (f"open connection to {self.target} using outbound/direct[direct]:" in body
              and re.match(r"(?:connection|router): ", body)):
            self.cause = "outbound_error"
        if self.cause:
            self.ready.set()


class Observations:
    flow_line = re.compile(r"(?:DEBUG|INFO)\[[^\]\r\n]+\] \[([0-9]{1,10}) [^\]\r\n]+\] (.+)")

    def __init__(self, config):
        rules = config["route"]["rules"]
        index = next(i for i, r in enumerate(rules)
                     if r.get("clash_mode") == cfg.TEST and r.get("port") == 443)
        self.reject = re.compile(rf"\brouter: (?:pre-)?match\[{index}\] .* => reject\s*$")
        self.count = 0
        self.dns_domain = None
        self.dns_seen = threading.Event()
        self.wire_dns_domain = None
        self.wire_dns_seen = threading.Event()
        self.dns_rules = {i for i, rule in enumerate(rules) if rule.get("action") == "hijack-dns"}
        self.dns_flows = {}
        self.api_ready = threading.Event()
        self.unknown_rule = next((i for i, r in enumerate(rules) if r == {
            "process_path_regex": [".+"], "invert": True, "action": "reject"}), None)
        self.trace_lock = threading.Lock()
        self.traces = set()

    def begin_dns(self, native, wire):
        if not native or not wire or native.lower() == wire.lower():
            raise ValueError("两个 DNS 对照必须使用不同的查询名")
        with self.trace_lock:
            self.dns_domain, self.wire_dns_domain = native.lower(), wire.lower()
            self.dns_flows.clear()
            self.dns_seen.clear()
            self.wire_dns_seen.clear()

    def end_dns(self):
        with self.trace_lock:
            self.dns_domain = self.wire_dns_domain = None
            self.dns_flows.clear()

    def record_dns(self, line):
        # Both DNS probes have unguessable QNAMEs. Internal DNS lookups and
        # response summaries alone cannot prove ingress through a hijack rule.
        if not self.dns_domain:
            return
        match = self.flow_line.fullmatch(line)
        if not match:
            return
        ident, body = match.groups()
        if body.startswith("inbound/") and "connection from " in body:
            self.dns_flows.pop(ident, None)
            return
        action = re.fullmatch(r"router: (?:pre-)?match\[([0-9]{1,6})\] [^\r\n]* => hijack-dns", body)
        if action and int(action[1]) in self.dns_rules:
            # Keep only a bounded set of in-window hijacks; eviction can only
            # make a probe inconclusive. The connection ID stays in memory.
            self.dns_flows.pop(ident, None)
            if len(self.dns_flows) >= 512:
                self.dns_flows.pop(next(iter(self.dns_flows)))
            self.dns_flows[ident] = None
            return
        if ident in self.dns_flows:
            question = re.fullmatch(r"dns: exchange (\S+) IN A", body)
            if question:
                name = question[1].removesuffix(".").lower()
                if name == self.dns_domain:
                    self.dns_seen.set()
                elif name == self.wire_dns_domain:
                    self.wire_dns_seen.set()

    @contextlib.contextmanager
    def ordinary_flow(self, port, destination):
        flow = OrdinaryFlow(port, destination, self.unknown_rule)
        with self.trace_lock:
            self.traces.add(flow)
        try:
            yield flow
        finally:
            with self.trace_lock:
                self.traces.discard(flow)

    def read(self, stream):
        with stream:
            for line in stream:
                line = re.sub(r"\x1b\[[0-9;]*m", "", line)
                with self.trace_lock:
                    self.record_dns(line.rstrip("\r\n"))
                    for flow in self.traces:
                        flow.record(line.rstrip())
                if self.reject.search(line):
                    self.count += 1
                if "restful api listening at " in line:
                    self.api_ready.set()


class DNSProofError(RuntimeError):
    def __init__(self, cause, message):
        super().__init__(message)
        self.cause = cause


def require_dns_proof(sample):
    path = sample.get("dns_path", {})
    if path.get("udp53_result") != "reply" or path.get("udp53_hijack") is not True:
        raise DNSProofError("dns53_unconfirmed", "独立 UDP 53 查询缺少匹配的答复或本次 sing-box 劫持记录")
    if path.get("native_result") in ("answer", "no_record"):
        if sample.get("dns_seen") is True:
            return "系统 DNS 查询已由 sing-box 接管"
        if path.get("native_doh_on_tun") is True:
            return "系统 DNS 通过项目 TUN 使用 HTTPS 解析"
    raise DNSProofError("native_dns_unconfirmed", "系统 DNS 查询的实际路径未确认，已单独记录 UDP 53 劫持结果")


class VerifyEvidenceError(RuntimeError):
    def __init__(self, cause, message):
        super().__init__(message)
        self.cause = cause


def verify(api, obs, tun, index, inform, vpn=None, *, on_window=None, dns_log=None):
    if socket.if_nametoindex(tun) != index:
        raise RuntimeError("TUN 身份已变化")
    api.require_mode(cfg.NORMAL)
    confirm = env.confirm_routes if vpn is None else vpn.check_overlay
    confirm(tun)
    names = env.physical_interfaces()
    native_name = "care-native-" + secrets.token_hex(12) + ".example.com"
    wire_name = "care-wire-" + secrets.token_hex(12) + ".example.com"
    wire = env.WireCapture(names) if vpn is None else env.VPNWireCapture(names, vpn.identity, vpn.plan)
    wire.prepare_window()
    native = None
    udp_result = "source_error"
    issue = restore_issue = capture_issue = None
    sample = {}
    with wire as capture, contextlib.ExitStack() as probes:
        # Starting tcpdump and waiting for "listening" can take seconds. The
        # network remains in normal mode throughout that preparation.
        lock = threading.Lock()
        before = obs.count
        deadline = wall_deadline = None
        timer = None

        def finish_window():
            nonlocal restore_issue
            with lock:
                if sample:
                    return
                now = time.time()
                end = min(now, wall_deadline) if wall_deadline is not None else now
                sample.update(end=end, late=deadline is not None and time.monotonic() > deadline + 0.75,
                              rejects=obs.count - before, native_seen=obs.dns_seen.is_set(),
                              wire_seen=obs.wire_dns_seen.is_set(),
                              native_result=native.status if native is not None else "source_error")
                try:
                    sample["capture_alive"] = capture.proc.poll() is None if vpn is None else capture.alive()
                    capture.request_stop(end)
                finally:
                    if on_window is not None and wall_deadline is not None:
                        step_event("verify", "window_closed")
                    obs.end_dns()
                    try:
                        if vpn is not None:
                            vpn.check_overlay(tun)
                        api.switch(cfg.NORMAL)  # PATCH plus mode readback, before waiting for any child.
                        if socket.if_nametoindex(tun) != index:
                            raise RuntimeError("TUN 身份已变化")
                    except Exception as exc:
                        restore_issue = exc
                        if vpn is not None:
                            vpn.invalidated = True
                            with contextlib.suppress(OSError, RuntimeError, ValueError, http.client.HTTPException):
                                api.switch(cfg.TEST)
                                api.drain_claude()

        try:
            api.switch(cfg.TEST)
            wall_deadline = capture.begin_window() + 10
            # The packet readers and supervisor share the capture's actual start.
            # Account for any scheduling delay before arming the monotonic timer.
            deadline = time.monotonic() + min(10, max(0, wall_deadline - time.time()))
            before = obs.count
            obs.begin_dns(native_name, wire_name)
            # A stalled control request or resolver cannot hold reject open until
            # its own longer timeout. This timer never touches unrelated sessions.
            timer = threading.Timer(max(0, deadline - time.monotonic()), finish_window)
            timer.daemon = True
            timer.start()

            def require_time():
                if time.monotonic() >= deadline:
                    raise RuntimeError("对照超时，无法核实本次 10 秒窗口")

            def observe_until(until):
                while time.monotonic() < until:
                    alive = capture.proc.poll() is None if vpn is None else capture.alive()
                    if not alive or socket.if_nametoindex(tun) != index:
                        raise RuntimeError("抓包或原 TUN 中断")
                    time.sleep(min(0.2, max(0, until - time.monotonic())))

            api.drain_claude(deadline=deadline)
            require_time()
            native = probes.enter_context(env.system_dns_probe(native_name))
            require_time()
            if on_window is None:
                inform("验收窗口已开始，请在 Claude 中重新加载页面。采样接口 " + ", ".join(names))
            else:
                inform("验收窗口已开始，正在请求启动本轮测试用 Claude。")
                if vpn is not None:
                    # Give the system lookup a head start before launching the app's
                    # concurrent lookups. Both checks share the original deadline.
                    native.wait_result(min(0.5, max(0, deadline - time.monotonic() - 2)))
                require_time()
                on_window(deadline)
            require_time()
            wire_reply = env.port53_probe(wire_name, tun)
            require_time()
            udp_result = wire_reply
            if vpn is None:
                env.control_probe()
            else:
                capture.control_probe()
                native.wait_result(min(1.0, max(0, deadline - time.monotonic())))
                require_time()
                try:
                    ordinary = ordinary_ipv4(obs)
                except OrdinaryProbeError as exc:
                    vpn_diagnostic("reject_window", exc.cause)
                    raise
                if ordinary != vpn.egress:
                    vpn_diagnostic("reject_window", "exit_mismatch")
                    raise RuntimeError("拒绝窗口内，普通应用 IPv4 出口对照未通过")
            require_time()
            # Check the still-active reject policy before the deadline. All
            # controls must finish within the window, including the final readback.
            confirm(tun)
            observe_until(deadline - 2)
            require_time()
            api.require_mode(cfg.TEST)
            if env.physical_interfaces() != names or api.claude_connections():
                raise RuntimeError("接口集合发生变化或仍有 Claude 连接")
            require_time()
            observe_until(deadline)
        except Exception as exc:
            issue = exc
        finally:
            if timer is not None:
                timer.cancel()
            finish_window()
            if timer is not None:
                timer.join()

    # Reap stdout/stderr only after normal was restored; both DNS and capture
    # findings belong to the frozen reject window even when another check failed.
    if vpn is not None and restore_issue is None:
        try:
            vpn.check_egress(runtime.find_sing_box(), stage="verify_egress", obs=obs, tun=tun)
            if dns_log is not None:
                if socket.if_nametoindex(tun) != index:
                    raise RuntimeError("DNS 取证期间项目 TUN 身份已变化")
                dns_log.mark_until()
        except Exception as exc:
            restore_issue = exc
            vpn.invalidated = True
            with contextlib.suppress(OSError, RuntimeError, ValueError, http.client.HTTPException):
                api.switch(cfg.TEST)
                api.drain_claude()
    native_result = sample["native_result"]
    if native is None or native.status == "source_error":
        native_result = "source_error"
    elif native_result == "pending":
        native_result = "no_callback"
    path = {"native_result": native_result, "native_doh_on_tun": False,
            "udp53_result": udp_result, "udp53_hijack": sample["wire_seen"]}
    native_path_status = "not_checked"
    doh_evidence = None
    doh_sources = {}
    if native_result in ("answer", "no_record"):
        if sample["native_seen"]:
            native_path_status = "sing_box_hijack"
        elif vpn is not None and not restore_issue:
            doh_evidence = env.native_doh_evidence(native.pid, native.started, min(native.ended, sample["end"]),
                                                   tun, live=dns_log, sources=doh_sources)
            path["native_doh_on_tun"] = doh_evidence == "tun_doh"
            native_path_status = "tun_doh" if path["native_doh_on_tun"] else "unconfirmed"
    blocked = sample["rejects"]
    streams = [capture] if vpn is None else capture.streams
    evidence = {"claude_rejects": blocked, "dns_seen": sample["native_seen"], "dns_path": path,
                "native_path_status": native_path_status, "streams": [stream.snapshot() for stream in streams]}
    if doh_evidence is not None:
        evidence["native_doh_evidence"] = doh_evidence
        if doh_sources:
            evidence["native_doh_sources"] = doh_sources
    try:
        capture.validate()
    except env.CaptureEvidenceError as exc:
        capture_issue = exc
        evidence.update(cause=exc.cause, capture=exc.evidence)
    except Exception as exc:
        capture_issue = exc
    step_event("verify", "sampled", **evidence)
    if restore_issue is not None:
        raise RuntimeError("正常模式恢复未确认，请退出 Claude 后执行第 3 步") from restore_issue
    if isinstance(capture_issue, env.CaptureEvidenceError) and capture_issue.cause in ("claude_leak", "clear_dns"):
        raise capture_issue
    if issue is not None:
        raise issue
    if not sample.get("capture_alive"):
        raise RuntimeError("到达采样截止点前抓包已中断")
    if sample["late"]:
        raise RuntimeError("采样结束超时，无法核实本次 10 秒窗口")
    if capture_issue is not None:
        raise capture_issue
    dns_summary = require_dns_proof(evidence)
    if not blocked:
        raise VerifyEvidenceError("claude_sample_missing", "窗口内没有 Claude TCP 443 请求命中拒绝规则，本轮缺少真实桌面样本")
    if vpn is not None:
        return (f"PASS — 实验模式 10 秒拒绝窗口：Claude TCP 443 命中 {blocked} 次；"
                f"物理采样 {capture.samples} 包，原 VPN 内外层对照通过。{dns_summary}；UDP 53 劫持通过，已恢复 normal。"
                "此次未断开原 VPN，也未模拟组件崩溃。")
    return (f"PASS — {blocked} 次 Claude TCP 443 拒绝，物理口 {capture.samples} 个检查包，"
            f"Claude 泄露 0，{dns_summary}；UDP 53 劫持通过，原 TUN 已读回 normal")


def network_baseline():
    fields = []
    for family in ("-inet", "-inet6"):
        result = subprocess.run(["/sbin/route", "-n", "get", family, "default"],
                                capture_output=True, text=True, timeout=4)
        if result.returncode and not re.search("not in table|not found|unreachable",
                                                result.stderr, re.I):
            raise RuntimeError("无法读取默认路由")
        fields.append(tuple(re.findall(r"^\s*(?:gateway|interface):\s*(.+)$", result.stdout, re.M)))
    dns = env.resolver_view()
    fields.append(tuple(re.findall(r"^\s*(?:nameserver\[\d+\]|if_index|domain|search domain\[\d+\])"
                                   r"\s*:\s*(.+)$", dns, re.M)))
    return fields


def prepare_state():
    STATE.mkdir(mode=0o700, exist_ok=True)
    st = STATE.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o077:
        raise RuntimeError("运行目录须由 root 独占")


@contextlib.contextmanager
def server_socket():
    import fcntl
    prepare_state()
    with (STATE / "lock").open("a") as lock, socket.socket(socket.AF_UNIX) as server:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("已有实例正在运行")
        CONTROL.unlink(missing_ok=True)
        server.bind(str(CONTROL))
        server.listen(2)
        server.settimeout(0.5)
        try:
            yield server
        finally:
            CONTROL.unlink(missing_ok=True)


def send_line(peer, msg):
    try:
        peer.sendall((msg + "\n").encode())
    except OSError:
        pass  # Finish recovery even when the requesting Terminal disappears.


def vpn_diagnostic(stage, cause, attempt=1):
    # The desktop parent persists only validated categories. Do not send raw errors.
    with contextlib.suppress(OSError):
        print("CC-DIAG " + json.dumps({"stage": stage, "cause": cause, "attempt": attempt}), flush=True)


def step_event(step, status, **fields):
    event = {"step": step, "status": status, **fields}
    if DesktopReceipt.valid_step(event):
        with contextlib.suppress(OSError):
            print("CC-STEP " + json.dumps(event), flush=True)


def receive_session_peer(channel):
    """Receive one private request socket. EOF only detaches this dashboard."""
    packet, descriptors, flags, _ = socket.recv_fds(channel, 1, 1)
    if packet != b"1" or len(descriptors) != 1 or flags & socket.MSG_CTRUNC:
        for fd in descriptors:
            os.close(fd)
        if not packet:
            return None
        raise ValueError("本次工作台控制请求无效")
    return runtime.anonymous_socket(descriptors[0], socket.SOCK_STREAM)


def serve(server, child, api, obs, tun, index, vpn=None, session_control=None, *, restore_when_idle=False):
    lost = False
    blocked = False
    waiting_for_exit = False
    next_route_check = time.monotonic() + 3
    while child.poll() is None:
        if restore_when_idle:
            # An incomplete process inventory cannot authorize removing the TUN.
            try:
                if not mac_claude_running():
                    if waiting_for_exit:
                        step_event("stop", "checking")
                    return None
                if not waiting_for_exit:
                    waiting_for_exit = True
                    step_event("stop", "waiting_for_exit")
                    with contextlib.suppress(OSError):
                        print("Claude 仍在运行。请保存工作并按 ⌘Q 退出，工作台会自动继续恢复。", flush=True)
            except (OSError, subprocess.SubprocessError):
                pass
        if vpn is not None and not lost:
            try:
                vpn.check_owner()
                if time.monotonic() >= next_route_check:
                    vpn.check_overlay(tun)
                    next_route_check = time.monotonic() + 3
            except (ValueError, RuntimeError, OSError, subprocess.SubprocessError):
                lost = True
        if lost and not blocked:
            try:
                api.switch(cfg.TEST)
                api.drain_claude()
                blocked = True
                with contextlib.suppress(OSError):
                    if restore_when_idle:
                        print("原 VPN 或代理的连接核对失败。请保持原 VPN 在线；Claude 退出后会自动核对恢复。", flush=True)
                    else:
                        print("原 VPN 或用户态代理已失效。请退出 Claude 并执行第 3 步。", flush=True)
            except (ValueError, RuntimeError, OSError, http.client.HTTPException):
                pass  # Keep the TUN online and keep retrying the lockout.
        if session_control is not None:
            readable, _, _ = select.select([server, session_control], [], [], 0.5)
            if not readable:
                continue
            if server not in readable:
                try:
                    peer = receive_session_peer(session_control)
                except (ValueError, OSError):
                    peer = None
                if peer is None:
                    session_control = None
                    continue
            else:
                peer, _ = server.accept()
        else:
            try:
                peer, _ = server.accept()
            except socket.timeout:
                continue
        with peer:
            peer.settimeout(3)
            try:
                with peer.makefile("rb") as stream:
                    command = stream.readline(32).strip()
            except OSError:
                continue
            if command == b"stop":
                step_event("stop", "started")
                try:
                    if mac_claude_running():
                        raise RuntimeError("请先完全退出 Claude，再停止隔离")
                except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
                    step_event("stop", "fail", cause="stop_precondition")
                    send_line(peer, f"FAIL — {exc}")
                    continue
                # The caller waits for graceful teardown and baseline readback.
                return peer.dup()
            if command != b"verify":
                send_line(peer, "FAIL — 无效命令")
                continue
            step_event("verify", "started")
            try:
                if lost:
                    raise RuntimeError("原 VPN 或代理已失效；本实例仅接受停止操作")
                msg = verify(api, obs, tun, index, lambda s: send_line(peer, s), vpn)
            except Exception as exc:
                cause = getattr(exc, "cause", "verify_unconfirmed")
                step_event("verify", "fail", cause=cause)
                msg = f"FAIL — {exc}"
            else:
                step_event("verify", "pass")
            send_line(peer, msg)
    raise RuntimeError(f"sing-box 意外退出 ({child.returncode})；请退出 Claude")


def mac_claude_running():
    inventory = env.read_cmd("/bin/ps", "-axww", "-o", "comm=")
    if not inventory.strip():
        raise OSError("无法读取桌面进程清单")
    return any(line.strip().startswith(cfg.APP) for line in inventory.splitlines())


class ClaudeAlreadyOpen(RuntimeError):
    pass


def wait_for_claude_exit(inform=print):
    if not mac_claude_running():
        return
    inform("等待退出 Claude。请保存工作后按 ⌘Q 完全退出 Claude，工作台检测到退出后会自动继续。")
    deadline = time.monotonic() + 300
    while mac_claude_running():
        if time.monotonic() >= deadline:
            raise ClaudeAlreadyOpen("已有 Claude 会话仍在运行，本次操作在创建 TUN 前取消。")
        time.sleep(0.5)


def launch_mac_claude(gui_uid, gui_user):
    subprocess.run(["/bin/launchctl", "asuser", str(gui_uid), "/usr/bin/sudo",
                    "-H", "-u", gui_user, "--", "/usr/bin/open", "-a", cfg.APP],
                   check=True, timeout=12)
    for _ in range(20):
        if mac_claude_running():
            return True
        time.sleep(0.25)
    return False


class TestDesktop:
    """The unprivileged dashboard owns the actual signed application process it creates."""
    executable = Path(cfg.APP) / "Contents/MacOS/Claude"
    requirement = ('anchor apple generic and identifier "com.anthropic.claudefordesktop" '
                   'and certificate leaf[subject.OU] = "Q6L2SF6YDW"')
    quit_script = """
ObjC.import("AppKit");
function run(args) {
    const app = $.NSRunningApplication.runningApplicationWithProcessIdentifier(Number(args[0]));
    if (!app || !app.executableURL || ObjC.unwrap(app.executableURL.path) !== args[1]) return "unconfirmed";
    return app.terminate ? "requested" : "declined";
}
"""

    def __init__(self):
        self.child = None
        self.launch_status = "app_launch_unconfirmed"
        self.attempted = False

    def preflight(self):
        if os.geteuid() == 0 or not self.executable.is_file():
            raise RuntimeError("一键验收需要已安装的正式 Claude 和普通桌面账户")
        result = subprocess.run(["/usr/bin/codesign", "--verify", "--strict", "-R=" + self.requirement,
                                 str(self.executable.parents[2])], capture_output=True, timeout=20)
        if result.returncode:
            raise RuntimeError("无法验证 Claude Desktop 的签名，本次未启动")

    def launch(self, expires_ns):
        if self.attempted:
            return
        self.attempted = True
        def fresh():
            return 0 < expires_ns - time.time_ns() <= 2_000_000_000
        if not fresh():
            self.launch_status = "app_launch_expired"
        elif mac_claude_running():
            self.launch_status = "app_already_open"
        elif not fresh():  # The process inventory can outlive the launch window.
            self.launch_status = "app_launch_expired"
        if self.launch_status == "app_launch_expired":
            print("本轮启动信号已超时，已取消测试启动，将自动核对恢复。", flush=True)
            return
        if self.launch_status == "app_already_open":
            print("检测到已有 Claude 会话，保留该会话。本轮不会启动第二个 Claude。", flush=True)
            return
        # A direct child gives us a kernel-owned PID. LaunchServices open -a can attach
        # to a concurrently opened user session and cannot prove the same ownership.
        self.child = subprocess.Popen([str(self.executable)], cwd=self.executable.parents[2],
                                      stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                      stderr=subprocess.DEVNULL, start_new_session=True)
        print("已启动本次测试用 Claude，正在等待它自己的网络请求。", flush=True)

    def ownership(self):
        if self.child is not None and self.child.poll() is None and env.pid_path(self.child.pid) == str(self.executable):
            return "owned"
        return self.launch_status

    def finish(self):
        if self.child is None or self.child.poll() is not None or env.pid_path(self.child.pid) != str(self.executable):
            return "unconfirmed"
        # Keep the unreaped child handle through the request so its PID cannot be reused.
        try:
            result = subprocess.run(["/usr/bin/osascript", "-l", "JavaScript", "-e", self.quit_script, "--",
                                     str(self.child.pid), str(self.executable)],
                                    capture_output=True, text=True, timeout=5)
            if result.returncode == 0 and result.stdout.strip() == "requested":
                self.child.wait(timeout=6)
                return "closed_owned"
        except (OSError, subprocess.SubprocessError):
            pass
        print("本次 Claude 仍在运行。若有保存提示，请完成后正常退出；工作台将自动恢复。", flush=True)
        return "owned_wait"


def automatic_verify(api, obs, tun, index, vpn, *, dns_log=None):
    step_event("verify", "started")
    def open_test_app(deadline):
        # Wall time is shared by both processes on all supported Python versions.
        now_ns = time.time_ns()
        remaining = min(2.0, deadline - time.monotonic())
        expires = now_ns + int(remaining * 1_000_000_000)
        print("CC-APP launch " + str(expires), flush=True)
    cause = None
    try:
        verify(api, obs, tun, index, lambda s: print(s, flush=True), vpn, on_window=open_test_app, dns_log=dns_log)
    except Exception as exc:
        cause = getattr(exc, "cause", "verify_unconfirmed")
        with contextlib.suppress(OSError):
            print(f"本次十秒验收未通过：{exc}", flush=True)
    print("CC-APP inspect", flush=True)
    try:
        launch = private_pipe_reply(time.monotonic() + 3).get("launch")
    except (OSError, RuntimeError, ValueError):
        launch = None
    if launch not in ("owned", "app_launch_expired", "app_already_open"):
        launch = "app_launch_unconfirmed"
    print("CC-APP-LAUNCH " + launch, flush=True)
    if cause is None and launch != "owned":
        cause = launch
    if cause is None:
        step_event("verify", "pass")
    else:
        step_event("verify", "fail", cause=cause)
    try:
        print("CC-APP finish", flush=True)
        result = private_pipe_reply(time.monotonic() + 15)
        status = next((s for s in ("closed_owned", "owned_wait") if result == {"app": s}), "unconfirmed")
    except (OSError, RuntimeError, ValueError):
        status = "unconfirmed"
    with contextlib.suppress(OSError):
        print("CC-APP-RESULT " + status, flush=True)
    if cause is None and status != "unconfirmed":
        print("十秒验收通过，正在停止本轮隔离并核对恢复。", flush=True)
        return True
    return False


def plan_digest(plan):
    data = json.dumps(asdict(plan), sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def ordinary_ipv4(obs=None):
    """Reserve a source port for log correlation; keep the system's normal interface selection."""
    host = "api.ipify.org"
    stage = "resolve"
    flow = None
    source_host = None
    with contextlib.ExitStack() as stack:
        try:
            records = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)
            if not records:
                raise ValueError("empty answer")
            target = str(env.public_address(records[0][4][0]))
            stage = "connect"
            source = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            source.settimeout(5)
            source.bind(("0.0.0.0", 0))
            if obs is not None:
                flow = stack.enter_context(obs.ordinary_flow(source.getsockname()[1], target))
            source.connect((target, 443))
            source_host = source.getsockname()[0]
            stage = "tls"
            tls = stack.enter_context(ssl.create_default_context().wrap_socket(source, server_hostname=host))
            stage = "http"
            tls.sendall(b"GET /?format=json HTTP/1.1\r\nHost: api.ipify.org\r\nAccept: application/json\r\n"
                        b"User-Agent: Claude-Care-OSS/1.0\r\nConnection: close\r\n\r\n")
            response = stack.enter_context(http.client.HTTPResponse(tls))
            response.begin()
            if response.status != 200:
                raise ValueError("response status")
            body = response.read(2049)
            if len(body) > 2048:
                raise ValueError("response length")
            obj = json.loads(body)
            address = env.public_address(obj.get("ip") if isinstance(obj, dict) else None)
            if address.version != 4:
                raise ValueError("address family")
            return str(address)
        except (OSError, ValueError, http.client.HTTPException) as exc:
            number = getattr(exc, "errno", None)
            if isinstance(exc, ssl.SSLError):
                cause = "tls_error"
            elif number == errno.ECONNRESET or (isinstance(exc, ConnectionResetError) and number is not None):
                cause = "ordinary_reset"
            else:
                cause = "ordinary_error"
            if flow is not None and cause != "tls_error":
                flow.ready.wait(0.2)  # Child logs can arrive just after the syscall failed.
                if not source_host:
                    with contextlib.suppress(OSError):
                        source_host = source.getsockname()[0]
                with obs.trace_lock:
                    source_agrees = source_host in (None, "0.0.0.0", flow.logged_host)
                    if source_agrees and not flow.ambiguous and flow.cause:
                        cause = flow.cause
            raise OrdinaryProbeError(cause, number, stage) from None


@dataclass
class VPNSession:
    identity: object
    plan: object
    node: dict
    egress: str
    invalidated: bool = False

    def check_owner(self):
        if self.invalidated:
            raise RuntimeError("实验实例已失效，需先停止后重新预检")
        runtime.require_vpn(self.identity)
        if select.select([sys.stdin], [], [], 0)[0]:
            raise RuntimeError("用户态代理监督通道已关闭")

    def check_overlay(self, tun, *, starting=False):
        try:
            self.check_owner()
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            self.invalidated = True
            vpn_diagnostic("overlay_routes", "owner_lost")
            raise
        try:
            cfg.check_vpn_overlay(self.plan, tun)
            env.confirm_routes(tun)
        except cfg.VpnScopeError as exc:
            self.invalidated = True
            vpn_diagnostic("overlay_routes", exc.cause)
            raise
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            # A newly created TUN publishes routes and DNS asynchronously. Once
            # admitted, any loss of those checks is final for this session.
            if not starting:
                self.invalidated = True
            raise

    def check_egress(self, exe, *, stage="before_tun", obs=None, tun=None, compare=False):
        labels = {"before_tun": "建立项目 TUN 前", "overlay_egress": "项目 TUN 接管后",
                  "verify_egress": "恢复正常模式后"}
        label = labels[stage]
        # Only the initial, as-yet unadmitted overlay may retry a fresh socket.
        # Both equality checks must still succeed before launching Claude.
        attempts = 3 if stage == "overlay_egress" else 1
        deadline = time.monotonic() + 4
        for attempt in range(1, attempts + 1):
            if tun is not None:
                self.check_overlay(tun)
            try:
                ordinary = ordinary_ipv4(obs)
            except OrdinaryProbeError as exc:
                vpn_diagnostic(stage, exc.cause, attempt)
                transient = exc.cause in ("ordinary_reset", "ordinary_error") and exc.errno in (
                    errno.ECONNRESET, errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ETIMEDOUT, errno.EPIPE)
                if attempt == attempts or not transient or time.monotonic() >= deadline:
                    raise RuntimeError(f"{label}：普通 IPv4 HTTPS 对照失败（第 {attempt} 次）：{exc}") from None
                time.sleep(0.25 * attempt)
                continue
            if ordinary != self.egress:
                vpn_diagnostic(stage, "exit_mismatch", attempt)
                raise RuntimeError(f"{label}：普通应用 IPv4 出口偏离本次 VPN 基线")
            break
        if compare:
            worker_bridge_comparison(self, exe)
            return
        try:
            through_proxy = env.probe_node(self.node, exe)
        except (ValueError, RuntimeError, OSError, subprocess.SubprocessError):
            vpn_diagnostic(stage, "bridge_error", attempt)
            raise RuntimeError(f"{label}：普通出口核验通过，绑定原 VPN 的代理 HTTPS 核验失败") from None
        if through_proxy != self.egress:
            vpn_diagnostic(stage, "exit_mismatch", attempt)
            raise RuntimeError(f"{label}：代理的 IPv4 出口偏离本次 VPN 基线")
        if attempt > 1:
            vpn_diagnostic(stage, "egress_confirmed", attempt)

    def check_restored(self):
        runtime.require_vpn(self.identity)
        restored = cfg.vpn_plan(self.identity.name)
        def outer_endpoints(plan):
            return sorted((p.pid, p.path, p.protocol, p.local_address, p.remote_address, p.remote_port)
                          for p in plan.outer_peers)
        if ((restored.interface, restored.physical, restored.ipv4_routes, restored.tun_addresses)
                != (self.plan.interface, self.plan.physical, self.plan.ipv4_routes, self.plan.tun_addresses)
                or outer_endpoints(restored) != outer_endpoints(self.plan)
                or ordinary_ipv4() != self.egress):
            raise RuntimeError("原 VPN 的路由、传输或公网 IPv4 出口与启动前不同")


def read_vpn_session(stream):
    raw = stream.readline(4097)
    if len(raw) > 4096 or not raw.endswith(b"\n"):
        raise ValueError("实验会话交接无效")
    data = json.loads(raw)
    if not isinstance(data, dict) or set(data) != {"identity", "plan", "node", "egress"}:
        raise ValueError("实验会话参数无效")
    identity = runtime.current_vpn()
    if asdict(identity) != data["identity"]:
        raise RuntimeError("预检后原 VPN 身份发生变化")
    plan = cfg.vpn_plan(identity.name)
    if data["plan"] != plan_digest(plan):
        raise RuntimeError("预检后原 VPN 的传输或路由已变化")
    node = data["node"]
    if (not isinstance(node, dict) or set(node) != {"type", "tag", "server", "server_port", "username", "password"}
            or node.get("type") != "http" or node.get("server") != "127.0.0.1"
            or node.get("username") != "vpn" or node.get("tag") != cfg.NODE
            or not isinstance(node.get("password"), str) or not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", node["password"])):
        raise ValueError("会话只能接受本机临时认证 HTTP 代理")
    node = cfg.safe_candidate(node)
    ip = env.public_address(data["egress"])
    if ip.version != 4:
        raise ValueError("实验会话需要 IPv4 出口")
    return VPNSession(identity, plan, node, str(ip))


@contextlib.contextmanager
def check_failed_setup(vpn, baseline, tun):
    try:
        yield
    except BaseException as exc:
        if vpn is not None:
            for _ in range(20):
                try:
                    if tun not in dict(socket.if_nameindex()).values() and network_baseline() == baseline:
                        break
                except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
                    pass
                time.sleep(0.25)
            else:
                vpn_diagnostic("cleanup", "restore_unconfirmed")
                raise RuntimeError(f"本次未完成（{exc}），清理后未能确认 TUN、路由及 DNS 均恢复至基线") from exc
            try:
                vpn.check_restored()
            except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as restoration:
                vpn_diagnostic("cleanup", "restore_unconfirmed")
                raise RuntimeError(f"本次未完成（{exc}），项目 TUN 已退出，原 VPN 恢复未确认") from restoration
            vpn_diagnostic("cleanup", "restored")
            with contextlib.suppress(OSError):
                print("启动已撤销。已核对本次 TUN 已退出，路由、DNS 及原 VPN 出口与启动前一致。", flush=True)
        raise


def start(nodes, vpn=None, *, session_control=None, auto_acceptance=False):
    if auto_acceptance and session_control is None:
        raise ValueError("一键验收须由本次已授权的工作台发起")
    if vpn is None and cfg.select_node(nodes)["server"].rstrip(".").lower().endswith(".invalid"):
        raise ValueError("请先在 nodes.json 中填写自己的真实节点")
    if not (Path(cfg.APP) / "Contents/MacOS/Claude").is_file():
        raise RuntimeError("请先将 Claude Desktop 安装到 /Applications/Claude.app")
    if mac_claude_running():
        raise RuntimeError("请先完全退出 Claude，再启动隔离")
    import pwd
    gui_uid = Path("/dev/console").stat().st_uid
    if gui_uid == 0 or str(gui_uid) != os.environ.get("SUDO_UID"):
        raise RuntimeError("请从当前登录桌面的普通用户双击启动入口，并在提示时认证")
    gui_user = pwd.getpwuid(gui_uid).pw_name
    exe = runtime.find_sing_box()
    stop_peer = None
    verified = False
    with server_socket() as server:
        baseline = network_baseline()
        used = {name for _, name in socket.if_nameindex()}
        tun = next(f"utun{i}" for i in range(256) if f"utun{i}" not in used)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        api = Controller(port, secrets.token_hex(32))
        resolvers = env.default_resolvers(env.resolver_view())
        if vpn is None:
            config = cfg.build(nodes, cfg.NORMAL, "Darwin", port, api.secret, tun, resolvers)
        else:
            vpn.check_owner()
            vpn.check_egress(exe, compare=True)
            vpn.check_owner()
            config = cfg.build_vpn(vpn.node, cfg.NORMAL, port, api.secret, tun, resolvers, vpn.plan)
        syntax_check(exe, config, STATE)
        with check_failed_setup(vpn, baseline, tun), tempfile.TemporaryDirectory(dir=STATE) as work, \
                contextlib.ExitStack() as observation:
            path = Path(work) / "sing-box-runtime.json"
            path.write_text(json.dumps(config), encoding="utf-8")
            obs = Observations(config)
            dns_log = observation.enter_context(env.NativeDNSLog()) if auto_acceptance and vpn is not None else None
            observed_index = None
            if dns_log is not None and tun in dict(socket.if_nameindex()).values():
                raise RuntimeError("预留的项目 TUN 名称已被占用")
            with subprocess.Popen([exe, "run", "-c", str(path)], cwd=work, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, text=True,
                                  errors="replace", start_new_session=True) as child:
                thread = threading.Thread(target=obs.read, args=(child.stdout,), daemon=True)
                thread.start()
                try:
                    until = time.monotonic() + 12
                    while True:
                        if child.poll() is not None or time.monotonic() >= until:
                            raise RuntimeError("启动未就绪，请检查权限、节点和 Clash API 构建标签")
                        if dns_log is not None and observed_index is None:
                            observed_index = next((i for i, name in socket.if_nameindex() if name == tun), None)
                            if observed_index is not None:
                                dns_log.mark_active()
                        if obs.api_ready.wait(0.1) and (dns_log is None or observed_index is not None):
                            break
                        if dns_log is not None and observed_index is None and obs.api_ready.is_set():
                            time.sleep(0.05)
                    api.require_mode(cfg.NORMAL)
                    path.unlink()  # The live controller switches in-memory rules.
                    index = socket.if_nametoindex(tun)
                    if observed_index is not None and observed_index != index:
                        raise RuntimeError("启动期间项目 TUN 身份已变化")
                    # Native DNS is published asynchronously on some macOS builds.
                    for attempt in range(10):
                        try:
                            if vpn is None:
                                env.confirm_routes(tun)
                            else:
                                vpn.check_overlay(tun, starting=True)
                            break
                        except (OSError, RuntimeError, subprocess.SubprocessError):
                            if (vpn is not None and vpn.invalidated) or attempt == 9:
                                if vpn is not None and not vpn.invalidated:
                                    vpn_diagnostic("overlay_routes", "route_not_ready")
                                raise
                            time.sleep(0.25)
                    if vpn is not None:
                        vpn.check_egress(exe, stage="overlay_egress", obs=obs, tun=tun)
                        vpn.check_overlay(tun)
                    if auto_acceptance:
                        print(f"READY — {tun} 在线，normal，准备自动验收。", flush=True)
                        try:
                            verified = automatic_verify(api, obs, tun, index, vpn, dns_log=dns_log)
                        finally:
                            with contextlib.suppress(OSError, RuntimeError, subprocess.SubprocessError):
                                observation.close()
                            step_event("stop", "started")
                            with contextlib.suppress(OSError):
                                print("正在核对进程状态并恢复本轮网络。", flush=True)
                            stop_peer = serve(server, child, api, obs, tun, index, vpn, session_control,
                                              restore_when_idle=True)
                    else:
                        try:
                            launched = launch_mac_claude(gui_uid, gui_user)
                        except (OSError, subprocess.SubprocessError):
                            launched = False
                        if launched:
                            with contextlib.suppress(OSError):
                                print(f"READY — {tun} 在线，normal，已检测到 Claude。请保留此窗口。", flush=True)
                        else:
                            with contextlib.suppress(OSError):
                                print(f"{tun} 隔离已就绪；自动启动未确认，可手动打开 Claude。请保留此窗口。", flush=True)
                        stop_peer = serve(server, child, api, obs, tun, index, vpn, session_control)
                finally:
                    if child.poll() is None:
                        child.terminate()
                        try:
                            child.wait(8)
                        except subprocess.TimeoutExpired:
                            child.kill()
                            child.wait()
                    thread.join(2)
        if stop_peer is not None:
            with stop_peer:
                finish_stop(stop_peer, tun, baseline, vpn)
        elif auto_acceptance:
            finish_stop(None, tun, baseline, vpn)
        if auto_acceptance and not verified:
            raise RuntimeError("本轮已停止并核对恢复，十秒验收未通过。请查看本轮报告。")


def finish_stop(stop_peer, tun, baseline, vpn):
    def report(message):
        if stop_peer is None:
            print(message, flush=True)
        else:
            send_line(stop_peer, message)
    for _ in range(20):
        try:
            restored = tun not in dict(socket.if_nameindex()).values() and network_baseline() == baseline
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
            restored = False
        if restored:
            if vpn is not None:
                try:
                    vpn.check_restored()
                except (RuntimeError, OSError, ValueError, subprocess.SubprocessError):
                    step_event("stop", "fail", cause="restore_unconfirmed")
                    report("FAIL — 本项目 TUN 已退出，原 VPN 的传输、路由或出口未恢复至预检状态")
                    raise RuntimeError("本项目已停止，原 VPN 恢复核对未通过") from None
            step_event("stop", "pass")
            report("PASS — 本实例已退出，TUN 已移除，默认路由和 DNS 已恢复至启动前快照")
            return
        time.sleep(0.25)
    step_event("stop", "fail", cause="restore_unconfirmed")
    report("FAIL — 已停止本实例，但未能确认默认路由、DNS 或 TUN 已恢复")
    raise RuntimeError("停止后网络快照有差异")


def client(command):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(50)
        sock.connect(str(CONTROL))
        return control_result(sock, command, lambda s: print(s, flush=True))


def control_result(sock, command, inform):
    if command not in ("verify", "stop"):
        raise ValueError("本会话只接受验收或停止")
    sock.sendall(command.encode("ascii") + b"\n")
    with sock.makefile("r", encoding="utf-8") as output:
        for line in output:
            inform(line.rstrip())
            if line.startswith("PASS"):
                return 0
            if line.startswith("FAIL"):
                return 1
    raise RuntimeError("服务未返回验收结论")


def session_command(channel, command, inform):
    if command not in ("verify", "stop"):
        raise ValueError("本会话只接受验收或停止")
    reader, worker = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    with reader:
        with worker:
            if socket.send_fds(channel, [b"1"], [worker.fileno()]) != 1:
                raise RuntimeError("无法连接本次隔离会话")
        reader.settimeout(50)
        return control_result(reader, command, inform)


def pick_node_file():
    """Use the platform file chooser, so the user never has to type a path."""
    if sys.platform == "darwin":
        answer = subprocess.run(["/usr/bin/osascript", "-e",
            'POSIX path of (choose file with prompt "选择已有的节点配置文件")'],
            capture_output=True, text=True)
        return Path(answer.stdout.rstrip("\n")) if answer.returncode == 0 else None
    if sys.platform == "win32":
        path = win_query("""
Add-Type -AssemblyName System.Windows.Forms
$d=New-Object System.Windows.Forms.OpenFileDialog
$d.Title='Select a connection file'
if ($d.ShowDialog() -eq 'OK') {$d.FileName}
""", timeout=300)
        return Path(path) if path else None
    raise ValueError("文件选择器支持 macOS 和 Windows")


def clipboard_node():
    if sys.platform == "darwin":
        result = subprocess.run(["/usr/bin/pbpaste"], capture_output=True, timeout=4)
        if result.returncode or len(result.stdout) > 65536:
            raise ValueError("剪贴板中没有可用的单节点链接")
        text = result.stdout.decode("utf-8")
    elif sys.platform == "win32":
        text = win_query("Get-Clipboard -Raw", timeout=5)
    else:
        raise ValueError("当前平台不支持剪贴板导入")
    return cfg.parse_node_link(text.strip())


def loopback_available(node):
    host = node["server"]
    if host.lower().rstrip(".") == "localhost":
        addresses = ("127.0.0.1", "::1")
    else:
        try:
            if not ipaddress.ip_address(host).is_loopback:
                return None
        except ValueError:
            return None
        addresses = (host,)
    for address in addresses:
        try:
            with socket.create_connection((address, node["server_port"]), timeout=0.5):
                return True
        except OSError:
            continue
    return False


def available_nodes(items):
    choices = []
    seen = set()
    for label, raw in items:
        try:
            node = cfg.safe_candidate(raw)
        except (ValueError, TypeError):
            continue
        key = json.dumps(node, sort_keys=True)
        if key in seen:
            continue
        seen.add(key)
        if loopback_available(node) is False:
            print(f"{label}：本地代理端口未接受连接。请打开提供该代理的客户端后重试。")
            continue
        choices.append((label, node))
    return choices


def existing_node(path):
    if path.is_symlink():
        raise ValueError("节点文件是符号链接，请检查项目目录。")
    try:
        original = path.read_bytes()
    except FileNotFoundError:
        return None, None
    try:
        data = json.loads(original)
        raw = cfg.select_node(data)
    except (AttributeError, TypeError, KeyError, ValueError) as exc:
        raise ValueError("已有节点配置不能解析，已保留原文件。") from exc
    if raw["server"].rstrip(".").lower().endswith(".invalid"):
        return original, None
    return original, cfg.safe_candidate(raw)


def local_connection_preview():
    """Read local candidates for the dashboard. Only retain counts and topology labels."""
    system = platform.system()
    if system == "Darwin":
        summary = runtime.mac_connection_overview()
    elif system == "Windows":
        summary = runtime.win_connection_overview()
    else:
        return None
    try:
        items, notes = runtime.discover_nodes()
        try:
            _, saved = existing_node(ROOT / "nodes.json")
        except (OSError, ValueError):
            saved = None
            notes = [*notes, "已有节点文件无法完整读取"]
        choices = available_nodes(([("已保存的连接", saved)] if saved else []) + items)
        partial = any("未能读取" in n or "读取不完整" in n or "无法" in n or "未知" in n for n in notes)
        return {**summary, "proxy_candidates": len(choices), "proxy_scan": "partial" if partial else "ok"}
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        return {**summary, "proxy_candidates": None, "proxy_scan": "unknown"}


def setup_nodes(ready=False, inspect=False, offer_vpn=False, *, graphical=False):
    path = ROOT / "nodes.json"
    original, saved = existing_node(path)
    exe = None if inspect else runtime.find_sing_box()
    offered = []
    failed = None
    if ready and saved and loopback_available(saved) is not False:
        try:
            env.probe_node(saved, exe)
        except (ValueError, RuntimeError, OSError, subprocess.SubprocessError):
            failed = saved
            print("上次使用的连接未通过 HTTPS 测试。将重新查找，保留已有设置。")
        else:
            if path.read_bytes() != original:
                raise RuntimeError("测试期间节点配置发生变化，请重试")
            print("已测通上次保存的连接。")
            return 0

    while True:
        if not offered:
            discovered, notes = runtime.discover_nodes()
            for note in notes:
                print(note)
            items = ([("已保存的连接", saved)] if saved else []) + discovered
            choices = [item for item in available_nodes(items) if item[1] != failed]
        else:
            choices = available_nodes(offered)
            offered = []
        for i, (label, node) in enumerate(choices, 1):
            print(f"{i}. {label}（{node['type']}）")
        if inspect and platform.system() == "Darwin":
            print(runtime.mac_connection_overview()["message"])
        if platform.system() == "Windows" and (inspect or not choices):
            print(runtime.win_connection_overview()["message"])
        if not choices and platform.system() == "Windows":
            vpn_error = None
            if ready and offer_vpn:
                vpn = None
                try:
                    vpn = runtime.win_vpn_discover()
                except runtime.OuterRouteConfirmationRequired as pending:
                    print("已识别活动 Windows 全隧道 VPN，物理默认网关存在以下公网 /32 例外路由：")
                    if getattr(pending, "binding", None):
                        print(f"  活动 VPN：{pending.binding[0]}（源地址 {pending.binding[3]}）")
                        for ip, gw_idx, hop in pending.binding[5]:
                            print(f"  {ip}/32 -> 物理接口 {gw_idx} 网关 {hop}")
                    else:
                        print("  " + "、".join(pending.candidates))
                    print("第三方 VPN（如 OpenVPN / WireGuard）通常会为连接 VPN 服务器保留此类 /32 路由，但系统无法独立证实其用途。")
                    answer = input("请核对以上地址是否为你的 VPN 服务器 IP（输入 Y 确认复用并继续，Q 取消）：").strip().lower()
                    if answer in ("y", "yes"):
                        vpn = runtime.win_vpn_discover(confirmed_outer=pending.candidates)
                        binding = getattr(pending, "binding", None)
                        baseline_hops = {(r_i, r_net, r_hop) for r_i, r_net, r_hop, _ in vpn.baseline_routes}
                        if binding and ((vpn.name, vpn.guid, vpn.index, vpn.address, vpn.physical_indices) != binding[:5]
                                        or not set(pending.candidates) <= set(vpn.outer_addresses)
                                        or not all((gw_idx, f"{ip}/32", hop) in baseline_hops
                                                   for ip, gw_idx, hop in binding[5])):
                            raise RuntimeError("确认期间 Windows VPN 连接或物理路由已变化，已中止复用")
                    else:
                        print("已取消复用当前 VPN，未启动桌面隔离。")
                        return 1
                except RuntimeError as exc:
                    vpn = None
                    vpn_error = str(exc)
                if vpn is not None:
                    print("已发现活动 Windows 全隧道 VPN。将核对绑定出口并隔离 Claude（无需填写节点）。")
                    if graphical or not input("按回车复用当前 VPN 启动隔离，输入 Q 退出：").strip():
                        return vpn
                    return 1
            if vpn_error:
                message = (f"Windows 隔离未启动：{vpn_error}。只用 VPN 也可预览和优化本机 Claude 配置；"
                           ".ovpn 文件无需导入。若另有可用代理，可在「配置与隔离」点「自动读取或导入节点」。")
            else:
                message = ("Windows 隔离未启动：未发现可验证的代理节点。只用 VPN 也可以预览和优化本机 Claude 配置；"
                           ".ovpn 文件无需导入。若另有可用代理，可在「配置与隔离」点「自动读取或导入节点」。")
            if ready and not inspect:
                print("FAIL — " + message, flush=True)
                return 1
            print(message)
        if inspect:
            print(f"本轮可供验证的候选：{len(choices)}。只读检查结束。")
            return 0
        if ready and not choices:
            if offer_vpn:
                try:
                    identity = runtime.current_vpn()
                except RuntimeError as exc:
                    print(exc)
                else:
                    print(f"已发现现有 IPv4 隧道 {identity.name}。可测试复用 VPN（macOS 实验模式）。")
                    print("覆盖进入项目 TUN 的公网 IPv4/TCP。原 VPN 外层、局域网等系统路由例外另行保留。")
                    print("原 VPN 真正掉线时，其他经过项目 TUN 的应用和 DNS 也可能暂停。退出 Claude 后双击 3 可撤销本次隔离。")
                    if graphical or not input("按回车选择本次复用，或输入 Q 退出：").strip():
                        return identity
            print("本机当前没有可验证的兼容代理，隔离未启动。已有本地代理可用后，重新双击即可。")
            return 1
        if graphical and len(choices) > 1:
            raise RuntimeError("发现多个候选连接。请先在「自动读取或导入节点」选择本次使用的连接，再启动隔离。")
        if choices:
            prompt = "回车测试第一个连接，也可输入编号"
        else:
            print("尚未找到兼容连接。若已有提供本地代理的客户端，打开其代理功能后可重新检测。")
            prompt = "回车重新检测"
        automatic = ready and len(choices) == 1
        action = "" if automatic else input(prompt + "；F 选择文件，L 使用剪贴板节点链接，Q 退出：").strip().lower()
        if action == "q":
            return 1
        if action == "f":
            source = pick_node_file()
            if source is not None:
                try:
                    nodes = cfg.import_node_file(source)
                    offered = [(f"所选文件 · 连接 {n}", x) for n, x in enumerate(nodes, 1)]
                    if not offered:
                        print("所选文件中没有支持的代理连接。")
                except (OSError, ValueError):
                    print("此文件是 VPN 配置，无法作为独立代理使用。" if source.suffix.lower() == ".ovpn"
                          else "此文件不含可安全导入的节点，原配置已保留。")
            continue
        if action == "l":
            try:
                offered = [("剪贴板链接", clipboard_node())]
            except (ValueError, OSError, subprocess.SubprocessError, RuntimeError):
                print("未识别单节点链接；也可选择已有的本地配置文件。")
            continue
        if not action and not choices:
            continue
        if action and not (action.isascii() and action.isdecimal() and len(action) <= 4):
            print("请选择列表中的编号或菜单项。")
            continue
        index = int(action or "1") - 1
        if not 0 <= index < len(choices):
            print("编号不在列表中。")
            continue
        label, selected = choices[index]
        print(f"正在通过「{label}」进行 HTTPS 实测……", flush=True)
        try:
            ip = env.probe_node(selected, exe)
            candidate = {"active": selected["tag"], "outbounds": [selected]}
            for mode in (cfg.NORMAL, cfg.TEST):
                syntax_check(exe, cfg.build(candidate, mode, platform.system(), 9090, secrets.token_hex(32)), None)
        except (ValueError, RuntimeError, OSError, subprocess.SubprocessError):
            failure = "连接或配置测试失败。请检查客户端是否开启、节点是否有效；原配置已保留。"
            print(("FAIL — " if automatic else "") + failure)
            if automatic:
                return 1
            continue
        print(f"代理 HTTPS 已测通，本次出口 {ip}。严格隔离请在启动后单独验收。")
        if selected == saved:
            if path.read_bytes() != original:
                raise RuntimeError("测试期间节点配置发生变化，请重试")
            return 0
        if not graphical and input("回车保存并使用这个连接，输入 Q 取消：").strip():
            return 1
        cfg.save_candidate(path, selected, original)
        if existing_node(path)[1] != selected:
            raise RuntimeError("已写入，但节点读回不符；请勿启动")
        print("已保存并重新读取节点。下次启动将自动复测。")
        return 0


def vpn_preflight(identity, node, *, save=False):
    plan = cfg.vpn_plan(identity.name)
    exe = runtime.find_sing_box()
    ip = env.probe_node(node, exe)
    if ordinary_ipv4() != ip:
        raise RuntimeError("临时代理与当前普通应用的公网 IPv4 出口不一致")
    resolvers = env.default_resolvers(env.resolver_view())
    used = {name for _, name in socket.if_nameindex()}
    available = next((f"utun{i}" for i in range(256) if f"utun{i}" not in used), None)
    if not available:
        raise RuntimeError("未找到可用的项目接口名")
    for mode in (cfg.NORMAL, cfg.TEST):
        config = cfg.build_vpn(node, mode, 9090, secrets.token_hex(32), available, resolvers, plan)
        syntax_check(exe, config, None)
    runtime.require_vpn(identity)
    cfg.check_vpn_transport(plan)
    if save:
        result = {"kind": "macos_existing_vpn_preflight", "version": VERSION, "at_utc": DesktopReceipt.now(),
                  "interface": identity.name, "ipv4_https_and_ordinary_egress_match": True,
                  "original_vpn_scoped_routes_verified": True, "outer_transport_verified": True,
                  "syntax_checked": [cfg.NORMAL, cfg.TEST],
                  "scope": "普通用户预检完成时的记录。桌面断线验收与停止恢复另外记录。"}
        path = env.write_report(result, ROOT / "logs")
        if json.loads(path.read_bytes()) != result:
            raise RuntimeError("预检记录读回不一致")
        print("本地预检记录", path)
    print(f"预检通过（{VERSION}）：原隧道 {identity.name} 的绑定选路、代理 HTTPS、普通 IPv4 出口、外层传输及两种配置均已核对。")
    return {"identity": asdict(identity), "plan": plan_digest(plan), "node": node, "egress": ip}


def vpn_check(save=False):
    if platform.system() == "Windows":
        observation = local_connection_preview()
        print(observation["message"])
        count = observation["proxy_candidates"]
        print("可进一步验证的代理候选：" + (str(count) if count is not None else "未知"))
        if save:
            result = {"kind": "windows_local_connection", "version": VERSION,
                      "at_utc": DesktopReceipt.now(), "observation": observation}
            path = env.write_report(result, ROOT / "logs")
            if json.loads(path.read_bytes()) != result:
                raise RuntimeError("本机连接记录读回不一致")
            print("本地连接记录", path)
        return int(observation["state"] == "query_error")
    if platform.system() != "Darwin" or os.geteuid() == 0:
        raise RuntimeError("请以 macOS 普通桌面用户运行 VPN 预检")
    identity = runtime.current_vpn()
    with runtime.vpn_bridge(identity) as node:
        vpn_preflight(identity, node, save=save)
    print("预检结束，临时代理已关闭。项目 TUN 未启动。")
    return 0


_ARM_SECONDS = 15
_COMPARISON_SECONDS = 50
_ARM_ROLES = runtime.BRIDGE_PROBE_ROLES
_ARM_LABELS = dict(zip(_ARM_ROLES, ("普通用户前测", "管理员探针", "普通用户后测")))


def probe_arm(role, node, egress, exe, deadline):
    started = time.monotonic()
    trace = []
    phase, code = "egress", "ok"
    try:
        observed = env.probe_node(node, exe, trace=trace, deadline=deadline)
        if observed != egress:
            code = "exit_mismatch"
        elif time.monotonic() >= deadline:
            code = "deadline"
    except env.ProbeError as exc:
        phase, code = exc.phase, exc.code
    except (RuntimeError, ValueError, OSError, subprocess.SubprocessError):
        phase, code = "protocol", "unconfirmed"
    return {"role": role, "status": "pass" if code == "ok" else "fail",
            "phase": phase, "code": code, "elapsed_ms": int((time.monotonic() - started) * 1000),
            "trace": trace}


def valid_arm(arm):
    if (not isinstance(arm, dict) or set(arm) != {"role", "status", "phase", "code", "elapsed_ms", "trace"}
            or arm["role"] not in _ARM_ROLES or not DesktopReceipt.counter(arm["elapsed_ms"])
            or not env.valid_probe_trace(arm["trace"])):
        return False
    phase, code = arm["phase"], arm["code"]
    full_trace = ([row["phase"] for row in arm["trace"]] == list(env.PROBE_PHASES)
                  and all(row["status"] == "ok" for row in arm["trace"]))
    if arm["status"] == "pass":
        return phase == "egress" and code == "ok" and full_trace
    if arm["status"] != "fail":
        return False
    if phase == "egress":
        return code in ("deadline", "exit_mismatch") and full_trace
    if phase == "protocol":
        return code in ("unconfirmed", "deadline")
    if phase == "bridge":
        return code == "vpn_lost"
    last = arm["trace"][-1] if arm["trace"] else {}
    return last.get("status") == "failed" and (phase, code) == (last.get("phase"), last.get("code"))


class BridgeComparison:
    """Own the same-bridge transcript in the desktop process, across one authorization."""
    def __init__(self, identity, payload, diagnostics):
        self.identity = identity
        self.payload = payload
        self.diagnostics = diagnostics
        self.deadline = None
        self.arms = []
        self.admitted = False

    def summary(self):
        first = next((row["role"] for row in self.arms if row["status"] == "fail"), None)
        return {"status": "fail" if first else "pass" if self.admitted else "incomplete",
                "first_failure": first, "arms": self.arms.copy()}

    def record(self, role, arm):
        if role != _ARM_ROLES[len(self.arms)]:
            raise ValueError("探针次序无效")
        rows = self.diagnostics.snapshot(role)
        if not valid_arm(arm) or arm["role"] != role or not runtime.valid_bridge_trace(rows):
            arm = {"role": role, "phase": "protocol", "status": "fail", "code": "unconfirmed",
                   "elapsed_ms": 0, "trace": []}
            rows = []
        elif arm["status"] == "pass" and not runtime.bridge_trace_passed(rows):
            arm = {**arm, "phase": "bridge", "code": "unconfirmed", "status": "fail"}
        if rows and rows[-1]["result"] not in ("ok", "pending") and arm["status"] == "fail":
            # The inner HTTP proxy can acknowledge CONNECT before its upstream connects.
            # Preserve both observations when TLS is waiting for the outer bridge.
            arm = {**arm, "phase": rows[-1]["stage"], "code": rows[-1]["result"]}
        result = {**arm, "bridge": rows}
        self.arms.append(result)
        label = _ARM_LABELS[role]
        if result["status"] == "pass":
            print(f"{label}通过，原 VPN 桥接与 HTTPS 出口均已核对。", flush=True)
        else:
            print(f"{label}未通过（{result['phase']} / {result['code']}），启动已拦截。", flush=True)
        return result

    def user_arm(self, role):
        limit = min(time.monotonic() + _ARM_SECONDS, self.deadline)
        arm = {"role": role, "phase": "bridge", "code": "vpn_lost", "status": "fail",
               "elapsed_ms": 0, "trace": []}
        try:
            runtime.require_vpn(self.identity)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            return self.record(role, arm)
        if time.monotonic() >= limit:
            return self.record(role, {**arm, "phase": "protocol", "code": "deadline"})
        try:
            node = runtime.vpn_probe_node(self.payload["node"], role, limit)
            arm = probe_arm(role, node, self.payload["egress"], runtime.find_sing_box(), limit)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            arm.update(phase="protocol", code="unconfirmed")
        if arm["status"] == "pass":
            try:
                runtime.require_vpn(self.identity)
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
                arm.update(status="fail", phase="bridge", code="vpn_lost")
        return self.record(role, arm)

    def reply(self, message):
        halt = {"next": "halt"}
        if message == "begin" and self.deadline is None:
            self.deadline = time.monotonic() + _COMPARISON_SECONDS
            print("正在用同一代理检查普通用户出口，项目 TUN 尚未启动。", flush=True)
            if self.user_arm("user_before")["status"] != "pass":
                return halt
            end = min(self.deadline, time.monotonic() + _ARM_SECONDS)
            scoped = runtime.vpn_probe_node(self.payload["node"], "admin", end)
            print("正在核对管理员进程经同一代理取得的出口。", flush=True)
            return {"next": "admin", "password": scoped["password"],
                    "ms": max(0, int((end - time.monotonic()) * 1000))}
        if not (message.startswith("result ") and len(message) < 4096 and len(self.arms) == 1
                and self.arms[0]["status"] == "pass"):
            raise ValueError("探针对照消息无效")
        arm = self.record("admin", json.loads(message[7:]))
        if arm["status"] != "pass":
            transient = (arm["code"] in ("deadline", "timeout", "reset") and
                         all(row["result"] in ("ok", "pending", "timeout", "reset") for row in arm["bridge"]))
            if not transient:
                return halt
        if time.monotonic() >= self.deadline:
            return halt
        print("正在复测同一代理的普通用户出口。", flush=True)
        self.user_arm("user_after")
        if all(row["status"] == "pass" for row in self.arms) and time.monotonic() < self.deadline:
            self.admitted = True
            return {"next": "admit"}
        return halt


def comparison_exchange(message, deadline):
    """A private pipe reply is mandatory before a worker may create a TUN."""
    print("CC-COMPARE " + message, flush=True)
    return private_pipe_reply(deadline)


def private_pipe_reply(deadline):
    data = bytearray()
    fd = sys.stdin.fileno()
    while len(data) <= 512:
        left = deadline - time.monotonic()
        if left <= 0 or not select.select([fd], [], [], left)[0]:
            break
        chunk = os.read(fd, 513 - len(data))
        if not chunk:
            break
        data.extend(chunk)
        if data.endswith(b"\n"):
            obj = json.loads(data)
            if isinstance(obj, dict):
                return obj
            break
    raise RuntimeError("未在期限内取得本次桌面回执")


def answer_comparison(comparison, line, writer):
    try:
        reply = comparison.reply(line[len("CC-COMPARE "):].rstrip()) if comparison else {"next": "halt"}
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError, RecursionError):
        reply = {"next": "halt"}
    writer.write(json.dumps(reply) + "\n")
    writer.flush()


def worker_bridge_comparison(session, exe):
    limit = time.monotonic() + _COMPARISON_SECONDS
    try:
        first = comparison_exchange("begin", limit)
        if (set(first) != {"next", "password", "ms"} or first["next"] != "admin"
                or type(first["ms"]) is not int or not 0 < first["ms"] <= _ARM_SECONDS * 1000
                or not isinstance(first["password"], str)
                or not re.fullmatch(r"admin\.[0-9]{1,20}\.[0-9a-f]{64}", first["password"])):
            raise ValueError("普通用户前测或交接失败")
        session.check_owner()
        node = {**session.node, "password": first["password"]}
        arm = probe_arm("admin", node, session.egress, exe, min(limit, time.monotonic() + first["ms"] / 1000))
        ack = comparison_exchange("result " + json.dumps(arm), limit)
        if arm["status"] == "pass" and ack == {"next": "admit"} and time.monotonic() < limit:
            return
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError):
        pass
    vpn_diagnostic("before_tun", "bridge_error")
    raise RuntimeError("同桥对照未通过，项目 TUN 未启动。请查看本次启动报告。")


def run_guided_worker(child, ready):
    while child.poll() is None and not ready.wait(0.2):
        pass
    if not ready.is_set() or child.poll() is not None:
        return child.wait() or 1
    result = 1
    try:
        input("请先在 Claude 加载在线内容，再回到这里按回车开始 10 秒验收。")
        if child.poll() is not None:
            return child.returncode or 1
        result = subprocess.run(["/usr/bin/sudo", "--", sys.executable, "-I", "-B", __file__, "verify"]).returncode
        if not result:
            print("请再次加载在线内容，确认正常模式已经恢复。")
        while child.poll() is None:
            input("用 ⌘Q 完全退出 Claude 后，按回车停止本次隔离。")
            if child.poll() is not None:
                return child.returncode or result
            status = subprocess.run(["/usr/bin/sudo", "--", sys.executable, "-I", "-B", __file__, "stop"]).returncode
            if not status:
                return child.wait() or result
            result = 1
    except (EOFError, KeyboardInterrupt):
        print("交互已结束。请完全退出 Claude，再双击 3 停止隔离。", flush=True)
    return child.wait() or result


class DesktopReceipt:
    """Keep only bounded, allowlisted worker events in the desktop user's report."""
    stages = ("before_tun", "overlay_egress", "overlay_routes", "reject_window", "verify_egress", "cleanup")
    causes = ("ordinary_reset", "scoped_unreachable", "scope_mismatch", "unknown_owner",
              "policy_reject", "outbound_error", "bridge_error", "exit_mismatch", "ordinary_error",
              "route_not_ready", "owner_lost", "tls_error", "egress_confirmed", "restored", "restore_unconfirmed")
    capture_causes = ("claude_leak", "clear_dns", "capture_incomplete", "control_missing")
    capture_counts = ("samples", "blank_lines", "unknown", "leaks", "clear_dns", "owner_missing", "path_unresolved",
                      "format_unknown", "control_mismatch")

    def __enter__(self):
        self.started = self.now()
        self.automatic = False
        self.path = None
        self.write_lock = threading.RLock()
        self.finalized = False
        self.window_closed = False
        self.waiting_for_exit = False
        self.app_launch = None
        self.test_app_status = None
        self.ready_at = None
        self.worker = None
        self.launcher_code = None
        self.events = []
        self.comparison = None
        self.checks = {"verify": [], "stop": []}
        return self

    @staticmethod
    def now():
        return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds")

    @staticmethod
    def counter(value):
        return type(value) is int and 0 <= value <= 2**31 - 1

    @classmethod
    def valid_step(cls, event):
        if not isinstance(event, dict) or event.get("step") not in ("verify", "stop"):
            return False
        fields = set(event) - {"step", "status"}
        status = event.get("status")
        if status == "window_closed":
            return event["step"] == "verify" and not fields
        if status in ("waiting_for_exit", "checking"):
            return event["step"] == "stop" and not fields
        if status in ("started", "pass"):
            return not fields
        if status == "fail":
            reasons = (("verify_unconfirmed", "dns53_unconfirmed", "native_dns_unconfirmed", "claude_sample_missing", "app_launch_unconfirmed", "app_launch_expired", "app_already_open",
                        *cls.capture_causes) if event["step"] == "verify"
                       else ("restore_unconfirmed", "stop_precondition"))
            return fields == {"cause"} and event["cause"] in reasons
        if event["step"] != "verify" or status != "sampled":
            return False
        if not cls.counter(event.get("claude_rejects")) or type(event.get("dns_seen")) is not bool:
            return False
        if "dns_path" in fields:
            path = event["dns_path"]
            if (not isinstance(path, dict)
                    or set(path) != {"native_result", "native_doh_on_tun", "udp53_result", "udp53_hijack"}
                    or path["native_result"] not in ("answer", "no_record", "cached_answer", "cached_no_record",
                                                     "no_callback", "source_error", "pending")
                    or path["udp53_result"] not in ("reply", "timeout", "route_mismatch", "invalid_reply", "source_error")
                    or type(path["native_doh_on_tun"]) is not bool or type(path["udp53_hijack"]) is not bool):
                return False
            fields.remove("dns_path")
        if "native_path_status" in fields:
            value = event["native_path_status"]
            path = event.get("dns_path")
            if (not path or value not in ("sing_box_hijack", "tun_doh", "unconfirmed", "not_checked")
                    or (value == "tun_doh") != path["native_doh_on_tun"]
                    or value == "sing_box_hijack" and (
                        not event["dns_seen"] or path["native_result"] not in ("answer", "no_record"))):
                return False
            fields.remove("native_path_status")
        if "native_doh_evidence" in fields:
            detail = event["native_doh_evidence"]
            status = event.get("native_path_status")
            if (not isinstance(detail, str) or detail not in env.NATIVE_DOH_STATES
                    or status not in ("tun_doh", "unconfirmed") or (detail == "tun_doh") != (status == "tun_doh")
                    or event["dns_seen"] or event["dns_path"]["native_result"] not in ("answer", "no_record")):
                return False
            fields.remove("native_doh_evidence")
        if "native_doh_sources" in fields:
            sources = event["native_doh_sources"]
            if (not isinstance(sources, dict) or set(sources) not in ({"archive"}, {"archive", "live"})
                    or any(not isinstance(v, str) or v not in env.NATIVE_DOH_STATES for v in sources.values())
                    or event.get("native_doh_evidence") not in sources.values()
                    or (event["native_doh_evidence"] == "tun_doh" and
                        any(v in ("path_changed", "interface_mismatch", "ambiguous") for v in sources.values()))):
                return False
            fields.remove("native_doh_sources")
        failed_capture = {"cause", "capture"} <= fields
        if failed_capture:
            if event["cause"] not in cls.capture_causes or not cls.valid_capture(event["capture"]):
                return False
            fields -= {"cause", "capture"}
        if fields == {"claude_rejects", "dns_seen"}:
            return failed_capture  # Earlier receipts stored only the failed stream.
        if fields != {"claude_rejects", "dns_seen", "streams"}:
            return False
        streams = event["streams"]
        if not isinstance(streams, list) or not 1 <= len(streams) <= 3 or not all(
                cls.valid_capture(stream) for stream in streams):
            return False
        roles = [stream["role"] for stream in streams]
        if roles not in (["physical"], ["vpn_outer", "vpn_inner"], ["vpn_outer", "vpn_inner", "other_physical"]):
            return False
        if failed_capture:
            return event["capture"]["role"] in roles
        return all(stream["capture_ok"] and stream["captured"] == stream["samples"]
                   and stream["drops"] == stream["unknown"] == stream["leaks"] == stream["clear_dns"] == 0
                   and (stream["role"] == "other_physical" or (stream["samples"] and stream["control_seen"]))
                   for stream in streams)

    @classmethod
    def valid_capture(cls, capture):
        if not isinstance(capture, dict):
            return False
        teardown = capture.get("teardown")
        fields = set(capture)
        if "teardown" in fields:
            if not env.valid_capture_teardown(teardown):
                return False
            if capture.get("capture_ok") is True and (
                    teardown["returncode"] != 0 or teardown["forced_kill"] or teardown["stats_error"]
                    or teardown["counters_missing"] or not teardown["stdout_eof"] or not teardown["stderr_eof"]
                    or not teardown["stop_requested"]):
                return False
            fields.remove("teardown")
        return (fields == {"role", *cls.capture_counts, "captured", "drops", "control_seen", "capture_ok"}
                and capture["role"] in ("physical", "vpn_outer", "vpn_inner", "other_physical")
                and all(cls.counter(capture[key]) for key in cls.capture_counts)
                and all(capture[key] is None or cls.counter(capture[key]) for key in ("captured", "drops"))
                and type(capture["control_seen"]) is bool and type(capture["capture_ok"]) is bool)

    def observe_step(self, event):
        if not self.valid_step(event):
            return
        attempts = self.checks[event["step"]]
        status = event["status"]
        if status == "started":
            attempts.append({"started_utc": self.now(), "status": "incomplete"})
            del attempts[:-8]
            if event["step"] == "verify":
                self.window_closed = False
            else:
                self.waiting_for_exit = False
        elif attempts and attempts[-1]["status"] == "incomplete":
            current = attempts[-1]
            if status == "window_closed":
                self.window_closed = True
            elif status in ("waiting_for_exit", "checking"):
                self.waiting_for_exit = status == "waiting_for_exit"
            elif status == "sampled":
                current["sample"] = {key: value for key, value in event.items() if key not in ("step", "status")}
            else:
                if event["step"] == "verify" and status == "pass":
                    if self.automatic and (not self.window_closed or self.app_launch != "owned"):
                        return
                    sample = current.get("sample", {})
                    if sample.get("cause") or not sample.get("streams") or not sample.get("claude_rejects"):
                        return  # A missing or malformed sample cannot produce a verified receipt.
                    if not sample.get("dns_seen") and sample["streams"][0]["role"] != "vpn_outer":
                        return  # Only the VPN policy pins ordinary HTTPS to the original tunnel.
                    try:
                        require_dns_proof(sample)
                    except DNSProofError:
                        return
                current.update(ended_utc=self.now(), status=status)
                if status == "fail":
                    current["cause"] = event["cause"]
                if event["step"] == "stop":
                    self.waiting_for_exit = False
        else:
            return
        if self.automatic and (self.window_closed or event["step"] == "stop" or status in ("pass", "fail")) and status != "sampled":
            self.save(final=False)

    def observe(self, line):
        with self.write_lock:
            if not self.finalized:
                self._observe_line(line)

    def _observe_line(self, line):
        if self.automatic and line.startswith("CC-APP-LAUNCH "):
            outcome = line[len("CC-APP-LAUNCH "):].strip()
            if outcome in ("owned", "app_already_open", "app_launch_expired", "app_launch_unconfirmed"):
                self.app_launch = outcome
            return
        if self.automatic and self.test_app_status is None and line.startswith("CC-APP-RESULT "):
            status = line[len("CC-APP-RESULT "):].strip()
            if status in ("closed_owned", "owned_wait", "unconfirmed"):
                self.test_app_status = status
            return
        if line.startswith("READY —") or re.match(r"utun\d+ 隔离已就绪", line):
            if self.ready_at is None:
                self.ready_at = self.now()
        if line.startswith("CC-STEP ") and len(line) <= 8192:
            try:
                self.observe_step(json.loads(line[8:]))
            except (ValueError, RecursionError):
                pass
            return
        if not line.startswith("CC-DIAG ") or len(line) > 256:
            return
        try:
            event = json.loads(line[8:])
        except (ValueError, RecursionError):
            return
        if (not isinstance(event, dict) or set(event) != {"stage", "cause", "attempt"}
                or event["stage"] not in self.stages or event["cause"] not in self.causes
                or type(event["attempt"]) is not int or not 1 <= event["attempt"] <= 3):
            return
        self.events.append({"stage": event["stage"], "cause": event["cause"], "attempt": event["attempt"]})
        del self.events[:-32]

    def __exit__(self, _exc_type, exc, _traceback):
        with self.write_lock:
            self.finalized = True
            if self.automatic and isinstance(exc, ClaudeAlreadyOpen):
                self.app_launch = "app_already_open"
            self.save(final=True, exc=exc)

    def save(self, *, final, exc=None):
        worker_code = self.worker.returncode if self.worker is not None else None
        launcher_code = self.launcher_code
        if launcher_code is None and isinstance(exc, subprocess.CalledProcessError):
            launcher_code = exc.returncode
        phase = "exited_after_ready" if self.ready_at else "exited_before_ready"
        if self.worker is None:
            phase = "worker_not_started"
        events = self.events.copy()
        failure = None
        if final and (exc is not None or worker_code != 0 or launcher_code != 0):
            failure = "unknown"
            for item in events:
                if item["stage"] == "cleanup":
                    if failure == "unknown" and item["cause"] == "restore_unconfirmed":
                        failure = "restore_unconfirmed"
                    continue
                failure = "unknown" if item["cause"] == "egress_confirmed" else item["cause"]
        checks = {}
        for step, attempts in self.checks.items():
            status = attempts[-1]["status"] if attempts else "unobserved"
            checks[step] = {"status": status, "attempts": attempts}
            if status == "fail":
                failure = attempts[-1]["cause"]
        data = {"kind": "macos_desktop_execution" if final else "macos_desktop_progress", "version": VERSION,
                "started_utc": self.started, "ended_utc": self.now() if final else None,
                "workflow": "one_click" if self.automatic else "manual",
                "phase": phase if final else "running", "ready_at_utc": self.ready_at, "worker_exit_code": worker_code,
                "launcher_exit_code": launcher_code, "failure_cause": failure, "diagnostics": events,
                "checks": checks, "scope": "断线验收与停止恢复分别记录，最多保留各自最近八次尝试。"}
        if self.automatic:
            data["test_application"] = self.test_app_status or "unobserved"
            data.update(app_launch=self.app_launch, window_closed=self.window_closed, waiting_for_exit=self.waiting_for_exit)
        if final and self.comparison is not None:
            data["bridge_comparison"] = self.comparison.summary()
        try:
            if self.path is None:
                self.path = env.write_report(data, ROOT / "logs")
            else:
                import optimizer
                optimizer.replace_file(self.path, (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
            if json.loads(self.path.read_bytes()) != data:
                raise ValueError("启动记录读回失败")
        except (OSError, ValueError):
            with contextlib.suppress(OSError):
                print("本地启动记录未能保存或重新读取。", file=sys.stderr)
        else:
            with contextlib.suppress(OSError):
                if final:
                    print("本地启动记录", self.path, flush=True)
                print("CC-RECEIPT " + self.path.name, flush=True)


def desktop_start(guided=False, *, graphical=False, session_control=None, auto_acceptance=False):
    if platform.system() != "Darwin" or os.geteuid() == 0:
        raise RuntimeError("请从普通 macOS 桌面账户打开启动器")
    if graphical and session_control is None:
        raise RuntimeError("图形启动须由当前工作台发起，请重新打开完整工作台")
    if auto_acceptance and not graphical:
        raise ValueError("一键验收需要图形工作台")
    with contextlib.ExitStack() as stack:
        payload = None
        lost = threading.Event()
        receipt = stack.enter_context(DesktopReceipt())
        receipt.automatic = auto_acceptance
        desktop = TestDesktop() if auto_acceptance else None
        if desktop is not None:
            desktop.preflight()
            wait_for_claude_exit(lambda s: print(s, flush=True))
        selection = setup_nodes(ready=True, offer_vpn=True, graphical=graphical)
        if selection == 1:
            receipt.launcher_code = 1
            return 1
        if isinstance(selection, runtime.VPNIdentity):
            diagnostics = runtime.BridgeDiagnostics()
            node = stack.enter_context(runtime.vpn_bridge(selection, lost=lost, diagnostics=diagnostics))
            payload = vpn_preflight(selection, node, save=auto_acceptance)
            receipt.comparison = BridgeComparison(selection, payload, diagnostics)
        if graphical:
            wait_for_claude_exit(lambda s: print(s, flush=True))
        elif mac_claude_running():
            input("预检完成。请用 ⌘Q 完全退出 Claude，保持原 VPN 在线，然后按回车。")
            if mac_claude_running():
                raise RuntimeError("Claude 仍在运行，本次启动已取消")
        if graphical:
            page_start_check()
        else:
            if prepare():
                return 1
            if input("按回车申请管理员认证并启动隔离，输入 Q 取消：").strip():
                return 1
        cmd = [sys.executable, "-I", "-B", __file__, "--desktop-worker"]
        if payload is not None:
            runtime.require_vpn(selection)
            cmd.append("--vpn-session")
        if graphical:
            print("正在请求 macOS 对本轮隔离、验收和恢复的授权。请在系统弹窗中完成认证。", flush=True)
            supervisor = runtime.native_admin_worker("acceptance" if auto_acceptance else "start",
                                                     vpn_session=payload is not None, session_control=session_control)
        else:
            subprocess.run(["/usr/bin/sudo", "-v"], check=True)
            supervisor = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                          text=True, errors="replace")
        with supervisor as child:
            if session_control is not None:
                session_control.close()  # The authenticated worker now owns this end.
            receipt.worker = child
            ready = threading.Event()
            def relay():
                for line in child.stdout:
                    if line.startswith("CC-APP "):
                        if desktop is None:
                            continue
                        launch = re.fullmatch(r"CC-APP launch ([0-9]{1,20})\s*", line)
                        if launch and receipt.ready_at is not None:
                            try:
                                desktop.launch(int(launch[1]))
                            except (OSError, RuntimeError, subprocess.SubprocessError):
                                print("测试用 Claude 未能启动，请查看本轮报告。", flush=True)
                        elif line.rstrip() in ("CC-APP inspect", "CC-APP finish"):
                            inspect = line.rstrip() == "CC-APP inspect"
                            try:
                                result = desktop.ownership() if inspect else desktop.finish()
                            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
                                result = "app_launch_unconfirmed" if inspect else "unconfirmed"
                            try:
                                child.stdin.write(json.dumps({"launch" if inspect else "app": result}) + "\n")
                                child.stdin.flush()
                            except (OSError, ValueError):
                                pass
                        continue
                    if line.startswith("CC-COMPARE "):
                        try:
                            answer_comparison(receipt.comparison, line, child.stdin)
                        except (OSError, ValueError):
                            return
                        continue
                    receipt.observe(line)
                    if receipt.ready_at:
                        ready.set()
                    if not line.startswith(("CC-DIAG ", "CC-STEP ", "CC-APP-RESULT ", "CC-APP-LAUNCH ")):
                        with contextlib.suppress(OSError):
                            print(line, end="", flush=True)
            thread = threading.Thread(target=relay, daemon=True)
            thread.start()
            done = threading.Event()
            guard = None
            try:
                if payload is not None:
                    child.stdin.write(json.dumps(payload) + "\n")
                    child.stdin.flush()  # EOF tells the privileged worker its bridge owner exited.
                    def notify_worker():
                        while not done.wait(0.2):
                            if lost.is_set():
                                with contextlib.suppress(OSError):
                                    child.stdin.close()
                                return
                    guard = threading.Thread(target=notify_worker, daemon=True)
                    guard.start()
                receipt.launcher_code = run_guided_worker(child, ready) if guided else child.wait()
                return receipt.launcher_code
            except KeyboardInterrupt:
                print("请完全退出 Claude 并双击 3 以恢复网络。", flush=True)
                receipt.launcher_code = child.wait() or 1
                return receipt.launcher_code
            finally:
                done.set()
                if guard is not None:
                    guard.join()
                with contextlib.suppress(OSError):
                    child.stdin.close()
                thread.join(_COMPARISON_SECONDS + 2 if receipt.comparison is not None else 2)


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--page-task":
        return page_task(sys.argv[2])
    if (sys.platform == "darwin" and len(sys.argv) == 5 and sys.argv[1] == "--page-task"
            and sys.argv[2] in ("start", "acceptance") and sys.argv[3] == "--session-control-fd"):
        with runtime.anonymous_socket(int(sys.argv[4]), socket.SOCK_STREAM) as channel:
            return page_task(sys.argv[2], session_control=channel)
    if sys.platform == "darwin" and sys.argv[1:] in (["--desktop-worker"], ["--desktop-worker", "--vpn-session"]):
        # A separate process group protects the worker from the launcher's Ctrl-C.
        # Keep its controlling terminal so sudo can use the ticket just obtained.
        os.setpgid(0, 0)
        os.execv("/usr/bin/sudo", ["sudo", "-n", "--", sys.executable, "-I", "-B", __file__,
                                  "start", *sys.argv[2:]])
    if sys.platform == "win32" and len(sys.argv) in (4, 5) and sys.argv[1] == "--windows-worker":
        if len(sys.argv) == 5 and sys.argv[4] != "--vpn-session":
            raise ValueError("无效工作进程参数")
        return windows_worker(int(sys.argv[2]), sys.argv[3], vpn_session=(len(sys.argv) == 5))
    parser = argparse.ArgumentParser(description="Claude Care OSS 1.0")
    sub = parser.add_subparsers(dest="command", required=True)
    dashboard = sub.add_parser("dashboard", help="打开本机图形控制台")
    dashboard.add_argument("--view", choices=["overview", "protection", "verify", "stop"], default="overview")
    sub.add_parser("check").add_argument("--save", action="store_true", help="保存本机 JSON 报告")
    sub.add_parser("prepare", help="保存体检报告，预览并授权配置优化").add_argument(
        "--dry-run", action="store_true", help="仅保存体检报告、预览差异")
    setup = sub.add_parser("setup", help="自动读取本机代理或导入节点")
    mode = setup.add_mutually_exclusive_group()
    mode.add_argument("--ready", action="store_true", help="先复测已保存的连接")
    mode.add_argument("--inspect", action="store_true", help="只读发现本机代理及 macOS、Windows 当前网络路径")
    sub.add_parser("optimize").add_argument("--dry-run", action="store_true", help="仅预览配置差异")
    sub.add_parser("vpn-check", help="临时验证现有 VPN，不启动项目 TUN").add_argument("--save", action="store_true")
    start_parser = sub.add_parser("start")
    startup = start_parser.add_mutually_exclusive_group()
    startup.add_argument("--desktop", action="store_true", help="macOS 普通账户双击启动")
    startup.add_argument("--guided", action="store_true", help="macOS 一键验收")
    startup.add_argument("--vpn-session", action="store_true", help=argparse.SUPPRESS)
    start_parser.add_argument("--auto-acceptance", action="store_true", help=argparse.SUPPRESS)
    start_parser.add_argument("--session-control-fd", type=int, help=argparse.SUPPRESS)
    for command in ("rollback", "verify", "stop"):
        sub.add_parser(command)
    args = parser.parse_args()
    runtime.require_python()
    if args.command == "dashboard":
        return run_dashboard(args.view)
    if args.command == "vpn-check":
        return vpn_check(args.save)
    if args.command == "prepare":
        return prepare(dry_run=args.dry_run)
    if args.command == "start" and (args.desktop or args.guided):
        return desktop_start(args.guided)
    if args.command == "setup":
        return setup_nodes(ready=args.ready, inspect=args.inspect)
    if args.command == "check":
        path = ROOT / "nodes.json"
        check(cfg.read_nodes(path if path.exists() else ROOT / "nodes.example.json"), args.save)
        return 0
    if args.command in ("optimize", "rollback"):
        import optimizer
        if platform.system() == "Darwin" and os.geteuid() == 0:
            raise RuntimeError("请用自己的桌面账户运行配置优化和回滚")
        return optimizer.optimize(dry_run=args.dry_run) if args.command == "optimize" else optimizer.rollback()
    if platform.system() == "Windows":
        if args.command == "start" and args.auto_acceptance:
            raise ValueError("一键验收仅支持 macOS")
        if args.command == "start":
            if args.vpn_session:
                vpn = runtime.win_vpn_discover()
                runtime.win_vpn_verify_egress(vpn)
                return windows_run("start", vpn=vpn)
            selection = setup_nodes(ready=True, offer_vpn=True)
            if selection == 1:
                return 1
            if isinstance(selection, runtime.WindowsVPN):
                runtime.win_vpn_verify_egress(selection)
                return windows_run("start", vpn=selection)
            return windows_run("start", cfg.read_nodes(ROOT / "nodes.json"))
        return windows_run(args.command)
    if platform.system() != "Darwin" or os.geteuid() != 0:
        raise RuntimeError("运行控制需要 macOS 管理员权限")
    os.umask(0o077)
    if args.command == "start":
        def interrupt(*_):
            raise KeyboardInterrupt
        for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            # In experimental mode the authenticated control channel owns teardown.
            # Losing its launcher must keep the TUN up and latch the reject rules.
            signal.signal(sig, signal.SIG_IGN if args.vpn_session else interrupt)
        with contextlib.ExitStack() as stack:
            channel = None
            if args.session_control_fd is not None:
                channel = stack.enter_context(runtime.anonymous_socket(args.session_control_fd, socket.SOCK_STREAM))
            if args.vpn_session:
                start(None, read_vpn_session(sys.stdin.buffer), session_control=channel, auto_acceptance=args.auto_acceptance)
            else:
                start(cfg.read_nodes(ROOT / "nodes.json"), session_control=channel, auto_acceptance=args.auto_acceptance)
        return 0
    return client(args.command)


def win_query(script, *, variables=None, timeout=20):
    """Only fixed inbox cmdlets. Dynamic paths/names are data, never script text."""
    ps = Path(os.environ["SystemRoot"]) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    prefix = "$ErrorActionPreference='Stop';[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);"
    result = subprocess.run([str(ps), "-NoProfile", "-NonInteractive", "-Command", prefix + script],
                            env={**os.environ, **(variables or {})}, capture_output=True,
                            encoding="utf-8", errors="replace", timeout=timeout, cwd=ps.parent)
    if result.returncode:
        raise RuntimeError("Windows 系统查询失败：" + result.stderr.strip()[:350])
    return result.stdout.strip()


def win_snapshot():
    return json.loads(win_query("""
$r=@(Get-NetRoute -PolicyStore ActiveStore | Where-Object {$_.DestinationPrefix -in '0.0.0.0/0','::/0'} |
 Sort-Object InterfaceIndex,NextHop | Select-Object InterfaceIndex,DestinationPrefix,NextHop,RouteMetric)
$d=@(Get-DnsClientServerAddress | Sort-Object InterfaceIndex,AddressFamily |
 Select-Object InterfaceIndex,AddressFamily,ServerAddresses)
@{routes=$r;dns=$d}|ConvertTo-Json -Depth 5 -Compress
"""))


def win_tun_id(tun):
    result = win_query("""
$a=Get-NetAdapter -Name $env:CARE_TUN
if ($a.Status -ne 'Up') {throw 'TUN offline'}
foreach ($ip in '1.1.1.1','2606:4700:4700::1111') {
 $best=@(Find-NetRoute -RemoteIPAddress $ip)
 if (!$best.Count -or @($best | Where-Object {$_.InterfaceIndex -ne $a.ifIndex}).Count) {throw 'Unexpected route'}
}
$a.InterfaceGuid.ToString()
""", variables={"CARE_TUN": tun})
    return uuid.UUID(result.strip("{}"))


def win_wire_packet(frame, owners=None, *, control_tuple=None):
    """Classify an outbound Ethernet frame. Unknown encapsulations fail closed."""
    def u16(offset):
        return struct.unpack_from("!H", frame, offset)[0]
    try:
        kind, off = u16(12), 14
        while kind in (0x8100, 0x88a8):
            kind, off = u16(off + 2), off + 4
        if kind == 0x0800:
            if frame[off] >> 4 != 4 or (frame[off] & 15) < 5 or u16(off + 6) & 0x3fff:
                raise ValueError("IPv4 头或分片不完整")
            protocol = frame[off + 9]
            source = ipaddress.IPv4Address(frame[off + 12:off + 16])
            destination = ipaddress.IPv4Address(frame[off + 16:off + 20])
            pos = off + (frame[off] & 15) * 4
        elif kind == 0x86dd:
            if frame[off] >> 4 != 6:
                raise ValueError("IPv6 头不完整")
            protocol = frame[off + 6]
            source = ipaddress.IPv6Address(frame[off + 8:off + 24])
            destination = ipaddress.IPv6Address(frame[off + 24:off + 40])
            pos = off + 40
            while protocol in (0, 43, 60):
                protocol, pos = frame[pos], pos + (frame[pos + 1] + 1) * 8
        elif kind in (0x0806, 0x888e, 0x88cc):
            return "other"
        else:
            raise ValueError("无法辨认物理链路封装")
        if protocol in (1, 2, 58):
            return "other"
        if protocol not in (6, 17):
            raise ValueError("无法排除分片或隧道流量")
        port = u16(pos + 2)
        if protocol == 17 and port == 53:
            return "dns"
        if protocol == 17 and port == 443 and control_tuple is not None:
            return "https"  # No stable UDP process ownership evidence.
        if protocol == 6 and port == 443:
            key = (str(source), u16(pos), str(destination), port)
            return (owners or {}).get(key, "https")
        if protocol == 6 and port == 853:
            if control_tuple is None and str(destination) == cfg.DOH_IP:
                return "control"
            if control_tuple == (str(source), u16(pos), str(destination), port) and frame[pos+13] & 0x12 == 2:
                return "control"  # This challenge's outgoing SYN, never an unrelated 853 packet.
        return "other"
    except (IndexError, struct.error) as exc:
        raise ValueError("物理包头截断") from exc


def win_loss_counts(name):
    # EVENT_TRACE_PROPERTIES through RealTimeBuffersLost. The leading
    # WNODE_HEADER is 48 bytes on both supported 64-bit architectures.
    class Properties(ctypes.Structure):
        _fields_ = [("wnode", ctypes.c_char * 48),
                    ("fields", ctypes.c_uint32 * 14),
                    ("logger_thread", ctypes.c_void_p), ("file_offset", ctypes.c_uint32),
                    ("name_offset", ctypes.c_uint32)]
    buf = ctypes.create_string_buffer(ctypes.sizeof(Properties) + 8192)
    props = Properties.from_buffer(buf)
    ctypes.c_uint32.from_buffer(buf).value = ctypes.sizeof(buf)
    props.name_offset = ctypes.sizeof(Properties)
    props.file_offset = props.name_offset + 4096
    status = ctypes.windll.advapi32.ControlTraceW(ctypes.c_uint64(0), name, buf, 0)
    if status:
        raise RuntimeError(f"无法确认 ETW 丢包计数 ({status})")
    # NumberOfBuffers, FreeBuffers, EventsLost, BuffersWritten,
    # LogBuffersLost and RealTimeBuffersLost follow AgeLimit.
    return props.fields[10], props.fields[12], props.fields[13]


@contextlib.contextmanager
def win_capture(work):
    variables = {"CARE_TRACE": "ClaudeCare-" + uuid.uuid4().hex,
                 "CARE_ETL": str(work / (uuid.uuid4().hex + ".etl"))}
    win_query("New-NetEventSession -Name $env:CARE_TRACE -LocalFilePath $env:CARE_ETL "
              "-MaxFileSize 64 | Out-Null", variables=variables)
    try:
        win_query("Add-NetEventPacketCaptureProvider -SessionName $env:CARE_TRACE "
                  "-CaptureType Physical -TruncationLength 160 | Out-Null;"
                  "Start-NetEventSession -Name $env:CARE_TRACE", variables=variables)
        try:
            yield variables
            if any(win_loss_counts(variables["CARE_TRACE"])):
                raise RuntimeError("物理接口 ETW 有丢包")
        finally:
            win_query("Stop-NetEventSession -Name $env:CARE_TRACE", variables=variables)
    finally:
        win_query("Remove-NetEventSession -Name $env:CARE_TRACE", variables=variables)


def win_tcp_owners():
    # Keep process ancestry and socket creation times. A reused PID or local
    # port cannot carry an old attribution into the next ten-second window.
    rows = json.loads(win_query("""
$p=@(Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,
 @{n='born';e={if ($_.CreationDate) {$_.CreationDate.ToUniversalTime().Ticks}}})
$c=@(Get-NetTCPConnection | Where-Object RemotePort -eq 443 | Select-Object LocalAddress,LocalPort,
 RemoteAddress,RemotePort,OwningProcess,@{n='born';e={if ($_.CreationTime) {$_.CreationTime.ToUniversalTime().Ticks}}})
@{process=$p;tcp=$c}|ConvertTo-Json -Compress -Depth 4
"""))
    processes = {proc["ProcessId"]: proc for proc in rows["process"]}
    owners = {}
    for row in rows["tcp"]:
        origin = processes.get(row["OwningProcess"])
        if not origin or not origin["born"] or not row["born"] or origin["born"] > row["born"]:
            continue
        proc = origin
        lineage = []
        label = "other"
        while proc["ProcessId"] not in (0, 4):
            name = proc["Name"].lower()
            if name == "claude.exe":
                label = "claude"
                break
            if name == "sing-box.exe":  # Forwarded flows can serve multiple apps.
                label = "https"
                break
            marker = (proc["ProcessId"], proc["born"])
            if marker in lineage:
                label = "https"
                break
            lineage.append(marker)
            parent = processes.get(proc["ParentProcessId"])
            if not parent or (parent["born"] or 0) > (proc["born"] or 0):
                label = "https"
                break
            proc = parent
        def canon(addr):
            ip = ipaddress.ip_address(addr.split("%", 1)[0])
            return str(getattr(ip, "ipv4_mapped", None) or ip)
        key = (canon(row["LocalAddress"]), row["LocalPort"], canon(row["RemoteAddress"]), row["RemotePort"])
        owners[key] = (row["born"], origin["ProcessId"], origin["born"], tuple(lineage), label)
    return owners


def win_stable_owners(before, after):
    return {key: identity[-1] for key, identity in before.items() if after.get(key) == identity}


def win_read_capture(variables, indexes, owners, *, control_tuple=None, window=None):
    path = Path(variables["CARE_ETL"])
    if path.stat().st_size >= 63 * 1024 * 1024:
        raise ValueError("抓包日志达到容量限制")
    interval = ""
    if window is not None:
        start, end = window
        if not start < end or end - start != 100_000_000:
            raise RuntimeError("无效的 10 秒 ETW 采样区间")
        variables = {**variables, "CARE_FROM": str(start), "CARE_UNTIL": str(end)}
        interval = ("Where-Object { $t=$_.TimeCreated.ToUniversalTime().Ticks; "
                    "$t -ge [long]$env:CARE_FROM -and $t -lt [long]$env:CARE_UNTIL } |")
    records = win_query("""
Get-WinEvent -FilterHashtable @{Path=$env:CARE_ETL;ProviderName='Microsoft-Windows-NDIS-PacketCapture';Id=1001} -Oldest |
""" + interval + """ ForEach-Object {
  $p=$_.Properties
  '{0} {1} {2} {3}' -f $p[0].Value,$p[1].Value,$_.Keywords,[Convert]::ToBase64String($p[3].Value)
 }
""", variables=variables, timeout=45)
    count = control = 0
    for line in records.splitlines():
        mini, lower, flags, data = line.split()
        if not {int(mini), int(lower)}.intersection(indexes):
            continue
        flags = int(flags)
        if flags & 0x300000000 == 0x200000000:  # known receive path
            continue
        if flags & 0x300000000 != 0x100000000 or flags & 0xc0000001 != 0xc0000001:
            raise ValueError("物理帧方向、以太网类型或完整性未知")
        classified = win_wire_packet(base64.b64decode(data, validate=True), owners, control_tuple=control_tuple)
        count += 1
        if classified == "dns":
            raise RuntimeError("物理口出现出站 UDP 53")
        if classified == "claude":
            raise RuntimeError("检测到 Claude 进程树的物理出站 TCP 443")
        if classified == "https":
            raise RuntimeError("物理口出现无法排除 Claude 归属的 443 流量；关闭后台 HTTPS 后重试")
        control += classified == "control"
    if not control:
        raise RuntimeError("未捕获本轮 TCP 853 物理对照")
    return count


def win_physical():
    rows = json.loads(win_query("ConvertTo-Json -Compress -InputObject "
                                "@(Get-NetAdapter -Physical | Where-Object Status -eq Up | "
                                "Sort-Object ifIndex | Select-Object ifIndex,InterfaceGuid)"))
    if not rows:
        raise RuntimeError("无法识别活动物理接口")
    return rows


@dataclass(frozen=True)
class WinProbePath:
    index: int
    source: str
    target: str

    def bind(self, sock):
        option = getattr(socket, "IP_UNICAST_IF", 31)
        interface = struct.pack("!I", self.index)
        sock.setsockopt(socket.IPPROTO_IP, option, interface)
        sock.bind((self.source, 0))
        if sock.getsockopt(socket.IPPROTO_IP, option, 4) != interface or sock.getsockname()[0] != self.source:
            raise RuntimeError("Windows 对照套接字的接口或源地址未能核实")


def win_vpn_probe_paths(tun, ident, vpn, hardware):
    # A distinct positive control is needed for every monitored physical path.
    # Refuse multi-uplink machines until per-interface challenges are available.
    if len(hardware) != 1 or (int(hardware[0]["ifIndex"]),) != vpn.physical_indices:
        raise RuntimeError("本次验收需要唯一活动物理接口以核对抓包正向对照")
    physical = int(hardware[0]["ifIndex"])
    data = json.loads(win_query("""
$a=Get-NetAdapter -Name $env:CARE_TUN
$p=Get-NetAdapter -InterfaceIndex ([int]$env:CARE_PHYS)
if ($a.Status -ne 'Up' -or $p.Status -ne 'Up') {throw 'interface inactive'}
$g=@(Get-NetRoute -PolicyStore ActiveStore -InterfaceIndex $p.ifIndex -DestinationPrefix '0.0.0.0/0' |
     Select-Object -ExpandProperty NextHop -Unique)
$d=@((Get-DnsClientServerAddress -AddressFamily IPv4 -InterfaceIndex $a.ifIndex).ServerAddresses)
if ($g.Count -ne 1 -or $d.Count -ne 1) {throw 'ambiguous gateway or DNS'}
function PathTo([string]$hostIP, [int]$index) {
 $rows=@(Find-NetRoute -RemoteIPAddress $hostIP)
 $src=@($rows | Where-Object {$_.CimClass.CimClassName -eq 'MSFT_NetIPAddress'})
 $r=@($rows | Where-Object {$_.CimClass.CimClassName -eq 'MSFT_NetRoute'})
 if ($src.Count -ne 1 -or $r.Count -ne 1 -or $r[0].InterfaceIndex -ne $index -or
     $src[0].InterfaceIndex -ne $index) {throw 'unexpected route'}
 @{src=[string]$src[0].IPAddress; prefix=[int]$src[0].PrefixLength; dest=$hostIP; hop=[string]$r[0].NextHop}
}
$phys=PathTo $g[0] $p.ifIndex
$dns=PathTo $d[0] $a.ifIndex
@{phys=$phys;dns=$dns;index=[int]$a.ifIndex;tunGuid=[string]$a.InterfaceGuid;
  physGuid=[string]$p.InterfaceGuid}|ConvertTo-Json -Depth 4 -Compress
""", variables={"CARE_TUN": tun, "CARE_PHYS": str(physical)}))
    index = data["index"]
    if (type(index) is not int or not 0 < index < 2**32 or index in (physical, vpn.index) or
            uuid.UUID(data["tunGuid"]) != ident or uuid.UUID(data["physGuid"]) != uuid.UUID(hardware[0]["InterfaceGuid"])):
        raise RuntimeError("项目 TUN 或物理网卡身份变化")
    phys, dns = data["phys"], data["dns"]
    source = ipaddress.IPv4Interface((phys["src"], phys["prefix"]))
    gateway = ipaddress.IPv4Address(phys["dest"])
    private = tuple(ipaddress.IPv4Network(cidr) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
    if (phys["hop"] != "0.0.0.0" or not any(source.network.subnet_of(net) for net in private) or
            gateway not in source.network or gateway in (source.ip, source.network.network_address, source.network.broadcast_address)):
        raise RuntimeError("物理对照缺少已确认的同链路私网网关")
    overlay = ipaddress.IPv4Interface(vpn.tun_addresses[0])
    resolver = ipaddress.IPv4Address(dns["dest"])
    if (dns["src"] != str(overlay.ip) or resolver in (overlay.ip, overlay.network.network_address,
                                                     overlay.network.broadcast_address) or
            (resolver not in overlay.network and str(resolver) not in vpn.resolvers)):
        raise RuntimeError("未确认项目 TUN 的系统 DNS 路径")
    return WinProbePath(physical, str(source.ip), str(gateway)), WinProbePath(index, str(overlay.ip), str(resolver))


def win_gateway_control(path):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        path.bind(probe)
        probe.settimeout(0.5)
        key = (path.source, probe.getsockname()[1], path.target, 853)
        probe.connect_ex((path.target, 853))
    return key  # ETW must see the issued SYN; no listener or application data required.


def win_native_dns(name, timeout):
    script = """import socket, sys
try:
    answer = socket.getaddrinfo(sys.argv[1], None, socket.AF_INET, socket.SOCK_STREAM)
except socket.gaierror as exc:
    sys.exit(2 if exc.errno in (11001, 11004) else 1)
sys.exit(0 if answer else 1)
"""
    if timeout <= 0:
        return "timeout"
    try:
        result = subprocess.run([sys.executable, "-I", "-S", "-c", script, name + "."], timeout=timeout,
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return "timeout"
    return {0: "answer", 2: "no_record"}.get(result.returncode, "source_error")


def win_verify_vpn(api, obs, tun, ident, work, inform, vpn):
    api.require_mode(cfg.NORMAL)
    trace = None
    def latch():
        api.switch(cfg.TEST)
        api.drain_claude()
        api.require_mode(cfg.TEST)

    try:
        hardware = win_physical()
        if win_tun_id(tun) != ident:
            raise RuntimeError("项目 TUN 身份变化")
        physical, dns = win_vpn_probe_paths(tun, ident, vpn, hardware)
        runtime.win_vpn_revalidate(vpn, overlay_index=dns.index)
    except Exception:
        latch()
        raise
    native_name = "care-native-" + secrets.token_hex(12) + ".example.com"
    wire_name = "care-wire-" + secrets.token_hex(12) + ".example.com"
    try:
        owners = win_tcp_owners()
        with win_capture(work) as trace:
            try:
                api.switch(cfg.TEST)
                deadline = time.monotonic() + 10
                # UTC DateTime ticks, matching Get-WinEvent.TimeCreated.
                wall_start = time.time_ns() // 100 + 621355968000000000
                window = (wall_start, wall_start + 100_000_000)
                before = obs.count
                obs.begin_dns(native_name, wire_name)
                api.drain_claude(deadline=deadline)
                inform("10 秒验收已开始，请在 Claude 中重新加载在线页面。")
                control = win_gateway_control(physical)
                native = win_native_dns(native_name, min(3.5, deadline - time.monotonic()))
                wire = env._port53_exchange(wire_name, ipaddress.IPv4Address(dns.target), 53,
                                            lambda: time.monotonic() < deadline, bind_socket=dns.bind)
                remaining = deadline - time.monotonic()
                if remaining < 0:
                    raise RuntimeError("对照超过本次 10 秒窗口")
                time.sleep(remaining)
                wall_ticks = time.time_ns() // 100 + 621355968000000000
                if time.monotonic() > deadline + 0.75 or abs(wall_ticks - window[1]) > 7_500_000:
                    raise RuntimeError("验收窗口计时异常")
                rejects = obs.count - before
                sample = {"dns_seen": obs.dns_seen.is_set(), "dns_path": {"native_result": native,
                          "udp53_result": wire, "udp53_hijack": obs.wire_dns_seen.is_set()}}
                api.require_mode(cfg.TEST)
                if rejects < 1 or api.claude_connections():
                    raise RuntimeError("缺少本次真实 Claude TCP 443 拒绝或旧连接仍存在")
            finally:
                obs.end_dns()
                try:
                    if win_tun_id(tun) != ident or win_physical() != hardware:
                        raise RuntimeError("项目 TUN 或物理接口变化")
                    runtime.win_vpn_revalidate(vpn, overlay_index=dns.index)
                    api.switch(cfg.NORMAL)
                    runtime.win_vpn_revalidate(vpn, overlay_index=dns.index)
                except Exception as exc:
                    latch()
                    raise RuntimeError("原 VPN 或正常模式恢复未确认，已保持拒绝并清理 Claude 连接") from exc
        count = win_read_capture(trace, {physical.index}, win_stable_owners(owners, win_tcp_owners()),
                                 control_tuple=control, window=window)
        require_dns_proof(sample)
        return f"PASS — 10 秒内物理帧 {count}，Claude 拒绝 {rejects}，系统 DNS 与 UDP 53 已接管，已恢复 normal"
    finally:
        if trace:
            Path(trace["CARE_ETL"]).unlink(missing_ok=True)


def win_verify(api, obs, tun, ident, work, inform, vpn=None):
    if vpn is not None:
        return win_verify_vpn(api, obs, tun, ident, work, inform, vpn)
    api.require_mode(cfg.NORMAL)
    hardware = win_physical()
    if win_tun_id(tun) != ident:
        raise RuntimeError("原 TUN 已改变")
    try:
        api.switch(cfg.TEST)
        api.drain_claude()
        tcp_before = win_tcp_owners()
        with win_capture(work) as trace:
            before = obs.count
            deadline = time.monotonic() + 10
            inform("验收窗口已开始，请在 Claude 中重新加载在线页面。")
            # A different port provides positive wire evidence without exempting any HTTPS tuple.
            try:
                with socket.create_connection((cfg.DOH_IP, 853), timeout=1) as probe:
                    with ssl.create_default_context().wrap_socket(probe, server_hostname="cloudflare-dns.com"):
                        pass
            except OSError:
                pass  # The physical capture must still prove that the attempt reached the wire.
            time.sleep(max(0, deadline - time.monotonic()))
            rejected = obs.count - before
        tcp_after = win_tcp_owners()
        if not rejected or api.claude_connections():
            raise RuntimeError("没有真实 Claude TCP 443 拒绝证据，或仍有旧连接")
        if win_physical() != hardware or win_tun_id(tun) != ident:
            raise RuntimeError("采样期间接口集合改变")
        api.require_mode(cfg.TEST)
    finally:
        try:
            api.switch(cfg.NORMAL)
            if win_tun_id(tun) != ident:
                raise RuntimeError("TUN 身份已变化")
        except Exception as exc:
            raise RuntimeError("正常模式恢复未确认，请先退出 Claude，再执行停止") from exc
    try:
        count = win_read_capture(trace, {int(row["ifIndex"]) for row in hardware},
                                 win_stable_owners(tcp_before, tcp_after))
    finally:
        Path(trace["CARE_ETL"]).unlink(missing_ok=True)
    return f"PASS — 10 秒内物理出站帧 {count}，Claude 拒绝 {rejected}，已恢复 normal"


def win_line(stream, limit=4096):
    raw = stream.readline(limit)
    if not raw.endswith(b"\n"):
        raise RuntimeError("本地控制连接中断")
    return raw.decode("utf-8").strip()


def win_write(peer, value):
    peer.sendall((value.replace("\n", " ") + "\n").encode("utf-8"))


def win_mac(secret, message):
    return hmac.new(bytes.fromhex(secret), message.encode("ascii"), hashlib.sha256).hexdigest()


def win_handshake(peer, stream, secret):
    nonce = secrets.token_hex(32)
    win_write(peer, nonce)
    request = win_line(stream).split(" ")
    if len(request) != 3:
        raise RuntimeError("无效控制请求")
    command, client_nonce, proof = request
    payload = f"{nonce}:{client_nonce}:{command}"
    if command not in ("start", "stop", "verify") or not hmac.compare_digest(proof, win_mac(secret, payload)):
        raise RuntimeError("控制认证失败")
    win_write(peer, win_mac(secret, "server:" + payload))
    return command


def win_request(state, command, *, retry=0, on_ready=None, vpn_payload=None):
    port, secret = state["port"], state["secret"]
    deadline = time.monotonic() + retry
    while True:
        try:
            peer = socket.create_connection(("127.0.0.1", port), 2)
            break
        except ConnectionRefusedError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(.2)
    with peer, peer.makefile("rb") as stream:
        peer.settimeout(120)
        nonce = win_line(stream)
        client_nonce = secrets.token_hex(32)
        payload = f"{nonce}:{client_nonce}:{command}"
        win_write(peer, f"{command} {client_nonce} {win_mac(secret, payload)}")
        if not hmac.compare_digest(win_line(stream), win_mac(secret, "server:" + payload)):
            raise RuntimeError("服务身份校验失败")
        if command == "start" and vpn_payload is not None:
            win_write(peer, json.dumps(vpn_payload))
        while True:
            line = win_line(stream)
            if command == "start" and line == "READY — Windows TUN 在线，normal":
                on_ready()
                win_write(peer, "ACK")
                print(line, flush=True)
                return
            if command == "start" and not line.startswith("FAIL"):
                raise RuntimeError("Windows 隔离进程未确认 TUN 已就绪")
            print(line, flush=True)
            if line.startswith("PASS"):
                return
            if line.startswith("FAIL"):
                raise RuntimeError(line)


def win_stop_child(child):
    if child.poll() is None:
        try:
            child.send_signal(signal.CTRL_BREAK_EVENT)
            child.wait(8)
        except (OSError, subprocess.TimeoutExpired):
            child.kill()
            child.wait()


def win_accept(server, secret):
    peer, _ = server.accept()
    try:
        peer.settimeout(4)
        with peer.makefile("rb") as stream:
            return peer, win_handshake(peer, stream, secret)
    except BaseException:
        peer.close()
        raise


@contextlib.contextmanager
def win_singleton():
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateMutexW.restype = ctypes.c_void_p
    handle = kernel.CreateMutexW(None, False, "Global\\ClaudeCareOSS-TUN")
    if not handle:
        raise RuntimeError("无法取得本项目的系统实例锁")
    try:
        if ctypes.get_last_error() == 183:
            raise RuntimeError("已有本项目的 Windows 隔离实例")
        yield
    finally:
        kernel.CloseHandle(ctypes.c_void_p(handle))


def read_win_vpn_payload(raw_line):
    import ipaddress
    data = json.loads(raw_line)
    expected_keys = {
        "name", "guid", "index", "address", "physical_indices", "outer_addresses",
        "tun_addresses", "resolvers", "baseline_routes", "baseline_dns", "baseline_interfaces",
    }
    if not isinstance(data, dict) or set(data) != expected_keys:
        raise ValueError("Windows VPN 会话参数无效")
    outer = data.get("outer_addresses")
    if not isinstance(outer, list) or len(outer) > 8 or not all(isinstance(x, str) for x in outer):
        raise ValueError("Windows VPN 外层地址参数无效")
    for x in outer:
        ip = ipaddress.ip_address(x)
        if ip.version != 4 or not ip.is_global or ip.is_multicast:
            raise ValueError("Windows VPN 外层地址参数无效")
    vpn = (runtime.win_vpn_discover(confirmed_outer=tuple(outer))
           if outer else runtime.win_vpn_discover())
    expected = json.loads(json.dumps(asdict(vpn)))
    if data != expected:
        raise RuntimeError("UAC 授权前后 Windows 活动 VPN 状态发生变化，请重新启动")
    return vpn


def windows_worker(port, secret, *, vpn_session=False):
    if os.name != "nt" or not ctypes.windll.shell32.IsUserAnAdmin() or not re.fullmatch("[0-9a-f]{64}", secret):
        raise RuntimeError("需要本次 UAC 授权")
    with win_singleton(), socket.socket() as server, tempfile.TemporaryDirectory(dir=os.environ["ProgramFiles"],
                                                               prefix="ClaudeCare-") as workdir:
        acl = Path(os.environ["SystemRoot"]) / "System32" / "icacls.exe"
        for args in (["/setowner", "*S-1-5-32-544"],
                     ["/inheritance:r", "/grant:r", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F"]):
            subprocess.run([str(acl), workdir, *args], check=True, capture_output=True, timeout=8)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        server.bind(("127.0.0.1", port))
        server.listen(4)
        server.settimeout(40)
        peer, cmd = win_accept(server, secret)
        work = Path(workdir)
        with peer:
            if cmd != "start":
                raise RuntimeError("启动请求无效")
            vpn = None
            overlay_index = None
            try:
                baseline = win_snapshot()
                tun = "ClaudeCare"
                if win_query("Get-NetAdapter -IncludeHidden | Where-Object Name -eq 'ClaudeCare' | Select -Expand Name"):
                    raise RuntimeError("同名 TUN 已存在")
                with socket.socket() as spare:
                    spare.bind(("127.0.0.1", 0))
                    api = Controller(spare.getsockname()[1], secrets.token_hex(32))
                if vpn_session:
                    with peer.makefile("rb") as handoff:
                        vpn = read_win_vpn_payload(win_line(handoff, limit=262144))
                    runtime.win_vpn_verify_egress(vpn)
                    config = cfg.build_windows_vpn(cfg.NORMAL, api.port, api.secret, tun, vpn)
                else:
                    nodes = cfg.read_nodes(ROOT / "nodes.json")
                    if cfg.select_node(nodes)["server"].lower().rstrip(".").endswith(".invalid"):
                        raise ValueError("请填写真实节点")
                    config = cfg.build(nodes, cfg.NORMAL, "Windows", api.port, api.secret, tun)
                exe = env.binary()
                syntax_check(exe, config, work)
                path = work / "sing-box-runtime.json"
                path.write_text(json.dumps(config), encoding="utf-8")
                obs = Observations(config)
                child = subprocess.Popen([str(exe), "run", "-c", str(path)], cwd=work, stdout=subprocess.PIPE,
                                         stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, text=True,
                                         encoding="utf-8", errors="replace", creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
            except Exception as exc:
                win_write(peer, "FAIL — " + str(exc))
                raise
            try:
                try:
                    threading.Thread(target=obs.read, args=(child.stdout,), daemon=True).start()
                    deadline = time.monotonic() + 20
                    while not obs.api_ready.wait(.1):
                        if child.poll() is not None or time.monotonic() >= deadline:
                            raise RuntimeError("sing-box 未就绪，请检查节点和 Wintun 驱动")
                    api.require_mode(cfg.NORMAL)
                    ident = win_tun_id(tun)
                    if vpn is not None:
                        overlay_index = int(win_query("(Get-NetAdapter -Name $env:CARE_TUN).ifIndex",
                                                      variables={"CARE_TUN": tun}))
                        runtime.win_vpn_verify_egress(vpn, overlay_index=overlay_index)
                    path.unlink()
                    win_write(peer, "READY — Windows TUN 在线，normal")
                    with peer.makefile("rb") as ack:
                        if win_line(ack) != "ACK":
                            raise RuntimeError("启动方未保存控制信息，结束本次实例")
                except Exception as exc:
                    win_write(peer, "FAIL — " + str(exc))
                    raise
                server.settimeout(.5)
                while child.poll() is None:
                    try:
                        request, cmd = win_accept(server, secret)
                    except (OSError, ValueError, RuntimeError):
                        continue
                    with request:
                        if cmd == "stop":
                            win_stop_child(child)
                            for _ in range(10):
                                adapter_gone = not win_query(
                                    "Get-NetAdapter -IncludeHidden | Where-Object Name -eq 'ClaudeCare' | "
                                    "Select -Expand Name")
                                if adapter_gone and win_snapshot() == baseline:
                                    if vpn is not None:
                                        runtime.win_vpn_verify_egress(vpn)
                                    win_write(request, "PASS — 本实例已停止，TUN 已移除，默认路由及 DNS 快照一致")
                                    return 0
                                time.sleep(.3)
                            win_write(request, "FAIL — 实例已停，网络快照尚未恢复")
                            return 1
                        try:
                            if cmd != "verify":
                                raise RuntimeError("已有实例")
                            with tempfile.TemporaryDirectory(dir=work) as sample:
                                reply = win_verify(api, obs, tun, ident, Path(sample),
                                                   lambda msg: win_write(request, msg), vpn=vpn)
                        except Exception as exc:
                            reply = "FAIL — " + str(exc)
                        try:
                            win_write(request, reply)
                        except OSError:
                            pass
                raise RuntimeError("sing-box 意外退出，请退出 Claude")
            finally:
                win_stop_child(child)


def _win_desktop_exe():
    candidates = []
    local = os.environ.get("LOCALAPPDATA")
    if local:
        candidates.extend([
            Path(local) / "Programs" / "Claude" / "Claude.exe",
            Path(local) / "AnthropicClaude" / "Claude.exe",
        ])
    prog = os.environ.get("ProgramFiles")
    if prog:
        candidates.append(Path(prog) / "Claude" / "Claude.exe")
    for item in candidates:
        if item.is_file() and not item.is_symlink():
            return item
    return None


def windows_run(command, nodes=None, vpn=None):
    import msvcrt
    if os.name != "nt":
        raise RuntimeError("Windows 专用入口")
    directory = Path(os.environ["LOCALAPPDATA"]) / "ClaudeCareOSS"
    directory.mkdir(exist_ok=True)
    statefile = directory / "session.json"
    with (directory / "launch.lock").open("a+b") as lock:
        lock.seek(0)
        msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        if command in ("stop", "verify"):
            if not statefile.is_file():
                raise RuntimeError("没有本用户的活动隔离会话")
            if command == "stop" and win_query("Get-Process | Where-Object ProcessName -eq Claude | Select -Expand Id"):
                raise RuntimeError("请先完全退出 Claude，再停止隔离")
            win_request(json.loads(statefile.read_text(encoding="utf-8")), command)
            if command == "stop":
                statefile.unlink(missing_ok=True)
            return 0
        if command != "start" or ctypes.windll.shell32.IsUserAnAdmin():
            raise RuntimeError("请用普通用户双击启动入口，按 UAC 提示授权网络进程")
        if win_query("Get-Process | Where-Object ProcessName -eq Claude | Select -Expand Id"):
            raise RuntimeError("请先保存 Claude 中的工作，在系统托盘退出 Claude，然后重新点「启动桌面隔离」。")
        if vpn is None and cfg.select_node(nodes)["server"].lower().rstrip(".").endswith(".invalid"):
            raise ValueError("请先在 nodes.json 中填写真实节点")
        env.binary()
        appid = win_query("Get-StartApps | Where-Object Name -eq 'Claude' | Select -First 1 -Expand AppID")
        exe_path = None if appid else _win_desktop_exe()
        if not appid and exe_path is None:
            raise RuntimeError("未发现开始菜单或默认安装路径中的 Claude 桌面应用")
        if statefile.exists():
            previous = json.loads(statefile.read_text(encoding="utf-8"))
            try:
                with socket.create_connection(("127.0.0.1", previous["port"]), 1):
                    raise RuntimeError("已有实例，请先执行停止")
            except ConnectionRefusedError:
                pass
        with socket.socket() as spare:
            spare.bind(("127.0.0.1", 0))
            port = spare.getsockname()[1]
        state = {"port": port, "secret": secrets.token_hex(32)}
        worker_cmd = ["-I", "-B", str(CORE / "runner.py"), "--windows-worker", str(port), state["secret"]]
        if vpn is not None:
            worker_cmd.append("--vpn-session")
        args = subprocess.list2cmdline(worker_cmd)
        elevate = ctypes.windll.shell32.ShellExecuteW
        elevate.restype = ctypes.c_void_p
        result = elevate(None, "runas", sys.executable, args, str(ROOT), 1)
        if not result or result <= 32:
            raise RuntimeError("UAC 未授权，未启动")
        def persist():
            tmp = statefile.with_suffix(".new")
            tmp.write_text(json.dumps(state), encoding="utf-8")
            tmp.replace(statefile)

        vpn_payload = asdict(vpn) if vpn is not None else None
        win_request(state, "start", retry=25, on_ready=persist, vpn_payload=vpn_payload)
        # The privileged worker authenticated and the controller persisted the session
        # and sent its ACK. Public probe output earlier in this process is not a receipt.
        receipt = os.environ.get("CLAUDE_CARE_WINDOWS_START_RECEIPT")
        if receipt and re.fullmatch(r"[0-9a-f]{64}", receipt):
            print("CC-WINDOWS-READY " + receipt, flush=True)
        try:
            if appid:
                explorer = Path(os.environ["SystemRoot"]) / "explorer.exe"
                subprocess.Popen([str(explorer), "shell:AppsFolder\\" + appid])
            else:
                subprocess.Popen([str(exe_path)], cwd=str(exe_path.parent))
            if not win_query("foreach ($i in 1..20) {if (Get-Process Claude -ErrorAction SilentlyContinue) "
                             "{'running';break};Start-Sleep -Milliseconds 350}"):
                raise RuntimeError("未确认 Claude 已启动")
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            raise RuntimeError("TUN 保持在线；自动打开 Claude 未确认，可从开始菜单打开。"
                               "要结束隔离，请先退出 Claude 再执行第 3 步。") from exc
        return 0

def page_start_check():
    import optimizer
    path = ROOT / "nodes.json"
    data = check(cfg.read_nodes(path if path.exists() else ROOT / "nodes.example.json"), save=True)
    if not data["profile"].get("ip") or not data["runtime"].get("sing_box_version"):
        raise RuntimeError("体检未能确认出口和网络核心，请查看环境检测。")
    if optimizer.scan() or any(d["state"] in ("applying", "restoring") for _, d in optimizer.history()):
        raise RuntimeError("本地配置需要处理，请在「修复与优化」预览并确认，再启动隔离。")


def page_task(action, *, session_control=None):
    """Run one fixed desktop action with line-oriented input from its owning page."""
    commands = {"setup", "start", "acceptance", "verify", "stop", "vpn_check", "check"}
    if action not in commands:
        raise ValueError("未知操作")
    if action == "acceptance" and (platform.system() != "Darwin" or session_control is None):
        raise ValueError("一键验收需要当前 macOS 工作台的会话授权")
    if platform.system() == "Darwin" and os.geteuid() == 0:
        raise RuntimeError("图形页面须以当前普通桌面用户运行")
    def ask(message):
        print("CARE-PROMPT " + json.dumps(str(message), ensure_ascii=False), flush=True)
        line = sys.stdin.readline(256)
        if not line or not line.endswith("\n"):
            raise EOFError("交互已结束")
        return line.rstrip("\r\n")
    # This is a dedicated subprocess. Only this module's menu reader changes.
    had_input = "input" in globals()
    prev_input = globals().get("input")
    globals()["input"] = ask
    try:
        if action == "setup":
            return setup_nodes()
        if action == "vpn_check":
            return vpn_check(save=True)
        if action == "check":
            path = ROOT / "nodes.json"
            data = check(cfg.read_nodes(path if path.exists() else ROOT / "nodes.example.json"), save=True)
            if not data["profile"].get("ip") or not data["runtime"].get("sing_box_version"):
                raise RuntimeError("体检证据不完整；已保存采样结果")
            return 0
        if platform.system() == "Darwin":
            if action == "acceptance":
                return desktop_start(graphical=True, session_control=session_control, auto_acceptance=True)
            if action == "start":
                return desktop_start(graphical=True, session_control=session_control)
            raise RuntimeError("此工作台未持有本轮启动授权，无法管理其他隔离会话")
        if platform.system() == "Windows":
            if action == "start":
                selection = setup_nodes(ready=True, offer_vpn=True, graphical=True)
                if selection == 1:
                    return 1
                if isinstance(selection, runtime.WindowsVPN):
                    runtime.win_vpn_verify_egress(selection)
                    page_start_check()
                    return windows_run("start", vpn=selection)
                page_start_check()
                return windows_run("start", cfg.read_nodes(ROOT / "nodes.json"))
            return windows_run(action)
        raise RuntimeError("此平台仅支持体检")
    finally:
        if had_input:
            globals()["input"] = prev_input
        else:
            globals().pop("input", None)


class DashboardState:
    """One foreground action and a separately owned, long-lived network session."""
    def __init__(self):
        self.lock = threading.RLock()
        self.job = {"action": "", "status": "idle", "text": [], "prompt": None, "last_error": ""}
        self.child = None
        self.session_child = None
        self.session_control = None
        self.active = False
        self.plan = self.edits = self.transaction = None
        self.token = secrets.token_urlsafe(32)
        self.last_visit = time.monotonic()
        self.cache_key, self.archive = None, (None, None, [])
        self.vpn_preflight = None
        self.start_job = None
        self.start_receipt = None

    @staticmethod
    def logs():
        import optimizer
        folder = ROOT / "logs"
        optimizer.safe_path(folder)
        folder.mkdir(mode=0o700, exist_ok=True)
        return folder

    @staticmethod
    def preflight_time(data):
        if data.get("kind") != "macos_existing_vpn_preflight" or data.get("version") != VERSION:
            return None
        proofs = ("ipv4_https_and_ordinary_egress_match", "original_vpn_scoped_routes_verified",
                  "outer_transport_verified")
        if any(data.get(field) is not True for field in proofs):
            return None
        if data.get("syntax_checked") not in ([cfg.NORMAL, cfg.TEST], [cfg.TEST, cfg.NORMAL]):
            return None
        stamp = data.get("at_utc")
        if not isinstance(stamp, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)", stamp):
            return None
        try:
            measured = datetime.datetime.fromisoformat(stamp.replace("Z", "+00:00"))
        except ValueError:
            return None
        return measured if measured <= datetime.datetime.now(datetime.timezone.utc) else None

    def reports(self):
        paths = sorted(self.logs().glob("health-*.json"), reverse=True)
        key = tuple((p.name, p.lstat().st_mtime_ns) for p in paths)
        if self.cache_key == key:
            return self.archive
        health, receipt, items = None, None, []
        latest_preflight = None
        for position, p in enumerate(paths):
            # write_report names each file when saving it, after its measurement.
            # Even beyond the displayed history, look for the newest measured preflight.
            if position >= 100 and latest_preflight and p.name[7:23] < latest_preflight.strftime("%Y%m%dT%H%M%SZ"):
                break
            try:
                data = self.report(p.name)
            except (ValueError, OSError):
                continue
            if not isinstance(data, dict):
                continue
            measured = self.preflight_time(data)
            if measured is not None and (latest_preflight is None or measured > latest_preflight):
                latest_preflight = measured
            if position >= 100:
                continue
            kind = data.get("kind")
            if not kind and {"profile", "runtime", "dns"} <= data.keys():
                kind = "health"
                if health is None:
                    health = data
            if kind == "macos_desktop_execution" and receipt is None:
                receipt = data
            if kind:
                default = "已采样" if kind == "health" else "已记录"
                verdict = ("仅有阶段记录" if kind == "macos_desktop_progress" else
                           data.get("checks", {}).get("verify", {}).get("status", default))
                items.append({"name": p.name, "kind": kind, "time": data.get("ended_utc") or
                              data.get("sampled_at_utc") or data.get("at_utc") or "",
                              "status": verdict})
        self.vpn_preflight = {"status": "pass", "at_utc": latest_preflight.isoformat()} if latest_preflight else None
        self.cache_key, self.archive = key, (health, receipt, items)
        return self.archive

    def report(self, name):
        import optimizer
        if not isinstance(name, str) or not re.fullmatch(r"health-[0-9]{8}T[0-9]{6}Z-[\w-]{1,32}\.json", name):
            raise ValueError("报告名无效")
        path = self.logs() / name
        if path.lstat().st_size > 512 * 1024:
            raise ValueError("报告过大")
        return json.loads(optimizer.read_file(path))

    def preview(self, source="preview"):
        import optimizer
        retained = []
        edits = optimizer.scan(retained_proxies=retained)
        connection = local_connection_preview()
        scanned = [p.name for p in optimizer.targets().values() if p.is_file()]
        transaction = next(((p.name, data) for p, data in optimizer.history() if data["state"] != "restored"), None)
        files = [{"name": e.path.name, "fields": [".".join(f) for f in e.changes],
                  "before": optimizer.digest(e.before), "after": optimizer.digest(e.after)} for e in edits]
        restored = [] if not transaction else [{"name": Path(f["path"]).name, "before": f["before"], "after": f["after"]}
                                                 for f in transaction[1]["files"] if f["attempted"]]
        with self.lock:
            self.edits, self.transaction = edits, transaction
            self.plan = {"id": secrets.token_urlsafe(24), "files": files, "scanned": scanned,
                         "connection": connection, "retained_proxies": retained,
                         "source": source, "completed_at_utc": DesktopReceipt.now(),
                         "rollback": bool(restored), "restore_files": restored}

    def _start_receipt_report(self):
        if not self.start_receipt:
            return None
        try:
            candidate = self.report(self.start_receipt)
        except (OSError, ValueError):
            return None
        return candidate if isinstance(candidate, dict) and candidate.get("version") == VERSION else None

    def state(self):
        with self.lock:
            health, receipt, history = self.reports()
            progress = None
            scope = "history"
            if self.start_job is not None:
                receipt = None
                ended = self.start_job["status"] == "error" or (
                    self.start_job.get("action") == "acceptance" and self.start_job["status"] == "done")
                scope = "unavailable" if ended else "pending"
                candidate = self._start_receipt_report()
                if candidate is not None:
                    if candidate.get("kind") == "macos_desktop_execution":
                        receipt, scope = candidate, "current"
                    elif candidate.get("kind") == "macos_desktop_progress" and self.start_job.get("action") == "acceptance":
                        progress = candidate
            try:
                installed = bool(runtime.find_sing_box())
            except (OSError, RuntimeError, ValueError):
                installed = False
            return {"version": VERSION, "platform": platform.system(), "mode": "本机控制台",
                    "health": health, "assessment": receipt, "assessment_scope": scope, "acceptance_progress": progress,
                    "history": history, "plan": self.plan,
                    "vpn_preflight": self.vpn_preflight if platform.system() == "Darwin" else None,
                    "job": {**self.job, "text": list(self.job["text"])},
                    "session": {"owns": self.active, "active": self.active},
                    "deps": {"python": platform.python_version(), "sing_box": installed,
                             "install": runtime.install_hint(platform.system())}}

    def action(self, data):
        import optimizer
        op = data.get("action")
        if not isinstance(op, str):
            raise ValueError("操作无效")
        with self.lock:
            if op == "answer":
                prompt = self.job["prompt"]
                value = data.get("value")
                if (self.child is None or not prompt or prompt["id"] != data.get("prompt_id")
                        or not isinstance(value, str) or not re.fullmatch(r"[0-9A-Za-z]{0,8}", value)):
                    raise ValueError("操作提示已变化，请刷新页面")
                self.child.stdin.write(value + "\n")
                self.child.stdin.flush()
                self.job["prompt"] = None
                return
            if op not in {"check","preview","apply","rollback","start","acceptance","verify","stop","setup","vpn_check"}:
                raise ValueError("未知操作")
            opening = op in ("start", "acceptance")
            if op == "acceptance" and platform.system() != "Darwin":
                raise ValueError("一键验收目前适用于 macOS")
            if op == "stop" and self.job["status"] == "running" and self.job.get("action") == "acceptance" and (
                    platform.system() == "Darwin" and self.active and self.session_control is not None):
                progress = self._start_receipt_report()
                if (isinstance(progress, dict) and progress.get("kind") == "macos_desktop_progress"
                        and progress.get("waiting_for_exit") is True):
                    if data.get("confirmed") is not True:
                        raise ValueError("此操作需要在页面确认")
                    def stop_active_acceptance():
                        try:
                            self.run_child("stop", self.job)
                        except Exception as exc:
                            with self.lock:
                                self.job["text"].append(str(exc)[:400])
                                del self.job["text"][:-45]
                    threading.Thread(target=stop_active_acceptance, daemon=True).start()
                    return
            if self.job["status"] == "running":
                raise ValueError("请先完成正在执行的操作")
            if op in {"apply","rollback","start","acceptance","verify","stop"} and data.get("confirmed") is not True:
                raise ValueError("此操作需要在页面确认")
            if op in {"start","acceptance","apply","rollback","setup"} and self.active:
                raise ValueError("请先停止本页面管理的隔离会话")
            if op in {"verify", "stop"} and platform.system() == "Darwin" and not (
                    self.active and self.session_child is not None and self.session_control is not None):
                raise ValueError("当前工作台没有持有本轮启动授权")
            if opening and (not self.plan or self.edits is None):
                raise ValueError("启动前需要完成本机配置预览，请先重新扫描")
            if op == "acceptance" and data.get("plan_id") != self.plan["id"]:
                raise ValueError("一键验收的授权方案已变化，请使用当前预览")
            if "apply_plan_id" in data:
                if (not opening or not self.plan or not self.edits or
                        data["apply_plan_id"] != self.plan["id"]):
                    raise ValueError("启动授权与当前配置差异不一致，请重新查看预览")
            elif opening and self.edits:
                raise ValueError("配置有差异，请先核对并授权本次方案")
            if op in {"apply","rollback"}:
                if not self.plan or data.get("plan_id") != self.plan["id"]:
                    raise ValueError("授权与当前预览不一致，请重新预览")
                if op == "apply" and not self.edits or op == "rollback" and not self.transaction:
                    raise ValueError("没有对应的待处理事务")
            job = {"action": op, "status": "running", "text": [], "prompt": None, "last_error": ""}
            self.job = job
            if opening and platform.system() == "Darwin":
                self.start_job, self.start_receipt = job, None
            edits = self.edits if op == "apply" or "apply_plan_id" in data else None
            threading.Thread(target=self.work, args=(op, job, edits, self.transaction), daemon=True).start()

    def work(self, op, job, authorized_edits, authorized_transaction):
        import optimizer
        try:
            if authorized_edits is not None:
                def progress(message):
                    with self.lock:
                        job["text"].append(message)
                if platform.system() == "Darwin":
                    wait_for_claude_exit(inform=progress)
                optimizer.optimize(authorized_plan=authorized_edits)
                if op in ("start", "acceptance"):
                    progress("已备份本次方案中的文件并完成配置读回校验，开始隔离预检。")
            if op in {"preview","apply","rollback"}:
                if op == "rollback":
                    optimizer.rollback(authorized_transaction=authorized_transaction)
                self.preview(op)
                message = {"apply": "配置已备份、写入并读回校验", "rollback": "原文件已恢复并校验 SHA-256",
                           "preview": "差异预览已更新"}[op]
                job["text"].append(message)
            else:
                try:
                    self.run_child(op, job)
                finally:
                    if op in ("check","start","acceptance"):
                        self.preview(op)
            with self.lock:
                if op == "stop":
                    self.active = False
                job["status"] = "done"
        except Exception as exc:
            with self.lock:
                job.update(status="error", last_error=str(exc)[:400], prompt=None)
                if op in {"apply","rollback","preview"} or (op in ("start", "acceptance") and authorized_edits and self.edits == authorized_edits):
                    self.plan = None

    def run_child(self, op, job):
        if platform.system() == "Darwin" and op in {"verify", "stop"}:
            with self.lock:
                if not self.active or self.session_child is None or self.session_control is None:
                    raise RuntimeError("当前工作台没有持有本轮启动授权")
                owner = self.session_child
                channel = self.session_control.dup()
            def inform(message):
                with self.lock:
                    job["text"].append(message[:500])
                    del job["text"][:-45]
            with channel:
                if op == "stop":
                    wait_for_claude_exit(inform)
                if session_command(channel, op, inform):
                    raise RuntimeError(job["text"][-1] if job["text"] else "操作未通过")
                if op == "stop" and owner.wait(timeout=15) != 0:
                    raise RuntimeError("恢复核对已返回，但启动进程退出异常，请查看本轮报告")
            return
        with contextlib.ExitStack() as handles:
            channel = worker_end = None
            if platform.system() == "Darwin" and op in ("start", "acceptance"):
                channel, worker_end = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
                handles.enter_context(channel)
                handles.enter_context(worker_end)
            self.run_page_process(op, job, channel, worker_end)

    def run_page_process(self, op, job, channel, worker_end):
        cmd = [sys.executable, "-I", "-B", "-u", str(Path(__file__).resolve()), "--page-task", op]
        options = {}
        child_env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
        windows_receipt = None
        if platform.system() == "Windows" and op == "start":
            windows_receipt = secrets.token_hex(32)
            child_env["CLAUDE_CARE_WINDOWS_START_RECEIPT"] = windows_receipt
        if worker_end is not None:
            cmd.extend(("--session-control-fd", str(worker_end.fileno())))
            options["pass_fds"] = (worker_end.fileno(),)
        child = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                 text=True, encoding="utf-8", errors="replace", cwd=ROOT,
                                 env=child_env,
                                 creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), **options)
        if worker_end is not None:
            worker_end.close()
        ready = False
        with self.lock:
            self.child = child
        try:
            for raw in child.stdout:
                line = raw.strip()
                if not line:
                    continue
                with self.lock:
                    if line.startswith("CC-WINDOWS-READY "):
                        if windows_receipt and line == "CC-WINDOWS-READY " + windows_receipt:
                            ready = self.active = True
                        continue
                    if line.startswith("CC-RECEIPT "):
                        name = line[11:]
                        if (op in ("start", "acceptance") and self.start_job is job
                                and re.fullmatch(r"health-[0-9]{8}T[0-9]{6}Z-[\w-]{1,32}\.json", name)):
                            if self.start_receipt in (None, name):
                                self.start_receipt = name
                    elif line.startswith("CARE-PROMPT "):
                        job["prompt"] = {"id": secrets.token_urlsafe(16), "message": json.loads(line[12:])}
                    elif not line.startswith(("CC-DIAG ", "CC-STEP ")):
                        job["text"].append(line[:500])
                        del job["text"][:-45]
                    if channel is not None and op in ("start", "acceptance") and (
                            line.startswith("READY —") or re.match(r"utun\d+ 隔离已就绪", line)):
                        ready = True
                        self.active = True
                        self.child = None
                        self.session_child = child
                        self.session_control = channel
                        if op == "start":
                            job.update(status="done", prompt=None)
            code = child.wait()
            with self.lock:
                if self.session_child is child:
                    self.active = False
                    self.session_child = None
                    self.session_control = None
            if code:
                safe = next((s for s in reversed(job["text"]) if s.startswith("FAIL")), None)
                raise RuntimeError(safe or "操作未完成或已取消，请查看页面提示")
            if windows_receipt and not ready:
                raise RuntimeError("本轮未收到 Windows 隔离启动确认。请查看工作台记录。")
            if ready and channel is not None:
                job["text"].append("本次网络进程已退出，恢复结果见历史记录。")
        finally:
            with self.lock:
                if self.session_child is child:
                    self.active = False
                    self.session_child = self.session_control = None
                if self.child is child:
                    self.child = None
                job["prompt"] = None
            child.stdin.close()
            child.stdout.close()


def dashboard_server(model):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import parse_qs, urlsplit
    class PageHandler(BaseHTTPRequestHandler):
        server_version = "ClaudeCare"
        def log_message(self, *_):
            pass

        def reply(self, code, data, content_type="application/json; charset=utf-8"):
            body = data.encode("utf-8") if isinstance(data, str) else json.dumps(data, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
            self.end_headers()
            self.wfile.write(body)

        def accepted(self, public=False):
            host = "127.0.0.1:" + str(self.server.server_port)
            origin = self.headers.get("Origin")
            if self.headers.get("Host") != host or (origin is not None and origin != "http://"+host):
                return False
            if self.command == "POST" and origin != "http://"+host:
                return False
            return public or hmac.compare_digest(self.headers.get("X-Care-Token","").encode(), model.token.encode())

        def do_GET(self):
            url = urlsplit(self.path)
            if not self.accepted(public=url.path == "/"):
                self.reply(403, {"error":"本机页面授权无效，请重新打开入口"})
                return
            try:
                if url.path == "/":
                    self.reply(200, DASHBOARD_HTML, "text/html; charset=utf-8")
                elif url.path == "/api/state":
                    model.last_visit = time.monotonic()
                    self.reply(200, model.state())
                elif url.path == "/api/report":
                    self.reply(200, model.report(parse_qs(url.query).get("name", [""])[0]))
                elif url.path == "/api/ping":
                    self.reply(200, {"version": VERSION})
                else:
                    self.reply(404, {"error":"没有此资源"})
            except (OSError, ValueError, RuntimeError) as exc:
                self.reply(400, {"error": str(exc)[:250]})

        def do_POST(self):
            if self.path != "/api/action" or not self.accepted():
                self.reply(403, {"error":"请求来源或本机页面授权无效"})
                return
            try:
                n = int(self.headers.get("Content-Length", "0"))
                if not 1 <= n <= 4096 or self.headers.get_content_type() != "application/json":
                    raise ValueError("无效的操作请求")
                data = json.loads(self.rfile.read(n))
                if not isinstance(data, dict):
                    raise ValueError("操作格式无效")
                model.action(data)
                self.reply(202, {"accepted":True})
            except (ValueError, OSError, RuntimeError) as exc:
                self.reply(400, {"error":str(exc)[:350]})
    return ThreadingHTTPServer(("127.0.0.1", 0), PageHandler)


@contextlib.contextmanager
def dashboard_lock(path):
    import optimizer
    optimizer.safe_path(path)
    before = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    with os.fdopen(before, "r+b") as f:
        if os.name == "nt":
            import msvcrt
            if not f.read(1):
                f.write(b"1")
                f.flush()
            f.seek(0)
            try:
                msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError:
                yield False
                return
        else:
            import fcntl
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                yield False
                return
        yield True


def open_page(port, token, view):
    url = f"http://127.0.0.1:{port}/?view={view}#token={token}"
    if sys.platform == "darwin":
        subprocess.run(["/usr/bin/open", url], check=True)
    elif os.name == "nt":
        os.startfile(url)
    else:
        import webbrowser
        if not webbrowser.open(url):
            raise RuntimeError("无法打开本机浏览器")


def run_dashboard(view):
    import optimizer
    if os.name == "posix" and os.geteuid() == 0:
        raise RuntimeError("请用普通桌面账户打开图形控制台")
    folder = DashboardState.logs()
    state_file = folder / ".dashboard.json"
    with dashboard_lock(folder/".dashboard.lock") as first:
        if not first:
            for _ in range(30):
                try:
                    saved = json.loads(optimizer.read_file(state_file))
                    port, token = saved["port"], saved["token"]
                    if type(port) is not int or not 0 < port < 65536 or not re.fullmatch(r"[\w-]{43}", token):
                        raise ValueError("本机图形会话数据无效")
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
                    try:
                        conn.request("GET", "/api/ping", headers={"X-Care-Token":token})
                        res = conn.getresponse()
                        if res.status != 200 or json.loads(res.read(512)) != {"version":VERSION}:
                            raise ValueError("本机图形会话版本有变化")
                    finally:
                        conn.close()
                    open_page(port, token, view)
                    return 0
                except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException):
                    time.sleep(0.1)
            raise RuntimeError("已有页面服务尚未就绪，请重试")
        model = DashboardState()
        with dashboard_server(model) as server:
            server.timeout = 1
            optimizer.replace_file(state_file, json.dumps({"port":server.server_port,"token":model.token}).encode())
            try:
                model.action({"action": "preview"})
                open_page(server.server_port, model.token, view)
                while True:
                    server.handle_request()
                    with model.lock:
                        if not model.active and model.job["status"] != "running" and time.monotonic()-model.last_visit > 1800:
                            break
            finally:
                state_file.unlink(missing_ok=True)
    return 0


# The R30 dashboard is a separately licensed web client (GPL-3.0-only).
# Its complete editable HTML/CSS/JS is kept here to ship the 22-file distribution.
DASHBOARD_HTML = r'''<!doctype html>
<!-- Visual template adapted from Wanxiang Claude Care R30, assets/dashboard.html.
SPDX-License-Identifier: GPL-3.0-only (visual template). Upstream dashboard SHA-256: f21328a30733db8aa633033893559394fdb69656ccfd644ec13884328abe036f.
Modified by Claude Care OSS contributors through 2026-12-05: local-only HTTP API, OSS workflow, evidence bindings and project wordmark. See the distributed LICENSE. -->
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; connect-src 'self'"><meta name="referrer" content="no-referrer">
<title>Claude Care OSS · 网络环境诊断</title>
<style>

:root {
  color-scheme: light;
  --bg: #edf4ff;
  --panel: #fff;
  --field: #f5f9ff;
  --line: #d5e3f5;
  --text: #17263b;
  --muted: #52647c;
  --accent: #245d9d;
  --action: #1d528d;
  --good: #17624b;
  --good-bg: #e0f5eb;
  --warn: #824900;
  --warn-bg: #fff0d6;
  --subtle: #e7f0ff;
}
:root[data-theme="dark"] {
  color-scheme: dark;
  --bg: #0b1420;
  --panel: #111e2d;
  --field: #0c1724;
  --line: #2a3c51;
  --text: #f1f4f8;
  --muted: #aebed1;
  --accent: #f0ce94;
  --action: #ecc78e;
  --good: #a4e7cf;
  --good-bg: #173a33;
  --warn: #ffd291;
  --warn-bg: #49361e;
  --subtle: #213045;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font: 15px/1.65 Inter, "PingFang SC", "Microsoft YaHei", system-ui, sans-serif;
}
button, input, select { font: inherit; }
button { cursor: pointer; }
a { color: var(--accent); text-underline-offset: .2em; }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 3px; }
header { background: var(--panel); border-bottom: 1px solid var(--line); }
nav, main { width: min(1120px, 100%); margin: auto; padding-inline: 24px; }
nav { min-height: 64px; display: flex; align-items: center; gap: 24px; }
nav a { color: var(--muted); text-decoration: none; white-space: nowrap; }
nav a:hover { color: var(--accent); }
.brand { display: flex; align-items: center; gap: 10px; margin-right: auto; font-size: 21px; font-weight: 750; white-space: nowrap; }
.theme { flex-shrink: 0; border: 1px solid var(--line); border-radius: 7px; padding: 4px 8px; background: var(--panel); color: var(--text); font-size: 12px; }
.hero { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: end; gap: 16px; padding: 29px 0 16px; }
.hero h1 { margin: 0 0 3px; font-size: clamp(27px, 4vw, 38px); letter-spacing: -.035em; line-height: 1.2; }
.hero p, .section-head p { margin: 0; color: var(--muted); font-size: 13px; }
.stamp { color: var(--muted); font: 12px/1.55 ui-monospace, monospace; white-space: nowrap; }
.report-meta { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; justify-content: flex-end; }
.report-meta .stamp { text-align: right; max-width: 100%; min-width: 0; white-space: normal; overflow-wrap: anywhere; }
.report-meta .button { font-size: 12px; }
.history-tools { display: flex; align-items: center; flex-wrap: wrap; gap: 10px; }
.history-tools label { font-size: 13px; font-weight: 650; }
.history-tools input { max-width: 100%; font-size: 13px; }
.history-status { margin: 8px 0 0; color: var(--muted); font-size: 13px; }
#history-details { margin-top: 8px; }
.evidence-detail { margin-top: 3px; }
.evidence-detail p { margin: 3px 0 0; color: var(--muted); }
.grid { display: grid; gap: 13px; }
.metrics, .panels { grid-template-columns: repeat(3, minmax(0, 1fr)); }
.card { min-width: 0; padding: 16px 18px; background: var(--panel); border: 1px solid var(--line); border-radius: 11px; }
.metric { min-height: 116px; container-type: inline-size; }
.metric .badge { white-space: normal; }
.caption, .meta { color: var(--muted); font-size: 13px; }
.value { margin: 8px 0 3px; font: 720 clamp(19px,3vw,26px)/1.3 ui-monospace, monospace; overflow-wrap: anywhere; }
.value.location { font-family: inherit; font-size: 18px; }
.value.address-v4 { font: 720 clamp(12px,10.5cqw,26px)/1.3 ui-monospace, monospace; white-space: nowrap; overflow-wrap: normal; }
.badge { display: inline-block; padding: 2px 7px; border-radius: 6px; color: var(--muted); background: var(--subtle); font-size: 11px; font-weight: 650; white-space: nowrap; }
.badge.good { color: var(--good); background: var(--good-bg); }
.badge.warn { color: var(--warn); background: var(--warn-bg); }
section { margin: 23px 0; scroll-margin-top: 15px; }
.section-head { display: flex; justify-content: space-between; align-items: end; gap: 12px; margin-bottom: 9px; }
.section-head h2 { margin: 0; font-size: 20px; }
.monitor-controls, .monitor-legend, .monitor-cursor { display:flex; flex-wrap:wrap; align-items:center; gap:8px 16px; }
.monitor-controls { justify-content:space-between; margin-bottom:12px; }
.report-meta select, .monitor-controls select { color:var(--text); background:var(--panel); border:1px solid var(--line); border-radius:6px; padding:5px 8px; }
.monitor-legend { color:var(--muted); font-size:12px; margin:8px 0; }
.monitor-legend span { display:inline-flex; align-items:center; gap:6px; }
.monitor-legend i { width:8px; height:8px; border-radius:50%; }
#monitor-chart { display:block; width:100%; height:244px; background:var(--field); border-radius:8px; }
.monitor-cursor { margin:10px 0; font-size:13px; color:var(--muted); }
.monitor-cursor input { flex:1 1 120px; min-width:0; accent-color:var(--accent); }
.monitor-cursor button { border:1px solid var(--line); border-radius:6px; padding:3px 8px; color:var(--text); background:var(--panel); }
#monitor-results dd { overflow-wrap:anywhere; }
.panel h3, .advice h3 { margin: 0 0 7px; font-size: 15px; }
.panel p, .advice p, .form p { margin: 0; color: var(--muted); font-size: 13px; }
.kv { margin: 0; }
.kv > div { display: flex; align-items: baseline; justify-content: space-between; gap: 9px; padding: 6px 0; border-bottom: 1px solid var(--line); font-size: 13px; }
.kv > div:last-child { border-bottom: 0; }
.evidence-list { margin: 6px 0 0; padding-inline-start: 20px; overflow-wrap: anywhere; }
.coverage-table td:first-child { white-space: nowrap; }
.target-panel { margin-top: 13px; }
.kv dt { flex-shrink: 1; min-width: 0; max-width: 52%; overflow-wrap: anywhere; color: var(--muted); }
.kv dd { flex: 1 1 48%; min-width: 0; margin: 0; text-align: right; overflow-wrap: anywhere; }
.overview-details .kv dt { flex-shrink: 1; max-width: 47%; overflow-wrap: anywhere; }
.overview-details .kv dd { max-width: 60%; }
.overview-details .badge { white-space: normal; }
.reach-bar { display: flex; gap: 4px; margin: 6px 0 9px; }
.reach-bar span { flex: 1; height: 5px; border-radius: 4px; background: var(--subtle); }
.reach-bar .observed { background: #51967d; }
.form fieldset { min-inline-size: 0; min-width: 0; max-width: 100%; overflow-wrap: anywhere; }
#network-profile, #network-profile-proxy { display: block; width: 100%; min-width: 0; max-width: 100%; }
.form input[type=url], .form input[type=text], .form select, #filter { min-width: 0; max-width:100%; padding: 6px 8px; border: 1px solid var(--line); border-radius: 6px; background: var(--field); color: var(--text); }
#dns-test, #rtc-test { margin-block: 9px 5px; }
.claude-grid { display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:16px; margin-bottom:22px; }
.claude-grid .card { padding:17px 20px; }
.claude-grid h3 { color:var(--muted); font-size:13px; font-weight:700; margin:0 0 10px; }
.claude-grid .kv > div { padding-block:7px; }
.claude-grid .kv dt { flex:0 0 auto; max-width:44%; }
.claude-grid .kv dd { font-weight:650; }
.claude-grid .badge { max-width:100%; white-space:normal; overflow-wrap:anywhere; }
.route-value { font-size:clamp(19px,3vw,27px); font-weight:750; line-height:1.2; overflow-wrap:anywhere; margin:5px 0 8px; font-variant-numeric:tabular-nums; }
.claude-card-head { display:flex; align-items:baseline; justify-content:space-between; gap:8px; }
.claude-wide { margin:0 0 16px; }
.ip-summary .route-value { margin:0; }
.ip-summary .badge { max-width:100%; white-space:normal; overflow-wrap:anywhere; }
.ip-summary .split { margin-top:15px; }
.ip-summary h3 { margin:0 0 8px; }
.ip-quality-grid { display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px;margin:14px 0 24px; }
.ip-quality-card { padding:15px;border:1px solid var(--line);border-radius:10px;background:var(--field);min-width:0; }
.ip-quality-card h3 { font-size:14px; }
.ip-quality-value { font-size:28px;font-weight:750;line-height:1.35;overflow-wrap:anywhere; }
.ip-quality-card p { margin:6px 0;overflow-wrap:anywhere; }
.ip-quality-card .kv { margin-top:10px; }
@media (max-width:900px){.ip-quality-grid{grid-template-columns:1fr;}}
#claude-run-status { display:block; min-height:1.5em; margin:0 0 10px; color:var(--muted); font-size:12px; }
#claude-run-status:empty { display:none; }
#claude-diagnostics { container-type:inline-size; }
@container (max-width:660px) {
  .claude-grid { grid-template-columns:repeat(2,minmax(0,1fr)); }
  .claude-grid { gap:10px; }
  .claude-grid .card { padding:12px; }
}
@container (max-width:455px) {
  .claude-grid { grid-template-columns:1fr; }
}
#address-types dd { overflow-wrap: anywhere; }
#repair-consent { border: 1px solid var(--line); border-radius: 8px; padding: 12px; margin-block: 12px; }
#repair-consent-path { overflow-wrap: anywhere; }
.consent-actions { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; max-width: 32rem; margin: 12px auto 0; }
.consent-actions .button { min-height: 42px; }
.consent-actions.read-only { grid-template-columns: max-content; margin-inline: 0; }
#repair-authorization-feedback { text-align: center; }
#repair-authorization-feedback:not([hidden]) { margin-top: 8px; }
.button:disabled { opacity: .55; cursor: not-allowed; }
.split { grid-template-columns: minmax(0, 1.2fr) minmax(0, 1fr); }
.advice + .advice { margin-top: 10px; padding-top: 10px; border-top: 1px solid var(--line); }
.advice h3.warn { color: var(--warn); }
.form h3 { margin: 0 0 4px; }
.form p { margin-bottom: 9px; }
.field { display: block; font-size: 13px; }
.form input[type=url] { width: 100%; }
.checkline { display: flex; align-items: center; gap: 6px; margin: 8px 0; color: var(--muted); font-size: 12px; }
.button { padding: 6px 12px; border: 0; border-radius: 7px; background: var(--action); color: var(--panel); font-weight: 700; }
.feedback { min-height: 1.5em; margin-top: 5px; color: var(--warn); font-size: 12px; }
details { margin-top: 8px; }
summary { cursor: pointer; color: var(--accent); font-size: 13px; }
.command { padding: 7px; border-radius: 6px; background: var(--field); white-space: pre-wrap; overflow-wrap: anywhere; font-size: 12px; }
.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; text-align: left; font-size: 13px; }
th, td { padding: 7px 8px; border-bottom: 1px solid var(--line); vertical-align: top; }
th { color: var(--muted); }
td:first-child { overflow-wrap: anywhere; max-width: 230px; }
tr:last-child td { border-bottom: 0; }
.status.good { color: var(--good); }
.status.warn { color: var(--warn); }
footer { padding: 0 0 20px; color: var(--muted); font-size: 12px; }
@media (max-width: 850px) {
  .panels { grid-template-columns: repeat(2,minmax(0,1fr)); }
}
@media (max-width: 620px) {
  nav, main { padding-inline: 13px; }
  nav { gap: 10px; min-height: 55px; }
  nav a { font-size: 11px; }
  .brand { font-size: 17px; }
  .hero { display: block; padding-top: 20px; }
  .stamp { margin-top: 5px; }
  .report-meta { justify-content: flex-start; margin-top: 6px; }
  .report-meta .stamp { text-align: left; }
  .metrics { grid-template-columns: repeat(2,minmax(0,1fr)); }
  .metrics .metric:last-child:nth-child(odd) { grid-column: 1/-1; }
  .panels, .split { grid-template-columns: 1fr; }
  .card { padding: 12px; }
  .section-head { display: block; }
}

.shell {
  display: grid;
  grid-template-columns: 210px minmax(0, 1fr);
  grid-template-rows: auto 1fr;
  min-height: 100vh;
}
[hidden] { display: none !important; }
.primary { border-right: 1px solid var(--line); background: var(--panel); }
.primary { grid-area: 1 / 1 / 3 / 2; padding: 16px 12px; }
.primary .brand { margin: 0 0 27px; padding: 0 5px; }
.nav-group { margin: 15px 8px 5px; color: var(--muted); font-size: 11px; }
.primary a { display: block; width: 100%; padding: 9px 10px; border-radius: 7px; color: var(--muted); text-align: left; text-decoration: none; font-size: 13px; }
.primary a:hover, #categories button:hover { background: var(--subtle); }
.primary a[aria-current="page"], #categories button[aria-pressed="true"] { background: var(--subtle); color: var(--accent); font-weight: 700; }
.topbar { grid-area: 1 / 2 / 2 / 3; display: flex; align-items: center; gap: 12px; padding: 10px 22px; min-height: 62px; }
.topbar .theme { margin-left: auto; }
.topbar-title { font-weight: 700; }
.category-controls { padding: 10px 0 0; }
.category-controls input { max-width: 250px; }
#categories { display: flex; flex-wrap: wrap; gap: 5px; }
#categories button { border: 1px solid var(--line); border-radius: 7px; padding: 5px 9px; background: var(--panel); color: var(--muted); font-size: 12px; }
.category-search { width: 100%; margin: 0 0 10px; padding: 7px 9px; border: 1px solid var(--line); border-radius: 7px; color: var(--text); background: var(--panel); }
.coverage-tools { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; padding: 10px 0; }
.coverage-tools input { max-width: 100%; margin: 0; }
.detection-toolbar { display:flex; align-items:center; flex-wrap:wrap; gap:8px 14px; }
.detection-toolbar p { flex:1 1 240px; min-width:0; margin:0; color:var(--muted); font-size:13px; overflow-wrap:anywhere; }
.detection-progress { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:0 18px; list-style:none; padding:0; margin:10px 0 0; }
.detection-progress li { display:flex; flex-wrap:wrap; justify-content:space-between; gap:4px 10px; border-bottom:1px solid var(--line); padding:7px 0; font-size:13px; }
.detection-progress li span:last-child { color:var(--muted); overflow-wrap:anywhere; }
@media(max-width:630px){.detection-progress{grid-template-columns:1fr;}}
.scan-command { margin: 0 0 10px; }
.workspace { grid-area: 2 / 2 / 3 / 3; width: 100%; min-width: 0; max-width: none; margin: 0; padding: 0 22px 22px; }
.ip-summary-grid { grid-template-columns: repeat(3, minmax(0, 1fr)); align-items: start; }
.ip-summary .route-value { overflow-wrap: anywhere; }
.ip-evidence { margin-top: 14px; }
.workspace .hero { padding-top: 21px; }
.workspace .hero h1 { font-size: clamp(23px, 3vw, 30px); }
.coverage-table details { margin-top: 0; }
.repair-steps { display: grid; gap: 7px; list-style: none; margin: 12px 0 0; padding: 0; }
.repair-steps li { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 7px 10px; border: 1px solid var(--line); border-radius: 7px; }
.workspace .table-wrap { padding: 0 14px; }
.workspace .table-wrap th { background: var(--field); }
.workspace .table-wrap td { padding-block: 10px; }
@media (max-width: 1190px) {
  .shell { grid-template-columns: 176px minmax(0, 1fr); }
  .workspace { padding-inline: 16px; }
  .ip-summary-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
@media (max-width: 950px) {
  .shell { grid-template-columns: 155px minmax(0, 1fr); }
  .workspace .metrics { grid-template-columns: repeat(2, minmax(0,1fr)); }
  .workspace .metrics .metric:last-child:nth-child(odd) { grid-column: 1 / -1; }
}
@media (max-width: 630px) {
  .shell { display: block; }
  .primary { padding: 8px 11px; border-right: 0; }
  .primary .brand { margin: 0 0 6px; padding: 0; }
  .nav-group { display: none; }
  .primary-links { display: flex; overflow-x: auto; gap: 3px; padding-bottom: 3px; }
  .primary a { width: auto; flex: 0 0 auto; white-space: nowrap; padding: 5px 8px; }
  .topbar { padding: 6px 12px; min-height: 44px; }
  .topbar-title { font-size: 13px; }
  .workspace { padding-inline: 12px; }
  .ip-summary-grid { grid-template-columns: 1fr; }
  .coverage-table { min-width: 560px; }
}
#diagnostics .panels { align-items: start; }
.notice {color:var(--warn);margin:8px 0;overflow-wrap:anywhere}
button:disabled {cursor:not-allowed;opacity:.6}
#panel-prompt {display:flex;align-items:center;gap:8px;flex-wrap:wrap;padding:10px 0}
#panel-prompt label {flex:1 1 100%}
#panel-prompt input {color:var(--text);background:var(--field);border:1px solid var(--line);border-radius:6px;padding:7px 10px}
.hash {font:12px/1.5 ui-monospace,monospace;overflow-wrap:anywhere}
#repair-feedback {margin:12px 0;padding:9px 12px;border-left:3px solid var(--accent);background:var(--field);overflow-wrap:anywhere}
.metric .value {overflow-wrap:anywhere}
#panel-stages {max-height:11em;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere}
#chart-empty {color:var(--muted);margin:18px}
#monitor-chart text {font:12px system-ui; fill:var(--muted)}
.actions {display:flex;gap:8px;flex-wrap:wrap;margin:10px 0}
#workflow-config {font-weight:700}
#workflow-results:empty {display:none}
#desktop-panel .button {min-height:40px}
#panel-feedback {min-height:0;font-size:13px}
.coverage-table,.table-wrap table {width:100%}
#history-details button {white-space:nowrap}

</style>
</head>
<body>
<div class="shell">
<aside class="primary" aria-label="工作台主导航">
  <div class="brand">Claude Care OSS</div>
  <div class="primary-links">
    <p class="nav-group">检测与优化</p>
    <a href="#overview" data-page="overview">运行总览</a>
    <a href="#ip" data-page="ip">网络与检测</a>
    <a href="#claude" data-page="claude">配置与隔离</a>
    <p class="nav-group">报告与系统</p>
    <a href="#history" data-page="history">历史报告</a>
    <a href="#settings" data-page="settings">系统设置</a>
  </div>
</aside>
<header class="topbar">
  <div class="topbar-title">Claude 环境安全与网络诊断系统</div>
  <button class="theme" id="theme" type="button" aria-pressed="false">深色</button>
</header>
<main class="workspace" id="workspace">
<div class="hero">
  <div><h1 id="page-title">环境检测</h1><p id="page-description">按检测面与能力分类查看结果及证据。</p></div>
  <div class="report-meta"><div class="stamp" id="stamp"></div><label for="ip-surface">IP 来源</label><select id="ip-surface"><option>本机体检</option></select><label for="ip-route">归属对象</label><select id="ip-route"><option>当前观测出口</option></select><label for="export-scope">导出范围</label><select id="export-scope"><option value="share">分享摘要（脱敏）</option><option value="private">本机私密完整报告</option><option value="visual">本机私密可视化页面</option></select><button class="button" id="export-report">下载脱敏摘要</button></div>
</div>
<section id="desktop-panel" data-workspace="overview claude">
  <div class="section-head"><h2>一键检测与桌面防泄漏优化</h2></div>
  <div class="card panel">
    <p id="workflow-config" role="status">正在自动检查本机配置…</p>
    <p id="workflow-connection" hidden></p>
    <p id="session-scope"></p>
    <div id="session-plan" hidden><h3>本轮将修改的配置</h3><p id="session-plan-scope">点击检测并优化将授权备份原文件、移除所列字段并读回校验。</p><div id="session-plan-files"></div></div>
    <div class="actions" id="acceptance-actions" hidden><button class="button" id="session-acceptance" data-action="acceptance" aria-describedby="session-scope" disabled>一键检测并优化</button></div>
    <p id="session-hint" role="status" aria-live="polite"></p>
    <dl class="kv" id="workflow-results" aria-label="本轮实测结果"></dl>
    <div id="session-progress"></div>
<details id="quick-repair"><summary>配置详情与备份</summary>
  <div><p id="quick-repair-description"></p><dl class="kv" id="repair-preview"></dl>
    <details id="plan-detail"><summary>配置差异与 SHA-256</summary><div id="plan-files"></div></details>
    <div class="consent-actions" id="repair-actions">
      <button class="theme" data-action="preview" id="repair-now">重新读取配置</button>
      <button class="button" data-action="apply" id="repair-grant" aria-describedby="quick-repair-description">授权并执行本次方案</button>
      <button class="theme" data-action="rollback" id="repair-rollback">恢复所列备份</button>
    </div>
    <p id="repair-feedback" role="status" aria-live="polite" aria-atomic="true" hidden></p>
  </div>
</details>
    <details id="manual-controls"><summary>手动隔离与连接设置</summary>
      <p id="manual-scope">手动模式会持续隔离，直到你停止；可自行选择验收时间。停止前请保存并退出 Claude。</p>
      <div class="actions"><button class="theme" id="session-start" data-action="start" aria-describedby="manual-scope">启动桌面隔离</button><button class="theme" id="session-verify" data-action="verify" aria-describedby="manual-scope">10 秒断线验收</button><button class="theme" id="session-stop" data-action="stop" aria-describedby="manual-scope">停止与恢复</button></div>
      <div class="actions"><button class="theme" id="node-setup" data-action="setup">自动读取或导入节点</button><button class="theme" data-action="vpn_check" id="vpn-check">预检当前 VPN</button></div>
    </details>
    <details id="bridge-detail" hidden><summary>同一 VPN 代理的三次启动对照</summary><dl class="kv" id="bridge-arms"></dl><div class="table-wrap"><table><thead><tr><th>对照</th><th>采样端</th><th>阶段</th><th>观测结果</th><th>耗时</th></tr></thead><tbody id="bridge-stages"></tbody></table></div></details>
    <details id="receipt-detail"><summary id="receipt-caption">桌面运行报告</summary><dl class="kv" id="session-detail"></dl><dl class="kv" id="receipt-facts"></dl>
      <div class="table-wrap"><table><thead><tr><th>采样位置</th><th>窗口样本 / 总抓取</th><th>丢包</th><th>未知归属</th><th>泄露 / 明文 DNS</th></tr></thead><tbody id="stream-rows"></tbody></table></div>
      <div class="table-wrap" id="capture-teardown" hidden><table><caption>采集进程收尾</caption><thead><tr><th>采样位置</th><th>退出情况</th><th>输出读完</th><th>统计状态</th><th>窗口前 / 后</th></tr></thead><tbody id="teardown-rows"></tbody></table></div>
    </details>
  </div>
</section>
<section class="card" id="full-detection" data-workspace="overview ip" aria-label="一键全量检测">
  <div class="detection-toolbar">
    <button class="button" id="detect-all" data-action="check">仅检测出口（不启隔离）</button>
    <p id="detection-status" role="status" aria-live="polite">仅做只读联网体检（不改配置、不启隔离），或点上方主按钮一键检测并优化。</p>
    <a href="#ip">查看网络明细</a>
    <a href="#claude">配置与手动隔离</a>
  </div>
  <div id="job-feedback">
  <p class="notice" id="panel-feedback" role="alert" hidden></p>
  <form id="panel-prompt" hidden><label for="panel-answer" id="prompt-message"></label><input id="panel-answer" type="text" autocomplete="off" spellcheck="false" aria-describedby="prompt-hint"><button type="submit" class="button" id="prompt-send">提交选择</button><small id="prompt-hint">请按操作提示选择。管理员密码只在操作系统的认证窗口输入。</small></form>
  <details id="detection-details" hidden><summary>查看本轮操作进度</summary><ol class="detection-progress" id="panel-stages"></ol></details>
  </div>
</section>
<div id="overview" class="grid metrics" data-workspace="overview" aria-label="出口概览"></div>
<section class="overview-details" data-workspace="overview" aria-label="本轮实测明细">
  <div class="section-head">
    <h2>实测明细</h2>
    <button class="theme" id="overview-browser-scan" data-action="check" type="button">复测本机环境与出口</button>
  </div>
  <div class="grid panels">
    <article class="card panel"><h3>出口与名单检测</h3><dl class="kv" id="overview-routes"></dl></article>
    <article class="card panel"><h3>Claude 端点与 DNS</h3><dl class="kv" id="overview-endpoints"></dl></article>
    <article class="card panel"><h3>本机与浏览器</h3><dl class="kv" id="overview-environment"></dl></article>
    <article class="card panel"><h3>出口地理与路由</h3><dl class="kv" id="overview-geo"></dl></article>
    <article class="card panel"><h3>IP 质量与近期连通性</h3><dl class="kv" id="overview-quality"></dl></article>
    <article class="card panel"><h3>最近出口采样</h3><dl class="kv" id="overview-history"></dl></article>
  </div>
</section>
<section class="card ip-summary" data-workspace="ip" aria-label="公网 IP 摘要">
  <div class="route-value" id="ip-headline"></div>
  <div class="ip-quality-grid" aria-label="IP 质量、纯净度与原生性">
    <article class="ip-quality-card"><h3>IP 质量 / 纯净度</h3><div class="ip-quality-value" id="ip-purity-value">尚无观测</div><p id="ip-purity-caption"></p><dl class="kv" id="ip-purity-facts"></dl></article>
    <article class="ip-quality-card"><h3>是否原生 IP</h3><div class="ip-quality-value" id="ip-native-value">尚无观测</div><p id="ip-native-caption"></p><dl class="kv" id="ip-native-facts"></dl></article>
    <article class="ip-quality-card"><h3>信誉与风险对照</h3><dl class="kv" id="ip-score-comparison"></dl><p>根据当前 IP、可用的网段表与组织名评估风险。</p></article>
  </div>
  <div class="grid ip-summary-grid">
    <article><h3>地址与检测状态</h3><dl class="kv" id="ip-summary-status"></dl></article>
    <article><h3>属地与路由归属</h3><dl class="kv" id="ip-summary-owner"></dl></article>
    <article><h3>IP 类型与信誉</h3><dl class="kv" id="ip-summary-type"></dl></article>
  </div>
  <details class="ip-evidence"><summary id="ip-evidence-caption">登记、BGP 历史与逐源证据</summary><div class="grid split"><article><h3>登记与 BGP</h3><dl class="kv" id="ip-routing-evidence"></dl></article><article><h3>逐源资料</h3><dl class="kv" id="ip-source-evidence"></dl></article><article><h3>当前 IP 类型逐源证据</h3><dl class="kv" id="ip-type-source-evidence"></dl></article></div></details>
</section>
<section id="resolution-paths" data-workspace="claude">
  <div class="section-head"><h2>处理路径</h2></div><div class="card panel" id="resolution-items"></div>
</section>
<section id="diagnostics" data-workspace="ip">
  <div class="section-head"><h2>网络检测</h2><p>按本次采样来源核对出口与 DNS</p></div>
  <div class="grid panels">
    <article class="card panel"><h3>出口属性</h3><dl class="kv" id="attributes"></dl></article>
    <article class="card panel"><h3>Claude 端点响应</h3><dl class="kv" id="reach"></dl></article>
    <article class="card panel"><h3>本机 DNS 解析</h3><dl class="kv" id="dns"></dl></article>
    <article class="card panel"><h3>系统解析器与浏览器路径</h3><dl class="kv" id="resolver-facts"></dl></article>
    <article class="card panel"><h3>WebRTC UDP</h3><p>当前开源检测器未采集浏览器 STUN 和 WebRTC 映射地址。</p></article>
    <article class="card panel"><h3>IP 类型与风险记录</h3><dl class="kv" id="network-lists"></dl></article>
  </div>
</section>
<section id="monitor" data-workspace="ip">
  <div class="section-head"><h2>验收窗口趋势</h2></div>
  <div class="card panel" id="monitor-live"><div class="monitor-controls"><p id="monitor-status" aria-live="polite"></p>
  <label>图表指标 <select id="monitor-series"><option value="claude_rejects">Claude 请求拒绝次数</option><option value="packets">物理网卡采样包数</option><option value="drops">物理网卡丢包数</option></select></label></div>
  <svg id="monitor-chart" role="img" aria-label="最近桌面收据各验收窗口的观测值"></svg><p id="chart-empty" hidden>尚无本指标的实际采样。</p>
  <div class="monitor-cursor"><label for="monitor-sample">采样窗口</label><input type="range" id="monitor-sample" min="0" max="0" value="0"><output id="monitor-sample-time"></output><button type="button" id="monitor-latest">回到最新</button></div><dl class="kv" id="monitor-results"></dl>
  </div>
</section>
<section id="coverage" data-workspace="ip">
  <div class="section-head"><h2>检测覆盖</h2><p id="coverage-caption"></p></div>
  <div class="card table-wrap">
    <div class="category-controls">
      <input class="category-search" id="category-search" type="search" placeholder="搜索检测分类" aria-label="搜索检测分类">
      <div id="categories" aria-label="检测分类"></div>
    </div>
    <div class="coverage-tools">
      <input class="category-search" id="coverage-search" type="search" placeholder="搜索检测项目" aria-label="搜索检测项目">
      <button class="theme" data-action="check">重新检测</button>
    </div>
    <table class="coverage-table"><thead><tr><th scope="col">项目</th><th scope="col">覆盖</th><th scope="col">采集时判定</th><th scope="col">证据与复测</th></tr></thead><tbody id="coverage-rows"></tbody></table>
  </div>
</section>
<section id="optimize" data-workspace="claude">
 <div class="section-head"><h2>优化建议与设置</h2></div>
 <article class="card panel"><h3>本机适用性与执行范围</h3><div class="table-wrap"><table><thead><tr><th>项目</th><th>观测 / 配置范围</th><th>当前进度</th></tr></thead><tbody id="optimization-assessment-rows"></tbody></table></div></article>
</section>
<section id="checks" data-workspace="ip">
 <div class="section-head"><h2>本机检查</h2></div>
 <div class="grid panels"><article class="card panel"><h3>语言与时区</h3><dl class="kv" id="local-check"></dl></article><article class="card panel"><h3>Claude 接口观察</h3><dl class="kv" id="process-observation"></dl></article><article class="card panel"><h3>运行环境</h3><dl class="kv" id="runtime-check"></dl></article></div>
</section>
<section id="history" data-workspace="history">
 <div class="section-head"><h2>历史报告</h2><p>仅显示本机已保存的报告。</p></div>
 <div class="card"><div class="history-tools"><label for="history-filter">类型</label><select id="history-filter"><option value="">全部报告</option><option value="health">环境体检</option><option value="desktop">桌面验收</option><option value="vpn">VPN 预检</option></select></div>
 <p class="history-status" id="history-status" aria-live="polite"></p><div id="history-details" class="table-wrap"><table><thead><tr><th>采样时间</th><th>类型</th><th>记录状态</th><th>报告</th></tr></thead><tbody id="history-rows"></tbody></table></div></div>
</section>
<section data-workspace="settings"><div class="grid split"><article class="card panel"><h3>运行依赖</h3><dl class="kv" id="deps"></dl></article><article class="card panel"><h3>报告设置</h3><p>本机报告和配置备份保存在项目目录。导出完整报告会包含实际公网地址；分享摘要仅带版本、时间和判定。</p><dl class="kv" id="settings-facts"></dl></article></div></section>
<footer id="footer">体检显示本机探针所见的出口。Claude 的实际断线行为按桌面验收收据核对。</footer>
</main></div>
<script>
"use strict";
const $ = id => document.getElementById(id);
const all = selector => [...document.querySelectorAll(selector)];
const unknown = "尚无观测";
const present = value => value !== undefined && value !== null && value !== "";
function display(value) {
  if (!present(value)) return unknown;
  if (typeof value === "boolean") return value ? "是" : "否";
  if (Array.isArray(value)) return value.length ? value.map(display).join(" · ") : unknown;
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}
function elem(tag, value, css) {
  const el = document.createElement(tag);
  if (present(value)) el.textContent = display(value);
  if (css) el.className = css;
  return el;
}
function write(id,value) { $(id).textContent=display(value); }
function kv(id,entries) {
  const el=$(id);
  el.replaceChildren(...entries.map(([k,v])=>{
    const row=elem("div");
    row.append(elem("dt",k),elem("dd",display(v)));
    return row;
  }));
}
function cells(id, data, count, emptyLabel=unknown) {
  const rows=data.map(values=>{
    const tr=elem("tr");
    values.forEach(val=>tr.append(elem("td",display(val))));
    return tr;
  });
  if (!rows.length) {
    const tr=elem("tr"), td=elem("td",emptyLabel);
    td.colSpan=count; tr.append(td); rows.push(tr);
  }
  $(id).replaceChildren(...rows);
}
const localDate=value=>{
  if (!value) return "尚无时间记录";
  const d=new Date(value);
  return Number.isNaN(d.valueOf()) ? String(value) : d.toLocaleString("zh-CN",{hour12:false});
};
const numeric=value=>typeof value==="number" && Number.isFinite(value);
const actionNames={check:"仅检测出口",preview:"配置预览",apply:"配置优化",rollback:"配置回滚",setup:"节点设置",vpn_check:"VPN 预检",acceptance:"一键检测并优化",start:"启动隔离",verify:"10 秒断线验收",stop:"停止与恢复"};
const results={pass:"PASS",fail:"FAIL",incomplete:"未完成",unobserved:"未观测到",not_run:"未运行",idle:"就绪",running:"执行中",done:"已结束",error:"失败",ready:"就绪"};
const status=value=>results[value]||display(value);
const notes={native_dns_unconfirmed:"原生 DNS 路径证据不足",dns53_unconfirmed:"独立 UDP 53 劫持证据不足",verify_unconfirmed:"断线验收证据不足",restore_unconfirmed:"恢复状态证据不足",source_error:"采样程序出错",answer:"收到新应答",no_record:"收到新应答，未返回地址",cached_answer:"命中缓存",cached_no_record:"命中否定缓存",no_callback:"未收到回调",reply:"收到匹配应答",timeout:"超时",route_mismatch:"接口不符",invalid_reply:"应答不匹配",pending:"等待结果",vpn_outer:"VPN 外层物理口",vpn_inner:"原 VPN 隧道",other_physical:"其余物理口",physical:"物理网卡"};
const fact=value=>notes[value]||display(value);
const pages={
  overview:["运行总览","自动检查本机配置，一键完成公网/DNS 体检、桌面隔离验收与恢复。"],
  ip:["网络与检测","集中查看公网 IP、claude.ai 目标、DNS 路径、本机环境、检测覆盖与窗口趋势。"],
  claude:["配置与隔离","管理 Claude 配置备份/回滚、手动桌面隔离，以及代理节点与 VPN 连接。"],
  history:["历史报告","查看或导出本机保存的历次检测与桌面验收。"],
  settings:["系统设置","查看运行依赖与本地报告选项。"]
};
const lookupView = {protection:"claude", verify:"claude", stop:"claude"};
const routeAliases = {optimize:"claude", environment:"ip", "claude-test":"ip", monitor:"ip", rules:"ip"};
const params = new URL(location.href).searchParams;
const frag = location.hash.slice(1);
let token = frag.startsWith("token=") ? new URLSearchParams(frag).get("token") : /^[A-Za-z0-9_-]{32,160}$/.test(frag) ? frag : "";
try {
  if (token) sessionStorage.setItem("care-panel-token",token);
  else token=sessionStorage.getItem("care-panel-token")||"";
} catch {}
function readRoute(hash) {
  const slug=hash.replace(/^#/, "");
  const name=slug.startsWith("page=")?new URLSearchParams(slug).get("page"):slug;
  return Object.prototype.hasOwnProperty.call(pages,name)||Object.prototype.hasOwnProperty.call(lookupView,name)||Object.prototype.hasOwnProperty.call(routeAliases,name)?name:null;
}
let routeName = readRoute(location.hash)||readRoute(params.get("view")||"")||"overview";
if ("scrollRestoration" in history) history.scrollRestoration="manual";
// These are workspace views. A hash matching a DOM id would anchor to the
// metric cards after load and hide the title, especially after refresh.
if (location.hash!=="#page="+routeName) history.replaceState(null,"",location.pathname+location.search+"#page="+routeName);
for (const link of all("a[href^='#']")) {
  const dest=readRoute(link.hash);
  if (dest)link.hash="page="+dest;
}
let state={}, healthy=false, busy=false, currentPage, latestTick="", plotChoice=null, currentCategory="全部检测", showingPrompt="", lastRevision="", fetchSerial=0;
let sendingPreview=false, previewError="", openedPreview="";
const svgNS="http://www.w3.org/2000/svg";
function requestHeaders(json=false) {
  const headers={"X-Care-Token":token};
  if (json) headers["Content-Type"]="application/json";
  return headers;
}
async function api(path, body) {
  if (!token) throw Error("缺少本机会话授权，请重新双击工作台入口。");
  const res=await fetch(path,{method:body?"POST":"GET",headers:requestHeaders(!!body),cache:"no-store",credentials:"omit",redirect:"error",...(body?{body:JSON.stringify(body)}:{})});
  if (!res.ok) {
    let message="";
    try { const err=await res.json(); message=err.error || err.message || ""; } catch {}
    throw Error(res.status===403 ? "本机工作台授权已失效，请重新打开入口。" : message || "本机接口返回 HTTP "+res.status);
  }
  return res;
}
function feedback(text) {
  const el=$("panel-feedback");
  el.hidden=!text; el.textContent=text||"";
}
function metric(label,value,note,tone="",locationValue=false) {
  const card=elem("article","","card metric");
  const v=display(value), css=/^\d{1,3}(\.\d{1,3}){3}$/.test(v)?" address-v4":locationValue?" location":"";
  card.append(elem("div",label,"caption"),elem("div",v,"value"+css),elem("span",note,"badge "+tone));
  $("overview").append(card);
}
let pendingRouteFocus=null;
function placeRouteFocus() {
  const route=pendingRouteFocus;
  if (!healthy || !route || !state.platform) return;
  const id=route==="verify"?"session-verify":route==="stop"?"session-stop":state.platform==="Darwin"?"session-acceptance":"session-start";
  const target=$(id);
  if (target.disabled || target.closest("[hidden]")) return;
  requestAnimationFrame(()=>{
    if (!healthy || pendingRouteFocus!==route || target.disabled || target.closest("[hidden]")) return;
    const details=target.closest("details");
    if (details) details.open=true;
    if (!target.getClientRects().length) return;
    pendingRouteFocus=null;
    target.scrollIntoView({block:"center"});
    target.focus({preventScroll:true});
  });
}
function view() {
  routeName=readRoute(location.hash)||routeName;
  const aliasMap=(typeof routeAliases==="object" && routeAliases)||{};
  currentPage=aliasMap[routeName]||lookupView[routeName]||(pages[routeName]?routeName:"overview");
  const [title,desc]=pages[currentPage];
  write("page-title",title); write("page-description",desc);
  all("[data-page]").forEach(a=>{
    if (a.dataset.page===currentPage) a.setAttribute("aria-current","page");
    else a.removeAttribute("aria-current");
  });
  all("[data-workspace]").forEach(el=>el.hidden=!el.dataset.workspace.split(" ").includes(currentPage));
  pendingRouteFocus=lookupView[routeName]?routeName:null;
  if (!pendingRouteFocus) scrollTo(0,0);
  if (healthy) { renderState(); }
}
window.addEventListener("hashchange",view);
window.addEventListener("pageshow",event=>{if (event.persisted) view();});
document.addEventListener("click",event=>{
  if (event.button!==0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
  const link=event.target.closest("a[href^='#']");
  if (link && link.hash===location.hash && readRoute(link.hash)) {
    event.preventDefault();
    view();
  }
});
// A user's own navigation wins if the initial preview is still loading.
for (const event of ["pointerdown","keydown","wheel","touchstart"]) {
  document.addEventListener(event,()=>{pendingRouteFocus=null;},{passive:true});
}
$("theme").onclick=()=>{
  const dark=document.documentElement.dataset.theme!=="dark";
  document.documentElement.dataset.theme=dark?"dark":"light";
  $("theme").setAttribute("aria-pressed",String(dark)); $("theme").textContent=dark?"浅色":"深色";
};
function dedicatedControl(key) {
  return (key==="verify" || key==="stop") && params.get("view")===key && routeName===key;
}
function last(array) { return array?.[array.length-1] || {}; }
const probeReasons={route_rejected:"系统路由拒绝连接",no_address:"未取得该地址族的目标地址",
  timeout:"连接超时",unavailable:"连接未成功",invalid_reply:"服务未返回有效出口地址"};
function egressView(h,key) {
  const observation=h.egress_probes?.[key], target=key==="claude_target";
  const scope=target?"体检进程 → claude.ai":key==="ipv6"?"体检进程 IPv6":"体检进程 IPv4";
  if (!observation) {
    const family=key==="ipv6"?"IPv6":"IPv4", p=h.profile||{};
    const fallback=!target && p.family===family && p.ip;
    const reason=h.sampled_at_utc?"旧记录未独立采样":"等待一键检测";
    return {value:fallback?p.ip:reason,ok:!!fallback,source:fallback?p.ip_source:null,
      time:fallback?h.sampled_at_utc:null,region:null,scope,status:fallback?"体检出口单次采样":reason,
      note:fallback?[p.ip_source,localDate(h.sampled_at_utc)].filter(Boolean).join(" · "):"点击一键检测获取独立样本"};
  }
  const ok=observation.status==="ok" && !!observation.ip;
  const reason=ok?"已取得出口回显":probeReasons[observation.status]||"未取得有效样本";
  const region=target && ok?observation.region:null;
  const value=ok?[observation.ip,region].filter(Boolean).join(" · "):reason;
  const note=[target?scope:null,observation.source,observation.at_utc?localDate(observation.at_utc):null].filter(Boolean).join(" · ");
  return {value,ok,source:observation.source,time:observation.at_utc,region,scope:observation.scope||scope,status:reason,note};
}
const bridgeRoles={user_before:"普通用户初测",admin:"管理员核验",user_after:"普通用户复测"};
const probeLayers={
  config:"探针配置",child_start:"启动探针进程",listener:"等待本地监听就绪",local_connect:"连接本地探针",
  proxy_connect:"等待代理 CONNECT 应答",target_tls:"目标 TLS 握手",target_response:"读取 HTTPS 出口应答",
  child_exit:"探针进程退出检查",egress:"核对代理出口",ordinary:"核对普通 HTTPS 出口",bridge:"原 VPN 代理",protocol:"进程间交接",
  bridge_auth:"桥接认证",bridge_doh:"通过原 VPN 加密解析",bridge_dial:"绑定原 VPN 连接目标",bridge_connect:"回送 CONNECT 应答"
};
const probeCodes={
  ok:"通过",pending:"等待结果",deadline:"总时限已到",timeout:"等待超时",refused:"连接被拒",reset:"连接被重置",
  denied:"权限被拒",proxy_auth:"代理认证失败",proxy_rejected:"代理拒绝连接",tls_cert:"证书校验失败",
  tls_error:"TLS 出错",http_status:"HTTP 响应状态异常",invalid_response:"应答无效",invalid_config:"探针配置无效",
  no_listener:"监听未就绪",exited:"进程提前退出",io:"读写失败",io_error:"读写失败",vpn_lost:"原 VPN 身份失效",
  exit_mismatch:"出口与基线不同",unconfirmed:"未取得有效证据"
};
const receiptCauses={bridge_error:"代理出口探针失败，报告未区分具体阶段",exit_mismatch:"出口与基线不同",
  ordinary_error:"普通出口核验失败",ordinary_reset:"普通出口连接被重置",owner_lost:"原 VPN 身份失效",
  capture_incomplete:"抓包证据不足，请查看各采集位置的计数与收尾",claude_leak:"采到可归属 Claude 的物理出站包",
  clear_dns:"采到明文 UDP 53 出站包",control_missing:"抓包缺少正向对照",claude_sample_missing:"窗口内缺少真实 Claude 请求",
  app_launch_unconfirmed:"未确认正式 Claude 由本轮验收启动",
  route_not_ready:"隔离路由未就绪",stop_precondition:"停止条件未满足",unknown:"报告未定位到具体阶段"};
function captureTeardownRows(streams) {
  return streams.filter(s=>s.teardown).map(s=>{
    const t=s.teardown;
    const masks={none:"均未屏蔽",int:"屏蔽 SIGINT",term:"屏蔽 SIGTERM",both:"两者均被屏蔽",unknown:"未取得"};
    const exit=[t.stop_requested?"已请求结束":"未请求结束",t.graceful_retry?"已重试正常退出":null,
      t.forced_kill?"已强制结束":null,Number.isInteger(t.returncode)?"退出码 "+t.returncode:"退出码未知",
      t.capture_launch_mask?"启动线程退出信号："+masks[t.capture_launch_mask]:null].filter(Boolean);
    const drained="标准输出 "+display(t.stdout_eof)+" · 标准错误 "+display(t.stderr_eof);
    const stats=[t.stats_error?"系统统计读取出错":null,t.counters_missing?"终值缺失":null,
      t.stderr_unrecognized?"未识别行 "+t.stderr_unrecognized:null].filter(Boolean);
    return [fact(s.role),exit.join(" · "),drained,stats.length?stats.join(" · "):s.captured!=null&&s.drops!=null?"已取得终值":"终值未知",
      display(t.before_window)+" / "+display(t.after_cutoff)];
  });
}
function nativePathEvidence(sample) {
  const path=sample.dns_path||{};
  const outcomes={sing_box_hijack:"本次原生查询命中 sing-box",tun_doh:"本次加密 DNS 经项目 TUN",
    unconfirmed:"已核查，路径证据不足",not_checked:"未执行加密 DNS 路径核查"};
  const reasons={invalid_probe:"探针的时间或接口身份无效",log_unavailable:"无法读取解析器日志",
    log_limit:"解析器日志超出采集上限",log_incomplete:"解析器日志不完整",
    request_unconfirmed:"未锁定本次系统查询",question_unconfirmed:"未锁定本次 A 查询和应答",
    task_unconfirmed:"未锁定对应的 HTTPS 任务",ambiguous:"多个事务或连接无法区分",
    socket_unconfirmed:"缺少本连接收发两侧的接口记录",socket_before_missing:"缺少本连接发送前的接口记录",
    socket_after_missing:"缺少本连接应答后的接口记录",interface_mismatch:"本次连接的接口与项目 TUN 不符",
    path_changed:"本次连接路径发生变化"};
  const sources=sample.native_doh_sources||{};
  if (sample.native_path_status==="tun_doh" && sources.live==="tun_doh")
    return outcomes.tun_doh+"（"+(sources.archive==="tun_doh"?"实时与归档均已核实":"实时日志已核实")+"）";
  if (sample.native_path_status==="unconfirmed" && reasons[sample.native_doh_evidence]) return reasons[sample.native_doh_evidence];
  return outcomes[sample.native_path_status] || (path.native_doh_on_tun===true?"加密 DNS 经项目 TUN":
    sample.dns_seen===true?"原生查询命中 sing-box":sample.dns_path?"旧报告未记录路径核查状态":"尚无路径采样");
}
function desktopRun(state) {
  const unavailable=state.assessment_scope==="unavailable";
  const a=unavailable||state.assessment_scope==="pending"?null:state.assessment;
  const waiting=state.assessment_scope==="pending";
  const current=a && state.assessment_scope==="current" && a.version===state.version;
  const label=unavailable?"本轮启动失败，未取得结束报告":waiting?"本轮尚无结束报告":a?(current?"本轮报告":"历史报告"):"尚无桌面报告";
  const run={label,verdict:label,first:null,arms:[],layers:[],condition:waiting?"待本轮报告":"尚无桌面验收"};
  if (!a && state.acceptance_progress?.kind==="macos_desktop_progress" &&
      state.acceptance_progress.version===state.version && state.acceptance_progress.workflow==="one_click") {
    const rows=workflowResults(state);
    run.progress=state.acceptance_progress;
    run.label="本轮阶段记录";
    run.condition=rows[0][1];
    run.verdict=rows[1][1];
    return run;
  }
  if (!a) return run;
  const verify=a.checks?.verify||{}, stop=a.checks?.stop||{};
  const beforeReady=["worker_not_started","exited_before_ready"].includes(a.phase);
  const previousFail=verify.status==="pass" && (verify.attempts||[]).some(attempt=>attempt.status==="fail");
  const previousStopFail=stop.status==="pass" && (stop.attempts||[]).some(attempt=>attempt.status==="fail");
  const verification=previousFail?"复测 PASS，曾有失败":beforeReady&&verify.status==="unobserved"?"未开始":status(verify.status);
  run.condition=(current?"":"历史 · ")+verification;
  const comparison=a.bridge_comparison;
  if (comparison) {
    const duration=ms=>Number.isInteger(ms)&&ms>=0?ms+" ms":"未记录";
    const seen=Array.isArray(comparison.arms)?comparison.arms:[];
    for (const [role,name] of Object.entries(bridgeRoles)) {
      const arm=seen.find(item=>item.role===role);
      if (!arm) { run.arms.push([name,"无执行记录"]);continue; }
      const reason=(probeLayers[arm.phase]||"未识别阶段")+" · "+(probeCodes[arm.code]||"原因未分类");
      const summary=arm.status==="fail"?reason:status(arm.status);
      run.arms.push([name,summary+" · "+duration(arm.elapsed_ms)]);
      if (role===comparison.first_failure && arm.status==="fail") run.first=name+" · "+reason;
      for (const event of arm.trace||[]) run.layers.push([name,"出口探针",probeLayers[event.phase]||"未识别阶段",probeCodes[event.code]||"原因未分类",duration(event.elapsed_ms)]);
      for (const event of arm.bridge||[]) run.layers.push([name,"原 VPN 代理",probeLayers[event.stage]||"未识别阶段",probeCodes[event.result]||"原因未分类",duration(event.elapsed_ms)]);
    }
  }
  if (comparison?.first_failure && !run.first) run.first="对照失败，阶段未记录";
  if (run.first || comparison?.status==="fail") run.verdict="启动未通过 · 建立项目 TUN 前";
  else if (a.phase==="worker_not_started") run.verdict="启动未通过 · 管理员进程未启动";
  else if (beforeReady) run.verdict="启动未通过 · 就绪前退出";
  else if (verify.status==="fail") run.verdict="10 秒断线验收未通过";
  else if (stop.status==="fail") run.verdict="停止恢复未通过";
  else if (previousFail) run.verdict="本轮验收曾失败，复测通过";
  else if (previousStopFail) run.verdict="本轮停止恢复曾失败，随后恢复通过";
  else if (a.phase==="exited_after_ready" && a.ready_at_utc && verify.status==="pass" && stop.status==="pass"
           && a.worker_exit_code===0 && a.launcher_exit_code===0 && (!comparison || comparison.status==="pass")
           && (a.workflow!=="one_click" || ["closed_owned","owned_wait"].includes(a.test_application)))
    run.verdict="PASS · 启动、10 秒验收和停止恢复均通过";
  else run.verdict="整轮未确认通过";
  return run;
}
function workflowConnection(plan, platform, preflight) {
  const c=plan?.connection;
  if (!c) return "";
  if (platform==="Darwin" && c.state==="tunnel_sampled" && c.proxy_candidates===0) {
    const stamp=preflight?.status==="pass" && preflight.at_utc ? "上次 VPN 预检通过 · "+localDate(preflight.at_utc)+"。":"已检测到活动隧道（尚未完成本轮布局预检）。";
    return stamp+"可用已有 VPN 验收，无需填写节点；启动时将先执行布局预检与复核。";
  }
  if (platform==="Windows" && c.state==="preflight_ready" && c.proxy_candidates===0) {
    return "已检测到可复用的 Windows 全隧道 VPN。无需填写节点；启动桌面隔离时将先验证出口并接管。";
  }
  if (c.proxy_candidates>0) return "已发现 "+c.proxy_candidates+" 个代理候选，启动时将验证所选连接。";
  return c.message||"尚未确认网络路径。";
}
function workflowResults(data) {
  const current=data.assessment_scope==="current" && data.assessment && data.assessment.version===data.version;
  const job=data.job||{};
  const progress=data.acceptance_progress;
  const live=progress?.kind==="macos_desktop_progress" && progress.version===data.version && progress.workflow==="one_click";
  if (!current && !live && job.action!=="acceptance") return [];
  const report=current?data.assessment:live?progress:{};
  const inFlight=live && job.status==="running";
  const checks=report.checks||{};
  const reasons={native_dns_unconfirmed:"系统 DNS 路径未确认",dns53_unconfirmed:"UDP 53 劫持未确认",
    verify_unconfirmed:"断线验收未确认通过",
    app_launch_expired:"测试启动信号超时",app_already_open:"已有 Claude 会话",app_launch_unconfirmed:"未确认本轮测试进程",
    claude_sample_missing:"缺少 Claude 拒绝样本",restore_unconfirmed:"未确认网络恢复到启动前状态",
    claude_leak:"检测到 Claude 直连",clear_dns:"检测到明文 DNS",capture_incomplete:"抓包证据不足"};
  function result(check, pending) {
    if (!check || ["incomplete","unobserved"].includes(check.status)) return pending;
    const attempts=check.attempts||[], cause=attempts[attempts.length-1]?.cause;
    return status(check.status)+(check.status==="fail" && reasons[cause]?" · "+reasons[cause]:"");
  }
  const pending=job.status==="running"?"待核验":"尚无本轮证据";
  let verify=result(checks.verify,inFlight && report.window_closed?"采样已结束，正在核对证据":pending);
  if (["app_launch_expired","app_already_open"].includes(report.app_launch) &&
      !verify.includes(reasons[report.app_launch])) verify+=" · "+reasons[report.app_launch];
  const stopPending=inFlight && report.waiting_for_exit?"等待 Claude 退出后自动恢复":
    inFlight && checks.stop?.status==="incomplete"?"正在核对恢复":inFlight?"尚未开始恢复":
    live?"恢复未确认 · 仅有阶段记录":pending;
  return [["本轮防泄漏",verify],["本轮网络恢复",result(checks.stop,stopPending)]];
}
function renderState() {
  const h=state.health||{}, p=h.profile||{}, runtime=h.runtime||{}, local=h.local||{}, dns=h.dns||{}, risk=h.risk||{}, device=h.claude_interfaces||{};
  const run=desktopRun(state), condition=run.condition;
  const progress=run.progress;
  const a=state.assessment||progress||{}, verify=a.checks?.verify||{}, stop=a.checks?.stop||{}, attempt=last(verify.attempts), sample=attempt.sample||{}, path=sample.dns_path||{}, plan=state.plan, session=state.session||{}, deps=state.deps||{};
  const localRows=[["系统时区",local.timezone],["与出口时区核对",local.timezone_check],["系统语言 / 地区",local.locale],["与出口国家核对",local.locale_check]];
  const runtimeRows=[["系统",runtime.system||state.platform],["架构",runtime.architecture],["Python",runtime.python||deps.python],["sing-box",runtime.sing_box_version||(deps.sing_box?"已定位":deps.sing_box===false?"未定位":null)]];
  const dnsRows=[["默认解析器",dns.servers],["采样判断",dns.assessment],...(dns.routes||[]).map(r=>[r.server,r.interface])];
  const v4=egressView(h,"ipv4"), v6=egressView(h,"ipv6"), target=egressView(h,"claude_target");
  const families=[["IPv4",v4],["IPv6",v6]];
  const familyRows=families.map(([name,v])=>[name+" 独立检测",[v.value,v.note].filter(Boolean).join(" · ")]);
  const targetRows=[["目标站回显",target.value],["目标报告的地区",target.region],["采样范围",target.scope],["来源",target.source],["采样时间",target.time?localDate(target.time):null],["状态",target.status]];
  const ipRows=[["公网地址",p.ip],["地址族",p.family],["采样来源",p.ip_source],["采样时间",localDate(h.sampled_at_utc)]];
  const ownerRows=[["国家 / 地区",[p.country_name,p.region].filter(Boolean)],["ASN",p.asn],["组织",p.org],["时区",p.timezone]];
  const receiptVersion=state.assessment?(a.version||"版本未记录"):"尚无桌面收据";
  const receiptEnd=a.ended_utc?localDate(a.ended_utc):state.assessment?"结束时间未记录":"尚无桌面收据";
  const receiptLabel=state.assessment?run.label+" "+receiptVersion+" · 结束 "+receiptEnd:run.label;
  const streams=sample.streams || (sample.capture?[sample.capture]:[]);
  const streamRows=streams.map(s=>[fact(s.role),display(s.samples)+" / "+display(s.captured),s.drops,s.unknown,display(s.leaks)+" / "+display(s.clear_dns)]);
  const teardownRows=captureTeardownRows(streams), nativeText=nativePathEvidence(sample);
  const pathRows=[["断线窗口",condition],["Claude 请求命中拒绝",sample.claude_rejects],["原生 DNS 回调",fact(path.native_result)],["原生 DNS 路径",nativeText],["独立 UDP 53 应答",fact(path.udp53_result)],["UDP 53 劫持记录",path.udp53_hijack]];
  const interfaceRows=Object.entries(device.interfaces||{}).map(([name,c])=>[name,"TCP "+display(c.tcp)+" · UDP "+display(c.udp)]);
  const windows=state.platform==="Windows";
  const nodeStatus={configured:"已读取配置，代理连通性待验证",placeholder:"仅校验了示例模板，本地优化可用",invalid:"节点配置无效，本地优化可用"}[h.desktop_preflight?.node_config];
  const connection=plan?.connection;
  if (windows) write("vpn-check","重新读取本机连接");
  const canTryVPN=state.platform==="Darwin" && connection?.state==="tunnel_sampled" && connection.proxy_candidates===0;
  const connectionRows=connection?[["本机网络路径",connection.message],["独立代理候选",canTryVPN?"0 个，可使用已连接的 VPN":connection.proxy_candidates==null?"未能完整读取":connection.proxy_candidates+" 个可进一步验证"+(connection.proxy_scan==="partial"?"（部分配置未能读取）":"")]]:[];
  const preflightRows=windows&&nodeStatus?[["最近体检 · 节点",nodeStatus],["最近体检 · 网络操作","仅检测，未启动隔离"]]:[];
  const history=state.history||[];
  write("stamp",["当前工作台 "+(state.version||"版本未记录"),h.sampled_at_utc?localDate(h.sampled_at_utc):"本机尚无体检报告"].filter(Boolean).join(" · "));
  $("overview").replaceChildren();
  for (const [family,v] of families) metric("公网 "+family,v.value,v.note,v.ok?"good":"",!v.ok||family==="IPv6");
  metric("Claude 目标探针出口与地区",target.value,target.note,target.ok?"good":"",true);
  metric("Claude 断线验收",condition,receiptLabel,verify.status==="fail"?"warn":verify.status==="pass"?"good":"",true);
  metric("网络归属",p.asn||p.org,p.org||"等待 IP 画像",p.asn?"good":"",true);
  metric("Claude 网卡连接",interfaceRows.length?interfaceRows.map(row=>row[0]).join(" · "):"—",device.status||"等待本机接口快照","",true);
  kv("overview-routes",[ipRows[0],["IP 风险",risk.label],["判定依据",risk.reasons]]);
  kv("overview-endpoints",[["体检进程访问 claude.ai",target.value],["原生 DNS 路径",nativeText],["断线验收",condition]]);
  kv("overview-environment",[...connectionRows,runtimeRows[0],runtimeRows[2],localRows[0],...preflightRows,["浏览器独立采样","当前后端未采集"]]);
  kv("overview-geo",ownerRows);
  kv("overview-quality",[["IP 风险",risk.label],["近期断线验收",condition],["停止恢复",progress?run.verdict:status(stop.status)]]);
  kv("overview-history",[ipRows[2],ipRows[3],["已保存报告",history.length]]);
  write("ip-headline",p.ip||"尚无公网出口样本");
  write("ip-purity-value",risk.label); write("ip-purity-caption",risk.reasons||"等待本机风险判定");
  kv("ip-purity-facts",[["判定依据",risk.reasons],["数据范围",risk.notes]]);
  write("ip-native-value","未知"); write("ip-native-caption","当前检测器没有独立原生 IP 数据源。");
  kv("ip-native-facts",[["已取得",p.org?[p.asn,p.org].filter(Boolean):null]]);
  kv("ip-score-comparison",[["风险判定",risk.label],["组织来源",p.profile_source],["黑名单信用评分","未采集"]]);
  kv("ip-summary-status",[...ipRows,...familyRows]);kv("ip-summary-owner",ownerRows);kv("ip-summary-type",[["分类",risk.label],["依据",risk.reasons]]);
  kv("ip-routing-evidence",[["ASN",p.asn],["BGP 历史","未采集"]]);
  kv("ip-source-evidence",[["出口来源",p.ip_source],["画像来源",p.profile_source],["采集缺口",p.errors?.length?p.errors:p.ip?"此次报告没有列出错误":null]]);
  kv("ip-type-source-evidence",[["网段与组织名",risk.reasons],["可用数据",risk.notes]]);
  kv("attributes",[...ipRows,...familyRows,...ownerRows]); kv("reach",[...targetRows,["桌面实际拒绝命中",sample.claude_rejects]]);
  kv("dns",dnsRows);kv("resolver-facts",[...pathRows,["浏览器单独 DNS 路径","未采集"]]);kv("network-lists",[["风险等级",risk.label],["依据",risk.reasons],["数据限制",risk.notes]]);
  const otherControl=(dedicatedControl("verify")||dedicatedControl("stop"))&&!session.owns;
  const mac=/Darwin|macOS/i.test(state.platform||"");
  const planReady=!!plan?.id && Array.isArray(plan.files);
  const needsRepair=!!(planReady && plan.files.length && !session.active && !otherControl);
  const manual=$("manual-controls");
  $("acceptance-actions").hidden=!mac || otherControl || dedicatedControl("verify") || dedicatedControl("stop");
  if ((!mac && manual.dataset.platform!==state.platform) || dedicatedControl("verify") || dedicatedControl("stop")) manual.open=true;
  if (session.owns && session.active && state.job?.action==="acceptance" && state.job.status==="error") manual.open=true;
  manual.dataset.platform=state.platform||"";
  const job=state.job||{};
  const feedbackHost=$("desktop-panel").hidden ? ($("full-detection").hidden ? null : $("full-detection")) : $("session-progress");
  if (feedbackHost) {
    if ($("job-feedback").parentElement!==feedbackHost) feedbackHost.append($("job-feedback"));
  } else {
    const hero=$("workspace").firstElementChild;
    if ($("job-feedback").previousElementSibling!==hero) hero.after($("job-feedback"));
  }
  const configSummary=!planReady ? (job.action==="preview" && job.status==="error" ? "配置检查未完成。" : "正在自动检查本机配置…") :
    !plan.scanned?.length ? "未发现受支持的 Claude 配置文件，无需修改。" :
    plan.files.length ? "有 "+plan.files.length+" 个文件列入修复方案，可核对下方差异。" : "已检查本机 Claude 配置，无需修改。";
  write("workflow-config",configSummary);
  const connectionText=workflowConnection(plan,state.platform,state.vpn_preflight);
  $("workflow-connection").hidden=!connectionText;
  if (connectionText) write("workflow-connection",connectionText);
  kv("workflow-results",workflowResults(state));
  $("session-plan").hidden=!needsRepair;
  showEdits($("session-plan-files"),needsRepair?plan.files:[]);
  write("session-start",needsRepair?"按此方案优化并启动隔离":"启动桌面隔离");
  $("session-start").className=windows?"button":"theme";
  write("session-acceptance",needsRepair?"一键检测并修复优化":"一键检测并优化");
  const planDescription=needsRepair?" session-plan-scope session-plan-files":"";
  $("session-start").setAttribute("aria-describedby","manual-scope"+planDescription);
  $("session-acceptance").setAttribute("aria-describedby","session-scope"+planDescription);
  const stepIntro=needsRepair?"配置体检与备份修复":"确认配置无需改动";
  write("session-scope",otherControl?(mac?"此窗口未持有原会话的控制权限。重新打开入口 3 可连接仍在运行的原工作台后台。若原后台已退出且隔离仍在运行，请先按 ⌘Q 退出 Claude，再按 README 的独立恢复说明操作。":"此窗口会核实已有隔离实例的身份。验收会拒绝 Claude 请求 10 秒；停止会撤销该实例并核对默认路由与 DNS。"):
    (mac?"点击一次即可自动完成："+stepIntro+"、公网/DNS 与 VPN 体检、macOS 弹窗一次授权隔离并启动 Claude、10 秒断线防泄漏验证，随后自动退出本轮 Claude 并恢复原网络。请保持原 VPN 在线。":
    windows?(connection?.can_preflight && connection?.proxy_candidates===0?"已检测到可复用的 Windows 活动 VPN。请在下方手动启动隔离、执行 10 秒断线验收并恢复原网络。":"Windows 桌面隔离支持复用全隧道 VPN 或验证代理连接，请在下方手动启动、验收与恢复。"):"本机可使用环境体检。桌面隔离支持 macOS 和 Windows。"));
  let hint=otherControl?(mac?"请使用启动本轮隔离的工作台。":"验收前先在 Claude 加载在线内容，停止前请完全退出 Claude。"):session.active?(windows?"上次启动已通过隔离进程认证，可点「10 秒断线验收」核对实际保护。":"手动隔离已就绪，可在下方继续验收或恢复。"):mac?"Claude 已打开时，请先保存工作并退出；验收期间请保持测试窗口空闲。":"保存工作并从系统托盘完全退出 Claude，然后点「启动桌面隔离」并按 UAC 提示授权。工作台会重新打开 Claude。";
  if (!mac && !windows) hint="";
  if (windows && connection?.proxy_candidates===0 && !connection?.can_preflight && !session.active && !otherControl) hint=connection?.state==="full_unverified"?(connection?.message || "已检测到第三方全隧道 VPN，但严格接管条件尚未满足。请先退出 Claude，核对网络与连接设置，或展开导入代理节点。"):"本轮没有可供 Windows 隔离验证的代理。可以展开「手动隔离与连接设置」检测或导入连接。";
  if (windows && connection?.proxy_candidates===0 && connection?.can_preflight && !session.active && !otherControl) hint="已识别可复用的活动 VPN。请保存并从系统托盘完全退出 Claude，再点「启动桌面隔离」并按 UAC 提示授权。";
  if (!planReady && !otherControl && !session.active) hint=job.status==="error"?"请在下方「配置详情与备份」重新读取配置。":"";
  if (planReady && (mac||windows) && !deps.sing_box && !session.active) hint="桌面隔离需要 sing-box。"+(deps.install||"请先安装后重新打开工作台。");
  if (job.action!=="preview" && job.status==="running") {
    if (job.prompt?.message) hint=job.prompt.message;
    else if (job.action==="acceptance") {
      const rawLines=job.text||[];
      const authPending=rawLines.some(t=>/系统弹窗|授权|管理员/.test(t));
      hint=progress?.waiting_for_exit?"阶段 4/4：正在等待测试用 Claude 退出并自动恢复原网络（若需手动中止可展开下方「手动隔离与连接设置」点「停止与恢复」）…":
        progress?.window_closed?"阶段 3/4：10 秒断线采样已结束，正在核对 DNS 加密路径与抓包防泄漏证据…":
        session.active?"阶段 2/4：隔离已就绪，正在启动测试用 Claude 并进行 10 秒断线防泄漏检测…":
        authPending?"阶段 1/4：请在 macOS 系统弹窗中完成一次管理员授权…":
        rawLines.slice(-1)[0] || "阶段 1/4：正在执行配置体检、公网出口/DNS 检测与 VPN 预检…";
    } else {
      hint=job.text?.slice(-1)[0] || (actionNames[job.action]||"任务")+"中…";
    }
  }
  if (job.status==="error" && job.last_error) hint=job.last_error;
  if (["acceptance","start","verify","stop"].includes(job.action)) {
    if (job.status==="error") hint=job.last_error||"此操作未完成，请查看工作台记录。";
    else if (job.action==="verify" && job.status==="done") hint=(job.text||[]).filter(line=>/^(?:PASS|FAIL)\b/.test(line)).pop() || "验收窗口已结束。";
    if (job.action==="verify" && job.status==="done" && session.active) hint+=(mac?" 请按 ⌘Q 完全退出 Claude":" 请完全退出 Claude")+"，再点「停止与恢复」。";
    if (job.action==="stop" && job.status==="done") hint=job.text?.slice(-1)[0] || "停止任务已结束，请查看本次桌面收据。";
    if (job.action==="acceptance" && job.status==="done") hint=run.verdict;
  }
  if ($("session-hint").textContent!==hint) write("session-hint",hint);
  kv("session-detail",[["本工作台隔离会话",otherControl?(mac?"此窗口未持有会话":"此窗口尚未确认会话，系统会核实"):session.active?(windows?"已收到本轮 Windows TUN 启动确认":session.owns?"已启动，本页可管理":"已检测到其他会话"):"本窗口未持有活动会话"],
    ...connectionRows,...preflightRows,
    ["报告范围",receiptLabel],...(state.assessment?[["整轮结果",run.verdict],...(run.first?[["首次对照失败",run.first]]:[]),["10 秒断线验收",condition],["停止恢复",status(stop.status)]]:[])]);
  $("bridge-detail").hidden=!run.arms.length;
  kv("bridge-arms",run.arms);
  cells("bridge-stages",run.layers,5,"报告尚无可归属的分阶段样本");
  $("receipt-detail").hidden=!state.assessment;
  write("receipt-caption",run.label+" · DNS 与物理网卡样本");
  const ownedApp={closed_owned:"已确认本次进程，并已正常退出",owned_wait:"已确认本次进程，等待正常退出",unconfirmed:"未确认本次应用进程",unobserved:"无执行记录"};
  kv("receipt-facts",[["报告版本",receiptVersion],...(a.workflow==="one_click"?[["测试用 Claude",ownedApp[a.test_application]||"未确认"]]:[]),["开始",localDate(a.started_utc)],["就绪",localDate(a.ready_at_utc)],...pathRows,["失败原因",run.first||receiptCauses[a.failure_cause]||(a.failure_cause?fact(a.failure_cause):"报告未列出")],["结束",localDate(a.ended_utc)],["停止恢复",status(stop.status)]]);
  cells("stream-rows",streamRows,5,"尚无可用的物理网卡采样");
  $("capture-teardown").hidden=!teardownRows.length;
  cells("teardown-rows",teardownRows,5);
  kv("local-check",localRows);kv("runtime-check",runtimeRows);kv("process-observation",[["状态",device.status],...interfaceRows]);
  kv("deps",[...runtimeRows,["安装指引",deps.install]]);
  kv("settings-facts",[["本机服务",state.mode],["版本",state.version],["已保存报告",history.length]]);
  const repair=$("quick-repair");
  if (repair.dataset.page!==currentPage) {
    repair.dataset.page=currentPage;
    repair.open=currentPage==="claude" && (routeName==="optimize" || !!plan?.files?.length);
  }
  if (!planReady && job.action==="preview" && job.status==="error") repair.open=true;
  $("repair-grant").hidden=!plan?.files?.length;
  $("repair-rollback").hidden=!plan?.rollback || !plan.restore_files?.length;
  $("plan-detail").hidden=!plan?.files?.length && !plan?.restore_files?.length;
  const planRows=plan?[["已扫描文件",plan.scanned?.length?plan.scanned:"没有发现受支持的本地配置"],["待修改文件",(plan.files||[]).length],["最近备份",plan.rollback?"可回滚":"没有可回滚事务"]]:[["当前状态","尚未生成本次预览"]];
  const retainedRows=(plan?.retained_proxies||[]).map(f=>["保留的代理设置 · "+f.name,(f.fields||[]).join("、")]);
  kv("repair-preview",[...connectionRows,...planRows,...retainedRows]);write("quick-repair-description",!plan?"等待读取本地配置。":plan.files?.length?"请核对下方差异。点击授权后将备份原始文件，移除所列字段并校验写入结果。":"无需修改。");
  showPlan($("plan-files"),plan);
  const resolution=$("resolution-items"); resolution.replaceChildren();
  [[risk.label,"#ip","查看 IP 证据"],[plan?plan.files?.length?"本地配置存在待优化字段":"当前预览无需修改":"等待配置扫描","#optimize","查看本机方案"],[condition,"#protection","查看桌面验收"]].forEach(([v,href,txt])=>{
    const p=elem("p"),link=elem("a",txt);link.href="#page="+readRoute(href);p.append(document.createTextNode(display(v)+" · "),link);resolution.append(p);
  });
  cells("optimization-assessment-rows",[["配置冲突","受支持的 Claude 配置",plan?plan.files.length+" 个文件有差异":"尚未预览"],["原始字节备份","最近配置事务",plan ? plan.rollback?"可回滚":"没有可回滚事务":"尚未预览"],["桌面隔离与恢复","实际 Claude 请求与系统快照",condition]],3);
  renderHistory(); renderCoverage(); renderChart(); renderJob(); renderPreview();
  syncButtons();
  placeRouteFocus();
}
function showEdits(node,files) {
  node.replaceChildren();
  for (const file of files) {
    const item=elem("article"), ul=elem("ul");
    (file.fields||[]).forEach(k=>ul.append(elem("li","移除 "+display(k))));
    item.append(elem("h3",file.name),ul,elem("p","原始 SHA-256  "+display(file.before),"hash"),elem("p","变更后 SHA-256  "+display(file.after),"hash")); node.append(item);
  }
}
function showPlan(node,plan) {
  showEdits(node,plan?.files||[]);
  if (!plan?.files?.length) node.append(elem("p",plan?"此次预览没有配置差异":"等待读取配置。"));
  for (const file of plan?.restore_files||[]) {
    const item=elem("article");
    item.append(elem("h3","回滚将恢复 "+file.name),elem("p","修改后 SHA-256  "+display(file.after),"hash"),elem("p","恢复目标 SHA-256  "+display(file.before),"hash")); node.append(item);
  }
  if (plan && openedPreview!==plan.id) {
    openedPreview=plan.id;
    $("plan-detail").open=!!(plan.files?.length || plan.restore_files?.length);
  }
}
function renderPreview() {
  const plan=state.plan, job=state.job||{}, node=$("repair-feedback");
  const running=sendingPreview||(job.action==="preview"&&job.status==="running");
  let message="";
  if (running) message="正在读取配置并计算差异…";
  else if (previewError || (job.action==="preview" && job.status==="error"))
    message="预览失败 · "+(previewError||job.last_error||"请重新检测");
  else if (["apply","rollback"].includes(job.action))
    message=job.last_error||job.text?.slice(-1)[0]||(job.status==="running"?actionNames[job.action]+"中…":"");
  else if (plan?.source==="preview") {
    const count=(plan.files||[]).reduce((n,f)=>n+(f.fields||[]).length,0);
    const ended=new Date(plan.completed_at_utc);
    const stamp=localDate(plan.completed_at_utc)+(Number.isFinite(ended.valueOf())?"."+String(ended.getMilliseconds()).padStart(3,"0"):"");
    message="预览完成 · "+stamp+" · 已扫描 "+plan.scanned.length+" 个文件，发现 "+count+" 个冲突字段。"+
      (count?"请查看下方差异。":"无需修改。");
  }
  node.hidden=!message;
  if (node.textContent!==message) node.textContent=message;
  write("repair-now",running?"正在读取…":"重新读取配置");
}
function renderJob() {
  const j=state.job||{};
  const labels={idle:"工作台就绪",running:"执行中",done:"已结束",error:"失败"};
  write("detection-status",j.action?(actionNames[j.action]||j.action)+" · "+(labels[j.status]||display(j.status))+(j.status==="error"&&j.last_error?" · "+j.last_error:""):"仅做只读联网体检（不改配置、不启隔离），或点上方主按钮一键检测并优化。");
  $("detection-details").hidden=!j.text?.length;
  $("panel-stages").replaceChildren(...(j.text||[]).map(line=>elem("li",line)));
  const prompt=j.prompt||null, nextId=prompt?String(prompt.id):"";
  $("panel-prompt").hidden=!prompt;
  if (prompt) {
    write("prompt-message",prompt.message);
    if (showingPrompt!==nextId) { $("panel-answer").value=""; $("panel-answer").focus(); }
  }
  showingPrompt=nextId;
}
function renderCoverage() {
  const h=state.health||{}, a=state.assessment||{}, plan=state.plan, s=last(a.checks?.verify?.attempts).sample||{}, p=h.profile||{};
  const rows=[
    ["公网 IPv4","网络与代理",egressView(h,"ipv4").value,egressView(h,"ipv4").note],["公网 IPv6","DNS / IPv6",egressView(h,"ipv6").value,egressView(h,"ipv6").note],["claude.ai 目标回显","Claude 环境",egressView(h,"claude_target").value,egressView(h,"claude_target").note],["系统 DNS","DNS / IPv6",h.dns?.assessment,h.dns?.servers],
    ["IP 类型与风险","IP 公开资料",h.risk?.label,h.risk?.reasons],["时区 / 区域一致性","Claude 环境",h.local?.timezone_check,h.local?.locale_check],
    ["Claude 接口归属","Claude 环境",h.claude_interfaces?.status,localDate(h.claude_interfaces?.sampled_at_utc)],
    ["TLS 与代理字段","TLS 与证书",plan?plan.files?.length+" 个文件有差异":null,"由本机配置预览复核"],
    ["断线时的真实请求","安全与权限",status(a.checks?.verify?.status),numeric(s.claude_rejects)?"拒绝 "+s.claude_rejects+" 次":null],
    ["UDP 53 劫持","DNS / IPv6",s.dns_path?.udp53_hijack,fact(s.dns_path?.udp53_result)],
    ["WebRTC / 浏览器","WebRTC / 浏览器","未接入","开源后端未采集浏览器 STUN 观测"]];
  const cats=["全部检测","网络与代理","DNS / IPv6","WebRTC / 浏览器","TLS 与证书","IP 公开资料","Claude 环境","安全与权限"];
  $("categories").replaceChildren(...cats.map(name=>{
    const b=elem("button",name); b.type="button"; b.setAttribute("aria-pressed",String(name===currentCategory)); b.hidden=!name.includes($("category-search").value.trim()); b.onclick=()=>{currentCategory=name;renderCoverage()};return b;
  }));
  const q=$("coverage-search").value.trim().toLowerCase();
  const filtered=rows.filter(r=>(currentPage==="rules" || currentCategory==="全部检测"||r[1]===currentCategory) && r.map(display).join(" ").toLowerCase().includes(q));
  cells("coverage-rows",filtered,4,"没有符合条件的检测项目"); write("coverage-caption",filtered.length+" 项 · 当前后端与实测范围");
}
["category-search","coverage-search"].forEach(id=>$(id).addEventListener("input",renderCoverage));
function typeOfReport(item) {
  const k=item.kind||"";
  return k.includes("desktop")?"desktop":k.includes("vpn")?"vpn":k==="health"||k==="environment"||k==="health_report"||k==="health_check"?"health":k;
}
const typeNames={health:"环境体检",desktop:"桌面验收",vpn:"VPN 预检",macos_acceptance_review:"验收复核"};
function renderHistory() {
  const filter=$("history-filter").value;
  const items=(state.history||[]).filter(item=>!filter||filter===typeOfReport(item));
  write("history-status","当前显示 "+items.length+" 份本地报告");
  const tb=$("history-rows");tb.replaceChildren();
  if (!items.length) { cells("history-rows",[],4,"暂无该类型的报告");return; }
  items.forEach(item=>{
    const tr=elem("tr"), action=elem("button","下载 JSON","theme");
    action.addEventListener("click",()=>downloadReport(item.name).catch(e=>feedback(e.message)));
    [localDate(item.time),typeNames[typeOfReport(item)]||item.kind,status(item.status)].forEach(val=>tr.append(elem("td",val)));
    const td=elem("td");td.append(action);tr.append(td);tb.append(tr);
  });
}
$("history-filter").onchange=renderHistory;
function saveBlob(blob,name) {
  const url=URL.createObjectURL(blob), a=elem("a");
  a.href=url;a.download=name;document.body.append(a);a.click();a.remove();
  setTimeout(()=>URL.revokeObjectURL(url),1000);
}
async function downloadReport(name) {
  if (!name) throw Error("请先生成本机报告。");
  const res=await api("/api/report?name="+encodeURIComponent(name));
  saveBlob(await res.blob(),String(name).split(/[\\/]/).pop());
}
const exportNames={share:"下载脱敏摘要",private:"下载完整 JSON",visual:"保存本页 HTML"};
$("export-scope").onchange=()=>write("export-report",exportNames[$("export-scope").value]);
$("export-report").onclick=async()=>{
  const kind=$("export-scope").value;
  try {
    if (kind==="private") {
      if (!state.history?.length) throw Error("尚无可下载的本机报告。");
      await downloadReport(state.history[0].name);
    } else if (kind==="share") {
      const a=state.assessment||{}, h=state.health||{};
      const out={version:state.version,health_sampled_at:h.sampled_at_utc||null,risk_level:h.risk?.level||null,desktop_version:a.version||null,desktop_ended_at:a.ended_utc||null,verify:a.checks?.verify?.status||null,stop:a.checks?.stop?.status||null};
      saveBlob(new Blob([JSON.stringify(out,null,2)],{type:"application/json"}),"claude-care-summary.json");
    } else {
      const copy=document.documentElement.cloneNode(true);
      copy.querySelectorAll("script,form,dialog,button,input,select,label,aside,[hidden],#full-detection").forEach(el=>el.remove());
      copy.querySelectorAll("a").forEach(el=>el.removeAttribute("href"));
      const layout=copy.querySelector(".shell");if(layout) layout.className="";
      saveBlob(new Blob(["<!doctype html>\n",copy.outerHTML],{type:"text/html;charset=utf-8"}),"claude-care-"+currentPage+".html");
    }
    feedback("");
  } catch(e){feedback(e.message);}
};
function renderChart() {
  const a=state.assessment||{};
  const attempts=a.checks?.verify?.attempts||[], selected=$("monitor-series").value;
  const points=attempts.flatMap((attempt,i)=>{
    const s=attempt.sample;
    if (!s) return [];
    const streams=(s.streams || (s.capture?[s.capture]:[])).filter(st=>["physical","vpn_outer","other_physical"].includes(st.role));
    let count=s.claude_rejects;
    if (selected!=="claude_rejects") {
      const key=selected==="packets"?"samples":"drops";
      count=streams.length && streams.every(st=>numeric(st[key])) ? streams.reduce((n,r)=>n+r[key],0):null;
    }
    return numeric(count)?[{count,when:attempt.ended_utc||attempt.started_utc,order:i+1,status:attempt.status}]:[];
  });
  const svg=$("monitor-chart");svg.replaceChildren();svg.hidden=!points.length;$("chart-empty").hidden=!!points.length;
  write("monitor-status",a.ended_utc?"最近桌面收据 · "+localDate(a.ended_utc):"等待桌面验收记录");
  const range=$("monitor-sample");range.max=Math.max(points.length-1,0);range.disabled=points.length<2;
  const idx=plotChoice===null?Math.max(points.length-1,0):Math.min(plotChoice,Math.max(points.length-1,0));range.value=idx;
  const p=points[idx];$("monitor-latest").disabled=!p;
  write("monitor-sample-time",p?localDate(p.when):"尚无采样");
  kv("monitor-results",p?[["验收窗口",p.order],[$("monitor-series").selectedOptions[0].textContent,p.count],["窗口判定",status(p.status)]]:[["采样状态","等待有数值的桌面验收记录"]]);if (!p) return;
  svg.setAttribute("viewBox","0 0 900 220");
  const draw=(tag,attrs,text)=>{
    const el=document.createElementNS(svgNS,tag);
    for (const [key,v] of Object.entries(attrs))el.setAttribute(key,String(v));
    if (text!==undefined)el.textContent=text;svg.append(el); return el;
  };
  const max=Math.max(...points.map(v=>v.count),1), gap=Math.max(1,points.length), step=820/gap;
  draw("path",{d:"M55 12V180H885",stroke:"var(--line)",fill:"none"});
  draw("text",{x:10,y:23},String(max));draw("text",{x:22,y:182},"0");
  points.forEach((pt,i)=>{
    const x=55+step*(i+.5), h=(pt.count/max)*136;
    draw("rect",{x:x-Math.min(20,step*.36),y:180-Math.max(h,1),width:Math.min(40,step*.72),height:Math.max(h,1),rx:3,fill:i===idx?"var(--accent)":"var(--muted)"});draw("text",{x,y:Math.max(16,172-h),"text-anchor":"middle"},String(pt.count));draw("text",{x,y:202,"text-anchor":"middle"},"窗口 "+pt.order);
  });
}
$("monitor-series").onchange=()=>{plotChoice=null;renderChart()};$("monitor-sample").oninput=e=>{plotChoice=Number(e.target.value);renderChart()};$("monitor-latest").onclick=()=>{plotChoice=null;renderChart()};
function actionAllowed(key) {
  if (!healthy||busy) return false;
  const job=state.job||{}, ses=state.session||{}, plan=state.plan;
  if (job.status==="running") {
    const waitingExit = state.acceptance_progress?.kind==="macos_desktop_progress" && state.acceptance_progress?.waiting_for_exit===true;
    if (!(key==="stop" && job.action==="acceptance" && ses.active && ses.owns && waitingExit)) return false;
  }
  if (key==="apply")return !!(plan?.id&&plan.files?.length&&!ses.active);
  if (key==="rollback")return !!(plan?.id&&plan.rollback&&plan.restore_files?.length&&!ses.active);
  if (key==="start" || key==="acceptance")return (key!=="acceptance" || state.platform==="Darwin") && !ses.active && !dedicatedControl("verify") && !dedicatedControl("stop") && !!state.deps?.sing_box && !!plan?.id && Array.isArray(plan.files);
  if (key==="verify"||key==="stop")return !!(ses.active&&ses.owns) || (state.platform==="Windows" && dedicatedControl(key));
  if (key==="vpn_check") return !ses.active && /Darwin|macOS|Windows/i.test(state.platform||"");
  if (key==="setup")return !ses.active;
  return true;
}
function syncButtons() {
  all("[data-action]").forEach(b=>{ b.disabled=!actionAllowed(b.dataset.action); });
  $("prompt-send").disabled=busy||!healthy||!state.job?.prompt;
  $("export-report").disabled=!healthy||(!state.health&&!state.assessment);
}
async function action(body) {
  if (busy) return;
  busy=true;feedback("");previewError="";sendingPreview=body.action==="preview";renderPreview();syncButtons();
  try {
    await api("/api/action",body);
    await refresh(true);
  } catch(err){ feedback(err.message); if(sendingPreview) previewError=err.message; }
  finally { sendingPreview=false;busy=false;renderPreview();syncButtons(); }
}
function activate(key) {
  if (!actionAllowed(key)) return;
  if (key==="vpn_check" && state.platform==="Windows") key="preview";
  const body={action:key};
  if (["apply","rollback","acceptance","start","verify","stop"].includes(key)) body.confirmed=true;
  if (key==="apply" || key==="rollback" || key==="acceptance") body.plan_id=state.plan.id;
  if ((key==="start" || key==="acceptance") && state.plan?.files?.length) body.apply_plan_id=state.plan.id;
  action(body);
}
all("[data-action]").forEach(b=>b.addEventListener("click",()=>activate(b.dataset.action)));
$("panel-prompt").addEventListener("submit",ev=>{
  ev.preventDefault();
  const prompt=state.job?.prompt;
  if (!prompt || String(prompt.id)!==showingPrompt || !healthy || busy) return;
  const value=$("panel-answer").value.trim();
  $("panel-answer").value="";
  action({action:"answer",prompt_id:prompt.id,value});
});
async function refresh(force=false) {
  const seq=++fetchSerial;
  try {
    const next=await (await api("/api/state")).json();
    if(seq!==fetchSerial)return;
    if(!next || !next.job || !next.session)throw Error("本机控制台返回的状态不完整。");
    const changed=JSON.stringify(next), recovered=!healthy;
    healthy=true;
    if (force||recovered||changed!==lastRevision) { state=next;lastRevision=changed;renderState(); }
    if (recovered) feedback("");
  } catch(e) {
    if(seq!==fetchSerial)return;
    healthy=false;if(sendingPreview) previewError=e.message;syncButtons();feedback(e.message+" 页面保留上次读到的结果。");write("detection-status","本机会话未连接");
  }
}
view();syncButtons();
(async function poll() {
  await refresh();setTimeout(poll,document.hidden?3000:1000);
})();

</script>
</body></html>
'''


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit("启动窗口已关闭，请检查当前系统网络")
    except (OSError, ValueError, RuntimeError, EOFError, subprocess.SubprocessError, http.client.HTTPException) as exc:
        sys.exit(f"FAIL — {exc}")
