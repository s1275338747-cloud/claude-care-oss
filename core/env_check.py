"""Read-only diagnostics and the macOS PKTAP observation window."""

from contextlib import contextmanager, ExitStack
from dataclasses import dataclass, field
import base64
import csv
import ctypes
import datetime
from functools import lru_cache
import http.client
import io
import ipaddress
import json
import locale
import os
from pathlib import Path
import platform
import queue
import re
import secrets
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

import config_builder
import runtime
from config_builder import APP, DOH_IP


ROOT = Path(__file__).resolve().parent.parent
NETWORK_ERRORS = (OSError, ValueError, http.client.HTTPException)


def binary():
    return runtime.find_sing_box()


def read_cmd(*args):
    return subprocess.check_output(args, stderr=subprocess.DEVNULL, text=True, timeout=5)


def resolver_view():
    return read_cmd("/usr/sbin/scutil", "--dns").strip()


def default_resolvers(view):
    # scutil prints the ordinary resolver list first; scoped lists follow it.
    first = re.search(r"^resolver #1\s*\n(.*?)(?=^resolver #|^DNS configuration|\Z)",
                      view, re.M | re.S)
    addresses = re.findall(r"nameserver\[\d+\]\s*:\s*(\S+)", first[1]) if first else []
    if not addresses:
        raise RuntimeError("无法确认系统默认 DNS 服务器")
    return addresses


def confirm_routes(tun):
    addresses = [DOH_IP, "2606:4700:4700::1111", *default_resolvers(resolver_view())]
    for value in dict.fromkeys(addresses):
        ip = ipaddress.ip_address(value.split("%", 1)[0])
        result = read_cmd("/sbin/route", "-n", "get", "-inet6" if ip.version == 6 else "-inet", value)
        if not re.search(r"^\s*interface:\s*" + re.escape(tun) + r"\s*$", result, re.M):
            raise RuntimeError(f"系统默认 DNS 或公网 IPv{ip.version} 选路未进入本实例 TUN")


def system_timezone():
    if platform.system() == "Windows":
        try:
            return read_cmd("tzutil", "/g").strip()
        except (OSError, subprocess.SubprocessError):
            pass
    else:
        path = Path("/etc/localtime").resolve().as_posix()
        for marker in ("/zoneinfo/", "/zoneinfo.default/"):
            if marker in path:
                return path.split(marker, 1)[1]
    return datetime.datetime.now().astimezone().tzname()


def system_language():
    try:
        if platform.system() == "Darwin":
            return read_cmd("/usr/bin/defaults", "read", "-g", "AppleLocale").strip()
        if platform.system() == "Windows":
            buf = ctypes.create_unicode_buffer(85)
            if ctypes.windll.kernel32.GetUserDefaultLocaleName(buf, len(buf)):
                return buf.value
    except (OSError, AttributeError, subprocess.SubprocessError):
        pass
    return locale.getlocale()[0]


def request_json(url):
    # Use the check process's ordinary network route, ignoring proxy env vars.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, headers={"User-Agent": "Claude-Care-OSS/1.0", "Accept": "application/json"})
    with opener.open(req, timeout=5) as response:
        raw = response.read(65537)
    if len(raw) > 65536:
        raise ValueError("响应过长")
    data = json.loads(raw)
    if not isinstance(data, dict) or data.get("error"):
        raise ValueError("无有效查询结果")
    return data


def public_address(value):
    if not isinstance(value, str):
        raise ValueError("服务未返回 IP 字符串")
    addr = ipaddress.ip_address(value)
    if not addr.is_global or addr.is_multicast:
        raise ValueError("服务未返回公网单播 IP")
    return addr


_PROBE_HOST = runtime.VPN_PROBE_HOST
_PROBE_SECONDS = 15
PROBE_PHASES = ("config", "child_start", "listener", "local_connect", "proxy_connect",
                "target_tls", "target_response", "child_exit")
PROBE_CODES = frozenset(("ok", "deadline", "timeout", "refused", "reset", "denied", "proxy_auth",
                         "proxy_rejected", "tls_cert", "tls_error", "http_status", "invalid_response",
                         "invalid_config", "no_listener", "exited", "io"))
_PROBE_ERRORS = (OSError, ValueError, RuntimeError, KeyError, TypeError, queue.Empty,
                 http.client.HTTPException, subprocess.SubprocessError)


def valid_probe_trace(rows):
    if not isinstance(rows, list) or len(rows) > len(PROBE_PHASES):
        return False
    previous = -1
    failed = False
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"phase", "status", "elapsed_ms", "code"}:
            return False
        phase, code = row["phase"], row["code"]
        if phase not in PROBE_PHASES or not isinstance(code, str) or code not in PROBE_CODES:
            return False
        position = PROBE_PHASES.index(phase)
        if (position <= previous or (failed and (phase != "child_exit" or code == "ok"))
                or row["status"] != ("ok" if code == "ok" else "failed")
                or type(row["elapsed_ms"]) is not int or not 0 <= row["elapsed_ms"] <= 2**31 - 1):
            return False
        previous, failed = position, code != "ok"
    return True


class ProbeError(RuntimeError):
    def __init__(self, phase, code):
        if phase not in PROBE_PHASES or code not in PROBE_CODES or code == "ok":
            raise ValueError("未知探针诊断码")
        self.phase, self.code = phase, code
        super().__init__(f"节点 HTTPS 出口探测失败（{phase}/{code}）")


class _ProbeRejection(ValueError):
    """An intentional protocol rejection identified only by a fixed code."""


def _probe_failure_code(phase, exc):
    if isinstance(exc, _ProbeRejection):
        return exc.args[0]
    if isinstance(exc, ssl.SSLCertVerificationError):
        return "tls_cert"
    if isinstance(exc, ssl.SSLError):
        return "tls_error"
    if isinstance(exc, (TimeoutError, socket.timeout, queue.Empty)):
        return "timeout"
    if isinstance(exc, PermissionError):
        return "denied"
    if isinstance(exc, ConnectionRefusedError):
        return "refused"
    if isinstance(exc, (ConnectionResetError, BrokenPipeError)):
        return "reset"
    if phase == "proxy_connect" and isinstance(exc, OSError):
        # http.client exposes the CONNECT status in its exception text. Do not store the reason phrase.
        status = re.match(r"^Tunnel connection failed: ([1-5][0-9]{2})\b", str(exc))
        if status:
            return "proxy_auth" if status[1] == "407" else "proxy_rejected"
    if phase == "config":
        return "invalid_config"
    if phase == "target_response" and isinstance(exc, (ValueError, http.client.HTTPException)):
        return "invalid_response"
    return "io"


class _ProbeTrace:
    def __init__(self, rows=None, deadline=None):
        limit = time.monotonic() + _PROBE_SECONDS
        self.deadline = limit if deadline is None else min(limit, deadline)
        self.rows = [] if rows is None else rows
        self.failure = None

    def remaining(self):
        seconds = self.deadline - time.monotonic()
        if seconds <= 0:
            raise TimeoutError()
        return seconds

    @contextmanager
    def step(self, phase):
        start = time.monotonic()
        code = "ok"
        try:
            self.remaining()
            yield
            self.remaining()
        except _PROBE_ERRORS as exc:
            code = "deadline" if time.monotonic() >= self.deadline else _probe_failure_code(phase, exc)
            self.failure = ProbeError(phase, code)
            raise
        finally:
            elapsed = max(0, int((time.monotonic() - start) * 1000))
            self.rows.append({"phase": phase, "code": code, "status": "ok" if code == "ok" else "failed",
                              "elapsed_ms": min(elapsed, 2**31 - 1)})


def probe_config(node, password):
    """The listening port is allocated by the OS; bootstrap only resolves the node."""
    outbound = {**config_builder.safe_candidate(node), "tag": "probe-node"}
    return {
        "log": {"level": "info", "timestamp": False},
        "inbounds": [{"type": "http", "tag": "probe-in", "listen": "127.0.0.1", "listen_port": 0,
                      "users": [{"username": "probe", "password": password}]}],
        "outbounds": [outbound],
        "dns": {"servers": [{"type": "local", "tag": "bootstrap"}]},
        "route": {"default_domain_resolver": "bootstrap", "final": "probe-node",
                  "rules": [{"inbound": ["probe-in"], "domain": [_PROBE_HOST], "port": 443,
                             "action": "route", "outbound": "probe-node"},
                            {"inbound": ["probe-in"], "action": "reject"}]},
    }


def _probe_listener(stream, ports):
    # Trust only the owning child's listener announcement. Discard all raw
    # diagnostics; protocol libraries can echo usernames or credential fields.
    found = False
    try:
        for line in stream:
            if not found:
                line = re.sub(rb"\x1b\[[0-9;]*m", b"", line)
                match = re.search(rb"\binbound/http\[probe-in\]: tcp server started at 127\.0\.0\.1:(\d{1,5})\s*$", line)
                if match and 0 < int(match[1]) < 65536:
                    ports.put(int(match[1]))
                    found = True
    finally:
        if not found:
            ports.put(None)


def _probe_https(port, password, measurement=None):
    trace = measurement if measurement is not None else _ProbeTrace()
    conn = None
    try:
        with trace.step("local_connect"):
            credentials = base64.b64encode(("probe:" + password).encode("ascii")).decode("ascii")
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=trace.remaining(), context=context)
            conn.set_tunnel(_PROBE_HOST, 443, {"Proxy-Authorization": "Basic " + credentials})
            # Split the standard HTTPSConnection.connect sequence at the CONNECT and TLS boundaries.
            conn.sock = conn._create_connection(("127.0.0.1", port), trace.remaining())
            conn.auto_open = False
        with trace.step("proxy_connect"):
            conn.sock.settimeout(trace.remaining())
            conn._tunnel()
        with trace.step("target_tls"):
            context.load_default_certs()
            conn.sock.settimeout(trace.remaining())
            conn.sock = conn._context.wrap_socket(conn.sock, server_hostname=_PROBE_HOST)
        with trace.step("target_response"):
            conn.sock.settimeout(trace.remaining())
            conn.request("GET", "/?format=json", headers={"Host": _PROBE_HOST, "Accept": "application/json",
                                                         "User-Agent": "Claude-Care-OSS/1.0", "Connection": "close"})
            conn.sock.settimeout(trace.remaining())
            response = conn.getresponse()
            try:
                if response.status != 200:
                    raise _ProbeRejection("http_status")
                data = response.read(2049)
                if len(data) > 2048:
                    raise _ProbeRejection("invalid_response")
                result = json.loads(data)
                if not isinstance(result, dict):
                    raise _ProbeRejection("invalid_response")
                return str(public_address(result.get("ip")))
            finally:
                response.close()
    finally:
        if conn is not None:
            conn.close()


def probe_node(node, exe, *, trace=None, deadline=None):
    """Measure one strict outbound. Only fixed diagnostic codes and durations leave this function."""
    measure = _ProbeTrace(trace, deadline)
    try:
        with measure.step("config"):
            password = secrets.token_urlsafe(32)
            config = probe_config(node, password)
            payload = json.dumps(config, ensure_ascii=True).encode("ascii")
            if len(payload) > 65536:
                raise _ProbeRejection("invalid_config")
        # Only the private stdin channel carries credentials. No raw child output goes into evidence.
        with ExitStack() as resources:
            with measure.step("child_start"):
                work = resources.enter_context(tempfile.TemporaryDirectory(prefix="claude-care-probe-"))
                proc = resources.enter_context(subprocess.Popen(
                    [str(Path(exe).resolve()), "run", "-c", "stdin"], cwd=work,
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT))
                ports = queue.Queue()
                drain = threading.Thread(target=_probe_listener, args=(proc.stdout, ports), daemon=True)
                drain.start()
                # Absolute budget also limits partial/dribbling HTTP replies and a blocked stdin writer.
                watchdog = threading.Timer(max(0, measure.deadline - time.monotonic()), proc.kill)
                watchdog.start()
                resources.callback(_finish_probe, proc, watchdog, drain)
                proc.stdin.write(payload)
                proc.stdin.close()
            with measure.step("listener"):
                port = ports.get(timeout=min(5, measure.remaining()))
                if proc.poll() is not None:
                    raise _ProbeRejection("exited")
                if port is None:
                    raise _ProbeRejection("no_listener")
            try:
                ip = _probe_https(port, password, measure)
            except _PROBE_ERRORS:
                if proc.poll() is not None and time.monotonic() < measure.deadline:
                    with measure.step("child_exit"):
                        raise _ProbeRejection("exited") from None
                raise
            with measure.step("child_exit"):
                if proc.poll() is not None:
                    raise _ProbeRejection("exited")
                resources.close()
            return ip
    except _PROBE_ERRORS:
        if measure.failure is None:
            measure.rows.append({"phase": "child_exit", "status": "failed", "elapsed_ms": 0, "code": "io"})
            measure.failure = ProbeError("child_exit", "io")
        raise measure.failure from None


def _finish_probe(proc, watchdog, drain):
    watchdog.cancel()
    watchdog.join()
    if proc.poll() is None:
        proc.terminate()
    try:
        proc.wait(2)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    drain.join(2)


def public_profile():
    result = {"ip": None, "family": None, "ip_source": None, "profile_source": None,
              "asn": None, "org": None, "country_code": None, "country_name": None,
              "region": None, "timezone": None, "utc_offset": None, "errors": []}
    address = None
    try:
        address = public_address(request_json("https://api64.ipify.org?format=json").get("ip"))
        result.update(ip=str(address), family=f"IPv{address.version}", ip_source="api64.ipify.org",
                      ip_sampled_at_utc=_sample_time())
    except NETWORK_ERRORS as exc:
        result["errors"].append(f"ipify：{type(exc).__name__}")
    url = f"https://ipapi.co/{address}/json/" if address else "https://ipapi.co/json/"
    try:
        raw = request_json(url)
        profile_ip = public_address(raw.get("ip"))
        if address and address != profile_ip:
            raise ValueError("画像地址与样本不符")
        if address is None:
            result.update(ip=str(profile_ip), family=f"IPv{profile_ip.version}", ip_source="ipapi.co",
                          ip_sampled_at_utc=_sample_time())
        result["profile_source"] = url
        for key in ("asn", "org", "country_code", "country_name", "region", "timezone", "utc_offset"):
            value = raw.get(key) or (raw.get("country") if key == "country_code" else None)
            if isinstance(value, str):
                result[key] = "".join(c for c in value[:160] if c.isprintable()).strip() or None
    except NETWORK_ERRORS as exc:
        result["errors"].append(f"ipapi.co：{type(exc).__name__}，画像不可用")
    return result


def _sample_time():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def _family_ip(value, version):
    address = public_address(value)
    if (address.version != version or address.is_reserved or "%" in str(address)
            or (version == 6 and address.ipv4_mapped is not None)):
        raise ValueError("未取得所测地址族的公网出口")
    return str(address)


def _route_rejects(address, version, timeout):
    if platform.system() != "Darwin":
        return False
    try:
        route = subprocess.run(["/sbin/route", "-n", "get", "-inet6" if version == 6 else "-inet", address],
                               capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return False
    return route.returncode == 0 and bool(re.search(
        r"^\s*flags:\s*<[^>\n]*\b(?:REJECT|BLACKHOLE)\b", route.stdout, re.M))


def _read_family_exit(host, version, deadline):
    """Try at most two numeric destinations. All connections use the requested family and verified TLS."""
    def remaining():
        seconds = deadline - time.monotonic()
        if seconds <= 0:
            raise TimeoutError
        return seconds

    family = socket.AF_INET6 if version == 6 else socket.AF_INET
    try:
        records = socket.getaddrinfo(host, 443, family, socket.SOCK_STREAM)
    except socket.gaierror as exc:
        empty = {getattr(socket, name, None) for name in ("EAI_NONAME", "EAI_NODATA", "EAI_ADDRFAMILY")}
        return ("no_address" if exc.errno is not None and exc.errno in empty else "unavailable"), None
    targets = list(dict.fromkeys(addr for af, _, _, _, addr in records if af == family))
    if not targets:
        return "no_address", None
    context = ssl.create_default_context()
    rejected = 0
    limited = targets[:2]
    for target in limited:
        address = _family_ip(target[0], version)
        with socket.socket(family, socket.SOCK_STREAM) as raw:
            raw.settimeout(remaining())
            try:
                raw.connect(target)
            except (TimeoutError, socket.timeout):
                raise
            except OSError:
                if _route_rejects(address, version, min(1, remaining())):
                    rejected += 1
                continue
            raw.settimeout(remaining())
            with context.wrap_socket(raw, server_hostname=host) as tls:
                request = (f"GET /?format=json HTTP/1.1\r\nHost: {host}\r\n"
                           "Accept: application/json\r\nConnection: close\r\n\r\n")
                tls.sendall(request.encode("ascii"))
                tls.settimeout(remaining())
                with http.client.HTTPResponse(tls) as response:
                    response.begin()
                    if response.status != 200:
                        return "unavailable", None
                    body = response.read(1025)
                    if len(body) > 1024:
                        return "unavailable", None
                    obj = json.loads(body)
                    return "ok", _family_ip(obj.get("ip") if isinstance(obj, dict) else None, version)
    return ("route_rejected" if rejected == len(limited) else "unavailable"), None


def address_family_probe(version):
    host = {4: "api.ipify.org", 6: "api6.ipify.org"}[version]
    deadline = time.monotonic() + 5
    result = queue.Queue(maxsize=1)
    def observe():
        try:
            result.put(_read_family_exit(host, version, deadline))
        except (TimeoutError, socket.timeout):
            result.put(("timeout", None))
        except NETWORK_ERRORS:
            result.put(("unavailable", None))
    # getaddrinfo has no portable deadline. A stalled resolver must not delay the health report.
    threading.Thread(target=observe, daemon=True).start()
    try:
        status, ip = result.get(timeout=max(0, deadline - time.monotonic()))
    except queue.Empty:
        status, ip = "timeout", None
    return {"status": status, "ip": ip, "source": host, "at_utc": _sample_time(),
            "method": f"HTTPS · IPv{version} 直连"}


def egress_probes(profile):
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=2) as pool:
        v6 = pool.submit(address_family_probe, 6)
        if profile.get("family") == "IPv4" and profile.get("ip_sampled_at_utc"):
            ipv4 = {"status": "ok", "ip": _family_ip(profile["ip"], 4), "source": profile["ip_source"],
                    "at_utc": profile["ip_sampled_at_utc"], "method": "本次体检公网 IPv4 样本"}
            v4 = None
        else:
            v4 = pool.submit(address_family_probe, 4)
        target = claude_target_probe()
        return {"ipv4": v4.result() if v4 else ipv4, "ipv6": v6.result(), "claude_target": target}


def assess_risk(profile, data_dir):
    labels = {"unknown": "未知", "low": "低风险住宅（组织名推断）",
              "medium": "中风险需观察", "high": "高风险机房或代理段"}
    level = "unknown"
    reasons, notes = [], []
    if profile.get("ip"):
        ip = ipaddress.ip_address(profile["ip"])
        org = profile.get("org") or ""
        for name in ("datacenter-ipv4.txt", "vpn-ipv4.txt"):
            path = data_dir / name
            if ip.version != 4:
                notes.append(f"{name} 仅覆盖 IPv4")
                continue
            invalid = 0
            try:
                with path.open(encoding="utf-8-sig") as f:
                    for line in f:
                        token = line.partition("#")[0].strip()
                        if not token:
                            continue
                        try:
                            net = ipaddress.IPv4Network(token)
                        except ValueError:
                            invalid += 1
                            continue
                        if ip in net:
                            reasons.append(f"{name} 命中 {net}")
                            break
            except FileNotFoundError:
                notes.append(f"未安装可选表 {name}")
            except (OSError, UnicodeError):
                notes.append(f"{name} 未完整读取")
                invalid += 1
            if invalid:
                notes.append(f"{name} 数据无效或不完整")
        hosting = re.search(r"\b(?:vpn|vps|hosting|datacent(?:er|re)|data cent(?:er|re)|"
                            r"digitalocean|ovh(?:cloud)?|hetzner|linode|vultr|cloudflare|"
                            r"amazon(?:aws)?|google cloud|microsoft azure)\b", org, re.I)
        if hosting:
            reasons.append(f"ASN 组织关键词 {hosting[0]}")
        if reasons:
            level = "high"
        elif re.search(r"\b(?:residential|home broadband|consumer broadband)\b", org, re.I) and not any("不完整" in n for n in notes):
            level = "low"
            reasons.append("组织名称包含住宅或家庭宽带标记；线路用途仍需核实")
        else:
            level = "medium"
            reasons.append("缺少足以判定住宅或机房的证据")
    else:
        reasons.append("缺少有效公网地址")
    return {"level": level, "label": labels[level], "reasons": reasons, "notes": notes}


def zone_countries(zone):
    # tzdb country membership avoids treating different US time zones as a
    # country mismatch. Windows often only provides a localized zone name.
    if not zone:
        return set()
    for table in ("zone.tab", "zone1970.tab"):
        try:
            with (Path("/usr/share/zoneinfo") / table).open(encoding="utf-8") as f:
                for row in f:
                    cols = row.rstrip().split("\t")
                    if len(cols) >= 3 and cols[2] == zone:
                        return set(cols[0].split(","))
        except OSError:
            continue
    return set()


def region_checks(profile, zone, language, offset):
    code = profile.get("country_code")
    net_zone = profile.get("timezone")
    net_offset = profile.get("utc_offset")
    countries = zone_countries(zone)
    if code and countries:
        status = "国家一致" if code in countries else "国家冲突"
    elif zone and net_zone and zone == net_zone:
        status = "时区名称一致"
    elif offset and net_offset:
        status = "UTC 偏移一致" if offset == net_offset else "UTC 偏移不同"
        status += "，国家关系未知"
    elif zone and net_zone:
        status = "时区名称不同，国家关系未知"
    else:
        status = "未知"
    tag = (language or "").partition("@")[0].partition(".")[0]
    region = re.match(r"^[a-z]{2,3}(?:[-_][a-z]{4})?[-_]([a-z]{2})(?:[-_]|$)", tag, re.I)
    regional = region[1].upper() if region else None
    locale_status = "未知"
    if regional and code:
        locale_status = "地区一致" if regional == code else "地区冲突（用户偏好）"
    return {"timezone": zone, "utc_offset": offset, "timezone_check": status,
            "locale": language, "locale_region": regional, "locale_check": locale_status}


def windows_dns_route(server):
    """Query the Windows IP Helper API for the unscoped best route to this server."""
    address, _, scope = server.partition("%")
    ip = ipaddress.ip_address(address)
    if ip.version == 4:
        packed = struct.pack("=HH4s8x", socket.AF_INET, 0, ip.packed)
    else:
        scope_id = int(scope) if scope.isdigit() else socket.if_nametoindex(scope) if scope else 0
        packed = struct.pack("=HHI16sI", socket.AF_INET6, 0, 0, ip.packed, scope_id)
    api = ctypes.windll.iphlpapi
    index = ctypes.c_uint32()
    rc = api.GetBestInterfaceEx(ctypes.create_string_buffer(packed), ctypes.byref(index))
    if rc:
        return {"server": server, "interface": None, "if_type": None, "error": rc}
    luid = ctypes.c_uint64()
    rc = api.ConvertInterfaceIndexToLuid(index, ctypes.byref(luid))
    return {"server": server, "interface": index.value, "if_type": None if rc else luid.value >> 48}


def dns_check():
    system = platform.system()
    sources, observations = [], []
    status = "未知"
    try:
        if system == "Darwin":
            sources = default_resolvers(resolver_view())
            for value in sources:
                addr = ipaddress.ip_address(value.split("%", 1)[0])
                result = read_cmd("/sbin/route", "-n", "get", "-inet6" if addr.version == 6 else "-inet", value)
                match = re.search(r"^\s*interface:\s*(\S+)", result, re.M)
                observations.append({"server": value, "interface": match[1] if match else None})
            if any(re.fullmatch(r"en\d+", r["interface"] or "") for r in observations):
                status = "默认解析器路由经过物理口，有直出风险"
            elif all(r["interface"] for r in observations):
                status = "已读取默认解析器路由，实际 DNS 传输待实测"
        elif system == "Windows":
            for family in ("ipv4", "ipv6"):
                listing = read_cmd("netsh", "interface", family, "show", "dnsservers")
                for token in listing.split():
                    try:
                        addr = ipaddress.ip_address(token)
                    except ValueError:
                        continue
                    if str(addr) not in sources:
                        sources.append(str(addr))
            observations = [windows_dns_route(server) for server in sources]
            if any(r["if_type"] in (6, 71) for r in observations):
                status = "有配置的 DNS 经以太网或 Wi-Fi 选路，存在直出风险；活动解析器待实测"
            elif sources:
                status = "各接口配置及选路快照，活动解析器与实际 DNS 传输待实测"
        else:
            sources = re.findall(r"^nameserver\s+(\S+)", Path("/etc/resolv.conf").read_text(), re.M)
            status = "系统解析器配置，实际 DNS 传输待实测" if sources else "未知"
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        status = "解析路径检测不完整"
    return {"servers": sources, "routes": observations, "assessment": status}


def write_report(data, folder):
    if folder.is_symlink():
        raise ValueError("logs 目录不能是符号链接")
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=folder,
                                     prefix=f"health-{stamp}-", suffix=".tmp", delete=False) as f:
        path = Path(f.name)
        try:
            json.dump(data, f, ensure_ascii=False, indent=2)
            f.write("\n")
        except BaseException:
            f.close()
            path.unlink(missing_ok=True)
            raise
    dest = path.with_suffix(".json")
    try:
        path.replace(dest)
    finally:
        path.unlink(missing_ok=True)
    return dest


def _concrete_peer(endpoint):
    """True for a numeric remote peer, False for an idle socket, None if unrecognized."""
    if endpoint == "*":
        return False
    for sep in (":", "."):
        host, split, port = endpoint.rpartition(sep)
        if not split:
            continue
        if port == "*" or host == "*":
            return False
        if not re.fullmatch(r"[0-9]{1,5}", port) or int(port) > 65535:
            continue
        try:
            addr = ipaddress.ip_address(host.strip("[]").split("%")[0])
        except ValueError:
            continue
        return int(port) > 0 and not addr.is_unspecified
    return None


def _nettop_counts(raw, owned):
    rows = csv.reader(io.StringIO(raw), strict=True)
    header = next(rows, [])
    if not header or header[0] or header.count("interface") != 1 or header.count("state") != 1:
        raise ValueError("无法辨认 nettop 表头")
    iface_col, state_col = header.index("interface"), header.index("state")
    counts, group, incomplete = {}, None, False
    for row in rows:
        if not row:
            continue
        if len(row) != len(header):
            group, incomplete = None, True
            continue
        label, iface, state = row[0].strip(), row[iface_col].strip(), row[state_col].strip()
        process = re.fullmatch(r".+\.([0-9]{1,10})", label)
        if process and not iface and not state and "<->" not in label:
            group = int(process[1]) in owned
            continue
        flow = re.fullmatch(r"(tcp|udp)[46]\s+\S+?<->(\S+)", label)
        if not flow:
            group, incomplete = None, True
            continue
        if group is None:
            incomplete = True
        if not group:
            continue
        proto = flow[1]
        if proto == "tcp":
            if not state:
                incomplete = True
            if state.casefold() != "established":
                continue
        connected = _concrete_peer(flow[2])
        if connected is None or (proto == "tcp" and not connected):
            incomplete = True
        if not connected:
            continue
        if not re.fullmatch(r"(?:utun|en|lo|bridge|awdl|llw|pdp_ip|ipsec|gif|anpi)[0-9]{1,5}", iface):
            incomplete = True
            continue
        counts.setdefault(iface, {"tcp": 0, "udp": 0})[proto] += 1
    return counts, incomplete


def claude_interfaces():
    snapshot = {"sampled_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
                "scope": "单次 Claude 进程套接字快照。仅统计已建立 TCP 和有明确对端的 UDP；"
                         "接口名不能确定 VPN 软件、公网出口或断线防泄露。",
                "interfaces": {}, "status": "采样工具未能完成"}
    try:
        lines = read_cmd("/bin/ps", "-axww", "-o", "pid=,comm=").splitlines()
        if not lines:
            return snapshot
        candidates = {int(parts[0]) for line in lines if len(parts := line.strip().split(None, 1)) == 2
                      and parts[0].isascii() and parts[0].isdigit() and parts[1].startswith(APP)}
        if not candidates:
            snapshot["status"] = "未观察到 Claude 桌面进程"
            return snapshot
        paths = {pid: pid_path(pid) for pid in candidates}
        owned = {pid: path for pid, path in paths.items() if path.startswith(APP)}
        if not owned:
            snapshot["status"] = "无法核实进程归属"
            return snapshot
        args = [part for pid in sorted(owned) for part in ("-p", str(pid))]
        raw = read_cmd("/usr/bin/nettop", "-n", "-L", "1", "-J", "interface,state", *args)
        stable = {pid for pid in owned if pid_path(pid) == owned[pid]}
        counts, incomplete = _nettop_counts(raw, stable)
        snapshot["interfaces"] = counts
        if incomplete or stable != candidates:
            snapshot["status"] = "样本不完整，仅列出可归属的套接字"
        elif counts:
            snapshot["status"] = "已观察到可归属的套接字"
        else:
            snapshot["status"] = "本次未观察到符合条件的套接字"
    except (csv.Error, ValueError):
        snapshot["status"] = "无法解析采样结果"
    except (OSError, subprocess.SubprocessError):
        pass
    return snapshot


def report(settings, save=False):
    stamp = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    host = runtime.describe()
    host["sing_box_path"] = None
    host["sing_box_version"] = None
    try:
        exe = binary()
        host["sing_box_path"] = str(exe)
        version = read_cmd(exe, "version").splitlines()
        if version:
            host["sing_box_version"] = version[0]
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        host["error"] = str(exc)
    profile = public_profile()
    risk = assess_risk(profile, ROOT / "data")
    local = region_checks(profile, system_timezone(), system_language(),
                          datetime.datetime.now().astimezone().strftime("%z"))
    dns = dns_check()
    data = {"sampled_at_utc": stamp, "scope": "本机体检进程，按来源与地址族记录 HTTPS 出口",
            "runtime": host, "profile": profile, "risk": risk, "local": local, "dns": dns,
            "egress_probes": egress_probes(profile)}
    if host["system"] == "Darwin":
        sample = claude_interfaces()
        data["claude_interfaces"] = sample
        print("Claude 接口 ", sample["status"])
        for iface, counts in sorted(sample["interfaces"].items()):
            print(f"  {iface}  TCP {counts['tcp']} 条，UDP {counts['udp']} 个")
        print("采样范围 ", sample["scope"])
    print(f"运行环境  {host['system']} {host['architecture']} · Python {host['python']}")
    print("内核路径 ", host["sing_box_path"] or "未知", host["sing_box_version"] or host.get("error", "版本未知"))
    print(f"本机出口  {profile['ip'] or '未知'}  {profile['family'] or ''}  {profile['ip_source'] or ''}  {stamp}")
    print("出口画像 ", " · ".join(profile[k] or "未知" for k in
                              ("asn", "org", "country_name", "region", "timezone")))
    print("风险判断 ", risk["label"], "；".join(risk["reasons"]))
    if risk["notes"]:
        print("网段表   ", "；".join(risk["notes"]))
    print("系统时区 ", local["timezone"] or "未知", local["timezone_check"])
    print("系统语言 ", local["locale"] or "未知", local["locale_check"])
    for key, actual in (("expected_timezone", local["timezone"]), ("expected_language", local["locale"])):
        expected = settings.get(key)
        if isinstance(expected, str) and expected:
            status = "未知" if not actual else ("一致" if expected.replace("_", "-").casefold() ==
                                              actual.replace("_", "-").casefold() else "不同")
            local[key] = {"value": expected, "comparison": status}
            print("预设对照 ", expected, status)
    print("系统 DNS ", ", ".join(dns["servers"]) or "未知", dns["assessment"])
    for route in dns["routes"]:
        print("DNS 选路 ", route["server"], "→", route["interface"] if route["interface"] is not None else "未知")
    for error in profile["errors"]:
        print("数据缺口 ", error)
    if save:
        path = write_report(data, ROOT / "logs")
        print("本地报告 ", path)
    return data


def physical_interfaces():
    listing = read_cmd("/usr/sbin/networksetup", "-listallhardwareports")
    present = {name for _, name in socket.if_nameindex()}
    # Apple enumerates bridges as hardware ports as well. Mirror physical NICs.
    names = sorted(set(re.findall(r"^Device: (en\d+)\s*$", listing, re.M)) & present)
    if not names:
        raise RuntimeError("无法识别以太网或 Wi-Fi 物理接口")
    return names


def pid_path(pid):
    buf = ctypes.create_string_buffer(4096)
    if _libproc().proc_pidpath(pid, buf, len(buf)) <= 0:
        return ""
    return os.fsdecode(buf.value)


@lru_cache(maxsize=1)
def _libproc():
    return ctypes.CDLL("/usr/lib/libproc.dylib")


def _packet_owners(line):
    # Names are supplied by processes. Ambiguous delimiters cannot establish ownership.
    if line.count(") IP") != 1:
        return []
    match = re.match(r"^(?:\d+\.\d+\s+)?\((.*?)\) IP6?\s", line)
    if not match:
        return []
    fields = re.split(r", (?=e?proc )", match[1])
    owners = []
    for field in fields:
        item = re.fullmatch(r"(e?proc) ([^,:]*):(\d+)", field)
        if not item or any(old[0] == item[1] for old in owners):
            return []
        owners.append(item.groups())
    return owners


def packet_owner(line, resolve=None):
    owners = _packet_owners(line)
    if resolve is None:
        resolve = pid_path
    if not owners:
        return "unknown"
    unknown = False
    for kind, name, pid in owners:
        if kind == "eproc" and not name and pid in ("", "0"):
            continue
        if not pid or int(pid) <= 0:
            unknown = True
            continue
        path = resolve(int(pid))
        if path and path.startswith(APP):
            return "claude"
        if not path:
            unknown = True
    return "unknown" if unknown or not any(pid and int(pid) > 0 for _, _, pid in owners) else "other"


class CaptureEvidenceError(RuntimeError):
    def __init__(self, message, cause, evidence):
        super().__init__(message)
        self.cause = cause
        self.evidence = evidence


def valid_capture_teardown(data):
    flags = ("forced_kill", "graceful_retry", "stdout_eof", "stderr_eof", "stats_error", "counters_missing",
             "stop_requested")
    counts = ("stderr_unrecognized", "before_window", "after_cutoff")
    required = {"returncode", *flags, *counts}
    return (isinstance(data, dict) and set(data) in (required, required | {"capture_launch_mask"})
            and data.get("capture_launch_mask", "unknown") in ("none", "int", "term", "both", "unknown")
            and (data["returncode"] is None or type(data["returncode"]) is int and -255 <= data["returncode"] <= 255)
            and all(type(data[key]) is bool for key in flags)
            and all(type(data[key]) is int and 0 <= data[key] <= 2**31 - 1 for key in counts))


def _capture_command(argv):
    # Apple tcpdump installs its own handlers, but exec preserves the calling
    # thread's blocked signals. Reset only the capture child's stop signals.
    # A fresh interpreter avoids changing the VPN worker or using preexec_fn
    # after a multithreaded fork. execv keeps the PID targeted by request_stop.
    launch = ("import os,signal,sys\n"
              "stops = (signal.SIGINT, signal.SIGTERM)\n"
              "for sig in stops: signal.signal(sig, signal.SIG_DFL)\n"
              "signal.pthread_sigmask(signal.SIG_UNBLOCK, stops)\n"
              "os.execv(sys.argv[1], sys.argv[1:])")
    return [sys.executable, "-I", "-S", "-c", launch, *argv]


class WireCapture:
    """Keep only counters. Both streams must drain and all drop counters be zero."""
    interrupt_grace = 3
    terminate_grace = 2

    def __init__(self, interfaces, role="physical"):
        self.names = interfaces
        self.role = role
        self.expression = "(tcp dst port 443) or (udp dst port 53)"
        self.display = ["-tt"]
        self.ready = threading.Event()
        self.samples = self.leaks = self.unknown = 0
        self.blank_lines = self.owner_missing = self.path_unresolved = 0
        self.format_unknown = self.control_mismatch = 0
        self.captured = None
        self.control_seen = False
        self.clear_dns = 0
        self.drops = []
        self.interface_drops = []
        self.error = None
        self.proc, self.threads = None, []
        self.stdout_eof = self.stderr_eof = self.stats_error = False
        self.stop_requested = self.graceful_retry = self.forced_kill = False
        self.capture_launch_mask = "unknown"
        self.stderr_unrecognized = self.before_window = self.after_cutoff = 0
        self._prepared = False
        self._window_lock = threading.RLock()
        self._window_start = self._cutoff = None
        self._reaper = None

    def __enter__(self):
        try:
            blocked = signal.pthread_sigmask(signal.SIG_BLOCK, ())
            self.capture_launch_mask = {
                (False, False): "none", (True, False): "int",
                (False, True): "term", (True, True): "both"
            }[signal.SIGINT in blocked, signal.SIGTERM in blocked]
        except (AttributeError, OSError, ValueError):
            pass
        self.proc = subprocess.Popen(
            _capture_command(["/usr/sbin/tcpdump", "-nn", "-l", *self.display, "-i", "pktap," + ",".join(self.names),
                              "-k", "NP", "-Q", "dir=out", self.expression]),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace",
            env={**os.environ, "LC_ALL": "C"})
        try:
            for fn in (self._packets, self._status):
                thread = threading.Thread(target=fn, daemon=True)
                thread.start()
                self.threads.append(thread)
            if not self.ready.wait(4) or self.proc.poll() is not None:
                raise RuntimeError("PKTAP 未就绪，请检查抓包权限和硬件接口")
        except BaseException:
            self.__exit__(None, None, None)
            raise
        return self

    def prepare_window(self):
        self._prepared = True

    def begin_window(self, start_epoch=None):
        with self._window_lock:
            self._window_start = time.time() if start_epoch is None else start_epoch
            # Set the upper bound now, even if the supervisor wakes up late.
            self._cutoff = self._window_start + 10
            return self._window_start

    def _packets(self):
        try:
            with self.proc.stdout as stream:
                for line in stream:
                    # Darwin tcpdump writes a final empty line on SIGINT. Keep
                    # every nonempty line, even one containing only spaces.
                    if line == "\n":
                        self.blank_lines += 1
                        continue
                    self.samples += 1
                    if self._prepared or self._cutoff is not None:
                        stamp = re.match(r"^(\d+\.\d{6,9})\s", line)
                        if not stamp:
                            self.format_unknown += 1
                            self.unknown += 1
                            continue
                        timestamp = float(stamp[1])
                        with self._window_lock:
                            if self._prepared and (self._window_start is None or timestamp < self._window_start):
                                self.before_window += 1
                                continue
                            if self._cutoff is not None and timestamp > self._cutoff:
                                self.after_cutoff += 1
                                continue
                    self.record_packet(line)
            self.stdout_eof = True
        except Exception:
            self.error = "未能读完抓包样本"

    def record_packet(self, line):
        owner = packet_owner(line)
        endpoints = re.search(r"\bIP6?\s+[\da-fA-F:.]+(?:%\w+)?\.\d+ > "
                              r"[\da-fA-F:.]+(?:%\w+)?\.(443|53):\s+\S", line)
        if not endpoints:
            self.format_unknown += 1
        if re.search(r"> \S+\.53:", line):
            self.clear_dns += 1
        if owner == "other" and f"> {DOH_IP}.443:" in line:
            self.control_seen = True
        self.leaks += owner == "claude"
        self.note_unknown(line, owner, not endpoints)

    def note_unknown(self, line, owner, invalid=False):
        if owner == "unknown":
            owners = _packet_owners(line)
            if not owners or not any(int(pid) > 0 for _, _, pid in owners) or any(
                    int(pid) == 0 and (kind != "eproc" or name) for kind, name, pid in owners):
                self.owner_missing += 1
            else:
                self.path_unresolved += 1
        self.unknown += owner == "unknown" or invalid

    def _status(self):
        try:
            with self.proc.stderr as stream:
                for row in stream:
                    line = row.strip()
                    if "listening on" in line:
                        self.ready.set()
                        continue
                    if line.startswith(("pcap_stats:", "tcpdump: pcap_stats:")):
                        self.stats_error = True
                        continue
                    count = re.fullmatch(r"(\d+) packets? captured", line)
                    if count:
                        if self.captured is not None:
                            self.error = "抓包样本统计重复"
                        self.captured = int(count[1])
                        continue
                    match = re.fullmatch(r"(\d+) packets? dropped by (kernel|interface)", line)
                    if match:
                        drops = self.drops if match[2] == "kernel" else self.interface_drops
                        if drops:
                            self.error = "抓包丢包统计重复"
                        drops.append(int(match[1]))
                        continue
                    if (line and not re.fullmatch(r"\d+ (?:packets? received by filter|drops? by metadata filter)", line)
                            and not line.startswith("comp_stats:")):
                        self.stderr_unrecognized += 1
            self.stderr_eof = True
        except Exception:
            self.error = "未能读完抓包统计"

    def request_stop(self, cutoff=None):
        """End the observation now; let the owner restore normal mode while pipes drain."""
        if self._reaper is not None or self.proc is None:
            return
        with self._window_lock:
            end = time.time() if cutoff is None else cutoff
            self._cutoff = min(end, self._cutoff) if self._cutoff is not None else end
        self._finish_by = time.monotonic() + self.interrupt_grace + self.terminate_grace + 2
        if self.proc.poll() is None:
            try:
                self.proc.send_signal(signal.SIGINT)
                self.stop_requested = True
            except OSError:
                self.error = "未能通知采集器结束"
        else:
            self.error = "采集器在截止前已退出"
        self._reaper = threading.Thread(target=self._finish, daemon=True)
        self._reaper.start()

    def _finish(self):
        try:
            self.proc.wait(self.interrupt_grace)
        except subprocess.TimeoutExpired:
            # Apple tcpdump documents both SIGINT and SIGTERM as orderly exits.
            # The second signal gives a stalled child a bounded chance to emit stats.
            if self.proc.poll() is None:
                try:
                    self.proc.terminate()
                    self.graceful_retry = True
                except ProcessLookupError:
                    pass
            try:
                self.proc.wait(self.terminate_grace)
            except subprocess.TimeoutExpired:
                if self.proc.poll() is None:
                    self.proc.kill()
                    self.forced_kill = True
                self.proc.wait()
        for thread in self.threads:
            thread.join(max(0, self._finish_by - time.monotonic()))
        if not any(t.is_alive() for t in self.threads):
            self.proc.stdout.close()
            self.proc.stderr.close()

    def __exit__(self, *_):
        self.request_stop()
        if self._reaper is not None:
            self._reaper.join(max(0, self._finish_by - time.monotonic()))

    def snapshot(self):
        state = getattr(getattr(self, "proc", None), "returncode", None)
        healthy = bool(not self.error and not self.stats_error and not self.forced_kill and self.stdout_eof
                       and self.stderr_eof and state == 0 and self.drops and not any(self.drops + self.interface_drops)
                       and self.captured == self.samples and not any(t.is_alive() for t in self.threads))
        return dict(role=self.role, samples=self.samples, captured=self.captured, blank_lines=self.blank_lines,
                    unknown=self.unknown, leaks=self.leaks, clear_dns=self.clear_dns,
                    drops=sum(self.drops + self.interface_drops) if self.drops else None, control_seen=self.control_seen,
                    capture_ok=healthy, owner_missing=self.owner_missing, path_unresolved=self.path_unresolved,
                    format_unknown=self.format_unknown, control_mismatch=self.control_mismatch,
                    teardown=dict(returncode=state, capture_launch_mask=self.capture_launch_mask,
                                  forced_kill=self.forced_kill, graceful_retry=self.graceful_retry,
                                  stdout_eof=self.stdout_eof, stderr_eof=self.stderr_eof, stats_error=self.stats_error,
                                  counters_missing=self.captured is None or not self.drops,
                                  stop_requested=self.stop_requested, stderr_unrecognized=self.stderr_unrecognized,
                                  before_window=self.before_window, after_cutoff=self.after_cutoff))

    def failure(self, cause, message):
        roles = {"physical":"物理网卡", "vpn_outer":"VPN 使用的物理网卡",
                 "vpn_inner":"原 VPN 隧道", "other_physical":"其余物理网卡"}
        return CaptureEvidenceError(f"{roles[self.role]}：{message}", cause, self.snapshot())

    def validate(self, require_control=True):
        if self.leaks:
            raise self.failure("claude_leak", f"出现 {self.leaks} 个 Claude 目标端口出站包")
        if self.clear_dns:
            raise self.failure("clear_dns", f"出现 {self.clear_dns} 个明文 UDP 53 出站包")
        if not self.snapshot()["capture_ok"] or self.unknown:
            raise self.failure("capture_incomplete", f"抓包证据不足，读取 {self.samples} 包，"
                               f"tcpdump 报告 {self.captured if self.captured is not None else '未知'} 包，"
                               f"待确认 {self.unknown} 包（缺进程 {self.owner_missing}，路径未知 {self.path_unresolved}，"
                               f"格式未知 {self.format_unknown}，对照不符 {self.control_mismatch}），丢包计数 {self.drops}")
        if require_control and (not self.control_seen or not self.samples):
            raise self.failure("control_missing", "未取得可确认的正向对照报文")


class VPNWireCapture:
    """Observe a scoped control on the original tunnel and its existing physical transport."""

    def __init__(self, interfaces, identity, plan):
        if (identity.name != plan.interface or not re.fullmatch(r"utun\d+", identity.name)
                or plan.physical not in interfaces or not plan.outer_peers
                or not all(re.fullmatch(r"en\d+", name) for name in interfaces)):
            raise RuntimeError("无法核对原 VPN 与活动硬件接口")
        self.identity, self.plan = identity, plan
        self.rest = sorted(set(interfaces) - {plan.physical})
        self.physical = WireCapture([plan.physical], "vpn_outer")
        outer = []
        for peer in plan.outer_peers:
            src, dst = ipaddress.IPv4Address(peer.local_address), ipaddress.IPv4Address(peer.remote_address)
            if (peer.protocol not in ("udp", "tcp") or not 0 < peer.local_port <= 65535
                    or not 0 < peer.remote_port <= 65535 or peer.pid <= 0 or not peer.path):
                raise RuntimeError("无法确认 VPN 传输连接")
            outer.append(f"({peer.protocol} and src host {src} and src port {peer.local_port} "
                         f"and dst host {dst} and dst port {peer.remote_port})")
        self.physical.expression += " or " + " or ".join(outer)
        self.physical.display = ["-tt", "-q"]
        self.physical.record_packet = self._physical_packet
        self.inner = WireCapture([identity.name], "vpn_inner")
        self.inner.display = ["-tt", "-q"]
        self.inner.record_packet = self._inner_packet
        self.other = WireCapture(self.rest, "other_physical") if self.rest else None
        self.streams = [self.physical, self.inner] + ([self.other] if self.other else [])
        for stream in self.streams:
            stream._window_lock = self.physical._window_lock
        self.started = self.finished = None
        self.proved_tls = False
        self.outer_packets = 0

    @property
    def samples(self):
        return self.physical.samples + (self.other.samples if self.other else 0)

    def _during_control(self, line):
        stamp = re.match(r"^(\d+\.\d{6,9})\s", line)
        return (stamp is not None and self.started is not None and float(stamp[1]) >= self.started
                and (self.finished is None or float(stamp[1]) <= self.finished))

    @staticmethod
    def _has_owner(line, pid, path):
        return any(int(value) == pid for _, _, value in _packet_owners(line)) and pid_path(pid) == path

    def _physical_packet(self, line):
        # All packets in the physical filter, including the VPN transport, must be attributable.
        capture = self.physical
        owner = packet_owner(line)
        capture.leaks += owner == "claude"
        # -q gives unambiguous 'tcp N' and 'UDP, length N' even for well-known ports.
        match = re.search(r"\s([\w:.%]+)\.(\d+) > ([\w:.%]+)\.(\d+): (tcp |UDP, length )\d+\s*$", line)
        capture.note_unknown(line, owner, not match)
        if not match:
            capture.format_unknown += 1
            return
        protocol = "tcp" if match[5] == "tcp " else "udp"
        if match[4] == "53" and protocol == "udp":
            capture.clear_dns += 1
        if owner != "other" or not self._during_control(line):
            return
        src, sport, dst, dport = match.group(1, 2, 3, 4)
        for peer in self.plan.outer_peers:
            if ((src, int(sport), dst, int(dport)) ==
                    (peer.local_address, peer.local_port, peer.remote_address, peer.remote_port)
                    and protocol == peer.protocol and self._has_owner(line, peer.pid, peer.path)):
                self.outer_packets += 1
                capture.control_seen = True
                return

    def _inner_packet(self, line):
        # BPF already selects the bound socket's complete TCP tuple and SYN bit.
        owner = packet_owner(line)
        if (self._during_control(line) and owner == "other" and
                self._has_owner(line, os.getpid(), self.verifier_path)):
            self.inner.control_seen = True
        else:
            self.inner.control_mismatch += 1
            self.inner.note_unknown(line, owner, True)

    def __enter__(self):
        self.stack = ExitStack()
        try:
            self.sock = self.stack.enter_context(runtime.bound_vpn_socket(self.identity))
            src, port = self.sock.getsockname()
            if src != self.identity.address or not 0 < port <= 65535:
                raise RuntimeError("未能固定原隧道对照连接")
            self.verifier_path = pid_path(os.getpid())
            if not self.verifier_path:
                raise RuntimeError("无法确认验收进程身份")
            self.inner.expression = (f"tcp and src host {ipaddress.IPv4Address(src)} and src port {port} "
                                     f"and dst host {DOH_IP} and dst port 443 and (tcp[13] & 2 != 0)")
            for stream in self.streams:
                self.stack.enter_context(stream)
            return self
        except BaseException:
            self.request_stop()
            self.stack.close()
            raise

    def control_probe(self):
        # Numeric destination avoids a DNS lookup. Origin certificate authenticates the reply.
        runtime.require_vpn(self.identity)
        context = ssl.create_default_context()
        self.sock.settimeout(3)
        self.started = time.time()
        try:
            try:
                self.sock.connect((DOH_IP, 443))
                with context.wrap_socket(self.sock, server_hostname="cloudflare-dns.com") as tls:
                    self.proved_tls = tls.getsockname()[0] == self.identity.address
            except OSError:
                raise RuntimeError("原 VPN 隧道的绑定 TLS 对照失败") from None
        finally:
            self.finished = time.time()
        runtime.require_vpn(self.identity)

    def alive(self):
        return all(stream.proc.poll() is None for stream in self.streams)

    def prepare_window(self):
        for stream in self.streams:
            stream.prepare_window()

    def begin_window(self, start_epoch=None):
        with self.physical._window_lock:
            start = time.time() if start_epoch is None else start_epoch
            for stream in self.streams:
                stream.begin_window(start)
            return start

    def request_stop(self, cutoff=None):
        cutoff = time.time() if cutoff is None else cutoff
        for stream in self.streams:
            stream.request_stop(cutoff)

    def __exit__(self, *_):
        self.request_stop()
        self.stack.close()

    def validate(self):
        # A missing control or a lost tunnel cannot erase a physical leak that
        # was already observed. Report the positive finding first.
        for physical in (self.physical, self.other):
            if physical is not None and (physical.leaks or physical.clear_dns):
                physical.validate(require_control=False)
        runtime.require_vpn(self.identity)
        if not self.proved_tls or not self.inner.control_seen:
            raise self.inner.failure("control_missing", "未取得本次绑定连接的 TLS 与报文双重对照")
        if not self.physical.control_seen:
            raise self.physical.failure("control_missing", "未观察到同期 VPN 进程的已核对传输连接")
        self.inner.validate()
        self.physical.validate()
        if self.other:
            self.other.validate(require_control=False)


def _dns_name_end(data, start):
    """Validate an RR owner name and return the offset after its on-wire encoding."""
    pos, end, size = start, None, 1
    visited = set()
    while pos < len(data) and pos not in visited:
        visited.add(pos)
        length = data[pos]
        if not length:
            return end if end is not None else pos + 1
        if length >= 192 and pos + 1 < len(data):
            target = ((length & 63) << 8) | data[pos + 1]
            if not 12 <= target < pos:
                break
            if end is None:
                end = pos + 2
            pos = target
        elif 1 <= length <= 63:
            size += length + 1
            if size > 255:
                break
            pos += length + 1
        else:
            break
    raise ValueError("DNS 名称编码无效")


def _matches_dns_reply(data, query):
    if not len(query) <= len(data) <= 4096:
        return False
    ident, flags, questions, answers, authority, additional = struct.unpack_from("!6H", data)
    if (ident != int.from_bytes(query[:2], "big") or not flags & 0x8000
            or flags & 0x7a40 or flags & 15 not in (0, 3) or questions != 1
            or data[12:len(query)].lower() != query[12:].lower()):
        return False
    pos = len(query)
    try:
        for _ in range(answers + authority + additional):
            pos = _dns_name_end(data, pos)
            kind, rrclass, ttl, length = struct.unpack_from("!HHIH", data, pos)
            if (kind == 1 and rrclass == 1 and length != 4) or (kind == 41 and ttl >> 16):
                return False
            pos += 10 + length
            if pos > len(data):
                return False
    except (struct.error, ValueError):
        return False
    return pos == len(data)


def _port53_exchange(domain, address, port, route_ok, *, bind_socket=None):
    labels = domain.removesuffix(".").split(".")
    if (len(domain) > 254 or not all(re.fullmatch(r"[a-zA-Z0-9-]{1,63}", part) for part in labels)):
        return "source_error"
    question = b"".join(bytes([len(part)]) + part.encode("ascii") for part in labels) + b"\x00\x00\x01\x00\x01"
    if len(question) - 4 > 255:
        return "source_error"
    query = struct.pack("!6H", secrets.randbits(16), 0x0100, 1, 0, 0, 0) + question
    family = socket.AF_INET if address.version == 4 else socket.AF_INET6
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            if not route_ok():
                return "route_mismatch"
            if bind_socket is not None:
                bind_socket(sock)
            sock.settimeout(1.1)
            # UDP connect restricts replies to the selected numeric address and
            # port. Callers may additionally constrain the outgoing interface.
            sock.connect((str(address), port))
            for _ in range(2):
                if not route_ok():
                    return "route_mismatch"
                sock.send(query)
                try:
                    response = sock.recv(65535)
                except socket.timeout:
                    continue
                if not route_ok():
                    return "route_mismatch"
                return "reply" if _matches_dns_reply(response, query) else "invalid_reply"
            return "timeout"
    except OSError:
        return "source_error"


def port53_probe(domain, tun):
    """Challenge a numeric default resolver only while its route is the project TUN."""
    try:
        if not re.fullmatch(r"utun[0-9]+", tun):
            return "route_mismatch"
        index = socket.if_nametoindex(tun)
        resolvers = default_resolvers(resolver_view())
        for value in resolvers:
            if "%" in value:
                continue
            address = ipaddress.ip_address(value)
            if address.is_loopback or address.is_link_local or address.is_multicast or address.is_unspecified:
                continue
            def route_ok():
                data = read_cmd("/sbin/route", "-n", "get", "-inet" if address.version == 4 else "-inet6",
                                str(address))
                return (socket.if_nametoindex(tun) == index
                        and re.search(r"^\s*interface:\s*" + re.escape(tun) + r"\s*$", data, re.M) is not None
                        and not re.search(r"\b(?:REJECT|BLACKHOLE)\b", data))
            return _port53_exchange(domain, address, 53, route_ok)
        return "route_mismatch"
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError):
        return "source_error"


def control_probe():
    # One TCP handshake by the verifier, so a silent physical capture cannot pass.
    with socket.create_connection((DOH_IP, 443), timeout=2):
        pass


NATIVE_DOH_STATES = frozenset({
    "tun_doh", "invalid_probe", "log_unavailable", "log_limit", "log_incomplete",
    "request_unconfirmed", "question_unconfirmed", "task_unconfirmed", "ambiguous",
    "socket_unconfirmed", "socket_before_missing", "socket_after_missing", "interface_mismatch", "path_changed",
})


class _AmbiguousDoH(ValueError):
    pass


def _native_doh_status(events, pid, interface, first=0, last=None):
    """Match one system A request to one HTTPS transaction and its socket path."""
    if last is None:
        last = len(events)

    def one(pattern, begin=first, end=last):
        regex = re.compile(pattern)
        results = [(i, match) for i, (_, msg) in enumerate(events[begin:end], begin)
                   if (match := regex.search(msg))]
        if len(results) > 1:
            raise _AmbiguousDoH
        result, = results
        return result

    stage = "request_unconfirmed"
    try:
        start, request = one(r"^\[(R\d+)\] DNSServiceGetAddrInfo START -- .*protocols: 1, "
                             r".*interface index: 0, client pid: " + str(pid) + r" \(dns-sd\)(?:,|$)")
        stage = "question_unconfirmed"
        mapped, assignment = one(r"^\[" + request[1] + r"->(Q\d+)\] Question assigned DNS service \d+$", start + 1)
        question = r"^\[" + assignment[1] + r"\] "
        sent, outbound = one(question + r"Sent \d+-byte query #1 to (\S+) over HTTPS .*?, (\S+) IN A\?", mapped + 1)
        received, answer = one(question + r"Received acceptable \d+-byte response from (\S+) over HTTPS .*?, (\S+) IN A\?", sent + 1)
        if (outbound.groups() != answer.groups() or any("<" in key for key in outbound.groups())
                or not re.search(r"flags: \S+ \(R/Query, [^)]*\b(?:NoError|NXDomain)\)", answer[0])):
            return stage
        one(r"^\[" + request[1] + "->" + assignment[1]
            + r"\] DNSServiceGetAddrInfo result -- event: add, expired: no, .*type: A,", received + 1)

        # CFNetwork omits the question ID. Bind the sending thread's ready →
        # Task.resume → Sent synchronous sequence before examining other tasks.
        stage = "task_unconfirmed"
        ready_pattern = re.compile(question + r"Querier session event -- type: ready,")
        ready_events = [(i, msg) for i, (_, msg) in enumerate(events[mapped + 1:sent], mapped + 1)
                        if ready_pattern.match(msg)]
        if len(ready_events) > 1:
            return "ambiguous"
        if ready_events and not ready_events[0][1].endswith("error: 0/0x0 noErr"):
            return stage
        ready = ready_events[0][0] if ready_events else mapped
        interval = events[ready:received + 1]
        question_event = re.compile(r"^\[(Q\d+)\] (?:Sent |Received |Querier session event)")
        questions = {m[1] for _, msg in interval if (m := question_event.match(msg))}
        task_ids = {m[1] for _, msg in interval if (m := re.match(r"^Task (\S+) ", msg))}
        dispatch = [msg for thread, msg in events[ready:sent + 1] if thread == events[sent][0]]
        tokens = [m[1] for msg in dispatch if (m := re.match(r"^Task (\S+) resuming,", msg))]
        if len(tokens) > 1:
            return "ambiguous"
        token, = tokens
        if (any(m[1] != assignment[1] for msg in dispatch if (m := question_event.match(msg)))
                or not re.fullmatch(r"<[0-9a-fA-F-]{36}>\.<\d+>", token)):
            return stage
        task = r"^Task " + re.escape(token)
        resumed, launch = one(task + r" resuming,.*", ready + 1, sent)
        if events[resumed][0] != events[sent][0] or (ready_events and events[ready][0] != events[sent][0]):
            return stage
        attached, connection = one(task + r" now using Connection (\d+)$", sent + 1, received)
        done, _ = one(task + " done using Connection " + connection[1] + "$", attached + 1, received)
        _, summary = one(task + r" summary for task success (\{.*\})$", done + 1, received)
        fields = [field.strip().split("=", 1) for field in summary[1][1:-1].split(",")]
        if any(len(pair) != 2 for pair in fields):
            return stage
        data = dict(fields)
        if len(data) != len(fields):
            return stage
        metrics = {key + "=" + value for key, value in fields}
        if not {"response_status=200", "connection=" + connection[1], "cache_hit=false"} <= metrics:
            return stage
        details = [msg for _, msg in events[sent + 1:received] if re.match(task + r" (sent request,|received response,)", msg)]
        if any(re.match(task + r" .*(?:failed|cancelled|status [45]\d\d\b)", msg)
               for _, msg in events[sent + 1:received]):
            return stage
        if details:
            write, _ = one(task + r" sent request,", attached + 1, done)
            read, _ = one(task + r" received response, status 200\b", write + 1, done)
            if len(details) != 2:
                return "ambiguous"
            activity_start_limit = write
        else:
            # Some CFNetwork versions emit only the per-task transaction
            # metrics. Require byte counts for BOTH directions and a complete
            # ordered exchange, then bracket assignment through end-of-response.
            # Task.done later releases the connection and can retire its flow.
            numeric = ("request_bytes", "response_bytes", "request_start_ms", "request_duration_ms",
                       "response_start_ms", "response_duration_ms", "transaction_duration_ms")
            if not all(re.fullmatch(r"[0-9]{1,12}", data.get(k, "")) for k in numeric):
                return stage
            req, resp, begin, send_ms, reply, recv_ms, elapsed = [int(data[k]) for k in numeric]
            # Millisecond-rounded start and elapsed times can differ by one.
            if not (req > 0 and resp > 0 and 0 <= begin <= reply <= elapsed + 1
                    and begin + send_ms <= reply + 1 and reply + recv_ms <= elapsed + 1):
                return stage
            finish, _ = one(task + r" response ended(?:,| |$)", attached + 1, done)
            activity_start_limit = finish
            write, read = attached, finish
        stage = "socket_unconfirmed"
        socket_flow = re.compile(r"\[(C" + connection[1] + r"(?:\.\d+)*)\s")
        sockets = [(i, flow[1], msg) for i, (_, msg) in enumerate(events)
                   if " socket-flow " in msg and (flow := socket_flow.search(msg))]
        # Parent flows can describe the VPN policy interface. Use the concrete
        # socket confirmed on both sides of the request in the probe interval.
        # A multiplexed connection may report its path only on busy/idle changes.
        before = [i for i, _, _ in sockets if i < write]
        after = [i for i, _, _ in sockets if i > read]
        left, right = before[-1] if before else write, after[0] if after else read
        external_anchor = left < first or right >= last
        if not details or not ready_events or external_anchor or task_ids != {token} or questions != {assignment[1]}:
            # HTTP/2 may multiplex several simultaneous queries. Tie this
            # Task's unique activity UUID to both CFNetwork connection events
            # and its completion inside the response callback's thread.
            stage = "task_unconfirmed"
            uuid = r"[A-Fa-f0-9]{8}(?:-[A-Fa-f0-9]{4}){3}-[A-Fa-f0-9]{12}"
            activity = re.search(r"\bactivity\((" + uuid + r")\)$", launch[0])
            if not activity:
                return stage
            aid = r"\[" + activity[1] + r"\]"
            activate, _ = one(r"^Activated <nw_activity [^>]*" + aid, ready + 1, resumed)
            if events[activate][0] != events[sent][0]:
                return stage
            if not ready_events:
                # Persisted logs can omit the debug-level ready event. Require
                # the same unique activity inline on BOTH synchronous callbacks.
                send_thread = events[sent][0]
                inline = [i for i in range(activate, sent + 1) if events[i][0] == send_thread]
                if inline != [activate, resumed, sent]:
                    return stage
            conn = r"^\[C" + connection[1] + r"\] event: client:"
            one(conn + r"start_activity .*activity <nw_activity [^>]*" + aid, attached, activity_start_limit)
            one(conn + r"end_activity .*activity <nw_activity [^>]*" + aid, done, received)
            finished, _ = one(task + r" finished successfully$", done, received)
            complete, _ = one(r"^<nw_activity [^>]*" + aid + r" .*complete with reason 2 \(success\)",
                              finished + 1, received)
            thread = events[received][0]
            if events[finished][0] != thread or events[complete][0] != thread:
                return stage
            if not ready_events and [
                    i for i in range(finished, received + 1) if events[i][0] == thread
            ] != [finished, complete, received]:
                return stage
            # No other completion or query dispatch can claim the callback.
            if any(tid == thread and (msg.startswith(("Task ", "[Q")) or "complete with reason" in msg)
                   for i, (tid, msg) in enumerate(events[finished + 1:received], finished + 1) if i != complete):
                return stage
        stage = "socket_unconfirmed"
        samples = [(name, msg) for i, name, msg in sockets if left <= i <= right]
        changed = re.compile(r"migrat|replac|cancel|disconnect|unsatisfied|unviable|not viable|"
                             r"failed|failure|path[_ :]+chang|better[_ ]path", re.I)
        viable = re.compile(r" ready socket-flow \(satisfied(?: \(Path is satisfied\))?, viable, interface: "
                            r"(\w+)(?=[,)])")
        def concrete_interface(msg):
            flow = viable.search(msg)
            if flow and re.findall(r"\binterface: (\w+)", msg) == [flow[1]]:
                return flow[1]
            return None

        # Missing a bracket cannot hide a contrary observation during this
        # fully attributed exchange. Other connections do not enter this set.
        in_flight = [(name, concrete_interface(msg)) for i, name, msg in sockets if write < i < read]
        leaves = {name for name, msg in samples if concrete_interface(msg)}
        if len(leaves) > 1:
            return "ambiguous"
        names = {"C" + connection[1], *leaves}
        branch = re.compile(r"\[(?:" + "|".join(re.escape(n) for n in names) + r")(?=[\s:\]])")
        if any(branch.search(msg) and changed.search(msg) for _, msg in events[write:read + 1]):
            return "path_changed"
        if any(dev is not None and dev != interface for _, dev in in_flight):
            return "interface_mismatch"
        if not before or not after:
            if not before and not after:
                return stage
            return "socket_before_missing" if not before else "socket_after_missing"

        conn_ref = re.compile(r"\[C" + connection[1] + r"(?:\.\d+)*(?=[\s:\]])")
        if any(conn_ref.search(msg) and changed.search(msg) for _, msg in events[left + 1:right]):
            return "path_changed"
        # Darwin displays the last 'ready socket-flow' in protocol-unregister
        # messages as well. A teardown is never a path witness. If it begins
        # after response completion, it does not prove a mid-I/O route change.
        # Do not jump across it to a later flow with a recycled identifier.
        if changed.search(events[left][1]):
            return "socket_before_missing"
        if changed.search(events[right][1]):
            return "socket_after_missing"
        if len({name for name, _ in samples}) != 1:
            return "ambiguous"
        if external_anchor and "reused=1" not in metrics:
            return stage
        if external_anchor:
            # A long-lived connection can acquire a new leaf or peer. Require
            # the same explicit (possibly Apple-hashed) peer and port on each
            # context witness; a generic <private> address cannot bind them.
            peer = re.compile(r"\[" + re.escape(samples[0][0]) + r"\s+(\S+) ready socket-flow ")
            endpoints = set()
            for _, msg in samples:
                match = peer.search(msg)
                if not match or "<" in match[1] or not re.search(r":\d+$", match[1]):
                    return stage
                endpoints.add(match[1])
            if len(endpoints) != 1:
                return "path_changed"
        interfaces = {concrete_interface(msg) for _, msg in samples}
        if None in interfaces:
            return stage
        if len(interfaces) != 1:
            return "path_changed"
        return "tun_doh" if interface in interfaces else "interface_mismatch"
    except _AmbiguousDoH:
        return "ambiguous"
    except ValueError:
        return stage


def _native_doh_match(events, pid, interface):
    return _native_doh_status(events, pid, interface) == "tun_doh"


def _doh_records_status(records, pid, started, ended, interface):
    # Only socket witnesses may use extra context from this same TUN lifetime.
    # Every part of the application request itself has to fit inside the probe.
    first = last = None
    previous = None
    for i, (stamp, _, _) in enumerate(records):
        if previous is not None and stamp < previous:
            return "log_incomplete"
        previous = stamp
        if started <= stamp <= ended:
            if first is None:
                first = i
            last = i + 1
    if first is None:
        return "request_unconfirmed"
    return _native_doh_status([(thread, msg) for _, thread, msg in records], pid, interface, first, last)


def native_doh_evidence(pid, started, ended, interface, *, live=None, sources=None, lookback_since=None):
    """Bounded local log inspection. Raw logs, hosts, task IDs and PIDs are never saved."""
    if (platform.system() != "Darwin" or type(pid) is not int or pid <= 0
            or not isinstance(interface, str) or not re.fullmatch(r"utun\d+", interface)
            or type(started) not in (int, float) or type(ended) not in (int, float)
            or not 0 < ended - started <= 30):
        if sources is not None:
            sources["archive"] = "invalid_probe"
            if live is not None:
                sources["live"] = "invalid_probe"
        return "invalid_probe"
    if lookback_since is None and live is not None:
        candidate = getattr(live, "active_since", None)
        if type(candidate) in (int, float):
            lookback_since = candidate
    if lookback_since is not None and (type(lookback_since) not in (int, float) or lookback_since > started):
        lookback_since = None
    archived = (_archived_doh_status(pid, started, ended, interface) if lookback_since is None
                else _archived_doh_status(pid, started, ended, interface, lookback_since=lookback_since))
    if sources is not None:
        sources["archive"] = archived
    if live is None:
        return archived
    try:
        state, records = live.read(started, ended)
        if state == "ok":
            streamed = _doh_records_status(records, pid, started, ended, interface)
        elif state in ("log_unavailable", "log_limit", "log_incomplete"):
            streamed = state
        else:
            streamed = "log_incomplete"
    except (OSError, ValueError, TypeError, RuntimeError):
        streamed = "log_unavailable"
    if sources is not None:
        sources["live"] = streamed
    # Each source must independently prove the whole chain. A contradictory
    # transaction identity or a concrete route change overrides a positive.
    for result in (streamed, archived):
        if result in ("interface_mismatch", "path_changed", "ambiguous"):
            return result
    if "tun_doh" in (streamed, archived):
        return "tun_doh"
    missing_source = {"log_limit", "log_incomplete", "log_unavailable", "request_unconfirmed"}
    return archived if streamed in missing_source and archived not in missing_source else streamed


def _archived_doh_status(pid, started, ended, interface, *, lookback_since=None):
    try:
        context_start = started if lookback_since is None else max(lookback_since, started - NativeDNSLog.lookback)
        bounds = [datetime.datetime.fromtimestamp(t).strftime("%Y-%m-%d %H:%M:%S")
                  for t in (context_start, ended + 1)]
        cmd = ["/usr/bin/log", "show", "--style", "ndjson", "--info", "--debug",
               "--start", bounds[0], "--end", bounds[1], "--predicate", 'process == "mDNSResponder"']
        limit = 4 * 1024 * 1024
        with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as log:
            timer = threading.Timer(5, log.kill)
            timer.start()
            try:
                raw = log.stdout.read(limit + 1)
                if len(raw) > limit:
                    log.kill()
                    return "log_limit"
                if log.wait() != 0:
                    return "log_unavailable"
            finally:
                timer.cancel()
                timer.join()
        records = []
        daemons = set()
        lines = raw.splitlines()
        if not lines or json.loads(lines[-1]) != {"count": len(lines) - 1, "finished": 1}:
            return "log_incomplete"
        for line in lines[:-1]:
            row = json.loads(line)
            if not isinstance(row, dict) or row.get("eventType") == "lossEvent":
                return "log_incomplete"
            if row.get("processImagePath") != "/usr/sbin/mDNSResponder":
                continue
            timestamp = row["timestamp"]
            # Python 3.9 requires a colon in the numeric UTC offset.
            stamp = datetime.datetime.fromisoformat(re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", timestamp)).timestamp()
            if context_start <= stamp <= ended:
                daemons.add((row["bootUUID"], row["processID"]))
                records.append((stamp, row["threadID"], row["eventMessage"]))
        if not any(started <= stamp <= ended for stamp, _, _ in records):
            return "request_unconfirmed"
        if len(daemons) != 1:
            return "ambiguous"
        if lookback_since is None:
            return _native_doh_status([(thread, msg) for _, thread, msg in records], pid, interface)
        return _doh_records_status(sorted(records, key=lambda r: r[0]), pid, started, ended, interface)
    except (OSError, subprocess.SubprocessError):
        return "log_unavailable"
    except (OverflowError, TypeError, KeyError, ValueError):
        return "log_incomplete"


def native_doh_path(pid, started, ended, interface):
    return native_doh_evidence(pid, started, ended, interface) == "tun_doh"


class NativeDNSLog:
    """A single private, bounded live source for native DNS transport evidence."""
    max_line = 256 * 1024
    max_bytes = 12 * 1024 * 1024
    max_events = 40000
    lookback = 15
    tail = 2

    def __init__(self):
        self.proc = self.reader = None
        self.active_since = self.active_until = self.listening = None
        self.records = []
        self.state = "log_unavailable"

    def __enter__(self):
        if platform.system() != "Darwin":
            return self
        cmd = ["/usr/bin/log", "stream", "--style", "ndjson", "--level", "debug",
               "--timeout", "180", "--predicate", 'process == "mDNSResponder"']
        try:
            self.proc = subprocess.Popen(_capture_command(cmd), stdin=subprocess.DEVNULL,
                                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                         env={**os.environ, "LC_ALL": "C"})
        except OSError:
            return self
        self.state = "log_incomplete"
        self.reader = threading.Thread(target=self._consume, daemon=True)
        self.reader.start()
        return self

    def _consume(self):
        # Only this thread owns the records until it has read the terminal footer.
        # Wait for EOF even after the footer so a truncated/extended stream fails.
        count = size = 0
        footer = False
        identity = None
        try:
            with self.proc.stdout as source:
                while True:
                    raw = source.readline(self.max_line + 1)
                    if not raw:
                        break
                    if len(raw) > self.max_line:
                        self.state = "log_limit"
                        return
                    if raw == b"\n":
                        continue
                    if self.listening is None and raw.startswith(b"Filtering the log data using "):
                        self.listening = time.time()
                        continue
                    row = json.loads(raw)
                    if not isinstance(row, dict) or footer:
                        return
                    if "finished" in row:
                        footer = (type(row.get("count")) is int and type(row["finished"]) is int and
                                  row == {"finished": 1, "count": count})
                        if not footer:
                            return
                        continue
                    count += 1
                    if not row.get("eventType") or row["eventType"] == "lossEvent":
                        return
                    if row.get("processImagePath") != "/usr/sbin/mDNSResponder":
                        continue
                    daemon = (row["bootUUID"], row["processID"])
                    # Live records on Darwin may have an empty bootUUID. This
                    # one local stream and its pipe cannot survive an OS reboot.
                    # Require the same daemon identity throughout its lifetime.
                    if not isinstance(daemon[0], str) or type(daemon[1]) is not int or daemon[1] <= 0:
                        return
                    if identity is not None and daemon != identity:
                        return
                    identity = daemon
                    timestamp = re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", row["timestamp"])
                    parsed = datetime.datetime.fromisoformat(timestamp)
                    thread, message, ticks = row["threadID"], row["eventMessage"], row["machTimestamp"]
                    if (parsed.tzinfo is None or type(thread) is not int or not isinstance(message, str)
                            or type(ticks) is not int or ticks < 0):
                        return
                    # Keep compact events, never the full unified-log JSON/backtrace.
                    size += len(message.encode("utf-8"))
                    if size > self.max_bytes or count > self.max_events:
                        self.state = "log_limit"
                        return
                    self.records.append((parsed.timestamp(), thread, message, ticks))
            if footer and identity is not None and self.listening is not None:
                self.state = "ok"
        except (OSError, OverflowError, KeyError, TypeError, ValueError):
            return

    def mark_active(self):
        """Caller just confirmed this overlay and its TUN identity."""
        if self.active_since is None and self.proc is not None and self.proc.poll() is None:
            self.active_since = time.time()

    def mark_until(self):
        """Caller revalidated the same overlay and TUN after normal-mode restoration."""
        if self.active_since is not None and self.proc is not None and self.proc.poll() is None:
            self.active_until = time.time()

    def _stop(self):
        if self.proc is None:
            return
        try:
            if self.proc.poll() is None:
                self.proc.send_signal(signal.SIGINT)
            self.proc.wait(timeout=2)
        except (OSError, subprocess.TimeoutExpired):
            if self.proc.poll() is None:
                try:
                    self.proc.kill()
                except ProcessLookupError:
                    pass
            try:
                self.proc.wait(timeout=2)
            except (OSError, subprocess.TimeoutExpired):
                self.state = "log_incomplete"
                return
        self.reader.join(2)
        if self.reader.is_alive() or self.proc.returncode != 0:
            if self.state == "ok":
                self.state = "log_incomplete"

    def read(self, started, ended):
        """Finalize this source and return only records inside the verified lifetime."""
        self._stop()
        if self.state != "ok":
            return self.state, ()
        if (self.active_since is None or self.active_until is None or self.listening is None or
                not max(self.active_since, self.listening) <= started < ended <= self.active_until):
            return "log_incomplete", ()
        first = max(self.active_since, self.listening, started - self.lookback)
        last = min(self.active_until, ended + self.tail)
        # The live tool interleaves CPU/thread buffers in delivery order. Use
        # the OS event clock, retaining original wall times for probe boundaries.
        ordered = sorted(self.records, key=lambda row: row[3])
        for left, right in zip(ordered, ordered[1:]):
            if left[0] - right[0] > 0.002 or (left[3] == right[3] and left[1] != right[1]):
                return "log_incomplete", ()
        return "ok", tuple(row[:3] for row in ordered if first <= row[0] <= last)

    def __exit__(self, *_):
        self._stop()
        self.records.clear()


@dataclass
class NativeDNSProbe:
    started: float
    pid: int = 0
    ended: float = 0.0
    status: str = "source_error"
    _ready: threading.Event = field(default_factory=threading.Event, repr=False, compare=False)

    def wait_result(self, timeout_seconds):
        if self.status == "pending":
            self._ready.wait(timeout_seconds)
        return self.status

    def read(self, stream, domain):
        # Drain while the process is alive and retain only callback categories.
        replies = set()
        try:
            for line in stream:
                outcome = native_dns_result(domain, line)
                if outcome != "no_callback":
                    replies.add(outcome)
                    self.status = _native_outcome(replies)
                    self._ready.set()
        except (ValueError, OSError):
            self.status = "source_error"
        finally:
            if self.status == "pending":
                self.status = "no_callback"
            self._ready.set()


def _native_outcome(replies):
    if "answer" in replies and "no_record" in replies:
        return "source_error"
    return next((s for s in ("answer", "no_record", "cached_answer", "cached_no_record") if s in replies),
                "no_callback")


def native_dns_result(domain, output):
    """Return only a callback category. dns-sd prints DNSServiceFlags in hex."""
    # Apple's dns-sd uses %2d for the hour, with a leading space before 10 AM.
    row = re.compile(r"^(?:[ 0][0-9]|1[0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]\.\d+\s+Add\s+([0-9a-f]+)\s+\d+\s+"
                     r"(\S+)\s+([0-9.]+)\s+\d+(?:\s+(No Such Record))?\s*$", re.I)
    replies = set()
    for line in output.splitlines():
        match = row.fullmatch(line)
        if not match or match[2].lower() != domain.lower().rstrip(".") + ".":
            continue
        flags = int(match[1], 16)
        if not flags & 2:  # kDNSServiceFlagsAdd
            continue
        try:
            address = ipaddress.IPv4Address(match[3])
        except ValueError:
            continue
        negative = bool(match[4])
        if negative != address.is_unspecified:
            continue
        cached = flags & (0x40000000 | 0x80000000)  # AnsweredFromCache / ExpiredAnswer
        replies.add(("cached_" if cached else "") + ("no_record" if negative else "answer"))
    return _native_outcome(replies)


@contextmanager
def system_dns_probe(domain):
    # A dedicated process identifies exactly this native query in mDNSResponder.
    result = NativeDNSProbe(time.time())
    # The VPN worker ignores SIGTERM to protect the tunnel. Restore it in a
    # fresh interpreter before exec, keeping the PID used in resolver logs.
    # A preexec_fn would be unsafe in the multi-threaded worker.
    launch = ("import os,signal,sys\n"
              "signal.signal(signal.SIGTERM, signal.SIG_DFL)\n"
              "os.execv(sys.argv[1], sys.argv[1:])")
    command = [sys.executable, "-I", "-S", "-c", launch, "/usr/bin/dns-sd", "-G", "v4",
               domain.rstrip(".") + "."]
    try:
        process = subprocess.Popen(command,
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                   env={**os.environ, "LC_ALL": "C"}, text=True, errors="replace")
    except OSError:
        try:
            yield result
        finally:
            result.ended = time.time()
        return
    with process:
        result.pid = process.pid
        result.status = "pending"
        reader = threading.Thread(target=result.read, args=(process.stdout, domain), daemon=True)
        reader.start()
        try:
            yield result
        finally:
            result.ended = time.time()
            running = process.poll() is None
            if running:
                process.terminate()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                running = False
            reader.join(2)
            if not running or process.returncode not in (0, -signal.SIGTERM) or reader.is_alive():
                result.status = "source_error"


_TARGET_PROBE_SECONDS = 5
_TARGET_PROBE_LOCK = threading.Lock()


def _connect_claude(host, deadline):
    # Resolve once. getaddrinfo can outlive the overall deadline on any OS;
    # recheck before opening each socket and before sending an HTTP request.
    records = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    context = ssl.create_default_context()
    for family, _, _, _, target in records:
        if family not in (socket.AF_INET, socket.AF_INET6):
            continue
        public_address(target[0])
        if deadline <= time.monotonic():
            raise TimeoutError
        raw = socket.socket(family, socket.SOCK_STREAM)
        try:
            raw.settimeout(max(0.001, deadline - time.monotonic()))
            raw.connect(target)
        except OSError:
            raw.close()
            if deadline <= time.monotonic():
                raise TimeoutError
            continue
        try:
            raw.settimeout(max(0.001, deadline - time.monotonic()))
            tls = context.wrap_socket(raw, server_hostname=host)
        finally:
            raw.close()
        connection = http.client.HTTPSConnection(host, timeout=_TARGET_PROBE_SECONDS, context=context)
        connection.sock = tls
        return connection
    raise OSError("no reachable destination")


def claude_target_probe():
    """One read-only target request, with a wall-clock deadline including DNS."""
    host = "claude.ai"
    sample = {"status": "unavailable", "ip": None, "region": None,
              "source": "claude.ai/cdn-cgi/trace",
              "at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
              "scope": "本机体检进程访问 claude.ai 的对端回显；Claude Desktop 出口及账号地区须单独核实。"}
    deadline = time.monotonic() + _TARGET_PROBE_SECONDS
    complete = queue.Queue(maxsize=1)
    if not _TARGET_PROBE_LOCK.acquire(blocking=False):
        return {**sample, "status": "timeout"}

    def observe():
        try:
            result = _read_claude_trace(host, sample.copy(), deadline)
        finally:
            _TARGET_PROBE_LOCK.release()
        complete.put(result)

    try:
        threading.Thread(target=observe, daemon=True).start()
    except RuntimeError:
        _TARGET_PROBE_LOCK.release()
        return sample
    try:
        return complete.get(timeout=max(0, deadline - time.monotonic()))
    except queue.Empty:
        return {**sample, "status": "timeout"}


def _read_claude_trace(host, sample, deadline):
    connection = None
    try:
        # No proxy environment credentials, cookies or automatic redirects.
        connection = _connect_claude(host, deadline)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        connection.sock.settimeout(remaining)
        connection.request("GET", "/cdn-cgi/trace", headers={
            "User-Agent": "Claude-Care-OSS/1.0", "Accept": "text/plain", "Cache-Control": "no-cache"})
        response = connection.getresponse()
        if response.status != 200:
            return sample
        if response.getheader("Content-Type", "").split(";", 1)[0].strip().lower() != "text/plain":
            raise ValueError("unexpected content type")
        raw = response.read(8193)
        if len(raw) > 8192:
            raise ValueError("oversized response")
        fields = {}
        for row in raw.decode("ascii").splitlines():
            key, separator, value = row.partition("=")
            if not separator or not re.fullmatch(r"[a-z0-9_]+", key) or key in fields:
                raise ValueError("malformed trace")
            fields[key] = value
        region = fields.get("loc", "")
        ip = fields.get("ip", "")
        if fields.get("h") != host or not re.fullmatch(r"[A-Z]{2}", region) or "%" in ip:
            raise ValueError("invalid trace fields")
        address = public_address(ip)
        sample.update(status="ok", ip=str(address), region=region)
    except (TimeoutError, socket.timeout):
        sample["status"] = "timeout"
    except (ValueError, http.client.IncompleteRead):
        sample["status"] = "invalid_reply"
    except (OSError, http.client.HTTPException):
        pass
    finally:
        if connection is not None:
            connection.close()
    return sample
