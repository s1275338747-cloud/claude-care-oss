"""Interpreter, host architecture and external sing-box discovery."""

import base64
import contextlib
from dataclasses import dataclass
import hmac
import http.client
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import secrets
import select
import socket
import socketserver
import sqlite3
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parent.parent
RELEASES = "https://github.com/SagerNet/sing-box/releases"


def require_python(version=None):
    version = sys.version_info if version is None else version
    if tuple(version[:2]) < (3, 9):
        raise ValueError("需要 Python 3.9 或更新版本。https://www.python.org/downloads/")


def describe():
    system = platform.system()
    machine = platform.machine().lower()
    native = machine
    if system == "Windows":
        native = (os.environ.get("PROCESSOR_ARCHITEW6432") or
                  os.environ.get("PROCESSOR_ARCHITECTURE") or machine).lower()
    elif system == "Darwin" and machine == "x86_64":
        try:
            translated = subprocess.run(["/usr/sbin/sysctl", "-in", "sysctl.proc_translated"],
                                        capture_output=True, text=True, timeout=2)
            if translated.stdout.strip() == "1":
                native = "arm64"
        except (OSError, subprocess.SubprocessError):
            pass
    names = {"aarch64": "arm64", "amd64": "x64", "x86_64": "x64"}
    return {"python": platform.python_version(), "system": system,
            "architecture": names.get(native, native), "interpreter_architecture": names.get(machine, machine)}


def install_hint(system):
    return {"Darwin": "brew install sing-box", "Windows": "winget install SagerNet.sing-box"}.get(
        system, RELEASES)


def candidates(root, system, env):
    name = "sing-box.exe" if system == "Windows" else "sing-box"
    yield root / "bin" / name
    for entry in os.get_exec_path(env):
        directory = Path(entry.strip('"'))
        if directory.is_absolute():
            yield directory / name
    if system == "Darwin":
        yield Path("/opt/homebrew/bin") / name
        yield Path("/usr/local/bin") / name
    if system == "Windows":
        for key, relative in (("LOCALAPPDATA", "Microsoft/WinGet/Links"),
                              ("ProgramFiles", "WinGet/Links"), ("ProgramFiles", "sing-box"),
                              ("USERPROFILE", "scoop/shims"), ("ChocolateyInstall", "bin")):
            if env.get(key):
                yield Path(env[key]) / relative / name


def find_sing_box(root=None, system=None, env=None):
    system = system or platform.system()
    for candidate in candidates(ROOT if root is None else Path(root), system,
                                os.environ if env is None else env):
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate.resolve()
    raise ValueError(f"找不到可执行的 sing-box。安装后重试：{install_hint(system)}")


def _proxy_address(value, scheme="http"):
    """WinINET's http=/https= keys select destination protocols, not proxy TLS."""
    try:
        addr = urlsplit(value if "://" in value else scheme + "://" + value)
        if addr.scheme not in ("http", "https", "socks", "socks5") or not addr.hostname or not addr.port:
            return None
        if addr.path not in ("", "/") or addr.query or addr.fragment:
            return None
        node = {"type": "socks" if addr.scheme.startswith("socks") else "http",
                "server": addr.hostname, "server_port": addr.port}
        if node["type"] == "socks":
            node["version"] = "5"
        if addr.scheme == "https":
            node["tls"] = {"enabled": True}
        for key in ("username", "password"):
            if getattr(addr, key) is not None:
                node[key] = unquote(getattr(addr, key))
        return node
    except (AttributeError, ValueError):
        return None


def _system_proxies(system):
    if system == "Darwin":
        output = subprocess.check_output(["/usr/sbin/scutil", "--proxy"], text=True,
                                         stderr=subprocess.DEVNULL, timeout=3)
        # The indented __SCOPED__ dictionaries are per-service overrides.
        fields = dict(re.findall(r"^  (\w+) : ([^\r\n]+)$", output, re.M))
        for kind, proto in (("SOCKS", "socks"), ("HTTP", "http"), ("HTTPS", "http")):
            host = fields.get(kind + "Proxy", "").strip()
            port = fields.get(kind + "Port", "")
            if fields.get(kind + "Enable") == "1" and host and port.isdigit():
                if ":" in host and not host.startswith("["):
                    host = "[" + host + "]"
                yield _proxy_address(f"{host}:{port}", proto)
    elif system == "Windows":
        import winreg
        try:
            key = winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                                 r"Software\Microsoft\Windows\CurrentVersion\Internet Settings")
        except FileNotFoundError:
            return
        with key:
            try:
                enabled = winreg.QueryValueEx(key, "ProxyEnable")[0]
                servers = winreg.QueryValueEx(key, "ProxyServer")[0]
            except FileNotFoundError:
                return
        if enabled == 1 and isinstance(servers, str):
            for token in servers.split(";"):
                proto, sep, addr = token.strip().partition("=")
                if not sep:
                    yield _proxy_address(proto)
                elif proto.lower() in ("http", "https", "socks"):
                    yield _proxy_address(addr.strip(), "socks" if proto.lower() == "socks" else "http")


def _local_bytes(path, limit=8 << 20):
    st = path.lstat()
    # dataless (Darwin); reparse/offline/recall-on-open or on-data (Windows).
    if (not stat.S_ISREG(st.st_mode) or st.st_size > limit
            or getattr(st, "st_flags", 0) & 0x40000000
            or getattr(st, "st_file_attributes", 0) & 0x441400):
        raise ValueError("不是本地普通配置文件，或超过大小限制")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("超过大小限制")
    return data


def _profile_rows(directory):
    # Source WAL can contain the only up-to-date records. SQLite may create or
    # update SHM even during a read; let it operate only on a private copy.
    paths = [directory / "settings.db", directory / "settings.db-wal"]
    def revision(path):
        try:
            st = path.stat()
            return st.st_ino, st.st_size, st.st_mtime_ns
        except FileNotFoundError:
            return None
    before = [revision(p) for p in paths]
    if not before[0]:
        return []
    with tempfile.TemporaryDirectory() as tmp:
        for p, rev in zip(paths, before):
            if rev:
                (Path(tmp) / p.name).write_bytes(_local_bytes(p, 32 << 20))
        if before != [revision(p) for p in paths]:
            raise ValueError("目录在读取期间已变化")
        uri = (Path(tmp) / paths[0].name).as_uri() + "?mode=ro"
        with contextlib.closing(sqlite3.connect(uri, uri=True)) as db:
            rows = db.execute('SELECT id,type,path FROM profiles ORDER BY "order",id LIMIT 256').fetchall()
            selected = None
            try:
                pref = db.execute("SELECT data FROM preferences WHERE name='selected_profile_id'").fetchone()
            except sqlite3.OperationalError:
                pref = None
            # BinaryCodable serializes a primitive Int64 as a ZigZag varint.
            if pref and isinstance(pref[0], bytes) and 0 < len(pref[0]) <= 9:
                raw = pref[0]
                if all(b & 128 for b in raw[:-1]) and (len(raw) == 9 or raw[-1] < 128):
                    value = sum((b & 127) << (7*i) for i,b in enumerate(raw[:-1]))
                    value |= raw[-1] << (7*(len(raw)-1))
                    selected = (value >> 1) ^ -(value & 1)
            if selected is not None and not any(r[0] == selected for r in rows):
                extra = db.execute("SELECT id,type,path FROM profiles WHERE id=?", (selected,)).fetchone()
                if extra:
                    rows.append(extra)
    return sorted([(i == selected, t, p) for i, t, p in rows], key=lambda row: not row[0])


def _sfm_paths(home, notes):
    groups = home / "Library/Group Containers"
    clouds = home / "Library/Mobile Documents"
    for suffix in ("sfamt", "sfavt"):
        for group in sorted(groups.glob("*.io.nekohasekai." + suffix)):
            if group.is_symlink() or not group.is_dir():
                continue
            configs = group / "configs"
            seen = set()
            try:
                rows = _profile_rows(group)
            except (OSError, ValueError, sqlite3.Error):
                notes.append("SFM 本机配置索引未能读取")
                rows = []
            for selected, kind, saved in rows:
                if kind not in (0, 1, 2) or not isinstance(saved, str) or not saved:
                    continue
                owner = clouds / ("iCloud~io~nekohasekai~" + suffix) / "Documents" if kind == 1 else group
                path = owner / saved
                boundary = owner if kind == 1 else configs
                if (path.suffix.lower() != ".json" or ".." in Path(saved).parts
                        or not path.resolve().is_relative_to(boundary.resolve())
                        or path.is_symlink() or boundary.is_symlink()):
                    continue
                seen.add(path)
                label = "SFM 已选" if selected else "SFM 已登记"
                yield label + (" iCloud 本地副本" if kind == 1 else " 配置"), path
            if not configs.is_symlink():
                for path in sorted(configs.glob("*.json"))[:32]:
                    if path not in seen:
                        yield "SFM 缓存（未确认启用）", path


def _clash_listeners(data):
    # Parse only literal top-level listener keys. Never interpret nested YAML,
    # anchors, subscriptions or per-server nodes. Probe the candidates later.
    fields = re.findall(r"^(mixed-port|socks-port|port):[ \t]*(\d{1,5})[ \t]*(?:#[^\r\n]*)?\r?$",
                        data.decode("utf-8-sig"), re.M)
    for key, port in fields:
        if 0 < int(port) <= 65535:
            yield _proxy_address("127.0.0.1:" + port, "http" if key == "port" else "socks")


def discover_nodes():
    """Return bounded, deduplicated (source category, outbound) candidates and safe notes."""
    import config_builder as cfg
    system, home = platform.system(), Path.home()
    nodes, notes, seen = [], [], set()
    def add(label, outbound):
        if not isinstance(outbound, dict):
            return
        if len(nodes) >= 32:
            if "候选已达 32 项上限" not in notes:
                notes.append("候选已达 32 项上限")
            return
        try:
            tagged = {**outbound, "tag": "discovered"}
            node = cfg.select_node({"active": "discovered", "outbounds": [tagged]})
        except (ValueError, TypeError):
            return
        key = json.dumps(node, sort_keys=True)
        if key not in seen:
            seen.add(key)
            nodes.append((label, node))

    try:
        for node in _system_proxies(system):
            add("系统手动代理", node)
    except (OSError, subprocess.SubprocessError, ValueError):
        notes.append("系统手动代理状态未知")

    xdg_value = os.environ.get("XDG_CONFIG_HOME", "")
    xdg = Path(xdg_value) if Path(xdg_value).is_absolute() else home / ".config"
    profiles = [("sing-box 本机配置", xdg / "sing-box/config.json")]
    clash = [xdg / "clash/config.yaml", xdg / "mihomo/config.yaml"]
    ovpn = [home / "OpenVPN/config", xdg / "openvpn", *xdg.glob("*-vpn/private")]
    if system == "Darwin":
        profiles.extend(_sfm_paths(home, notes))
        profiles.extend(("sing-box 本机配置", base / "sing-box/config.json")
                        for base in (Path("/opt/homebrew/etc"), Path("/usr/local/etc"), home / "Library/Application Support"))
        state = home / "Library/Application Support"
        ovpn.append(home / "Library/Application Support/OpenVPN Connect/profiles")
    elif system == "Windows":
        state = Path(os.environ.get("APPDATA") or home / "AppData/Roaming")
        profiles.append(("sing-box 本机配置", state / "sing-box/config.json"))
        ovpn.append(state / "OpenVPN Connect/profiles")
    else:
        state = xdg
    for app in ("io.github.clash-verge-rev.clash-verge-rev", "com.github.clash-verge-rev.clash-verge-rev",
                "clash-verge", "clash-verge-rev"):
        clash.extend(state / app / name for name in ("clash-verge.yaml", "clash-verge-runtime.yaml", "config.yaml"))
    for path in clash:
        try:
            for node in _clash_listeners(_local_bytes(path)):
                add("Clash/Mihomo 本地监听配置（待验证）", node)
        except FileNotFoundError:
            continue
        except (OSError, ValueError):
            notes.append("Clash/Mihomo 本机监听配置读取不完整")
    for label, path in profiles:
        if len(nodes) == 32:
            notes.append("候选已达 32 项上限")
            break
        try:
            obj = json.loads(_local_bytes(path).decode("utf-8-sig"))
            if not isinstance(obj, dict) or not isinstance(obj.get("outbounds"), list):
                continue
            for row in obj["outbounds"]:
                add(label, row)
        except FileNotFoundError:
            continue
        except (OSError, UnicodeError, ValueError, RecursionError):
            notes.append(label + " 无法安全读取")
    count = sum(1 for folder in set(ovpn) for p in folder.glob("*.ovpn") if p.is_file())
    if count:
        notes.append(f"发现 {count} 个 .ovpn 文件，不属于支持的节点协议；未读取文件内容")
    return nodes, list(dict.fromkeys(notes))


@dataclass(frozen=True)
class VPNIdentity:
    name: str
    index: int
    address: str
    generation: int


def _vpn_query(*args):
    try:
        return subprocess.check_output(args, text=True, stderr=subprocess.DEVNULL,
                                       timeout=2, env={**os.environ, "LC_ALL": "C"})
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError("无法读取已有 VPN 接口状态") from None


def _read_vpn(name):
    if platform.system() != "Darwin" or not re.fullmatch(r"utun[0-9]{1,5}", name):
        raise RuntimeError("未确认 macOS utun 接口")
    raw = _vpn_query("/sbin/ifconfig", "-v", name)
    flags = re.search(r"^" + name + r": flags=[0-9a-fA-F]+<([^>]+)>[^\n]*\bindex (\d+)\b", raw, re.M)
    addresses = re.findall(r"^\s+inet ([0-9.]+)\s", raw, re.M)
    generation = re.search(r"^\s*generation id:\s*(\d+)\s*$", raw, re.M)
    if (not flags or not {"UP", "POINTOPOINT", "RUNNING"}.issubset(flags[1].split(","))
            or len(addresses) != 1 or not generation):
        raise RuntimeError("隧道未就绪，或缺少可核验的接口世代和唯一 IPv4 源地址")
    try:
        address = ipaddress.IPv4Address(addresses[0])
        index = socket.if_nametoindex(name)
    except (ValueError, OSError):
        raise RuntimeError("无法核对隧道身份") from None
    if (index <= 0 or index != int(flags[2]) or address.is_unspecified
            or address.is_multicast or address.is_loopback or address.is_link_local):
        raise RuntimeError("隧道接口索引或源地址不可用")
    return VPNIdentity(name, index, str(address), int(generation[1]))


def _mac_ipv4_route_interface(target):
    raw = _vpn_query("/sbin/route", "-n", "get", "-inet", target)
    match = re.search(r"^\s*interface:\s*([\w.-]+)\s*$", raw, re.M)
    if match and not re.search(r"\b(?:REJECT|BLACKHOLE)\b", raw):
        return match[1]
    return None


def current_vpn():
    """Pin the pre-existing tunnel. Must run before installing any project TUN."""
    if platform.system() != "Darwin":
        raise RuntimeError("现有 VPN 实验模式仅支持 macOS")
    names = []
    for target in ("1.1.1.1", "9.9.9.9"):
        name = _mac_ipv4_route_interface(target)
        if not name or not re.fullmatch(r"utun[0-9]+", name):
            raise RuntimeError("两个公网 IPv4 目标未同时选用可用的已有隧道")
        names.append(name)
    if names[0] != names[1]:
        raise RuntimeError("两个公网 IPv4 目标选择了不同的隧道")
    return _read_vpn(names[0])


def mac_connection_overview():
    """Describe two kernel route lookups. No packets, endpoints or credentials are needed."""
    def result(state, message):
        return {"state": state, "message": message}

    if platform.system() != "Darwin":
        return result("query_error", "需要 macOS 才能读取此设备的路由。")
    names = []
    for target in ("1.1.1.1", "208.67.222.222"):
        try:
            name = _mac_ipv4_route_interface(target)
        except RuntimeError:
            name = None
        if name:
            names.append(name)
    if not names:
        return result("query_error", "未取得两处公网 IPv4 目标的有效系统路由，当前路径未知。")
    if len(names) == 1:
        return result("partial", "只取得一处公网 IPv4 目标的有效系统路由，其他目标的路径待确认。")
    tunnels = {n for n in names if re.fullmatch(r"(?:utun|tun|tap|ppp|ipsec)\d+", n)}
    if tunnels:
        if names[0] != names[1]:
            return result("mixed_routes", "两处公网 IPv4 目标使用不同接口，其中包含隧道或虚拟接口。")
        if re.fullmatch(r"utun\d+", names[0]):
            try:
                _read_vpn(names[0])
            except RuntimeError:
                pass
            else:
                return result("tunnel_sampled", "两处公网 IPv4 目标均选用同一活动隧道。Claude 隔离与断线保护需单独验收。")
        return result("virtual_sampled", "两处公网 IPv4 目标均选用同一虚拟接口，其身份和运行状态尚未核实。")
    if all(re.fullmatch(r"en\d+", n) for n in names):
        from env_check import physical_interfaces
        try:
            physical = physical_interfaces()
        except (RuntimeError, OSError, subprocess.SubprocessError):
            physical = []
        if set(names) <= set(physical):
            return result("hardware_sampled", "两处公网 IPv4 目标的系统路由使用硬件网卡。应用仍可能使用本地代理。")
    return result("unconfirmed", "已读取两处公网 IPv4 目标的系统路由，当前无法确认接口类型。")


def require_vpn(identity):
    if _read_vpn(identity.name) != identity:
        raise RuntimeError("原 VPN 接口身份已改变")


# Darwin <netinet/in.h>. Only the newly created socket is affected.
_IP_BOUND_IF = 25


def bound_vpn_socket(identity):
    """Return a caller-owned TCP socket already restricted to the pinned IPv4 path."""
    require_vpn(identity)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.IPPROTO_IP, _IP_BOUND_IF, identity.index)
        sock.bind((identity.address, 0))
        if (sock.getsockopt(socket.IPPROTO_IP, _IP_BOUND_IF) != identity.index
                or sock.getsockname()[0] != identity.address):
            raise RuntimeError("出站套接字未能绑定到原 VPN")
        return sock
    except BaseException:
        sock.close()
        raise


def _public_v4(value):
    if not isinstance(value, str):
        raise ValueError("需要数字 IPv4 地址")
    address = ipaddress.IPv4Address(value)
    if not address.is_global or address.is_multicast or address.is_reserved:
        raise ValueError("仅支持公网单播 IPv4")
    return str(address)


def _authority(raw):
    host, sep, port = raw.rpartition(":")
    if (not sep or not re.fullmatch(r"[0-9]{1,5}", port) or not 0 < int(port) <= 65535
            or not host or ":" in host):
        raise ValueError("无效或不支持的 CONNECT 目标")
    if re.fullmatch(r"[0-9.]+", host):
        return _public_v4(host), int(port)
    host = host.lower().rstrip(".")
    if (len(host) > 253 or "." not in host or host.endswith((".local", ".localhost", ".internal"))
            or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                       for label in host.split("."))):
        raise ValueError("无效或本地域名")
    return host, int(port)


def _doh_answer(data, host):
    """An A record must be reachable through this question's own CNAME chain."""
    question = data.get("Question") if isinstance(data, dict) else None
    answers = data.get("Answer") if isinstance(data, dict) else None
    if (not isinstance(question, list) or len(question) != 1 or not isinstance(question[0], dict)
            or question[0].get("type") != 1 or str(question[0].get("name")).lower().rstrip(".") != host
            or data.get("Status") != 0 or not isinstance(answers, list)):
        raise ValueError("隧道 DNS 响应无效")
    seen = set()
    for _ in range(12):
        if host in seen:
            break
        seen.add(host)
        records = [r for r in answers if isinstance(r, dict) and str(r.get("name")).lower().rstrip(".") == host]
        addrs = [_public_v4(r["data"]) for r in records if r.get("type") == 1]
        if addrs:
            return addrs[0]
        aliases = {str(r.get("data")).lower().rstrip(".") for r in records if r.get("type") == 5}
        if len(aliases) != 1:
            break
        host = aliases.pop()
    raise ValueError("隧道 DNS 未返回可用的公网 IPv4")


VPN_PROBE_HOST = "api64.ipify.org"
BRIDGE_PROBE_ROLES = ("user_before", "admin", "user_after")
BRIDGE_STAGES = ("bridge_auth", "bridge_doh", "bridge_dial", "bridge_connect")
BRIDGE_RESULTS = ("ok", "pending", "timeout", "refused", "reset", "tls_error", "invalid_response",
                  "vpn_lost", "io_error")


def _probe_password(password, role, expires):
    claim = f"{role}.{expires}"
    signature = hmac.digest(password.encode("ascii"), claim.encode("ascii"), "sha256").hex()
    return f"{claim}.{signature}"


def vpn_probe_node(node, role, deadline=None):
    """One-use credential for one role, target and bridge instance. Never log it."""
    if role not in BRIDGE_PROBE_ROLES:
        raise ValueError("未知桥接探针角色")
    expires = int((time.monotonic() + 15 if deadline is None else deadline) * 1000)
    return {**node, "password": _probe_password(node["password"], role, expires)}


def valid_bridge_trace(rows):
    if not isinstance(rows, list) or len(rows) > len(BRIDGE_STAGES):
        return False
    for index, row in enumerate(rows):
        if (not isinstance(row, dict) or set(row) != {"stage", "result", "elapsed_ms"}
                or row["stage"] != BRIDGE_STAGES[index] or row["result"] not in BRIDGE_RESULTS
                or (index < len(rows) - 1 and row["result"] != "ok")
                or type(row["elapsed_ms"]) is not int or not 0 <= row["elapsed_ms"] <= 2**31 - 1):
            return False
    return True


def bridge_trace_passed(rows):
    return valid_bridge_trace(rows) and len(rows) == len(BRIDGE_STAGES) and rows[-1]["result"] == "ok"


class BridgeDiagnostics:
    """Only authenticated, role-specific probe requests can reserve an entry."""
    def __init__(self):
        self.lock = threading.Lock()
        self.attempts = {}

    def accept(self, header, password, target, started, closed):
        if not header.startswith("Basic "):
            return None
        try:
            value = base64.b64decode(header[6:], validate=True).decode("ascii")
        except (ValueError, UnicodeError):
            return None
        match = re.fullmatch(r"vpn:([a-z_]+)\.([0-9]{1,20})\.[0-9a-f]{64}", value)
        if not match or match[1] not in BRIDGE_PROBE_ROLES:
            return None
        role, expires = match.groups()
        if not hmac.compare_digest(value[4:], _probe_password(password, role, expires)):
            return None
        if target.lower() != VPN_PROBE_HOST + ":443":
            return None
        with self.lock:
            if role in self.attempts:
                return None
            attempt = _BridgeAttempt(started, int(expires) / 1000, closed)
            self.attempts[role] = attempt
            return attempt

    def snapshot(self, role):
        with self.lock:
            attempt = self.attempts.get(role)
        return attempt.snapshot() if attempt else []


class _BridgeAttempt:
    def __init__(self, started, deadline, closed):
        now = time.monotonic()
        # Leave time for the probe client's TLS verification and HTTPS response.
        self.deadline = min(deadline - 2, now + 9)
        self.closed = closed
        self.lock = threading.Lock()
        self.rows = [("bridge_auth", "ok", started, now)]
        self.streams = set()
        self.timer = threading.Timer(max(0, self.deadline - now), self.interrupt)
        self.timer.daemon = True
        self.timer.start()

    def remaining(self):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("桥接探针总时限已到")
        return remaining

    def interrupt(self):
        # A peer can trickle bytes across per-read timeouts. Interrupt in-flight
        # I/O at the absolute deadline, including reads inside HTTPResponse.
        with self.lock:
            streams = tuple(self.streams)
        for stream in streams:
            with contextlib.suppress(OSError):
                stream.shutdown(socket.SHUT_RDWR)

    def finish(self):
        self.timer.cancel()
        self.timer.join()

    @contextlib.contextmanager
    def monitor(self, stream):
        with self.lock:
            self.streams.add(stream)
        try:
            yield
        finally:
            with self.lock:
                self.streams.discard(stream)

    @contextlib.contextmanager
    def measure(self, stage):
        start = time.monotonic()
        with self.lock:
            self.rows.append((stage, "pending", start, None))
        result = "ok"
        try:
            self.remaining()
            yield
            self.remaining()
        except Exception as exc:
            if self.closed.is_set():
                result = "vpn_lost"
            elif time.monotonic() >= self.deadline or isinstance(exc, (TimeoutError, socket.timeout)):
                result = "timeout"
            elif isinstance(exc, ssl.SSLError):
                result = "tls_error"
            elif isinstance(exc, ConnectionRefusedError):
                result = "refused"
            elif isinstance(exc, (BrokenPipeError, ConnectionResetError, ConnectionAbortedError)):
                result = "reset"
            elif isinstance(exc, (ValueError, KeyError, TypeError, http.client.HTTPException)):
                result = "invalid_response"
            else:
                result = "io_error"
            raise
        finally:
            with self.lock:
                self.rows[-1] = (stage, result, start, time.monotonic())

    def snapshot(self):
        with self.lock:
            now = time.monotonic()
            return [{"stage": stage, "result": result, "elapsed_ms": min(2**31 - 1, int(((end or now) - start) * 1000))}
                    for stage, result, start, end in self.rows]


class _VPNServer(socketserver.ThreadingTCPServer):
    """All sockets belong to this short-lived authenticated loopback server."""
    daemon_threads = False
    allow_reuse_address = False

    def __init__(self, identity, lost=None, diagnostics=None):
        self.identity = identity
        self.lost = lost
        self.diagnostics = diagnostics
        self.password = secrets.token_urlsafe(32)
        self.closed = threading.Event()
        self.lock = threading.Lock()
        self.streams = set()
        self.slots = threading.BoundedSemaphore(48)
        super().__init__(("127.0.0.1", 0), _VPNConnect)

    def process_request(self, request, client_address):
        if self.closed.is_set() or not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):
        # Exceptions can contain hostnames; do not send tracebacks to a desktop log.
        pass

    def invalidate(self):
        with self.lock:
            self.closed.set()
            if self.lost is not None:
                self.lost.set()
            streams = tuple(self.streams)
        for stream in streams:
            with contextlib.suppress(OSError):
                stream.shutdown(socket.SHUT_RDWR)
            stream.close()

    def check_identity(self):
        if self.closed.is_set():
            raise RuntimeError("本次连接已停止")
        try:
            require_vpn(self.identity)
        except (OSError, RuntimeError):
            self.invalidate()
            raise

    def watch(self):
        while not self.closed.wait(0.4):
            try:
                self.check_identity()
            except (OSError, RuntimeError):
                return

    @contextlib.contextmanager
    def track(self, stream):
        try:
            with self.lock:
                if self.closed.is_set():
                    raise RuntimeError("原 VPN 已失效")
                self.streams.add(stream)
            yield stream
        finally:
            with self.lock:
                self.streams.discard(stream)
            stream.close()

    @contextlib.contextmanager
    def outbound(self, address, port, *, attempt=None):
        address = _public_v4(address)
        self.check_identity()
        try:
            pinned = bound_vpn_socket(self.identity)
        except (OSError, RuntimeError):
            # A transient identity failure during the bind is also final for this session.
            self.invalidate()
            raise
        with self.track(pinned) as stream, (attempt.monitor(pinned) if attempt else contextlib.nullcontext()):
            stream.settimeout(min(6, attempt.remaining()) if attempt else 6)
            # Numeric IPv4 only: this call cannot invoke a hostname resolver.
            stream.connect((address, port))
            self.check_identity()
            if (stream.getsockopt(socket.IPPROTO_IP, _IP_BOUND_IF) != self.identity.index
                    or stream.getsockname()[0] != self.identity.address):
                self.invalidate()
                raise RuntimeError("连接的隧道绑定已改变")
            yield stream

    def resolve(self, host, *, attempt=None):
        if re.fullmatch(r"[0-9.]+", host):
            return _public_v4(host)
        # No system DNS. The upstream is a numeric IP; authenticate TLS using the hostname.
        with self.outbound("1.1.1.1", 443, **({"attempt": attempt} if attempt else {})) as raw:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.load_default_certs()
            with contextlib.ExitStack() as stack:
                tls = stack.enter_context(self.track(context.wrap_socket(
                    raw, server_hostname="cloudflare-dns.com", do_handshake_on_connect=False)))
                if attempt:
                    stack.enter_context(attempt.monitor(tls))
                    tls.settimeout(min(6, attempt.remaining()))
                tls.do_handshake()
                tls.sendall((f"GET /dns-query?name={host}&type=A HTTP/1.1\r\n"
                             "Host: cloudflare-dns.com\r\nAccept: application/dns-json\r\n"
                             "Connection: close\r\n\r\n").encode("ascii"))
                with http.client.HTTPResponse(tls) as res:
                    res.begin()
                    if res.status != 200:
                        raise ValueError("隧道 DNS 不可用")
                    body = res.read(8193)
                    if len(body) > 8192:
                        raise ValueError("隧道 DNS 响应过大")
        return _doh_answer(json.loads(body), host)


class _VPNConnect(socketserver.BaseRequestHandler):
    def handle(self):
        established = False
        try:
            with self.server.track(self.request) as client, contextlib.ExitStack() as links:
                try:
                    started = time.monotonic()
                    client.settimeout(8)
                    header = b""
                    while b"\r\n\r\n" not in header:
                        chunk = client.recv(4096)
                        if not chunk:
                            return
                        header += chunk
                        if len(header) > 16384:
                            raise ValueError("头部过大")
                    head, payload = header.split(b"\r\n\r\n", 1)
                    lines = head.decode("ascii").split("\r\n")
                    method, target, version = lines[0].split(" ")
                    if method != "CONNECT" or version not in ("HTTP/1.0", "HTTP/1.1"):
                        raise ValueError("仅接受 HTTP CONNECT")
                    auth = []
                    for line in lines[1:]:
                        key, sep, value = line.partition(":")
                        if sep and key.lower() == "proxy-authorization":
                            auth.append(value.strip())
                    expected = "Basic " + base64.b64encode(("vpn:" + self.server.password).encode("ascii")).decode("ascii")
                    attempt = None
                    with contextlib.ExitStack() as handshake:
                        if len(auth) != 1 or not hmac.compare_digest(auth[0], expected):
                            if len(auth) == 1 and self.server.diagnostics is not None:
                                attempt = self.server.diagnostics.accept(
                                    auth[0], self.server.password, target, started, self.server.closed)
                            if attempt is None:
                                client.sendall(b'HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="Local"\r\nConnection: close\r\n\r\n')
                                return
                            handshake.callback(attempt.finish)
                            handshake.enter_context(attempt.monitor(client))
                        host, port = _authority(target)
                        measure = attempt.measure if attempt else contextlib.nullcontext
                        options = {"attempt": attempt} if attempt else {}
                        with measure("bridge_doh"):
                            address = self.server.resolve(host, **options)
                        with measure("bridge_dial"):
                            upstream = links.enter_context(self.server.outbound(address, port, **options))
                        with measure("bridge_connect"):
                            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                            established = True
                    if attempt:
                        upstream.settimeout(6)
                    if payload:
                        upstream.sendall(payload)
                    # Both streams remain registered with the identity watcher.
                    peers = {client: upstream, upstream: client}
                    while peers and not self.server.closed.is_set():
                        readable = select.select(list(peers), [], [], 1)[0]
                        for source in readable:
                            data = source.recv(65536)
                            if data:
                                peers[source].sendall(data)
                            else:
                                peers.pop(source).shutdown(socket.SHUT_WR)
                except (ValueError, KeyError, TypeError, OSError, RuntimeError, http.client.HTTPException):
                    if not established and not self.server.closed.is_set():
                        with contextlib.suppress(OSError):
                            client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
        except (RuntimeError, OSError):
            return


@contextlib.contextmanager
def vpn_bridge(identity, *, lost=None, diagnostics=None):
    """One IPv4/TCP session; the bridge must live entirely under the desktop account."""
    if platform.system() != "Darwin" or os.geteuid() == 0:
        raise RuntimeError("实验 VPN 连接需要由 macOS 普通桌面用户持有")
    require_vpn(identity)
    with _VPNServer(identity, lost, diagnostics) as server:
        watcher = threading.Thread(target=server.watch, daemon=True)
        worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        watcher.start()
        worker.start()
        try:
            yield {"type": "http", "tag": "claude-node", "server": "127.0.0.1",
                   "server_port": server.server_address[1], "username": "vpn", "password": server.password}
        finally:
            server.invalidate()
            server.shutdown()
            worker.join()
            watcher.join()


DASHBOARD_VIEWS = ("overview", "protection", "verify", "stop")
_ADMIN_ACTIONS = ("start", "acceptance", "protect", "protect-us", "verify", "stop")
_ADMIN_PROMPTS = {
    "protect-us": "授权万象格 Claude Care OSS 验收并持续隔离，临时切换本机到洛杉矶时区、美国地区和英文键盘，结束时恢复",
    "protect": "授权万象格 Claude Care OSS 验收并持续隔离。通过后打开 Claude，退出或停止保护时恢复网络",
    "acceptance": "授权万象格 Claude Care OSS 执行本次桌面隔离、十秒验收、自动停止及恢复核对",
    "start": "授权万象格 Claude Care OSS 管理本次 Claude 桌面隔离、断线验收和停止恢复",
    "verify": "授权万象格 Claude Care OSS 验证本次 Claude 会话的断线保护",
    "stop": "授权万象格 Claude Care OSS 停止本次 Claude 隔离并核对网络恢复",
}
_ADMIN_SCRIPT = """on run args
    set promptText to item 1 of args
    set cmd to "exec"
    repeat with arg in items 2 thru -1 of args
        set cmd to cmd & " " & quoted form of (contents of arg)
    end repeat
    do shell script cmd with administrator privileges with prompt promptText
end run"""


def _gui_error(message):
    if sys.platform == "darwin":
        subprocess.run(["/usr/bin/osascript", "-e", "on run args\n"
                        'display alert "万象格 Claude Care OSS" message (item 1 of args) as critical\n'
                        "end run", "--", message], check=False)
    elif sys.platform == "win32":
        import ctypes
        ctypes.windll.user32.MessageBoxW(None, message, "万象格 Claude Care OSS", 0x10)


def _launch_dashboard(view):
    if view not in DASHBOARD_VIEWS:
        raise ValueError("未知工作台页面")
    require_python()
    interpreter = Path(sys.executable)
    if os.name == "nt" and interpreter.with_name("pythonw.exe").is_file():
        interpreter = interpreter.with_name("pythonw.exe")
    cmd = [str(interpreter), "-I", "-B", str(Path(__file__).resolve()), "--dashboard-host", view]
    kwargs = {"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {"start_new_session": True}
    subprocess.Popen(cmd, cwd=ROOT, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL, close_fds=True, **kwargs)


def _peer_uid(link):
    """Darwin getpeereid returns the kernel-authenticated peer effective UID."""
    import ctypes
    native = ctypes.CDLL(None, use_errno=True)
    user, group = ctypes.c_uint32(), ctypes.c_uint32()
    get = native.getpeereid
    get.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint32)]
    get.restype = ctypes.c_int
    if get(link.fileno(), ctypes.byref(user), ctypes.byref(group)) != 0:
        raise OSError(ctypes.get_errno(), "无法验证本机授权通道身份")
    return user.value


def anonymous_socket(fd, kind):
    """Take ownership of a connected, unnamed local socket or discard the descriptor."""
    try:
        peer = socket.socket(fileno=fd)
    except OSError:
        os.close(fd)
        raise
    try:
        if (peer.family != socket.AF_UNIX or peer.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != kind
                or peer.getsockname() not in (b"", "") or peer.getpeername() not in (b"", "")):
            raise ValueError("本次工作台只能使用匿名本机会话通道")
        peer.set_inheritable(False)
        return peer
    except BaseException:
        peer.close()
        raise


def _receive_admin_pipes(link, console_uid, *, session_control=False):
    import fcntl
    if console_uid <= 0 or _peer_uid(link) != console_uid:
        raise RuntimeError("授权请求没有来自当前桌面账户")
    count = 3 if session_control else 2
    packet, descriptors, flags, _ = socket.recv_fds(link, 1, count)
    try:
        if packet != b"1" or len(descriptors) != count or flags & socket.MSG_CTRUNC:
            raise RuntimeError("未收到本次授权的完整匿名管道")
        for fd, wanted in zip(descriptors, (os.O_RDONLY, os.O_WRONLY)):
            if not stat.S_ISFIFO(os.fstat(fd).st_mode) or (fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE) != wanted:
                raise RuntimeError("授权只接受指定方向的匿名管道")
        if session_control:
            with anonymous_socket(os.dup(descriptors[2]), socket.SOCK_STREAM):
                pass
        return tuple(descriptors)
    except BaseException:
        for fd in descriptors:
            os.close(fd)
        raise


def _admin_channel(socket_path, action, vpn_session, *, session_control=False):
    if (sys.platform != "darwin" or os.geteuid() != 0 or action not in _ADMIN_ACTIONS
            or ((vpn_session or session_control) and action not in ("start", "acceptance", "protect", "protect-us"))
            or (action in ("acceptance", "protect", "protect-us") and not session_control)):
        raise ValueError("无效的系统授权请求")
    console_uid = Path("/dev/console").stat().st_uid
    addr = Path(socket_path)
    parent = addr.parent.lstat()
    if (addr.name != "ui" or not stat.S_ISDIR(parent.st_mode) or parent.st_uid != console_uid
            or stat.S_IMODE(parent.st_mode) != 0o700 or not stat.S_ISSOCK(addr.lstat().st_mode)):
        raise ValueError("本地授权会话目录无效")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as link:
        link.settimeout(5)
        link.connect(str(addr))
        source, sink, *control = _receive_admin_pipes(link, console_uid, session_control=session_control)
    try:
        os.dup2(source, 0)
        os.dup2(sink, 1)
        os.dup2(sink, 2)
    finally:
        os.close(source)
        os.close(sink)
    # Bind the existing runner's console-user check to the verified pipe owner.
    os.environ["SUDO_UID"] = str(console_uid)
    args = [sys.executable, "-I", "-B", "-u", str(ROOT / "core" / "runner.py")]
    args.extend(("start", "--auto-acceptance") if action in ("acceptance", "protect", "protect-us") else (action,))
    if action in ("protect", "protect-us"):
        args.append("--keep-protected")
    if action == "protect-us":
        args.append("--us-timezone")
    if vpn_session:
        args.append("--vpn-session")
    if control:
        os.set_inheritable(control[0], True)
        args.extend(("--session-control-fd", str(control[0])))
    os.execv(sys.executable, args)


def _consume_output(child):
    with child.stdout:
        for _ in child.stdout:
            pass
    child.wait()


@contextlib.contextmanager
def native_admin_worker(action="start", *, vpn_session=False, session_control=None):
    """Expose a live privileged worker's stdin/stdout through anonymous pipes."""
    if (sys.platform != "darwin" or action not in _ADMIN_ACTIONS
            or ((vpn_session or session_control is not None) and action not in ("start", "acceptance", "protect", "protect-us"))
            or (action in ("acceptance", "protect", "protect-us") and session_control is None)
            or os.geteuid() == 0 or Path("/dev/console").stat().st_uid != os.geteuid()):
        raise ValueError("请从当前 macOS 桌面账户打开工作台")
    # Darwin sun_path is 104 bytes including the terminator; user temp paths can exceed it.
    with contextlib.ExitStack() as pipes:
        send_in, send_out = os.pipe()
        receiver = pipes.enter_context(os.fdopen(send_in, "rb", buffering=0))
        writer = pipes.enter_context(os.fdopen(send_out, "w", encoding="utf-8", buffering=1))
        recv_in, recv_out = os.pipe()
        reader = os.fdopen(recv_in, "r", encoding="utf-8", errors="replace")
        sender = pipes.enter_context(os.fdopen(recv_out, "wb", buffering=0))
        handoff = False
        proc = None
        try:
            with tempfile.TemporaryDirectory(prefix="cc-ui-", dir="/private/tmp") as work, \
                    socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                address = str(Path(work) / "ui")
                listener.bind(address)
                listener.listen(1)
                listener.settimeout(0.2)
                args = ["/usr/bin/osascript", "-e", _ADMIN_SCRIPT, "--", _ADMIN_PROMPTS[action],
                        sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--admin-channel", address, action]
                if vpn_session:
                    args.append("--vpn-session")
                if session_control is not None:
                    args.append("--dashboard-session")
                proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                        stderr=subprocess.DEVNULL, close_fds=True)
                while proc.poll() is None:
                    try:
                        link, _ = listener.accept()
                    except socket.timeout:
                        continue
                    with link:
                        if _peer_uid(link) != 0:
                            continue
                        descriptors = [receiver.fileno(), sender.fileno()]
                        if session_control is not None:
                            descriptors.append(session_control.fileno())
                        if socket.send_fds(link, [b"1"], descriptors) != 1:
                            raise RuntimeError("无法移交匿名管道")
                        handoff = True
                        break
                if not handoff:
                    raise RuntimeError("系统授权已取消或未完成，本次操作未启动")
            receiver.close()
            sender.close()
            proc.stdin, proc.stdout = writer, reader
            yield proc
        finally:
            writer.close()
            if handoff and proc.poll() is None:
                # Preserve the existing worker's fail-closed lifecycle if its UI
                # detaches. It can still be stopped through the dashboard.
                threading.Thread(target=_consume_output, args=(proc,), daemon=True).start()
            else:
                reader.close()
                if proc is not None and proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()


def native_admin_command(action, on_line=None):
    """Run the existing verify/stop client with a native authorization dialog."""
    if action not in ("verify", "stop"):
        raise ValueError("仅接受验收或停止操作")
    with native_admin_worker(action) as child:
        child.stdin.close()
        for line in child.stdout:
            if on_line:
                on_line(line.rstrip("\r\n"))
        return child.wait()


# Windows reads its active routing compartment. No VPN profile files, DNS lookups
# or adapter changes are involved. All variable inputs are validated indices.
_WIN_VPN_SNAPSHOT = r"""
$env:PSModulePath = "$PSHOME\Modules"
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$all = @(Get-NetAdapter -IncludeHidden | Where-Object Status -eq Up)
$phys = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object Status -eq Up | ForEach-Object { [int]$_.ifIndex })
$adapters = @(foreach ($a in $all) {
    $vms = ([string]$a.ComponentID -match '^(vms_mp|vms_vsmp|vms_pp)$' -or [string]$a.PnPDeviceID -match '^VMBUS\\')
    $tun_drv = ((-not [bool]$a.HardwareInterface) -and ($a.ifIndex -notin $phys) -and (-not $vms) -and (([string]$a.InterfaceDescription + ' ' + [string]$a.DriverDescription + ' ' + [string]$a.PnPDeviceID) -match 'tap|tun|wintun|wireguard|openvpn|ovpn|vpn|tailscale|zerotier|mullvad|proton|nord|surfshark|anyconnect|forti|sing-box|clash|mihomo'))
    [pscustomobject]@{ i=[int]$a.ifIndex; n=[string]$a.Name; g=[string]$a.InterfaceGuid;
        t=[int]$a.InterfaceType; hw=[bool]$a.HardwareInterface; physical=($a.ifIndex -in $phys);
        vms=$vms; tun_drv=[bool]$tun_drv }
})
$ifs = @(Get-NetIPInterface -PolicyStore ActiveStore | Where-Object ConnectionState -eq Connected |
    ForEach-Object { [pscustomobject]@{ i=[int]$_.InterfaceIndex; family=[int]$_.AddressFamily; metric=[int]$_.InterfaceMetric; fwd=([string]$_.Forwarding -eq 'Enabled') } })
$ips = @(Get-NetIPAddress -PolicyStore ActiveStore | Where-Object { $_.AddressState -eq 'Preferred' -and !$_.SkipAsSource } |
    ForEach-Object { [pscustomobject]@{ i=[int]$_.InterfaceIndex; a=[string]$_.IPAddress; p=[int]$_.PrefixLength } })
$routes = @(Get-NetRoute -PolicyStore ActiveStore | ForEach-Object {
    [pscustomobject]@{ i=[int]$_.InterfaceIndex; p=[string]$_.DestinationPrefix; h=[string]$_.NextHop; m=[int]$_.RouteMetric } })
$dns = @(Get-DnsClientServerAddress | ForEach-Object {
    [pscustomobject]@{ i=[int]$_.InterfaceIndex; family=[int]$_.AddressFamily;
        servers=@($_.ServerAddresses | Where-Object { $_ } | ForEach-Object { [string]$_ }) } })
# This projection reads only active RAS connection names and server addresses.
# Third-party connections often have no RAS entry; an unknown physical /32 must then fail closed.
$native = @(foreach ($scope in 0,1) {
    try {
        $connections = @(Get-VpnConnection -AllUserConnection:([bool]$scope) -ErrorAction Stop)
        foreach ($v in $connections) {
            if ($v.ConnectionStatus -eq 'Connected') {
                [pscustomobject]@{ n=[string]$v.Name; remote=[string]$v.ServerAddress }
            }
        }
    } catch {}
})
function Selected([string]$target, [int]$idx) {
    if ($idx) { $rows = @(Find-NetRoute -RemoteIPAddress $target -InterfaceIndex $idx) }
    else { $rows = @(Find-NetRoute -RemoteIPAddress $target) }
    $src = @($rows | Where-Object { $_.CimClass.CimClassName -eq 'MSFT_NetIPAddress' })
    $rt = @($rows | Where-Object { $_.CimClass.CimClassName -eq 'MSFT_NetRoute' })
    if ($src.Count -ne 1 -or $rt.Count -ne 1 -or $src[0].InterfaceIndex -ne $rt[0].InterfaceIndex) { throw 'ambiguous best route' }
    [pscustomobject]@{ to=$target; i=[int]$rt[0].InterfaceIndex; a=[string]$src[0].IPAddress; p=[string]$rt[0].DestinationPrefix }
}
$targets = @('1.1.1.1','208.67.222.222')
$selected = @(foreach ($to in $targets) { Selected $to 0 })
$scoped = @()
if ([int]$env:CARE_VPN_BOUND_INDEX) {
    $scoped = @(foreach ($to in $targets) { Selected $to ([int]$env:CARE_VPN_BOUND_INDEX) })
}
if ([int]$env:CARE_VPN_PROJECT_INDEX) { $selected += @(Selected '2606:4700:4700::1111' 0) }
$loopback_ids = @($adapters | Where-Object { $_.t -eq 24 -and -not $_.physical -and -not $_.hw -and -not $_.vms } | ForEach-Object { $_.i })
$v6_sinks = @()
if ($loopback_ids.Count) {
    foreach ($r in @($routes | Where-Object { $_.i -in $loopback_ids -and $_.p -like '*:*' -and $_.h -eq '::' })) {
        $parts = $r.p -split '/'
        $plen = if ($parts.Count -eq 2) { [int]$parts[1] } else { -1 }
        if ($plen -ge 2 -and $plen -le 127 -and $parts[0] -ne '::1' -and $parts[0] -notmatch '^(?i)(fe[89ab]|fc|fd|ff)') {
            try {
                $rows = @(Find-NetRoute -RemoteIPAddress $parts[0])
                $rt = @($rows | Where-Object { $_.CimClass.CimClassName -eq 'MSFT_NetRoute' })
                if ($rt.Count -eq 1) {
                    $v6_sinks += [pscustomobject]@{ p=[string]$r.p; i=[int]$rt[0].InterfaceIndex; matched=[string]$rt[0].DestinationPrefix; h=[string]$rt[0].NextHop }
                } else {
                    $v6_sinks += [pscustomobject]@{ p=[string]$r.p; i=-1; matched=''; h='' }
                }
            } catch {
                $v6_sinks += [pscustomobject]@{ p=[string]$r.p; i=-1; matched=''; h='' }
            }
            if ($v6_sinks.Count -ge 16) { break }
        }
    }
}
$tcp_peers = @()
try {
    $phys_ips = @($ips | Where-Object { $_.i -in $phys } | ForEach-Object { $_.a })
    $host_routes = @($routes | Where-Object { $_.i -in $phys -and $_.p -match '/32$' } | ForEach-Object { ($_.p -split '/')[0] })
    if ($phys_ips.Count -and $host_routes.Count) {
        $procs = @{}
        foreach ($pr in @(Get-Process -ErrorAction SilentlyContinue)) { $procs[[int]$pr.Id] = [string]$pr.ProcessName }
        foreach ($c in @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue)) {
            if (($c.RemoteAddress -in $host_routes) -and ($c.LocalAddress -in $phys_ips)) {
                $pn = $procs[[int]$c.OwningProcess]
                if ($pn -and ($pn -notmatch '^(?i)(claude|chrome|msedge|firefox|brave|opera|vivaldi|arc|iexplore)$')) {
                    $tcp_peers += [pscustomobject]@{ ip=[string]$c.RemoteAddress; proc=$pn }
                }
            }
        }
    }
} catch {}
@{ adapters=$adapters; ifs=$ifs; ips=$ips; routes=$routes; dns=$dns; native=$native;
    tcp_peers=$tcp_peers; v6_sinks=$v6_sinks; selected=$selected; scoped=$scoped } | ConvertTo-Json -Depth 5 -Compress
"""


@dataclass(frozen=True, repr=False)
class WindowsVPN:
    name: str
    guid: str
    index: int
    address: str
    physical_indices: tuple
    outer_addresses: tuple
    tun_addresses: tuple
    resolvers: tuple
    baseline_routes: tuple
    baseline_dns: tuple
    baseline_interfaces: tuple


def _win_vpn_read(index=0, overlay=0, query=None):
    if any(type(i) is not int or not 0 <= i < 2**32 for i in (index, overlay)):
        raise ValueError("Windows 接口索引无效")
    variables = {"CARE_VPN_BOUND_INDEX": str(index), "CARE_VPN_PROJECT_INDEX": str(overlay)}
    try:
        if query is not None:
            return json.loads(query(_WIN_VPN_SNAPSHOT, variables=variables, timeout=30))
        import ctypes
        if platform.system() != "Windows" or not hasattr(ctypes, "windll"):
            raise RuntimeError("需要 Windows 获取活动 VPN")
        # Resolve the system directory independently from the caller's PATH.
        system_dir = ctypes.create_unicode_buffer(32768)
        length = ctypes.windll.kernel32.GetSystemDirectoryW(system_dir, len(system_dir))
        if not 0 < length < len(system_dir):
            raise OSError("System32")
        exe = Path(system_dir.value) / "WindowsPowerShell" / "v1.0" / "powershell.exe"
        preamble = "$ErrorActionPreference='Stop';[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);"
        result = subprocess.run([str(exe), "-NoProfile", "-NonInteractive", "-Command", preamble + _WIN_VPN_SNAPSHOT],
                                env={**os.environ, **variables}, cwd=exe.parent, capture_output=True,
                                timeout=30, check=True, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return json.loads(result.stdout.decode("utf-8-sig"))
    except (ValueError, OSError, subprocess.SubprocessError, RuntimeError):
        raise RuntimeError("无法完整读取 Windows 活动网卡、源地址、路由与 DNS") from None


def _win_vpn_address(prefixes, occupied):
    for value in prefixes:
        candidate = ipaddress.ip_interface(value).network
        if not any(net.version == candidate.version and net.prefixlen > 1 and net.overlaps(candidate)
                   for net in occupied):
            return value
    raise RuntimeError("项目 TUN 候选地址均与已有网络冲突")


class OuterRouteConfirmationRequired(RuntimeError):
    """Raised when a Windows full-tunnel VPN only lacks outer /32 server confirmation."""

    def __init__(self, candidates, message, binding=None):
        super().__init__(message)
        self.candidates = tuple(candidates)
        self.binding = binding


_TRUSTED_WIN_VPN_PROC = re.compile(
    r"(?i)^(?:openvpn|openvpnserv|openvpnserv2|openvpnconnect|openvpn-gui|ovpnconnector|"
    r"wireguard|wg|wg-quick|tailscale|tailscaled|zerotier-one|sing-box|mihomo|clash-verge|clash|"
    r"v2ray|xray|hysteria|ss-local|vpnagent|vpnagentd|protonvpn|mullvad-daemon|mullvad-vpn|"
    r"nordvpn-service|surfshark)(?:\.exe)?$"
)


def _win_vpn_plan(data, expected=None, overlay=0, *, confirmed_outer=()):
    from uuid import UUID
    # Only explicitly local/non-unicast prefixes bypass the public-route test.
    local4 = tuple(map(ipaddress.ip_network, ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
                      "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4")))
    local6 = tuple(map(ipaddress.ip_network, ("::/128", "::1/128", "fe80::/10", "fc00::/7", "ff00::/8")))
    addr = ipaddress.ip_address
    network = ipaddress.ip_network
    try:
        adapters = data["adapters"]
        ordinary = data["selected"]
        best = data["scoped"] if expected is not None else ordinary
        v4_targets = {"1.1.1.1", "208.67.222.222"}
        if len(best) != 2 or {v["to"] for v in best} != v4_targets:
            raise RuntimeError("Windows 未提供两个公网目标的最佳路由")
        owner = {(r["i"], r["a"]) for r in best}
        if len(owner) != 1:
            raise RuntimeError("公网两半地址的最佳网卡或源地址不一致")
        index, source = owner.pop()
        source_ip = addr(source)
        if (not isinstance(source_ip, ipaddress.IPv4Address) or source_ip.is_multicast or
                not (source_ip.is_global or any(source_ip in net for net in (local4[1], local4[2], local4[5], local4[6])))):
            raise RuntimeError("活动 VPN 的首选 IPv4 源地址不适用")
        active = [a for a in adapters if a["i"] == index]
        if len(active) != 1 or index == overlay:
            raise RuntimeError("无法唯一识别原 VPN 的网卡")
        vpn = active[0]
        name = vpn["n"]
        guid = str(UUID(vpn["g"].strip("{}")))
        if (not UUID(guid).int or not name or name.strip().casefold() == "claudecare"
                or vpn["physical"] or vpn["hw"] or vpn["vms"] or vpn["t"] == 24):
            raise RuntimeError("当前公网最佳路由未指向可确认的外部 VPN 虚拟网卡")
        if sum(a["g"].strip("{}").lower() == guid or a["n"].casefold() == name.casefold() for a in adapters) != 1:
            raise RuntimeError("VPN 网卡名称或 GUID 不唯一")
        native = [v for v in data["native"] if v["n"].casefold() == name.casefold()]
        corroborated = bool(native) or bool(vpn.get("tun_drv"))
        # NDIS PPP, proprietary virtual interfaces (e.g. Wintun) and tunnels.
        # An Ethernet/TAP layout also needs corroboration below, independent of its display name.
        if vpn["t"] not in (6, 23, 53, 131) and not corroborated:
            raise RuntimeError("无法确认该虚拟网卡的隧道类型")
        if expected and (name, guid, index, source) != (expected.name, expected.guid, expected.index, expected.address):
            raise RuntimeError("已选择的 VPN 连接身份发生变化")
        if {r["to"] for r in ordinary} != v4_targets | ({"2606:4700:4700::1111"} if overlay else set()):
            raise RuntimeError("Windows 普通选路采样不完整")
        if any(r["i"] != (overlay or index) for r in ordinary if r["to"] in v4_targets):
            raise RuntimeError("公网选路不再使用本轮预期网卡")
        for r in [*best, *ordinary]:
            if addr(r["to"]) not in network(r["p"]):
                raise RuntimeError("系统返回的最佳路由与目标不符")
        if overlay:
            projects = [a for a in adapters if a["i"] == overlay and a["n"].casefold() == "claudecare"]
            if len(projects) != 1 or projects[0]["physical"] or projects[0]["hw"]:
                raise RuntimeError("未确认当前项目 TUN 的身份")
        elif any(a["n"].casefold() == "claudecare" for a in adapters):
            raise RuntimeError("已检测到项目 TUN，请先完成现有会话的恢复")
        guids = {a["i"]: str(UUID(a["g"].strip("{}"))) for a in adapters}
        ifs = tuple(sorted((r["i"], r["family"], r["metric"], guids.get(r["i"], ""), bool(r.get("fwd", False)))
                           for r in data["ifs"] if r["i"] != overlay))
        metrics = {i: metric for i, family, metric, _, _ in ifs if family == 2}  # Windows AF_INET.
        v6_ifs = {r["i"]: r.get("fwd") for r in data["ifs"] if r["i"] != overlay and r["family"] == 23}
        loopback_sinks = {
            a["i"] for a in adapters
            if a["i"] != overlay and a["t"] == 24 and not a["physical"] and not a["hw"] and not a["vms"]
            and v6_ifs.get(a["i"]) is False
        }
        connected_v4 = set(metrics)
        physical = tuple(sorted(a["i"] for a in adapters if a["physical"] and a["hw"] and a["i"] in connected_v4))
        ips = [(r["i"], addr(r["a"].split("%")[0]), r["p"]) for r in data["ips"] if r["i"] != overlay]
        if (index not in connected_v4 or not physical or
            {i for i, ip, _ in ips if ip == source_ip} != {index}):
            raise RuntimeError("无法核实 VPN 首选地址及活动物理出口")
        all_routes = [(r["i"], network(r["p"]), str(addr(r["h"].split("%")[0])), r["m"]) for r in data["routes"]]
        installed_prefixes = {(i, str(net)) for i, net, _, _ in all_routes}
        if any((r["i"], str(network(r["p"]))) not in installed_prefixes for r in [*best, *ordinary]):
            raise RuntimeError("Windows 最佳路由与活动路由表不一致")
        routes = [(i, net, hop, metric) for i, net, hop, metric in all_routes if i != overlay]
        gateways = {(i, hop) for i, net, hop, _ in routes if i in physical and net.version == 4
                    and net.prefixlen == 0 and hop != "0.0.0.0"}
        if not gateways:
            raise RuntimeError("未找到活动物理网卡的 IPv4 网关")
        broad = {str(net) for i, net, _, _ in routes if i == index and net.version == 4 and net.prefixlen <= 1}
        halves = {"0.0.0.0/1", "128.0.0.0/1"}
        if "0.0.0.0/0" not in broad and not halves <= broad:
            raise RuntimeError("只支持可核实的全隧道 IPv4 路由")
        for target in v4_targets:
            broad_paths = [(-net.prefixlen, m + metrics[i], i) for i, net, _, m in routes
                           if i in metrics and net.version == 4 and net.prefixlen <= 1 and addr(target) in net]
            best_order = min((length, metric) for length, metric, _ in broad_paths)
            if {i for length, metric, i in broad_paths if (length, metric) == best_order} != {index}:
                raise RuntimeError("原 VPN 与其他网卡的路由优先级无法唯一确定")
        if vpn["t"] == 6 and not corroborated:
            raise RuntimeError("以太型虚拟网卡缺少可核实的活动 VPN 归属")
        if any(i not in (*physical, index) and net.version == 4 and net.prefixlen <= 1 for i, net, _, _ in routes):
            raise RuntimeError("存在另一条虚拟默认路由，VPN 归属不唯一")
        allowed_outer = set()
        for v in native:
            try:
                outer = addr(v["remote"])
            except ValueError:
                continue
            if outer.version == 4 and outer.is_global and not outer.is_multicast:
                allowed_outer.add(str(outer))
        for peer in data.get("tcp_peers") or ():
            try:
                outer = addr(peer.get("ip", ""))
            except ValueError:
                continue
            proc_name = str(peer.get("proc") or "").strip()
            if (outer.version == 4 and outer.is_global and not outer.is_multicast
                    and _TRUSTED_WIN_VPN_PROC.fullmatch(proc_name)):
                allowed_outer.add(str(outer))
        explicit_outer = set()
        for raw_ip in (confirmed_outer or ()):
            outer = addr(raw_ip)
            if outer.version != 4 or not outer.is_global or outer.is_multicast or str(outer) in v4_targets:
                raise RuntimeError("指定的 VPN 外层服务器地址无效")
            explicit_outer.add(str(outer))
        if expected is not None:
            explicit_outer.update(expected.outer_addresses)
        allowed_outer.update(explicit_outer)
        exceptions = set()
        pending_outer = {}
        loopback_v6_routes = []
        non_host_violation = False
        for i, net, hop, _ in routes:
            if net.prefixlen <= 1 or any(net.subnet_of(n) for n in (local4 if net.version == 4 else local6)):
                continue
            if (net.prefixlen == net.max_prefixlen and
                    any(i == j and net.network_address == ip for j, ip, _ in ips)):
                continue
            if (i in loopback_sinks and net.version == 6 and hop == "::"
                    and 2 <= net.prefixlen < net.max_prefixlen):
                loopback_v6_routes.append((i, net))
                continue
            host_ip = str(net.network_address)
            if (i, hop) in gateways and net.version == 4 and net.prefixlen == 32:
                if host_ip in allowed_outer and host_ip not in exceptions:
                    exceptions.add(host_ip)
                    continue
                if host_ip not in allowed_outer and host_ip not in v4_targets:
                    pending_outer[host_ip] = (i, hop)
                    continue
            non_host_violation = True
            break
        if not non_host_violation and loopback_v6_routes:
            raw_sinks = data.get("v6_sinks")
            if len(loopback_v6_routes) > 16 or not isinstance(raw_sinks, list):
                non_host_violation = True
            else:
                v6_sinks = {row.get("p"): row for row in raw_sinks if isinstance(row, dict)}
                for lb_i, lb_net in loopback_v6_routes:
                    for other_i, other_net, _, _ in routes:
                        if other_i in loopback_sinks or other_net.version != 6:
                            continue
                        if any(other_net.subnet_of(n) for n in local6):
                            continue
                        if (other_net.prefixlen == other_net.max_prefixlen
                                and any(other_i == j and other_net.network_address == ip for j, ip, _ in ips)):
                            continue
                        if other_net.overlaps(lb_net) and other_net.prefixlen >= lb_net.prefixlen:
                            non_host_violation = True
                            break
                    if non_host_violation:
                        break
                    probe = v6_sinks.get(str(lb_net))
                    if not isinstance(probe, dict) or not probe.get("matched"):
                        non_host_violation = True
                        break
                    matched_net = network(probe["matched"])
                    ok_loopback = (probe.get("i") == lb_i and probe.get("h") == "::" and matched_net == lb_net)
                    ok_overlay = bool(
                        overlay
                        and probe.get("i") == overlay
                        and probe.get("h") == "::"
                        and lb_net.network_address in matched_net
                        and matched_net.prefixlen >= 2
                        and (overlay, str(matched_net)) in installed_prefixes
                    )
                    if not (ok_loopback or ok_overlay):
                        non_host_violation = True
                        break
        if non_host_violation:
            raise RuntimeError("存在可能优先于项目 TUN 的公网路由，无法证实全部物理出口例外")
        if overlay:
            for r in ordinary:
                if r["to"] == "2606:4700:4700::1111":
                    if r["i"] == overlay:
                        continue
                    if not (r["i"] in loopback_sinks and any(
                            lb_i == r["i"] and addr(r["to"]) in lb_net and network(r["p"]) == lb_net
                            for lb_i, lb_net in loopback_v6_routes)):
                        raise RuntimeError("公网选路不再使用本轮预期网卡")
        if pending_outer:
            if len(pending_outer) <= 8 and expected is None:
                binding = (
                    name, guid, index, source, physical,
                    tuple((ip, pending_outer[ip][0], pending_outer[ip][1]) for ip in sorted(pending_outer)),
                )
                raise OuterRouteConfirmationRequired(
                    sorted(pending_outer),
                    "存在可能优先于项目 TUN 的公网路由，无法证实全部物理出口例外",
                    binding=binding,
                )
            raise RuntimeError("存在可能优先于项目 TUN 的公网路由，无法证实全部物理出口例外")
        stable_routes = tuple(sorted((i, str(net), h, m) for i, net, h, m in routes))
        dns_rows = tuple(sorted((r["i"], r["family"], tuple(r["servers"])) for r in data["dns"] if r["i"] != overlay))
        resolvers = set()
        for i, _, servers in dns_rows:
            if i not in (*physical, index):
                continue
            for server in servers:
                ip = addr(server.split("%")[0])
                if (ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified
                        or any(ip == local_ip for _, local_ip, _ in ips) or str(ip) in exceptions
                        or any(net == network(str(ip)) for _, net, _, _ in routes)):
                    raise RuntimeError("现有 DNS 含无法通过项目 TUN 接管的解析地址")
                resolvers.add(str(ip))
        if not resolvers:
            raise RuntimeError("未确认活动网卡的系统 DNS 配置")
        occupied = [n for _, n, _, _ in routes] + [ipaddress.ip_interface((ip, p)).network for _, ip, p in ips]
        tun_addresses = (_win_vpn_address(("172.19.0.1/30", "10.242.203.1/30", "192.168.246.1/30"), occupied),
                         _win_vpn_address(("fdfe:dcba:9876::1/126", "fd92:c962:bf33::1/126"), occupied))
        if overlay:
            installed = {str(net) for i, net, _, _ in all_routes if i == overlay}
            project_ips = {str(ipaddress.ip_interface((addr(r["a"].split("%")[0]), r["p"])))
                           for r in data["ips"] if r["i"] == overlay}
            if not set(tun_addresses) <= project_ips:
                raise RuntimeError("项目 TUN 实际源地址与预检方案不一致")
            required = {str(n) for prefix in ("0.0.0.0/0", "::/0") for n in network(prefix).subnets(new_prefix=2)}
            required.update(str(network(s)) for s in resolvers)
            if not required <= installed:
                raise RuntimeError("项目 TUN 的分段路由或 DNS 主机路由不完整")
        return WindowsVPN(name, guid, index, source, physical, tuple(sorted(exceptions)), tun_addresses,
                          tuple(sorted(resolvers)), stable_routes, dns_rows, ifs)
    except (KeyError, TypeError, ValueError, AttributeError):
        raise RuntimeError("Windows 网络快照字段不完整，无法安全复用") from None


def win_connection_overview(*, query=None):
    """Read-only local assessment for the workbench, with no addresses or profile names."""
    def report(state, message):
        return {"state": state, "message": message, "can_preflight": state == "preflight_ready"}

    try:
        data = _win_vpn_read(query=query)
        adapters, selected, native = data["adapters"], data["selected"], data["native"]
        if not all(isinstance(rows, list) for rows in (adapters, selected, native, data["routes"])):
            raise ValueError("snapshot")
        if len(selected) != 2 or {r["to"] for r in selected} != {"1.1.1.1", "208.67.222.222"}:
            raise ValueError("incomplete route sample")
        if any(a["n"].casefold() == "claudecare" for a in adapters):
            return report("unconfirmed", "已检测到项目 TUN，请查看当前桌面隔离会话；原 VPN 可在停止恢复后重新识别。")
        native_names = {v["n"].casefold() for v in native}
        # No public addresses, adapter labels, server names, or assigned IPs are returned.
        virtual = {a["i"] for a in adapters if not a["hw"] and not a["physical"] and not a["vms"]
                   and a["t"] != 24 and a["n"].casefold() != "claudecare"}
        identified = {a["i"] for a in adapters if a["i"] in virtual and
                      (a["t"] in (23, 53, 131) or a["n"].casefold() in native_names)}
        active_routes = {i: {r["p"] for r in data["routes"] if r["i"] == i} for i in virtual}
        owners = {r["i"] for r in selected}
        try:
            _win_vpn_plan(data)
        except RuntimeError as failure:
            failure_exc = failure
            cause = str(failure)
        else:
            return report("preflight_ready", "已识别可预检的活动 IPv4 全隧道。尚需验证绑定 HTTPS 出口，桌面隔离状态请查看会话。")
        if len(owners) == 1 and owners <= virtual:
            prefixes = active_routes[next(iter(owners))]
            if "0.0.0.0/0" in prefixes or {"0.0.0.0/1", "128.0.0.0/1"} <= prefixes:
                if isinstance(failure_exc, OuterRouteConfirmationRequired):
                    return report(
                        "full_unverified",
                        "已识别通用第三方全隧道 VPN；物理网卡保留 "
                        + str(len(failure_exc.candidates))
                        + " 条公网 /32 服务器例外路由，点「启动桌面隔离」核对并确认后即可复用。",
                    )
                return report("full_unverified", "已识别影响普通公网选路的全隧道虚拟连接；严格接管条件尚未满足。" + cause)
        for i in identified:
            ips = {str(ipaddress.ip_interface((r["a"].split("%")[0], r["p"])).network)
                   for r in data["ips"] if r["i"] == i}
            nets = [ipaddress.ip_network(v) for v in active_routes[i] - ips]
            # Only a routed remote network proves split use. Every up adapter has
            # local host, link-local, and multicast routes even when it carries no VPN traffic.
            if any(net.version == 4 and 0 < net.prefixlen < 32 and not net.is_multicast
                   and not net.is_link_local and not net.is_loopback for net in nets):
                return report("split", "已观察到虚拟接口上的部分 IPv4 路由，无法确认唯一的全隧道。可独立预览或优化 Claude 本地配置。")
        if virtual or native:
            return report("unconfirmed", "已观察到虚拟连接线索，当前路由不足以确认可复用的全隧道。可独立预览或优化 Claude 本地配置。")
        return report("no_interface", "本次未观察到可归属的活动 VPN 虚拟接口。使用系统代理的客户端可能没有单独的网卡。")
    except (RuntimeError, OSError, TypeError, ValueError, KeyError, AttributeError):
        return report("query_error", "Windows 活动网卡或最佳路由信息读取不完整，本次连接类型未知。")


def win_vpn_discover(*, query=None, confirmed_outer=()):
    return _win_vpn_plan(_win_vpn_read(query=query), confirmed_outer=confirmed_outer)


def win_vpn_revalidate(vpn, *, overlay_index=None, query=None):
    if overlay_index is not None and (type(overlay_index) is not int or overlay_index <= 0):
        raise RuntimeError("项目 TUN 身份无效")
    plan = _win_vpn_plan(_win_vpn_read(vpn.index, overlay_index or 0, query), vpn, overlay_index or 0)
    if plan != vpn:
        raise RuntimeError("原 VPN、物理网卡、路由或 DNS 已变化，需要重新预检")
    return plan


def _win_trace(vpn):
    # Microsoft IP_UNICAST_IF takes a network-byte-order DWORD, including on ARM64.
    import struct
    deadline = time.monotonic() + 9
    def limit(sock):
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError()
        sock.settimeout(left)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
        if vpn:
            option = getattr(socket, "IP_UNICAST_IF", 31)
            raw.setsockopt(socket.IPPROTO_IP, option, struct.pack("!I", vpn.index))
            raw.bind((vpn.address, 0))
            if raw.getsockopt(socket.IPPROTO_IP, option, 4) != struct.pack("!I", vpn.index):
                raise RuntimeError("未确认 Windows IPv4 套接字已绑定 VPN 接口")
        limit(raw)
        raw.connect(("1.1.1.1", 443))
        local = raw.getsockname()[0]
        if vpn and local != vpn.address:
            raise RuntimeError("绑定探针的实际源地址变化")
        with ssl.create_default_context().wrap_socket(raw, server_hostname="one.one.one.one",
                                                     do_handshake_on_connect=False) as secure:
            limit(secure)
            secure.do_handshake()
            limit(secure)
            secure.sendall(b"GET /cdn-cgi/trace HTTP/1.0\r\nHost: one.one.one.one\r\nConnection: close\r\n\r\n")
            response = bytearray()
            while len(response) < 16384:
                limit(secure)
                chunk = secure.recv(4096)
                if not chunk:
                    break
                response.extend(chunk)
            else:
                raise ValueError("response size")
            head, body = bytes(response).split(b"\r\n\r\n", 1)
            lines = head.split(b"\r\n")
            if not re.fullmatch(rb"HTTP/1\.[01] 200(?: [^\r\n]*)?", lines[0]):
                raise ValueError("trace status")
            sizes = [h.partition(b":")[2].strip() for h in lines[1:] if h.lower().startswith(b"content-length:")]
            if ((sizes and sizes != [str(len(body)).encode("ascii")])
                    or any(h.lower().startswith(b"transfer-encoding:") for h in lines[1:])):
                raise ValueError("incomplete HTTP/1.0 response")
            rows = [row[3:] for row in body.splitlines() if row.startswith(b"ip=")]
            if len(rows) != 1:
                raise ValueError("trace response")
            ip = ipaddress.IPv4Address(rows[0].decode("ascii"))
            if not ip.is_global or ip.is_multicast:
                raise ValueError("non-public result")
            return str(ip), local


def win_vpn_verify_egress(vpn, *, overlay_index=None, query=None):
    try:
        win_vpn_revalidate(vpn, overlay_index=overlay_index, query=query)
        bound, _ = _win_trace(vpn)
        ordinary, local = _win_trace(None)
        expected_source = str(ipaddress.ip_interface(vpn.tun_addresses[0]).ip) if overlay_index else vpn.address
        if bound != ordinary or local != expected_source:
            raise RuntimeError("Windows 原 VPN 的绑定 HTTPS 与普通 IPv4 出口或源路径不一致")
        win_vpn_revalidate(vpn, overlay_index=overlay_index, query=query)
    except (ValueError, OSError, ssl.SSLError):
        raise RuntimeError("Windows VPN 绑定或普通 HTTPS 探针未通过，已停止") from None
    return True


def _ui_main(args):
    if len(args) == 2 and args[0] == "--dashboard-launch":
        _launch_dashboard(args[1])
        return 0
    if len(args) == 2 and args[0] == "--dashboard-host" and args[1] in DASHBOARD_VIEWS:
        kwargs = {"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {}
        rc = subprocess.run([sys.executable, "-I", "-B", str(ROOT / "core" / "runner.py"),
                             "dashboard", "--view", args[1]], cwd=ROOT,
                            stdin=subprocess.DEVNULL, **kwargs).returncode
        if rc:
            _gui_error("工作台未能正常运行。请确认已完整解压，并从本机可读写的目录打开。")
        return rc
    if (len(args) >= 3 and args[0] == "--admin-channel"
            and args[3:] in ([], ["--vpn-session"], ["--dashboard-session"], ["--vpn-session", "--dashboard-session"])):
        _admin_channel(args[1], args[2], "--vpn-session" in args[3:], session_control="--dashboard-session" in args[3:])
        return 0
    raise ValueError("未知运行方式")


if __name__ == "__main__":
    try:
        sys.exit(_ui_main(sys.argv[1:]))
    except (OSError, ValueError, RuntimeError) as error:
        if sys.argv[1:2] in (["--dashboard-launch"], ["--dashboard-host"]):
            _gui_error(str(error))
        sys.exit(1)
