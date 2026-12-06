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


def current_vpn():
    """Pin the pre-existing tunnel. Must run before installing any project TUN."""
    if platform.system() != "Darwin":
        raise RuntimeError("现有 VPN 实验模式仅支持 macOS")
    names = []
    for target in ("1.1.1.1", "9.9.9.9"):
        raw = _vpn_query("/sbin/route", "-n", "get", "-inet", target)
        match = re.search(r"^\s*interface:\s*(utun[0-9]+)\s*$", raw, re.M)
        if not match or re.search(r"\b(?:REJECT|BLACKHOLE)\b", raw):
            raise RuntimeError("两个公网 IPv4 目标未同时选用可用的已有隧道")
        names.append(match[1])
    if names[0] != names[1]:
        raise RuntimeError("两个公网 IPv4 目标选择了不同的隧道")
    return _read_vpn(names[0])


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
_ADMIN_ACTIONS = ("start", "acceptance", "verify", "stop")
_ADMIN_PROMPTS = {
    "acceptance": "授权 Claude Care OSS 执行本次桌面隔离、十秒验收、自动停止及恢复核对",
    "start": "授权 Claude Care OSS 管理本次 Claude 桌面隔离、断线验收和停止恢复",
    "verify": "授权 Claude Care OSS 验证本次 Claude 会话的断线保护",
    "stop": "授权 Claude Care OSS 停止本次 Claude 隔离并核对网络恢复",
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
                        'display alert "Claude Care OSS" message (item 1 of args) as critical\n'
                        "end run", "--", message], check=False)
    elif sys.platform == "win32":
        import ctypes
        ctypes.windll.user32.MessageBoxW(None, message, "Claude Care OSS", 0x10)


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
            or ((vpn_session or session_control) and action not in ("start", "acceptance"))
            or (action == "acceptance" and not session_control)):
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
    args.extend(("start", "--auto-acceptance") if action == "acceptance" else (action,))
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
            or ((vpn_session or session_control is not None) and action not in ("start", "acceptance"))
            or (action == "acceptance" and session_control is None)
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
