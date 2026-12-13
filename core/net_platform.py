"""Platform abstraction for generic network discovery.

Everything here is read-only: interface enumeration, route lookup and system
proxy inspection. Nothing writes a route, a DNS server, a proxy setting or a
TUN device. Windows support is implemented as parsers plus a read-only probe
that is *not* exercised by the test suite on macOS — its status is SIMULATED,
never VERIFIED, until a real Windows run exists.

The module deliberately knows nothing about sing-box or Claude: adapters in
``network_adapters`` consume it, which keeps the platform layer small enough to
audit.
"""
import ipaddress
import json
import os
import platform
import re
import shutil
import subprocess
from dataclasses import dataclass, field

# Interface name prefixes that mean "a tunnel this machine already has". The
# list is a heuristic for *classification only*: nothing downstream may use a
# prefix to decide that a tunnel is safe. Identity still requires a route.
MAC_TUNNEL_PREFIXES = ("utun", "ipsec", "ppp", "tun", "tap", "gpd", "wg")
WIN_TUNNEL_HINTS = ("wireguard", "openvpn", "tap", "wintun", "tailscale", "zerotier",
                    "nordlynx", "proton", "mullvad", "clash", "singbox", "sing-box")


class PlatformError(RuntimeError):
    """The platform cannot answer a question it was asked."""


@dataclass(frozen=True)
class Interface:
    name: str
    index: int
    addresses: tuple = ()
    point_to_point: bool = False
    up: bool = False
    kind: str = "other"
    generation: int = 0

    @property
    def ipv4(self):
        return tuple(item for item in self.addresses if ":" not in item)

    @property
    def ipv6(self):
        return tuple(item for item in self.addresses if ":" in item)


@dataclass
class Route:
    interface: str
    gateway: str = ""
    destination: str = ""
    rejected: bool = False


@dataclass
class SystemProxy:
    http: dict = field(default_factory=dict)
    https: dict = field(default_factory=dict)
    socks: dict = field(default_factory=dict)
    pac: dict = field(default_factory=dict)
    source: str = ""

    @property
    def static_enabled(self):
        return any(entry.get("enabled") for entry in (self.http, self.https, self.socks))

    @property
    def pac_enabled(self):
        return bool(self.pac.get("enabled"))


# -- parsers (pure, unit-tested against recorded fixtures) --------------------

def parse_route_get(text):
    """``route -n get`` output → Route. REJECT/BLACKHOLE is not an interface."""
    interface = gateway = destination = ""
    rejected = bool(re.search(r"\b(?:REJECT|BLACKHOLE)\b", str(text)))
    for line in str(text).splitlines():
        key, _, value = line.strip().partition(":")
        key, value = key.strip(), value.strip()
        if key == "interface":
            interface = value
        elif key == "gateway":
            gateway = value
        elif key == "destination":
            destination = value
    if not interface:
        return None
    return Route(interface=interface, gateway=gateway, destination=destination,
                 rejected=rejected)


def parse_ifconfig(name, text):
    """``ifconfig -v <name>`` → Interface, using flags and the index it reports."""
    text = str(text)
    head = re.search(r"^" + re.escape(name) + r": flags=[0-9a-fA-F]+<([^>]+)>.*?\bindex (\d+)\b",
                     text, re.M)
    if not head:
        return None
    flags = set(head[1].split(","))
    addresses = tuple(sorted(set(
        item.split("%", 1)[0]
        for item in re.findall(r"^\s+inet6?\s+([0-9A-Za-z:.%]+)\s", text, re.M))))
    kind = "tunnel" if ({"POINTOPOINT"} & flags) or name.startswith(MAC_TUNNEL_PREFIXES) else "other"
    generation = re.search(r"^\s*generation id:\s*(\d+)\s*$", text, re.M)
    return Interface(name=name, index=int(head[2]), addresses=addresses,
                     generation=int(generation[1]) if generation else 0,
                     point_to_point="POINTOPOINT" in flags, up="UP" in flags, kind=kind)


def parse_scutil_proxy(text):
    """``scutil --proxy`` output → SystemProxy. Static and PAC stay separate."""
    values = {}
    for line in str(text).splitlines():
        match = re.match(r"\s*([A-Za-z0-9]+)\s*:\s*(.+?)\s*$", line)
        if match:
            values[match[1]] = match[2]
    def entry(enabled_key, host_key, port_key):
        enabled = values.get(enabled_key) == "1"
        host = values.get(host_key, "")
        port = values.get(port_key, "")
        if host in ("0.0.0.0", "::"):
            host = ""
        return {"enabled": enabled, "host": host, "port": int(port) if port.isdigit() else None}
    pac_enabled = values.get("ProxyAutoConfigEnable") == "1"
    return SystemProxy(
        http=entry("HTTPEnable", "HTTPProxy", "HTTPPort"),
        https=entry("HTTPSEnable", "HTTPSProxy", "HTTPSPort"),
        socks=entry("SOCKSEnable", "SOCKSProxy", "SOCKSPort"),
        pac={"enabled": pac_enabled, "url": values.get("ProxyAutoConfigURLString", "")},
        source="scutil")


def parse_windows_route_print(text):
    """``route print -4`` → list of (destination, interface). Best-effort, read-only.

    A row is ``dest  netmask  gateway  interface  metric``; the interface is the
    last dotted quad before the metric, so an ``On-link`` gateway is handled.
    """
    rows = []
    for line in str(text).splitlines():
        parts = line.split()
        if len(parts) < 4 or not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", parts[0]):
            continue
        quads = [item for item in parts[1:] if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", item)]
        if len(quads) < 2:
            continue
        rows.append((parts[0], quads[-1]))
    return rows


def parse_windows_system_proxy(text):
    """``netsh winhttp show proxy`` → SystemProxy (static only)."""
    text = str(text)
    if re.search(r"Direct access", text, re.I):
        return SystemProxy(source="winhttp")
    match = re.search(r"Proxy Server\(s\)\s*:\s*(\S+):(\d+)", text)
    if not match:
        return SystemProxy(source="winhttp")
    entry = {"enabled": True, "host": match[1], "port": int(match[2])}
    return SystemProxy(http=dict(entry), https=dict(entry), source="winhttp")


def parse_windows_interfaces(text):
    """``ipconfig`` → low-confidence interface list (names only)."""
    names = []
    for line in str(text).splitlines():
        if line.strip().endswith(":") and "adapter" in line.lower():
            names.append(line.strip().rstrip(":").split()[-1])
    return names


# -- platform implementations ------------------------------------------------

class Platform:
    """Read-only platform surface. Subclasses must not write anything."""

    name = "unknown"
    status = "NOT_RUN"

    def __init__(self, run=None):
        self._run = run or self._default_run

    @staticmethod
    def _default_run(argv, timeout=10):
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                              env={**os.environ, "LC_ALL": "C"})

    def interfaces(self):
        raise PlatformError("该平台未实现接口枚举")

    def route_interface(self, target):
        raise PlatformError("该平台未实现路由查询")

    def default_route(self):
        return None

    def system_proxy(self):
        return SystemProxy(source=self.name)

    def core_candidates(self):
        return []

    def report(self):
        return {"platform": self.name, "status": self.status,
                "system_proxy_read": self.system_proxy().source != "",
                "core_candidates": self.core_candidates()}


class DarwinPlatform(Platform):
    name = "macos"
    status = "VERIFIED"          # 本机真实读取，但不涉及启动

    def interfaces(self):
        listing = self._run(["/sbin/ifconfig", "-l"]).stdout.split()
        found = []
        for name in listing:
            raw = self._run(["/sbin/ifconfig", "-v", name]).stdout
            parsed = parse_ifconfig(name, raw)
            if parsed is not None:
                found.append(parsed)
        return found

    def route_interface(self, target):
        text = self._run(["/sbin/route", "-n", "get", "-inet", target]).stdout
        route = parse_route_get(text)
        return None if route is None or route.rejected else route.interface

    def default_route(self):
        return parse_route_get(self._run(["/sbin/route", "-n", "get", "default"]).stdout)

    def system_proxy(self):
        return parse_scutil_proxy(self._run(["/usr/sbin/scutil", "--proxy"]).stdout)

    def core_candidates(self):
        candidates = ["/opt/homebrew/bin/sing-box", "/usr/local/bin/sing-box",
                      os.path.expanduser("~/.local/bin/sing-box")]
        found = shutil.which("sing-box")
        if found:
            candidates.insert(0, found)
        return candidates


class WindowsPlatform(Platform):
    """Read-only Windows probe. Parsers are unit-tested; the real run is NOT_RUN."""

    name = "windows"
    status = "SIMULATED"

    def tunnel_identity(self):
        # Use the same two best routes, adapter GUID and source as the Windows
        # launcher. A localized ipconfig heading is not an interface identity.
        import runtime
        try:
            vpn = runtime.win_vpn_discover()
        except runtime.OuterRouteConfirmationRequired as exc:
            if not exc.binding:
                raise PlatformError("无法核对 VPN 例外路由") from None
            name, guid, index, address = exc.binding[:4]
            pending = True
        else:
            name, guid, index, address = vpn.name, vpn.guid, vpn.index, vpn.address
            pending = False
        return {"name": name, "index": index, "address": address, "generation": guid,
                "needs_confirmation": pending}

    def interfaces(self):
        names = parse_windows_interfaces(self._run(["ipconfig", "/all"]).stdout)
        return [Interface(name=name, index=0, kind="other") for name in names]

    def route_interface(self, target):
        rows = parse_windows_route_print(self._run(["route", "print", "-4"]).stdout)
        for destination, interface in rows:
            if destination == target:
                return interface
        return None

    def system_proxy(self):
        # Prefer the current user's settings over the system-wide WinHTTP
        # service. Never evaluate PAC, read a client profile or expose secrets.
        if os.name == "nt":
            import runtime
            import winreg
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                                    r"Software\Microsoft\Windows\CurrentVersion\Internet Settings") as key:
                    try:
                        if winreg.QueryValueEx(key, "AutoConfigURL")[0]:
                            return SystemProxy(pac={"enabled": True}, source="wininet")
                    except FileNotFoundError:
                        pass
                for node in runtime._system_proxies("Windows"):
                    if node:
                        entry = {"enabled": True, "host": node["server"], "port": node["server_port"]}
                        field = "socks" if node["type"] == "socks" else "http"
                        return SystemProxy(source="wininet", **{field: entry})
            except FileNotFoundError:
                pass
            except OSError:
                return SystemProxy(source="")
        return parse_windows_system_proxy(self._run(["netsh", "winhttp", "show", "proxy"]).stdout)

    def core_candidates(self):
        found = shutil.which("sing-box")
        return [found] if found else [r"C:\Program Files\sing-box\sing-box.exe"]


class UnsupportedPlatform(Platform):
    status = "UNSUPPORTED"

    def __init__(self, reason="当前平台未实现只读网络探测", run=None):
        super().__init__(run=run)
        self.reason = reason

    def report(self):
        payload = super().report()
        payload["reason"] = self.reason
        return payload


def current_platform(name=None, run=None):
    """Pick an implementation. Never guesses: unknown platforms stay unsupported."""
    system = (name or platform.system()).lower()
    if system == "darwin":
        return DarwinPlatform(run=run)
    if system == "windows":
        return WindowsPlatform(run=run)
    return UnsupportedPlatform(f"未支持的平台：{system}", run=run)


def valid_targets(targets, minimum=2):
    """Only routable public IPv4 literals may be used as route probes."""
    usable = []
    for target in targets or ():
        try:
            parsed = ipaddress.IPv4Address(str(target))
        except ValueError:
            continue
        if not parsed.is_global or parsed.is_multicast:
            continue
        usable.append(str(parsed))
    if len(set(usable)) < minimum:
        raise PlatformError(f"需要至少 {minimum} 个公网 IPv4 探测目标")
    return tuple(dict.fromkeys(usable))


def summarize(interfaces, routes):
    """Small JSON-friendly description used by the detector and the UI."""
    return {"interfaces": [{"name": item.name, "index": item.index, "kind": item.kind,
                            "point_to_point": item.point_to_point, "up": item.up,
                            "ipv4": list(item.ipv4), "ipv6": list(item.ipv6)}
                           for item in interfaces],
            "routes": {target: (route.interface if route else None)
                       for target, route in routes.items()}}


def dumps(payload):
    return json.dumps(payload, ensure_ascii=False, indent=2)
