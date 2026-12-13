"""Generic network adapters.

Five adapter kinds share one contract, so the product can describe *how* a user
reaches the network instead of assuming one VPN brand:

* ``TunnelAdapter``    — an existing tunnel with a verifiable interface + route.
* ``ProxyAdapter``     — the user's own HTTP/HTTPS/SOCKS5 upstream proxy.
* ``SystemProxyAdapter`` — the proxy the OS is already configured to use.
* ``ManualAdapter``    — an explicitly confirmed interface or upstream.
* ``UnsupportedAdapter`` — a stated reason, never a guess and never a fallback.

Contract (names follow the existing code base):

    detect()        -> Detection
    capabilities()  -> Capabilities
    validate()      -> Validation
    build_config()  -> Config
    health_check()  -> Health
    monitor()       -> Monitor
    cleanup()       -> Cleanup

No adapter writes a route, DNS server, system proxy or TUN device. The only
mutation any of them can cause is starting the already-reviewed proxy core via
``app_proxy_runtime``, and only after ``validate()`` passed.
"""
import ipaddress
import re
import socket
from dataclasses import dataclass, field

import app_proxy_config as cfg
import net_platform as net

# Preference when several environments are usable. A tunnel is preferred
# because it already carries the user's whole traffic; a system proxy is last
# among the automatic options because PAC cannot be verified offline.
PREFERENCE = {"tunnel": 0, "proxy": 1, "system_proxy": 2, "manual": 3, "unsupported": 9}

PROBE_TARGETS = ("1.1.1.1", "9.9.9.9")
PROXY_SCHEMES = ("http", "https", "socks5", "socks5h")


class AdapterError(RuntimeError):
    """The adapter refuses to act; the caller must show this reason verbatim."""


@dataclass(frozen=True)
class Capabilities:
    real_network: bool = False
    needs_credentials: bool = False
    exclusive: bool = True
    system_wide: bool = False
    read_only: bool = False
    supported_platforms: tuple = ("macos", "windows")


@dataclass
class Detection:
    kind: str
    found: bool
    summary: str
    evidence: dict = field(default_factory=dict)
    confidence: str = "low"      # high | medium | low
    status: str = "SIMULATED"    # VERIFIED only after a real run


@dataclass
class Validation:
    ok: bool
    reasons: tuple = ()
    warnings: tuple = ()

    def as_dict(self):
        return {"ok": self.ok, "reasons": list(self.reasons), "warnings": list(self.warnings)}


@dataclass
class Config:
    document: dict = None
    summary: dict = field(default_factory=dict)
    warnings: tuple = ()

    @property
    def ok(self):
        return self.document is not None


@dataclass
class Health:
    ok: bool
    detail: str
    checked: tuple = ()


@dataclass
class Monitor:
    healthy: bool
    reason: str
    detail: dict = field(default_factory=dict)


@dataclass
class Cleanup:
    released: bool
    detail: str


class Adapter:
    """Base contract; subclasses override what they can actually do."""

    kind = "unsupported"
    label = "未支持"

    def __init__(self, platform=None, *, probe=None):
        self.platform = platform or net.current_platform()
        self._probe = probe or self._tcp_probe

    @staticmethod
    def _tcp_probe(host, port, timeout=1.0):
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        with socket.socket(family, socket.SOCK_STREAM) as probe:
            probe.settimeout(timeout)
            try:
                probe.connect((host, int(port)))
            except OSError:
                return False
        return True

    # -- contract -------------------------------------------------------
    def detect(self):
        raise AdapterError(f"{self.label} 不支持自动检测")

    def capabilities(self):
        return Capabilities()

    def validate(self):
        return Validation(False, (f"{self.label} 未通过验证",))

    def build_config(self, *, port, username=None, password=None, auth=True):
        raise AdapterError(f"{self.label} 无法生成配置")

    def health_check(self):
        return Health(False, f"{self.label} 无健康检查")

    def monitor(self, previous=None):
        return Monitor(True, "not_monitored", {})

    def cleanup(self, port=None):
        return Cleanup(True, "无需清理")

    def describe(self):
        return {"kind": self.kind, "label": self.label,
                "capabilities": self.capabilities().__dict__,
                "detection": self.detect().__dict__}


# --------------------------------------------------------------------------
# Tunnel
# --------------------------------------------------------------------------

class TunnelAdapter(Adapter):
    """A pre-existing tunnel identified by route ownership, not by name."""

    kind = "tunnel"
    label = "现有隧道 VPN"

    def __init__(self, platform=None, *, targets=PROBE_TARGETS, identity_reader=None, **kw):
        super().__init__(platform, **kw)
        self.targets = net.valid_targets(targets)
        self._identity_reader = identity_reader
        self._identity = None

    def _routes(self):
        return {target: self.platform.route_interface(target) for target in self.targets}

    def _read_identity(self, name):
        if self._identity_reader is not None:
            return self._identity_reader(name)
        if isinstance(self.platform, net.DarwinPlatform):
            import runtime
            try:
                vpn = runtime._read_vpn(name)
            except RuntimeError as exc:
                raise AdapterError("两条选路未指向可复用的活动隧道") from exc
            return {"name": vpn.name, "index": vpn.index, "address": vpn.address,
                    "generation": vpn.generation}
        interfaces = {item.name: item for item in self.platform.interfaces()}
        item = interfaces.get(name)
        if (item is None or not item.up or item.index <= 0 or len(item.ipv4) != 1
                or not (item.point_to_point or item.kind == "tunnel")):
            raise AdapterError("公网选路未指向可核验的活动隧道")
        try:
            address = ipaddress.IPv4Address(item.ipv4[0])
        except ValueError:
            raise AdapterError("隧道地址无效") from None
        if address.is_link_local or address.is_loopback or address.is_multicast or address.is_unspecified:
            raise AdapterError("隧道源地址不可用于出站")
        return {"name": item.name, "index": item.index, "address": str(address),
                "generation": item.generation or item.index}

    def detect(self):
        self._identity = None
        if isinstance(self.platform, net.WindowsPlatform):
            try:
                self._identity = self.platform.tunnel_identity()
            except (RuntimeError, OSError, ValueError):
                return Detection(self.kind, False, "未能核对活动全隧道，请查看本机网络路径", {}, "low", "NOT_RUN")
            message = ("已识别 Windows 全隧道，启动时需核对例外路由"
                       if self._identity["needs_confirmation"] else "已识别 Windows 活动全隧道")
            return Detection(self.kind, True, message, {"identity": self._identity}, "high", "NOT_RUN")
        routes = self._routes()
        if len(routes) < 2 or not all(routes.values()):
            return Detection(self.kind, False, "没有两条完整的公网隧道路由（VPN 未连接或选路不完整）",
                             {"routes": routes}, "low", "SIMULATED")
        chosen = set(routes.values())
        if len(chosen) > 1:
            return Detection(self.kind, False, "多个接口分别承载探测目标，出口不唯一",
                             {"routes": routes, "candidates": sorted(chosen)}, "low", "SIMULATED")
        name = chosen.pop()
        try:
            identity = self._read_identity(name)
        except AdapterError as exc:
            return Detection(self.kind, False, str(exc), {"routes": routes}, "low", "SIMULATED")
        self._identity = identity
        return Detection(self.kind, True, f"两个 IPv4 目标都经 {name}，启动前将再次核对",
                         {"routes": routes, "identity": identity}, "high", "SIMULATED")

    def capabilities(self):
        return Capabilities(real_network=True, exclusive=True, system_wide=False)

    def validate(self):
        identity = getattr(self, "_identity", None)
        if not identity:
            return Validation(False, ("尚未确认隧道身份",))
        if isinstance(self.platform, net.WindowsPlatform):
            try:
                if self.platform.tunnel_identity() == identity and not identity["needs_confirmation"]:
                    return Validation(True, ())
            except (RuntimeError, OSError, ValueError):
                pass
            return Validation(False, ("Windows 隧道已变更或仍需核对例外路由",))
        routes = self._routes()
        reasons, warnings = [], []
        for target, name in routes.items():
            if name is None:
                reasons.append(f"{target} 的路由已消失（VPN 可能已断开）")
            elif name != identity["name"]:
                reasons.append(f"{target} 的路由切到了 {name}，不再是已确认的 {identity['name']}")
        try:
            current = self._read_identity(identity["name"])
        except AdapterError as exc:
            reasons.append(str(exc))
        else:
            if current != identity:
                reasons.append("接口索引或源地址发生变化（VPN 已重连）")
        if identity["address"].startswith("169.254."):
            reasons.append("隧道地址是链路本地地址，不能作为出站源")
        return Validation(not reasons, tuple(reasons), tuple(warnings))

    def build_config(self, *, port, username=None, password=None, auth=True):
        import app_proxy_policy as pol
        identity = self._identity
        holder = type("Identity", (), {"name": identity["name"], "index": identity["index"],
                                       "address": identity["address"],
                                       "generation": identity["generation"]})()
        document = pol.build_document(holder, port, username=username, password=password,
                                      policy=pol.profile(pol.CLAUDE_CORE), auth=auth)
        return Config(document, cfg.summary(document),
                      ("本模式只绑定隧道出站；DNS 走同一隧道的 DoH；默认拒绝",))

    def health_check(self):
        identity = getattr(self, "_identity", None)
        if not identity:
            return Health(False, "未确认隧道", ("identity",))
        result = self.validate()
        return Health(result.ok, "路由与接口一致" if result.ok else "；".join(result.reasons), ("route",))

    def monitor(self, previous=None):
        identity = previous or getattr(self, "_identity", None)
        if not identity:
            return Monitor(False, "identity_unknown", {})
        if isinstance(self.platform, net.WindowsPlatform):
            valid = self.validate().ok and self._identity == identity
            return Monitor(valid, "healthy" if valid else "vpn_interface_unavailable", {})
        for route in self._routes().values():
            if not route:
                return Monitor(False, "vpn_disconnected", {"route": None})
            if route != identity["name"]:
                return Monitor(False, "vpn_route_moved", {"route": route, "expected": identity["name"]})
        try:
            current = self._read_identity(identity["name"])
        except AdapterError as exc:
            return Monitor(False, "vpn_interface_unavailable", {"error": str(exc)})
        if current["index"] != identity["index"]:
            return Monitor(False, "vpn_interface_index_changed",
                           {"was": identity["index"], "now": current["index"]})
        if current["address"] != identity["address"]:
            return Monitor(False, "vpn_address_changed",
                           {"was": identity["address"], "now": current["address"]})
        if current.get("generation") != identity.get("generation"):
            return Monitor(False, "vpn_generation_changed", {})
        return Monitor(True, "healthy", {"route": route})

    def cleanup(self, port=None):
        return Cleanup(True, "隧道由用户 VPN 持有，本项目不修改、不关闭")


# --------------------------------------------------------------------------
# User-provided upstream proxy
# --------------------------------------------------------------------------

class ProxyAdapter(Adapter):
    """The user's own HTTP/HTTPS/SOCKS5 upstream.

    Credentials are only ever the ones the user typed for this upstream. The
    adapter never reads another VPN client's stored secrets.
    """

    kind = "proxy"
    label = "上游代理（HTTP/SOCKS5）"

    def __init__(self, platform=None, *, scheme="http", host="127.0.0.1", port=None,
                 username=None, password=None, **kw):
        super().__init__(platform, **kw)
        self.scheme = str(scheme).lower()
        self.host = str(host)
        self.port = port
        self.username = username
        self.password = password

    def capabilities(self):
        return Capabilities(real_network=True, needs_credentials=bool(self.username),
                            exclusive=True, system_wide=False)

    def detect(self):
        if self.port is None:
            return Detection(self.kind, False, "未指定上游代理端口", {"host": self.host}, "low")
        if self._problems():
            return Detection(self.kind, False, "代理地址或端口无效", {}, "low")
        reachable = self._probe(self.host, self.port)
        return Detection(self.kind, reachable,
                         f"{self.scheme}://{self.host}:{self.port} " +
                         ("可连接" if reachable else "无法连接"),
                         {"host": self.host, "port": self.port, "scheme": self.scheme},
                         "medium" if reachable else "low", "SIMULATED")

    def _problems(self):
        problems = []
        if self.scheme not in PROXY_SCHEMES:
            problems.append(f"不支持的代理协议：{self.scheme}")
        if not isinstance(self.host, str) or not self.host.strip():
            problems.append("缺少代理主机")
        if re.search(r"[\s/\\@]", str(self.host)):
            problems.append("代理主机含不允许的字符")
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            problems.append("代理端口必须是 1-65535 的整数")
        if self.username is not None or self.password is not None:
            for value in (self.username, self.password):
                if not isinstance(value, str) or not value or len(value) > 128:
                    problems.append("代理认证必须是 1-128 字符的字符串")
                elif not value.isprintable():
                    problems.append("代理认证含不可打印字符")
        return problems

    def validate(self):
        problems = self._problems()
        warnings = []
        try:
            parsed = ipaddress.ip_address(self.host)
        except ValueError:
            parsed = None
        if parsed is not None and (parsed.is_loopback or parsed.is_private):
            warnings.append("上游代理位于本机或私网：其安全性取决于该代理的实现")
        if parsed is not None and self.scheme.startswith("socks5") and parsed.version == 6:
            problems.append("当前配置只支持 IPv4 上游代理")
        if not problems:
            if not self._probe(self.host, self.port):
                problems.append("无法连接上游代理（请确认代理正在运行）")
        return Validation(not problems, tuple(problems), tuple(warnings))

    def build_config(self, *, port, username=None, password=None, auth=True):
        import app_proxy_policy as pol
        document = pol.build_upstream_document(
            {"type": "http" if self.scheme in ("http", "https") else "socks",
             "server": self.host, "server_port": int(self.port),
             "username": self.username, "password": self.password},
            port, username=username, password=password, auth=auth,
            policy=pol.profile(pol.CLAUDE_CORE))
        return Config(document, cfg.summary(document),
                      ("上游代理是用户自己的服务；本项目不修改其配置",))

    def health_check(self):
        ok = self._probe(self.host, self.port)
        return Health(ok, f"{self.host}:{self.port} " + ("可连接" if ok else "连接失败"),
                      ("tcp",))

    def monitor(self, previous=None):
        if not self._probe(self.host, self.port):
            return Monitor(False, "proxy_unreachable", {"host": self.host, "port": self.port})
        return Monitor(True, "healthy", {"host": self.host, "port": self.port})

    def cleanup(self, port=None):
        return Cleanup(True, "上游代理属于用户，不关闭")


# --------------------------------------------------------------------------
# System proxy
# --------------------------------------------------------------------------

class SystemProxyAdapter(Adapter):
    """Read the OS proxy. Static is usable; PAC is honestly unsupported."""

    kind = "system_proxy"
    label = "系统代理"

    def capabilities(self):
        return Capabilities(real_network=True, read_only=True, exclusive=False)

    def _proxy(self):
        return self.platform.system_proxy()

    def detect(self):
        proxy = self._proxy()
        if proxy.pac_enabled:
            return Detection(self.kind, False,
                             "系统启用了 PAC 自动代理：当前版本无法可靠解析并执行 PAC 脚本",
                             {"pac": proxy.pac}, "high", "UNSUPPORTED")
        entry = self._static_entry(proxy)
        if entry is None:
            return Detection(self.kind, False, "系统未配置静态代理",
                             {"http": proxy.http, "https": proxy.https, "socks": proxy.socks},
                             "high", "SIMULATED")
        reachable = self._probe(entry["host"], entry["port"]) if entry.get("port") else False
        return Detection(self.kind, bool(reachable),
                         f"系统代理 {entry['host']}:{entry.get('port')} " +
                         ("可连接" if reachable else "无法连接"),
                         {"proxy": {k: entry.get(k) for k in ("host", "port", "scheme")}},
                         "medium", "SIMULATED")

    @staticmethod
    def _static_entry(proxy):
        for scheme, entry in (("https", proxy.https), ("http", proxy.http), ("socks5", proxy.socks)):
            if entry.get("enabled") and entry.get("host") and entry.get("port"):
                return {"host": entry["host"], "port": entry["port"], "scheme": scheme}
        return None

    def validate(self):
        proxy = self._proxy()
        if proxy.pac_enabled:
            return Validation(False, ("PAC 自动代理暂不支持：无法在不执行脚本的前提下确认出口",))
        entry = self._static_entry(proxy)
        if entry is None:
            return Validation(False, ("系统未配置静态代理",))
        if not self._probe(entry["host"], entry["port"]):
            return Validation(False, (f"系统代理 {entry['host']}:{entry['port']} 无法连接",))
        warnings = ()
        if proxy.pac_enabled:
            warnings = ("PAC 与静态代理同时存在，优先使用静态代理",)
        return Validation(True, (), warnings)

    def build_config(self, *, port, username=None, password=None, auth=True):
        import app_proxy_policy as pol
        entry = self._static_entry(self._proxy())
        if entry is None:
            raise AdapterError("系统未配置静态代理，无法生成配置")
        upstream = {"type": "http" if entry["scheme"] != "socks5" else "socks",
                    "server": entry["host"], "server_port": int(entry["port"]),
                    "username": None, "password": None}
        document = pol.build_upstream_document(
            upstream, port, username=username, password=password, auth=auth,
            policy=pol.profile(pol.CLAUDE_CORE))
        return Config(document, cfg.summary(document),
                      ("系统代理的认证信息不会由本项目读取；若代理需要认证，请改用「上游代理」模式",
                       "本项目只读检测系统代理，不修改系统设置"))

    def health_check(self):
        entry = self._static_entry(self._proxy())
        if entry is None:
            return Health(False, "系统未配置静态代理", ("system_proxy",))
        ok = self._probe(entry["host"], entry["port"])
        return Health(ok, f"{entry['host']}:{entry['port']} " + ("可连接" if ok else "连接失败"),
                      ("system_proxy",))

    def monitor(self, previous=None):
        proxy = self._proxy()
        if proxy.pac_enabled:
            return Monitor(False, "pac_enabled", {"pac": proxy.pac})
        entry = self._static_entry(proxy)
        if entry is None:
            return Monitor(False, "system_proxy_removed", {})
        if previous and (previous.get("host"), previous.get("port")) != (entry["host"], entry["port"]):
            return Monitor(False, "system_proxy_changed",
                           {"was": previous, "now": entry})
        if not self._probe(entry["host"], entry["port"]):
            return Monitor(False, "system_proxy_unreachable", entry)
        return Monitor(True, "healthy", entry)

    def cleanup(self, port=None):
        return Cleanup(True, "系统代理为只读检测，未做任何修改")


# --------------------------------------------------------------------------
# Manual
# --------------------------------------------------------------------------

class ManualAdapter(Adapter):
    """A user-confirmed target. Cannot be enabled before a real verification."""

    kind = "manual"
    label = "手动指定"

    def __init__(self, platform=None, *, interface=None, upstream=None, confirmed=False,
                 verify=None, **kw):
        super().__init__(platform, **kw)
        self.interface = interface
        self.upstream = upstream or None
        self.confirmed = bool(confirmed)
        self._verify = verify
        self._verified = False

    def capabilities(self):
        return Capabilities(real_network=True, exclusive=True,
                            needs_credentials=bool(self.upstream))

    def detect(self):
        target = self.interface or ("本机代理" if self.upstream else None)
        return Detection(self.kind, bool(target) and self.confirmed,
                         "手动指定：" + target if target else "尚未指定接口或代理",
                         {"interface": self.interface, "has_upstream": bool(self.upstream)},
                         "low", "SIMULATED")

    def validate(self):
        self._verified = False
        if self.interface and self.upstream:
            return Validation(False, ("接口与代理只能选择一项",))
        if not self.confirmed:
            return Validation(False, ("手动模式必须由用户显式确认后才可启用",))
        if not self.interface and not self.upstream:
            return Validation(False, ("缺少接口名称或上游代理",))
        if self.interface:
            interfaces = {item.name: item for item in self.platform.interfaces()}
            item = interfaces.get(self.interface)
            if item is None:
                return Validation(False, (f"接口 {self.interface} 不存在",))
            if not item.up or not item.ipv4:
                return Validation(False, (f"接口 {self.interface} 未就绪或缺 IPv4 地址",))
        if self.upstream:
            problems = ProxyAdapter(platform=self.platform, **self.upstream)._problems()
            if problems:
                return Validation(False, tuple(problems))
        if self._verify is not None:
            verified, detail = self._verify()
            if not verified:
                return Validation(False, (f"实机验证未通过：{detail}",))
        self._verified = True
        return Validation(True, (), ("手动模式：责任与风险由用户确认",))

    def build_config(self, *, port, username=None, password=None, auth=True):
        if not self._verified:
            raise AdapterError("手动模式未通过验证，禁止生成配置")
        if self.interface:
            import app_proxy_policy as pol
            interfaces = {item.name: item for item in self.platform.interfaces()}
            item = interfaces[self.interface]
            holder = type("Identity", (), {"name": item.name, "index": item.index,
                                           "address": item.ipv4[0],
                                           "generation": item.index})()
            document = pol.build_document(holder, port, username=username, password=password,
                                          policy=pol.profile(pol.CLAUDE_CORE), auth=auth)
            return Config(document, cfg.summary(document), ("手动指定的接口由用户确认",))
        return ProxyAdapter(platform=self.platform, **self.upstream).build_config(
            port=port, username=username, password=password, auth=auth)

    def health_check(self):
        if self.interface:
            item = {entry.name: entry for entry in self.platform.interfaces()}.get(self.interface)
            return Health(bool(item and item.up), f"接口 {self.interface} 状态",
                          ("interface",))
        upstream = ProxyAdapter(platform=self.platform, **self.upstream)
        return upstream.health_check()

    def monitor(self, previous=None):
        if not self._verified:
            return Monitor(False, "unverified", {})
        return Monitor(True, "healthy", {"manual": True})

    def cleanup(self, port=None):
        return Cleanup(True, "手动资源不由本项目持有")


# --------------------------------------------------------------------------
# Unsupported
# --------------------------------------------------------------------------

class UnsupportedAdapter(Adapter):
    """Always reports why it cannot act. Never starts anything."""

    kind = "unsupported"
    label = "不支持"

    def __init__(self, platform=None, *, reason="当前网络环境无法可靠识别", detail=None, **kw):
        super().__init__(platform, **kw)
        self.reason = reason
        self.detail = detail or {}

    def capabilities(self):
        return Capabilities(real_network=False)

    def detect(self):
        return Detection(self.kind, False, self.reason, dict(self.detail), "high", "UNSUPPORTED")

    def validate(self):
        return Validation(False, (self.reason,))

    def build_config(self, *, port, username=None, password=None, auth=True):
        raise AdapterError(self.reason)

    def health_check(self):
        return Health(False, self.reason, ())

    def monitor(self, previous=None):
        return Monitor(False, "unsupported", dict(self.detail))

    def cleanup(self, port=None):
        return Cleanup(True, "未启动任何资源")


# --------------------------------------------------------------------------
# Detection orchestration
# --------------------------------------------------------------------------

def _proxy_from_system(platform, probe=None):
    settings = platform.system_proxy()
    if settings.pac_enabled:
        return None
    entry = SystemProxyAdapter._static_entry(settings)
    if entry is None:
        return None
    return ProxyAdapter(platform, scheme=entry["scheme"], host=entry["host"],
                        port=entry["port"], probe=probe)


def detect_environment(platform=None, *, targets=PROBE_TARGETS, upstream=None,
                       manual=None, probe=None):
    """Return every adapter with a detection verdict, ordered by preference.

    ``upstream`` is an explicit user choice and outranks a detected system
    proxy; it never overrides a verifiable tunnel.
    """
    platform = platform or net.current_platform()
    candidates = []

    tunnel = TunnelAdapter(platform, targets=targets, probe=probe)
    candidates.append(tunnel)

    if upstream:
        candidates.append(ProxyAdapter(platform, **upstream, probe=probe))
    else:
        system_proxy = _proxy_from_system(platform, probe=probe)
        if system_proxy is not None:
            candidates.append(system_proxy)
        else:
            candidates.append(SystemProxyAdapter(platform, probe=probe))

    if manual:
        candidates.append(ManualAdapter(platform, **manual, probe=probe))

    detections = []
    for adapter in candidates:
        detection = adapter.detect()
        detections.append({"adapter": adapter, "detection": detection,
                           "preference": PREFERENCE[adapter.kind]})
    detections.sort(key=lambda item: (item["preference"], not item["detection"].found))
    if not any(item["detection"].found for item in detections):
        unsupported = UnsupportedAdapter(
            platform, reason="未检测到可用的隧道或代理，请连接 VPN 或指定上游代理",
            detail={"routes": detections[0]["detection"].evidence.get("routes", {})})
        detections.append({"adapter": unsupported, "detection": unsupported.detect(),
                           "preference": PREFERENCE["unsupported"]})
    return detections


def recommend(detections):
    """Pick the first usable environment; never silently downgrades."""
    for item in detections:
        detection = item["detection"]
        if detection is not None and detection.found:
            return {"kind": item["adapter"].kind, "label": item["adapter"].label,
                    "summary": detection.summary, "adapter": item["adapter"],
                    "confidence": detection.confidence, "status": detection.status}
    last = detections[-1]
    return {"kind": "unsupported", "label": "不支持",
            "summary": last["detection"].summary if last.get("detection") else "无可选环境",
            "adapter": last["adapter"], "confidence": "high", "status": "UNSUPPORTED"}


def matrix_rows(detections):
    """Machine-readable compatibility view for the UI and the audit package."""
    rows = []
    for item in detections:
        detection = item["detection"] or item["adapter"].detect()
        rows.append({"kind": item["adapter"].kind, "label": item["adapter"].label,
                     "found": detection.found, "status": detection.status,
                     "confidence": detection.confidence, "summary": detection.summary})
    return rows
