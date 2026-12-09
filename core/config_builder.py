"""Construct a single-node, dual-stack sing-box policy. No system operations."""

import base64
import copy
import csv
from dataclasses import dataclass
import io
import ipaddress
import json
import os
import platform
from pathlib import Path
import re
import secrets
import stat
import subprocess
import tempfile
from urllib.parse import parse_qsl, unquote, urlsplit
import uuid

APP = "/Applications/Claude.app/"
PATH_RULE = r"^/Applications/Claude\.app/"
NORMAL = "normal"
TEST = "killswitch_test"
NODE = "claude-node"
DOH_IP = "1.1.1.1"
SUPPORTED = {"socks", "http", "vless", "trojan", "shadowsocks"}


def read_nodes(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("nodes.json 顶层须为对象")
    return data


def select_node(data):
    nodes = data.get("outbounds")
    if not isinstance(nodes, list) or not all(isinstance(n, dict) for n in nodes):
        raise ValueError("outbounds 须为节点对象数组")
    tags = [n.get("tag") for n in nodes]
    if not all(isinstance(t, str) and t for t in tags) or len(tags) != len(set(tags)):
        raise ValueError("每个节点需要唯一的非空 tag")
    if data.get("active") not in tags:
        raise ValueError("active 未匹配节点 tag")
    node = copy.deepcopy(nodes[tags.index(data["active"])])
    if node.get("type") not in SUPPORTED:
        raise ValueError("不支持该节点协议")
    if node["type"] == "socks" and str(node.get("version", "5")) != "5":
        raise ValueError("仅支持 SOCKS5")
    if not isinstance(node.get("server"), str) or not node["server"].strip():
        raise ValueError("请填写节点 server")
    if type(node.get("server_port")) is not int or not 1 <= node["server_port"] <= 65535:
        raise ValueError("server_port 应为 1 至 65535 的整数")
    # The project owns egress, bootstrap and process routing. No chained
    # outbounds, external helper programs or alternate DNS resolvers.
    if any(k in node for k in ("detour", "domain_resolver", "plugin", "plugin_opts")):
        raise ValueError("节点不能覆盖出站链、DNS 或调用外部插件")
    node["tag"] = NODE
    return node


def dns_host_routes(resolvers, tun_addresses):
    # A LAN-connected prefix can outrank a TUN default. Include only the
    # observed resolver hosts; scoped link-local and loopback remain OS-owned.
    subnets = [ipaddress.ip_interface(address).network for address in tun_addresses]
    hosts = []
    for value in resolvers:
        address = ipaddress.ip_address(value.split("%", 1)[0])
        if (address.is_loopback or address.is_link_local or address.is_unspecified
                or address.is_multicast or any(address in net for net in subnets)):
            continue
        hosts.append(f"{address}/{address.max_prefixlen}")
    if not hosts:
        return []
    return ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1", *dict.fromkeys(hosts)]


def build(data, mode, system, port, secret, tun_name=None, resolvers=()):
    if mode not in (NORMAL, TEST) or not secret or not 1 <= port <= 65535:
        raise ValueError("无效模式或控制端参数")
    if system == "Darwin":
        app = {"process_path_regex": [PATH_RULE]}
        identified = {"process_path_regex": [".+"]}
    elif system == "Windows":
        app = {"process_name": ["Claude.exe"]}
        identified = None
    else:
        raise ValueError("目标系统须为 Darwin 或 Windows")
    node = select_node(data)
    tun = {"type": "tun", "tag": "isolated", "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
           "auto_route": True, "strict_route": True, "stack": "mixed"}
    routes = dns_host_routes(resolvers, tun["address"])
    if routes:
        tun["route_address"] = routes
    if tun_name:
        tun["interface_name"] = tun_name
    # Sniff is an inbound-scoped non-terminal action on current cores.
    rules = [
        {"protocol": "dns", "action": "hijack-dns"},
        {"port": 53, "action": "hijack-dns"},
        {"inbound": ["isolated"], "action": "sniff"},
        # Sniff continues at the next rule, including for DNS on unusual ports.
        {"protocol": "dns", "action": "hijack-dns"},
        {**app, "clash_mode": TEST, "network": "tcp", "port": 443, "action": "reject"},
        {**app, "clash_mode": TEST, "action": "reject"},
        {**app, "clash_mode": NORMAL, "action": "route", "outbound": NODE},
        {**app, "action": "reject"},
    ]
    if identified:
        rules.append({**identified, "invert": True, "action": "reject"})
    def doh(tag):
        return {"type": "https", "tag": tag, "server": DOH_IP,
                "tls": {"enabled": True, "server_name": "cloudflare-dns.com"}}

    return {
        "log": {"level": "debug", "timestamp": False},
        "inbounds": [tun],
        "outbounds": [node, {"type": "direct", "tag": "direct"}],
        "dns": {"servers": [doh("bootstrap"), {**doh("node-dns"), "detour": NODE}],
                "rules": [{**app, "clash_mode": TEST, "action": "reject"},
                          {**app, "action": "route", "server": "node-dns"}],
                "final": "bootstrap", "disable_cache": True},
        "route": {"auto_detect_interface": True, "find_process": True,
                  "default_domain_resolver": "bootstrap", "rules": rules, "final": "direct"},
        "experimental": {"clash_api": {"external_controller": f"127.0.0.1:{port}",
                                       "secret": secret, "default_mode": mode}},
    }


@dataclass(frozen=True)
class VpnPeer:
    pid: int
    path: str
    protocol: str
    local_address: str
    local_port: int
    remote_address: str
    remote_port: int


@dataclass(frozen=True)
class VpnPlan:
    interface: str
    physical: str
    outer_peers: tuple
    ipv4_routes: tuple
    tun_addresses: tuple = ("172.19.0.1/30", "fdfe:dcba:9876::1/126")
    baseline_routes: tuple = ()


# sing-tun's Darwin split routes leave 0/8 to the existing stack. XNU may
# look up the all-zero key when selecting a route for an interface-bound
# socket. Split 128/1 as well so both of the original VPN's /1s survive.
_V4_SPLITS = ("1.0.0.0/8", "2.0.0.0/7", "4.0.0.0/6", "8.0.0.0/5",
              "16.0.0.0/4", "32.0.0.0/3", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/2")
_V6_PUBLIC = ipaddress.ip_network("2000::/3")
_V6_SPLITS = tuple(str(n) for n in _V6_PUBLIC.subnets(new_prefix=5))
_LOCAL_V4 = tuple(map(ipaddress.ip_network, ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10",
    "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
    "224.0.0.0/4", "240.0.0.0/4")))


def _read_route_tool(*args):
    # Do not surface addresses, socket names or excerpts from the routing table.
    try:
        return subprocess.check_output(args, text=True, stderr=subprocess.DEVNULL,
                                       env={**os.environ, "LC_ALL": "C"}, timeout=5)
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError("无法读取现有 VPN 的接口、路由或外层连接，已停止") from exc


def _routes(family):
    dump = _read_route_tool("/usr/sbin/netstat", "-rn", "-f", family)
    if "Destination" not in dump or "Netif" not in dump:
        raise ValueError("路由表格式无法识别")
    routes = []
    for line in dump.splitlines():
        cols = line.split()
        if len(cols) < 4:
            continue
        dest, _, flags, iface = cols[:4]
        if cols[0] == "Destination" or "U" not in flags or any(c in flags for c in "ILW"):
            continue  # Skip scoped routes, ARP/ND entries and kernel-generated clones.
        if dest == "default":
            dest = "0.0.0.0/0" if family == "inet" else "::/0"
        if "%" in dest:
            continue  # Scoped IPv6 link-local route.
        if family == "inet":
            head, slash, prefix = dest.partition("/")
            parts = head.split(".")
            dest = ".".join(parts + ["0"] * (4-len(parts))) + "/" + (prefix if slash else str(8*len(parts)))
        try:
            net = ipaddress.ip_network(dest, strict=False)
        except ValueError:
            raise ValueError("检测到无法解释的路由条目")
        routes.append((net, iface, flags))
    return routes


def _confirm_no_ipv6_egress():
    """Verify macOS has no active IPv6 default or public route on pure-IPv4 networks."""
    for target in ("default", "2606:4700:4700::1111"):
        try:
            result = subprocess.run(
                ["/sbin/route", "-n", "get", "-inet6", target],
                capture_output=True, text=True, env={**os.environ, "LC_ALL": "C"}, timeout=5,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise ValueError("无法确认纯 IPv4 环境不存在公网 IPv6 路由") from exc
        if result.returncode == 0 or not re.search(r"not in table|not found|unreachable", result.stderr, re.I):
            raise ValueError("此实验仅支持现有 VPN 已拒绝或不存在公网 IPv6 路由的网络布局")


def _layout(vpn, v4, v6):
    halves = set(ipaddress.ip_network("0.0.0.0/0").subnets())
    actual = {n for n, iface, flags in v4 if n in halves and iface == vpn and "R" not in flags}
    default = [iface for n, iface, flags in v4 if not n.prefixlen and "R" not in flags]
    if halves != actual or len(default) != 1 or not re.fullmatch(r"en[0-9]+", default[0]):
        raise ValueError("实验模式要求现有 IPv4 两条 /1 全隧道路由及单一物理默认口")
    physical = default[0]
    escapes = set()
    for n, iface, flags in v4:
        if not n.prefixlen or (n in halves and iface == vpn and "R" not in flags):
            continue
        if any(n.subnet_of(local) for local in _LOCAL_V4):
            continue
        if n.prefixlen != 32 or iface != physical or "R" in flags or not n.network_address.is_global:
            raise ValueError("检测到额外公网路由或分流规则，无法保持现有选路")
        escapes.add(str(n.network_address))
    if not 1 <= len(escapes) <= 8:
        raise ValueError("未能确认已有 VPN 经物理口的专用主机路由")
    if any(n.prefixlen == 1 and "R" not in flags and "B" not in flags for n, _, flags in v6):
        raise ValueError("此实验仅支持现有 VPN 已拒绝公网 IPv6 的网络布局")
    covered = []
    for n, iface, flags in v6:
        if not n.prefixlen:
            continue
        if n.overlaps(_V6_PUBLIC):
            if iface == physical and n.prefixlen == 64 and "C" in flags and "G" not in flags:
                addresses = _read_route_tool("/sbin/ifconfig", physical)
                prefixes = re.findall(r"^\s*inet6\s+([0-9a-fA-F:]+)\s+prefixlen\s+(\d+)", addresses, re.M)
                if any(ipaddress.ip_interface(addr + "/" + length).network == n for addr, length in prefixes):
                    continue  # Existing on-link LAN exception, like connected IPv4 LANs.
            if not n.subnet_of(_V6_PUBLIC) or n.prefixlen > 4 or iface != "lo0" or "R" not in flags:
                raise ValueError("此实验仅支持现有 VPN 已拒绝公网 IPv6 的网络布局")
            covered.append(n)
    if covered:
        if list(ipaddress.collapse_addresses(covered)) != [_V6_PUBLIC]:
            raise ValueError("无法验证现有公网 IPv6 拒绝路由")
    else:
        if any(n.prefixlen == 0 and "R" not in flags and "B" not in flags for n, _, flags in v6):
            raise ValueError("此实验仅支持现有 VPN 已拒绝或不存在公网 IPv6 路由的网络布局")
        _confirm_no_ipv6_egress()
    return physical, escapes


def _tun_address(candidates, routes):
    for address in candidates:
        net = ipaddress.ip_interface(address).network
        if not any(other.prefixlen > (1 if net.version == 4 else 0) and other.overlaps(net)
                   and not ("R" in flags and iface == "lo0" and other.prefixlen < net.prefixlen)
                   for other, iface, flags in routes):
            return address
    raise ValueError("实验 TUN 候选地址与已有路由冲突")


def _selected_interface(ip):
    family = "-inet6" if ":" in ip else "-inet"
    text = _read_route_tool("/sbin/route", "-n", "get", family, ip)
    match = re.search(r"^\s*interface:\s*(\w+)\s*$", text, re.M)
    return match[1] if match else None


def _outer_peers(vpn, physical, escapes):
    # An app name or a route to a public VPN server is insufficient: require
    # the kernel utun owner and physical transport to belong to the same PID.
    from env_check import pid_path
    candidates = set()
    for address in sorted(escapes):
        if _selected_interface(address) != physical:
            raise ValueError("外层连接的物理主机路由已变化")
        rows = _read_route_tool("/usr/sbin/lsof", "-nP", "-i4@" + address, "-Fp")
        candidates.update(int(s[1:]) for s in rows.splitlines() if re.fullmatch(r"p[1-9]\d*", s))
    if not candidates or len(candidates) > 32:
        raise ValueError("无法唯一定位 VPN 的物理传输进程")
    # Kernel control unit is utun interface unit + 1 on Darwin.
    unit = int(vpn[4:]) + 1
    owners = []
    ctl = re.compile(r"^n\[ctl com\.apple\.net\.utun_control id \d+ unit " + str(unit) + r"\]$")
    for pid in sorted(candidates):
        path = pid_path(pid)
        if not path or not os.path.isabs(path):
            continue
        files = _read_route_tool("/usr/sbin/lsof", "-nP", "-p", str(pid), "-Fn")
        if any(ctl.fullmatch(s) for s in files.splitlines()):
            owners.append((pid, path))
    if len(owners) != 1:
        raise ValueError("无法把物理连接归属到当前 utun 的唯一持有进程")
    pid, path = owners[0]
    table = _read_route_tool("/usr/bin/nettop", "-n", "-L", "1", "-J", "interface,state", "-p", str(pid))
    rows = csv.reader(io.StringIO(table))
    header = next(rows, [])
    if not header or header[0] or "interface" not in header or "state" not in header:
        raise ValueError("无法读取 VPN 外层连接接口")
    active = False
    peers = set()
    for row in rows:
        if len(row) != len(header):
            raise ValueError("VPN 外层套接字记录不完整")
        label, iface, state = row[0].strip(), row[header.index("interface")], row[header.index("state")]
        if not iface and not state and "<->" not in label:
            active = label.endswith("." + str(pid))
            continue
        if not active or iface != physical:
            continue
        m = re.fullmatch(r"(tcp|udp)4\s+([0-9.]+):(\d+)<->([0-9.]+):(\d+)", label)
        if not m or m[4] not in escapes or (m[1] == "tcp" and state.casefold() != "established"):
            continue
        if not (0 < int(m[3]) < 65536 and 0 < int(m[5]) < 65536):
            continue
        peers.add(VpnPeer(pid, path, m[1], str(ipaddress.IPv4Address(m[2])), int(m[3]), m[4], int(m[5])))
    if pid_path(pid) != path or {p.remote_address for p in peers} != escapes:
        raise ValueError("公网主机路由与已归属 VPN 的物理连接不一致")
    return tuple(sorted(peers, key=lambda p: (p.remote_address, p.remote_port, p.protocol, p.local_port)))


def vpn_plan(vpn_name):
    """Read-only admission for existing IPv4 full-tunnel / IPv6-blocked layouts."""
    if platform.system() != "Darwin" or not re.fullmatch(r"utun[0-9]+", vpn_name):
        raise ValueError("复用现有隧道仅适用于 macOS 活动 utun")
    v4, v6 = _routes("inet"), _routes("inet6")
    physical, escapes = _layout(vpn_name, v4, v6)
    peers = _outer_peers(vpn_name, physical, escapes)
    addresses = (_tun_address(("172.19.0.1/30", "10.242.203.1/30", "192.168.246.1/30"), v4),
                 _tun_address(("fdfe:dcba:9876::1/126", "fd92:c962:bf33::1/126"), v6))
    baseline = tuple(sorted((str(n), iface, flags) for n, iface, flags in v4 + v6))
    plan = VpnPlan(vpn_name, physical, peers, _V4_SPLITS, addresses, baseline)
    check_vpn_scope(plan, table=v4)
    return plan


class VpnScopeError(RuntimeError):
    """Darwin cannot confirm a usable route on the original VPN interface."""

    def __init__(self, cause, message):
        super().__init__(message)
        self.cause = cause


def _scope_flags(interface, address):
    data = _read_route_tool("/sbin/route", "-n", "get", "-inet", "-ifscope", interface, str(address))
    selected = re.search(r"^\s*interface:\s*(\w+)\s*$", data, re.M)
    flags = re.search(r"^\s*flags:\s*<([^>]+)>\s*$", data, re.M)
    values = {flag.strip() for flag in flags[1].split(",")} if flags else set()
    if not selected or "UP" not in values or values.intersection({"REJECT", "BLACKHOLE"}):
        raise VpnScopeError("scoped_unreachable", "原 VPN 的 IPv4 作用域选路不可用")
    if selected[1] != interface:
        raise VpnScopeError("scope_mismatch", "IPv4 作用域选路未命中原 VPN")
    return values


def check_vpn_scope(plan, targets=(), *, table=None):
    """Read-only kernel lookups. Random destinations never receive packets."""
    zero = ipaddress.IPv4Address(0)
    try:
        if table is None:
            table = _routes("inet")
        halves = [(n, iface, flags) for n, iface, flags in table if n.prefixlen == 1]
        if (len({n for n, _, _ in halves}) != 2 or len(halves) != 2
                or any(iface != plan.interface or "R" in flags or "B" in flags for _, iface, flags in halves)
                or any(zero in n and n.prefixlen > 1 for n, _, _ in table)):
            raise VpnScopeError("scope_mismatch", "原 VPN 的 IPv4 /1 路由已变化或零地址被覆盖")
        _scope_flags(plan.interface, zero)
        for value in dict.fromkeys(targets):
            target = ipaddress.IPv4Address(value)
            if not target.is_global or target.is_multicast:
                raise VpnScopeError("scoped_unreachable", "IPv4 作用域目标必须为公网单播地址")
            _scope_flags(plan.interface, target)
        peers = {p.remote_address for p in plan.outer_peers}
        # Sample one fresh network route from each original half. A pre-existing
        # per-host route or clone alone cannot establish that new sockets work.
        for first_octet in (64, 128):
            for _ in range(6):
                target = ipaddress.IPv4Address((first_octet << 24) + secrets.randbelow(1 << 29))
                if target.is_global and not target.is_multicast and str(target) not in peers:
                    flags = _scope_flags(plan.interface, target)
                    if not flags.intersection({"HOST", "WASCLONED", "LLINFO"}):
                        break
            else:
                raise VpnScopeError("scoped_unreachable", "无法确认原 VPN 上未缓存的公网 IPv4 路由")
    except VpnScopeError:
        raise
    except (RuntimeError, ValueError) as exc:
        raise VpnScopeError("scoped_unreachable", "无法读取原 VPN 的 IPv4 作用域路由") from exc


def check_vpn_transport(plan):
    escapes = {p.remote_address for p in plan.outer_peers}
    if _outer_peers(plan.interface, plan.physical, escapes) != plan.outer_peers:
        raise RuntimeError("原 VPN 的外层传输已变化，无法继续确认同一连接")


def check_vpn_overlay(plan, tun):
    if not re.fullmatch(r"utun[0-9]+", tun) or tun == plan.interface:
        raise ValueError("两个 TUN 的身份必须独立")
    baseline = {(n, iface) for n, iface, _ in plan.baseline_routes}
    for address in plan.tun_addresses:
        host = ipaddress.ip_interface(address).ip
        baseline.add((f"{host}/{host.max_prefixlen}", "lo0"))
    for ranges, family in ((plan.ipv4_routes, "inet"), (_V6_SPLITS, "inet6")):
        table = _routes(family)
        if family == "inet":
            check_vpn_scope(plan, table=table)
        if any(iface != tun and (str(n), iface) not in baseline for n, iface, _ in table):
            raise RuntimeError("实验期间出现未确认的路由，请停止并复核基线")
        for prefix in ranges:
            net = ipaddress.ip_network(prefix)
            matches = [iface for n, iface, flags in table if n == net and "R" not in flags]
            escapes = {p.remote_address for p in plan.outer_peers}
            first = min(0x1010101, net.num_addresses // 2 + 1)
            probe = next(str(net.network_address + offset) for offset in range(first, first + 16)
                         if str(net.network_address + offset) not in escapes)
            if matches != [tun] or _selected_interface(probe) != tun:
                raise RuntimeError("实验 TUN 路由未得到完整确认")
    check_vpn_transport(plan)


def build_vpn(node, mode, port, secret, tun_name, resolvers, plan):
    if (not re.fullmatch(r"utun[0-9]+", tun_name) or tun_name == plan.interface
            or node.get("type") != "http" or node.get("server") != "127.0.0.1"
            or not node.get("username") or not node.get("password")
            or node.keys() - {"type", "tag", "server", "server_port", "username", "password"}):
        raise ValueError("实验模式仅接受本实例创建的认证环回代理及独立 TUN")
    generated = {**node, "tag": NODE}
    config = build({"active": NODE, "outbounds": [generated]}, mode, "Darwin", port, secret, tun_name)
    tun = config["inbounds"][0]
    tun["address"] = list(plan.tun_addresses)
    resolvers = tuple(dict.fromkeys(resolvers))
    dns_hosts = dns_host_routes(resolvers, tun["address"])[4:]
    if len(dns_hosts) != len(resolvers):
        raise ValueError("当前默认 DNS 包含无法通过实验 TUN 接管的地址")
    if {str(ipaddress.ip_interface(s).ip) for s in dns_hosts} & {p.remote_address for p in plan.outer_peers}:
        raise ValueError("当前 DNS 与 VPN 外层物理主机路由冲突")
    existing = {n for n, _, _ in plan.baseline_routes}
    if existing.intersection(dns_hosts):
        raise ValueError("当前 DNS 已有独立主机路由，实验会覆盖它，已停止")
    # The IPv4 splits outrank the original /1s except for reserved 0/8.
    # Global v6 /5s beat the baseline reject
    # pair, so captured public v6 can be explicitly rejected on the same TUN.
    tun["route_address"] = [*plan.ipv4_routes, *_V6_SPLITS, *dns_hosts]
    config["outbounds"][0]["bind_interface"] = "lo0"
    config["outbounds"][1]["bind_interface"] = plan.interface
    route = config["route"]
    route["default_domain_resolver"] = "node-dns"
    rules = route["rules"]
    index = next(i for i, rule in enumerate(rules) if rule.get("outbound") == NODE)
    app = {"process_path_regex": [PATH_RULE]}
    rules[index:index] = [
        {"ip_version": 6, "action": "reject"},
        {**app, "network": "udp", "action": "reject"},
        {**app, "clash_mode": NORMAL, "action": "resolve", "server": "node-dns", "strategy": "ipv4_only"},
    ]
    dns = config["dns"]
    dns["servers"] = [server for server in dns["servers"] if server["tag"] == "node-dns"]
    dns.update(final="node-dns", strategy="ipv4_only")
    return config


# Four routes per family outrank an existing VPN's /0 or two /1 routes
# irrespective of metrics. More specific connected networks and the VPN's
# physical /32 transport exception remain under Windows routing control.
WINDOWS_VPN_ROUTES = tuple(
    str(prefix) for family in ("0.0.0.0/0", "::/0")
    for prefix in ipaddress.ip_network(family).subnets(new_prefix=2)
)
_RFC1918 = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


def build_windows_vpn(mode, port, secret, tun_name, vpn):
    """Build from an admitted Windows adapter snapshot; no proxy credentials."""
    if (mode not in (NORMAL, TEST) or type(port) is not int or not 1 <= port <= 65535
            or not isinstance(secret, str) or not secret):
        raise ValueError("无效模式或控制端参数")
    if (not all(isinstance(name, str) and name and name.strip() == name and name.isprintable()
                for name in (tun_name, vpn.name)) or tun_name.casefold() == vpn.name.casefold()):
        raise ValueError("项目 TUN 与已连接 VPN 必须为不同接口")
    source = ipaddress.IPv4Address(vpn.address)
    if not (any(source in net for net in _RFC1918) or source in ipaddress.IPv4Network("100.64.0.0/10")
            or (source.is_global and not source.is_multicast and not source.is_reserved)):
        raise ValueError("原 VPN 缺少有效 IPv4 单播源地址")
    addresses = [ipaddress.ip_interface(v) for v in vpn.tun_addresses]
    if (len(addresses) != 2 or [a.version for a in addresses] != [4, 6]
            or addresses[0].network.prefixlen != 30 or addresses[1].network.prefixlen != 126
            or not any(addresses[0].network.subnet_of(net) for net in _RFC1918)
            or not addresses[1].network.subnet_of(ipaddress.IPv6Network("fc00::/7"))
            or any(a.ip != a.network.network_address + 1 for a in addresses)
            or source in addresses[0].network):
        raise ValueError("项目 TUN 需要独立的私有 IPv4 /30 与 IPv6 ULA /126 地址")
    resolvers = tuple(dict.fromkeys(vpn.resolvers))
    dns_hosts = dns_host_routes(resolvers, vpn.tun_addresses)[4:]
    if (len(resolvers) != len(dns_hosts) or any("%" in r for r in resolvers)
            or set(resolvers).intersection((str(source), *vpn.outer_addresses))
            or DOH_IP in vpn.outer_addresses):
        raise ValueError("现有 DNS 或加密 DNS 上游与原 VPN 的接口、外层传输或项目 TUN 冲突")

    app = {"process_name": ["Claude.exe"]}
    rules = [
        {"protocol": "dns", "action": "hijack-dns"},
        {"port": 53, "action": "hijack-dns"},
        {"inbound": ["isolated"], "action": "sniff"},
        {"protocol": "dns", "action": "hijack-dns"},
        {**app, "clash_mode": TEST, "network": "tcp", "port": 443, "action": "reject"},
        {**app, "clash_mode": TEST, "action": "reject"},
        {"ip_version": 6, "action": "reject"},
        # sing/common/control deliberately skips interface binding for virtual
        # destinations. Never send these captured packets to the dialer.
        {"ip_cidr": ["0.0.0.0/8", "127.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4"], "action": "reject"},
        {**app, "clash_mode": NORMAL, "action": "route", "outbound": NODE},
        {**app, "action": "reject"},
        {"process_path_regex": [".+"], "invert": True, "action": "reject"},
    ]
    # Separate chain tags let the controller drain only Claude connections.
    # Both chains use the same fixed interface/source and the numeric DoH
    # upstream needs no independent bootstrap resolver.
    pinned = {"type": "direct", "bind_interface": vpn.name, "inet4_bind_address": str(source)}
    return {
        "log": {"level": "debug", "timestamp": False},
        "inbounds": [{"type": "tun", "tag": "isolated", "interface_name": tun_name,
                      "address": [str(a) for a in addresses], "auto_route": True,
                      "strict_route": True, "stack": "mixed",
                      "route_address": [*WINDOWS_VPN_ROUTES, *dns_hosts]}],
        "outbounds": [{"tag": NODE, **pinned}, {"tag": "vpn-default", **pinned}],
        "dns": {"servers": [{"tag": "vpn-dns", "type": "https", "server": DOH_IP, "detour": "vpn-default",
                             "tls": {"enabled": True, "server_name": "cloudflare-dns.com"}}],
                "rules": [{**app, "clash_mode": NORMAL, "action": "route", "server": "vpn-dns"},
                          {**app, "action": "reject"}],
                "strategy": "ipv4_only", "final": "vpn-dns", "disable_cache": True},
        "route": {"find_process": True, "default_domain_resolver": "vpn-dns", "rules": rules, "final": "vpn-default"},
        "experimental": {"clash_api": {"external_controller": f"127.0.0.1:{port}", "secret": secret,
                                       "default_mode": mode}},
    }


# Imported configs are data from another application. Copy only settings whose
# effects this importer understands. The selected node is checked by sing-box
# before use; a successful parse alone does not establish reachability.
IMPORT_TAG = "imported-node"
IMPORT_LIMIT = 2 * 1024 * 1024
_PROTOCOL_FIELDS = {
    "socks": {"version", "username", "password"},
    "http": {"username", "password", "tls"},
    "vless": {"uuid", "flow", "tls", "transport", "packet_encoding"},
    "trojan": {"password", "tls", "transport"},
    "shadowsocks": {"method", "password"},
}


def _fields(value, allowed):
    if not isinstance(value, dict) or value.keys() - allowed:
        raise ValueError("节点包含不支持的字段或选项")


def _plain(value, *, empty=False):
    if (not isinstance(value, str) or (not value and not empty) or len(value) > 8192
            or any(ord(c) < 32 or ord(c) == 127 for c in value)):
        raise ValueError("节点字段无效")
    return value


def _host(value, check_example=False):
    value = _plain(value).rstrip(".")
    if "%" in value:
        raise ValueError("不支持带接口标识的地址")
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        value = value.encode("idna").decode("ascii").lower()
        if (not value or len(value) > 253 or not all(
                re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                for label in value.split("."))):
            raise ValueError("节点主机名无效") from None
        if check_example and (value == "invalid" or value.endswith(".invalid")):
            raise ValueError("不能导入示例节点")
        return value
    docs = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
    if check_example and (address.is_multicast or address.is_unspecified or
                          any(address in ipaddress.ip_network(n) for n in docs)):
        raise ValueError("不能导入保留示例地址或非单播节点")
    return str(address)


def _tls(tls):
    _fields(tls, {"enabled", "server_name", "alpn", "insecure", "utls", "reality"})
    if type(tls.get("enabled")) is not bool or tls.get("insecure", False) is not False:
        raise ValueError("TLS 设置无效或证书校验已禁用")
    if "server_name" in tls:
        tls["server_name"] = _host(tls["server_name"])
    if "alpn" in tls and (not isinstance(tls["alpn"], list) or not all(
            _plain(x) in ("h2", "http/1.1", "h3") for x in tls["alpn"])):
        raise ValueError("不支持此 ALPN")
    if "utls" in tls:
        u = tls["utls"]
        _fields(u, {"enabled", "fingerprint"})
        if u.get("enabled") is not True or not re.fullmatch(r"[A-Za-z0-9_-]+", _plain(u.get("fingerprint"))):
            raise ValueError("uTLS 设置无效")
    if "reality" in tls:
        r = tls["reality"]
        _fields(r, {"enabled", "public_key", "short_id"})
        if (r.get("enabled") is not True or tls["enabled"] is not True
                or not re.fullmatch(r"[A-Za-z0-9_-]{43}", _plain(r.get("public_key")))
                or not re.fullmatch(r"(?:[0-9a-fA-F]{2}){0,8}", _plain(r.get("short_id", ""), empty=True))):
            raise ValueError("Reality 设置无效")


def _transport(value):
    kind = value.get("type") if isinstance(value, dict) else None
    if kind == "ws":
        _fields(value, {"type", "path", "headers"})
        if "path" in value and not _plain(value["path"]).startswith("/"):
            raise ValueError("WebSocket 请求路径无效")
        if "headers" in value:
            _fields(value["headers"], {"Host"})
            if "Host" in value["headers"]:
                value["headers"]["Host"] = _host(value["headers"]["Host"])
    elif kind == "grpc":
        _fields(value, {"type", "service_name"})
        if "service_name" in value:
            _plain(value["service_name"], empty=True)
    else:
        raise ValueError("不支持此传输类型")


def safe_candidate(node):
    try:
        if not isinstance(node, dict) or not isinstance(node.get("type"), str) or node["type"] not in SUPPORTED:
            raise ValueError()
        kind = node["type"]
        _fields(node, {"type", "tag", "server", "server_port"} | _PROTOCOL_FIELDS[kind])
        n = copy.deepcopy(node)
        n["tag"] = IMPORT_TAG
        n["server"] = _host(n.get("server"), check_example=True)
        if type(n.get("server_port")) is not int or not 1 <= n["server_port"] <= 65535:
            raise ValueError()
        for key in ("username", "password"):
            if key in n:
                _plain(n[key], empty=kind in ("socks", "http"))
                if n[key].upper() in ("YOUR_PASSWORD", "YOUR_USER", "CHANGE_ME", "REPLACE_ME"):
                    raise ValueError()
        if kind in ("trojan", "shadowsocks") and not n.get("password"):
            raise ValueError()
        if kind == "shadowsocks":
            _plain(n.get("method"))
        if kind == "socks" and str(n.get("version", "5")) != "5":
            raise ValueError()
        if kind == "socks":
            n["version"] = "5"
        if kind == "vless":
            n["uuid"] = str(uuid.UUID(_plain(n.get("uuid"))))
            if n.get("flow", "") not in ("", "xtls-rprx-vision") or n.get("packet_encoding", "") not in (
                    "", "packetaddr", "xudp"):
                raise ValueError()
        if "tls" in n:
            _tls(n["tls"])
        if "transport" in n:
            _transport(n["transport"])
        return n
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise ValueError("节点含占位值、无效参数或未支持的安全选项") from None


def _decode64(value):
    raw = value.encode("ascii")
    return base64.b64decode(raw + b"=" * (-len(raw) % 4), altchars=b"-_", validate=True).decode("utf-8")


def parse_node_link(text):
    try:
        text = _plain(text.strip())
        scheme = urlsplit(text).scheme.lower()
        kind = {"socks5": "socks", "socks5h": "socks", "http": "http", "https": "http",
                "ss": "shadowsocks", "vless": "vless", "trojan": "trojan"}[scheme]
        u = urlsplit(text)
        if kind == "shadowsocks" and "@" not in u.netloc:
            # Legacy whole-payload representation, including standard base64 '/'.
            payload = text.split("://", 1)[1].split("#", 1)[0]
            if "?" in payload:
                raise ValueError()
            creds, address = _decode64(unquote(payload)).rsplit("@", 1)
            u = urlsplit("ss://" + address)
        elif kind == "shadowsocks":
            creds = unquote(u.username or "")
            creds = _decode64(creds) if u.password is None else creds + ":" + unquote(u.password)
        if u.path not in ("", "/") or not u.hostname:
            raise ValueError()
        pairs = parse_qsl(u.query, keep_blank_values=True, strict_parsing=True, max_num_fields=24) if u.query else []
        q = dict(pairs)
        if len(q) != len(pairs):
            raise ValueError()
        n = {"type": kind, "server": u.hostname, "server_port": u.port}
        if n["server_port"] is None and scheme in ("http", "https", "socks5", "socks5h"):
            n["server_port"] = {"http":80, "https":443, "socks5":1080, "socks5h":1080}[scheme]
        if kind == "shadowsocks":
            n["method"], n["password"] = creds.split(":", 1)
        elif kind in ("socks", "http"):
            if u.username is not None:
                n["username"] = unquote(u.username)
            if u.password is not None:
                n["password"] = unquote(u.password)
            if scheme == "https":
                n["tls"] = {"enabled": True}
        else:
            if u.password is not None:
                raise ValueError()
            n["uuid" if kind == "vless" else "password"] = unquote(u.username or "")
            if kind == "vless":
                if q.pop("encryption", "none") != "none":
                    raise ValueError()
                if "flow" in q:
                    n["flow"] = q.pop("flow")
            security = q.pop("security", "tls" if kind == "trojan" else "none")
            if security in ("tls", "reality"):
                tls = n["tls"] = {"enabled": True}
                if "sni" in q:
                    tls["server_name"] = q.pop("sni")
                if "alpn" in q:
                    tls["alpn"] = q.pop("alpn").split(",")
                if "fp" in q:
                    tls["utls"] = {"enabled": True, "fingerprint": q.pop("fp")}
                if security == "reality":
                    tls["reality"] = {"enabled": True, "public_key": q.pop("pbk"), "short_id": q.pop("sid", "")}
            elif security != "none":
                raise ValueError()
            transport = q.pop("type", "tcp")
            if transport == "ws":
                n["transport"] = {"type": "ws", "path": q.pop("path", "/")}
                if "host" in q:
                    n["transport"]["headers"] = {"Host": q.pop("host")}
            elif transport == "grpc":
                n["transport"] = {"type": "grpc", "service_name": q.pop("serviceName", "")}
            elif transport != "tcp":
                raise ValueError()
        if q:
            raise ValueError()
        return safe_candidate(n)
    except (ValueError, KeyError, TypeError, AttributeError, UnicodeError):
        raise ValueError("分享链接无效或含不支持的选项；请使用单节点链接或原生节点 JSON") from None


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("JSON 含重复键")
    return obj


def import_node_file(path):
    path = Path(path)
    if str(path).startswith(("//", chr(92) * 2)):
        raise ValueError("仅支持本机文件")
    if path.suffix.lower() == ".ovpn":
        raise ValueError("OpenVPN 配置不能转换为受支持的代理节点，请提供独立代理配置")
    if path.suffix.lower() not in (".json", ".txt") or not path.is_file() or path.is_symlink():
        raise ValueError("请选择本地普通 JSON 节点文件或 TXT 单节点链接列表")
    with path.open("rb") as stream:
        raw = stream.read(IMPORT_LIMIT + 1)
    if len(raw) > IMPORT_LIMIT:
        raise ValueError("节点文件超过大小限制")
    try:
        text = raw.decode("utf-8-sig").strip()
        if path.suffix.lower() == ".json":
            obj = json.loads(text, object_pairs_hook=_unique)
            if isinstance(obj, dict):
                candidates = obj.get("outbounds", [obj.get("node", obj)])
            else:
                candidates = obj
            if not isinstance(candidates, list):
                raise ValueError()
            if isinstance(obj, dict) and isinstance(obj.get("active"), str):
                candidates = sorted(candidates, key=lambda n: not isinstance(n, dict) or n.get("tag") != obj["active"])
            result = []
            for node in candidates:
                if isinstance(node, dict) and isinstance(node.get("type"), str) and node["type"] in SUPPORTED:
                    try:
                        result.append(safe_candidate(node))
                    except ValueError:
                        continue  # Inactive placeholders and unsupported nodes are ineligible.
        else:
            result = [parse_node_link(link) for link in text.splitlines() if link.strip()]
        if not result:
            raise ValueError()
        return result
    except (ValueError, TypeError, RecursionError):
        raise ValueError("文件没有可安全导入的受支持节点，或包含不支持的参数") from None


def _current(path):
    try:
        st = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > IMPORT_LIMIT:
        raise ValueError("节点目标应为独立普通文件")
    return path.read_bytes()


def save_candidate(path, node, original_bytes_or_None):
    """Commit the chosen endpoint against exactly the file bytes previewed by the caller."""
    path = Path(path)
    if _current(path) != original_bytes_or_None:
        raise ValueError("节点文件自预览后已变化，请重新确认")
    if original_bytes_or_None is None:
        data = {"outbounds": []}
    else:
        try:
            data = json.loads(original_bytes_or_None.decode("utf-8-sig"), object_pairs_hook=_unique)
            if not isinstance(data, dict) or not isinstance(data.get("outbounds"), list):
                raise ValueError()
        except (ValueError, RecursionError):
            raise ValueError("现有节点文件无法安全合并，已保留原件") from None
    chosen = safe_candidate(node)
    nodes = data["outbounds"]
    tags = set()
    tag = None
    for item in nodes:
        if not isinstance(item, dict) or not isinstance(item.get("tag"), str) or not item["tag"] or item["tag"] in tags:
            raise ValueError("现有节点清单包含无效或重复标识，已保留原件")
        tags.add(item["tag"])
        if {**item, "tag": IMPORT_TAG} == chosen:
            tag = item["tag"]
    if tag is None:
        tag = IMPORT_TAG
        number = 1
        while tag in tags:
            number += 1
            tag = f"{IMPORT_TAG}-{number}"
        nodes.append({**chosen, "tag": tag})
    data["active"] = tag
    payload = (json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode("utf-8")
    if len(payload) > IMPORT_LIMIT:
        raise ValueError("合并后的节点配置超过大小限制")
    # Serialize participating saves, including their final check against external edits.
    # An OS directory mutex has no stale file in the normal path. Never remove another writer's lock.
    lock = path.with_name("." + path.name + ".import-lock")
    try:
        lock.mkdir(mode=0o700)
    except FileExistsError:
        raise ValueError("节点配置正在写入；若上次异常退出，请先确认无写入任务并移除导入锁目录") from None
    try:
        fd, name = tempfile.mkstemp(prefix=".care-node-", dir=path.parent)
        pending = Path(name)
        try:
            with os.fdopen(fd, "wb") as stream:
                if os.name == "nt":
                    # Restrict the empty file before inserting credentials. OWNER RIGHTS
                    # and SYSTEM keep access for this user and the service identity.
                    acl = Path(os.environ["SystemRoot"]) / "System32" / "icacls.exe"
                    result = subprocess.run([str(acl), str(pending), "/inheritance:r", "/grant:r",
                                             "*S-1-3-4:F", "*S-1-5-18:F"], capture_output=True, timeout=10)
                    if result.returncode:
                        raise ValueError("无法为本地节点文件设置私有访问权限")
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            if _current(path) != original_bytes_or_None:
                raise ValueError("节点文件在保存前发生变化，已保留现有版本")
            if original_bytes_or_None is not None:
                os.replace(pending, path)
            elif os.name == "nt":
                os.rename(pending, path)  # Win32 rename fails if destination already exists.
            else:
                os.link(pending, path)  # Publish without overwriting a newly created file.
            if path.read_bytes() != payload:
                raise ValueError("保存后节点文件读回不一致")
        finally:
            pending.unlink(missing_ok=True)
    finally:
        lock.rmdir()
