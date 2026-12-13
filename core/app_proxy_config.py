"""Application-scoped proxy configuration for Claude Care V2.0 (prototype).

This module only builds and inspects a sing-box document. It never touches the
system proxy, the shared resolver, the default route, or a TUN device. Every
egress path is pinned to one already-confirmed VPN interface, so a mistyped
field cannot silently fall back to a physical NIC or to plain direct egress.
"""
import ipaddress
import json
import re

LOOPBACK = "127.0.0.1"
INBOUND = "claude-app"
EGRESS = "vpn-egress"
UPSTREAM = "upstream-proxy"
BLOCK = "block"
DNS = "vpn-dns"
DOH_ADDRESS = "1.1.1.1"
DOH_NAME = "cloudflare-dns.com"
# Keys that would turn this prototype into the old global capture stack.
FORBIDDEN_ROUTE_KEYS = ("auto_route", "strict_route", "route_address",
                        "route_exclude_address", "include_interface",
                        "exclude_interface", "include_uid", "exclude_uid")
PRIVATE_NETWORKS = tuple(ipaddress.ip_network(value) for value in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "::1/128", "fe80::/10", "fc00::/7"))


class ConfigurationError(ValueError):
    """The generated document is outside the application-scoped design."""


def loopback_port(port):
    if type(port) is not int or not 1024 <= port <= 65535:
        raise ConfigurationError("本地代理端口必须是 1024-65535 的整数")
    return port


def _identity(identity):
    name = getattr(identity, "name", None)
    address = getattr(identity, "address", None)
    index = getattr(identity, "index", None)
    if not isinstance(name, str) or not re.fullmatch(r"utun[0-9]{1,5}", name):
        raise ConfigurationError("未确认的 VPN 接口名称")
    if type(index) is not int or index <= 0:
        raise ConfigurationError("未确认的 VPN 接口索引")
    try:
        parsed = ipaddress.IPv4Address(address)
    except (TypeError, ValueError):
        raise ConfigurationError("未确认的 VPN 源地址") from None
    if parsed.is_unspecified or parsed.is_loopback or parsed.is_link_local or parsed.is_multicast:
        raise ConfigurationError("VPN 源地址不可用于出站绑定")
    return name, str(parsed)


def _credentials(username, password):
    for value in (username, password):
        if not isinstance(value, str) or not value or len(value) > 128:
            raise ConfigurationError("本地代理账号必须是 1-128 字符的字符串")
        if any(character in value for character in '"\\\r\n\t ') or not value.isprintable():
            raise ConfigurationError("本地代理账号含不可安全编码的字符")
    return username, password


def build(identity, port, *, username=None, password=None, reject_private=True,
          rules=None, block_final=False, auth=True):
    """Return an application-scoped sing-box document.

    The only egress outbound is a direct outbound bound to the confirmed VPN
    interface, so there is no direct fallback and no physical NIC egress. With
    ``block_final=True`` a policy layer supplies default-deny rules and the
    route final becomes a block outbound instead of the VPN egress.
    """
    name, address = _identity(identity)
    if auth:
        username, password = _credentials(username, password)
    # HTTP-only loopback inbound: no SOCKS, no mixed, no sniffing.
    inbound = {"type": "http", "tag": INBOUND, "listen": LOOPBACK,
               "listen_port": loopback_port(port)}
    if auth:
        inbound["users"] = [{"username": username, "password": password}]
    # No ``domain_strategy`` here: sing-box 1.12 deprecated it on outbounds.
    # IPv4-only resolution is expressed by the resolve action and dns.strategy.
    outbound = {"type": "direct", "tag": EGRESS, "bind_interface": name,
                "inet4_bind_address": address}
    if rules is None:
        rules = [{"action": "sniff"}, {"protocol": "dns", "action": "hijack-dns"}]
        if reject_private:
            # Claude never needs the local network through this proxy. Keeping
            # the rule explicit means a local service cannot be reached by
            # accident.
            rules.append({"ip_is_private": True, "action": "reject"})
    else:
        rules = [dict(rule) for rule in rules]
    outbounds = [outbound]
    final = EGRESS
    if block_final:
        outbounds.append({"type": "block", "tag": BLOCK})
        final = BLOCK
    return {
        "log": {"level": "warn", "timestamp": False},
        "inbounds": [inbound],
        "outbounds": outbounds,
        "dns": {"servers": [{"type": "https", "tag": DNS, "server": DOH_ADDRESS,
                             "detour": EGRESS,
                             "tls": {"enabled": True, "server_name": DOH_NAME}}],
                "final": DNS, "strategy": "ipv4_only", "disable_cache": True},
        "route": {"auto_detect_interface": False, "default_domain_resolver": DNS,
                  "rules": rules, "final": final},
    }


def _walk(value, path="config"):
    if isinstance(value, dict):
        for key, item in value.items():
            yield f"{path}.{key}", key, item
            yield from _walk(item, f"{path}.{key}")
    elif isinstance(value, list):
        for position, item in enumerate(value):
            yield from _walk(item, f"{path}[{position}]")


def validate(config, identity, *, allow_block=False, allow_no_auth=False):
    """Reject anything that would widen the scope beyond one application."""
    name, address = _identity(identity)
    if not isinstance(config, dict):
        raise ConfigurationError("配置必须是 JSON 对象")
    for path, key, value in _walk(config):
        if key in FORBIDDEN_ROUTE_KEYS:
            raise ConfigurationError(f"配置含全局路由或 TUN 字段：{path}")
        if key in ("listen", "listen_port") and "inbounds" in path and key == "listen" and value != LOOPBACK:
            raise ConfigurationError(f"入站未限制在回环地址：{path}")
        if key == "insecure" and value is True:
            raise ConfigurationError("禁止关闭 TLS 证书校验")
        if key == "ip_version" and value == 6:
            raise ConfigurationError("禁止全局 IPv6 拒绝规则")
    inbounds = config.get("inbounds")
    if not isinstance(inbounds, list) or len(inbounds) != 1:
        raise ConfigurationError("原型只允许一个本地入站")
    inbound = inbounds[0]
    if inbound.get("type") not in ("mixed", "socks", "http"):
        raise ConfigurationError("入站必须是本地代理协议")
    if inbound.get("listen") != LOOPBACK:
        raise ConfigurationError("入站必须只监听回环地址")
    loopback_port(inbound.get("listen_port"))
    if not inbound.get("users") and not allow_no_auth:
        raise ConfigurationError("本地入站必须要求认证")
    outbounds = config.get("outbounds")
    if not isinstance(outbounds, list) or not outbounds:
        raise ConfigurationError("缺少出站")
    if any(item.get("type") == "direct" and not item.get("bind_interface") for item in outbounds):
        raise ConfigurationError("存在未绑定接口的直连出站，可能经物理网卡出站")
    if any(item.get("bind_interface") not in (None, name) for item in outbounds):
        raise ConfigurationError("出站绑定到了未确认的接口")
    egress = [item for item in outbounds if item.get("tag") == EGRESS]
    blockers = [item for item in outbounds if item.get("tag") == BLOCK]
    if len(egress) != 1:
        raise ConfigurationError("原型只允许一个绑定原 VPN 的出站")
    if egress[0].get("inet4_bind_address") != address:
        raise ConfigurationError("出站源地址与已确认的 VPN 地址不符")
    route = config.get("route")
    if not isinstance(route, dict):
        raise ConfigurationError("缺少路由段")
    if allow_block:
        if [item.get("tag") for item in outbounds] != [EGRESS, BLOCK]:
            raise ConfigurationError("策略文档只允许 VPN 出站与阻断出站两个出口")
        if blockers[0].get("type") != "block" or route.get("final") != BLOCK:
            raise ConfigurationError("策略文档的最终出站必须是阻断")
    else:
        if len(outbounds) != 1 or route.get("final") != EGRESS:
            raise ConfigurationError("路由最终出站不是已确认的 VPN 出站")
    dns = config.get("dns")
    if not isinstance(dns, dict) or dns.get("final") != DNS:
        raise ConfigurationError("DNS 未指定自身出站")
    servers = dns.get("servers")
    if not isinstance(servers, list) or len(servers) != 1:
        raise ConfigurationError("DNS 只允许一个已绑定出站的服务器")
    if servers[0].get("detour") != EGRESS:
        raise ConfigurationError("DNS 服务器未绑定到已确认的 VPN 出站")
    if route.get("default_domain_resolver") not in (None, DNS):
        raise ConfigurationError("默认域名解析器不是已绑定的 DNS")
    return True


def summary(config):
    """Return a small, credential-free description for the approval report."""
    inbound = config["inbounds"][0]
    outbound = config["outbounds"][0]
    return {"inbound": {"type": inbound["type"], "listen": inbound["listen"],
                        "port": inbound["listen_port"], "requires_auth": bool(inbound.get("users"))},
            "outbound": {"tag": outbound["tag"], "interface": outbound.get("bind_interface"),
                         "address_family": "ipv4", "bind_address": "已确认的 VPN 源地址"},
            "dns": {"mode": "https", "detour": config["dns"]["servers"][0]["detour"]},
            "tun": False, "system_proxy": False, "auto_route": False,
            "direct_fallback": False, "ipv6_reject_rule": False,
            "access_control": "loopback_auth" if inbound.get("users") else "local_nonexclusive"}


def redact(text, secrets=()):
    """Replace credentials before anything reaches a log or a report."""
    result = str(text)
    for secret in secrets:
        if isinstance(secret, str) and secret:
            result = result.replace(secret, "<已隐藏>")
    return result


def dumps(config):
    return json.dumps(config, ensure_ascii=False, indent=2)


def build_upstream(upstream, port, *, username=None, password=None, reject_private=True,
                   rules=None, block_final=False, auth=True):
    """Return an application-scoped document whose only egress is the user's proxy.

    This is the ProxyAdapter / SystemProxyAdapter path: there is no tunnel, no
    interface binding and no direct outbound at all. DNS still resolves through
    that same proxy so an answer can never come from a different path.
    """
    if not isinstance(upstream, dict):
        raise ConfigurationError("上游代理描述必须是对象")
    kind = str(upstream.get("type") or "").lower()
    if kind not in ("http", "socks"):
        raise ConfigurationError("上游代理类型只支持 http 或 socks")
    server = upstream.get("server")
    if not isinstance(server, str) or not server or len(server) > 253:
        raise ConfigurationError("上游代理主机无效")
    if any(character in server for character in '"\\\r\n\t '):
        raise ConfigurationError("上游代理主机含不可安全编码的字符")
    server_port = upstream.get("server_port")
    if type(server_port) is not int or not 1 <= server_port <= 65535:
        raise ConfigurationError("上游代理端口必须是 1-65535 的整数")
    outbound = {"type": kind, "tag": UPSTREAM, "server": server, "server_port": server_port}
    proxy_user, proxy_pass = upstream.get("username"), upstream.get("password")
    if proxy_user is not None or proxy_pass is not None:
        proxy_user, proxy_pass = _credentials(proxy_user, proxy_pass)
        outbound["username"], outbound["password"] = proxy_user, proxy_pass

    inbound = {"type": "http", "tag": INBOUND, "listen": LOOPBACK,
               "listen_port": loopback_port(port)}
    if auth:
        username, password = _credentials(username, password)
        inbound["users"] = [{"username": username, "password": password}]
    if rules is None:
        rules = [{"ip_is_private": True, "action": "reject"}] if reject_private else []
    else:
        rules = [dict(rule) for rule in rules]
    outbounds = [outbound]
    final = UPSTREAM
    if block_final:
        outbounds.append({"type": "block", "tag": BLOCK})
        final = BLOCK
    return {
        "log": {"level": "warn", "timestamp": False},
        "inbounds": [inbound],
        "outbounds": outbounds,
        "dns": {"servers": [{"type": "https", "tag": DNS, "server": DOH_ADDRESS,
                             "detour": UPSTREAM,
                             "tls": {"enabled": True, "server_name": DOH_NAME}}],
                "final": DNS, "strategy": "ipv4_only", "disable_cache": True},
        "route": {"auto_detect_interface": False, "default_domain_resolver": DNS,
                  "rules": rules, "final": final},
    }


def validate_upstream(config, host, port, *, allow_no_auth=False, allow_block=False):
    """Reject an upstream document that could egress anywhere else."""
    if not isinstance(config, dict):
        raise ConfigurationError("配置必须是 JSON 对象")
    for path, key, value in _walk(config):
        if key in FORBIDDEN_ROUTE_KEYS:
            raise ConfigurationError(f"配置含全局路由或 TUN 字段：{path}")
        if key == "insecure" and value is True:
            raise ConfigurationError("禁止关闭 TLS 证书校验")
        if key == "direct":
            raise ConfigurationError("上游代理模式禁止出现直连出站")
    inbounds = config.get("inbounds")
    if not isinstance(inbounds, list) or len(inbounds) != 1:
        raise ConfigurationError("原型只允许一个本地入站")
    inbound = inbounds[0]
    if inbound.get("type") not in ("mixed", "socks", "http"):
        raise ConfigurationError("入站必须是本地代理协议")
    if inbound.get("listen") != LOOPBACK:
        raise ConfigurationError("入站必须只监听回环地址")
    loopback_port(inbound.get("listen_port"))
    if not inbound.get("users") and not allow_no_auth:
        raise ConfigurationError("本地入站必须要求认证")
    outbounds = config.get("outbounds")
    if not isinstance(outbounds, list) or not outbounds:
        raise ConfigurationError("缺少出站")
    proxies = [item for item in outbounds if item.get("tag") == UPSTREAM]
    if len(proxies) != 1:
        raise ConfigurationError("只允许一个上游代理出站")
    proxy = proxies[0]
    if proxy.get("type") not in ("http", "socks"):
        raise ConfigurationError("上游出站必须是 http 或 socks")
    if proxy.get("server") != host or proxy.get("server_port") != port:
        raise ConfigurationError("上游出站与已确认的地址端口不一致")
    if any(item.get("type") == "direct" for item in outbounds):
        raise ConfigurationError("上游代理模式不得包含直连出站")
    route = config.get("route")
    if not isinstance(route, dict):
        raise ConfigurationError("缺少路由段")
    if allow_block:
        if [item.get("tag") for item in outbounds] != [UPSTREAM, BLOCK]:
            raise ConfigurationError("策略文档只允许上游与阻断两个出口")
        if route.get("final") != BLOCK:
            raise ConfigurationError("策略文档的最终出站必须是阻断")
    elif route.get("final") != UPSTREAM:
        raise ConfigurationError("路由最终出站不是已确认的上游代理")
    dns = config.get("dns")
    if not isinstance(dns, dict) or dns.get("final") != DNS:
        raise ConfigurationError("DNS 未指定自身出站")
    servers = dns.get("servers")
    if not isinstance(servers, list) or len(servers) != 1:
        raise ConfigurationError("DNS 只允许一个已绑定出站的服务器")
    if servers[0].get("detour") != UPSTREAM:
        raise ConfigurationError("DNS 服务器未绑定到上游代理出站")
    if dns.get("strategy") != "ipv4_only":
        raise ConfigurationError("上游代理模式只支持 IPv4 解析")
    return True
