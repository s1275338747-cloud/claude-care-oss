"""Target allow-list policy for the application-scoped proxy prototype.

The policy is deliberately separate from the config builder: the builder knows
how to describe a document, the policy decides which destinations may ever be
reached. Three profiles exist and none of them may be widened automatically.

Rules produced here rely on an explicit ordering — resolve first, then address
rejection, then the allow-list route, then a terminal reject. That ordering is
asserted by :func:`validate_rules` because a single ``ip_is_private`` flag is
not sufficient to prove that internal destinations are blocked.
"""
import ipaddress
import re
from dataclasses import dataclass, field

import app_proxy_config as cfg

DENY_ALL = "deny_all"
PROBE_ONLY = "probe_only"
CLAUDE_CORE = "claude_core"
PROFILES = (DENY_ALL, PROBE_ONLY, CLAUDE_CORE)

# Initial candidates only. They are not a complete dependency list, and no
# code path adds to them on its own.
CLAUDE_DOMAINS = ("claude.ai", "api.anthropic.com")
HTTPS = 443

# Ranges that must never be reachable through the prototype proxy. The kernel
# reserved set is listed explicitly because ``is_private`` alone does not cover
# carrier-grade NAT, benchmarking space or the former class E block.
BLOCKED_NETWORKS = tuple(map(ipaddress.ip_network, (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24",
    "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
    "224.0.0.0/4", "240.0.0.0/4",
    "::/128", "::1/128", "64:ff9b:1::/48", "100::/64", "2001:db8::/32",
    "fc00::/7", "fe80::/10", "ff00::/8",
)))
BLOCKED_CIDRS = tuple(str(network) for network in BLOCKED_NETWORKS)


class PolicyError(ValueError):
    """The requested destination or policy is outside the allow-list design."""


@dataclass(frozen=True)
class Policy:
    name: str
    domains: tuple = ()
    ports: tuple = (HTTPS,)
    real_network: bool = False
    note: str = ""
    extra: dict = field(default_factory=dict, compare=False)

    @property
    def allows_network(self):
        return bool(self.domains)


def normalize_domain(value):
    """Normalize a host name and refuse anything a suffix check could confuse."""
    if not isinstance(value, str):
        raise PolicyError("目标域名必须是字符串")
    text = value.strip()
    if not text or text != value.strip(" ") or len(text) > 253:
        raise PolicyError("目标域名为空或过长")
    if any(character in text for character in ("*", "/", "\\", "@", ":", " ", "\t", "\r", "\n")):
        # No wildcard, no URL syntax, no scheme, no credentials, no port.
        raise PolicyError("目标域名含不允许的字符（通配符、路径、端口或凭据）")
    try:
        ascii_name = text.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise PolicyError("目标域名无法规范化为 ASCII") from None
    if not ascii_name or len(ascii_name) > 253:
        raise PolicyError("目标域名规范化结果无效")
    labels = ascii_name.split(".")
    if len(labels) < 2:
        raise PolicyError("目标域名至少需要两段")
    if any(not re.fullmatch(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels):
        raise PolicyError("目标域名含非法标签")
    if labels[-1].isdigit():
        raise PolicyError("不接受 IP 字面量，请使用域名或显式地址策略")
    return ascii_name


def profile(name, *, approved_targets=()):
    """Return an immutable policy. Only the caller may supply probe targets."""
    if name == DENY_ALL:
        return Policy(DENY_ALL, domains=(), ports=(), real_network=False,
                      note="默认拒绝：无真实网络许可，DNS 亦被拒绝")
    if name == PROBE_ONLY:
        targets = tuple(dict.fromkeys(normalize_domain(item) for item in approved_targets))
        if not targets:
            raise PolicyError("probe_only 必须由用户明确批准至少一个无凭证测试目标")
        return Policy(PROBE_ONLY, domains=targets, real_network=True,
                      note="仅允许已批准的无凭证 HTTPS 测试目标")
    if name == CLAUDE_CORE:
        targets = tuple(CLAUDE_DOMAINS) + tuple(
            dict.fromkeys(normalize_domain(item) for item in approved_targets))
        return Policy(CLAUDE_CORE, domains=tuple(dict.fromkeys(targets)), real_network=True,
                      note="Claude 初始候选域名；不是完整依赖清单，需按证据逐项确认")
    raise PolicyError(f"未知策略档案：{name}")


def domain_allowed(host, policy):
    """Exact or subdomain match; never a bare suffix match."""
    try:
        candidate = normalize_domain(host)
    except PolicyError:
        return False
    return any(candidate == domain or candidate.endswith("." + domain) for domain in policy.domains)


def canonical_address(value):
    """Unwrap IPv4-mapped IPv6 so both spellings share one decision."""
    if not isinstance(value, str):
        raise PolicyError("地址必须是字符串")
    text = value.split("%", 1)[0].strip()
    try:
        parsed = ipaddress.ip_address(text)
    except ValueError:
        raise PolicyError("地址格式无效") from None
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
        parsed = parsed.ipv4_mapped
    return parsed


def address_allowed(value):
    """True only for a global unicast address outside every reserved range."""
    try:
        parsed = canonical_address(value)
    except PolicyError:
        return False
    if (parsed.is_loopback or parsed.is_private or parsed.is_link_local or parsed.is_multicast
            or parsed.is_reserved or parsed.is_unspecified or getattr(parsed, "is_site_local", False)):
        return False
    return not any(parsed in network for network in BLOCKED_NETWORKS)


def target_allowed(target, policy):
    """Decide on a domain or literal address without any network access."""
    try:
        return domain_allowed(target, policy)
    except PolicyError:
        pass
    if not policy.domains:
        return False
    return address_allowed(target)


def resolve_targets(host, policy, *, resolver):
    """Resolve through the caller's resolver, then check every answer.

    The proxy resolves the name in-core with the pinned DNS server and the
    address-based reject rules run on that answer, so no second resolution can
    change the destination between the check and the connection.
    """
    if not domain_allowed(host, policy):
        raise PolicyError("目标不在当前策略白名单内")
    try:
        answers = tuple(resolver(host))
    except Exception as exc:  # resolver is an injected boundary; keep it opaque
        raise PolicyError("目标域名解析失败") from exc
    if not answers:
        raise PolicyError("目标域名未解析出任何地址")
    for answer in answers:
        if not address_allowed(answer):
            raise PolicyError(f"解析结果含不允许的地址：{canonical_address(answer)}")
    return tuple(str(canonical_address(answer)) for answer in answers)


def rules(policy, *, dns_tag=cfg.DNS, egress_tag=cfg.EGRESS):
    """Six-layer chain without sniffing or DNS hijacking.

    The HTTP proxy already knows the requested authority, so there is no need
    to inspect TLS handshakes or intercept DNS. Removing both also removes the
    "CONNECT target differs from SNI" rewrite surface: nothing is ever
    re-targeted after the request arrives.
    """
    if not policy.allows_network:
        # deny_all: a single unconditional reject, no resolver, no route.
        return [{"action": "reject"}]
    return [
        # 1 literal destinations (before anything can resolve them)
        {"ip_cidr": ["0.0.0.0/0", "::/0"], "action": "reject"},
        # 2 unauthorized domains (suffix match: a host and its subdomains)
        {"domain_suffix": list(policy.domains), "invert": True, "action": "reject"},
        # 3 unauthorized protocol and port
        {"network": "tcp", "invert": True, "action": "reject"},
        {"port": list(policy.ports), "invert": True, "action": "reject"},
        # 4 one resolution through the pinned DNS
        {"domain_suffix": list(policy.domains), "action": "resolve",
         "server": dns_tag, "strategy": "ipv4_only"},
        # 5 private and reserved answers
        {"ip_is_private": True, "action": "reject"},
        {"ip_cidr": list(BLOCKED_CIDRS), "action": "reject"},
        # 6 explicit allow, then default deny
        {"domain_suffix": list(policy.domains), "network": "tcp",
         "port": list(policy.ports), "action": "route", "outbound": egress_tag},
        {"action": "reject"},
    ]


FORBIDDEN_ACTIONS = ("sniff", "hijack-dns")


def _label(rule):
    action = rule.get("action")
    if action in FORBIDDEN_ACTIONS:
        raise PolicyError(f"精简策略不允许出现 {action}")
    if action == "resolve":
        return "resolve"
    if action == "route":
        return "route"
    if action != "reject":
        return "other"
    if rule.get("invert") and ("domain" in rule or "domain_suffix" in rule):
        return "reject_domain"
    if rule.get("invert") and "port" in rule:
        return "reject_port"
    if rule.get("invert") and rule.get("network"):
        return "reject_proto"
    if "ip_is_private" in rule:
        return "reject_private"
    if "ip_cidr" in rule:
        cidrs = rule["ip_cidr"]
        return "reject_literal" if set(cidrs) <= {"0.0.0.0/0", "::/0"} else "reject_cidr"
    if len(rule) == 1:
        return "reject_all"
    return "reject_other"


def validate_rules(ordered, *, dns_tag=cfg.DNS, egress_tag=cfg.EGRESS):
    """Assert the six-layer order and the absence of rewriting actions."""
    if not isinstance(ordered, list) or not ordered:
        raise PolicyError("规则列表为空")
    seen = {}
    for index, rule in enumerate(ordered):
        if not isinstance(rule, dict):
            raise PolicyError("规则项必须是对象")
        if "domain" in rule:
            # The allow-list deliberately matches a host and its subdomains,
            # which sing-box only expresses with ``domain_suffix``. A precise
            # ``domain`` here would silently drop subdomains and disagree with
            # ``domain_allowed()``, so it is refused outright.
            raise PolicyError("白名单域名匹配必须使用 domain_suffix，禁止精确 domain")
        label = _label(rule)
        if label == "other":
            raise PolicyError(f"未预期的规则动作：{rule.get('action')}")
        if label == "reject_other":
            raise PolicyError("出现无法归类的拒绝规则")
        if label == "resolve" and rule.get("server") != dns_tag:
            raise PolicyError("解析动作未使用已绑定的 DNS")
        if label == "route" and rule.get("outbound") != egress_tag:
            raise PolicyError("路由动作指向了未确认的出站")
        seen.setdefault(label, index)
    last = ordered[-1]
    if last.get("action") != "reject" or len(last) != 1:
        raise PolicyError("最后一条规则必须是默认拒绝")
    if "route" not in seen:
        if "resolve" in seen:
            raise PolicyError("无放行路由时不应出现解析动作")
        if len(ordered) != 1:
            raise PolicyError("deny_all 只允许一条默认拒绝")
        return True
    required = ("reject_literal", "reject_domain", "reject_port", "reject_proto",
                "resolve", "reject_private", "reject_cidr")
    missing = [name for name in required if name not in seen]
    if missing:
        raise PolicyError("缺少必需层：" + "、".join(missing))
    if not seen["reject_literal"] < seen["reject_domain"] < seen["reject_port"] < seen["resolve"]:
        raise PolicyError("字面量/域名/端口拒绝必须在解析之前")
    if not seen["reject_proto"] < seen["resolve"]:
        raise PolicyError("协议拒绝必须在解析之前")
    if not seen["resolve"] < seen["reject_private"] < seen["reject_cidr"] < seen["route"]:
        raise PolicyError("解析后的地址拒绝必须早于放行路由")
    if seen["route"] >= len(ordered) - 1:
        raise PolicyError("放行路由之后必须保留默认拒绝")
    return True


def build_document(identity, port, *, username=None, password=None, policy, auth=True):
    """Build a default-deny document for the given policy.

    ``auth=False`` selects the loopback_http_test mode: same whitelist, no
    proxy credentials. It is explicitly weaker and reported as such.
    """
    document = cfg.build(identity, port, username=username, password=password, auth=auth,
                         rules=rules(policy), block_final=True)
    cfg.validate(document, identity, allow_block=True, allow_no_auth=not auth)
    validate_rules(document["route"]["rules"])
    if document["route"]["final"] != cfg.BLOCK:
        raise PolicyError("策略文档的最终出站必须是阻断")
    return document


def build_upstream_document(upstream, port, *, username=None, password=None, policy, auth=True):
    """Default-deny document whose only egress is the user's own proxy.

    Same rule chain as the tunnel path; only the egress tag differs, so the
    allow-list cannot drift between the two modes.
    """
    document = cfg.build_upstream(upstream, port, username=username, password=password,
                                  auth=auth, rules=rules(policy, egress_tag=cfg.UPSTREAM),
                                  block_final=True)
    cfg.validate_upstream(document, upstream["server"], int(upstream["server_port"]),
                          allow_no_auth=not auth, allow_block=True)
    validate_rules(document["route"]["rules"], egress_tag=cfg.UPSTREAM)
    if document["route"]["final"] != cfg.BLOCK:
        raise PolicyError("上游代理文档的最终出站必须是阻断")
    return document


def describe(policy):
    return {"profile": policy.name, "domains": list(policy.domains), "ports": list(policy.ports),
            "real_network": policy.real_network, "default_action": "reject",
            "wildcard": False, "note": policy.note}
