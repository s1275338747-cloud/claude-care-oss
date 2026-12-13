"""T03-A.1: allow-list policy, address checks and rule ordering counter-examples."""
import ipaddress
import sys
import unittest
from collections import namedtuple
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))

import app_proxy_config as cfg
import app_proxy_policy as pol

Identity = namedtuple("Identity", "name index address generation")
IDENTITY = Identity("utun7", 23, "10.8.0.6", 412)


def matches(host, domains):
    return any(host == item or host.endswith("." + item) for item in domains)


def evaluate(rules, host, *, resolver, port=443, network="tcp", is_dns=False, sni=None):
    """Model of the six-layer order, used only to expose ordering mistakes.

    ``sni`` is accepted and deliberately ignored: the simplified chain has no
    sniff action, so a TLS server name can never influence routing.
    """
    addresses, literal = [], None
    try:
        literal = str(ipaddress.ip_address(host))
    except ValueError:
        pass

    def matched(rule):
        """Return whether the rule's condition matches this request."""
        if "domain" in rule or "domain_suffix" in rule:
            key = "domain" if "domain" in rule else "domain_suffix"
            condition = matches(host, rule[key])
        elif "ip_cidr" in rule:
            condition = bool(addresses or literal)
        elif rule.get("ip_is_private"):
            condition = bool(addresses or literal)
        else:
            condition = True
        if "port" in rule:
            condition = condition and port in rule["port"]
        if "network" in rule:
            condition = condition and network == rule["network"]
        return (not condition) if rule.get("invert") else condition

    for rule in rules:
        action = rule.get("action")
        if action == "sniff":
            continue
        if rule.get("protocol") == "dns":
            if is_dns:
                return "dns-" + action
            continue
        if action == "resolve" and matched(rule):
            addresses = list(resolver(host))
            continue
        if ("ip_cidr" in rule or rule.get("ip_is_private")) and matched(rule):
            candidates = addresses or ([literal] if literal else [])
            for value in candidates:
                address = ipaddress.ip_address(value)
                if rule.get("ip_is_private") and (address.is_private or address.is_loopback):
                    return "reject"
                if "ip_cidr" in rule and any(
                        address in ipaddress.ip_network(item) for item in rule["ip_cidr"]):
                    return "reject"
            continue
        if action == "route" and matched(rule):
            return "route"
        if action == "reject" and matched(rule):
            return "reject"
    return "final"


class NormalizationTests(unittest.TestCase):

    def test_domains_are_lowercased_idna_encoded_and_stripped(self):
        self.assertEqual(pol.normalize_domain("Claude.AI."), "claude.ai")
        self.assertEqual(pol.normalize_domain("BÜCHER.example"), "xn--bcher-kva.example")

    def test_ambiguous_or_dangerous_forms_are_refused(self):
        for value in ("*", "*.claude.ai", "claude.ai/api", "user@claude.ai", "claude.ai:443",
                      "https://claude.ai", " localhost", "claude.ai\n", "1.1.1.1", "localhost",
                      "a" * 254, "", None, 443):
            with self.subTest(value=value):
                with self.assertRaises(pol.PolicyError):
                    pol.normalize_domain(value)

    def test_suffix_confusion_is_not_accepted(self):
        policy = pol.profile(pol.CLAUDE_CORE)
        self.assertTrue(pol.domain_allowed("claude.ai", policy))
        self.assertTrue(pol.domain_allowed("api.claude.ai", policy))
        self.assertFalse(pol.domain_allowed("evilclaude.ai", policy))
        self.assertFalse(pol.domain_allowed("claude.ai.evil.example", policy))
        self.assertFalse(pol.domain_allowed("notclaude.ai", policy))

    def test_trailing_dot_is_normalized_not_trusted(self):
        policy = pol.profile(pol.CLAUDE_CORE)
        self.assertTrue(pol.domain_allowed("claude.ai.", policy))


class AddressTests(unittest.TestCase):

    def test_mapped_and_private_addresses_are_rejected(self):
        for value in ("127.0.0.1", "::1", "10.1.2.3", "172.16.0.9", "192.168.1.1",
                      "169.254.169.254", "100.64.0.1", "198.18.0.1", "240.0.0.1",
                      "224.0.0.1", "0.0.0.0", "::ffff:127.0.0.1", "::ffff:10.0.0.1",
                      "fe80::1", "fc00::1", "2001:db8::1", "ff02::1"):
            with self.subTest(address=value):
                self.assertFalse(pol.address_allowed(value), value)

    def test_public_addresses_are_allowed(self):
        for value in ("1.1.1.1", "104.18.32.7", "2606:4700:4700::1111", "::ffff:1.1.1.1"):
            with self.subTest(address=value):
                self.assertTrue(pol.address_allowed(value), value)

    def test_invalid_address_text_is_refused(self):
        for value in ("not-an-ip", "", None, "1.1.1.1/24", "1.1.1.1 2.2.2.2"):
            with self.subTest(value=value):
                self.assertFalse(pol.address_allowed(value))

    def test_mapped_ipv6_is_treated_as_its_ipv4_form(self):
        self.assertEqual(str(pol.canonical_address("::ffff:192.168.0.1")), "192.168.0.1")
        self.assertEqual(str(pol.canonical_address("::ffff:1.1.1.1")), "1.1.1.1")


class ResolutionTests(unittest.TestCase):

    def setUp(self):
        self.policy = pol.profile(pol.CLAUDE_CORE)

    def test_unlisted_host_is_refused_before_any_lookup(self):
        calls = []
        with self.assertRaises(pol.PolicyError):
            pol.resolve_targets("example.org", self.policy, resolver=lambda host: calls.append(host) or ["1.1.1.1"])
        self.assertEqual(calls, [])

    def test_private_answer_is_refused(self):
        for answer in (["127.0.0.1"], ["169.254.169.254"], ["::ffff:10.0.0.5"], ["1.1.1.1", "192.168.0.2"]):
            with self.subTest(answer=answer), self.assertRaises(pol.PolicyError):
                pol.resolve_targets("claude.ai", self.policy, resolver=lambda host, a=answer: a)

    def test_empty_or_failing_resolution_is_refused(self):
        with self.assertRaises(pol.PolicyError):
            pol.resolve_targets("claude.ai", self.policy, resolver=lambda host: [])
        with self.assertRaises(pol.PolicyError):
            pol.resolve_targets("claude.ai", self.policy,
                                resolver=lambda host: (_ for _ in ()).throw(OSError("dns down")))

    def test_public_answers_are_pinned(self):
        pinned = pol.resolve_targets("api.claude.ai", self.policy,
                                     resolver=lambda host: ["104.18.32.7", "::ffff:104.18.33.7"])
        self.assertEqual(pinned, ("104.18.32.7", "104.18.33.7"))

    def test_ip_literal_targets_are_not_part_of_the_allow_list(self):
        self.assertFalse(pol.target_allowed("1.1.1.1", self.policy))
        self.assertFalse(pol.target_allowed("10.0.0.1", self.policy))


class RuleOrderTests(unittest.TestCase):

    def setUp(self):
        self.policy = pol.profile(pol.CLAUDE_CORE)
        self.rules = pol.rules(self.policy)

    def test_six_layer_order_is_exact(self):
        labels = [pol._label(rule) for rule in self.rules]
        self.assertEqual(labels, [
            "reject_literal", "reject_domain", "reject_proto", "reject_port",
            "resolve", "reject_private", "reject_cidr", "route", "reject_all"])
        self.assertNotIn("sniff", [rule.get("action") for rule in self.rules])
        self.assertNotIn("hijack-dns", [rule.get("action") for rule in self.rules])

    def test_allowed_target_routes_but_rebinding_answer_is_rejected(self):
        resolver = lambda host: ["104.18.32.7"]
        self.assertEqual(evaluate(self.rules, "claude.ai", resolver=resolver), "route")
        rebinding = lambda host: ["127.0.0.1"]
        self.assertEqual(evaluate(self.rules, "claude.ai", resolver=rebinding), "reject")
        self.assertEqual(evaluate(self.rules, "169.254.169.254", resolver=resolver), "reject")

    def test_unlisted_domain_falls_through_to_default_deny(self):
        self.assertEqual(evaluate(self.rules, "example.org", resolver=lambda host: ["104.18.32.7"]), "reject")

    def test_swapping_resolve_after_reject_defeats_the_rule(self):
        """反例：把解析放到地址拒绝之后，域名答案就不再参与判断。"""
        broken = [rule for rule in self.rules]
        resolve = next(i for i, rule in enumerate(broken) if rule.get("action") == "resolve")
        moved = broken.pop(resolve)
        broken.insert(len(broken) - 1, moved)
        with self.assertRaises(pol.PolicyError):
            pol.validate_rules(broken)

    def test_missing_default_deny_is_refused(self):
        with self.assertRaises(pol.PolicyError):
            pol.validate_rules(self.rules[:-1])

    def test_route_to_unknown_outbound_is_refused(self):
        broken = [dict(rule) for rule in self.rules]
        next(rule for rule in broken if rule.get("action") == "route")["outbound"] = "direct"
        with self.assertRaises(pol.PolicyError):
            pol.validate_rules(broken)

    def test_rules_match_subdomains_via_domain_suffix(self):
        """白名单必须用 domain_suffix 后缀匹配，子域名才能放行并解析。"""
        domain_keys = [key for rule in self.rules if rule.get("action") in ("resolve", "route")
                       for key in rule if key in ("domain", "domain_suffix")]
        self.assertTrue(domain_keys)
        self.assertTrue(all(key == "domain_suffix" for key in domain_keys))
        resolver = lambda host: ["104.18.32.7"]
        self.assertEqual(evaluate(self.rules, "api.claude.ai", resolver=resolver), "route")
        self.assertEqual(evaluate(self.rules, "sub.api.claude.ai", resolver=resolver), "route")

    def test_precise_domain_field_is_refused(self):
        """精确 domain 字段会静默丢失子域名，与 domain_allowed 语义冲突，必须拒绝。"""
        broken = []
        for rule in self.rules:
            rule = dict(rule)
            if "domain_suffix" in rule:
                rule["domain"] = rule.pop("domain_suffix")
            broken.append(rule)
        with self.assertRaises(pol.PolicyError):
            pol.validate_rules(broken)

    def test_suffix_confusion_is_not_routable(self):
        """禁止前缀模糊后缀：evilclaude.ai / notclaude.ai 不得因后缀误放行。"""
        resolver = lambda host: ["104.18.32.7"]
        for host in ("evilclaude.ai", "notclaude.ai", "claude.ai.evil.example"):
            with self.subTest(host=host):
                self.assertEqual(evaluate(self.rules, host, resolver=resolver), "reject")


class ProfileTests(unittest.TestCase):

    def test_deny_all_has_no_target_and_rejects_dns(self):
        policy = pol.profile(pol.DENY_ALL)
        self.assertEqual(policy.domains, ())
        self.assertFalse(policy.real_network)
        self.assertEqual(pol.rules(policy), [{"action": "reject"}])

    def test_probe_only_requires_explicit_targets(self):
        with self.assertRaises(pol.PolicyError):
            pol.profile(pol.PROBE_ONLY)
        policy = pol.profile(pol.PROBE_ONLY, approved_targets=("probe.example.org",))
        self.assertEqual(policy.domains, ("probe.example.org",))
        self.assertTrue(policy.real_network)

    def test_claude_core_lists_candidates_without_claiming_completeness(self):
        policy = pol.profile(pol.CLAUDE_CORE)
        self.assertEqual(policy.domains, ("claude.ai", "api.anthropic.com"))
        self.assertIn("不是完整依赖清单", policy.note)
        again = pol.profile(pol.CLAUDE_CORE, approved_targets=("claude.ai",))
        self.assertEqual(again.domains, ("claude.ai", "api.anthropic.com"))

    def test_unknown_profile_is_refused(self):
        with self.assertRaises(pol.PolicyError):
            pol.profile("allow_everything")

    def test_documents_are_default_deny_with_a_block_final(self):
        for name in pol.PROFILES:
            with self.subTest(profile=name):
                policy = (pol.profile(name, approved_targets=("probe.example.org",))
                          if name == pol.PROBE_ONLY else pol.profile(name))
                document = pol.build_document(IDENTITY, 51234, username="u", password="p", policy=policy)
                self.assertEqual([item["tag"] for item in document["outbounds"]],
                                 [cfg.EGRESS, cfg.BLOCK])
                self.assertEqual(document["route"]["final"], cfg.BLOCK)
                self.assertEqual(document["dns"]["servers"][0]["detour"], cfg.EGRESS)
                self.assertNotIn("tun", str(document["inbounds"]))
                self.assertNotIn("auto_route", str(document))


if __name__ == "__main__":
    unittest.main()


class CounterExampleTests(unittest.TestCase):
    """17.2 必须验证的反例，用顺序模型执行。"""

    def setUp(self):
        self.policy = pol.profile(pol.PROBE_ONLY, approved_targets=("example.com",))
        self.rules = pol.rules(self.policy)

    def run_model(self, host, *, answers=("93.184.216.34",), port=443, network="tcp"):
        calls = []
        def resolver(name):
            calls.append(name)
            return list(answers)
        outcome = evaluate(self.rules, host, resolver=resolver, port=port, network=network)
        return outcome, calls

    def test_literal_ipv4_is_rejected(self):
        self.assertEqual(self.run_model("93.184.216.34")[0], "reject")

    def test_literal_ipv6_is_rejected(self):
        self.assertEqual(self.run_model("2606:4700:4700::1111")[0], "reject")

    def test_unauthorized_domain_is_rejected_without_a_lookup(self):
        outcome, calls = self.run_model("evil.example")
        self.assertEqual(outcome, "reject")
        self.assertEqual(calls, [])

    def test_unauthorized_port_is_rejected(self):
        self.assertEqual(self.run_model("example.com", port=8443)[0], "reject")

    def test_non_tcp_is_rejected(self):
        self.assertEqual(self.run_model("example.com", network="udp")[0], "reject")

    def test_private_answer_is_rejected(self):
        self.assertEqual(self.run_model("example.com", answers=("10.0.0.5",))[0], "reject")

    def test_fake_ip_answer_is_rejected(self):
        self.assertEqual(self.run_model("example.com", answers=("198.18.0.5",))[0], "reject")

    def test_ipv4_mapped_answer_is_rejected(self):
        self.assertEqual(self.run_model("example.com", answers=("::ffff:10.0.0.5",))[0], "reject")

    def test_mixed_answers_cannot_reach_a_forbidden_address(self):
        outcome, _ = self.run_model("example.com", answers=("93.184.216.34", "127.0.0.1"))
        self.assertEqual(outcome, "reject")

    def test_link_local_and_loopback_answers_are_rejected(self):
        for answer in ("169.254.169.254", "127.0.0.1", "::1", "100.64.0.1"):
            with self.subTest(answer=answer):
                self.assertEqual(self.run_model("example.com", answers=(answer,))[0], "reject")

    def test_connect_target_and_sni_mismatch_cannot_redirect(self):
        """无 sniff：路由只由 CONNECT/绝对 URI 的目标决定，SNI 不参与。"""
        self.assertNotIn("sniff", [rule.get("action") for rule in self.rules])
        allowed = evaluate(self.rules, "example.com", resolver=lambda h: ["93.184.216.34"],
                           sni="evil.example")
        self.assertEqual(allowed, "route")
        blocked = evaluate(self.rules, "evil.example", resolver=lambda h: ["93.184.216.34"],
                           sni="example.com")
        self.assertEqual(blocked, "reject")

    def test_no_sniff_or_dns_hijack_remains(self):
        actions = [rule.get("action") for rule in self.rules]
        for forbidden in ("sniff", "hijack-dns"):
            self.assertNotIn(forbidden, actions)
        for rule in self.rules:
            self.assertNotIn("protocol", rule)

    def test_hijack_or_sniff_is_refused_if_reintroduced(self):
        for injected in ({"action": "sniff"}, {"protocol": "dns", "action": "hijack-dns"}):
            with self.subTest(injected=injected), self.assertRaises(pol.PolicyError):
                pol.validate_rules([injected, *self.rules])

    def test_allowed_name_on_allowed_port_is_routed(self):
        self.assertEqual(self.run_model("example.com")[0], "route")
        self.assertEqual(self.run_model("sub.example.com")[0], "route")


class SuffixSemanticsMatrixTests(unittest.TestCase):
    """GPT-002 B：域名匹配必须按 sing-box ``domain_suffix`` 语义，逐类可证。"""

    def setUp(self):
        self.policy = pol.profile(pol.CLAUDE_CORE)

    def test_main_domain_and_every_subdomain_level(self):
        for host in ("claude.ai", "api.claude.ai", "a.b.claude.ai", "a.b.c.d.claude.ai"):
            with self.subTest(host=host):
                self.assertTrue(pol.domain_allowed(host, self.policy))

    def test_domain_case_and_trailing_dot(self):
        for host in ("CLAUDE.AI", "API.Anthropic.COM", "api.claude.ai.", "CLAUDE.AI."):
            with self.subTest(host=host):
                self.assertTrue(pol.domain_allowed(host, self.policy))

    def test_lookalikes_and_non_allowed_domains(self):
        for host in ("evilclaude.ai", "claude.ai.evil.example", "notclaude.ai",
                     "claude.ai.co", "evil-claude.ai", "anthropic.com.evil.example",
                     "example.com", "1.1.1.1.nip.io"):
            with self.subTest(host=host):
                self.assertFalse(pol.domain_allowed(host, self.policy))

    def test_literal_and_restricted_targets_never_route(self):
        for target in ("1.1.1.1", "2606:4700:4700::1111", "127.0.0.1", "::1",
                       "10.0.0.1", "192.168.1.1", "169.254.169.254", "[::1]"):
            with self.subTest(target=target):
                self.assertFalse(pol.target_allowed(target, self.policy))

    def test_whitelist_rules_use_suffix_not_precise_domain(self):
        rules = pol.rules(self.policy)
        for rule in rules:
            self.assertNotIn("domain", rule, "禁止精确 domain 规则")
        suffixes = [rule["domain_suffix"] for rule in rules if "domain_suffix" in rule]
        self.assertGreaterEqual(len(suffixes), 3)
        for entry in suffixes:
            self.assertEqual(entry, list(self.policy.domains))


class DnsEgressMatrixTests(unittest.TestCase):
    """GPT-002 C：DNS 与出口绑定必须在文档层可验证，且有隐式直连证明。"""

    def document(self):
        policy = pol.profile(pol.CLAUDE_CORE)
        return pol.build_document(IDENTITY, 45123, policy=policy,
                                  username="fixture-user", password="fixture-pass")

    def test_dns_is_pinned_to_the_confirmed_egress(self):
        config = self.document()
        dns = config["dns"]
        self.assertEqual(dns["final"], cfg.DNS)
        self.assertEqual(dns["strategy"], "ipv4_only")
        self.assertTrue(dns["disable_cache"])
        self.assertEqual(dns["servers"][0]["detour"], cfg.EGRESS)

    def test_no_implicit_direct_egress_exists(self):
        config = self.document()
        direct = [item for item in config["outbounds"] if item.get("type") == "direct"]
        self.assertEqual(len(direct), 1)
        self.assertTrue(direct[0].get("bind_interface"))
        self.assertEqual(config["route"]["final"], cfg.BLOCK)
        self.assertFalse(config["route"]["auto_detect_interface"])

    def test_mixed_ipv4_ipv6_answers_cannot_smuggle_a_blocked_family(self):
        policy = pol.profile(pol.CLAUDE_CORE)
        with self.assertRaises(pol.PolicyError):
            pol.resolve_targets("api.claude.ai", policy,
                                resolver=lambda host: ["2606:4700::1", "10.0.0.5"])

    def test_resolution_timeout_is_reported_as_a_failure_not_an_allow(self):
        policy = pol.profile(pol.CLAUDE_CORE)

        def failing(host):
            raise TimeoutError("dns timeout")

        with self.assertRaises(pol.PolicyError):
            pol.resolve_targets("api.claude.ai", policy, resolver=failing)
