"""T03-A: the prototype document must stay application-scoped and offline-safe."""
import json
import sys
import unittest
from collections import namedtuple
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))

import app_proxy_config as cfg
import config_builder as builder

Identity = namedtuple("Identity", "name index address generation")


class AppProxyConfigTests(unittest.TestCase):

    def setUp(self):
        self.identity = Identity("utun7", 23, "10.8.0.6", 412)
        self.config = cfg.build(self.identity, 51234, username="fixture-user",
                                password="fixture-pass")

    def test_inbound_is_loopback_only_with_authentication(self):
        (inbound,) = self.config["inbounds"]
        self.assertEqual(inbound["type"], "http")
        self.assertEqual(inbound["listen"], "127.0.0.1")
        self.assertEqual(inbound["listen_port"], 51234)
        self.assertEqual(inbound["users"], [{"username": "fixture-user", "password": "fixture-pass"}])

    def test_no_tun_and_no_global_routing_keys(self):
        self.assertNotIn("tun", json.dumps(self.config["inbounds"]))
        for key in cfg.FORBIDDEN_ROUTE_KEYS:
            self.assertNotIn(key, json.dumps(self.config), key)
        self.assertFalse(self.config["route"]["auto_detect_interface"])

    def test_single_outbound_pinned_to_the_confirmed_interface(self):
        (outbound,) = self.config["outbounds"]
        self.assertEqual(outbound["type"], "direct")
        self.assertEqual(outbound["bind_interface"], "utun7")
        self.assertEqual(outbound["inet4_bind_address"], "10.8.0.6")
        self.assertEqual(self.config["route"]["final"], cfg.EGRESS)
        types = [item["type"] for item in self.config["outbounds"]]
        self.assertNotIn("block", types)

    def test_dns_uses_its_own_confirmed_egress(self):
        (server,) = self.config["dns"]["servers"]
        self.assertEqual(server["type"], "https")
        self.assertEqual(server["detour"], cfg.EGRESS)
        self.assertTrue(server["tls"]["enabled"])
        self.assertNotIn("insecure", json.dumps(self.config))
        self.assertEqual(self.config["dns"]["final"], cfg.DNS)
        self.assertEqual(self.config["route"]["default_domain_resolver"], cfg.DNS)

    def test_no_ipv6_reject_rule_and_no_physical_egress(self):
        self.assertNotIn('"ip_version": 6', json.dumps(self.config))
        # 1.12 已弃用出站 domain_strategy，IPv4-only 由 resolve 动作与 dns.strategy 表达
        self.assertNotIn("domain_strategy", json.dumps(self.config["outbounds"]))
        self.assertEqual(self.config["dns"]["strategy"], "ipv4_only")
        self.assertIn({"ip_is_private": True, "action": "reject"}, self.config["route"]["rules"])

    def test_document_uses_only_fields_the_project_core_already_accepts(self):
        example = builder.read_nodes(Path(__file__).resolve().parents[1] / "nodes.example.json")
        reference = builder.build(example, builder.NORMAL, "Darwin", 53100, "fixture-secret")
        for section in ("log", "inbounds", "outbounds", "dns", "route"):
            self.assertIn(section, reference)
            self.assertIn(section, self.config)
        inbound_keys = set(reference["inbounds"][0]) | {"users", "listen", "listen_port", "type", "tag"}
        self.assertLessEqual(set(self.config["inbounds"][0]), inbound_keys)
        outbound_keys = {"type", "tag", "bind_interface", "inet4_bind_address"}
        self.assertLessEqual(set(self.config["outbounds"][0]), outbound_keys)
        self.assertLessEqual(set(self.config["dns"]), set(reference["dns"]) | {"strategy"})
        self.assertLessEqual(set(self.config["route"]), set(reference["route"]))

    def test_validate_rejects_each_widening_change(self):
        def broken(mutate):
            document = json.loads(json.dumps(self.config))
            mutate(document)
            return document

        cases = {
            "tun 入站": lambda d: d["inbounds"][0].update(type="tun"),
            "监听全网": lambda d: d["inbounds"][0].update(listen="0.0.0.0"),
            "无认证": lambda d: d["inbounds"][0].update(users=[]),
            "直连回退": lambda d: d["outbounds"].append({"type": "direct", "tag": "fallback"}),
            "绑定未知接口": lambda d: d["outbounds"][0].update(bind_interface="en0"),
            "源地址替换": lambda d: d["outbounds"][0].update(inet4_bind_address="10.8.0.9"),
            "路由最终直连": lambda d: d["route"].update(final="direct"),
            "DNS 未绑定": lambda d: d["dns"]["servers"][0].pop("detour"),
            "关闭证书校验": lambda d: d["dns"]["servers"][0]["tls"].update(insecure=True),
            "全局 IPv6 拒绝": lambda d: d["route"]["rules"].append({"ip_version": 6, "action": "reject"}),
            "TUN 自动路由": lambda d: d["route"].update(auto_route=True),
            "超出回环端口": lambda d: d["inbounds"][0].update(listen_port=80),
        }
        for name, mutate in cases.items():
            with self.subTest(case=name), self.assertRaises(cfg.ConfigurationError):
                cfg.validate(broken(mutate), self.identity)

    def test_identity_and_credentials_must_be_confirmed(self):
        for bad in (Identity("en0", 4, "10.8.0.6", 1), Identity("utun7", 0, "10.8.0.6", 1),
                    Identity("utun7", 23, "127.0.0.1", 1), Identity("utun7", 23, "169.254.1.1", 1)):
            with self.subTest(identity=bad), self.assertRaises(cfg.ConfigurationError):
                cfg.build(bad, 51234, username="u", password="p")
        for missing in ("", None, "with space", 'with"quote'):
            with self.subTest(credential=missing), self.assertRaises(cfg.ConfigurationError):
                cfg.build(self.identity, 51234, username="u", password=missing)

    def test_summary_is_credential_free(self):
        body = json.dumps(cfg.summary(self.config), ensure_ascii=False)
        for secret in ("fixture-user", "fixture-pass", "10.8.0.6"):
            self.assertNotIn(secret, body)
        summary = cfg.summary(self.config)
        self.assertFalse(summary["tun"])
        self.assertFalse(summary["system_proxy"])
        self.assertFalse(summary["direct_fallback"])
        self.assertFalse(summary["ipv6_reject_rule"])

    def test_redact_removes_credentials(self):
        text = "连接 http://fixed-user:fixed-pass@127.0.0.1:51234/proxy 已建立"
        cleaned = cfg.redact(text, ("fixed-user", "fixed-pass"))
        self.assertNotIn("fixed-user", cleaned)
        self.assertNotIn("fixed-pass", cleaned)
        self.assertIn("127.0.0.1:51234", cleaned)


if __name__ == "__main__":
    unittest.main()


class NoAuthModeTests(unittest.TestCase):
    """loopback_http_test：白名单不变，但必须显式标记为非排他。"""

    def setUp(self):
        self.identity = Identity("utun7", 23, "10.8.0.6", 412)

    def test_no_auth_document_requires_explicit_permission(self):
        document = cfg.build(self.identity, 51234, auth=False)
        self.assertNotIn("users", document["inbounds"][0])
        with self.assertRaises(cfg.ConfigurationError):
            cfg.validate(document, self.identity)
        self.assertTrue(cfg.validate(document, self.identity, allow_no_auth=True))

    def test_access_control_label_is_honest(self):
        with_auth = cfg.build(self.identity, 51234, username="u", password="p")
        without = cfg.build(self.identity, 51234, auth=False)
        self.assertEqual(cfg.summary(with_auth)["access_control"], "loopback_auth")
        self.assertEqual(cfg.summary(without)["access_control"], "local_nonexclusive")

    def test_no_auth_still_keeps_the_whitelist_and_loopback(self):
        import app_proxy_policy as pol
        policy = pol.profile(pol.PROBE_ONLY, approved_targets=("example.com",))
        document = pol.build_document(self.identity, 51234, policy=policy, auth=False)
        self.assertEqual(document["inbounds"][0]["listen"], "127.0.0.1")
        self.assertEqual(document["route"]["final"], cfg.BLOCK)
        labels = [pol._label(rule) for rule in document["route"]["rules"]]
        self.assertIn("reject_domain", labels)
        self.assertIn("route", labels)
