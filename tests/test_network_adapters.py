"""GPT-BATCH-002: generic adapters, detection and engine gating."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))

import app_proxy_config as cfg
import net_platform as net
import network_adapters as adapters
import vpn_engine as engine


class FakePlatform(net.Platform):
    name = "fake"
    status = "SIMULATED"

    def __init__(self, *, interfaces=(), routes=None, proxy=None, route_sequence=None):
        super().__init__(run=lambda *a, **k: None)
        self._interfaces = list(interfaces)
        self._routes = routes or {}
        self._proxy = proxy or net.SystemProxy(source="fake")
        self._sequence = list(route_sequence or [])

    def interfaces(self):
        return list(self._interfaces)

    def route_interface(self, target):
        if self._sequence:
            return self._sequence.pop(0)
        return self._routes.get(target)

    def system_proxy(self):
        return self._proxy


def tunnel_interface(name="utun4", index=23, address="10.8.0.6"):
    return net.Interface(name=name, index=index, addresses=(address,),
                         point_to_point=True, up=True, kind="tunnel")


def tunnel_platform(**kwargs):
    return FakePlatform(interfaces=[tunnel_interface()],
                        routes={"1.1.1.1": "utun4", "9.9.9.9": "utun4"}, **kwargs)


class TunnelAdapterTests(unittest.TestCase):

    def adapter(self, **kw):
        return adapters.TunnelAdapter(tunnel_platform(), **kw)

    def test_detect_follows_the_route_not_a_name_prefix(self):
        adapter = adapters.TunnelAdapter(
            FakePlatform(interfaces=[tunnel_interface("gpd0", 31, "10.9.0.2")],
                         routes={"1.1.1.1": "gpd0", "9.9.9.9": "gpd0"}))
        detection = adapter.detect()
        self.assertTrue(detection.found, detection.summary)
        self.assertEqual(detection.evidence["identity"]["name"], "gpd0")

    def test_missing_vpn_is_reported_as_not_found(self):
        adapter = adapters.TunnelAdapter(FakePlatform(routes={}))
        detection = adapter.detect()
        self.assertFalse(detection.found)
        self.assertIn("未连接", detection.summary)

    def test_two_different_tunnels_are_ambiguous_not_guessed(self):
        platform = FakePlatform(interfaces=[tunnel_interface("utun4"), tunnel_interface("utun7", 24, "10.9.0.2")],
                                routes={"1.1.1.1": "utun4", "9.9.9.9": "utun7"})
        detection = adapters.TunnelAdapter(platform).detect()
        self.assertFalse(detection.found)
        self.assertEqual(sorted(detection.evidence["candidates"]), ["utun4", "utun7"])

    def test_validate_rejects_a_moved_route(self):
        adapter = self.adapter()
        self.assertTrue(adapter.detect().found)
        adapter.platform._routes = {"1.1.1.1": "en0", "9.9.9.9": "en0"}
        validation = adapter.validate()
        self.assertFalse(validation.ok)
        self.assertTrue(any("路由切到" in reason for reason in validation.reasons))

    def test_validate_rejects_index_and_address_changes(self):
        adapter = self.adapter()
        adapter.detect()
        adapter.platform._interfaces = [tunnel_interface(index=99)]
        self.assertFalse(adapter.validate().ok)
        adapter.platform._interfaces = [tunnel_interface(address="10.9.9.9")]
        self.assertFalse(adapter.validate().ok)

    def test_monitor_distinguishes_each_failure(self):
        adapter = self.adapter()
        adapter.detect()
        self.assertTrue(adapter.monitor().healthy)
        adapter.platform._routes = {}
        self.assertEqual(adapter.monitor().reason, "vpn_disconnected")
        adapter.platform._routes = {"1.1.1.1": "en0", "9.9.9.9": "en0"}
        self.assertEqual(adapter.monitor().reason, "vpn_route_moved")
        adapter.platform._routes = {"1.1.1.1": "utun4", "9.9.9.9": "utun4"}
        adapter.platform._interfaces = [tunnel_interface(index=77)]
        self.assertEqual(adapter.monitor().reason, "vpn_interface_index_changed")
        adapter.platform._interfaces = [tunnel_interface(address="10.7.7.7")]
        self.assertEqual(adapter.monitor().reason, "vpn_address_changed")
        adapter.platform._interfaces = []
        self.assertEqual(adapter.monitor().reason, "vpn_interface_unavailable")

    def test_config_is_default_deny_and_bound_to_the_tunnel(self):
        adapter = self.adapter()
        adapter.detect()
        built = adapter.build_config(port=47832, username="u", password="p")
        self.assertTrue(built.ok)
        document = built.document
        self.assertEqual(document["route"]["final"], cfg.BLOCK)
        outbound = document["outbounds"][0]
        self.assertEqual(outbound["bind_interface"], "utun4")
        cfg.validate(document, type("I", (), {"name": "utun4", "index": 23,
                                              "address": "10.8.0.6"})(), allow_block=True)

    def test_cleanup_never_touches_the_user_vpn(self):
        cleanup = self.adapter().cleanup()
        self.assertTrue(cleanup.released)
        self.assertIn("不修改", cleanup.detail)


class ProxyAdapterTests(unittest.TestCase):

    def platform(self):
        return FakePlatform()

    def test_detect_uses_a_tcp_probe_and_reports_it(self):
        reachable = adapters.ProxyAdapter(self.platform(), scheme="socks5",
                                          host="127.0.0.1", port=7891, probe=lambda h, p: True)
        self.assertTrue(reachable.detect().found)
        dead = adapters.ProxyAdapter(self.platform(), scheme="http", host="127.0.0.1",
                                     port=7891, probe=lambda h, p: False)
        self.assertFalse(dead.detect().found)

    def test_validate_rejects_bad_input(self):
        for kwargs in ({"scheme": "ftp", "host": "127.0.0.1", "port": 7890},
                       {"scheme": "http", "host": "", "port": 7890},
                       {"scheme": "http", "host": "127.0.0.1", "port": 0},
                       {"scheme": "http", "host": "127.0.0.1", "port": 7890,
                        "username": "u", "password": ""}):
            with self.subTest(kwargs=kwargs):
                adapter = adapters.ProxyAdapter(self.platform(), probe=lambda h, p: True, **kwargs)
                self.assertFalse(adapter.validate().ok, kwargs)

    def test_loopback_upstream_produces_a_warning_not_a_refusal(self):
        adapter = adapters.ProxyAdapter(self.platform(), host="127.0.0.1", port=7890,
                                        probe=lambda h, p: True)
        validation = adapter.validate()
        self.assertTrue(validation.ok)
        self.assertTrue(any("本机或私网" in warning for warning in validation.warnings))

    def test_config_has_no_direct_outbound_and_pins_dns(self):
        adapter = adapters.ProxyAdapter(self.platform(), scheme="socks5", host="10.0.0.9",
                                        port=1080, username="u", password="p",
                                        probe=lambda h, p: True)
        built = adapter.build_config(port=47833, username="local", password="secret")
        document = built.document
        self.assertEqual([item["tag"] for item in document["outbounds"]],
                         [cfg.UPSTREAM, cfg.BLOCK])
        self.assertEqual(document["route"]["final"], cfg.BLOCK)
        self.assertEqual(document["dns"]["servers"][0]["detour"], cfg.UPSTREAM)
        self.assertFalse([item for item in document["outbounds"] if item["type"] == "direct"])
        cfg.validate_upstream(document, "10.0.0.9", 1080, allow_block=True)

    def test_monitor_reports_an_unreachable_upstream(self):
        adapter = adapters.ProxyAdapter(self.platform(), host="127.0.0.1", port=7890,
                                        probe=lambda h, p: False)
        self.assertEqual(adapter.monitor().reason, "proxy_unreachable")


class SystemProxyAdapterTests(unittest.TestCase):

    def static_platform(self):
        return FakePlatform(proxy=net.SystemProxy(
            http={"enabled": True, "host": "127.0.0.1", "port": 7890},
            https={"enabled": True, "host": "127.0.0.1", "port": 7890}, source="fake"))

    def pac_platform(self):
        return FakePlatform(proxy=net.SystemProxy(
            pac={"enabled": True, "url": "http://wpad/wpad.dat"}, source="fake"))

    def test_static_proxy_becomes_an_usable_upstream(self):
        detections = adapters.detect_environment(self.static_platform(), probe=lambda h, p: True)
        kinds = [item["adapter"].kind for item in detections]
        self.assertIn("proxy", kinds)
        chosen = adapters.recommend(detections)
        self.assertEqual(chosen["kind"], "proxy")
        self.assertTrue(chosen["adapter"].validate().ok)

    def test_pac_is_explicitly_unsupported(self):
        detection = adapters.SystemProxyAdapter(self.pac_platform()).detect()
        self.assertFalse(detection.found)
        self.assertEqual(detection.status, "UNSUPPORTED")
        self.assertIn("PAC", detection.summary)
        validation = adapters.SystemProxyAdapter(self.pac_platform()).validate()
        self.assertFalse(validation.ok)
        with self.assertRaises(adapters.AdapterError):
            adapters.SystemProxyAdapter(self.pac_platform()).build_config(port=47832)

    def test_no_system_proxy_is_reported_plainly(self):
        detection = adapters.SystemProxyAdapter(FakePlatform()).detect()
        self.assertFalse(detection.found)
        self.assertIn("未配置", detection.summary)

    def test_monitor_detects_a_removed_proxy(self):
        adapter = adapters.SystemProxyAdapter(self.static_platform(), probe=lambda h, p: True)
        self.assertTrue(adapter.monitor().healthy)
        adapter.platform._proxy = net.SystemProxy(source="fake")
        self.assertEqual(adapter.monitor().reason, "system_proxy_removed")
        adapter.platform._proxy = self.pac_platform()._proxy
        self.assertEqual(adapter.monitor().reason, "pac_enabled")


class ManualAdapterTests(unittest.TestCase):

    def test_unconfirmed_manual_target_cannot_be_enabled(self):
        adapter = adapters.ManualAdapter(tunnel_platform(), interface="utun4")
        validation = adapter.validate()
        self.assertFalse(validation.ok)
        self.assertIn("显式确认", validation.reasons[0])

    def test_unknown_interface_is_refused(self):
        adapter = adapters.ManualAdapter(tunnel_platform(), interface="utun99", confirmed=True)
        self.assertFalse(adapter.validate().ok)

    def test_failed_real_verification_blocks_enabling(self):
        adapter = adapters.ManualAdapter(tunnel_platform(), interface="utun4", confirmed=True,
                                         verify=lambda: (False, "tcp 握手失败"))
        validation = adapter.validate()
        self.assertFalse(validation.ok)
        self.assertIn("实机验证未通过", validation.reasons[0])
        with self.assertRaises(adapters.AdapterError):
            adapter.build_config(port=47832)

    def test_verified_manual_interface_builds_a_tunnel_document(self):
        adapter = adapters.ManualAdapter(tunnel_platform(), interface="utun4", confirmed=True,
                                         verify=lambda: (True, "ok"))
        self.assertTrue(adapter.validate().ok)
        built = adapter.build_config(port=47832, username="u", password="p")
        self.assertEqual(built.document["outbounds"][0]["bind_interface"], "utun4")


class UnsupportedAdapterTests(unittest.TestCase):

    def test_it_states_a_reason_and_never_starts(self):
        adapter = adapters.UnsupportedAdapter(reason="无法确认路由归属")
        detection = adapter.detect()
        self.assertFalse(detection.found)
        self.assertEqual(detection.status, "UNSUPPORTED")
        self.assertFalse(adapter.validate().ok)
        with self.assertRaises(adapters.AdapterError):
            adapter.build_config(port=47832)
        self.assertTrue(adapter.cleanup().released)


class DetectionTests(unittest.TestCase):

    def test_tunnel_outranks_proxy_and_is_recommended(self):
        platform = FakePlatform(
            interfaces=[tunnel_interface()],
            routes={"1.1.1.1": "utun4", "9.9.9.9": "utun4"},
            proxy=net.SystemProxy(http={"enabled": True, "host": "127.0.0.1", "port": 7890},
                                  https={"enabled": True, "host": "127.0.0.1", "port": 7890}))
        detections = adapters.detect_environment(platform, probe=lambda h, p: True)
        self.assertEqual(adapters.recommend(detections)["kind"], "tunnel")
        self.assertEqual([item["adapter"].kind for item in detections][:2], ["tunnel", "proxy"])

    def test_no_environment_appends_a_stated_unsupported_reason(self):
        detections = adapters.detect_environment(FakePlatform(), probe=lambda h, p: False)
        self.assertFalse(any(item["detection"] and item["detection"].found for item in detections))
        chosen = adapters.recommend(detections)
        self.assertEqual(chosen["kind"], "unsupported")
        self.assertIn("未检测到", chosen["summary"])

    def test_explicit_upstream_beats_a_detected_system_proxy(self):
        platform = FakePlatform(proxy=net.SystemProxy(
            http={"enabled": True, "host": "127.0.0.1", "port": 7890},
            https={"enabled": True, "host": "127.0.0.1", "port": 7890}))
        detections = adapters.detect_environment(
            platform, upstream={"scheme": "socks5", "host": "127.0.0.1", "port": 1080},
            probe=lambda h, p: True)
        proxies = [item["adapter"] for item in detections if item["adapter"].kind == "proxy"]
        self.assertEqual(len(proxies), 1)
        self.assertEqual(proxies[0].port, 1080)

    def test_manual_candidate_is_included_when_supplied(self):
        detections = adapters.detect_environment(
            tunnel_platform(), manual={"interface": "utun4", "confirmed": True},
            probe=lambda h, p: False)
        self.assertIn("manual", [item["adapter"].kind for item in detections])


class EngineTests(unittest.TestCase):

    def tunnel(self):
        adapter = adapters.TunnelAdapter(tunnel_platform())
        adapter.detect()
        return adapter

    def test_tunnel_plan_is_startable_and_hashed(self):
        planned = engine.plan(self.tunnel(), platform=tunnel_platform(), port=47832)
        self.assertTrue(planned.startable)
        self.assertEqual(len(planned.config_sha256), 64)
        self.assertEqual(planned.status, "SIMULATED")
        self.assertNotIn("password", planned.public())

    def test_proxy_plan_is_deliberately_not_startable(self):
        adapter = adapters.ProxyAdapter(tunnel_platform(), host="127.0.0.1", port=7890,
                                        probe=lambda h, p: True)
        planned = engine.plan(adapter, platform=tunnel_platform(), port=47833)
        self.assertFalse(planned.startable)
        with self.assertRaises(engine.EngineError):
            engine.start(planned)

    def test_plan_refuses_an_invalid_adapter(self):
        adapter = adapters.ProxyAdapter(tunnel_platform(), host="127.0.0.1", port=7890,
                                        probe=lambda h, p: False)
        with self.assertRaises(engine.EngineError):
            engine.plan(adapter, platform=tunnel_platform(), port=47833)

    def test_describe_reports_recommendation_and_never_claims_startable_proxy(self):
        platform = FakePlatform(proxy=net.SystemProxy(
            http={"enabled": True, "host": "127.0.0.1", "port": 7890},
            https={"enabled": True, "host": "127.0.0.1", "port": 7890}))
        detections = adapters.detect_environment(platform, probe=lambda h, p: True)
        payload = engine.describe(detections, platform=platform)
        self.assertEqual(payload["recommended"]["kind"], "proxy")
        self.assertFalse(payload["startable"])
        self.assertIn("非默认", payload["note"])



class DeliveryRegressionTests(unittest.TestCase):
    def test_physical_interface_and_partial_routes_never_pass(self):
        platform = tunnel_platform()
        adapter = adapters.TunnelAdapter(platform)
        self.assertTrue(adapter.detect().found)
        platform.route_interface = lambda target: "utun4" if target == "1.1.1.1" else None
        self.assertFalse(adapter.detect().found)
        self.assertFalse(adapter.validate().ok)
        platform.route_interface = lambda target: "en0"
        platform.interfaces = lambda: [net.Interface("en0", 1, ("192.168.1.2",), up=True)]
        self.assertFalse(adapter.detect().found)
        with self.assertRaises(net.PlatformError):
            net.valid_targets(["1.1.1.1", "1.1.1.1"])

    def test_second_route_and_same_address_reconnect_are_monitored(self):
        platform = tunnel_platform()
        adapter = adapters.TunnelAdapter(platform)
        self.assertTrue(adapter.detect().found)
        platform.route_interface = lambda target: "utun4" if target == "1.1.1.1" else "en0"
        self.assertFalse(adapter.health_check().ok)
        self.assertEqual(adapter.monitor().reason, "vpn_route_moved")
        platform.route_interface = lambda target: "utun4"
        platform.interfaces = lambda: [net.Interface("utun4", 23, ("10.8.0.6",), True, True, "tunnel", 74)]
        self.assertFalse(adapter.validate().ok)
        self.assertEqual(adapter.monitor().reason, "vpn_generation_changed")

    def test_windows_uses_native_best_routes_and_guid(self):
        from unittest.mock import patch
        from types import SimpleNamespace
        vpn = SimpleNamespace(name="隧道 甲", index=7, address="10.8.0.8", guid="one")
        with patch("runtime.win_vpn_discover", return_value=vpn):
            adapter = adapters.TunnelAdapter(net.WindowsPlatform())
            self.assertTrue(adapter.detect().found)
            self.assertTrue(adapter.validate().ok)
            vpn.guid = "two"
            self.assertFalse(adapter.validate().ok)

    def test_manual_is_preview_only_and_recheck_clears_previous_success(self):
        adapter = adapters.ManualAdapter(tunnel_platform(), confirmed=True, interface="utun4")
        self.assertFalse(engine.plan(adapter, port=47832).startable)
        adapter.confirmed = False
        self.assertFalse(adapter.validate().ok)
        with self.assertRaises(adapters.AdapterError):
            adapter.build_config(port=47832)

    def test_reviewed_policy_auth_hash_and_watchdog_match_without_spawning(self):
        import app_proxy_runtime as proto
        from unittest.mock import patch
        import app_proxy_watchdog as watchdog
        import app_proxy_consumption as consumption
        adapter = adapters.TunnelAdapter(tunnel_platform())
        adapter.detect()
        planned = engine.plan(adapter, port=47832)
        self.assertNotIn(planned.password, repr(planned))
        self.assertEqual(planned.config_sha256, proto.config_sha256(planned.config))
        with patch("vpn_engine._core_path", return_value="fake"), patch.object(
                proto, "check_config") as check, patch.object(proto, "claim_port", side_effect=lambda p:p), patch.object(
                proto, "core_fingerprint", side_effect=OSError), patch.object(proto, "Session") as session:
            engine.start(planned, authorization="fixture")
            check.assert_called_once()
            self.assertEqual(session.call_args.args[0].config, planned.config)
            self.assertIsInstance(session.call_args.kwargs["consumption"], consumption.ConsumptionStore)
            self.assertIs(session.call_args.kwargs["watchdog_factory"], watchdog.WatchdogHandle)
            session.return_value.start.assert_called_once_with(authorization="fixture")
            planned.config["route"]["final"] = "changed"
            with self.assertRaises(engine.EngineError):
                engine.start(planned)
            self.assertEqual(session.call_count, 1)

if __name__ == "__main__":
    unittest.main()
