"""Offline only. The sole real subprocess these tests may launch is sing-box check."""

import copy
import io
import ipaddress
import json
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, call, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))
import config_builder as cfg
import env_check as env
import runner


def example():
    return cfg.read_nodes(ROOT / "nodes.example.json")


def build(mode=cfg.NORMAL, system="Darwin", data=None):
    return cfg.build(example() if data is None else data, mode, system, 19090, "unit-test-only")


class PolicyTests(unittest.TestCase):
    def test_windows_health_preserves_node_readiness_without_claiming_isolation(self):
        node = example()
        configured = copy.deepcopy(node)
        configured["outbounds"][0]["server"] = "proxy.example"
        for settings, state in ((node, "placeholder"), (configured, "configured"), ({}, "invalid")):
            with self.subTest(state=state), tempfile.TemporaryDirectory() as tmp, \
                    patch.object(runner, "ROOT", Path(tmp)), patch.object(runner.env, "report", return_value={}), \
                    patch.object(runner.platform, "system", return_value="Windows"), \
                    patch.object(runner, "local_connection_preview", return_value={"state": "unconfirmed"}), \
                    patch.object(runner.runtime, "find_sing_box", return_value="unused"), \
                    patch.object(runner, "syntax_check"), patch("builtins.print"):
                if state == "invalid":
                    with self.assertRaises(ValueError):
                        runner.check(settings, save=True)
                else:
                    runner.check(settings, save=True)
                report, = (Path(tmp) / "logs").glob("health-*.json")
                saved = json.loads(report.read_bytes())
                self.assertEqual(saved["workbench_version"], runner.VERSION)
                self.assertEqual(saved["local_connection"], {"state": "unconfirmed"})
                self.assertEqual(saved["desktop_preflight"], {"node_config": state,
                                 "node_connectivity": "untested", "isolation_action": "none"})
                self.assertNotIn("proxy.example", report.read_text(encoding="utf-8"))

    def test_bundle_match(self):
        rules = build()["route"]["rules"]
        matcher = next(r["process_path_regex"] for r in rules if "clash_mode" in r)
        self.assertEqual(matcher, [r"^/Applications/Claude\.app/"])
        for folder in ("MacOS/Claude", "Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper",
                       "Frameworks/Claude Helper (Network).app/Contents/MacOS/Claude Helper (Network)"):
            self.assertRegex("/Applications/Claude.app/Contents/" + folder, matcher[0])
        for path in ("/Applications/ClaudeXapp/Contents/Claude", "/Applications/Claude.app.bak/a",
                     "/Volumes/Other/Applications/Claude.app/a"):
            self.assertNotRegex(path, matcher[0])

    def test_all_app_rules_have_platform_matcher(self):
        for system, key, expected in (("Darwin", "process_path_regex", [cfg.PATH_RULE]),
                                      ("Windows", "process_name", ["Claude.exe"])):
            config = build(system=system)
            for section in ("route", "dns"):
                for rule in config[section]["rules"]:
                    if "clash_mode" in rule or rule.get("outbound") == cfg.NODE:
                        self.assertEqual(rule[key], expected)

    def test_deterministic_policy_for_ports_and_modes(self):
        # Check the first terminal action, including rule order and unknown owners.
        rules = build()["route"]["rules"][4:]
        for path, mode, network, port, expected in (
            (cfg.APP + "helper", cfg.NORMAL, "tcp", 443, cfg.NODE),
            (cfg.APP + "helper", cfg.NORMAL, "udp", 8443, cfg.NODE),
            (cfg.APP + "helper", cfg.TEST, "tcp", 443, "reject"),
            (cfg.APP + "helper", cfg.TEST, "udp", 443, "reject"),
            (cfg.APP + "helper", cfg.TEST, "tcp", 80, "reject"),
            (cfg.APP + "helper", "unknown-mode", "udp", 8443, "reject"),
            ("/Applications/Browser.app/bin", cfg.TEST, "tcp", 443, "direct"),
            ("/usr/bin/mail", cfg.NORMAL, "udp", 123, "direct"),
            ("", cfg.NORMAL, "tcp", 443, "reject"),
        ):
            with self.subTest(path=path, mode=mode, network=network, port=port):
                result = build()["route"]["final"]
                for rule in rules:
                    matches = bool(re.search(rule["process_path_regex"][0], path))
                    if matches == rule.get("invert", False):
                        continue
                    if rule.get("network", network) != network or rule.get("port", port) != port:
                        continue
                    if rule.get("clash_mode", mode) != mode:
                        continue
                    result = rule.get("outbound", rule["action"])
                    break
                self.assertEqual(result, expected)

    def test_specific_dns_routes_preserve_dual_stack_defaults(self):
        config = cfg.build(example(), cfg.NORMAL, "Darwin", 9090, "test", "utun7",
                           ["192.0.2.53", "192.0.2.53", "2001:db8::53", "fe80::1%en0",
                            "127.0.0.1", "172.19.0.2"])
        self.assertEqual(config["inbounds"][0]["route_address"], [
            "0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1", "192.0.2.53/32", "2001:db8::53/128"])
        self.assertEqual(config["inbounds"][0]["interface_name"], "utun7")

    def test_both_modes_are_same_live_instance_policy(self):
        a, b = build(), build(cfg.TEST)
        for conf, mode in ((a, cfg.NORMAL), (b, cfg.TEST)):
            self.assertEqual(conf["experimental"]["clash_api"].pop("default_mode"), mode)
            self.assertEqual(conf["experimental"]["clash_api"]["external_controller"], "127.0.0.1:19090")
            self.assertTrue(conf["experimental"]["clash_api"]["secret"])
        self.assertEqual(a, b)

    def test_dual_stack_dns_precedes_app_and_direct(self):
        conf = build()
        tun, = conf["inbounds"]
        self.assertTrue(tun["auto_route"] and tun["strict_route"])
        self.assertEqual({ipaddress.ip_interface(a).version for a in tun["address"]}, {4, 6})
        self.assertEqual(conf["route"]["rules"][:4], [
            {"protocol": "dns", "action": "hijack-dns"},
            {"port": 53, "action": "hijack-dns"},
            {"inbound": [tun["tag"]], "action": "sniff"},
            {"protocol": "dns", "action": "hijack-dns"},
        ])
        self.assertTrue(conf["route"]["auto_detect_interface"] and conf["route"]["find_process"])
        self.assertEqual(conf["dns"]["rules"][0]["action"], "reject")
        self.assertEqual(conf["dns"]["rules"][0]["clash_mode"], cfg.TEST)
        servers = {s["tag"]: s for s in conf["dns"]["servers"]}
        self.assertEqual(servers[conf["dns"]["rules"][1]["server"]]["detour"], cfg.NODE)
        bootstrap = servers[conf["route"]["default_domain_resolver"]]
        self.assertNotIn("detour", bootstrap)
        for server in servers.values():
            self.assertEqual(server["type"], "https")
            self.assertTrue(ipaddress.ip_address(server["server"]))
            self.assertTrue(server["tls"]["enabled"])

    def test_node_selection_preserves_native_fields(self):
        data = example()
        original = copy.deepcopy(data)
        self.assertEqual({n["type"] for n in data["outbounds"]}, cfg.SUPPORTED)
        for n in data["outbounds"]:
            conf = build(data={**data, "active": n["tag"]})
            self.assertEqual(conf["outbounds"], [{**n, "tag": cfg.NODE}, {"type":"direct","tag":"direct"}])
        self.assertEqual(data, original)

    def test_bad_node_inputs(self):
        node = example()["outbounds"][0]
        for nodes, active in (([], "missing"), ([node, node], node["tag"]),
                              ([None], None), ([node], "wrong")):
            with self.assertRaises(ValueError):
                cfg.select_node({"outbounds": nodes, "active": active})
        for override in ({"type":"direct"}, {"server":""}, {"server_port":True}, {"server_port":65536},
                         {"detour":"direct"}, {"domain_resolver":"custom"}, {"version":"4"},
                         {"plugin":"external"}):
            with self.subTest(override=override), self.assertRaises(ValueError):
                cfg.select_node({"active":node["tag"], "outbounds":[{**node, **override}]})

    def test_bad_control_inputs(self):
        for mode, system, port, secret in (("bad", "Darwin", 9090, "x"), (cfg.NORMAL, "Linux", 9090, "x"),
                                           (cfg.TEST, "Darwin", 65536, "x"), (cfg.NORMAL, "Darwin", 9090, "")):
            with self.assertRaises(ValueError):
                cfg.build(example(), mode, system, port, secret)

    def test_launcher_delivery(self):
        views = ("overview", "protection", "verify", "stop")
        for directory, suffix in (("macos", ".command"), ("windows", ".bat")):
            scripts = sorted((ROOT / directory).glob("*" + suffix))
            self.assertEqual(len(scripts), 4)
            for script, view in zip(scripts, views):
                text = script.read_text(encoding="utf-8")
                if directory == "macos":
                    if sys.platform != "win32":  # NTFS has no POSIX executable bit.
                        self.assertTrue(script.stat().st_mode & stat.S_IXUSR)
                    self.assertIn('"") exec python3 -I -B core/runtime.py --dashboard-launch ' + view, text)
                else:
                    self.assertIn('if "%~1"=="" goto dashboard', text)
                    self.assertIn('core\\runtime.py --dashboard-launch ' + view, text)
            for script in scripts[:2]:
                self.assertIn("--dry-run", script.read_text(encoding="utf-8"))
        separate = (ROOT / "macos" / "1-start-isolated.command").read_text(encoding="utf-8")
        self.assertIn("--separate) exec python3 -I -B core/runner.py start --desktop", separate)
        self.assertIn("--vpn-check) exec python3 -I -B core/runner.py vpn-check --save", separate)


class EvidenceTests(unittest.TestCase):
    def test_dns_requires_the_exact_A_question_from_the_core(self):
        obs = runner.Observations(build())
        name = "care-" + "ab" * 12 + ".example.com"
        wire = "care-" + "cd" * 12 + ".example.com"
        obs.begin_dns(name, wire)
        prefix = "DEBUG[0000] [4033950831 0ms] "
        question = f"dns: exchange {name}. IN A"
        hijack = "router: match[1] port=53 => hijack-dns"
        obs.read(io.StringIO(prefix + question + "\n"))
        self.assertFalse(obs.dns_seen.is_set())
        obs.read(io.StringIO(prefix + hijack + "\n"))
        for message in (
                f"dns: exchange {name}. IN A",  # Missing the core and connection prefix.
                prefix.replace("4033950831", "4033950830") + question,
                prefix + f"dns: exchanged {name} NXDOMAIN 0",
                prefix + f"dns: exchange {name}. IN AAAA",
                prefix + f"dns: exchange x{name}. IN A",
                prefix + f"dns: exchange {name}.other.test. IN A",
                prefix + f"router: diag dns: exchange {name}. IN A",
                prefix + f"dns: exchange {name}. IN A unrelated"):
            with self.subTest(message=message):
                obs.read(io.StringIO(message + "\n"))
                self.assertFalse(obs.dns_seen.is_set())
        obs.read(io.StringIO(prefix + f"dns: exchange {name.upper()}. IN A\n"))
        self.assertTrue(obs.dns_seen.is_set())
        self.assertFalse(obs.wire_dns_seen.is_set())
        obs.read(io.StringIO(prefix + f"dns: exchange {wire}. IN A\n"))
        self.assertTrue(obs.wire_dns_seen.is_set())

    def test_dns_requires_a_current_hijack_even_if_the_core_reuses_a_flow_id(self):
        obs = runner.Observations(build())
        prefix = "DEBUG[0000] [1380341412 3ms] "
        hijack = "router: match[1] port=53 => hijack-dns"
        name, wire = "native.example.com", "wire.example.com"
        def send(line):
            obs.read(io.StringIO(prefix + line + "\n"))
        obs.begin_dns(name, wire)
        send(hijack)
        obs.end_dns()
        obs.begin_dns(name, wire)
        send(f"dns: exchange {wire}. IN A")
        self.assertFalse(obs.wire_dns_seen.is_set())
        send(hijack)
        send("inbound/tun[isolated]: inbound packet connection from 192.0.2.3:53000")
        send(f"dns: exchange {wire}. IN A")
        self.assertFalse(obs.wire_dns_seen.is_set())
        send("router: match[4] unrelated => hijack-dns")
        send(f"dns: exchange {wire}. IN A")
        self.assertFalse(obs.wire_dns_seen.is_set())
        send(hijack)
        send(f"dns: exchange {wire}. IN A")
        self.assertTrue(obs.wire_dns_seen.is_set())
        self.assertFalse(obs.dns_seen.is_set())
        obs.end_dns()
        self.assertEqual(obs.dns_flows, {})

    def test_packet_attribution_and_truncated_names(self):
        paths = {12: "/usr/bin/other", 13: cfg.APP + "Contents/Frameworks/service", 14: ""}
        for metadata, expected in [
            ("proc daemon:12", "other"), ("proc daemon:12, eproc :0", "other"),
            ("proc Claude Helper:13", "claude"), ("proc daemon:12, eproc worker:13", "claude"),
            ("proc old:14", "unknown"), ("", "unknown"), ("proc :0", "unknown"),
            ("proc daemon:12, eproc Claude Helper (R:13", "claude"),
            ("proc Claude Helper (N):13", "claude")
        ]:
            line = f"({metadata}) IP 192.0.2.2.1200 > 192.0.2.1.443: Flags [S]"
            self.assertEqual(env.packet_owner(line, paths.get), expected)

    def test_real_reject_evidence_is_specific(self):
        obs = runner.Observations(build())
        obs.read(io.StringIO("DEBUG router: match[1] protocol=dns => hijack-dns\n"
                             "DEBUG dns: match[4] irrelevant => reject\n"
                             "DEBUG router: match[5] another rule => reject\n"
                             "DEBUG router: pre-match[4] network=tcp port=443 => reject\n"))
        self.assertEqual(obs.count, 1)

    def test_capture_requires_valid_attributable_traffic(self):
        c = env.WireCapture(["en1"])
        c.proc = Mock(returncode=0)
        c.threads = []
        c.samples, c.drops, c.control_seen = 2, [0], True
        c.captured = 2
        c.stdout_eof = c.stderr_eof = True
        c.validate()
        for key, value in (("leaks", 1), ("unknown", 1), ("clear_dns", 1), ("drops", [1]),
                           ("drops", []), ("control_seen", False), ("samples", 0), ("error", "lost")):
            with self.subTest(key=key), patch.object(c, key, value), self.assertRaises(RuntimeError):
                c.validate()

    def test_apple_capture_streams_feed_final_counts(self):
        capture = env.WireCapture(["en1"])
        capture.proc = Mock(returncode=0)
        capture.threads = []
        capture.proc.stdout = io.StringIO(
            f"(proc sing-box:12) IP 192.0.2.10.42000 > {cfg.DOH_IP}.443: Flags [S]\n"
            "(proc mDNSResponder:15) IP6 2001:db8::1.32000 > 2001:db8::53.53: 123+ A?\n")
        capture.proc.stderr = io.StringIO("tcpdump: listening on pktap,en1, link-type PKTAP\n"
                                          "2 packets captured\n0 packets dropped by kernel\n")
        with patch.object(env, "packet_owner", return_value="other"):
            capture._packets()
        capture._status()
        self.assertTrue(capture.ready.is_set() and capture.control_seen)
        self.assertEqual((capture.samples, capture.clear_dns, capture.drops), (2, 1, [0]))
        with self.assertRaisesRegex(RuntimeError, "UDP 53"):
            capture.validate()

    def test_default_resolvers_only(self):
        self.assertEqual(env.default_resolvers(
            "DNS configuration\nresolver #1\n  nameserver[0] : 192.0.2.53\n"
            "  nameserver[1] : 2001:db8::53\nresolver #2\n  nameserver[0] : 192.0.2.5\n"
            "DNS configuration (for scoped queries)\nresolver #1\n  nameserver[0] : 192.0.2.6"),
            ["192.0.2.53", "2001:db8::53"])
        with self.assertRaises(RuntimeError):
            env.default_resolvers("No DNS servers")

    def test_bypassed_resolver_refuses_readiness(self):
        with patch.object(env, "resolver_view", return_value="resolver #1\n nameserver[0] : 192.0.2.1"), \
             patch.object(env, "read_cmd", side_effect=[" interface: utun3"] * 2 + [" interface: en0"]), \
             self.assertRaises(RuntimeError):
            env.confirm_routes("utun3")

    def test_only_project_claude_connections_closed(self):
        api = runner.Controller(19090, "test")
        from uuid import uuid4
        target, other = map(str, (uuid4(), uuid4()))
        rows = [{"id": target, "metadata": {"processPath": cfg.APP + "helper"}, "chains":[cfg.NODE]},
                {"id": other, "metadata": {"processPath": "/usr/bin/browser"}, "chains":["direct"]}]
        with patch.object(api, "request", side_effect=[{"connections":rows}, None,
                                                      {"connections":[rows[1]]}]) as req, \
             patch.object(runner.time, "sleep"):
            api.drain_claude()
        self.assertEqual(req.call_args_list, [call("GET", "/connections"),
                                              call("DELETE", "/connections/" + target), call("GET", "/connections")])

    def test_clash_mode_must_be_read_back(self):
        api = runner.Controller(19090, "test")
        with patch.object(api, "request", side_effect=[None, {"mode":"normal"}]), self.assertRaises(RuntimeError):
            api.switch(cfg.TEST)


class VerifyTests(unittest.TestCase):
    def setUp(self):
        self.api = Mock(spec=runner.Controller)
        self.api.claude_connections.return_value = []
        self.obs = Mock(count=0)
        self.capture = Mock(samples=4)
        self.capture.proc.poll.return_value = None
        self.capture.streams = [Mock(), Mock()]
        for capture, role in ((self.capture, "physical"), *zip(self.capture.streams, ("vpn_outer", "vpn_inner"))):
            fields = dict.fromkeys(runner.DesktopReceipt.capture_counts, 0)
            capture.snapshot.return_value = dict(fields, role=role, samples=4, captured=4, drops=0,
                                                 control_seen=True, capture_ok=True)
        from contextlib import nullcontext
        from types import SimpleNamespace
        self.native = SimpleNamespace(status="no_record", pid=123, started=110.0, ended=123.0,
                                      wait_result=Mock())
        self.native_probe = self.mock(env, "system_dns_probe", return_value=nullcontext(self.native))
        self.native_path = self.mock(env, "native_doh_evidence", return_value="socket_unconfirmed")
        self.wire_probe = self.mock(env, "port53_probe", return_value="reply")
        self.step = self.mock(runner, "step_event")
        self.obs.dns_seen.is_set.return_value = True
        self.obs.wire_dns_seen.is_set.return_value = True
        self.wire = nullcontext(self.capture)
        self.wire.prepare_window = Mock()
        self.mock(env, "WireCapture", return_value=self.wire)
        self.mock(env, "physical_interfaces", return_value=["en1"])
        self.mock(env, "confirm_routes")
        self.index = self.mock(runner.socket, "if_nametoindex", return_value=9)
        self.probe = self.mock(env, "control_probe")
        self.t = 0
        self.mock(runner.time, "time", side_effect=lambda: 110.0 + self.t)
        self.capture.begin_window.side_effect = lambda: runner.time.time()
        self.mock(runner.time, "monotonic", side_effect=lambda: self.t)
        self.mock(runner.time, "sleep", side_effect=self.advance)

    def mock(self, obj, name, **kwargs):
        p = patch.object(obj, name, **kwargs)
        self.addCleanup(p.stop)
        return p.start()

    def advance(self, duration):
        self.t += duration

    def run_verify(self, attempt=True, session=None):
        def inform(_):
            self.obs.count += int(attempt)
        return runner.verify(self.api, self.obs, "utun8", 9, inform, session)

    def vpn_fixture(self):
        from contextlib import nullcontext
        session = Mock(egress="fixture-v4")
        self.mock(env, "VPNWireCapture", return_value=self.wire)
        self.mock(runner, "ordinary_ipv4", return_value=session.egress)
        self.mock(runner.runtime, "find_sing_box", return_value="fixture-core")
        self.capture.alive.return_value = True
        return session

    def test_positive_window_and_restore(self):
        result = self.run_verify()
        self.assertTrue(result.startswith("PASS"))
        self.assertIn("系统 DNS 查询已由 sing-box 接管", result)
        self.native_path.assert_not_called()
        native, wire = self.obs.begin_dns.call_args.args
        self.assertNotEqual(native, wire)
        self.native_probe.assert_called_once_with(native)
        self.wire_probe.assert_called_once_with(wire, "utun8")
        self.obs.end_dns.assert_called_once()
        self.assertGreaterEqual(self.t, 10)
        self.assertEqual(self.api.switch.call_args_list, [call(cfg.TEST), call(cfg.NORMAL)])

    def test_vpn_requires_ordinary_control_and_rechecks_egress_after_restore(self):
        from contextlib import nullcontext
        session = Mock(egress="fixture-v4")
        self.mock(env, "VPNWireCapture", return_value=self.wire)
        ordinary = self.mock(runner, "ordinary_ipv4", return_value=session.egress)
        self.mock(runner.runtime, "find_sing_box", return_value="fixture-core")
        self.capture.alive.return_value = True
        def request(_):
            self.obs.count += 1
        result = runner.verify(self.api, self.obs, "utun8", 9, request, session)
        self.assertTrue(result.startswith("PASS — 实验模式"))
        self.probe.assert_not_called()
        self.capture.control_probe.assert_called_once()
        ordinary.assert_called_once_with(self.obs)
        self.native.wait_result.assert_called_once_with(1.0)
        session.check_egress.assert_called_once_with("fixture-core", stage="verify_egress", obs=self.obs, tun="utun8")
        self.assertEqual(self.api.switch.call_args_list, [call(cfg.TEST), call(cfg.NORMAL)])

    def test_vpn_latches_rejection_if_normal_egress_cannot_be_confirmed(self):
        from contextlib import nullcontext
        session = Mock(egress="fixture-v4")
        self.mock(env, "VPNWireCapture", return_value=self.wire)
        self.mock(runner, "ordinary_ipv4", return_value=session.egress)
        self.mock(runner.runtime, "find_sing_box", return_value="fixture-core")
        self.capture.alive.return_value = True
        session.check_egress.side_effect = RuntimeError("egress changed")
        with self.assertRaisesRegex(RuntimeError, "恢复未确认"):
            runner.verify(self.api, self.obs, "utun8", 9,
                          lambda _: setattr(self.obs, "count", self.obs.count + 1), session)
        self.assertIs(session.invalidated, True)
        self.assertEqual(self.api.switch.call_args_list, [call(cfg.TEST), call(cfg.NORMAL), call(cfg.TEST)])

    def test_dns_without_positive_evidence_fails(self):
        self.obs.dns_seen.is_set.return_value = False
        with self.assertRaisesRegex(RuntimeError, "DNS 查询"):
            self.run_verify()
        self.api.switch.assert_called_with(cfg.NORMAL)

    def test_vpn_encrypted_native_query_and_distinct_plaintext_challenge_both_proven(self):
        session = self.vpn_fixture()
        self.obs.dns_seen.is_set.return_value = False
        self.native.status = "answer"
        def resolve_path(pid, started, ended, tun, *, live, sources):
            self.api.switch.assert_called_with(cfg.NORMAL)
            self.assertEqual((pid, started, ended, tun, live), (123, 110.0, 120.0, "utun8", None))
            sources["archive"] = "tun_doh"
            return "tun_doh"
        self.native_path.side_effect = resolve_path
        self.mock(runner.time, "time", return_value=120.0)
        self.assertIn("系统 DNS 通过项目 TUN 使用 HTTPS 解析", self.run_verify(session=session))
        self.assertEqual(self.step.call_args.args, ("verify", "sampled"))
        self.assertEqual(self.step.call_args.kwargs["dns_path"],
                         {"native_result":"answer", "native_doh_on_tun":True,
                          "udp53_result":"reply", "udp53_hijack":True})
        self.assertFalse(self.step.call_args.kwargs["dns_seen"])

    def test_one_click_reads_the_same_probe_only_after_normal_restoration(self):
        vpn = self.vpn_fixture()
        self.obs.dns_seen.is_set.return_value = False
        self.native.status = "no_record"
        live = Mock()
        def opened(deadline):
            self.assertGreater(deadline, runner.time.monotonic())
            self.native.wait_result.assert_called_once()
            self.assertLessEqual(self.native.wait_result.call_args.args[0], 0.5)
            self.obs.count += 1
        def observed(pid, started, ended, tun, **kwargs):
            self.assertIs(kwargs["live"], live)
            kwargs["sources"].update(archive="socket_after_missing", live="tun_doh")
            self.api.switch.assert_called_with(cfg.NORMAL)
            live.mark_until.assert_called_once_with()
            self.assertEqual((pid, started, ended, tun), (123, 110.0, 120.0, "utun8"))
            return "tun_doh"
        self.native_path.side_effect = observed
        self.mock(runner.time, "time", return_value=120.0)
        runner.verify(self.api, self.obs, "utun8", 9, lambda _: None, vpn, on_window=opened, dns_log=live)
        self.assertEqual(self.step.call_args.kwargs["native_doh_evidence"], "tun_doh")
        self.assertEqual(self.step.call_args.kwargs["native_doh_sources"]["live"], "tun_doh")

    def test_vpn_missing_or_cached_native_result_cannot_pass_with_udp53_control(self):
        session = self.vpn_fixture()
        self.native_path.return_value = "tun_doh"
        for result, core_seen in (("source_error", True), ("cached_answer", False), ("cached_no_record", True)):
            with self.subTest(result=result):
                self.native.status = result
                self.obs.dns_seen.is_set.return_value = core_seen
                with self.assertRaises(runner.DNSProofError) as error:
                    self.run_verify(session=session)
                self.assertEqual(error.exception.cause, "native_dns_unconfirmed")
                self.native_path.assert_not_called()
                self.api.switch.assert_called_with(cfg.NORMAL)

    def test_vpn_doh_on_unrelated_interface_cannot_prove_native_path(self):
        session = self.vpn_fixture()
        self.obs.dns_seen.is_set.return_value = False
        self.native_path.side_effect = lambda pid, started, ended, tun, **kw: "tun_doh" if tun == "en0" else "interface_mismatch"
        with self.assertRaises(runner.DNSProofError) as error:
            self.run_verify(session=session)
        self.assertEqual(error.exception.cause, "native_dns_unconfirmed")
        self.assertEqual(self.native_path.call_args.args[-1], "utun8")
        self.assertEqual(self.step.call_args.kwargs["native_doh_evidence"], "interface_mismatch")
        self.api.switch.assert_called_with(cfg.NORMAL)

    def test_standard_mode_requires_native_hijack_even_if_encrypted_path_exists(self):
        self.obs.dns_seen.is_set.return_value = False
        self.native_path.return_value = "tun_doh"
        with self.assertRaises(runner.DNSProofError) as error:
            self.run_verify()
        self.assertEqual(error.exception.cause, "native_dns_unconfirmed")
        self.native_path.assert_not_called()

    def test_vpn_requires_both_udp_reply_and_its_own_core_hijack(self):
        session = self.vpn_fixture()
        for result, wire_seen in (("reply", False), ("timeout", True), ("route_mismatch", True),
                                  ("invalid_reply", True), ("source_error", False)):
            with self.subTest(result=result, wire_seen=wire_seen):
                self.wire_probe.return_value = result
                self.obs.wire_dns_seen.is_set.return_value = wire_seen
                with self.assertRaises(runner.DNSProofError) as error:
                    self.run_verify(session=session)
                self.assertEqual(error.exception.cause, "dns53_unconfirmed")
                self.api.switch.assert_called_with(cfg.NORMAL)

    def test_vpn_encrypted_dns_success_cannot_replace_a_real_claude_reject(self):
        session = self.vpn_fixture()
        self.obs.dns_seen.is_set.return_value = False
        self.native_path.return_value = "tun_doh"
        with self.assertRaisesRegex(RuntimeError, "没有 Claude"):
            self.run_verify(attempt=False, session=session)
        self.assertEqual(self.step.call_args.kwargs["claude_rejects"], 0)
        self.api.switch.assert_called_with(cfg.NORMAL)

    def test_idle_is_failure_after_restore(self):
        with self.assertRaisesRegex(RuntimeError, "没有 Claude"):
            self.run_verify(False)
        self.api.switch.assert_called_with(cfg.NORMAL)

    def test_failed_or_partial_switch_restores(self):
        self.api.switch.side_effect = [OSError("lost response"), None]
        with self.assertRaises(OSError):
            self.run_verify()
        self.api.switch.assert_called_with(cfg.NORMAL)

    def test_capture_failure_restores(self):
        self.capture.validate.side_effect = RuntimeError("leak")
        with self.assertRaisesRegex(RuntimeError, "leak"):
            self.run_verify()
        self.api.switch.assert_called_with(cfg.NORMAL)

    def test_capture_died_restores(self):
        self.capture.proc.poll.return_value = 1
        with self.assertRaisesRegex(RuntimeError, "中断"):
            self.run_verify()
        self.api.switch.assert_called_with(cfg.NORMAL)

    def test_old_connections_or_tun_change_prevent_pass(self):
        self.api.claude_connections.return_value = ["old"]
        with self.assertRaisesRegex(RuntimeError, "仍有"):
            self.run_verify()
        self.index.return_value = 12
        with self.assertRaisesRegex(RuntimeError, "身份"):
            self.run_verify()

    def test_one_click_launches_inside_armed_window_and_restores_before_drain(self):
        ordered = []
        class Wire:
            def prepare_window(_):
                ordered.append("prepare")
            def __enter__(_):
                ordered.append("capture.ready")
                return self.capture
            def __exit__(_, *args):
                ordered.append("capture.reaped")
        self.mock(env, "WireCapture", return_value=Wire())
        self.api.switch.side_effect = lambda mode: ordered.append(mode)
        def begin_window():
            started = runner.time.time()
            ordered.append("window")
            self.advance(0.4)
            return started
        self.capture.begin_window.side_effect = begin_window
        self.capture.request_stop.side_effect = lambda _: ordered.append("capture.cutoff")
        def launch(deadline):
            self.assertGreater(deadline, runner.time.monotonic())
            ordered.append("launch")
            self.obs.count += 1
        self.assertIn("PASS", runner.verify(self.api, self.obs, "utun8", 9, lambda _: None, on_window=launch))
        self.assertEqual(ordered, ["prepare", "capture.ready", cfg.TEST, "window", "launch",
                                   "capture.cutoff", cfg.NORMAL, "capture.reaped"])
        self.assertAlmostEqual(self.t, 10)
        self.capture.request_stop.assert_called_once_with(120.0)

    def test_stalled_probe_cannot_extend_reject_or_pass_with_late_udp_reply(self):
        timer = Mock()
        def create_timer(delay, fire):
            self.assertEqual(delay, 10)
            timer.fire = fire
            return timer
        self.mock(runner.threading, "Timer", side_effect=create_timer)
        def slow_probe(*_):
            self.t = 10
            timer.fire()
            self.api.switch.assert_called_with(cfg.NORMAL)
            return "reply"
        self.wire_probe.side_effect = slow_probe
        with self.assertRaisesRegex(RuntimeError, "对照超时"):
            self.run_verify()
        self.capture.request_stop.assert_called_once()
        self.assertNotEqual(self.step.call_args.kwargs["dns_path"]["udp53_result"], "reply")
        self.assertEqual(self.api.switch.call_args_list, [call(cfg.TEST), call(cfg.NORMAL)])

    def test_failed_capture_preserves_other_streams_and_independent_dns_proof(self):
        session = self.vpn_fixture()
        self.obs.dns_seen.is_set.return_value = False
        self.native_path.return_value = "tun_doh"
        failed = self.capture.streams[1].snapshot.return_value
        failed.update(capture_ok=False, captured=None, drops=None)
        self.capture.validate.side_effect = env.CaptureEvidenceError("未收到计数", "capture_incomplete", failed)
        with self.assertRaises(env.CaptureEvidenceError):
            self.run_verify(session=session)
        sample = self.step.call_args.kwargs
        self.assertEqual(sample["streams"], [stream.snapshot() for stream in self.capture.streams])
        self.assertEqual(sample["native_path_status"], "tun_doh")
        self.assertEqual(sample["cause"], "capture_incomplete")
        receipt = runner.DesktopReceipt()
        receipt.__enter__()
        receipt.observe_step({"step":"verify", "status":"started"})
        receipt.observe("CC-STEP " + json.dumps({"step":"verify", "status":"sampled", **sample}))
        receipt.observe_step({"step":"verify", "status":"pass"})
        attempt = receipt.checks["verify"][0]
        self.assertEqual(attempt["sample"], sample)
        self.assertEqual(attempt["status"], "incomplete")

    def test_no_owned_desktop_request_has_distinct_cause(self):
        trigger = Mock()
        with self.assertRaises(runner.VerifyEvidenceError) as error:
            runner.verify(self.api, self.obs, "utun8", 9, lambda _: None, on_window=trigger)
        trigger.assert_called_once()
        self.assertIsInstance(trigger.call_args.args[0], (int, float))
        self.assertEqual(error.exception.cause, "claude_sample_missing")
        self.api.switch.assert_called_with(cfg.NORMAL)

    def test_restore_error_overrides_success(self):
        self.api.switch.side_effect = [None, OSError("timeout")]
        with self.assertRaisesRegex(RuntimeError, "恢复未确认"):
            self.run_verify()


class SingBoxTests(unittest.TestCase):
    def test_native_check_all_examples_on_each_platform_and_mode(self):
        try:
            exe = env.binary()
        except ValueError:
            self.skipTest("sing-box 未安装")
        data = example()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sing-box-runtime.json"
            for target in ("Darwin", "Windows"):
                for mode in (cfg.NORMAL, cfg.TEST):
                    for node in data["outbounds"]:
                        with self.subTest(target=target, mode=mode, protocol=node["type"]):
                            data["active"] = node["tag"]
                            config = cfg.build(data, mode, target, 19090, "offline-only",
                                               "utun7" if target == "Darwin" else None,
                                               ["192.0.2.53", "2001:db8::53"] if target == "Darwin" else [])
                            path.write_text(json.dumps(config))
                            result = subprocess.run([exe, "check", "-c", str(path)],
                                                    text=True, capture_output=True, timeout=15)
                            self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()


class NodeImportTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="配置 space ")
        self.addCleanup(folder.cleanup)
        self.dir = Path(folder.name)
        self.path = self.dir / "nodes.json"

    def test_uri_protocols_percent_encoding_ipv6_and_fragments(self):
        rows = [
            ("socks5://user:p%40ss@[::1]:1080#private-name", "socks", 1080),
            ("https://user:p%40ss@proxy.lan", "http", 443),
            ("trojan://p%40ss@node.lan:443?sni=cert.lan", "trojan", 443),
            ("vless://00000000-0000-4000-8000-000000000001@node.lan:443?"
             "security=tls&type=ws&path=%2Fentry&host=cdn.lan", "vless", 443),
        ]
        for link, kind, port in rows:
            with self.subTest(kind=kind):
                node = cfg.parse_node_link(link)
                self.assertEqual(node["type"], kind)
                self.assertEqual(node["server_port"], port)
                self.assertEqual(node["tag"], cfg.IMPORT_TAG)
                self.assertNotIn("private-name", json.dumps(node))
        self.assertEqual(cfg.parse_node_link(rows[0][0])["password"], "p@ss")
        self.assertEqual(cfg.parse_node_link(rows[-1][0])["transport"]["headers"], {"Host":"cdn.lan"})

    def test_shadowsocks_legacy_and_sip002(self):
        import base64
        def enc(s):
            return base64.urlsafe_b64encode(s.encode()).decode().rstrip("=")
        creds = "aes-128-gcm:opaque:secret"
        old = "ss://" + enc(creds + "@node.lan:1234")
        new = "ss://" + enc(creds) + "@node.lan:1234#label"
        self.assertEqual(cfg.parse_node_link(old), cfg.parse_node_link(new))
        self.assertEqual(cfg.parse_node_link(new)["password"], "opaque:secret")

    def test_unsafe_native_options_are_not_copied(self):
        baseline = {"type":"http","server":"node.lan","server_port":443}
        for fields in ({"bind_interface":"xxx"}, {"detour":"direct"},
                       {"tls":{"enabled":True,"certificate_path":"elsewhere"}},
                       {"tls":{"enabled":True,"insecure":True}}, {"headers":{"extra":"secret"}},
                       {"server":"192.0.2.23"}, {"server":"example.invalid"}):
            with self.subTest(field=list(fields)), self.assertRaises(ValueError):
                cfg.safe_candidate({**baseline, **fields})

    def test_invalid_links_redact_credentials_and_reject_subscription(self):
        for link in ("ss://client:secret-key@node.lan:8388?plugin=external",
                     "https://server.lan/subscription?token=secret-key",
                     "socks5://user:secret-key@node.lan:BAD",
                     "trojan://secret-key@node.lan:443?allowInsecure=1"):
            with self.assertRaises(ValueError) as caught:
                cfg.parse_node_link(link)
            self.assertNotIn("secret-key", str(caught.exception))

    def test_file_import_active_first_ignores_placeholder(self):
        nodes = [{"type":"socks","server":host,"server_port":1080,"tag":host}
                 for host in ("older.lan","selected.lan","example.invalid")]
        self.path.write_text(json.dumps({"active":"selected.lan", "outbounds":nodes}))
        result = cfg.import_node_file(self.path)
        self.assertEqual([n["server"] for n in result], ["selected.lan","older.lan"])
        with self.assertRaisesRegex(ValueError, "OpenVPN"):
            cfg.import_node_file(self.dir / "missing.ovpn")

    def test_save_merge_reuse_mode_and_stale_preview(self):
        node = cfg.parse_node_link("socks5://127.0.0.1:1080")
        cfg.save_candidate(self.path, node, None)
        original = self.path.read_bytes()
        self.assertEqual(cfg.select_node(json.loads(original))["server"], "127.0.0.1")
        if sys.platform != "win32":
            self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        with self.assertRaises(ValueError):
            cfg.save_candidate(self.path, node, None)
        obj = json.loads(original)
        obj["expected_timezone"] = "UTC"
        self.path.write_text(json.dumps(obj))
        edited = self.path.read_bytes()
        with self.assertRaises(ValueError):
            cfg.save_candidate(self.path, node, original)
        self.assertEqual(self.path.read_bytes(), edited)
        new = cfg.parse_node_link("socks5://localhost:8081")
        cfg.save_candidate(self.path, new, edited)
        cfg.save_candidate(self.path, new, self.path.read_bytes())
        saved = json.loads(self.path.read_bytes())
        self.assertEqual(saved["expected_timezone"], "UTC")
        self.assertEqual(len(saved["outbounds"]), 2)
        self.assertEqual(cfg.select_node(saved)["server_port"], 8081)
        self.assertEqual(list(self.dir.iterdir()), [self.path])

    def test_final_race_check_preserves_user_edit(self):
        self.path.write_bytes(b'{"outbounds":[]}')
        original = self.path.read_bytes()
        read = cfg._current
        def changed(path):
            value = read(path)
            if changed.seen:
                path.write_bytes(b"external edit")
                return read(path)
            changed.seen = True
            return value
        changed.seen = False
        with patch.object(cfg, "_current", side_effect=changed), self.assertRaises(ValueError):
            cfg.save_candidate(self.path, cfg.parse_node_link("socks5://localhost:1234"), original)
        self.assertEqual(self.path.read_bytes(), b"external edit")
        self.assertEqual(list(self.dir.iterdir()), [self.path])


class VpnOverlayTests(unittest.TestCase):
    def setUp(self):
        self.peer = cfg.VpnPeer(123, "/Applications/Example.app/Contents/MacOS/Example",
                                "udp", "192.0.2.3", 43210, cfg.DOH_IP, 1194)
        self.v4 = [(ipaddress.ip_network(n), dev, flags) for n, dev, flags in (
            ("0.0.0.0/0", "en2", "UGScg"), ("0.0.0.0/1", "utun7", "UGScg"),
            ("128.0.0.0/1", "utun7", "UGSc"), (cfg.DOH_IP + "/32", "en2", "UGSc"))]
        self.v6 = [(ipaddress.ip_network(n), "lo0", "UGRSc") for n in ("2000::/4", "3000::/4", "fc00::/7")]
        self.plan = cfg.VpnPlan("utun7", "en2", (self.peer,), cfg._V4_SPLITS,
                                baseline_routes=tuple((str(n), i, f) for n, i, f in self.v4 + self.v6))
        self.node = dict(type="http", server="127.0.0.1", server_port=43123,
                         username="fixture", password="fixture")

    def test_only_completed_preflight_writes_evidence_when_requested(self):
        identity = runner.runtime.VPNIdentity("utun7", 7, "192.0.2.18", 1)
        with tempfile.TemporaryDirectory() as tmp, patch.object(runner, "ROOT", Path(tmp).resolve()), \
                patch.object(cfg, "vpn_plan", return_value=self.plan), patch.object(runner.runtime, "find_sing_box"), \
                patch.object(env, "probe_node", return_value="192.0.2.56"), \
                patch.object(runner, "ordinary_ipv4", return_value="192.0.2.56"), \
                patch.object(env, "resolver_view", return_value={}), \
                patch.object(env, "default_resolvers", return_value=["192.0.2.53"]), \
                patch.object(runner.socket, "if_nameindex", return_value=[(7, "utun7")]), \
                patch.object(runner, "syntax_check"), patch.object(runner.runtime, "require_vpn"), \
                patch.object(cfg, "check_vpn_transport") as transport, patch("builtins.print"):
            folder = runner.ROOT / "logs"
            runner.vpn_preflight(identity, self.node)
            self.assertFalse(folder.exists())
            transport.side_effect = RuntimeError("original tunnel changed")
            with self.assertRaises(RuntimeError):
                runner.vpn_preflight(identity, self.node, save=True)
            self.assertFalse(folder.exists())
            transport.side_effect = None
            runner.vpn_preflight(identity, self.node, save=True)
            (report,) = folder.glob("health-*.json")
            saved = json.loads(report.read_bytes())
            self.assertIsNotNone(runner.DashboardState.preflight_time(saved))
            for private in ("fixture", identity.address, "192.0.2.56"):
                self.assertNotIn(private, json.dumps(saved))

    def test_narrow_full_tunnel_layout_and_address_conflict(self):
        self.assertEqual(cfg._layout("utun7", self.v4, self.v6), ("en2", {cfg.DOH_IP}))
        with self.assertRaises(ValueError):
            cfg._layout("utun7", self.v4[:2] + self.v4[3:], self.v6)
        with self.assertRaises(ValueError):
            cfg._layout("utun7", self.v4 + [(ipaddress.ip_network("128.0.0.0/2"), "en2", "UGS")], self.v6)
        with self.assertRaises(ValueError):
            cfg._layout("utun7", self.v4, self.v6[1:])
        with self.assertRaises(ValueError):
            cfg._layout("utun7", self.v4, self.v6 + [(ipaddress.ip_network("2001:db8::/48"), "en2", "UGSc")])
        with self.assertRaises(ValueError):
            cfg._layout("utun7", self.v4, [(ipaddress.ip_network("::/0"), "en2", "UGSc")])
        self.assertEqual(cfg._layout("utun7", self.v4, [(ipaddress.ip_network("::/0"), "en0", "UGcg")] + self.v6),
                         ("en2", {cfg.DOH_IP}))
        with self.assertRaises(ValueError):
            cfg._layout("utun7", self.v4, [(ipaddress.ip_network("::/1"), "en0", "UGcg")] + self.v6)
        no_v6 = subprocess.CompletedProcess([], 1, "", "route: writing to routing socket: not in table\n")
        with patch.object(cfg.subprocess, "run", return_value=no_v6) as probe:
            self.assertEqual(cfg._layout("utun7", self.v4, [(ipaddress.ip_network("fe80::/64"), "en2", "UC")]),
                             ("en2", {cfg.DOH_IP}))
        self.assertEqual(probe.call_count, 2)
        active_v6 = subprocess.CompletedProcess([], 0, "interface: en2\n", "")
        with patch.object(cfg.subprocess, "run", return_value=active_v6), self.assertRaises(ValueError):
            cfg._layout("utun7", self.v4, [(ipaddress.ip_network("fe80::/64"), "en2", "UC")])
        occupied = [(ipaddress.ip_network("172.16.0.0/12"), "en2", "UGS")]
        self.assertEqual(cfg._tun_address(["172.19.0.1/30", "10.242.203.1/30"], occupied), "10.242.203.1/30")
        with self.assertRaises(ValueError):
            cfg._tun_address(["172.19.0.1/30"], occupied)
        self.assertEqual(cfg._tun_address(["fdfe:dcba:9876::1/126"], self.v6), "fdfe:dcba:9876::1/126")

    def test_abbreviated_darwin_routes_and_clones(self):
        raw = ("Internet:\nDestination Gateway Flags Netif Expire\n"
               "0/1 gateway UGScg utun7\n128.0/1 gateway UGSc utun7\n"
               "192.0.2.3 link#0 UHLWI en2 !\n127 loopback UCS lo0\n")
        with patch.object(cfg, "_read_route_tool", return_value=raw):
            self.assertEqual([str(n) for n, _, _ in cfg._routes("inet")],
                             ["0.0.0.0/1", "128.0.0.0/1", "127.0.0.0/8"])

    def test_new_overlay_leaves_only_reserved_zero_block_on_previous_vpn(self):
        whole = ipaddress.ip_network("0.0.0.0/0")
        reserved = ipaddress.ip_network("0.0.0.0/8")
        old = list(whole.subnets(new_prefix=2))
        new = list(map(ipaddress.ip_network, self.plan.ipv4_routes))
        self.assertTrue(all(net.prefixlen > 1 and not net.overlaps(reserved) for net in new))
        self.assertEqual(sum(n.num_addresses for n in new), whole.num_addresses - reserved.num_addresses)
        self.assertEqual(list(ipaddress.collapse_addresses(new + [reserved])), [whole])

        def select(table, address):
            routes = self.v4 + [(n, "utun9", "UGS") for n in table]
            return max((n.prefixlen, iface) for n, iface, _ in routes if address in n)[1]
        self.assertEqual(select(old, reserved.network_address), "utun9")
        self.assertEqual(select(new, reserved.network_address), "utun7")
        self.assertEqual(select(new, ipaddress.IPv4Address(self.peer.remote_address)), "en2")
        for net in new:
            for addr in (net.network_address, net.broadcast_address):
                self.assertEqual(select(new, addr), "utun9")

    def test_scope_reads_zero_target_and_fresh_routes_on_both_halves(self):
        good = "interface: utun7\nflags: <UP,GATEWAY,STATIC,PRCLONING>\n"
        clone = "interface: utun7\nflags: <UP,WASCLONED,HOST>\n"
        with patch.object(cfg, "_read_route_tool", side_effect=[good, good, clone, good, good]) as reads, \
                patch.object(cfg.secrets, "randbelow", side_effect=[256, 512, 256]):
            cfg.check_vpn_scope(self.plan, [cfg.DOH_IP, cfg.DOH_IP], table=self.v4)
        expected = ["0.0.0.0", cfg.DOH_IP, "64.0.1.0", "64.0.2.0", "128.0.1.0"]
        self.assertEqual(reads.call_args_list, [
            call("/sbin/route", "-n", "get", "-inet", "-ifscope", self.plan.interface, dst) for dst in expected])

    def test_scope_fails_closed_on_shadow_wrong_interface_reject_cache_or_missing_output(self):
        shadow = self.v4 + [(ipaddress.ip_network("0.0.0.0/2"), "utun9", "UGS")]
        good = "interface: utun7\nflags: <UP,GATEWAY>\n"
        clone = "interface: utun7\nflags: <UP,HOST,WASCLONED>\n"
        scenarios = [
            (shadow, [], "scope_mismatch"),
            (self.v4[:2] + self.v4[3:], [], "scope_mismatch"),
            (self.v4, [good, good.replace("utun7", "en2")], "scope_mismatch"),
            (self.v4, [""], "scoped_unreachable"),
            (self.v4, [good, good.replace("UP", "UP,REJECT")], "scoped_unreachable"),
            (self.v4, [good, good.replace("UP", "UP,BLACKHOLE")], "scoped_unreachable"),
            (self.v4, [good] + [clone] * 6, "scoped_unreachable"),
        ]
        for table, results, cause in scenarios:
            with self.subTest(results=results, cause=cause), patch.object(cfg, "_read_route_tool", side_effect=results), \
                    self.assertRaises(cfg.VpnScopeError) as caught:
                cfg.check_vpn_scope(self.plan, table=table)
            self.assertEqual(caught.exception.cause, cause)

    def test_distinct_physical_socket_and_utun_controller_must_match(self):
        nettop = (",interface,state,\nExample.123,,,\n"
                  f"udp4 {self.peer.local_address}:43210<->{self.peer.remote_address}:1194,en2,,\n")
        def run(*args):
            if args[0].endswith("lsof"):
                if "-Fp" in args:
                    return "p123\n"
                return "p123\nn[ctl com.apple.net.utun_control id 5 unit 8]\n"
            return nettop
        with patch.object(cfg, "_selected_interface", return_value="en2"), \
                patch.object(env, "pid_path", return_value=self.peer.path), \
                patch.object(cfg, "_read_route_tool", side_effect=run):
            self.assertEqual(cfg._outer_peers("utun7", "en2", {cfg.DOH_IP}), (self.peer,))
            with self.assertRaises(ValueError):
                cfg._outer_peers("utun6", "en2", {cfg.DOH_IP})
        with patch.object(cfg, "_selected_interface", return_value="utun8"), self.assertRaises(ValueError):
            cfg._outer_peers("utun7", "en2", {cfg.DOH_IP})

    def test_both_policies_use_only_the_generated_node_for_dns_and_claude(self):
        core = None
        try:
            core = env.binary()
        except ValueError:
            pass
        for mode in (cfg.NORMAL, cfg.TEST):
            conf = cfg.build_vpn(self.node, mode, 9090, "fixture", "utun9", [], self.plan)
            node, other = conf["outbounds"]
            self.assertEqual((node["bind_interface"], other["bind_interface"]), ("lo0", "utun7"))
            self.assertEqual(conf["dns"]["final"], "node-dns")
            self.assertEqual([s.get("detour") for s in conf["dns"]["servers"]], [cfg.NODE])
            self.assertEqual(conf["route"]["default_domain_resolver"], "node-dns")
            rules = conf["route"]["rules"]
            active = next(i for i, r in enumerate(rules) if r.get("outbound") == cfg.NODE)
            self.assertTrue(any(r.get("network") == "udp" and r.get("action") == "reject"
                                and r.get("process_path_regex") == [cfg.PATH_RULE] for r in rules[:active]))
            self.assertTrue(any(r.get("ip_version") == 6 and r.get("action") == "reject" for r in rules[:active]))
            self.assertEqual(conf["inbounds"][0]["route_address"], list(cfg._V4_SPLITS + cfg._V6_SPLITS))
            if core:
                runner.syntax_check(core, conf, None)
        for bad in [{**self.node, "server": "localhost"}, {**self.node, "username": ""}, {**self.node, "detour": "direct"}]:
            with self.assertRaises(ValueError):
                cfg.build_vpn(bad, cfg.NORMAL, 9090, "fixture", "utun9", [], self.plan)
        for bad_dns in ([cfg.DOH_IP], ["::1"]):
            with self.assertRaises(ValueError):
                cfg.build_vpn(self.node, cfg.NORMAL, 9090, "fixture", "utun9", bad_dns, self.plan)

    def test_overlay_readback_does_not_accept_new_or_missing_routes(self):
        def routing(family):
            original, splits = (self.v4, cfg._V4_SPLITS) if family == "inet" else (self.v6, cfg._V6_SPLITS)
            return original + [(ipaddress.ip_network(n), "utun9", "UGS") for n in splits]
        with patch.object(cfg, "_routes", side_effect=routing), patch.object(cfg, "_selected_interface", return_value="utun9") as selected, \
                patch.object(cfg, "check_vpn_scope") as scope, \
                patch.object(cfg, "check_vpn_transport") as peers:
            cfg.check_vpn_overlay(self.plan, "utun9")
            peers.assert_called_once_with(self.plan)
            scope.assert_called_once_with(self.plan, table=routing("inet"))
            probes = [entry.args[0] for entry in selected.call_args_list]
            self.assertEqual(len(probes), len(cfg._V4_SPLITS + cfg._V6_SPLITS))
            for probe, prefix in zip(probes, cfg._V4_SPLITS + cfg._V6_SPLITS):
                self.assertIn(ipaddress.ip_address(probe), ipaddress.ip_network(prefix))
        for tables in [self.v4, routing("inet") + [(ipaddress.ip_network("198.51.100.0/24"), "en2", "UGS")]]:
            with patch.object(cfg, "_routes", return_value=tables), patch.object(cfg, "_selected_interface", return_value="utun9"), \
                    patch.object(cfg, "check_vpn_scope"), \
                    self.assertRaises(RuntimeError):
                cfg.check_vpn_overlay(self.plan, "utun9")


class ClaudeTargetProbeTests(unittest.TestCase):
    valid = b"h=claude.ai\nip=1.1.1.1\nloc=US\n"

    def sample(self, raw, status=200, media="text/plain; charset=UTF-8", error=None):
        import os
        real_context = env.ssl.create_default_context()
        records = [(env.socket.AF_INET, env.socket.SOCK_STREAM, 6, "", ("1.1.1.1", 443))]
        with patch.dict(os.environ, {"https_proxy": "http://user:secret@proxy.invalid"}), \
                patch.object(env.socket, "getaddrinfo", return_value=records) as resolve, \
                patch.object(env.socket, "socket") as sock_ctor, \
                patch.object(env.ssl, "create_default_context", return_value=real_context), \
                patch.object(real_context, "wrap_socket", return_value=Mock()) as wrap, \
                patch.object(env.http.client, "HTTPSConnection") as constructor:
            connection = constructor.return_value
            response = connection.getresponse.return_value
            response.status = status
            response.getheader.return_value = media
            response.read.return_value = raw
            if error is not None:
                connection.getresponse.side_effect = error
            result = env.claude_target_probe()
            resolve.assert_called_once_with("claude.ai", 443, type=env.socket.SOCK_STREAM)
            sock_ctor.return_value.connect.assert_called_once_with(("1.1.1.1", 443))
            wrap.assert_called_once_with(sock_ctor.return_value, server_hostname="claude.ai")
            args, kwargs = constructor.call_args
            self.assertEqual(args, ("claude.ai",))
            self.assertTrue(kwargs["context"].check_hostname)
            self.assertEqual(kwargs["context"].verify_mode, env.ssl.CERT_REQUIRED)
            self.assertGreater(kwargs["timeout"], 0)
            connection.request.assert_called_once()
            path, request = connection.request.call_args
            self.assertEqual(path, ("GET", "/cdn-cgi/trace"))
            self.assertEqual(set(request["headers"]), {"User-Agent", "Accept", "Cache-Control"})
            if response.read.called:
                response.read.assert_called_once_with(8193)
            connection.close.assert_called_once_with()
            self.assertNotIn("secret", json.dumps(result))
            self.assertIsNotNone(env.datetime.datetime.fromisoformat(result["at_utc"]).utcoffset())
            self.assertIn("体检进程", result["scope"])
            self.assertEqual(result["source"], "claude.ai/cdn-cgi/trace")
            return result

    def test_reads_public_address_and_region_from_claude_only(self):
        for ip in ("1.1.1.1", "2606:4700:4700::1111"):
            with self.subTest(ip=ip):
                result = self.sample(self.valid.replace(b"1.1.1.1", ip.encode()))
                self.assertEqual((result["status"], result["ip"], result["region"]), ("ok", ip, "US"))

    def test_wrong_target_private_ip_and_invalid_body_are_rejected(self):
        for body in (b"x" * 8193, self.valid + b"ip=8.8.8.8", self.valid + b"loc=XX",
                     self.valid.replace(b"claude.ai", b"other.invalid"), self.valid.replace(b"US", b""),
                     self.valid.replace(b"1.1.1.1", b"10.0.0.1"), self.valid.replace(b"1.1.1.1", b"ff00::1"),
                     self.valid.replace(b"1.1.1.1", b"2001:4860::1%en0"), self.valid + b"\xff"):
            with self.subTest(body=body[:50]):
                result = self.sample(body)
                self.assertEqual((result["status"], result["ip"], result["region"]), ("invalid_reply", None, None))
        self.assertEqual(self.sample(self.valid, media="text/html")["status"], "invalid_reply")

    def test_redirect_http_error_tls_failure_and_timeout_do_not_produce_data(self):
        for status, error, expected in ((302, None, "unavailable"), (403, None, "unavailable"),
                                        (200, env.socket.timeout(), "timeout"),
                                        (200, env.ssl.SSLError("secret"), "unavailable")):
            with self.subTest(status=status, error=type(error).__name__):
                result = self.sample(self.valid, status=status, error=error)
                self.assertEqual((result["status"], result["ip"], result["region"]), (expected, None, None))

    def test_stalled_system_dns_respects_wall_deadline_without_a_late_request_or_retry(self):
        import threading
        import time
        release = threading.Event()
        started = threading.Event()

        def blocked(*args, **kwargs):
            started.set()
            release.wait(2)
            return [(env.socket.AF_INET, env.socket.SOCK_STREAM, 6, "", ("1.1.1.1", 443))]

        with patch.object(env, "_TARGET_PROBE_SECONDS", 0.10), \
                patch.object(env.socket, "getaddrinfo", side_effect=blocked) as resolve, \
                patch.object(env.socket, "socket") as connect, patch.object(env.http.client, "HTTPSConnection") as send:
            try:
                began = time.monotonic()
                self.assertEqual(env.claude_target_probe()["status"], "timeout")
                self.assertTrue(started.is_set())
                self.assertLess(time.monotonic()-began, 1.0)
                self.assertEqual(env.claude_target_probe()["status"], "timeout")
            finally:
                release.set()
            self.assertTrue(env._TARGET_PROBE_LOCK.acquire(timeout=1))
            env._TARGET_PROBE_LOCK.release()
            resolve.assert_called_once()
            connect.assert_not_called()
            send.assert_not_called()


class SameBridgeStartupTests(unittest.TestCase):
    """Exercise both sides of the pre-TUN handoff using synthetic identities and packets."""
    def setUp(self):
        self.node = {"password": "fixture-owner-secret", "server": "127.0.0.1", "server_port": 12345}
        self.identity = object()
        self.session = runner.VPNSession(self.identity, object(), self.node, "fixture baseline")
        self.audit = Mock()
        self.bridge = [{"stage": s, "result": "ok", "elapsed_ms": 1} for s in runner.runtime.BRIDGE_STAGES]
        self.audit.snapshot.side_effect = lambda role: self.bridge
        self.compare = runner.BridgeComparison(self.identity, {"node":self.node, "egress":self.session.egress}, self.audit)
        self.outcomes = {}
        self.roles = []
        self.channels = []
        for patcher in [
                patch.object(self.session, "check_owner"),
                patch.object(runner.runtime, "require_vpn"),
                patch.object(runner.runtime, "find_sing_box", return_value="fixture"),
                patch.object(env, "probe_node", side_effect=self.probe),
                patch.object(runner, "comparison_exchange", side_effect=self.exchange),
                patch("builtins.print")]:
            patcher.start()
            self.addCleanup(patcher.stop)

    def exchange(self, message, _):
        self.channels.append(message)
        return self.compare.reply(message)

    def probe(self, node, exe, *, trace, deadline):
        role = node["password"].split(".")[0]
        self.roles.append(role)
        self.assertEqual(node["server_port"], self.node["server_port"])
        self.assertGreater(deadline, runner.time.monotonic())
        for phase in env.PROBE_PHASES:
            code = self.outcomes.get(role, {}).get(phase, "ok")
            trace.append({"phase":phase, "status":"ok" if code == "ok" else "failed", "code":code, "elapsed_ms":1})
            if code != "ok":
                raise env.ProbeError(phase,code)
        return self.outcomes.get(role, {}).get("egress", self.session.egress)

    def test_three_roles_share_one_bridge_and_admission_requires_both_traces(self):
        runner.worker_bridge_comparison(self.session, "fixture")
        self.assertEqual(self.roles, list(runner._ARM_ROLES))
        result = self.compare.summary()
        self.assertEqual(result["status"], "pass")
        self.assertIsNone(result["first_failure"])
        self.assertTrue(all(runner.runtime.bridge_trace_passed(arm["bridge"]) for arm in result["arms"]))
        self.assertNotIn(self.node["password"], json.dumps(result) + repr(self.channels))
        self.assertNotIn("password", repr(self.channels))
        with self.assertRaises(ValueError):
            self.compare.reply("begin")

    def test_recovered_user_control_cannot_overwrite_admin_timeout(self):
        self.outcomes["admin"] = {"proxy_connect":"timeout"}
        with self.assertRaisesRegex(RuntimeError, "TUN 未启动"):
            runner.worker_bridge_comparison(self.session, "fixture")
        self.assertEqual(self.roles, list(runner._ARM_ROLES))
        summary = self.compare.summary()
        self.assertEqual((summary["status"], summary["first_failure"]), ("fail", "admin"))
        self.assertEqual([arm["status"] for arm in summary["arms"]], ["pass", "fail", "pass"])

    def test_observed_bridge_tls_error_ends_start_and_remains_distinguishable(self):
        self.outcomes["admin"] = {"target_tls":"reset"}
        self.audit.snapshot.side_effect = lambda role: (self.bridge if role != "admin" else
            [self.bridge[0], dict(self.bridge[1], result="tls_error")])
        with self.assertRaises(RuntimeError):
            runner.worker_bridge_comparison(self.session, "fixture")
        failed = self.compare.summary()["arms"][-1]
        self.assertEqual((failed["phase"], failed["code"]), ("bridge_doh", "tls_error"))
        self.assertEqual(failed["trace"][-1]["code"], "reset")
        self.assertEqual(self.roles, ["user_before", "admin"])

    def test_user_exit_mismatch_stops_before_administrative_probe(self):
        self.outcomes["user_before"] = {"egress":"different"}
        with self.assertRaises(RuntimeError):
            runner.worker_bridge_comparison(self.session, "fixture")
        self.assertEqual(self.roles, ["user_before"])
        self.assertEqual(self.compare.summary()["arms"][0]["code"], "exit_mismatch")

    def test_missing_authenticated_bridge_evidence_blocks_even_with_matching_ip(self):
        self.audit.snapshot.side_effect = lambda role: []
        with self.assertRaises(RuntimeError):
            runner.worker_bridge_comparison(self.session, "fixture")
        self.assertEqual(self.roles, ["user_before"])
        self.assertEqual(self.compare.summary()["status"], "fail")

    def test_malformed_worker_data_never_reaches_disk_or_admission(self):
        self.compare.reply("begin")
        reply = self.compare.reply('result {"trace":["fixture-secret"]}')
        self.assertEqual(reply, {"next": "halt"})
        self.assertNotIn("fixture-secret", json.dumps(self.compare.summary()))
        self.assertEqual(self.compare.summary()["first_failure"], "admin")


class CurrentDesktopReportTests(unittest.TestCase):
    def test_preflight_is_a_timestamped_historical_observation(self):
        base = {"kind": "macos_existing_vpn_preflight", "version": runner.VERSION,
                "ipv4_https_and_ordinary_egress_match": True, "outer_transport_verified": True,
                "original_vpn_scoped_routes_verified": True, "syntax_checked": [cfg.NORMAL, cfg.TEST],
                "at_utc": "2020-02-03T04:05:06.120+00:00", "interface": "private-fixture"}
        with tempfile.TemporaryDirectory() as tmp, patch.object(runner, "ROOT", Path(tmp).resolve()), \
                patch.object(runner.platform, "system", return_value="Darwin"):
            model = runner.DashboardState()
            history = model.logs()
            for i, diff in enumerate(({"version": "old"}, {"outer_transport_verified": 1},
                                      {"ipv4_https_and_ordinary_egress_match": False},
                                      {"original_vpn_scoped_routes_verified": None},
                                      {"syntax_checked": [cfg.NORMAL, cfg.NORMAL]},
                                      {"at_utc": "2020-02-03"}, {"at_utc": "2020-02-31T00:00:00Z"},
                                      {"at_utc": "2999-01-01T00:00:00Z"})):
                (history / f"health-20200203T040507Z-{i}.json").write_text(json.dumps({**base, **diff}))
            self.assertIsNone(model.state()["vpn_preflight"])
            # Multiple runs can be saved within one second; filenames use random suffixes.
            (history / "health-20200203T040506Z-aaa.json").write_text(json.dumps(base))
            older = {**base, "at_utc": "2020-02-03T04:05:06Z"}
            (history / "health-20200203T040506Z-zzz.json").write_text(json.dumps(older))
            for i in range(100):
                (history / f"health-20200206T120000Z-{i}.json").write_text('{"kind":"health"}')
            state = model.state()
            self.assertEqual(state["vpn_preflight"], {"status": "pass", "at_utc": "2020-02-03T04:05:06.120000+00:00"})
            self.assertIsNone(state["assessment"])
            self.assertEqual(len(state["history"]), 100)
            self.assertEqual(state["vpn_preflight"], model.state()["vpn_preflight"])
    def test_dashboard_binds_exact_report_across_overlapping_versions(self):
        reports = {
            "old": {"kind":"macos_desktop_execution","version":"old"},
            "own": {"kind":"macos_desktop_execution","version":runner.VERSION,"phase":"exited_before_ready"}}
        model = runner.DashboardState()
        with patch.object(model, "reports", return_value=(None, reports["old"], [])), \
                patch.object(model, "report", side_effect=reports.__getitem__):
            self.assertEqual(model.state()["assessment_scope"], "history")
            model.start_job = {"status":"running"}
            self.assertIsNone(model.state()["assessment"])
            model.start_receipt = "old"
            self.assertIsNone(model.state()["assessment"])
            model.start_receipt = "own"
            self.assertEqual(model.state()["assessment_scope"], "current")
            self.assertEqual(model.state()["assessment"], reports["own"])


class BridgePipeTests(unittest.TestCase):
    @unittest.skipIf(sys.platform == "win32", "macOS worker uses POSIX anonymous pipes")
    def test_worker_can_only_continue_after_parent_reads_and_admits_same_session(self):
        import contextlib
        import threading
        import time
        from types import SimpleNamespace
        node = {"password":"only-on-stdin-fixture", "server":"127.0.0.1", "server_port":12345}
        payload = {"node":node, "egress":"baseline"}
        bridge = Mock()
        bridge.snapshot.return_value = [{"stage":key,"result":"ok","elapsed_ms":1} for key in runner.runtime.BRIDGE_STAGES]
        comparison = runner.BridgeComparison(object(), payload, bridge)
        def probe(_node, _exe, *, trace, deadline):
            self.assertGreater(deadline, time.monotonic())
            trace.extend({"phase":key,"code":"ok","status":"ok","elapsed_ms":0} for key in env.PROBE_PHASES)
            return "baseline"
        with contextlib.ExitStack() as stack:
            def pipe():
                r, w = runner.os.pipe()
                return (stack.enter_context(runner.os.fdopen(r, "r")),
                        stack.enter_context(runner.os.fdopen(w, "w")))
            requests, post = pipe()
            instructions, reply = pipe()
            def deliver(line, **_):
                if line.startswith("CC-COMPARE "):
                    post.write(line + "\n")
                    post.flush()
            def supervise():
                for _ in range(2):
                    line = requests.readline()
                    if not line:
                        return
                    runner.answer_comparison(comparison, line, reply)
            stack.enter_context(patch.object(runner.sys, "stdin", instructions))
            stack.enter_context(patch.object(env, "probe_node", side_effect=probe))
            stack.enter_context(patch.object(runner.runtime, "require_vpn"))
            stack.enter_context(patch.object(runner.runtime, "find_sing_box", return_value="fixture"))
            stack.enter_context(patch("builtins.print", side_effect=deliver))
            # An unexpected protocol regression must end a test promptly.
            stack.enter_context(patch.object(runner,"_COMPARISON_SECONDS",3))
            thread = threading.Thread(target=supervise, daemon=True)
            thread.start()
            try:
                session = SimpleNamespace(node=node, egress="baseline", check_owner=Mock())
                runner.worker_bridge_comparison(session,"fixture")
            finally:
                post.close()
                thread.join(4)
            self.assertFalse(thread.is_alive())
            self.assertEqual(comparison.summary()["status"], "pass")


class WindowsVpnConfigTests(unittest.TestCase):
    def setUp(self):
        from types import SimpleNamespace
        self.vpn = SimpleNamespace(name="现有隧道 Example", address="10.8.0.2",
                                   tun_addresses=("172.19.0.1/30", "fdfe:dcba:9876::1/126"),
                                   resolvers=("10.8.0.1", "fd00::53"), outer_addresses=("192.0.2.1",))

    def build(self, mode=cfg.NORMAL):
        return cfg.build_windows_vpn(mode, 19090, "fixture", "ClaudeCare", self.vpn)

    def test_only_pinned_dialers_even_for_non_claude_and_dns(self):
        for mode in (cfg.NORMAL, cfg.TEST):
            config = self.build(mode)
            self.assertEqual(config["experimental"]["clash_api"]["default_mode"], mode)
            self.assertEqual(config["route"]["final"], "vpn-default")
            self.assertEqual(config["outbounds"], [
                {"tag": tag, "type": "direct", "bind_interface": self.vpn.name, "inet4_bind_address": self.vpn.address}
                for tag in (cfg.NODE, "vpn-default")
            ])
            dns = config["dns"]
            self.assertEqual([s["tag"] for s in dns["servers"]], ["vpn-dns"])
            self.assertEqual(dns["final"], config["route"]["default_domain_resolver"])
            self.assertEqual(dns["final"], "vpn-dns")
            self.assertEqual(dns["strategy"], "ipv4_only")
            self.assertTrue(dns["disable_cache"])
            server = dns["servers"][0]
            self.assertEqual((server["type"], server["detour"], server["server"]), ("https", "vpn-default", cfg.DOH_IP))
            self.assertTrue(server["tls"]["enabled"])
            self.assertFalse(server["tls"].get("insecure"))
            self.assertEqual(dns["rules"], [
                {"process_name": ["Claude.exe"], "clash_mode": cfg.NORMAL, "action": "route", "server": "vpn-dns"},
                {"process_name": ["Claude.exe"], "action": "reject"},
            ])

    def test_claude_reject_evidence_ipv6_and_unknown_mode_fail_closed(self):
        config = self.build()
        rules = config["route"]["rules"]
        self.assertEqual(rules[:4], [
            {"protocol": "dns", "action": "hijack-dns"}, {"port": 53, "action": "hijack-dns"},
            {"inbound": ["isolated"], "action": "sniff"}, {"protocol": "dns", "action": "hijack-dns"},
        ])
        app = {"process_name": ["Claude.exe"]}
        self.assertEqual([r for r in rules if "process_name" in r], [
            {**app, "clash_mode": cfg.TEST, "network": "tcp", "port": 443, "action": "reject"},
            {**app, "clash_mode": cfg.TEST, "action": "reject"},
            {**app, "clash_mode": cfg.NORMAL, "action": "route", "outbound": cfg.NODE},
            {**app, "action": "reject"},
        ])
        active = next(i for i, rule in enumerate(rules) if rule.get("outbound") == cfg.NODE)
        self.assertIn({"ip_version": 6, "action": "reject"}, rules[:active])
        self.assertIn({"process_path_regex": [".+"], "invert": True, "action": "reject"}, rules)
        # Existing lifecycle code discovers its log evidence using this rule.
        self.assertIsNotNone(runner.Observations(config).reject)

    def test_custom_tun_routes_and_existing_outer_exception(self):
        tun = self.build()["inbounds"][0]
        self.assertTrue(tun["auto_route"] and tun["strict_route"])
        self.assertEqual(tun["address"], list(self.vpn.tun_addresses))
        self.assertEqual(tun["route_address"], [
            "0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/2",
            "::/2", "4000::/2", "8000::/2", "c000::/2", "10.8.0.1/32", "fd00::53/128",
        ])
        self.assertNotIn(self.vpn.outer_addresses[0] + "/32", tun["route_address"])

    def test_rejects_conflicting_or_unusable_bindings_and_resolvers(self):
        for key, value in [
            ("name", "claudecare"), ("name", "bad\nname"), ("address", "0.0.0.0"),
            ("address", "127.0.0.1"), ("address", "169.254.23.5"), ("address", "224.1.1.1"),
            ("address", "172.19.0.2"), ("address", "::1"),
            ("tun_addresses", ("203.0.113.1/30", "fd00::1/126")),
            ("tun_addresses", ("172.19.0.2/30", "fd00::1/126")),
            ("tun_addresses", ("172.19.0.1/30", "2001:db8::1/126")),
            ("resolvers", ("127.0.0.1",)), ("resolvers", ("fe80::1%12",)),
            ("resolvers", ("172.19.0.2",)), ("resolvers", (self.vpn.address,)),
            ("resolvers", self.vpn.outer_addresses), ("outer_addresses", (cfg.DOH_IP,)),
        ]:
            with self.subTest(key=key, value=value), patch.object(self.vpn, key, value):
                with self.assertRaises(ValueError):
                    self.build()
        with self.assertRaises(ValueError):
            self.build("unrecognized-mode")

    def test_real_sing_box_check_both_modes(self):
        try:
            exe = env.binary()
        except ValueError:
            self.skipTest("未安装 sing-box")
        for mode in (cfg.NORMAL, cfg.TEST):
            with self.subTest(mode=mode):
                runner.syntax_check(exe, self.build(mode), None)
