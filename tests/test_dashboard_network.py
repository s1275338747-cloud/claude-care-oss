"""GPT-002/T09：工作台的接入方式识别、选择与启动门控。

这一组测试只覆盖离线可证的契约：识别结果可序列化、选择必须确认、
未验收的引擎在入口处被拒绝且不回馈成静默回退。
"""

import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))

import net_platform as net
import network_adapters as adapters
import runner


class FixturePlatform(net.Platform):
    name = "fixture"
    status = "SIMULATED"

    def __init__(self, routes=None, interfaces=(), proxy=None):
        super().__init__(run=lambda *a, **k: None)
        self._routes = dict(routes or {})
        self._interfaces = list(interfaces)
        self._proxy = proxy or net.SystemProxy(source="")

    def interfaces(self):
        return list(self._interfaces)

    def route_interface(self, target):
        return self._routes.get(target)

    def system_proxy(self):
        return self._proxy


def tunnel_platform():
    return FixturePlatform(
        routes={"1.1.1.1": "utun4", "9.9.9.9": "utun4"},
        interfaces=[net.Interface("utun4", 23, ("10.8.0.6",), True, True, "tunnel")])


def proxy_platform():
    return FixturePlatform(
        proxy=net.SystemProxy(http={"enabled": True, "host": "127.0.0.1", "port": 7890},
                              https={"enabled": True, "host": "127.0.0.1", "port": 7890},
                              source="fixture"))


def make_state(platform_obj, probe=None):
    state = runner.DashboardState()
    state._platform = platform_obj
    state._probe = probe
    return state


class SnapshotTests(unittest.TestCase):
    def test_snapshot_is_json_safe_and_names_a_recommendation(self):
        view = runner.network_snapshot(platform_obj=tunnel_platform(),
                                       probe=lambda host, port: True)
        json.dumps(view)  # 工作台直接把它塞进 /api/state
        self.assertEqual(view["recommended"]["kind"], "tunnel")
        self.assertIn(view["recommended"]["status"], ("SIMULATED", "VERIFIED", "PARTIAL"))
        self.assertTrue(view["scanned_at_utc"].endswith("Z"))

    def test_text_report_never_claims_verification(self):
        view = runner.network_snapshot(platform_obj=tunnel_platform(),
                                       probe=lambda host, port: True)
        text = runner.network_report(view)
        self.assertIn("只读", text)
        self.assertNotIn("已验证通过", text)


class SelectionTests(unittest.TestCase):
    def test_unscanned_state_offers_no_start(self):
        state = make_state(tunnel_platform())
        block = state.network_block()
        self.assertEqual(block["status"], "not_scanned")
        self.assertFalse(block["startable"])
        self.assertEqual(block["candidates"], [])

    def test_scan_then_select_tunnel_enables_the_tunnel_engine(self):
        state = make_state(tunnel_platform())
        state.scan_network(force=True)
        block = state.network_block()
        self.assertEqual(block["status"], "scanned")
        state.select_network("tunnel")
        self.assertEqual(state.engine, "tun")
        self.assertTrue(state.network_block()["startable"])

    def test_proxy_selection_stays_blocked_with_a_reason(self):
        state = make_state(proxy_platform(), probe=lambda host, port: True)
        state.scan_network(force=True)
        state.select_network("proxy")
        block = state.network_block()
        self.assertEqual(state.engine, "app_proxy")
        self.assertFalse(block["startable"])
        self.assertIn("实机验收", block["blocked_reason"])

    def test_unknown_kind_is_refused_instead_of_guessed(self):
        state = make_state(tunnel_platform())
        state.scan_network(force=True)
        with self.assertRaises(ValueError):
            state.select_network("clash")
        with self.assertRaises(ValueError):
            state.select_network("TUNNEL ")
        self.assertFalse(state.selected["confirmed"])

    def test_nothing_detected_marks_unsupported_and_blocks(self):
        state = make_state(FixturePlatform())
        state.scan_network(force=True)
        block = state.network_block()
        kinds = [row["kind"] for row in block["candidates"]]
        self.assertIn("unsupported", kinds)
        self.assertEqual(block["recommended"]["kind"], "unsupported")
        with self.assertRaises(ValueError):
            state.select_network("unsupported")


class ActionContractTests(unittest.TestCase):
    def test_scan_action_is_read_only_and_needs_no_confirmation(self):
        state = make_state(tunnel_platform())
        state.action({"action": "network_scan"})
        self.assertEqual(state.network_block()["status"], "scanned")

    def test_select_action_requires_page_confirmation(self):
        state = make_state(tunnel_platform())
        state.action({"action": "network_scan"})
        with self.assertRaises(ValueError):
            state.action({"action": "network_select", "kind": "tunnel"})
        state.action({"action": "network_select", "kind": "tunnel", "confirmed": True})
        self.assertEqual(state.selected["kind"], "tunnel")

    def test_start_is_refused_for_an_unverified_engine(self):
        state = make_state(proxy_platform(), probe=lambda host, port: True)
        state.action({"action": "network_scan"})
        state.action({"action": "network_select", "kind": "proxy", "confirmed": True})
        with self.assertRaises(ValueError) as caught:
            state.action({"action": "start", "confirmed": True})
        self.assertIn("尚未通过实机验收", str(caught.exception))

    def test_unknown_action_still_rejected(self):
        state = make_state(tunnel_platform())
        with self.assertRaises(ValueError):
            state.action({"action": "network_magic"})


class ConnectionBindingTests(unittest.TestCase):
    def test_preflight_rechecks_before_edits_and_does_not_silently_reset(self):
        holder = tunnel_platform()
        model = make_state(holder)
        model.select_network("tunnel")
        model.plan = {"id": "current"}
        model.edits = ["would-edit"]
        binding = model.selected_binding
        holder._interfaces = [net.Interface("utun4", 23, ("10.8.0.6",), True, True, "tunnel", 42)]
        with patch.object(runner.threading, "Thread") as thread, self.assertRaisesRegex(ValueError, "变化"):
            model.action({"action":"start", "confirmed":True, "apply_plan_id":"current", "network_binding":binding})
        thread.assert_not_called()
        self.assertTrue(model.network_block()["invalidated"])
        self.assertFalse(model.network_block()["startable"])
        model.action({"action":"network_reset"})
        self.assertFalse(model.network_block()["blocked_reason"])
        self.assertFalse(model.selected["confirmed"])

    def test_failed_refresh_forgets_the_previous_snapshot_and_blocks(self):
        model = make_state(tunnel_platform())
        model.select_network("tunnel")
        with patch.object(runner, "network_snapshot", side_effect=OSError("offline")):
            model.scan_network(force=True)
        self.assertIsNone(model.network)
        self.assertTrue(model.network_block()["blocked_reason"])
        self.assertFalse(model.network_block()["startable"])

    def test_manual_input_is_local_only_and_does_not_set_selection(self):
        seen = []
        model = make_state(tunnel_platform(), lambda host,port:seen.append((host,port)) or True)
        for bad in ({"port":True},{"port":0},{"port":"1234"},{"port":65536},{"port":1234,"host":"external.invalid"}):
            with self.assertRaises(ValueError):
                model.action({"action":"network_manual","mode":"http", **bad})
        self.assertFalse(seen)
        model.action({"action":"network_manual","mode":"socks5","port":7890})
        self.assertEqual(seen,[("127.0.0.1",7890)])
        self.assertIn("尚未验证",model.network_block()["manual_result"])
        model.action({"action":"network_manual","mode":"interface","interface":"utun4"})
        self.assertIn("核对活动",model.network_block()["manual_result"])
        self.assertFalse(model.selected["confirmed"])

    def test_no_automatic_remote_dial_and_no_private_host_in_dashboard(self):
        holder = proxy_platform()
        holder._proxy.https["host"] = "private.example"
        with patch.object(adapters.Adapter, "_tcp_probe") as probe:
            report = runner.network_snapshot(platform_obj=holder)
            probe.assert_not_called()
        self.assertNotIn("private.example",json.dumps(report))

    def test_stale_page_and_selection_while_running_are_refused(self):
        model = make_state(tunnel_platform())
        with self.assertRaises(ValueError):
            model.action({"action":"network_select","kind":"tunnel","confirmed":True,"binding":"stale"})
        model.select_network("tunnel")
        with self.assertRaisesRegex(ValueError,"接入方式已改变"):
            model.action({"action":"start","confirmed":True})
        model.job["status"] = "running"
        for op in ("network_select","network_reset","network_scan","network_manual"):
            with self.assertRaises(ValueError):
                model.action({"action":op,"confirmed":True})
        self.assertTrue(model.selected["confirmed"])

    def test_windows_dashboard_uses_the_common_native_tunnel_snapshot(self):
        from types import SimpleNamespace
        vpn = SimpleNamespace(name="隧道 甲",index=4,address="10.8.0.1",guid="guid-test")
        holder = net.WindowsPlatform(run=lambda argv:SimpleNamespace(stdout=""))
        with patch.object(runner.runtime, "win_vpn_discover",return_value=vpn):
            model = make_state(holder)
            model.select_network("tunnel")
            runner.require_binding(model.selected_binding,vpn)
            vpn.guid="different"
            with self.assertRaises(RuntimeError):
                runner.require_binding(model.selected_binding,vpn)
        self.assertNotIn("10.8.0.1",json.dumps(model.network_block()))

    def test_selected_tunnel_skips_saved_and_discovered_nodes(self):
        import os
        vpn = runner.runtime.VPNIdentity("utun4",23,"10.8.0.6",23)
        model = make_state(tunnel_platform())
        model.select_network("tunnel")
        with patch.dict(os.environ, {"CLAUDE_CARE_TUNNEL_ID":model.selected_binding}), \
                patch.object(runner.platform,"system",return_value="Darwin"), \
                patch.object(runner.runtime,"current_vpn",return_value=vpn), \
                patch.object(runner.runtime,"find_sing_box",return_value="fixture"), \
                patch.object(runner,"existing_node") as saved, \
                patch.object(runner.runtime,"discover_nodes") as discovered:
            self.assertEqual(runner.setup_nodes(ready=True, offer_vpn=True, graphical=True),vpn)
            saved.assert_not_called()
            discovered.assert_not_called()
            os.environ["CLAUDE_CARE_TUNNEL_ID"]="0"*64
            with self.assertRaisesRegex(RuntimeError,"已中止"):
                runner.setup_nodes(ready=True,offer_vpn=True,graphical=True)

    def test_live_window_verdict_and_recovery_do_not_overwrite_each_other(self):
        progress = {"kind":"macos_desktop_progress","version":runner.VERSION,"workflow":"one_click",
                    "checks":{"verify":{"status":"fail"},"stop":{"status":"incomplete"}}}
        state = runner.protection_status(scope="pending",progress=progress)
        self.assertEqual(state["acceptance"]["status"],"fail")
        self.assertEqual(state["recovery"]["status"],"unobserved")
        progress["checks"]["stop"]["status"] = "pass"
        state = runner.protection_status(scope="pending",progress=progress)
        self.assertEqual(state["acceptance"]["status"],"fail")
        self.assertEqual(state["recovery"]["status"],"pass")
        self.assertEqual(state["overall"]["level"],"unverified")
        progress["version"] = "older"
        self.assertEqual(runner.protection_status(scope="pending",progress=progress)
                         ["acceptance"]["status"],"unobserved")

    def test_empty_network_is_never_marked_startable(self):
        model = make_state(FixturePlatform())
        model.scan_network(force=True)
        self.assertFalse(model.network_block()["startable"])


class EngineEnvTests(unittest.TestCase):
    def test_default_is_the_legacy_tunnel(self):
        self.assertEqual(runner.engine_from_env({}), ("tun", "tunnel"))

    def test_no_engine_pair_can_silently_route_to_tun(self):
        for name in ("tun", "app_proxy"):
            for adapter in ("tunnel", "proxy", "manual", "system_proxy"):
                if (name, adapter) == ("tun", "tunnel"):
                    continue
                with self.subTest(name=name, adapter=adapter), self.assertRaises(RuntimeError):
                    runner.engine_from_env({"CLAUDE_CARE_ENGINE": name, "CLAUDE_CARE_ADAPTER": adapter})

    def test_unvalidated_engine_refuses_and_names_no_fallback(self):
        with self.assertRaises(RuntimeError) as caught:
            runner.engine_from_env({"CLAUDE_CARE_ENGINE": "app_proxy",
                                    "CLAUDE_CARE_ADAPTER": "proxy"})
        message = str(caught.exception)
        self.assertIn("不会自动回退", message)

    def test_unknown_values_are_refused(self):
        for env in ({"CLAUDE_CARE_ENGINE": "socks"}, {"CLAUDE_CARE_ADAPTER": "wireguard"}):
            with self.subTest(env=env), self.assertRaises(RuntimeError):
                runner.engine_from_env(env)


class DashboardMarkupTests(unittest.TestCase):
    def test_shared_overview_clicks_match_the_selected_binding_on_both_platforms(self):
        import shutil
        import subprocess
        node = shutil.which("node")
        if not node:
            self.skipTest("缺少可选的 Node.js")
        html = runner.DASHBOARD_HTML
        render = html[html.index("function renderNetwork()"):html.index("function renderJob()")]
        gates = html[html.index("function actionAllowed(key)"):html.index("function syncButtons()")]
        activate = html[html.index("function activate(key)"):html.index('all("[data-action]").forEach(b=>b.addEventListener')]
        fixture = """
const state={network:{status:"scanned",selected:{confirmed:false},
  candidates:[{kind:"tunnel",label:"现有隧道",found:true,binding:"current"}]},
  session:{},plan:{id:"p",files:[]},deps:{sing_box:true}};
const sent=[], action=body=>sent.push(body), dedicatedControl=()=>false;
const elems={}, elem=(tag,text)=>({textContent:text,dataset:{},children:[],append(x){this.children.push(x);},
   replaceChildren(...xs){this.children=xs;this.childElementCount=xs.length;},
   addEventListener(type,callback){this.click=callback;}});
const $=id=>elems[id]??=elem(), write=(id,t)=>$(id).textContent=t, kv=()=>{};
const healthy=true,busy=false;
"""
        scenario = """
for (const platform of ["Windows","Darwin"]) {
  state.platform=platform; state.network.selected={}; state.network.blocked_reason="";
  renderNetwork();
  $("net-modes").children[0].children[0].click();
  let body=sent.pop();
  if(body.action!=="network_select" || body.binding!=="current")throw Error("selection");
  state.network.selected={kind:"tunnel",confirmed:true};
  renderNetwork();
  if($("net-reset-inline").hidden)throw Error("missing reset");
  for (const key of (platform==="Darwin"?["protect","acceptance"]:["start"])) {
  state.network.blocked_reason="";
  activate(key);
  body=sent.pop();
  if(body.action!==key || body.network_binding!=="current")throw Error("binding lost");
  if(body.us_plan)throw Error("unexpected region authorization");
  if(platform==="Darwin"){
    state.plan.us_settings={id:"bound"};
    Object.assign($("us-enabled"),{checked:true,dataset:{plan:"p"}});
    activate(key);
    if(sent.pop().us_plan!==(key==="protect"?"bound":undefined))throw Error("wrong US scope");
    $("us-enabled").dataset.plan="stale";
    if(key==="protect"){activate(key);if(sent.length)throw Error("stale regional binding");}
    $("us-enabled").checked=false;
  }
  state.network.blocked_reason="changed";
  activate(key);
  if(sent.length)throw Error("stale selection activated");
  }
}
"""
        result = subprocess.run([node, "-"], input=fixture+render+gates+activate+scenario,
                                capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_console_ships_the_access_mode_panel_and_its_gate_copy(self):
        html = runner.DASHBOARD_HTML
        self.assertIn('id="access-modes"', html)
        self.assertIn('id="net-scan"', html)
        self.assertIn('id="net-modes"', html)
        self.assertIn("network_select", html)
        self.assertIn("未通过实机验收", html)


if __name__ == "__main__":
    unittest.main()


class ServedConsoleTests(unittest.TestCase):
    """页面与 /api/state 的真实往返：字段不得只存在于后端的自我描述里。"""

    def setUp(self):
        import http.client
        import threading
        self.http = http.client
        self.model = make_state(tunnel_platform(), probe=lambda host, port: True)
        self.server = runner.dashboard_server(self.model)
        self.port = self.server.server_port
        self.host = f"127.0.0.1:{self.port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def call(self, method, path, body=None):
        conn = self.http.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {"Host": self.host, "X-Care-Token": self.model.token}
        payload = None
        if body is not None:
            payload = json.dumps(body)
            headers.update({"Content-Type": "application/json",
                            "Origin": "http://" + self.host,
                            "Content-Length": str(len(payload))})
        conn.request(method, path, body=payload, headers=headers)
        response = conn.getresponse()
        text = response.read().decode("utf-8")
        code = response.status
        conn.close()
        return code, text

    def test_page_and_state_expose_the_access_panel(self):
        code, page = self.call("GET", "/")
        self.assertEqual(code, 200)
        self.assertIn('id="access-modes"', page)
        self.assertIn("renderNetwork()", page)
        code, body = self.call("GET", "/api/state")
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body)["network"]["status"], "not_scanned")

    def test_scan_then_select_round_trip_through_http(self):
        self.assertEqual(self.call("POST", "/api/action", {"action": "network_scan"})[0], 202)
        self.assertEqual(json.loads(self.call("GET", "/api/state")[1])["network"]["status"], "scanned")
        code, body = self.call("POST", "/api/action",
                               {"action": "network_select", "kind": "tunnel", "confirmed": True})
        self.assertEqual(code, 202, body)
        self.assertEqual(self.model.selected, {"kind": "tunnel", "engine": "tun", "confirmed": True})
