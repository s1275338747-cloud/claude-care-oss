import contextlib
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
import optimizer as opt


class OptimizeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve() / "环境 space"
        self.root.mkdir()
        self.desktop = self.root / "claude_desktop_config.json"
        self.settings = self.root / "settings.json"
        self.backups = self.root / "backups"
        self.patch(opt, "BACKUPS", self.backups)
        self.patch(opt, "targets", return_value={"desktop": self.desktop, "desktop/fixture": self.settings})
        self.original = (b'\xef\xbb\xbf{\r\n "mcpServers":{"engine":{"env":{"HTTP_PROXY":"secret-url",'
                         b'"API_KEY":"private-token","NODE_TLS_REJECT_UNAUTHORIZED":"0"}}},'
                         b'\r\n "preferences": { "proxy": "keep" }\r\n}\r\n')
        self.desktop.write_bytes(self.original)
        self.settings.write_bytes(b'{ "env": {"no_proxy":"*","HTTPS_PROXY":"private2",'
                                  b'"NODE_TLS_REJECT_UNAUTHORIZED":0,"KEEP":"\\u6c49"} }')
        self.log = io.StringIO()
        self.out = contextlib.redirect_stdout(self.log)
        self.out.__enter__()
        self.addCleanup(self.out.__exit__, None, None, None)

    def patch(self, obj, name, *args, **kwargs):
        p = patch.object(obj, name, *args, **kwargs)
        self.addCleanup(p.stop)
        return p.start()

    def apply(self):
        with patch("builtins.input", return_value="YES") as confirm:
            self.assertEqual(opt.optimize(), 0)
        confirm.assert_called_once()

    def test_dry_run_redacts_secrets_and_writes_nothing(self):
        with patch("builtins.input", side_effect=AssertionError):
            opt.optimize(dry_run=True)
        self.assertFalse(self.backups.exists())
        self.assertEqual(self.desktop.read_bytes(), self.original)
        self.assertIn('"HTTP_PROXY"', self.log.getvalue())
        self.assertIn("已保留代理与绕过设置", self.log.getvalue())
        removed = [line for line in self.log.getvalue().splitlines() if line.startswith("- ")]
        self.assertEqual(len(removed), 2)
        self.assertTrue(all("NODE_TLS_REJECT_UNAUTHORIZED" in line for line in removed))
        for token in ("secret-url", "private-token", "private2"):
            self.assertNotIn(token, self.log.getvalue())

    def test_denied_preview(self):
        with patch("builtins.input", return_value="NO"):
            opt.optimize()
        self.assertFalse(self.backups.exists())
        self.assertEqual(self.desktop.read_bytes(), self.original)

    def test_apply_and_byte_exact_rollback(self):
        other = self.settings.read_bytes()
        self.apply()
        self.assertEqual(self.settings.read_bytes(), other.replace(b'"NODE_TLS_REJECT_UNAUTHORIZED":0,', b''))
        self.assertEqual(self.desktop.read_bytes(), self.original.replace(b',"NODE_TLS_REJECT_UNAUTHORIZED":"0"', b''))
        directory, manifest = next(opt.history())
        self.assertEqual(manifest["state"], "applied")
        self.assertEqual(manifest["files"][0]["before"], hashlib.sha256(self.original).hexdigest())
        self.assertEqual((directory / "000.original").read_bytes(), self.original)
        self.assertEqual(opt.rollback(), 0)
        self.assertEqual(self.desktop.read_bytes(), self.original)
        self.assertEqual(self.settings.read_bytes(), other)
        self.assertEqual(next(opt.history())[1]["state"], "restored")
        self.assertEqual(opt.rollback(), 0)

    def test_no_conflict_skips_backup_and_confirmation(self):
        self.desktop.write_text('{"preferences":{"proxy":"keep"},"env":{"NODE_TLS_REJECT_UNAUTHORIZED":"1"}}')
        self.settings.unlink()
        with patch("builtins.input", side_effect=AssertionError):
            opt.optimize()
        self.assertFalse(self.backups.exists())
        self.assertIn("无需修改", self.log.getvalue())

    def test_proxy_settings_are_only_reported_and_remain_byte_exact(self):
        self.settings.unlink()
        raw = (b'\xef\xbb\xbf{\r\n "proxyServer":"http://user:fixture@proxy.example.invalid:8000", '
               b'"proxyBypassRules":"localhost", "proxy":{"custom":"intent unknown"}, '
               b'"env":{"ALL_PROXY":"socks5://proxy.example.invalid:1080","NO_PROXY":"*"},'
               b'"mcpServers":{"private-server-name":{"env":{"https_proxy":"some-opaque-value"}}}}\r\n')
        self.desktop.write_bytes(raw)
        kept = []
        self.assertEqual(opt.scan(retained_proxies=kept), [])
        self.assertEqual(kept, [{"name": self.desktop.name, "fields": sorted(
            ["proxyServer", "proxyBypassRules", "proxy", "ALL_PROXY", "NO_PROXY", "https_proxy"])}])
        with patch("builtins.input", side_effect=AssertionError):
            opt.optimize()
        self.assertFalse(self.backups.exists())
        self.assertEqual(self.desktop.read_bytes(), raw)
        for private in ("proxy.example.invalid", "user:fixture", "private-server-name", "some-opaque-value"):
            self.assertNotIn(private, self.log.getvalue())

    def test_changed_plan_after_preview(self):
        def change(_):
            self.settings.write_text('{"env":{"NO_PROXY":"changed"}}')
            return "YES"
        with patch("builtins.input", side_effect=change), self.assertRaisesRegex(ValueError, "预览"):
            opt.optimize()
        self.assertEqual(self.desktop.read_bytes(), self.original)
        self.assertFalse(list(self.backups.glob("txn-*")))

    def test_corrupted_backup_does_not_restore_any_files(self):
        self.apply()
        desktop, settings = self.desktop.read_bytes(), self.settings.read_bytes()
        directory, _ = next(opt.history())
        (directory / "001.original").write_bytes(b"corrupt")
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            opt.rollback()
        self.assertEqual(self.desktop.read_bytes(), desktop)
        self.assertEqual(self.settings.read_bytes(), settings)

    def test_external_edits_preserved(self):
        self.apply()
        desktop = self.desktop.read_bytes()
        self.settings.write_text('{"new":"value"}')
        with self.assertRaisesRegex(ValueError, "其他操作"):
            opt.rollback()
        self.assertEqual(self.desktop.read_bytes(), desktop)
        self.assertEqual(self.settings.read_text(), '{"new":"value"}')

    def test_interrupted_commit_is_recovered(self):
        original = opt.replace_file
        settings = self.settings.read_bytes()

        def fail_second(path, data, mode=0o600):
            if path == self.settings and data != settings:
                raise OSError("simulated")
            return original(path, data, mode)

        with patch.object(opt, "replace_file", side_effect=fail_second), self.assertRaises(OSError):
            self.apply()
        self.assertEqual(self.desktop.read_bytes(), self.original)
        self.assertEqual(self.settings.read_bytes(), settings)
        self.assertEqual(next(opt.history())[1]["state"], "restored")

    def test_later_external_edit_rolls_back_only_our_completed_write(self):
        original = opt.replace_file
        external = b'{"external": true}'

        def editor_race(path, data, mode=0o600):
            original(path, data, mode)
            if path == self.desktop and data != self.original:
                self.settings.write_bytes(external)

        with patch.object(opt, "replace_file", side_effect=editor_race), self.assertRaisesRegex(ValueError, "已变化"):
            self.apply()
        self.assertEqual(self.desktop.read_bytes(), self.original)
        self.assertEqual(self.settings.read_bytes(), external)
        manifest = next(opt.history())[1]
        self.assertEqual(manifest["state"], "restored")
        self.assertEqual([r["attempted"] for r in manifest["files"]], [True, False])

    def test_crash_recovery_ignores_unclaimed_target(self):
        self.apply()
        directory, data = next(opt.history())
        data["files"][1]["attempted"] = False
        opt.save_state(directory, data["files"], "applying")
        self.settings.write_bytes(b"external bytes")
        opt.rollback()
        self.assertEqual(self.desktop.read_bytes(), self.original)
        self.assertEqual(self.settings.read_bytes(), b"external bytes")

    def test_malformed_manifest_is_actionable(self):
        self.apply()
        directory, data = next(opt.history())
        for malformed in ({**data, "state":[]}, {**data, "files":[None]}, {**data, "files":[{"key":0}]},
                          {**data, "files":[{**data["files"][0], "attempted":"false"}]}):
            with self.subTest(malformed=malformed):
                (directory / "manifest.json").write_text(json.dumps(malformed))
                with self.assertRaisesRegex(ValueError, "清单"):
                    opt.rollback()

    def test_retry_after_process_crash(self):
        self.apply()
        first, data = next(opt.history())
        opt.save_state(first, data["files"], "applying")
        self.desktop.write_bytes(self.original)
        with self.assertRaisesRegex(ValueError, "rollback"):
            opt.optimize()
        opt.rollback()
        self.assertEqual(self.desktop.read_bytes(), self.original)
        self.assertIn(b'private2', self.settings.read_bytes())

    def test_manifest_cannot_redirect_restoration(self):
        self.apply()
        directory, data = next(opt.history())
        data["files"][0]["path"] = str(self.root / "elsewhere")
        opt.save_state(directory, data["files"], "applied")
        with self.assertRaisesRegex(ValueError, "目标"):
            opt.rollback()

    def test_duplicate_keys_rejected(self):
        self.desktop.write_bytes(b'{"a":1,"a":2}')
        with self.assertRaisesRegex(ValueError, "重复键"):
            opt.optimize()
        self.assertFalse(self.backups.exists())


class PrepareTests(unittest.TestCase):
    def setUp(self):
        import runner
        self.runner = runner
        temp = tempfile.TemporaryDirectory(prefix="准备流程 ")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        example = (runner.ROOT / "nodes.example.json").read_bytes()
        (self.root / "nodes.example.json").write_bytes(example)
        self.path = self.root / "claude_desktop_config.json"
        self.original = b'{"proxyServer":"private-url","env":{"NODE_TLS_REJECT_UNAUTHORIZED":"0"},"ordinary":"keep"}\r\n'
        self.path.write_bytes(self.original)
        self.backups = self.root / "backups"
        self.override(runner, "ROOT", self.root)
        self.override(opt, "BACKUPS", self.backups)
        self.override(opt, "targets", return_value={"desktop": self.path})
        self.override(runner.platform, "system", return_value="Darwin")
        self.override(runner.os, "geteuid", return_value=501, create=True)
        self.override(runner.runtime, "find_sing_box", return_value=self.root / "test-core")
        self.syntax = self.override(runner, "syntax_check")
        self.health = {"profile": {"ip": "fixture-public-ip"}, "runtime": {"sing_box_version": "fixture"}}
        self.report = self.override(runner.env, "report", return_value=self.health)
        self.output = io.StringIO()
        context = contextlib.redirect_stdout(self.output)
        context.__enter__()
        self.addCleanup(context.__exit__, None, None, None)

    def override(self, obj, name, *args, **kwargs):
        change = patch.object(obj, name, *args, **kwargs)
        self.addCleanup(change.stop)
        return change.start()

    def cli(self, *options):
        with patch.object(sys, "argv", ["runner.py", "prepare", *options]):
            return self.runner.main()

    def test_dry_run_without_nodes_saves_report_and_does_not_touch_config(self):
        with patch("builtins.input", side_effect=AssertionError):
            self.assertEqual(self.cli("--dry-run"), 0)
        (report,) = (self.root / "logs").glob("*.json")
        self.assertEqual(json.loads(report.read_bytes()), self.health)
        self.assertEqual(self.syntax.call_count, 2)
        self.assertIn(str(self.path), self.output.getvalue())
        self.assertNotIn("private-url", self.output.getvalue())
        self.assertFalse((self.root / "nodes.json").exists())
        self.assertFalse(self.backups.exists())
        self.assertEqual(self.path.read_bytes(), self.original)

    def test_single_consent_apply_no_conflict_and_recover(self):
        with patch("builtins.input", return_value="YES") as confirm:
            self.assertEqual(self.cli(), 0)
            self.assertEqual(self.path.read_bytes(), b'{"proxyServer":"private-url","env":{},"ordinary":"keep"}\r\n')
            self.assertEqual(self.cli(), 0)
        confirm.assert_called_once()
        self.assertEqual(len(list(self.backups.glob("txn-*"))), 1)
        self.assertEqual(opt.rollback(), 0)
        self.assertEqual(self.path.read_bytes(), self.original)

    def test_declined_authorization_stops_prepare(self):
        with patch("builtins.input", return_value="no"):
            self.assertEqual(self.cli(), 1)
        self.assertEqual(self.path.read_bytes(), self.original)
        self.assertFalse(self.backups.exists())

    def test_dependency_syntax_egress_or_report_failure_cannot_request_consent(self):
        with patch("builtins.input", side_effect=AssertionError), patch.object(opt, "optimize", wraps=opt.optimize) as preview:
            with patch.object(self.runner.runtime, "find_sing_box", side_effect=ValueError("missing")), self.assertRaises(ValueError):
                self.cli()
            self.syntax.side_effect = ValueError("bad config")
            with self.assertRaises(ValueError):
                self.cli()
            self.syntax.side_effect = None
            self.health["profile"]["ip"] = None
            with self.assertRaisesRegex(RuntimeError, "出口"):
                self.cli()
            with patch.object(self.runner.env, "write_report", return_value=self.path), self.assertRaisesRegex(RuntimeError, "读回"):
                self.cli()
        self.assertEqual(len(preview.call_args_list), 4)
        self.assertTrue(all(call.args == () and call.kwargs == {"dry_run": True} for call in preview.call_args_list))
        self.assertEqual(self.path.read_bytes(), self.original)
        self.assertFalse(self.backups.exists())


class DashboardTests(unittest.TestCase):
    def setUp(self):
        import runner
        self.runner = runner
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        self.file = root / "desktop.json"
        self.original = b'{"proxyServer":"hidden-fixture","env":{"NODE_TLS_REJECT_UNAUTHORIZED":"0"},"theme":"light"}\r\n'
        self.file.write_bytes(self.original)
        for change in (patch.object(runner, "ROOT", root), patch.object(opt, "BACKUPS", root / "backups"),
                       patch.object(opt, "targets", return_value={"desktop": self.file}),
                       patch.object(runner.runtime, "mac_connection_overview", return_value={
                           "state": "tunnel_sampled", "message": "两条 IPv4 系统选路使用同一隧道"}),
                       patch.object(runner.runtime, "win_connection_overview", return_value={
                           "state": "full_unverified", "message": "检测到已有隧道，归属待确认", "can_preflight": False}),
                       patch.object(runner.runtime, "discover_nodes", return_value=([], [])),
                       patch.object(runner, "mac_claude_running", return_value=False)):
            change.start()
            self.addCleanup(change.stop)
        self.model = runner.DashboardState()

    def test_desktop_connection_preview_needs_no_node_and_never_votes_on_isolation(self):
        from itertools import product
        r = self.runner
        platforms = (("Windows", "full_unverified"), ("Darwin", "tunnel_sampled"))
        discoveries = (([], []), ([], ["系统手动代理状态未知"]), RuntimeError("private detail"))
        for (system, expected), discovery in product(platforms, discoveries):
            with self.subTest(system=system, discovery=discovery), patch.object(r.platform, "system", return_value=system), \
                    patch.object(r.runtime, "discover_nodes", side_effect=[discovery]), \
                    patch.object(r.env, "probe_node", side_effect=AssertionError("external probe")), \
                    patch.object(r, "windows_run", side_effect=AssertionError("system change")):
                self.model.preview()
                plan = self.model.state()["plan"]
                self.assertEqual(plan["connection"]["state"], expected)
                self.assertEqual(plan["connection"]["proxy_scan"],
                                 "unknown" if isinstance(discovery, Exception) else ("partial" if discovery[1] else "ok"))
                self.assertEqual(plan["connection"]["proxy_candidates"], None if isinstance(discovery, Exception) else 0)
                self.assertEqual(plan["retained_proxies"], [{"name": self.file.name, "fields": ["proxyServer"]}])
                self.assertEqual(plan["files"][0]["fields"], ["env.NODE_TLS_REJECT_UNAUTHORIZED"])
                self.assertNotIn("private detail", json.dumps(plan))
                self.assertNotIn("hidden-fixture", json.dumps(plan))
                self.assertEqual(self.file.read_bytes(), self.original)
                self.assertFalse(opt.BACKUPS.exists())
                self.assertFalse(self.model.active)

    def settle(self):
        import time
        limit = time.monotonic() + 4
        while self.model.job["status"] == "running" and time.monotonic() < limit:
            time.sleep(0.01)
        return self.model.job["status"]

    def test_windows_launcher_completion_and_partial_failure_keep_only_confirmed_session(self):
        from unittest.mock import Mock
        r = self.runner
        cases = (
            (True, 0, "", True, None),
            (True, 1, "FAIL — TUN 保持在线；自动打开 Claude 未确认", True, "自动打开 Claude 未确认"),
            (False, 1, "FAIL — Windows 隔离未启动：未发现可验证的节点", False, "未发现可验证的节点"),
            (False, 0, "", False, "未收到 Windows 隔离启动确认"),
        )
        for authenticated, code, error, active, expected_error in cases:
            with self.subTest(authenticated=authenticated, code=code):
                model = r.DashboardState()
                def launch(argv, **opts):
                    marker = opts["env"]["CLAUDE_CARE_WINDOWS_START_RECEIPT"]
                    lines = ["READY — Windows TUN 在线，normal", "CC-WINDOWS-READY unrelated"]
                    if authenticated:
                        lines.append("CC-WINDOWS-READY " + marker)
                    if error:
                        lines.append(error)
                    child = Mock(stdin=io.StringIO(), stdout=io.StringIO("\n".join(lines)))
                    child.wait.return_value = code
                    return child
                with patch.object(r.platform, "system", return_value="Windows"), \
                        patch.object(r.subprocess, "Popen", side_effect=launch), \
                        self.assertRaisesRegex(RuntimeError, expected_error) if expected_error else contextlib.nullcontext():
                    model.run_page_process("start", model.job, None, None)
                self.assertEqual(model.active, active)
                self.assertIsNone(model.session_child)
                self.assertNotIn("CC-WINDOWS-READY", str(model.job["text"]))
                self.assertNotIn("网络进程已退出", str(model.job["text"]))

    def test_windows_start_requires_authentication_ready_and_saved_session_before_ack(self):
        from unittest.mock import MagicMock, Mock
        r = self.runner
        secret, server, client = "00" * 32, "1" * 64, "2" * 64
        proof = r.win_mac(secret, f"server:{server}:{client}:start")
        ready = "READY — Windows TUN 在线，normal"
        for response, message, persist_ok, success in (
                (proof, ready, True, True), ("wrong-proof", ready, True, False),
                (proof, "PASS", True, False), (proof, ready, False, False)):
            with self.subTest(response=response, message=message, persist=persist_ok):
                peer = MagicMock()
                peer.makefile.return_value = io.BytesIO(f"{server}\n{response}\n{message}\n".encode())
                save = Mock(side_effect=None if persist_ok else OSError("state unavailable"))
                out = io.StringIO()
                with patch.object(r.socket, "create_connection", return_value=peer), \
                        patch.object(r.secrets, "token_hex", return_value=client), \
                        contextlib.redirect_stdout(out), \
                        contextlib.nullcontext() if success else self.assertRaises((OSError, RuntimeError)):
                    r.win_request({"port": 1, "secret": secret}, "start", on_ready=save)
                self.assertEqual(save.called, response == proof and message == ready)
                self.assertEqual(any(c.args == (b"ACK\n",) for c in peer.sendall.call_args_list), success)
                self.assertEqual(ready in out.getvalue(), success)

    def test_public_shell_private_api_and_origin(self):
        import http.client
        import threading
        with self.runner.dashboard_server(self.model) as srv:
            worker = threading.Thread(target=srv.serve_forever, daemon=True)
            worker.start()
            try:
                conn = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=3)
                host = f"127.0.0.1:{srv.server_port}"
                def send(method, path, data=None, **headers):
                    conn.request(method, path, json.dumps(data) if data else None, headers)
                    res = conn.getresponse()
                    return res.status, res.read()
                self.assertEqual(send("GET", "/api/state")[0], 403)
                code, body = send("GET", "/")
                self.assertEqual(code, 200)
                self.assertIn('<div class="brand">万象格 <span>Claude Care OSS</span></div>'.encode(), body)
                self.assertIn('<title>万象格 Claude Care OSS · 网络环境诊断</title>'.encode(), body)
                self.assertNotIn(b"data:image/png;base64,", body)
                self.assertNotIn(self.model.token.encode(),body)
                headers = {"X-Care-Token":self.model.token, "Content-Type":"application/json"}
                self.assertEqual(send("POST","/api/action",{"action":"preview"}, **headers)[0],403)
                self.assertEqual(send("GET","/api/state", Host="invalid.local", **headers)[0],403)
                self.assertEqual(send("GET","/api/state", **headers)[0],200)
                headers["Origin"]="http://"+host
                self.assertEqual(send("GET","/api/report?name=..%2fnodes.json", **headers)[0],400)
                for op in ("start","verify","stop","apply","rollback"):
                    self.assertEqual(send("POST","/api/action",{"action":op}, **headers)[0],400)
                self.assertEqual(send("POST","/api/action",{"action":"preview"}, **headers)[0],202)
                self.assertEqual(self.settle(),"done")
                state=json.loads(send("GET","/api/state",**headers)[1])
                self.assertNotIn("hidden-fixture",json.dumps(state))
                self.assertEqual(state["plan"]["files"][0]["fields"],["env.NODE_TLS_REJECT_UNAUTHORIZED"])
                self.assertEqual(self.file.read_bytes(),self.original)
                conn.close()
            finally:
                srv.shutdown()
                worker.join(2)

    def test_preview_completion_identifies_each_scan_and_its_source(self):
        from datetime import datetime
        self.file.write_bytes(b'{"theme":"light"}')
        with contextlib.redirect_stdout(io.StringIO()):
            self.model.preview("check")
            first = self.model.state()["plan"]
            self.assertEqual(first["source"], "check")
            for _ in range(2):
                self.model.action({"action": "preview"})
                self.assertEqual(self.settle(), "done")
                current = self.model.state()["plan"]
                self.assertEqual(current["source"], "preview")
                self.assertNotEqual(first["id"], current["id"])
                self.assertIsNotNone(datetime.fromisoformat(current["completed_at_utc"]).utcoffset())
                self.assertEqual(current["scanned"], [self.file.name])
                self.assertEqual(current["files"], [])
                first = current
        self.assertFalse(opt.BACKUPS.exists())

    def test_page_authorization_and_byte_exact_restore(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.model.preview()
            plan = self.model.plan["id"]
            with self.assertRaises(ValueError):
                self.model.action({"action":"apply","confirmed":True,"plan_id":"wrong"})
            self.model.action({"action":"apply","confirmed":True,"plan_id":plan})
            self.assertEqual(self.settle(), "done")
            self.assertEqual(json.loads(self.file.read_bytes()), {"proxyServer":"hidden-fixture", "env":{}, "theme":"light"})
            with self.assertRaises(ValueError):
                self.model.action({"action":"rollback","confirmed":True,"plan_id":plan})
            self.model.action({"action":"rollback","confirmed":True,"plan_id":self.model.plan["id"]})
            self.assertEqual(self.settle(), "done")
            self.assertEqual(self.file.read_bytes(), self.original)

    def test_file_edit_after_browser_preview_invalidates_consent(self):
        self.model.preview()
        changed = b'{"proxyServer":"a newer value"}'
        self.file.write_bytes(changed)
        with contextlib.redirect_stdout(io.StringIO()):
            self.model.action({"action":"apply","confirmed":True,"plan_id":self.model.plan["id"]})
            self.assertEqual(self.settle(), "error")
        self.assertEqual(self.file.read_bytes(), changed)
        self.assertFalse(opt.BACKUPS.exists())

    def test_combined_consent_repairs_and_checks_the_backup_before_starting(self):
        self.model.preview()
        files = self.model.plan["files"]
        request = {"action": "start", "confirmed": True, "apply_plan_id": self.model.plan["id"]}
        def check_before_start(op, job):
            self.assertEqual(op, "start")
            self.assertEqual(opt.digest(self.file.read_bytes()), files[0]["after"])
            self.assertEqual(json.loads(self.file.read_bytes()), {"proxyServer":"hidden-fixture", "env":{}, "theme":"light"})
            [(backup, manifest)] = opt.history()
            self.assertEqual(manifest["state"], "applied")
            self.assertEqual(next(backup.glob("*.original")).read_bytes(), self.original)
        with patch.object(self.model, "run_child", side_effect=check_before_start) as start, \
                patch("builtins.input", side_effect=AssertionError("duplicate configuration consent")), \
                contextlib.redirect_stdout(io.StringIO()):
            self.model.action(request)
            self.assertEqual(self.settle(), "done", self.model.job["last_error"])
            start.assert_called_once()

    def test_combined_optimization_requires_a_matching_nonempty_preview(self):
        request = {"action": "start", "confirmed": True}
        with patch.object(self.model, "run_child", side_effect=AssertionError("unexpected start")) as start:
            for payload in (request, {**request, "apply_plan_id": "no-plan"}):
                with self.subTest(payload=payload), self.assertRaises(ValueError):
                    self.model.action(payload)
            self.model.preview()
            old_id = self.model.plan["id"]
            self.model.preview()
            for payload in (request, {**request, "apply_plan_id": old_id}):
                with self.subTest(payload=payload), self.assertRaises(ValueError):
                    self.model.action(payload)
            self.assertEqual(self.file.read_bytes(), self.original)
            clean = b'{"theme":"light"}'
            self.file.write_bytes(clean)
            self.model.preview()
            self.assertEqual(self.model.plan["files"], [])
            with self.assertRaises(ValueError):
                self.model.action({**request, "apply_plan_id": self.model.plan["id"]})
            self.model.edits = None
            with self.assertRaises(ValueError):
                self.model.action(request)
            start.assert_not_called()
            self.assertEqual(self.file.read_bytes(), clean)
        self.assertFalse(opt.BACKUPS.exists())

    def test_if_configuration_changes_after_consent_start_is_cancelled(self):
        self.model.preview()
        external = b'{"proxyServer":"new-user-value"}'
        def exit_after_user_edit(*args, **kwargs):
            self.file.write_bytes(external)
        with patch.object(self.runner.platform, "system", return_value="Darwin"), \
                patch.object(self.runner, "wait_for_claude_exit", side_effect=exit_after_user_edit), \
                patch.object(self.model, "run_child", side_effect=AssertionError("unexpected start")) as start, \
                contextlib.redirect_stdout(io.StringIO()):
            self.model.action({"action": "start", "confirmed": True, "apply_plan_id": self.model.plan["id"]})
            self.assertEqual(self.settle(), "error")
            start.assert_not_called()
        self.assertEqual(self.file.read_bytes(), external)
        self.assertFalse(opt.BACKUPS.exists())

    def test_new_dashboard_previews_once_without_authorizing_changes(self):
        from unittest.mock import Mock
        r = self.runner
        seen = []
        server = Mock(server_port=32323)

        def read_only_preview(model, data):
            self.assertEqual(data, {"action": "preview"})
            model.preview()
            seen.append(model.plan)
            model.last_visit -= 3601

        with patch.object(r.DashboardState, "action", autospec=True, side_effect=read_only_preview), \
                patch.object(r, "dashboard_server", return_value=contextlib.nullcontext(server)), \
                patch.object(r, "open_page") as open_page, \
                patch.object(r.os, "geteuid", return_value=501, create=True):
            self.assertEqual(r.run_dashboard("overview"), 0)
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0]["files"][0]["before"], opt.digest(self.original))
        open_page.assert_called_once()
        self.assertEqual(self.file.read_bytes(), self.original)
        self.assertFalse(opt.BACKUPS.exists())

    def test_waiting_for_claude_does_not_extend_optimization_consent(self):
        import threading
        r = self.runner
        self.model.preview()
        consent = {"action": "apply", "confirmed": True, "plan_id": self.model.plan["id"]}
        waiting, closed = threading.Event(), threading.Event()
        def wait_for_quit(*args, **kwargs):
            waiting.set()
            if not closed.wait(3):
                raise RuntimeError("test did not release quit event")
        external_edit = b'{"proxyServer":"changed-while-open","theme":"dark"}'
        with patch.object(r.platform, "system", return_value="Darwin"), \
                patch.object(r, "mac_claude_running", return_value=True), \
                patch.object(r, "wait_for_claude_exit", side_effect=wait_for_quit), \
                patch("builtins.input", side_effect=AssertionError("duplicate confirmation")):
            self.model.action(consent)
            try:
                self.assertTrue(waiting.wait(3))
                self.assertEqual(self.file.read_bytes(), self.original)
                with self.assertRaises(ValueError):
                    self.model.action(consent)
                self.file.write_bytes(external_edit)
            finally:
                closed.set()
            self.assertEqual(self.settle(), "error")
        self.assertEqual(self.file.read_bytes(), external_edit)
        self.assertFalse(opt.BACKUPS.exists())

    def test_browser_cannot_control_an_unowned_macos_session(self):
        r = self.runner
        with patch.object(r.platform, "system", return_value="Darwin"), \
                patch.object(r.threading, "Thread") as schedule, \
                patch.object(r.runtime, "native_admin_command") as admin:
            for active in (False, True):
                # Stale active state alone must never authorize a new root helper.
                self.model.active = active
                for task in ("verify", "stop"):
                    with self.subTest(active=active, task=task), self.assertRaises(ValueError):
                        self.model.action({"action": task, "confirmed": True})
            schedule.assert_not_called()
            admin.assert_not_called()

    def test_actual_button_handler_submits_each_authorized_action_once(self):
        import re
        import shutil
        import subprocess
        node = shutil.which("node")
        if not node:
            self.skipTest("可选的 Node.js 用于执行浏览器点击回归测试")
        html = self.runner.DASHBOARD_HTML
        buttons = ["start", "verify", "stop", "acceptance", "protect", "apply", "rollback"]
        for key in buttons:
            self.assertRegex(html, rf'<button\b[^>]*\bdata-action="{key}"')
        event_code = re.search(r"(?ms)^function activate\(key\).*?(?=^\$\(\"panel-prompt\"\))", html)
        self.assertIsNotNone(event_code)
        fixture = """
const keys = ["start", "verify", "stop", "acceptance", "protect", "apply", "rollback"];
const buttons = keys.map(action => ({ dataset: {action},
  addEventListener(event, handler) { if (event === "click") this.click = handler; }
}));
const all = selector => selector === "[data-action]" ? buttons : [];
const state = {plan: {id: "fixture-plan", files: []}};
const sent = [];
const action = payload => sent.push(payload);
let allowed = false;
const actionAllowed = () => allowed;
"""
        click = """
if (sent.length) throw Error("page load submitted an action");
for (const button of buttons) button.click();
if (sent.length) throw Error("disabled actions were sent");
allowed = true;
for (const button of buttons) button.click();
state.plan.files = [{name:"fixture.json"}];
buttons[0].click();
buttons.find(button=>button.dataset.action==="acceptance").click();
buttons.find(button=>button.dataset.action==="protect").click();
state.session={protection:{id:"run-id"}};
buttons.find(button=>button.dataset.action==="stop").click();
process.stdout.write(JSON.stringify(sent));
"""
        proc = subprocess.run([node, "-"], input=fixture + event_code[0] + click, text=True,
                              capture_output=True, timeout=5, check=True)
        expected = [{"action": key, "confirmed": True} for key in buttons]
        for payload in expected[-4:]:
            payload["plan_id"] = "fixture-plan"
        expected.append({"action": "start", "confirmed": True, "apply_plan_id": "fixture-plan"})
        for op in ("acceptance", "protect"):
            expected.append({"action": op, "confirmed": True, "plan_id": "fixture-plan", "apply_plan_id": "fixture-plan"})
        expected.append({"action":"stop","confirmed":True,"protection_id":"run-id"})
        self.assertEqual(json.loads(proc.stdout), expected)

    def test_acceptance_visibility_and_platform_concurrency_gates(self):
        import shutil
        import subprocess
        from html.parser import HTMLParser

        class Buttons(HTMLParser):
            def __init__(self):
                super().__init__()
                self.details = []
                self.parents = {}
            def handle_starttag(self, tag, attrs):
                attrs = dict(attrs)
                if tag == "details":
                    self.details.append(attrs.get("id"))
                if tag == "button" and "data-action" in attrs:
                    self.parents[attrs["data-action"]] = self.details.copy()
            def handle_endtag(self, tag):
                if tag == "details":
                    self.details.pop()

        html = self.runner.DASHBOARD_HTML
        dom = Buttons()
        dom.feed(html)
        self.assertEqual(dom.parents["protect"], [])
        self.assertEqual(dom.parents["acceptance"], ["manual-controls"])
        for key in ("start", "verify", "stop"):
            self.assertEqual(dom.parents[key], ["manual-controls"])
        node = shutil.which("node")
        if not node:
            self.skipTest("需要可选的 Node.js 运行浏览器状态逻辑")
        js = html[html.index("function actionAllowed(key)"):html.index("function syncButtons()")]
        setup = """
const healthy=true, busy=false, dedicatedControl=()=>false;
const state={job:{status:"idle"},session:{},plan:{id:"approved",files:[]},deps:{sing_box:true}};
"""
        exercise = """
state.platform="Windows";
if(actionAllowed("acceptance") || actionAllowed("protect") || !actionAllowed("start")) throw Error("platform");
state.platform="Darwin";
if(!actionAllowed("acceptance") || !actionAllowed("protect")) throw Error("idle");
state.job={action:"acceptance",status:"running"}; state.session={active:true,owns:true};
if(["start","verify","stop","acceptance","apply"].some(actionAllowed)) throw Error("running");
state.job={status:"done"};
if(actionAllowed("acceptance")||!actionAllowed("stop")) throw Error("owned manual recovery");
state.session={active:false};state.plan=null;
if(actionAllowed("acceptance") || actionAllowed("protect")) throw Error("missing plan");
state.job={action:"protect",status:"running"}; state.session={active:true,owns:true};
if(actionAllowed("stop")) throw Error("stop during verify");
state.session.protection={phase:"ready",id:"active"};
if(!actionAllowed("stop") || actionAllowed("verify") || actionAllowed("protect")) throw Error("live");
state.job.stopping=true;
if(actionAllowed("stop"))throw Error("repeated stop");
"""
        subprocess.run([node, "-"], input=setup + js + exercise, text=True, capture_output=True, timeout=5, check=True)

    def test_overview_contains_authorization_and_only_current_results(self):
        from html.parser import HTMLParser
        import shutil
        import subprocess

        class WorkflowHTML(HTMLParser):
            def __init__(self):
                super().__init__()
                self.section = None
                self.scopes = {}
                self.locations = {}

            def handle_starttag(self, tag, attrs):
                attrs = dict(attrs)
                if tag == "section":
                    self.section = attrs.get("id")
                    self.scopes[self.section] = attrs.get("data-workspace", "").split()
                if "id" in attrs:
                    self.locations[attrs["id"]] = self.section

            def handle_endtag(self, tag):
                if tag == "section":
                    self.section = None

        html = self.runner.DASHBOARD_HTML
        page = WorkflowHTML()
        page.feed(html)
        self.assertIn("overview", page.scopes["desktop-panel"])
        self.assertLess(html.index('id="desktop-panel"'), html.index('id="full-detection"'))
        for control in ("session-acceptance", "session-plan-files", "session-progress",
                        "workflow-results", "repair-grant", "repair-rollback", "node-setup", "vpn-check"):
            self.assertEqual(page.locations[control], "desktop-panel", control)
            self.assertEqual(html.count('id="'+control+'"'), 1)
        node = shutil.which("node")
        if not node:
            self.skipTest("需要可选的 Node.js 核对浏览器状态展示")
        js = html[html.index("function workflowConnection("):html.index("function renderState()")]
        examples = """
const localDate=s=>"LOCAL "+s, status=s=>s.toUpperCase();
const plan={connection:{state:"tunnel_sampled",proxy_candidates:0,message:"本地隧道"}};
const preflight={status:"pass",at_utc:"2026-01-01T02:03:04Z"};
const observed=workflowConnection(plan,"Darwin",preflight);
if(!observed.includes("上次") || !observed.includes(localDate(preflight.at_utc)) ||
   !observed.includes("无需填写节点")) throw Error("preflight time or independent node hint");
if(workflowConnection(plan,"Darwin",null).includes("通过")) throw Error("unsampled pass");
if(workflowConnection(plan,"Windows",preflight).includes("已有 VPN 验收")) throw Error("Windows");
const state={version:"latest",job:{action:"acceptance",status:"done"},assessment_scope:"current",
  assessment:{version:"latest",checks:{verify:{status:"fail"},stop:{status:"pass"}}}};
const values=()=>workflowResults(state).map(row=>row[1]).join(",");
if(values()!=="FAIL,PASS") throw Error("separate results");
state.assessment_scope="history";
if(values().includes("PASS")) throw Error("stale receipt");
state.assessment_scope="current"; state.assessment.version="previous";
if(values().includes("PASS")) throw Error("old version");
state.job={action:"preview",status:"done"};
if(values()!=="") throw Error("preview fabricated a test");
state.job={action:"acceptance",status:"running"}; state.assessment_scope="pending";
const live=state.acceptance_progress={kind:"macos_desktop_progress",workflow:"one_click",version:"latest",
  window_closed:true,checks:{verify:{status:"incomplete"},stop:{status:"unobserved"}}};
if(!values().includes("采样已结束") || values().includes("PASS")) throw Error("cutoff without evidence");
live.checks.verify={status:"fail",attempts:[{cause:"native_dns_unconfirmed"}]};
live.app_launch="app_already_open";live.waiting_for_exit=true;
if(!values().includes("FAIL · 系统 DNS 路径未确认 · 已有 Claude 会话,等待 Claude 退出")) throw Error("independent failure while waiting");
live.waiting_for_exit=false;live.checks.stop={status:"incomplete"};live.checks.verify={status:"pass"};
live.app_launch="owned";
if(values()!=="PASS,正在核对恢复") throw Error("verify before restore");
live.version="previous"; if(values().includes("PASS")) throw Error("stale progress");
"""
        subprocess.run([node, "-"], input=js+examples, text=True, capture_output=True, timeout=5, check=True)

    def test_overview_separates_receipts_and_never_infers_missing_counts(self):
        import shutil
        import subprocess
        node = shutil.which("node")
        if not node:
            self.skipTest("需要可选的 Node.js 核对总览的报告范围")
        html = self.runner.DASHBOARD_HTML
        js = html[html.index("function workflowResults("):html.index("function renderState()")]
        js += html[html.index("function resultSummary("):html.index("function renderOverview(")]
        checks = """
const assert=require("node:assert/strict");
const last=arr=>arr?.[arr.length-1]||{}, status=v=>v.toUpperCase(), localDate=t=>"local "+t;
const data={version:"new",job:{action:"preview",status:"done"},assessment_scope:"history"};
const view=()=>resultSummary(data);
assert.deepEqual(view().rows.map(r=>r[1]),["待检测","待检测"]);
const sample={claude_rejects:4,streams:[{capture_ok:true,drops:0,unknown:0}]};
data.assessment={version:"old",ended_utc:"time",checks:{
  verify:{status:"pass",attempts:[{sample}]}, stop:{status:"fail"}}};
assert(view().history && view().title.includes("历史") && view().source.includes("old · local time"));
assert(view().rows[1][1].includes("FAIL"));
assert(!view().note.includes("0 次直连"));
sample.streams[0].leaks=0;
assert(view().note.includes("0 次直连"));
sample.streams[0].capture_ok=false;
assert(!view().note.includes("0 次直连"));
data.job={action:"acceptance",status:"running"};
for(const scope of ["current","unavailable","pending"]){
  data.assessment_scope=scope;
  assert(!view().history && !JSON.stringify(view()).includes("PASS") && !view().note);
}
data.acceptance_progress={kind:"macos_desktop_progress",workflow:"one_click",version:"new",
  window_closed:true,checks:{verify:{status:"pass"},stop:{status:"incomplete"}}};
assert.deepEqual(view().rows.map(r=>r[1]),["PASS","正在核对恢复"]);
data.job.status="done"; data.assessment_scope="current";
data.assessment={version:"new",checks:{verify:{status:"fail"},stop:{status:"pass"}}};
assert.deepEqual(view().rows.map(r=>r[1]),["FAIL","PASS"]);
assert(!view().history && !view().note);
data.platform="Windows";
data.job={action:"verify",status:"done",text:["PASS — sampled"]};
assert.deepEqual(view().rows,[["防泄漏","PASS"]]);
data.job={action:"stop",status:"done",text:["stopped"]};
assert.deepEqual(view().rows,[["网络恢复","未确认"]]);
data.job={action:"stop",status:"error",text:["PASS — unrelated"]};
assert.deepEqual(view().rows,[["网络恢复","未通过"]]);
"""
        subprocess.run([node, "-"], input=js + checks, text=True, capture_output=True,
                       timeout=5, check=True)

    def test_deep_link_waits_for_ready_control_and_revisits_without_stealing_focus(self):
        import shutil
        import subprocess
        node = shutil.which("node")
        if not node:
            self.skipTest("需要可选的 Node.js 运行工作台导航回归")
        html = self.runner.DASHBOARD_HTML
        navigation = html[html.index("let pendingRouteFocus="):html.index('$("theme").onclick=')]
        self.assertIn("placeRouteFocus()", html[html.index("function renderState()"):html.index("function showEdits(")])
        fixture = """
const frames=[], events={}, routeEvents={}, manual={open:false}, visited=[];
const window={addEventListener:(key,fn)=>{routeEvents[key]=fn;}};
const document={addEventListener:(key,fn)=>{events[key]=fn;}};
const lookupView={protection:"claude",verify:"claude-test",stop:"claude"};
const pages={overview:[],claude:[],"claude-test":[]};
const location={hash:"#page=protection"};
let routeName="protection",currentPage,healthy=false,state={};
const readRoute=hash=>hash.replace("#page=","");
const all=()=>[], write=()=>{}, scrollTo=()=>visited.push("top");
const requestAnimationFrame=fn=>frames.push(fn);
const frame=()=>{while(frames.length) frames.shift()();};
function renderState(){placeRouteFocus();}
const controls={};
for (const id of ["session-start","session-acceptance","session-verify","session-stop"]) {
  const inside=id!=="session-acceptance";
  controls[id]={disabled:true,closest:sel=>sel==="details" && inside?manual:null,
    getClientRects:()=>inside&&!manual.open?[]:[1],focus:()=>visited.push(id),
    scrollIntoView:opts=>{if(opts.block!=="center")throw Error("control not centered");}};
}
const $=id=>controls[id];
"""
        scenario = """
view();frame();
if(visited.length || manual.open)throw Error("moved before authenticated platform state");
healthy=true;state.platform="Darwin";renderState();frame();
if(visited.length)throw Error("focused a disabled button during initial preview");
controls["session-acceptance"].disabled=false;renderState();frame();renderState();frame();
if(visited.join()!=="session-acceptance" || manual.open)throw Error("initial focus was missing or repeated");
events.pointerdown();let prevented=false;
events.click({button:0,target:{closest:()=>({hash:location.hash})},preventDefault(){prevented=true;}});
frame(); if(!prevented || visited.length!==2)throw Error("same-route link did not reposition");
view();events.wheel();frame();renderState();frame();
if(visited.length!==2)throw Error("focus stole the user's scroll");
state.platform="Windows";controls["session-start"].disabled=false;view();frame();
if(!manual.open || visited[2]!=="session-start")throw Error("Windows manual control still hidden");
location.hash="#page=overview";routeEvents.hashchange();renderState();frame();
if(visited.join()!=="session-acceptance,session-acceptance,session-start,top")throw Error("overview did not stay at the top");
"""
        subprocess.run([node, "-"], input=fixture + navigation + scenario, text=True,
                       capture_output=True, timeout=5, check=True)

    def test_capture_shutdown_and_native_dns_render_independently(self):
        import shutil
        import subprocess
        node = shutil.which("node")
        if not node:
            self.skipTest("需要可选的 Node.js 检查收据显示")
        html = self.runner.DASHBOARD_HTML
        js = html[html.index("function captureTeardownRows("):html.index("function desktopRun(")]
        sample = {"native_path_status":"sing_box_hijack","dns_path":{"native_result":"no_record"},
                  "streams":[{"role":"vpn_inner", "drops":None, "captured":None,
                              "teardown":{"returncode":-9,"forced_kill":True,"stdout_eof":True,"graceful_retry":True,
                                          "capture_launch_mask":"both",
                                          "stderr_eof":True,"stats_error":True,"stop_requested":True,
                                          "counters_missing":True,"stderr_unrecognized":2,
                                          "before_window":1,"after_cutoff":2}}]}
        invoke = "const s="+json.dumps(sample)+"; console.log(JSON.stringify([captureTeardownRows(s.streams)," + \
                 "nativePathEvidence(s),captureTeardownRows([{role:'physical'}])," + \
                 "nativePathEvidence({dns_path:{native_doh_on_tun:false}}),nativePathEvidence({native_path_status:'not_checked'})," + \
                 "nativePathEvidence({native_path_status:'unconfirmed',native_doh_evidence:'socket_after_missing'})]));"
        proc = subprocess.run([node,"-"],input="const fact=String, display=String;\n"+js+invoke,
                              capture_output=True,text=True,timeout=5,check=True)
        rows, native, old, unknown, skipped, missing = json.loads(proc.stdout)
        self.assertIn("应答后", missing)
        self.assertIn("已强制结束", rows[0][1])
        self.assertIn("已重试正常退出", rows[0][1])
        self.assertIn("两者均被屏蔽", rows[0][1])
        self.assertIn("退出码 -9", rows[0][1])
        self.assertIn("终值缺失", rows[0][3])
        self.assertIn("系统统计读取出错", rows[0][3])
        self.assertEqual(rows[0][4], "1 / 2")
        self.assertEqual(native, "本次原生查询命中 sing-box")
        self.assertEqual(old, [])
        self.assertEqual(unknown, "旧报告未记录路径核查状态")
        self.assertIn("未执行", skipped)

    def test_desktop_receipt_view_preserves_scope_first_failure_and_three_results(self):
        import shutil
        import subprocess

        node = shutil.which("node")
        if not node:
            self.skipTest("可选的 Node.js 用于执行工作台报告显示回归测试")
        html = self.runner.DASHBOARD_HTML
        js = html[html.index("const results="):html.index("const notes=")]
        js += html[html.index("const bridgeRoles="):html.index("function renderState()")]
        receipt = {"version": "test-current", "phase": "exited_before_ready", "checks": {
            "verify": {"status": "unobserved"}, "stop": {"status": "unobserved"}}}
        trace = {"phase": "proxy_connect", "status": "failed", "code": "timeout", "elapsed_ms": 5000}
        arm = {"role": "admin", "status": "fail", **{k: trace[k] for k in ("phase", "code", "elapsed_ms")},
               "trace": [trace], "bridge": [{"stage": "bridge_doh", "result": "pending", "elapsed_ms": 3000}]}
        comparison = {"status": "fail", "first_failure": "admin",
                      "arms": [arm, {"role": "user_after", "status": "pass", "elapsed_ms": 123}]}
        complete = {**receipt, "phase": "exited_after_ready", "ready_at_utc": "2026-01-01T00:00:00Z",
                    "worker_exit_code": 0, "launcher_exit_code": 0,
                    "checks": {"verify": {"status": "pass"}, "stop": {"status": "pass"}}}
        states = [{"assessment_scope": scope, "assessment": report, "version": "test-current"}
                  for scope, report in (("current", {**receipt, "bridge_comparison": comparison}),
                                        ("history", complete), ("pending", complete), ("current", complete),
                                        ("current", {**complete, "version": "old"}),
                                        ("current", {**complete, "worker_exit_code": 2}),
                                        ("current", {**complete, "checks": {"verify": {"status": "pass",
                                                     "attempts": [{"status": "fail"}, {"status": "pass"}]},
                                                     "stop": {"status": "pass"}}}))]
        states.append({"assessment_scope":"pending","assessment":None,"version":"test-current",
                       "job":{"action":"acceptance","status":"running"},
                       "acceptance_progress":{"version":"test-current","workflow":"one_click","kind":"macos_desktop_progress",
                                              "waiting_for_exit":True,"checks":{"verify":{"status":"fail",
                                                  "attempts":[{"cause":"native_dns_unconfirmed"}]}}}})
        output = subprocess.run([node, "-"], input="const display=v=>v||'尚无观测';\n" + js +
                                "console.log(JSON.stringify(" + json.dumps(states) + ".map(desktopRun)))",
                                capture_output=True, text=True, timeout=5, check=True).stdout
        failed, history, pending, passed, stale, incomplete, retried, live = json.loads(output)
        self.assertEqual(live["condition"],"FAIL · 系统 DNS 路径未确认")
        self.assertEqual(live["verdict"],"等待 Claude 退出后自动恢复")
        self.assertEqual(failed["label"], "本轮报告")
        self.assertIn("建立项目 TUN 前", failed["verdict"])
        self.assertEqual(failed["first"], "管理员核验 · 等待代理 CONNECT 应答 · 等待超时")
        self.assertEqual(failed["condition"], "未开始")
        self.assertIn(["普通用户初测", "无执行记录"], failed["arms"])
        self.assertIn(["普通用户复测", "PASS · 123 ms"], failed["arms"])
        self.assertIn(["管理员核验", "原 VPN 代理", "通过原 VPN 加密解析", "等待结果", "3000 ms"], failed["layers"])
        self.assertEqual(history["label"], stale["label"])
        self.assertTrue(history["verdict"].startswith("历史"))
        self.assertTrue(stale["verdict"].startswith("历史"))
        self.assertTrue(stale["condition"].startswith("历史"))
        self.assertFalse(pending["arms"])
        self.assertEqual(pending["condition"], "待本轮报告")
        self.assertTrue(passed["verdict"].startswith("PASS"))
        self.assertNotIn("PASS", incomplete["verdict"])
        self.assertIn("曾失败", retried["verdict"])

    @unittest.skipUnless(sys.platform == "darwin", "macOS 工作台的匿名控制通道")
    def test_verify_retry_and_stop_share_one_worker_without_further_authorization(self):
        import threading
        r = self.runner
        # Substitute an unprivileged responder for the page task. No system
        # authorization, real CLI action, network interface or listener is used.
        responder = """
import socket, sys
sys.path.insert(0, sys.argv[2])
import runner
with socket.socket(fileno=int(sys.argv[1])) as control:
    control.settimeout(6)
    print("READY — fixture", flush=True)
    for expected, result in (("verify", "FAIL first"), ("verify", "PASS retry"), ("stop", "PASS restored")):
        with runner.receive_session_peer(control) as peer, peer.makefile("rb") as request:
            peer.settimeout(3)
            assert request.readline(32).strip().decode() == expected
            runner.send_line(peer, result)
"""
        launch = r.subprocess.Popen
        self.file.write_bytes(b'{"theme":"light"}')
        self.model.preview()
        ended = threading.Event()
        def fixture(args, **options):
            self.assertEqual(args[-4:-1], ["--page-task", "start", "--session-control-fd"])
            self.assertEqual(options["pass_fds"], (int(args[-1]),))
            return launch([sys.executable, "-I", "-B", "-c", responder, args[-1],
                           str(Path(r.__file__).parent)], **options)

        with patch.object(r.subprocess, "Popen", side_effect=fixture) as spawn, \
                patch.object(self.model, "preview", side_effect=lambda source: ended.set()):
            self.model.action({"action": "start", "confirmed": True})
            self.assertEqual(self.settle(), "done")
            self.assertTrue(self.model.active)
            for op, status, result in (("verify", "error", "FAIL first"), ("verify", "done", "PASS retry"),
                                       ("stop", "done", "PASS restored")):
                self.model.action({"action": op, "confirmed": True})
                self.assertEqual(self.settle(), status)
                self.assertIn(result, self.model.job["text"])
            self.assertTrue(ended.wait(4))
            self.assertFalse(self.model.active)
            self.assertIsNone(self.model.session_control)
            spawn.assert_called_once()
            with self.assertRaises(ValueError):
                self.model.action({"action": "verify", "confirmed": True})



class NodeSetupTests(unittest.TestCase):
    """Exercise the setup conversation and saved file, without contacting any node."""

    def setUp(self):
        import runner
        self.runner = runner
        self.stack = self.enter_stack()
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory(prefix="setup 测试 ")))
        self.path = self.root / "nodes.json"
        self.exe = self.root / "fixture-sing-box"
        self.first = {"type":"http", "server":"one.lan", "server_port":3128,
                      "username":"fixture-user", "password":"fixture-secret"}
        self.second = {"type":"socks", "server":"two.lan", "server_port":1080}
        self.mock(runner, "ROOT", self.root)
        self.mock(runner.platform, "system", return_value="Darwin")
        self.mock(runner.runtime, "win_connection_overview", return_value={"state":"unconfirmed", "message":"连接待确认", "can_preflight":False})
        self.binary = self.mock(runner.runtime, "find_sing_box", return_value=self.exe)
        self.discover = self.mock(runner.runtime, "discover_nodes", return_value=(
            [("来源 A", self.first), ("来源 B", self.second)], []))
        self.probe = self.mock(runner.env, "probe_node", return_value="192.0.2.15")
        self.syntax = self.mock(runner, "syntax_check")
        self.socket = self.mock(runner.socket, "create_connection",
                                side_effect=AssertionError("Offline fixture attempted a socket"))
        self.output = self.stack.enter_context(contextlib.redirect_stdout(io.StringIO()))

    def enter_stack(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        return stack

    def mock(self, obj, name, *args, **kwargs):
        return self.stack.enter_context(patch.object(obj, name, *args, **kwargs))

    def run_setup(self, answers, **kwargs):
        with patch("builtins.input", side_effect=answers):
            return self.runner.setup_nodes(**kwargs)

    def write_saved(self):
        obj = {"active":"mine", "outbounds":[{**self.first, "tag":"mine"}], "expected_timezone":"UTC"}
        self.path.write_bytes(json.dumps(obj).encode())
        return self.path.read_bytes()

    def test_select_valid_candidate_and_read_back(self):
        # Unsupported candidates are filtered and duplicated connections share a list entry.
        self.discover.return_value = ([("无效", {"type":"direct"}), ("A", self.first),
                                       ("重复", self.first), ("B", self.second)], [])
        result = self.run_setup(["9", "2", ""])
        self.assertEqual(result, 0)
        saved = self.runner.cfg.select_node(json.loads(self.path.read_bytes()))
        self.assertEqual(saved["server"], "two.lan")
        self.assertEqual(saved["server_port"], 1080)
        self.probe.assert_called_once_with(self.runner.cfg.safe_candidate(self.second), self.exe)
        modes = [c.args[1]["experimental"]["clash_api"]["default_mode"] for c in self.syntax.call_args_list]
        self.assertEqual(modes, [self.runner.cfg.NORMAL, self.runner.cfg.TEST])
        self.assertNotIn("fixture-secret", self.output.getvalue())

    def test_ready_retests_saved_without_menu_or_rewrite(self):
        original = self.write_saved()
        self.assertEqual(self.run_setup([], ready=True), 0)
        self.probe.assert_called_once_with(self.runner.cfg.safe_candidate(self.first), self.exe)
        self.discover.assert_not_called()
        self.socket.assert_not_called()
        self.assertEqual(self.path.read_bytes(), original)

    def test_launcher_handles_empty_discovery_without_input(self):
        self.discover.return_value = ([], ["发现 VPN 配置"])
        self.assertEqual(self.run_setup([], ready=True), 1)
        self.probe.assert_not_called()
        self.assertFalse(self.path.exists())
        self.assertIn("隔离未启动", self.output.getvalue())

    def test_windows_only_vpn_shows_actionable_failure_without_start_or_configuration_write(self):
        self.discover.return_value = ([], ["发现 5 个 .ovpn 文件"])
        with patch.object(self.runner.platform, "system", return_value="Windows"), \
                patch.object(self.runner.runtime, "win_connection_overview", return_value={"message": "本机 VPN 已读取"}), \
                patch.object(self.runner, "input", create=True), \
                patch.object(self.runner, "page_start_check") as check, \
                patch.object(self.runner, "windows_run") as start:
            self.assertEqual(self.runner.page_task("start"), 1)
        final = self.output.getvalue().splitlines()[-1]
        self.assertTrue(final.startswith("FAIL — Windows 隔离未启动"))
        self.assertIn(".ovpn", final)
        self.assertIn("自动读取或导入节点", final)
        self.probe.assert_not_called()
        start.assert_not_called()
        check.assert_not_called()
        self.assertFalse(self.path.exists())

    def test_launcher_tests_sole_candidate_and_only_asks_to_save(self):
        self.discover.return_value = ([("本地连接", self.first)], [])
        self.assertEqual(self.run_setup([""], ready=True), 0)
        self.probe.assert_called_once()
        self.assertEqual(self.runner.existing_node(self.path)[1], self.runner.cfg.safe_candidate(self.first))

    def test_failed_probe_and_syntax_keep_original(self):
        original = self.write_saved()
        for stage in ("probe", "syntax"):
            with self.subTest(stage=stage):
                self.probe.side_effect = RuntimeError("fixture") if stage == "probe" else None
                self.syntax.side_effect = ValueError("fixture") if stage == "syntax" else None
                self.assertEqual(self.run_setup(["2", "q"]), 1)
                self.assertEqual(self.path.read_bytes(), original)

    def test_ready_probe_failure_returns_to_discovery_without_saving(self):
        original = self.write_saved()
        self.probe.side_effect = RuntimeError("fixture")
        self.assertEqual(self.run_setup(["q"], ready=True), 1)
        self.discover.assert_called_once()
        self.assertEqual(self.path.read_bytes(), original)

    def test_cancel_before_and_after_selected_probe(self):
        original = self.write_saved()
        self.assertEqual(self.run_setup(["q"]), 1)
        self.probe.assert_not_called()
        self.assertEqual(self.run_setup(["2", "q"]), 1)
        self.assertEqual(self.path.read_bytes(), original)

    def test_inspect_does_not_transmit_probe_or_persist_candidates(self):
        self.assertEqual(self.run_setup([], inspect=True), 0)
        self.discover.assert_called_once()
        self.binary.assert_not_called()
        self.probe.assert_not_called()
        self.syntax.assert_not_called()
        self.socket.assert_not_called()
        self.assertEqual(list(self.root.iterdir()), [])
        self.assertNotIn("one.lan", self.output.getvalue())
        self.assertNotIn("fixture-secret", self.output.getvalue())

    def test_empty_discovery_offers_only_one_vpn_choice_without_saving(self):
        self.discover.return_value = ([], [])
        identity = self.runner.runtime.VPNIdentity("utun14", 25, "10.0.0.2", 110)
        self.mock(self.runner.runtime, "current_vpn", return_value=identity)
        before = (Path(__file__).resolve().parents[1] / "nodes.example.json").read_bytes()
        self.path.write_bytes(before)
        for answer, expected in (("", identity), ("Q", 1)):
            with self.subTest(answer=answer), patch("builtins.input", side_effect=[answer]) as prompt:
                self.assertEqual(self.runner.setup_nodes(ready=True, offer_vpn=True), expected)
                prompt.assert_called_once()
                self.assertEqual(self.path.read_bytes(), before)
        self.probe.assert_not_called()
        self.syntax.assert_not_called()

    def test_graphical_start_reuses_vpn_without_another_confirmation(self):
        identity = self.runner.runtime.VPNIdentity("utun14", 25, "10.0.0.2", 110)
        self.discover.return_value = ([], [])
        vpn = self.mock(self.runner.runtime, "current_vpn", return_value=identity)
        self.assertEqual(self.run_setup([], ready=True, offer_vpn=True, graphical=True), identity)
        vpn.assert_called_once()
        self.probe.assert_not_called()
        self.assertFalse(self.path.exists())

    def test_graphical_start_saves_only_a_verified_unique_candidate(self):
        self.discover.return_value = ([("本地连接", self.first)], [])
        self.syntax.side_effect = ValueError("invalid fixture configuration")
        self.assertEqual(self.run_setup([], ready=True, graphical=True), 1)
        self.assertFalse(self.path.exists())
        self.syntax.side_effect = None
        self.syntax.reset_mock()
        self.assertEqual(self.run_setup([], ready=True, graphical=True), 0)
        self.assertEqual(self.runner.existing_node(self.path)[1], self.runner.cfg.safe_candidate(self.first))
        self.assertEqual(self.syntax.call_count, 2)

    def test_graphical_start_does_not_guess_between_multiple_candidates(self):
        # Discovery in setUp provides two distinct usable connections.
        vpn = self.mock(self.runner.runtime, "current_vpn", side_effect=AssertionError("unexpected fallback"))
        with self.assertRaisesRegex(RuntimeError, "多个候选"):
            self.run_setup([], ready=True, offer_vpn=True, graphical=True)
        self.probe.assert_not_called()
        vpn.assert_not_called()
        self.assertFalse(self.path.exists())


class VPNCoordinatorTests(unittest.TestCase):
    def setUp(self):
        import runner
        self.r = runner
        guard = patch.object(runner, "prepare", return_value=0)
        self.prepare = guard.start()
        self.addCleanup(guard.stop)
        workspace = tempfile.TemporaryDirectory(prefix="启动收据 ")
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)
        location = patch.object(runner, "ROOT", self.root)
        location.start()
        self.addCleanup(location.stop)
        self.identity = runner.runtime.VPNIdentity("utun14", 25, "10.0.0.2", 110)
        self.plan = runner.cfg.VpnPlan("utun14", "en0", (), ("0.0.0.0/2",))
        self.node = {"type":"http", "tag":runner.cfg.NODE, "server":"127.0.0.1", "server_port":51501,
                     "username":"vpn", "password":"fixture-pipe-secret".ljust(40, "x")}
        self.payload = {"identity":vars(self.identity).copy(), "plan":runner.plan_digest(self.plan),
                        "node":self.node.copy(), "egress":"1.1.1.1"}

    def read(self, data):
        return self.r.read_vpn_session(io.BytesIO((json.dumps(data) + "\n").encode("ascii")))

    def test_handoff_rechecks_identity_plan_and_loopback_node(self):
        with patch.object(self.r.runtime, "current_vpn", return_value=self.identity), \
                patch.object(self.r.cfg, "vpn_plan", return_value=self.plan):
            result = self.read(self.payload)
            self.assertEqual(result.identity, self.identity)
            self.assertEqual(result.plan, self.plan)
            self.assertEqual(result.node["server_port"], self.node["server_port"])
            changed = [{**self.payload, "identity":{**self.payload["identity"], "generation":9}},
                       {**self.payload, "plan":"old-plan"}, {**self.payload, "extra":True},
                       {**self.payload, "node":{**self.node,"server":"vpn.example.org"}},
                       {**self.payload, "node":{**self.node,"detour":"another"}},
                       {**self.payload, "node":{**self.node,"username":"other"}}]
            for data in changed:
                with self.assertRaises((ValueError, RuntimeError)):
                    self.read(data)

    def test_cancellation_or_failed_preflight_never_requests_admin(self):
        r = self.r
        with patch.object(r.platform, "system", return_value="Darwin"), \
                patch.object(r.os, "geteuid", return_value=501, create=True), \
                patch.object(r, "setup_nodes") as setup, \
                patch.object(r.runtime, "vpn_bridge", return_value=contextlib.nullcontext(self.node)), \
                patch.object(r, "vpn_preflight") as preflight, \
                patch.object(r, "mac_claude_running", return_value=False), \
                patch.object(r.subprocess, "run", side_effect=AssertionError("unexpected subprocess")) as run, \
                patch.object(r.subprocess, "Popen", side_effect=AssertionError("unexpected worker")) as spawn:
            setup.return_value = 1
            self.assertEqual(r.desktop_start(), 1)
            preflight.assert_not_called()
            setup.return_value = self.identity
            preflight.side_effect = RuntimeError("fixture unavailable")
            with self.assertRaisesRegex(RuntimeError, "fixture unavailable"):
                r.desktop_start()
            self.prepare.assert_not_called()
            preflight.side_effect = None
            preflight.return_value = self.payload
            self.prepare.return_value = 1
            self.assertEqual(r.desktop_start(), 1)
            self.prepare.return_value = 0
            with patch("builtins.input", return_value="Q"):
                self.assertEqual(r.desktop_start(), 1)
            run.assert_not_called()
            spawn.assert_not_called()

    def test_eof_locks_policy_despite_closed_stdout_and_allows_stop(self):
        import socket
        from unittest.mock import MagicMock, Mock
        worker = self.r.VPNSession(self.identity, self.plan, self.node, self.payload["egress"])
        api = Mock()
        child = Mock()
        child.poll.return_value = None
        server = Mock()
        peers = []
        for request in (b"verify\n", b"stop\n"):
            peer = MagicMock()
            peer.makefile.return_value = io.BytesIO(request)
            peers.append(peer)
        server.accept.side_effect = [(peer, None) for peer in peers]
        owner_end, read_end = socket.socketpair()
        owner_end.close()
        with read_end, patch.object(self.r.sys, "stdin", read_end), \
                patch.object(self.r.runtime, "require_vpn"), patch.object(self.r, "verify") as probe, \
                patch.object(self.r, "mac_claude_running", return_value=False), \
                patch("builtins.print", side_effect=BrokenPipeError):
            stopped = self.r.serve(server, child, api, None, "utun15", 26, worker)
        self.assertIs(stopped, peers[1].dup.return_value)
        api.switch.assert_called_once_with(self.r.cfg.TEST)
        api.drain_claude.assert_called_once()
        probe.assert_not_called()
        self.assertTrue(peers[0].sendall.call_args.args[0].startswith(b"FAIL"))

    def test_desktop_worker_handoff_uses_pipe_and_keeps_tty(self):
        r = self.r
        with patch.object(r.platform, "system", return_value="Darwin"), \
                patch.object(r.os, "geteuid", return_value=501, create=True), \
                patch.object(r, "setup_nodes", return_value=self.identity), \
                patch.object(r.runtime, "require_vpn"), \
                patch.object(r.runtime, "vpn_bridge", return_value=contextlib.nullcontext(self.node)), \
                patch.object(r, "vpn_preflight", return_value=self.payload), \
                patch.object(r, "mac_claude_running", return_value=False), \
                patch("builtins.input", return_value=""), patch.object(r.subprocess, "run") as run, \
                patch.object(r.subprocess, "Popen") as spawn:
            child = spawn.return_value.__enter__.return_value
            child.stdout = io.StringIO("READY — fixture\n")
            child.returncode = 0
            child.wait.return_value = 0
            self.assertEqual(r.desktop_start(), 0)
            run.assert_called_once_with(["/usr/bin/sudo","-v"], check=True)
            args, kwargs = spawn.call_args
            self.assertIn("--vpn-session", args[0])
            self.assertIn("--desktop-worker", args[0])
            self.assertFalse(kwargs.get("start_new_session", False))
            self.assertEqual(kwargs["stdin"], r.subprocess.PIPE)
            self.assertNotIn(self.node["password"], repr(spawn.call_args))
            self.assertEqual(json.loads(child.stdin.write.call_args.args[0]), self.payload)
            child.stdin.flush.assert_called_once()
            child.stdin.close.assert_called_once()
        receipt = json.loads(next((self.root / "logs").glob("*.json")).read_bytes())
        self.assertEqual(receipt["phase"], "exited_after_ready")
        self.assertIsNotNone(receipt["ready_at_utc"])
        self.assertIsNone(receipt["failure_cause"])
        self.assertEqual(receipt["worker_exit_code"], 0)
        self.assertEqual(receipt["launcher_exit_code"], 0)
        self.assertNotIn("PASS", json.dumps(receipt))
        self.assertNotIn(self.node["password"], json.dumps(receipt))

    def test_graphical_start_waits_for_manual_quit_and_authorizes_one_worker(self):
        from unittest.mock import MagicMock
        r = self.r
        session = MagicMock(spec=r.socket.socket)
        child = MagicMock(returncode=0)
        child.stdout = io.StringIO("READY — fixture\n")
        child.wait.return_value = 0
        with patch.object(r.platform, "system", return_value="Darwin"), \
                patch.object(r.os, "geteuid", return_value=501, create=True), \
                patch.object(r, "setup_nodes", return_value=0) as setup, \
                patch.object(r, "page_start_check") as checks, \
                patch.object(r, "mac_claude_running", side_effect=[True, True, False]) as running, \
                patch.object(r.time, "sleep"), \
                patch.object(r.runtime, "native_admin_worker", return_value=contextlib.nullcontext(child)) as admin, \
                patch.object(r.subprocess, "Popen", side_effect=AssertionError("unexpected worker")), \
                patch.object(r.subprocess, "run", side_effect=AssertionError("unexpected command")), \
                patch("builtins.input", side_effect=AssertionError("duplicate confirmation")), \
                contextlib.redirect_stdout(io.StringIO()) as messages:
            self.assertEqual(r.desktop_start(graphical=True, session_control=session), 0)
        self.assertGreaterEqual(running.call_count, 3)
        self.assertIn("⌘Q", messages.getvalue())
        setup.assert_called_once_with(ready=True, offer_vpn=True, graphical=True)
        checks.assert_called_once_with()
        admin.assert_called_once_with("start", vpn_session=False, session_control=session)
        session.close.assert_called_once_with()

    def test_failed_worker_receipt_only_keeps_allowlisted_events(self):
        from unittest.mock import Mock
        allowed = {"stage":"overlay_egress", "cause":"ordinary_reset", "attempt":1}
        cleanup = {"stage":"cleanup", "cause":"restored", "attempt":1}
        secret = "do-not-save-token"
        with self.r.DesktopReceipt() as receipt:
            receipt.worker = Mock(returncode=31)
            receipt.launcher_code = 31
            receipt.observe("FAIL — " + secret)
            for bad in [None, {}, [secret], {**allowed,"detail":secret}, {**allowed,"stage":secret},
                        {**allowed,"cause":[secret]}, {**allowed,"attempt":True}, {**allowed,"attempt":4}]:
                receipt.observe("CC-DIAG " + json.dumps(bad))
            receipt.observe("CC-DIAG bad JSON " + secret)
            for item in (allowed, cleanup):
                receipt.observe("CC-DIAG " + json.dumps(item) + "\n")
        text = next((self.root / "logs").glob("*.json")).read_text()
        result = json.loads(text)
        self.assertNotIn(secret, text)
        self.assertEqual(result["diagnostics"], [allowed, cleanup])
        self.assertEqual(result["phase"], "exited_before_ready")
        self.assertIsNone(result["ready_at_utc"])
        self.assertEqual(result["worker_exit_code"], 31)
        self.assertEqual(result["failure_cause"], "ordinary_reset")
        self.assertTrue(result["ended_utc"].endswith("+00:00"))

    def test_unclassified_auth_failure_preserves_error_and_never_logs_command(self):
        from subprocess import CalledProcessError
        err = CalledProcessError(7, ["fixture", "fixture-secret"])
        with self.assertRaises(CalledProcessError) as seen:
            with self.r.DesktopReceipt() as receipt:
                receipt.observe("Password: fixture-secret")
                raise err
        self.assertIs(seen.exception, err)
        text = next((self.root / "logs").glob("*.json")).read_text()
        self.assertNotIn("fixture", text)
        result = json.loads(text)
        self.assertEqual(result["phase"], "worker_not_started")
        self.assertIsNone(result["worker_exit_code"])
        self.assertEqual(result["launcher_exit_code"], 7)
        self.assertEqual(result["failure_cause"], "unknown")

    def test_recovered_reset_is_not_assigned_to_a_later_failure(self):
        from unittest.mock import Mock
        with self.r.DesktopReceipt() as receipt:
            receipt.worker = Mock(returncode=1)
            receipt.launcher_code = 1
            for stage, cause, attempt in (("overlay_egress", "ordinary_reset", 1),
                                          ("overlay_egress", "egress_confirmed", 2),
                                          ("cleanup", "restored", 1)):
                receipt.observe("CC-DIAG " + json.dumps(dict(stage=stage, cause=cause, attempt=attempt)))
        saved = json.loads(next((self.root / "logs").glob("*.json")).read_bytes())
        self.assertEqual(saved["failure_cause"], "unknown")
        self.assertEqual(len(saved["diagnostics"]), 3)

    def test_independent_verify_failure_and_stop_pass_survive_successful_worker_exit(self):
        from unittest.mock import Mock
        r = self.r
        fields = {key: 0 for key in r.DesktopReceipt.capture_counts}
        fields.update(role="vpn_inner", samples=2, captured=2, unknown=1, control_mismatch=1,
                      drops=0, control_seen=True, capture_ok=True)
        sink = io.StringIO()
        with contextlib.redirect_stdout(sink):
            r.step_event("verify", "started")
            r.step_event("verify", "sampled", claude_rejects=3, dns_seen=True, cause="capture_incomplete",
                         capture=fields)
            r.step_event("verify", "fail", cause="capture_incomplete")
            r.step_event("stop", "started")
            with patch.object(r.socket, "if_nameindex", return_value=[]), \
                    patch.object(r, "network_baseline", return_value=("baseline",)):
                r.finish_stop(Mock(), "utun42", ("baseline",), Mock())
        with r.DesktopReceipt() as receipt:
            receipt.worker = Mock(returncode=0)
            receipt.launcher_code = 0
            receipt.observe("READY — ready")
            for line in sink.getvalue().splitlines():
                receipt.observe(line)
        saved = json.loads(next((self.root / "logs").glob("*.json")).read_bytes())
        self.assertEqual(saved["phase"], "exited_after_ready")
        self.assertEqual(saved["checks"]["stop"]["status"], "pass")
        self.assertEqual(saved["checks"]["verify"]["status"], "fail")
        sample = saved["checks"]["verify"]["attempts"][0]["sample"]
        self.assertEqual(sample, dict(claude_rejects=3, dns_seen=True, cause="capture_incomplete", capture=fields))
        self.assertEqual(saved["failure_cause"], "capture_incomplete")

    def test_only_allowlisted_capture_metadata_and_completed_steps_are_reported(self):
        from unittest.mock import Mock
        r = self.r
        fields = {key: 0 for key in r.DesktopReceipt.capture_counts}
        fields.update(role="physical", captured=None, drops=None, control_seen=False, capture_ok=False)
        secret = "do-not-store-this"
        event = dict(step="verify", status="sampled", claude_rejects=0, dns_seen=False,
                     cause="control_missing", capture=fields)
        invalid = [
            {**event, "command": secret}, {**event, "dns_seen": 0}, {**event, "claude_rejects": -1},
            {**event, "step": "stop"}, {**event, "cause": secret}, {**event, "capture": {}},
            *[{**event, "capture": {**fields, key: value}} for key, value in (
                ("role", secret), ("captured", False), ("drops", -1), ("leaks", 2**31),
                ("control_seen", 1), ("payload", secret))],
        ]
        with r.DesktopReceipt() as receipt:
            receipt.worker = Mock(returncode=1)
            for attempt in range(9):
                receipt.observe_step({"step": "verify", "status": "started"})
            receipt.observe("Password: " + secret)
            for value in invalid:
                receipt.observe("CC-STEP " + json.dumps(value))
            receipt.observe_step({"step": "stop", "status": "pass"})
        raw = next((self.root / "logs").glob("*.json")).read_text()
        saved = json.loads(raw)
        self.assertNotIn(secret, raw)
        self.assertEqual(saved["checks"]["stop"], {"status": "unobserved", "attempts": []})
        self.assertEqual(saved["checks"]["verify"]["status"], "incomplete")
        self.assertEqual(len(saved["checks"]["verify"]["attempts"]), 8)
        self.assertNotIn("sample", saved["checks"]["verify"]["attempts"][-1])

    def test_stop_failure_reaches_both_caller_and_launcher(self):
        from unittest.mock import Mock
        r, peer = self.r, Mock()
        with patch.object(r.socket, "if_nameindex", return_value=[]), \
                patch.object(r, "network_baseline", side_effect=OSError("read failed")), \
                patch.object(r.time, "sleep"), patch.object(r, "step_event") as event, \
                self.assertRaisesRegex(RuntimeError, "快照"):
            r.finish_stop(peer, "utun42", (), None)
        event.assert_called_once_with("stop", "fail", cause="restore_unconfirmed")
        self.assertTrue(peer.sendall.call_args.args[0].startswith(b"FAIL"))

    def test_validated_capture_streams_and_exit_codes_are_independent(self):
        from unittest.mock import Mock
        r = self.r
        fields = {key: 0 for key in r.DesktopReceipt.capture_counts}
        fields.update(samples=1, captured=1, drops=0, control_seen=True, capture_ok=True, blank_lines=1)
        streams = [dict(fields, role=role) for role in ("vpn_outer", "vpn_inner")]
        path = dict(native_result="answer", native_doh_on_tun=False, udp53_result="reply", udp53_hijack=True)
        event = dict(step="verify", status="sampled", streams=streams, claude_rejects=4,
                     dns_seen=True, dns_path=path)
        self.assertFalse(r.DesktopReceipt.valid_step({**event, "streams": streams[::-1]}))
        self.assertFalse(r.DesktopReceipt.valid_step({**event, "streams": [{**streams[0], "address": "private"}]}))
        self.assertFalse(r.DesktopReceipt.valid_step({**event, "streams": [streams[0], {**streams[1], "drops": None}]}))
        with r.DesktopReceipt() as receipt:
            receipt.worker = Mock(returncode=0)
            receipt.launcher_code = 0
            receipt.observe_step(dict(step="verify", status="started"))
            receipt.observe_step(dict(step="verify", status="pass"))
            self.assertEqual(receipt.checks["verify"][-1]["status"], "incomplete")
            receipt.observe("CC-STEP " + json.dumps(event))
            receipt.observe_step(dict(step="verify", status="pass"))
        report = json.loads(next((self.root / "logs").glob("*.json")).read_bytes())
        attempt = report["checks"]["verify"]["attempts"][-1]
        self.assertEqual(report["checks"]["verify"]["status"], "pass")
        self.assertEqual(attempt["sample"]["streams"], streams)
        self.assertLessEqual(attempt["started_utc"], attempt["ended_utc"])
        self.assertEqual(report["checks"]["stop"]["status"], "unobserved")

    def test_encrypted_native_dns_receipt_requires_both_independent_paths(self):
        r = self.r
        counts = dict.fromkeys(r.DesktopReceipt.capture_counts, 0)
        streams = [dict(counts, role=role, captured=1, samples=1, control_seen=True, capture_ok=True, drops=0)
                   for role in ("vpn_outer", "vpn_inner")]
        path = dict(native_result="no_record", native_doh_on_tun=True, udp53_result="reply", udp53_hijack=True)
        event = dict(step="verify", status="sampled", streams=streams, claude_rejects=2, dns_seen=False)
        confirmed = dict(event, dns_path=path, native_path_status="tun_doh", native_doh_evidence="tun_doh")
        self.assertTrue(r.DesktopReceipt.valid_step(confirmed))
        self.assertTrue(r.DesktopReceipt.valid_step(dict(confirmed, native_doh_sources={"archive":"socket_after_missing", "live":"tun_doh"})))
        for sources in ({"archive":"path_changed", "live":"tun_doh"}, {"archive":"socket_unconfirmed"},
                        {"archive":"tun_doh", "resolver":"private.invalid"}):
            self.assertFalse(r.DesktopReceipt.valid_step(dict(confirmed, native_doh_sources=sources)))
        for detail in ("socket_after_missing", "secret-input", {"host": "private.invalid"}):
            self.assertFalse(r.DesktopReceipt.valid_step(dict(confirmed, native_doh_evidence=detail)))
        unconfirmed = dict(confirmed, dns_path={**path, "native_doh_on_tun":False}, native_path_status="unconfirmed",
                           native_doh_evidence="socket_after_missing")
        self.assertTrue(r.DesktopReceipt.valid_step(unconfirmed))
        self.assertFalse(r.DesktopReceipt.valid_step(dict(unconfirmed, native_doh_evidence="tun_doh")))
        with r.DesktopReceipt() as receipt:
            for diff in ({"native_result": "cached_no_record"}, {"native_doh_on_tun": False},
                         {"udp53_result": "timeout"}, {"udp53_hijack": False},
                         {"destination": "must-not-persist"}, {}):
                receipt.observe_step(dict(step="verify", status="started"))
                receipt.observe_step(dict(event, dns_path={**path, **diff}))
                receipt.observe_step(dict(step="verify", status="pass"))
                self.assertEqual(receipt.checks["verify"][-1]["status"], "incomplete" if diff else "pass")
        report = next((self.root / "logs").glob("*.json")).read_text()
        self.assertNotIn("must-not-persist", report)
        self.assertFalse(json.loads(report)["checks"]["verify"]["attempts"][-1]["sample"]["dns_seen"])

    def test_worker_shim_isolates_process_group_and_preserves_sudo_ticket(self):
        r = self.r
        with patch.object(r.sys, "platform", "darwin"), \
                patch.object(r.sys, "argv", ["runner.py", "--desktop-worker", "--vpn-session"]), \
                patch.object(r.os, "setpgid", create=True) as group, \
                patch.object(r.os, "execv", side_effect=RuntimeError("mock exec")) as execute:
            with self.assertRaisesRegex(RuntimeError, "mock exec"):
                r.main()
            group.assert_called_once_with(0, 0)
            executable, argv = execute.call_args.args
            self.assertEqual(executable, "/usr/bin/sudo")
            self.assertEqual(argv[:3], ["sudo","-n","--"])
            self.assertEqual(argv[-2:], ["start","--vpn-session"])
            self.assertNotIn(self.node["password"], repr(argv))


class VPNStartupChecks(unittest.TestCase):
    """Exercise retry and latch decisions without sockets, processes, or system changes."""

    def setUp(self):
        import errno
        import runner
        from unittest.mock import Mock
        self.r = runner
        self.errno = errno
        self.session = runner.VPNSession(object(), object(), {}, "fixture baseline")
        self.obs = object()
        self.trace = Mock()
        self.identity = self.mock(runner.runtime, "require_vpn", "identity")
        self.mock(runner.select, "select", "owner_pipe", return_value=([], [], []))
        self.routes = self.mock(runner.cfg, "check_vpn_overlay", "routes")
        self.dns = self.mock(runner.env, "confirm_routes", "dns")
        self.ordinary = self.mock(runner, "ordinary_ipv4", "ordinary", return_value=self.session.egress)
        self.proxy = self.mock(runner.env, "probe_node", "proxy", return_value=self.session.egress)
        self.diag = self.mock(runner, "vpn_diagnostic", "diag")
        self.pause = self.mock(runner.time, "sleep", "pause")
        self.clock = self.mock(runner.time, "monotonic", "clock", return_value=0.0)

    def mock(self, obj, attr, trace_name, **kwargs):
        patcher = patch.object(obj, attr, **kwargs)
        replacement = patcher.start()
        self.addCleanup(patcher.stop)
        self.trace.attach_mock(replacement, trace_name)
        return replacement

    def check(self, stage="overlay_egress"):
        return self.session.check_egress("fixture core", stage=stage, obs=self.obs, tun="utun20")

    def reset_error(self):
        return self.r.OrdinaryProbeError("ordinary_reset", self.errno.ECONNRESET, stage="tls")

    def test_transient_reset_rechecks_identity_routes_and_dns_before_retry(self):
        from unittest.mock import call
        self.ordinary.side_effect = [self.reset_error(), self.session.egress]
        self.check()
        self.assertEqual(self.ordinary.call_args_list, [call(self.obs), call(self.obs)])
        names = [c[0] for c in self.trace.mock_calls if c[0] not in ("clock", "diag", "pause")]
        one = ["identity", "owner_pipe", "routes", "dns", "ordinary"]
        self.assertEqual(names, one + one + ["proxy"])
        self.assertEqual(self.diag.call_args_list, [call("overlay_egress", "ordinary_reset", 1),
                                                   call("overlay_egress", "egress_confirmed", 2)])
        self.assertFalse(self.session.invalidated)

    def test_only_three_attempts_on_repeated_resets(self):
        from unittest.mock import call
        self.ordinary.side_effect = self.reset_error()
        with self.assertRaisesRegex(RuntimeError, "第 3 次"):
            self.check()
        self.assertEqual(self.routes.call_count, 3)
        self.assertEqual(self.ordinary.call_count, 3)
        self.assertEqual(self.pause.call_count, 2)
        self.proxy.assert_not_called()
        self.assertEqual(self.diag.call_args_list,
                         [call("overlay_egress", "ordinary_reset", n) for n in (1, 2, 3)])

    def test_deterministic_outcomes_do_not_retry_even_with_reset_errno(self):
        for cause in ("unknown_owner", "policy_reject", "outbound_error", "tls_error"):
            with self.subTest(cause=cause):
                self.trace.reset_mock()
                self.ordinary.side_effect = self.r.OrdinaryProbeError(cause, self.errno.ECONNRESET)
                with self.assertRaises(RuntimeError):
                    self.check()
                self.diag.assert_called_once_with("overlay_egress", cause, 1)
                self.ordinary.assert_called_once()
                self.proxy.assert_not_called()
                self.pause.assert_not_called()

    def test_both_egress_mismatches_stop_without_retry(self):
        for first_matches in (False, True):
            with self.subTest(ordinary_matches=first_matches):
                self.trace.reset_mock()
                self.ordinary.return_value = self.session.egress if first_matches else "different"
                self.proxy.return_value = "different"
                with self.assertRaisesRegex(RuntimeError, "偏离"):
                    self.check()
                self.diag.assert_called_once_with("overlay_egress", "exit_mismatch", 1)
                self.ordinary.assert_called_once()
                self.assertEqual(self.proxy.call_count, int(first_matches))
                self.pause.assert_not_called()

    def test_verify_and_pre_tun_never_retry(self):
        for stage in ("before_tun", "verify_egress"):
            with self.subTest(stage=stage):
                self.trace.reset_mock()
                self.ordinary.side_effect = self.reset_error()
                with self.assertRaisesRegex(RuntimeError, "第 1 次"):
                    self.check(stage)
                self.diag.assert_called_once_with(stage, "ordinary_reset", 1)
                self.ordinary.assert_called_once()
                self.pause.assert_not_called()

    def test_route_convergence_is_initial_only(self):
        self.routes.side_effect = [RuntimeError("publishing"), None, RuntimeError("route disappeared")]
        with self.assertRaisesRegex(RuntimeError, "publishing"):
            self.session.check_overlay("utun20", starting=True)
        self.assertFalse(self.session.invalidated)
        self.session.check_overlay("utun20", starting=True)
        with self.assertRaisesRegex(RuntimeError, "route disappeared"):
            self.session.check_overlay("utun20")
        self.assertTrue(self.session.invalidated)
        with self.assertRaises(RuntimeError):
            self.session.check_overlay("utun20", starting=True)
        self.assertEqual(self.routes.call_count, 3)

    def test_identity_loss_latches_even_during_initial_convergence(self):
        self.identity.side_effect = RuntimeError("generation changed")
        with self.assertRaisesRegex(RuntimeError, "generation changed"):
            self.session.check_overlay("utun20", starting=True)
        self.assertTrue(self.session.invalidated)
        self.identity.side_effect = None
        with self.assertRaises(RuntimeError):
            self.check()
        self.ordinary.assert_not_called()
        self.routes.assert_not_called()

    def test_original_vpn_scope_loss_aborts_before_any_retry(self):
        self.routes.side_effect = self.r.cfg.VpnScopeError("scoped_unreachable", "fixture unreachable")
        with self.assertRaises(self.r.cfg.VpnScopeError):
            self.session.check_overlay("utun20", starting=True)
        self.assertTrue(self.session.invalidated)
        self.diag.assert_called_once_with("overlay_routes", "scoped_unreachable")
        self.ordinary.assert_not_called()

    def test_identity_loss_between_attempts_never_redials(self):
        self.identity.side_effect = [None, RuntimeError("generation changed")]
        self.ordinary.side_effect = self.reset_error()
        with self.assertRaisesRegex(RuntimeError, "generation changed"):
            self.check()
        self.ordinary.assert_called_once()
        self.proxy.assert_not_called()
        self.assertTrue(self.session.invalidated)

    def test_expired_deadline_stops_retry(self):
        self.clock.side_effect = [0, 5]
        self.ordinary.side_effect = self.reset_error()
        with self.assertRaisesRegex(RuntimeError, "第 1 次"):
            self.check()
        self.ordinary.assert_called_once()
        self.pause.assert_not_called()

    def test_failed_setup_confirms_network_restored_and_preserves_original_error(self):
        r = self.r
        failure = RuntimeError("controlled failure")
        with patch.object(r.socket, "if_nameindex", return_value=[]), \
                patch.object(r, "network_baseline", side_effect=[OSError(), ("baseline",)]), \
                patch.object(self.session, "check_restored") as restored, patch("builtins.print"), \
                self.assertRaises(RuntimeError) as caught:
            with r.check_failed_setup(self.session, ("baseline",), "utun20"):
                raise failure
        self.assertIs(caught.exception, failure)
        restored.assert_called_once()
        self.diag.assert_called_once_with("cleanup", "restored")

    def test_failed_setup_cannot_claim_recovery_while_project_tun_exists(self):
        r = self.r
        with patch.object(r.socket, "if_nameindex", return_value=[(88, "utun20")]), \
                patch.object(r, "network_baseline") as readback, \
                patch.object(self.session, "check_restored") as restored, \
                self.assertRaisesRegex(RuntimeError, "controlled failure.+未能确认"):
            with r.check_failed_setup(self.session, ("baseline",), "utun20"):
                raise RuntimeError("controlled failure")
        readback.assert_not_called()
        restored.assert_not_called()
        self.diag.assert_called_once_with("cleanup", "restore_unconfirmed")


class DesktopScopeV2Tests(unittest.TestCase):

    def test_default_scan_excludes_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp).resolve()
            cli = home / ".claude" / "settings.json"
            desktop = (
                home / "Library" / "Application Support"
                / "Claude" / "claude_desktop_config.json"
            )

            cli.parent.mkdir(parents=True)
            desktop.parent.mkdir(parents=True)

            raw = b'{"env":{"NODE_TLS_REJECT_UNAUTHORIZED":"0"}}'
            cli.write_bytes(raw)
            desktop.write_bytes(raw)

            with patch.object(opt.Path, "home", return_value=home),                  patch.object(opt.platform, "system", return_value="Darwin"):

                self.assertNotIn("settings", opt.targets())
                self.assertIn("settings", opt.targets(include_cli=True))

                with patch.object(opt, "read_file",
                                  wraps=opt.read_file) as read:
                    plan = opt.scan()
                    self.assertEqual(
                        [edit.key for edit in plan], ["desktop"]
                    )
                    self.assertNotIn(
                        cli, [call.args[0] for call in read.call_args_list]
                    )

                explicit = opt.scan(include_cli=True)
                self.assertEqual(
                    {edit.key for edit in explicit},
                    {"desktop", "settings"}
                )

                self.assertEqual(cli.read_bytes(), raw)
                self.assertEqual(desktop.read_bytes(), raw)


class DesktopScopeTransactionTests(unittest.TestCase):
    """T05 补充验收：默认作用域隔离与旧版 CLI 事务的授权回滚。"""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name).resolve()
        self.home = root / "home"
        self.home.mkdir()
        self.cli = self.home / ".claude" / "settings.json"
        self.desktop = (
            self.home / "Library" / "Application Support"
            / "Claude" / "claude_desktop_config.json"
        )
        self.cli.parent.mkdir(parents=True)
        self.desktop.parent.mkdir(parents=True)
        self.raw = b'{"env":{"NODE_TLS_REJECT_UNAUTHORIZED":"0"}}'
        self.fixed = b'{"env":{}}'
        self.cli.write_bytes(self.raw)
        self.desktop.write_bytes(self.raw)
        self.backups = root / "backups"
        for change in (patch.object(opt, "BACKUPS", self.backups),
                       patch.object(opt.Path, "home", return_value=self.home),
                       patch.object(opt.platform, "system", return_value="Darwin")):
            change.start()
            self.addCleanup(change.stop)

    def legacy_transaction(self, attempted=(True, True), state="applied"):
        """构造旧版本记录的 CLI + Desktop 双文件事务，模拟升级前遗留备份。"""
        directory = self.backups / "txn-20260101T000000000000Z-fixture01"
        directory.mkdir(parents=True)
        records = []
        for index, (key, path) in enumerate((("settings", self.cli), ("desktop", self.desktop))):
            (directory / f"{index:03d}.original").write_bytes(self.raw)
            records.append({"key": key, "path": str(path), "before": opt.digest(self.raw),
                            "after": opt.digest(self.fixed), "attempted": attempted[index]})
        opt.save_state(directory, records, state)
        # 事务已写入后的现场：两个文件都处于变更后状态。
        self.cli.write_bytes(self.fixed)
        self.desktop.write_bytes(self.fixed)
        return directory, records

    def test_default_optimize_never_touches_cli_configuration(self):
        with patch("builtins.input", return_value="YES"):
            self.assertEqual(opt.optimize(), 0)
        self.assertEqual(self.desktop.read_bytes(), self.fixed)
        self.assertEqual(self.cli.read_bytes(), self.raw)
        manifest = next(opt.history())[1]
        self.assertEqual([record["key"] for record in manifest["files"]], ["desktop"])
        self.assertEqual(manifest["files"][0]["path"], str(self.desktop))

    def test_explicit_internal_scan_reports_cli_without_writing(self):
        plan = opt.scan(include_cli=True)
        self.assertEqual({edit.key for edit in plan}, {"settings", "desktop"})
        self.assertFalse(self.backups.exists())
        self.assertEqual(self.cli.read_bytes(), self.raw)
        self.assertEqual(self.desktop.read_bytes(), self.raw)

    def test_dashboard_default_preview_hides_cli_configuration(self):
        import runner
        model = runner.DashboardState()
        with patch.object(runner, "ROOT", self.home), \
                patch.object(runner.runtime, "mac_connection_overview",
                             return_value={"state": "tunnel_sampled", "message": "fixture"}):
            with patch.object(runner.runtime, "discover_nodes", return_value=([], [])):
                with patch.object(runner, "existing_node", return_value=(None, None)):
                    model.preview()
        plan = model.state()["plan"]
        self.assertEqual(plan["scanned"], ["claude_desktop_config.json"])
        self.assertEqual([item["name"] for item in plan["files"]],
                         ["claude_desktop_config.json"])
        self.assertNotIn("settings.json", json.dumps(plan))
        self.assertEqual(self.cli.read_bytes(), self.raw)

    def test_legacy_cli_transaction_rollback_remains_authorized(self):
        self.legacy_transaction()
        self.assertEqual(opt.rollback(), 0)
        self.assertEqual(self.cli.read_bytes(), self.raw)
        self.assertEqual(self.desktop.read_bytes(), self.raw)
        self.assertEqual(next(opt.history())[1]["state"], "restored")

    def test_legacy_cli_unclaimed_target_is_not_overwritten(self):
        # 崩溃中断的现场是写前声明态 applying：被认领的 CLI 文件可恢复，
        # 另一目标若外部已改动则不覆盖。
        _, records = self.legacy_transaction(attempted=(True, False), state="applying")
        external = b'{"external":"kept"}'
        self.desktop.write_bytes(external)
        self.assertEqual(opt.rollback(), 0)
        self.assertEqual(self.cli.read_bytes(), self.raw)
        self.assertEqual(self.desktop.read_bytes(), external)
        self.assertEqual([record["attempted"] for record in next(opt.history())[1]["files"]],
                         [True, False])

    def test_legacy_cli_external_edit_stops_restore_without_partial_write(self):
        self.legacy_transaction()
        external = b'{"external":"newer"}'
        self.cli.write_bytes(external)
        with self.assertRaisesRegex(ValueError, "其他操作"):
            opt.rollback()
        self.assertEqual(self.cli.read_bytes(), external)
        self.assertEqual(self.desktop.read_bytes(), self.fixed)


class ProtectionStatusTests(unittest.TestCase):
    """T08：实时保护状态与历史验收结论必须分离。"""

    def setUp(self):
        import runner
        self.runner = runner

    def status(self, **kwargs):
        return self.runner.protection_status(**kwargs)

    def receipt(self, verify="pass", stop="pass", **extra):
        return {"version": "fixture", "ended_utc": "2026-12-01T10:00:00Z",
                "checks": {"verify": {"status": verify}, "stop": {"status": stop}}, **extra}

    def scanned(self, files=()):
        return {"files": list(files), "scanned": ["claude_desktop_config.json"],
                "completed_at_utc": "2026-12-01T09:00:00Z"}

    def test_no_session_with_history_pass_stays_unverified(self):
        value = self.status(plan=self.scanned(), receipt=self.receipt(), scope="history",
                            session={"owns": False, "active": False, "supervisor": False})
        self.assertEqual(value["acceptance"], {"scope": "history", "status": "pass",
                                               "mode": "simulated_reject_window",
                                               "ended_at_utc": "2026-12-01T10:00:00Z"})
        self.assertEqual(value["config_check"]["status"], "passed")
        self.assertEqual(value["runtime"]["ownership"], "none")
        self.assertEqual(value["runtime"]["supervisor"], "none")
        self.assertEqual(value["application"]["status"], "unverified")
        self.assertEqual(value["overall"]["level"], "unverified")
        self.assertEqual(value["overall"]["history_acceptance"], "pass")

    def test_current_window_pass_and_recovery_do_not_outlive_the_session(self):
        value = self.status(plan=self.scanned(), receipt=self.receipt(), scope="current",
                            session={"owns": False, "active": False, "supervisor": False})
        self.assertEqual(value["acceptance"]["scope"], "current")
        self.assertEqual(value["acceptance"]["status"], "pass")
        self.assertEqual(value["recovery"]["status"], "pass")
        self.assertEqual(value["recovery"]["checked_at_utc"], "2026-12-01T10:00:00Z")
        self.assertEqual(value["runtime"]["ownership"], "none")
        self.assertEqual(value["overall"]["level"], "unverified")

    def test_supervisor_alive_does_not_claim_proxy_core(self):
        value = self.status(session={"owns": True, "active": True, "supervisor": True}, scope="current")
        self.assertEqual(value["runtime"]["ownership"], "workbench")
        self.assertEqual(value["runtime"]["supervisor"], "running")
        for key in ("proxy_core", "listener", "vpn"):
            self.assertEqual(value["runtime"][key], "unknown", key)
        self.assertEqual(value["overall"]["level"], "unverified")

    def test_exited_supervisor_is_reported_not_assumed(self):
        held = self.status(session={"owns": True, "active": True, "supervisor": False})
        self.assertEqual(held["runtime"]["supervisor"], "unconfirmed")
        stopped = self.status(session={"owns": False, "active": False, "supervisor": False})
        self.assertEqual(stopped["runtime"]["supervisor"], "none")

    def test_windows_start_confirmation_is_not_application_coverage(self):
        receipt = {"version": "fixture", "test_application": "closed_owned",
                   "platform": "Windows", "checks": {}, "ended_at_utc": "2026-12-01T10:00:00Z"}
        value = self.status(receipt=receipt, scope="current",
                            session={"owns": False, "active": True, "supervisor": False})
        self.assertEqual(value["application"], {"status": "unverified", "coverage": "unknown",
                                                "evidence": "start_receipt_only"})
        self.assertEqual(value["runtime"]["proxy_core"], "unknown")
        self.assertEqual(value["acceptance"]["status"], "unobserved")
        self.assertEqual(value["overall"]["level"], "unverified")

    def test_missing_application_path_evidence_is_unverified(self):
        value = self.status(plan=self.scanned(), scope="current",
                            session={"owns": True, "active": True, "supervisor": True})
        self.assertEqual(value["application"]["status"], "unverified")
        self.assertEqual(value["application"]["coverage"], "unknown")
        self.assertEqual(value["application"]["evidence"], "none")
        self.assertNotIn("pass", json.dumps(value["application"]))

    def test_missing_timestamps_are_not_inferred(self):
        value = self.status(plan={"files": [], "scanned": []},
                            receipt={"checks": {"verify": {"status": "pass"}}})
        self.assertIsNone(value["config_check"]["checked_at_utc"])
        self.assertIsNone(value["acceptance"]["ended_at_utc"])
        self.assertIsNone(value["recovery"]["checked_at_utc"])
        self.assertEqual(value["acceptance"]["scope"], "history")

    def test_history_pass_cannot_override_conflicting_realtime_state(self):
        value = self.status(plan=self.scanned(files=[{"name": "claude_desktop_config.json"}]),
                            receipt=self.receipt(), scope="history",
                            session={"owns": True, "active": True, "supervisor": True})
        self.assertEqual(value["config_check"]["status"], "changes_pending")
        self.assertEqual(value["config_check"]["pending_files"], 1)
        self.assertEqual(value["acceptance"]["status"], "pass")
        self.assertEqual(value["runtime"]["supervisor"], "running")
        for dimension in ("proxy_core", "listener", "vpn"):
            self.assertEqual(value["runtime"][dimension], "unknown", dimension)
        self.assertEqual(value["overall"]["level"], "unverified")

    def test_core_anomaly_does_not_inherit_previous_pass(self):
        value = self.status(receipt=self.receipt(verify="pass", stop="fail",
                                                 failure_cause="proxy_exited"),
                            scope="current", session={"owns": True, "active": True, "supervisor": False})
        self.assertEqual(value["acceptance"]["status"], "pass")
        self.assertEqual(value["recovery"]["status"], "fail")
        self.assertEqual(value["failure_policy"], {"status": "unverified", "core_crash": "unverified",
                                                  "vpn_disconnect": "unverified"})
        self.assertEqual(value["overall"]["level"], "unverified")

    def test_dashboard_state_carries_independent_protection_status(self):
        import runner
        model = runner.DashboardState()
        model.reports = lambda: (None, self.receipt(), [])
        with patch.object(runner.platform, "system", return_value="Darwin"), \
                patch.object(runner.runtime, "find_sing_box", return_value=None):
            state = model.state()
        self.assertEqual(state["session"],
                         {"owns": False, "active": False, "supervisor": False,
                          "engine": "tun", "adapter_kind": "tunnel"})
        # 新引擎必须保持非默认：未显式切换时仍报告旧 TUN。
        self.assertEqual(state["protection_status"]["runtime"]["engine"], "tun")
        self.assertEqual(state["protection_status"]["acceptance"]["scope"], "history")
        self.assertEqual(state["protection_status"]["overall"]["level"], "unverified")

    def test_dashboard_renders_six_dimensions_without_greening_history(self):
        import shutil
        import subprocess
        html = self.runner.DASHBOARD_HTML
        for anchor in ("ps-config", "ps-runtime", "ps-application", "ps-acceptance",
                       "ps-failure", "ps-recovery", "ps-overall"):
            self.assertEqual(html.count('id="' + anchor + '"'), 1, anchor)
        for heading in ("配置检查", "当前会话与核心", "Claude 应用网络路径",
                        "最近模拟断线验收", "真实故障保护", "网络恢复记录"):
            self.assertIn("<h3>" + heading + "</h3>", html, heading)
        self.assertNotIn('metric("Claude 断线验收"', html)
        self.assertIn("本轮测试已经结束。", html)
        node = shutil.which("node")
        if not node:
            self.skipTest("需要可选的 Node.js 校验状态面渲染")
        js = html[html.index("function renderProtection()"):html.index("function renderJob()")]
        fixture = """
const rows={}, text={};
const kv=(id,data)=>{rows[id]=data;};
const write=(id,value)=>{text[id]=value;};
const display=value=>value==null?"":String(value);
const localDate=value=>"时间:"+value;
const state={protection_status:%s};
"""
        scenario = """
renderProtection();
if(!text["ps-overall"].startsWith("当前保护等级：未验证")) throw Error("level overstated");
if(!text["ps-overall"].includes("仅代表当时窗口")) throw Error("history pass not qualified");
if(rows["ps-application"][0][1]!=="未验证") throw Error("application overstated");
if(rows["ps-runtime"][2][1]!=="未知") throw Error("proxy core invented");
process.stdout.write(JSON.stringify([text["ps-overall"],rows["ps-acceptance"],rows["ps-recovery"]]));
"""
        value = self.status(receipt=self.receipt(), scope="history",
                            session={"owns": False, "active": False, "supervisor": False})
        proc = subprocess.run([node, "-"], input=fixture % json.dumps(value) + js + scenario,
                              text=True, capture_output=True, timeout=5, check=True)
        overall, acceptance, recovery = json.loads(proc.stdout)
        self.assertIn("未验证", overall)
        self.assertEqual(acceptance[0][1], "历史")
        self.assertEqual(recovery[0][1], "PASS")
        self.assertEqual(recovery[1][1], "历史")
