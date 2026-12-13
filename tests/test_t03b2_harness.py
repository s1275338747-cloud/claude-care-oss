"""GPT-003: the T03-B2 harness must be reviewable and provable without a launch."""
import contextlib
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("t03b2_session",
                                              ROOT / "scripts" / "t03b2_session.py")
harness = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(harness)


class FakeRun:
    """Stand-in for ``subprocess.run`` that never touches the machine."""

    def __init__(self, table=None):
        self.table = table or {}
        self.calls = []

    def __call__(self, argv, **kwargs):
        self.calls.append(list(argv))
        key = " ".join(str(item) for item in argv)
        for pattern, output in self.table.items():
            if pattern in key:
                return type("R", (), {"stdout": output, "returncode": 0, "stderr": ""})()
        return type("R", (), {"stdout": "", "returncode": 0, "stderr": ""})()


class ModeTests(unittest.TestCase):

    def test_exactly_one_mode_is_required(self):
        self.assertEqual(harness.mode_of(True, False), "auth")
        self.assertEqual(harness.mode_of(False, True), "no-auth")
        for auth, no_auth in ((False, False), (True, True)):
            with self.assertRaises(harness.HarnessError):
                harness.mode_of(auth, no_auth)


class RedactionTests(unittest.TestCase):

    def test_secrets_never_survive_in_a_report(self):
        report = {"url": "http://user:pass@127.0.0.1:1234",
                  "nested": [{"token": "tok-123"}], "plain": 7}
        clean = harness.redact_report(report, ["user", "pass", "tok-123"])
        text = json.dumps(clean, ensure_ascii=False)
        for secret in ("user", "pass", "tok-123"):
            self.assertNotIn(secret, text)
        self.assertIn("<已隐藏>", text)
        self.assertEqual(clean["plain"], 7)

    def test_redaction_ignores_empty_secrets(self):
        self.assertEqual(harness.redact("abc", ["", None, "abc"]), "<已隐藏>")


class SocketParsingTests(unittest.TestCase):

    def test_rows_are_parsed_per_pid(self):
        output = ("p100\nn127.0.0.1:47832->127.0.0.1:53001\n"
                  "p200\nn10.0.0.6:51000->104.18.32.7:443\n")
        rows = harness.split_socks(output)
        self.assertEqual(rows, [(100, "127.0.0.1:53001"), (200, "104.18.32.7:443")])

    def test_classification_separates_proxy_direct_and_upstream(self):
        claude_rows = [(100, "127.0.0.1:47832"), (100, "104.18.32.7:443"),
                       (100, "[::1]:9999")]
        core_rows = [(200, "10.0.0.6:50000->104.18.32.7:443"),
                     (200, "127.0.0.1:47832->0.0.0.0:0")]
        to_proxy, direct, upstream = harness.classify_rows(claude_rows, core_rows, 47832)
        self.assertEqual(to_proxy, [(100, "127.0.0.1:47832")])
        self.assertEqual([row[1] for row in direct], ["104.18.32.7:443"])
        self.assertEqual([row[1] for row in upstream], ["10.0.0.6:50000->104.18.32.7:443"])


class SnapshotTests(unittest.TestCase):

    def test_route_and_dns_facts_are_read_only_queries(self):
        run = FakeRun({"route -n get default": "gateway: 10.0.0.1\ninterface: utun4\n",
                       "route -n get 1.1.1.1": "interface: utun4\n",
                       "scutil --dns": "  nameserver[0] : 10.0.0.1\n"})
        snapshot = harness.network_snapshot(run=run)
        self.assertEqual(snapshot["vpn_route_1_1_1_1"], {"interface": "utun4"})
        self.assertEqual(snapshot["dns_server_count"], 1)
        for call in run.calls:
            self.assertEqual(call[0], "route" if call[0] != "scutil" else "scutil")
            self.assertNotIn("-ifscope", call, "只允许只读查询")

    def test_diff_reports_only_changed_keys(self):
        before = {"vpn_route_1_1_1_1": {"interface": "utun4"}, "dns_server_count": 1}
        after = {"vpn_route_1_1_1_1": {"interface": "utun5"}, "dns_server_count": 1}
        self.assertEqual(harness.snapshot_diff(before, after), ["vpn_route_1_1_1_1"])
        self.assertEqual(harness.snapshot_diff(before, dict(before)), [])


class OwnershipTests(unittest.TestCase):

    def test_uid_table_parsing(self):
        self.assertEqual(harness.parse_uid_table("  501\n501\n"), [501, 501])
        self.assertEqual(harness.parse_uid_table("uid?\n"), [])

    def test_foreign_processes_are_never_treated_as_ours(self):
        run = FakeRun({"ps -o uid= -p 10": "501\n", "ps -o uid= -p 20": "0\n"})
        ours, foreign = harness.verified_pids([10, 20], uid=501, run=run)
        self.assertEqual(ours, [10])
        self.assertEqual(foreign, [20])


class PreflightTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "bin").mkdir()
        core = self.root / "bin" / "sing-box"
        core.write_text("#!/bin/sh\necho 'sing-box version 1.12.12'\n", encoding="utf-8")
        core.chmod(0o755)
        self.assets = self.root / "assets"
        self.assets.mkdir()
        for name in harness.ASSET_NAMES:
            (self.assets / name).write_bytes(b"png")
        self.claude = self.root / "Claude.app"
        self.claude.mkdir()

    def run_preflight(self, table=None):
        merged = {" version": "sing-box version 1.12.12\n"}
        merged.update(table or {})
        return harness.preflight(root=self.root, claude=self.claude, assets=self.assets,
                                 run=FakeRun(merged), uid=501)

    def test_all_conditions_pass_offline(self):
        result = self.run_preflight()
        self.assertTrue(result["ok"], result)
        names = [item["name"] for item in result["checks"]]
        for expected in ("core_binary", "core_version", "claude_app", "test_assets",
                         "claude_not_running", "claude_owner_verified"):
            self.assertIn(expected, names)

    def test_missing_core_and_assets_fail_without_starting_anything(self):
        run = FakeRun({" version": "sing-box version 1.12.12\n"})
        (self.root / "bin" / "sing-box").unlink()
        (self.assets / harness.ASSET_NAMES[0]).unlink()
        result = harness.preflight(root=self.root, claude=self.claude, assets=self.assets,
                                   run=run, uid=501)
        self.assertFalse(result["ok"])
        failed = [item["name"] for item in result["checks"] if not item["ok"]]
        self.assertIn("core_binary", failed)
        self.assertIn("test_assets", failed)
        self.assertFalse([call for call in run.calls if call[0] == "open"],
                         "预检不得启动任何应用")

    def test_running_claude_blocks_the_session(self):
        table = {"pgrep": "4242\n", "ps -o uid= -p 4242": "501\n"}
        result = self.run_preflight(table)
        self.assertIn("claude_not_running",
                      [item["name"] for item in result["checks"] if not item["ok"]])

    def test_unverifiable_owner_is_reported_separately(self):
        """属主读不出来时，不能当成“没有在运行”，必须单独报未核验。"""
        result = self.run_preflight({"pgrep": "4242\n"})
        self.assertIn("claude_owner_verified",
                      [item["name"] for item in result["checks"] if not item["ok"]])


class PlanTests(unittest.TestCase):

    def test_plan_never_downgrades_authentication(self):
        plan = harness.build_plan("auth", 60, [])
        self.assertEqual(plan["auth"]["mode"], "loopback_auth")
        self.assertFalse(plan["auth"]["auto_downgrade"])
        self.assertTrue(plan["launch"]["authenticated"])
        self.assertFalse(plan["launch"]["credentials_embedded"])
        self.assertEqual(plan["launch"]["args"], [])
        no_auth = harness.build_plan("no-auth", 60, [])
        self.assertEqual(no_auth["auth"]["mode"], "local_nonexclusive")
        self.assertFalse(no_auth["auth"]["auto_downgrade"])


class CliTests(unittest.TestCase):

    def test_preflight_cli_exits_nonzero_when_conditions_fail(self):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / "out.json"
            with contextlib.redirect_stdout(io.StringIO()):
                code = harness.main(["--preflight", "--json-out", str(out), "--auth"])
            payload = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(sorted(payload), ["preflight"])
            self.assertEqual(code, 0 if payload["preflight"]["ok"] else 1)
            if sys.platform != "darwin":
                self.assertEqual(code, 1)
                self.assertIn("platform", [item["name"] for item in payload["preflight"]["checks"]
                                           if not item["ok"]])

    def test_two_modes_are_refused(self):
        """互斥参数在 argparse 层就退出 2，绝不落进“默认选一个”。"""
        with self.assertRaises(SystemExit) as caught:
            harness.main(["--auth", "--no-auth"])
        self.assertEqual(caught.exception.code, 2)

    def test_dry_run_does_not_infer_a_mode(self):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / "plan.json"
            with contextlib.redirect_stdout(io.StringIO()):
                harness.main(["--dry-run", "--json-out", str(out)])
            payload = json.loads(out.read_text(encoding="utf-8"))
            self.assertNotIn("launch", json.dumps(payload["plan"]))


if __name__ == "__main__":
    unittest.main()
