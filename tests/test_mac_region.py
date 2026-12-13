"""No calls to the actual keyboard selector, preferences writer or systemsetup."""
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
import mac_region as region
import runner


class MacRegionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.values = dict(zone="Asia/Tokyo", region="ja_JP", keyboard="fixture")
        self.original = dict(self.values)
        self.changes = []
        def update(key, val):
            self.changes.append((key, val))
            self.values[key] = val
        def keyboard(source=None):
            if source:
                update("keyboard", source)
            return dict(current=self.values["keyboard"], target=region.KEYBOARDS[0])
        for key in ("zone", "region"):
            self.stub(region, key, side_effect=lambda k=key: self.values[k])
            self.stub(region, "_set_"+key, side_effect=lambda value,k=key: update(k,value))
        self.stub(region, "keyboard", side_effect=keyboard)
        self.stub(region.sys, "platform", "darwin")
        self.stub(region.os, "geteuid", return_value=self.root.stat().st_uid if hasattr(self.root.stat(),"st_uid") else 0, create=True)
        self.stub(region, "_text", side_effect=AssertionError("real settings access forbidden"))
        self.stack.enter_context(contextlib.redirect_stdout(io.StringIO()))

    def stub(self, obj, name, *args, **kwargs):
        return self.stack.enter_context(patch.object(obj, name, *args, **kwargs))

    def test_snapshot_and_restore_after_success_or_error(self):
        for failed in (True, False):
            preview = region.preview()
            self.assertEqual(preview["changes"], ["zone", "region", "keyboard"])
            self.assertEqual(preview["target_region"], "ja_US")
            self.assertNotIn("fixture", str(preview))
            states = {}
            with self.assertRaisesRegex(RuntimeError,"fixture failure") if failed else contextlib.nullcontext():
                with region.user_settings(preview["id"], self.root, states) as plan, region.system_zone(plan["zone"]):
                    self.assertTrue(region.confirm_user_settings(plan))
                    self.assertEqual(self.values, dict(zone=region.PACIFIC, region="ja_US", keyboard=region.KEYBOARDS[0]))
                    self.assertEqual(states, {"keyboard":"applied","region":"applied"})
                    if failed:
                        raise RuntimeError("fixture failure")
            self.assertEqual(self.values, self.original)
            self.assertEqual(states, {"keyboard":"restored","region":"restored"})
        self.assertEqual(len(list(self.root.glob("*.json"))), 2)
        for file in self.root.glob("*.json"):
            data = json.loads(file.read_bytes())
            self.assertEqual(region.binding(data["original_and_targets"]), data["sha256"])

    def test_no_write_when_already_matching(self):
        self.values.update(region="zh_US", zone=region.PACIFIC, keyboard=region.KEYBOARDS[0])
        states = {}
        preview = region.preview()
        self.assertEqual(preview["changes"], [])
        with region.user_settings(preview["id"], self.root, states) as plan, region.system_zone(plan["zone"]):
            pass
        self.assertEqual(self.changes, [])
        self.assertEqual(states["region"], "unchanged")

    def test_stale_source_or_timezone_is_rejected(self):
        original = region.preview()["id"]
        self.values["keyboard"] = "other"
        with self.assertRaises(RuntimeError), region.user_settings(original, self.root, {}):
            self.fail()
        with self.assertRaises(RuntimeError), region.system_zone("bad"):
            self.fail()
        self.assertFalse(self.changes)

    def test_missing_layout_is_not_silently_enabled(self):
        region.keyboard.side_effect = lambda: {"current":"abc", "target":None}
        self.assertIn("ABC", region.preview()["error"])
        self.assertFalse(self.changes)

    def test_partial_failure_restores_prior_edits(self):
        read = region.keyboard.side_effect
        region.keyboard.side_effect = lambda source=None: read()
        with self.assertRaisesRegex(RuntimeError, "读回不一致"), region.user_settings(region.preview()["id"], self.root, {}):
            self.fail()
        self.assertEqual(self.values, self.original)

    def test_manual_input_change_preserved_and_other_fields_restored(self):
        states = {}
        with self.assertRaisesRegex(RuntimeError, "输入法"), region.user_settings(region.preview()["id"], self.root, states):
            self.values["keyboard"] = "manual-choice"
        self.assertEqual(states, {"keyboard":"review","region":"restored"})
        self.assertEqual(self.values["keyboard"], "manual-choice")
        self.assertEqual(self.values["region"], self.original["region"])

    def test_requires_current_authorized_mac_protection_plan(self):
        plan = region.preview()
        model = runner.DashboardState()
        model.plan, model.edits = {"id":"p","us_settings":plan}, []
        confirm = dict(action="protect", confirmed=True, plan_id="p", us_plan=plan["id"])
        work = self.stub(runner.threading, "Thread")
        system = self.stub(runner.platform,"system",return_value="Darwin")
        for change in ({"us_plan":"a"*64},{"us_plan":None},{"action":"acceptance"},{"plan_id":"q"},{"confirmed":False}):
            with self.assertRaises(ValueError):
                model.action(dict(confirm, **change))
        system.return_value = "Windows"
        with self.assertRaises(ValueError):
            model.action(confirm)
        system.return_value = "Darwin"
        self.values["region"] = "en_GB"
        with self.assertRaises(ValueError):
            model.action(confirm)
        work.assert_not_called()
        self.values.update(self.original)
        model.action(confirm)
        self.assertEqual(model.job["us_plan"],plan["id"])
        self.assertFalse(self.changes)

    def test_user_session_applies_only_after_one_authorization_and_saves_outcome(self):
        # The root half is a fixture. A cancelled authorization may not change any setting.
        self.stub(runner, "ROOT", self.root)
        self.stub(runner.platform,"system",return_value="Darwin")
        region.os.geteuid.return_value = self.root.stat().st_uid or 501
        self.stub(runner, "TestDesktop")
        self.stub(runner, "setup_nodes", return_value=0)
        self.stub(runner, "wait_for_claude_exit")
        self.stub(runner, "page_start_check")
        worker = Mock(stdin=io.StringIO(), stdout=io.StringIO("CC-ZONE applied\nCC-ZONE restored\n"),returncode=0)
        worker.wait.return_value = 0
        @contextlib.contextmanager
        def grant(action, **kwargs):
            self.assertEqual(action, "protect-us")
            self.assertFalse(self.changes)
            yield worker
        auth = self.stub(runner.runtime, "native_admin_worker", side_effect=RuntimeError("cancel"))
        options = dict(graphical=True,session_control=Mock(),auto_acceptance=True,keep_protected=True,
                       regional_id=region.preview()["id"])
        with self.assertRaisesRegex(RuntimeError,"cancel"):
            runner.desktop_start(**options)
        self.assertFalse(self.changes)
        auth.reset_mock()
        auth.side_effect = grant
        if not self.root.stat().st_uid:
            # The test runner can be root in Linux CI. Simulate an ordinary console user.
            self.stub(region.os, "geteuid", side_effect=lambda: 501 if not (self.root/"backups").exists() else 0)
        self.assertEqual(runner.desktop_start(**options),0)
        auth.assert_called_once()
        self.assertEqual(self.values, self.original)
        reports = [json.loads(f.read_bytes()) for f in self.root.glob("logs/health-*.json")]
        self.assertIn({"region":"restored","zone":"restored","keyboard":"restored"},
                      [r.get("us_settings") for r in reports])
