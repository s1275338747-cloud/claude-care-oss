"""T03-A: the prototype monitor must never upgrade evidence into a verdict."""
import sys
import unittest
from collections import namedtuple
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))

import app_proxy_monitor as monitor

Identity = namedtuple("Identity", "name index address generation")
PINNED = Identity("utun7", 23, "10.8.0.6", 412)


class MonitorTests(unittest.TestCase):

    def test_missing_evidence_is_unknown_not_pass(self):
        value = monitor.status(None)
        self.assertEqual(value["proxy_core"], "unknown")
        self.assertEqual(value["listener"], "unknown")
        self.assertEqual(value["vpn"], "absent")
        self.assertEqual(value["application"], {"status": "unverified", "coverage": "unknown"})
        self.assertEqual(value["overall"]["level"], "unverified")
        self.assertFalse(value["session_valid"])

    def test_live_pieces_do_not_become_application_coverage(self):
        value = monitor.status({"core": "running", "listener": "owned"},
                               identity=PINNED, current=PINNED)
        self.assertEqual(value["vpn"], "confirmed")
        self.assertEqual(value["proxy_core"], "running")
        self.assertEqual(value["listener"], "owned")
        self.assertTrue(value["session_valid"])
        self.assertEqual(value["application"]["status"], "unverified")
        self.assertEqual(value["overall"]["level"], "unverified")
        self.assertFalse(any(word in str(value["overall"]).lower() for word in ("pass", "protected")))

    def test_changed_vpn_identity_invalidates_the_running_session(self):
        moved = Identity("utun7", 23, "10.8.0.6", 999)
        value = monitor.status({"core": "running", "listener": "owned"},
                               identity=PINNED, current=moved)
        self.assertEqual(value["vpn"], "changed")
        self.assertIn("vpn_identity_changed", value["overall"]["blocking"])
        self.assertFalse(value["session_valid"])

    def test_reconnected_tunnel_with_new_address_is_changed(self):
        moved = Identity("utun9", 31, "10.9.0.2", 412)
        self.assertEqual(monitor.vpn_state(PINNED, moved), "changed")

    def test_core_exit_is_reported_as_blocking(self):
        value = monitor.status({"core": "exited", "listener": "absent"},
                               identity=PINNED, current=PINNED)
        self.assertIn("proxy_core_exited", value["overall"]["blocking"])
        self.assertFalse(value["session_valid"])
        self.assertEqual(value["overall"]["level"], "unverified")

    def test_unreadable_vpn_is_unknown_and_flagged(self):
        value = monitor.status({"core": "running", "listener": "owned"},
                               identity=PINNED, current=None, current_error="无法核对隧道身份")
        self.assertEqual(value["vpn"], "unknown")
        self.assertIn("vpn_query_failed", value["overall"]["blocking"])
        self.assertFalse(value["session_valid"])

    def test_observe_current_reports_error_instead_of_raising(self):
        with patch.object(monitor.runtime, "current_vpn", side_effect=RuntimeError("两个公网 IPv4 目标选择了不同的隧道")):
            identity, error = monitor.observe_current()
        self.assertIsNone(identity)
        self.assertIn("不同的隧道", error)

    def test_description_carries_no_pass_wording(self):
        value = monitor.status({"core": "running", "listener": "owned"},
                               identity=PINNED, current=PINNED)
        text = monitor.describe(value)
        self.assertIn("未验证", text)
        for word in ("PASS", "已保护", "安全"):
            self.assertNotIn(word, text)


if __name__ == "__main__":
    unittest.main()
