"""T03-A.1: session authorization must bind scope, hashes, identity and time."""
import dataclasses
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))

import app_proxy_auth as auth

GRANT = dict(authorization_id="fixture-authorization", session_id="fixture-session",
             scope="real_network", issued_at_utc="2026-12-01T00:00:00Z",
             expires_at_utc="2999-01-01T00:00:00Z", max_duration_seconds=120,
             allow_real_network=True, allow_claude_launch=True, listen_host="127.0.0.1",
             port_min=49152, port_max=65535, allowed_targets=("claude.ai",),
             policy_profile="claude_core", config_sha256="c" * 64, core_sha256="k" * 64,
             vpn_identity="utun7")


def grant(**overrides):
    values = dict(GRANT)
    values.update(overrides)
    return auth.Authorization(**values)


class RejectionTests(unittest.TestCase):
    """One test per required refusal in the specification."""

    def code(self, *args, **kwargs):
        with self.assertRaises(auth.AuthorizationError) as caught:
            auth.require(*args, **kwargs)
        return caught.exception.code

    def test_01_missing_authorization(self):
        self.assertEqual(self.code(None), "missing_authorization")
        self.assertEqual(self.code({"authorization_id": "x"}), "missing_authorization")

    def test_02_expired(self):
        stale = grant(expires_at_utc="2026-01-01T00:00:00Z")
        self.assertEqual(self.code(stale), "expired")

    def test_03_real_network_not_allowed(self):
        self.assertEqual(self.code(grant(allow_real_network=False), real_network=True),
                         "real_network_not_allowed")

    def test_04_port_outside_range(self):
        for port in (1023, 49151, 65536, "50000"):
            with self.subTest(port=port):
                self.assertEqual(self.code(grant(), port=port), "port_outside_range")

    def test_05_host_not_loopback(self):
        self.assertEqual(self.code(grant(), host="0.0.0.0"), "host_not_loopback")
        self.assertEqual(self.code(grant(listen_host="0.0.0.0")), "host_not_loopback")

    def test_06_target_not_allowed(self):
        self.assertEqual(self.code(grant(), targets=("example.org",)), "target_not_allowed")
        self.assertTrue(auth.require(grant(), targets=("claude.ai",)))

    def test_07_claude_launch_not_allowed(self):
        self.assertEqual(self.code(grant(allow_claude_launch=False), claude=True),
                         "claude_launch_not_allowed")

    def test_08_config_changed(self):
        self.assertEqual(self.code(grant(), config_sha256="d" * 64), "config_changed")

    def test_09_core_changed(self):
        self.assertEqual(self.code(grant(), core_sha256="0" * 64), "core_changed")

    def test_10_vpn_identity_changed(self):
        self.assertEqual(self.code(grant(), vpn_identity="utun9"), "vpn_identity_changed")

    def test_11_duration_exceeded(self):
        self.assertEqual(self.code(grant(), elapsed_seconds=121), "duration_exceeded")
        self.assertEqual(self.code(grant(max_duration_seconds=0), elapsed_seconds=0),
                         "duration_exceeded")

    def test_12_consumed_authorization(self):
        used = grant(consumed=True)
        self.assertEqual(self.code(used), "authorization_consumed")

    def test_13_unverified_core_or_config(self):
        self.assertEqual(self.code(grant(config_sha256=None), real_network=True),
                         "unverified_core_or_config")
        self.assertEqual(self.code(grant(core_sha256="short"), real_network=True),
                         "unverified_core_or_config")

    def test_14_offline_grant_cannot_open_real_network(self):
        offline = grant(scope="offline_only", allow_real_network=True)
        self.assertEqual(self.code(offline, real_network=True), "offline_scope_real_network")

    def test_fault_injection_is_not_implemented_and_is_refused(self):
        """allow_fault_injection 无任何消费方，开启必须 fail-closed 拒绝。"""
        self.assertEqual(self.code(grant(allow_fault_injection=True)),
                         "invalid_authorization_field")
        # 默认关闭时不受影响。
        self.assertTrue(auth.require(grant()))

    def test_invalid_scope_is_refused(self):
        self.assertEqual(self.code(grant(scope="everything")), "invalid_scope")

    def test_accepted_case_passes_every_check(self):
        self.assertTrue(auth.require(
            grant(), port=51234, host="127.0.0.1", config_sha256="c" * 64,
            core_sha256="k" * 64, vpn_identity="utun7", real_network=True, claude=True,
            targets=("claude.ai",), elapsed_seconds=10))


class ImmutabilityTests(unittest.TestCase):

    def test_records_cannot_be_edited_in_place(self):
        record = grant()
        with self.assertRaises(dataclasses.FrozenInstanceError):
            record.allow_real_network = True

    def test_consuming_returns_a_new_record(self):
        record = grant()
        used = record.consumed_copy()
        self.assertTrue(used.consumed)
        self.assertFalse(record.consumed)
        with self.assertRaises(auth.AuthorizationError) as caught:
            auth.require(used)
        self.assertEqual(caught.exception.code, "authorization_consumed")

    def test_remaining_seconds_never_goes_negative(self):
        record = grant(max_duration_seconds=60)
        self.assertEqual(auth.remaining_seconds(record, 10), 50)
        self.assertEqual(auth.remaining_seconds(record, 999), 0)


class LoadTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()

    def write(self, data, mode=0o600):
        path = self.root / "authorization.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        os.chmod(path, mode)
        return path

    def test_user_authored_grant_requires_verifiable_file_permissions(self):
        path = self.write({**GRANT, "allowed_targets": ["claude.ai"]})
        if os.name != "posix":
            with self.assertRaisesRegex(auth.AuthorizationError, "POSIX"):
                auth.load(path)
            return
        loaded = auth.load(path)
        self.assertIsInstance(loaded, auth.Authorization)
        self.assertEqual(loaded.allowed_targets, ("claude.ai",))
        self.assertEqual(loaded.core_sha256, "k" * 64)

    def test_world_readable_or_foreign_file_is_refused(self):
        with self.assertRaises(auth.AuthorizationError):
            auth.load(self.write(GRANT, mode=0o644))

    def test_symlink_is_refused(self):
        target = self.write(GRANT)
        link = self.root / "link.json"
        link.symlink_to(target)
        with self.assertRaises(auth.AuthorizationError):
            auth.load(link)

    def test_unknown_fields_and_missing_identity_are_refused(self):
        with self.assertRaises(auth.AuthorizationError):
            auth.load(self.write({**GRANT, "extra": 1}))
        with self.assertRaises(auth.AuthorizationError):
            auth.load(self.write({k: v for k, v in GRANT.items() if k != "session_id"}))

    def test_missing_file_is_reported_as_missing_grant(self):
        with self.assertRaises(auth.AuthorizationError) as caught:
            auth.load(self.root / "absent.json")
        self.assertEqual(caught.exception.code, "missing_authorization")


if __name__ == "__main__":
    unittest.main()


class DeepImmutabilityTests(unittest.TestCase):
    """17.3: the record must not be steerable through the caller's containers."""

    def test_external_list_cannot_change_the_record_after_construction(self):
        targets = ["claude.ai"]
        record = grant(allowed_targets=targets)
        targets.append("evil.example")
        self.assertEqual(record.allowed_targets, ("claude.ai",))
        self.assertIsInstance(record.allowed_targets, tuple)

    def test_external_port_list_cannot_change_the_record(self):
        ports = [443]
        record = grant(allowed_ports=ports)
        ports.append(8443)
        self.assertEqual(record.allowed_ports, (443,))
        with self.assertRaises(auth.AuthorizationError):
            auth.require(record, target_ports=(8443,))

    def test_nested_containers_are_refused(self):
        for value in (["claude.ai", ["evil.example"]], [{"host": "claude.ai"}],
                      [{"claude.ai"}], (["claude.ai"],)):
            with self.subTest(value=value), self.assertRaises(auth.AuthorizationError):
                grant(allowed_targets=value)

    def test_deny_all_cannot_carry_targets(self):
        with self.assertRaises(auth.AuthorizationError) as caught:
            grant(policy_profile="deny_all", allowed_targets=("claude.ai",))
        self.assertEqual(caught.exception.code, "invalid_authorization_field")

    def test_non_empty_profile_requires_targets(self):
        for profile in ("probe_only", "claude_core"):
            with self.subTest(profile=profile), self.assertRaises(auth.AuthorizationError):
                grant(policy_profile=profile, allowed_targets=())

    def test_duplicate_and_normalization_collisions_are_refused(self):
        for value in (("claude.ai", "claude.ai"), ("claude.ai", "CLAUDE.AI"),
                      ("claude.ai", "claude.ai.")):
            with self.subTest(value=value), self.assertRaises(auth.AuthorizationError):
                grant(allowed_targets=value)

    def test_ports_must_be_a_valid_ordered_tuple(self):
        for value in ((), (443, 443), (0,), (70000,), ("443",), (443.0,)):
            with self.subTest(value=value), self.assertRaises(auth.AuthorizationError):
                grant(allowed_ports=value)

    def test_real_network_requires_an_expiry(self):
        with self.assertRaises(auth.AuthorizationError):
            grant(expires_at_utc=None)

    def test_unlisted_target_port_is_refused(self):
        with self.assertRaises(auth.AuthorizationError) as caught:
            auth.require(grant(), real_network=True, target_ports=(8443,))
        self.assertEqual(caught.exception.code, "target_port_not_allowed")
        self.assertTrue(auth.require(grant(), real_network=True, target_ports=(443,)))

    def test_deny_all_policy_cannot_open_real_network(self):
        offline = grant(policy_profile="deny_all", allowed_targets=(), allow_real_network=True)
        with self.assertRaises(auth.AuthorizationError) as caught:
            auth.require(offline, real_network=True)
        self.assertEqual(caught.exception.code, "policy_denies_network")
