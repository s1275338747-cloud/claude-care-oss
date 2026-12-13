"""T03-A: interface discovery, offline preparation and cleanup boundaries."""
import dataclasses
import os
import socket
import sys
import tempfile
import unittest
from collections import namedtuple
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))

import app_proxy_auth as auth
import app_proxy_config as cfg
import app_proxy_runtime as proto
if __package__:
    from .proxy_fixtures import FixtureStore
else:
    from proxy_fixtures import FixtureStore

Identity = namedtuple("Identity", "name index address generation")
IDENTITY = Identity("utun7", 23, "10.8.0.6", 412)
FIXTURE_CORE_HASH = "a" * 64
FIXTURE_EXPIRES = "2999-01-01T00:00:00Z"


class FakeTimer:
    def __init__(self, interval, function):
        self.interval = interval
        self.function = function
        self.daemon = False
        self.started = False
        self.cancelled = False

    def start(self):
        self.started = True

    def cancel(self):
        self.cancelled = True


def verified(prototype):
    """Mark a prototype as syntax-checked with a deterministic identity record."""
    record = proto.identity_mod.CoreIdentity(
        requested_path="/fixture/sing-box", resolved_path="/fixture/sing-box",
        version="1.12.12", architecture="arm64", sha256=FIXTURE_CORE_HASH,
        device=1, inode=2, size=3, mtime_ns=4)
    return dataclasses.replace(prototype, checked=True, core_sha256=FIXTURE_CORE_HASH,
                               core_state=proto.STATE_VERIFIED, core_identity=record)


def keep_identity(record, **_kwargs):
    """Test seam: accept the fixture identity instead of re-reading a fake path."""
    return record


def make_session(prototype, storage, **kwargs):
    """Build a session wired to a temp consumption store and fake identity check."""
    kwargs.setdefault("verify_identity", keep_identity)
    kwargs.setdefault("timer_factory", FakeTimer)
    kwargs.setdefault("consumption", FixtureStore(Path(storage)))
    return proto.Session(prototype, **kwargs)


def grant_for(prototype, **overrides):
    """Test-only fixture grant. Production code has no factory for this."""
    values = dict(authorization_id="fixture-authorization", session_id="fixture-session",
                  scope="real_network", allow_real_network=True, allow_claude_launch=True,
                  expires_at_utc=FIXTURE_EXPIRES, max_duration_seconds=120,
                  policy_profile="probe_only", allowed_targets=("example.com",),
                  allowed_ports=(443,),
                  config_sha256=prototype.config_sha256,
                  core_sha256=prototype.core_sha256, vpn_identity=prototype.identity.name)
    values.update(overrides)
    return auth.Authorization(**values)


class FakeChild:
    def __init__(self, pid=4242, exit_code=None):
        self.pid = pid
        self.returncode = exit_code
        self.terminated = 0
        self.killed = 0

    def poll(self):
        return self.returncode

    def terminate(self):
        self.terminated += 1
        self.returncode = -15

    def kill(self):
        self.killed += 1
        self.returncode = -9

    def wait(self, timeout=None):
        return 0 if self.returncode is None else self.returncode


class DiscoveryTests(unittest.TestCase):

    def test_single_route_selected_tunnel_is_pinned_and_others_listed(self):
        identity, others = proto.discover_interface(
            vpn_lookup=lambda: IDENTITY,
            tunnel_names=lambda: ["utun7", "utun9", "en0", "lo0"],
            tunnel_read=lambda name: Identity(name, 40, "10.8.3.2", 9),
            project_tuns=[], route_of=lambda target: "utun7")
        self.assertEqual(identity, IDENTITY)
        self.assertEqual(others, ["utun9"])

    def test_two_tunnels_carrying_probes_is_ambiguous(self):
        routes = {"1.1.1.1": "utun7", "9.9.9.9": "utun9"}
        with self.assertRaises(proto.AmbiguousVpn):
            proto.discover_interface(vpn_lookup=lambda: IDENTITY, tunnel_names=lambda: [],
                                     tunnel_read=lambda name: IDENTITY,
                                     project_tuns=[], route_of=lambda target: routes[target])

    def test_physical_route_is_not_accepted_as_the_pinned_tunnel(self):
        with self.assertRaises(proto.AmbiguousVpn):
            proto.discover_interface(vpn_lookup=lambda: IDENTITY, tunnel_names=lambda: [],
                                     tunnel_read=lambda name: IDENTITY,
                                     project_tuns=[], route_of=lambda target: "en0")

    def test_unreadable_vpn_refuses_to_guess(self):
        def missing():
            raise RuntimeError("两个公网 IPv4 目标未同时选用可用的已有隧道")
        with self.assertRaises(RuntimeError):
            proto.discover_interface(vpn_lookup=missing, tunnel_names=lambda: [],
                                     tunnel_read=lambda name: IDENTITY,
                                     project_tuns=[], route_of=lambda target: "utun7")


class PortTests(unittest.TestCase):

    def test_taken_port_is_refused_not_stolen(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as held:
            held.bind((cfg.LOOPBACK, 0))
            held.listen(1)
            port = held.getsockname()[1]
            with self.assertRaises(proto.PortConflict):
                proto.claim_port(port)

    def test_assigned_port_is_free(self):
        port = proto.assign_port()
        self.assertTrue(proto.port_free(port))
        self.assertGreaterEqual(port, auth.Authorization.port_min)
        self.assertLessEqual(port, auth.Authorization.port_max)

    def test_automatic_port_respects_grant_and_retries_busy_ports(self):
        low, high = auth.Authorization.port_min, auth.Authorization.port_max
        with patch.object(proto.secrets, "randbelow", side_effect=[0, high - low]) as choose, \
                patch.object(proto, "port_free", side_effect=[False, True]) as probe:
            self.assertEqual(proto.assign_port(attempts=2), high)
        choose.assert_called_with(high - low + 1)
        self.assertEqual([c.args[0] for c in probe.call_args_list], [low, high])
        with patch.object(proto, "port_free", return_value=False):
            with self.assertRaises(proto.PortConflict):
                proto.assign_port(attempts=2)


class PrepareTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()

    def stub(self, body):
        path = self.root / "sing-box"
        path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
        path.chmod(0o755)
        return path

    @unittest.skipUnless(os.name == "posix", "requires an executable /bin/sh fixture")
    def test_prepare_builds_validates_and_checks_without_starting(self):
        exe = self.stub('if [ "$1" = "check" ]; then exit 0; fi\n'
                        'if [ "$1" = "version" ]; then echo "sing-box version 1.12.0-rc.1"; exit 0; fi\n'
                        'exit 1\n')
        with patch.object(proto.Session, "start", side_effect=AssertionError("不该启动代理核心")):
            prototype = proto.prepare(identity=IDENTITY, exe=exe, check=True, folder=self.root)
        self.assertTrue(prototype.checked)
        self.assertEqual(prototype.version, "1.12.0-rc.1")
        cfg.validate(prototype.config, IDENTITY, allow_block=True)
        self.assertEqual(prototype.config["inbounds"][0]["listen_port"], prototype.port)
        self.assertEqual(prototype.policy, proto.policy_mod.DENY_ALL)
        self.assertEqual(prototype.config["route"]["final"], cfg.BLOCK)
        actions = [rule.get("action") for rule in prototype.config["route"]["rules"]]
        self.assertNotIn("sniff", actions)
        self.assertNotIn("hijack-dns", actions)
        self.assertNotIn(prototype.password, str(prototype.report()))

    def test_failed_syntax_check_blocks_preparation(self):
        if os.name == "posix":
            exe = self.stub('if [ "$1" = "check" ]; then echo "invalid" >&2; exit 1; fi\nexit 0\n')
            with self.assertRaisesRegex(cfg.ConfigurationError, "check 未通过"):
                proto.prepare(identity=IDENTITY, exe=exe, check=True, folder=self.root)
            return
        with patch.object(proto.subprocess, "run", return_value=proto.subprocess.CompletedProcess([], 1)) as run:
            with self.assertRaisesRegex(cfg.ConfigurationError, "check 未通过"):
                proto.prepare(identity=IDENTITY, exe=self.root / "fixture", check=True, folder=self.root)
        self.assertEqual(run.call_args.args[0][1:3], ["check", "-c"])

    @unittest.skipIf(os.name == "posix", "requires a host without POSIX permissions")
    def test_syntax_alone_cannot_approve_a_windows_prototype(self):
        exe = self.root / "fixture.exe"
        exe.write_bytes(b"fixture")
        with patch.object(proto.subprocess, "run", return_value=proto.subprocess.CompletedProcess([], 0)) as run:
            prototype = proto.prepare(identity=IDENTITY, exe=exe, check=True, folder=self.root)
        self.assertEqual(run.call_count, 1)
        self.assertEqual(run.call_args.args[0][1:3], ["check", "-c"])
        self.assertTrue(prototype.checked)
        self.assertIsNone(prototype.core_identity)
        self.assertEqual(proto.dependency_report(exe)["state"], proto.STATE_INTEGRITY_UNVERIFIED)

    def test_prepare_without_core_still_produces_a_reviewable_plan(self):
        prototype = proto.prepare(identity=IDENTITY, exe=None, check=False)
        self.assertFalse(prototype.checked)
        self.assertIsNone(prototype.exe)
        self.assertEqual(prototype.report()["config_checked"], False)
        self.assertFalse(prototype.report()["config_checked"])
        session = make_session(prototype, self.root / 'consumed', spawn=lambda argv, cwd: FakeChild())
        with self.assertRaises(auth.AuthorizationError):
            session.start()

    def test_prepare_default_is_deny_all_not_an_open_egress(self):
        """policy=None 必须默认拒绝，而不是报告 deny_all 却生成开放出站。"""
        prototype = proto.prepare(identity=IDENTITY, exe=None, check=False)
        self.assertEqual(prototype.policy, proto.policy_mod.DENY_ALL)
        self.assertEqual(prototype.config["route"]["final"], cfg.BLOCK)
        self.assertEqual(prototype.target_ports, ())
        self.assertEqual([item["tag"] for item in prototype.config["outbounds"]],
                         [cfg.EGRESS, cfg.BLOCK])
        rules = prototype.config["route"]["rules"]
        self.assertEqual(rules, [{"action": "reject"}])
        self.assertNotIn("sniff", str(rules))
        self.assertNotIn("hijack-dns", str(rules))

    def test_prepare_without_auth_has_no_credentials_anywhere(self):
        """auth=False 时 proxy_url/safe_url/secrets 不得对 None 调用 quote 而崩溃。"""
        prototype = proto.prepare(identity=IDENTITY, exe=None, check=False, auth=False)
        self.assertIsNone(prototype.username)
        self.assertIsNone(prototype.password)
        self.assertEqual(prototype.proxy_url, f"http://{cfg.LOOPBACK}:{prototype.port}")
        self.assertEqual(prototype.safe_url(), f"http://{cfg.LOOPBACK}:{prototype.port}")
        self.assertEqual(prototype.secrets(), ())
        # report() 通过 redact 消费 secrets，必须无异常且不含 None 占位。
        body = prototype.report()
        self.assertNotIn("None", body["proxy_url"])

    def test_prepare_without_auth_explicit_policy_still_works(self):
        """auth=False 与显式 probe_only 策略组合也必须正常。"""
        import app_proxy_policy as pol
        policy = pol.profile(pol.PROBE_ONLY, approved_targets=("example.com",))
        prototype = proto.prepare(identity=IDENTITY, exe=None, check=False, auth=False,
                                  policy=policy)
        self.assertEqual(prototype.proxy_url, f"http://{cfg.LOOPBACK}:{prototype.port}")
        self.assertEqual(prototype.secrets(), ())
        self.assertEqual(prototype.config["route"]["final"], cfg.BLOCK)
        self.assertNotIn("users", prototype.config["inbounds"][0])


class SessionTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.prototype = verified(proto.prepare(identity=IDENTITY, exe=self.root / "sing-box",
                                                check=False, port=None, username="fixture-user",
                                                password="fixture-pass"))
        self.grant = grant_for(self.prototype)
        self.storage = self.root / "consumed"

    def test_missing_grant_does_nothing(self):
        calls = []
        session = make_session(self.prototype, self.storage, spawn=lambda argv, cwd: calls.append(argv))
        with self.assertRaises(auth.AuthorizationError):
            session.start()
        self.assertEqual(calls, [])
        self.assertIsNone(session.child)

    def test_unchecked_config_cannot_start(self):
        unchecked = dataclasses.replace(self.prototype, checked=False)
        session = make_session(unchecked, self.storage, spawn=lambda argv, cwd: FakeChild())
        with self.assertRaises(proto.PrototypeError):
            session.start(authorization=grant_for(unchecked))

    def test_spawn_failure_is_reported_as_start_failure(self):
        def broken(argv, cwd):
            raise OSError("no such file")
        session = make_session(self.prototype, self.storage, spawn=broken)
        with self.assertRaises(proto.CoreStartFailed):
            session.start(authorization=self.grant)
        self.assertIsNone(session.child)

    def test_core_exiting_immediately_is_reported(self):
        session = make_session(self.prototype, self.storage, spawn=lambda argv, cwd: FakeChild(exit_code=1),
                                owner_lookup=lambda port: 4242)
        with self.assertRaises(proto.CoreStartFailed):
            session.start(authorization=self.grant)
        self.assertIsNone(session.child)

    def test_unverifiable_listener_stops_only_our_process(self):
        child = FakeChild(pid=111)
        session = make_session(self.prototype, self.storage, spawn=lambda argv, cwd: child,
                                owner_lookup=lambda port: 222)
        with self.assertRaises(proto.ListenerUnverified):
            session.start(authorization=self.grant)
        self.assertEqual(child.terminated, 1)
        self.assertEqual(child.killed, 0)
        self.assertIsNone(session.child)

    def test_started_session_cleans_up_only_what_it_created(self):
        child = FakeChild(pid=111)
        session = make_session(self.prototype, self.storage, spawn=lambda argv, cwd: child,
                                owner_lookup=lambda port: 111)
        session.start(authorization=self.grant)
        workspace = session._workspace
        config_path = session.config_path
        status = session.status()
        self.assertEqual((status["core"], status["listener"], status["pid"]), ("running", "owned", 111))
        self.assertTrue(status["authorization"]["consumed"])
        self.assertIsNotNone(status["remaining_seconds"])
        self.assertTrue(config_path.exists())
        if os.name == "posix":
            self.assertEqual(oct(workspace.stat().st_mode)[-3:], "700")
            self.assertEqual(oct(config_path.stat().st_mode)[-3:], "600")

        result = session.stop()
        self.assertTrue(result["reclaimed"])
        self.assertEqual(child.terminated, 1)
        self.assertFalse(config_path.exists())
        self.assertFalse(workspace.exists())
        self.assertEqual(session.status()["core"], "absent")

    def test_logs_never_contain_proxy_credentials(self):
        child = FakeChild(pid=111)
        session = make_session(self.prototype, self.storage, spawn=lambda argv, cwd: child,
                                owner_lookup=lambda port: 111)
        session.start(authorization=self.grant)
        session._record("连接 http://fixture-user:fixture-pass@127.0.0.1:1 已建立")
        text = "\n".join(session.log)
        self.assertNotIn("fixture-pass", text)
        self.assertNotIn("fixture-user", text)
        self.assertIn("<已隐藏>", text)

    def test_zero_or_negative_duration_is_rejected_before_spawn(self):
        """max_duration_seconds<=0 必须在消费授权/启动核心前拒绝，不能泄漏核心。"""
        calls = []
        for bad in (0, -1):
            with self.subTest(duration=bad):
                grant = grant_for(self.prototype, max_duration_seconds=bad)
                session = make_session(self.prototype, self.storage,
                                       spawn=lambda argv, cwd: calls.append(argv) or FakeChild())
                with self.assertRaises(auth.AuthorizationError) as caught:
                    session.start(authorization=grant)
                self.assertEqual(caught.exception.code, "duration_exceeded")
                self.assertEqual(calls, [], "非法时长不得触发任何启动")
                self.assertIsNone(session.child)
                # 授权不得被消费
                self.assertFalse(grant.consumed)


class LauncherTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        app = self.root / "Claude.app"
        (app / "Contents" / "MacOS").mkdir(parents=True)
        (app / "Contents" / "MacOS" / "Claude").write_text("#!/bin/sh\n", encoding="utf-8")
        self.app = app
        self.url = "http://fixed-user:fixed-pass@127.0.0.1:51234"

    def launcher(self, **kwargs):
        kwargs.setdefault("app", self.app)
        kwargs.setdefault("environ", {"PATH": "/usr/bin", "HOME": str(self.root)})
        return proto.ClaudeLauncher(**kwargs)

    def grant(self, **overrides):
        values = dict(authorization_id="fixture-claude", session_id="fixture-claude",
                      scope="real_network", allow_real_network=True,
                      allow_claude_launch=True, expires_at_utc=FIXTURE_EXPIRES,
                      max_duration_seconds=120)
        values.update(overrides)
        return auth.Authorization(**values)

    def test_child_environment_is_scoped_and_parent_untouched(self):
        before = dict(os.environ)
        launcher = self.launcher(running=lambda: False)
        env = launcher.environment(self.url)
        self.assertEqual(dict(os.environ), before)
        self.assertEqual(env["HTTPS_PROXY"], self.url)
        self.assertEqual(env["HTTP_PROXY"], self.url)
        self.assertEqual(env["NO_PROXY"], "127.0.0.1,localhost")
        self.assertEqual(env["PATH"], "/usr/bin")

    def test_signed_desktop_has_no_proxy_switch(self):
        exe = self.app / "Contents" / "MacOS" / "Claude"
        argv = proto.ClaudeLauncher.arguments(exe, self.url)
        self.assertEqual(argv, [str(exe)])
        joined = " ".join(argv)
        for flag in ("--remote-debugging-port", "--inspect", "--no-sandbox"):
            self.assertNotIn(flag, joined)

    def test_diagnostics_strip_credentials_and_argv_has_no_proxy(self):
        """任何形式的 user:pass@ 都必须从 --proxy-server 中剥离。"""
        cases = {
            "http://u:p@127.0.0.1:51234": "http://127.0.0.1:51234",
            "http://127.0.0.1:51234": "http://127.0.0.1:51234",
            "http://u%40x:p%3A@127.0.0.1:51234": "http://127.0.0.1:51234",
        }
        exe = self.app / "Contents" / "MacOS" / "Claude"
        for url, expected in cases.items():
            with self.subTest(url=url):
                argv = proto.ClaudeLauncher.arguments(exe, url)
                self.assertEqual(argv, [str(exe)])
                self.assertEqual(proto.ClaudeLauncher._strip_credentials(url), expected)

    def test_running_instance_or_unknown_state_blocks_launch(self):
        for running in (True, None):
            with self.subTest(running=running):
                launcher = self.launcher(running=lambda value=running: value)
                with self.assertRaises(proto.PrototypeError):
                    launcher.launch(self.url, authorization=self.grant())

    def test_launch_requires_an_explicit_grant(self):
        spawned = []
        launcher = self.launcher(running=lambda: False,
                                 spawn=lambda argv, env: spawned.append((argv, env)) or FakeChild())
        with self.assertRaises(auth.AuthorizationError):
            launcher.launch(self.url)
        with self.assertRaises(auth.AuthorizationError):
            launcher.launch(self.url, authorization=self.grant(allow_claude_launch=False))
        self.assertEqual(spawned, [])

    def test_missing_application_is_not_launched(self):
        launcher = self.launcher(app=self.root / "Missing.app", running=lambda: False)
        with self.assertRaises(proto.PrototypeError):
            launcher.launch(self.url, authorization=self.grant())

    def test_authorized_launch_passes_the_proxy_only_to_the_child(self):
        seen, before = {}, dict(os.environ)
        launcher = self.launcher(running=lambda: False,
                                 spawn=lambda argv, env: seen.update(argv=argv, env=env) or FakeChild())
        child = launcher.launch(self.url, authorization=self.grant())
        self.assertEqual(child.pid, 4242)
        self.assertEqual(seen["argv"], [str(launcher.executable)])
        self.assertNotIn("fixed-pass", " ".join(seen["argv"]))
        self.assertEqual(seen["env"]["HTTPS_PROXY"], self.url)
        # 父进程环境必须逐键保持不变，凭据只存在于目标子进程。
        self.assertEqual(dict(os.environ), before)


if __name__ == "__main__":
    unittest.main()


class StubbornChild(FakeChild):
    """A child that refuses to be terminated; used to prove honest reporting."""

    def terminate(self):
        raise OSError("terminate refused")

    def kill(self):
        raise OSError("kill refused")


class RuntimeGateTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.prototype = verified(proto.prepare(identity=IDENTITY, exe=self.root / "sing-box",
                                                check=False, username="fixture-user",
                                                password="fixture-pass"))
        self.grant = grant_for(self.prototype)
        self.storage = self.root / "consumed"

    def running(self, child=None, clock=None):
        child = child or FakeChild(pid=111)
        session = make_session(self.prototype, self.storage, spawn=lambda argv, cwd: child,
                                owner_lookup=lambda port: child.pid, clock=clock)
        session.start(authorization=self.grant)
        return session, child

    def test_vpn_identity_change_stops_the_session(self):
        session, child = self.running()
        result = session.enforce(Identity("utun9", 31, "10.9.0.2", 412))
        self.assertFalse(result["valid"])
        self.assertEqual(result["reason"], "vpn_identity_changed")
        self.assertEqual(child.terminated, 1)
        self.assertEqual(session.status()["core"], "absent")

    def test_unreadable_vpn_stops_the_session(self):
        session, child = self.running()
        result = session.enforce(None)
        self.assertEqual(result["reason"], "vpn_identity_unknown")
        self.assertEqual(child.terminated, 1)

    def test_running_time_is_limited_by_a_monotonic_clock(self):
        now = {"t": 0.0}
        session, child = self.running(clock=lambda: now["t"])
        now["t"] = 10.0
        self.assertTrue(session.enforce(IDENTITY)["valid"])
        now["t"] = 500.0
        result = session.enforce(IDENTITY)
        self.assertEqual(result["reason"], "duration_exceeded")
        self.assertEqual(child.terminated, 1)

    def test_stop_failure_is_not_reported_as_reclaimed(self):
        session, child = self.running(child=StubbornChild(pid=111))
        result = session.stop()
        self.assertFalse(result["reclaimed"])
        self.assertTrue(result["error"])
        self.assertFalse(session.reclaimed)
        self.assertIn("未确认回收", "\n".join(session.log))

    def test_grant_is_bound_to_the_prepared_config_hash(self):
        stale = dataclasses.replace(self.prototype, config_sha256="f" * 64)
        session = make_session(stale, self.storage, spawn=lambda argv, cwd: FakeChild(), owner_lookup=lambda p: 111)
        with self.assertRaises(auth.AuthorizationError) as caught:
            session.start(authorization=self.grant)
        self.assertEqual(caught.exception.code, "config_changed")

    def test_consumed_grant_cannot_start_a_second_session(self):
        session, _child = self.running()
        second = make_session(self.prototype, self.storage, spawn=lambda argv, cwd: FakeChild(),
                               owner_lookup=lambda p: 111)
        with self.assertRaises(auth.AuthorizationError) as caught:
            second.start(authorization=session.authorization)
        self.assertEqual(caught.exception.code, "authorization_consumed")


class DependencyTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()

    def stub(self, version):
        path = self.root / "sing-box"
        path.write_text("#!/bin/sh\n"
                        'if [ "$1" = "version" ]; then echo "sing-box version %s"; exit 0; fi\n'
                        "exit 1\n" % version, encoding="utf-8")
        path.chmod(0o755)
        return path

    def test_missing_core_is_blocked_not_guessed(self):
        with patch.object(proto.runtime, "find_sing_box", side_effect=ValueError("missing")):
            report = proto.dependency_report()
        self.assertEqual(report["state"], proto.STATE_DEPENDENCY_BLOCKED)
        self.assertIsNone(report["sha256"])
        self.assertFalse(report["install_authorized"])

    def test_version_policy_is_platform_independent(self):
        self.assertEqual(proto.core_state("1.12.12"), proto.STATE_VERIFIED)
        self.assertEqual(proto.core_state("1.12.3"), proto.STATE_COMPATIBLE)
        self.assertEqual(proto.core_state("1.14.0"), proto.STATE_VERSION_UNVERIFIED)
        self.assertEqual(proto.core_state("1.11.9"), proto.STATE_VERSION_UNVERIFIED)

    @unittest.skipUnless(os.name == "posix", "requires an executable /bin/sh fixture")
    def test_versions_are_classified_against_the_audited_target(self):
        cases = {"1.12.12": proto.STATE_VERIFIED, "1.12.3": proto.STATE_COMPATIBLE,
                 "1.14.0": proto.STATE_VERSION_UNVERIFIED, "1.11.9": proto.STATE_VERSION_UNVERIFIED}
        for version, expected in cases.items():
            with self.subTest(version=version):
                report = proto.dependency_report(self.stub(version))
                self.assertEqual(report["state"], expected)
                self.assertEqual(report["version"], version)
                self.assertEqual(report["target"], "1.12.12")

    @unittest.skipUnless(os.name == "posix", "requires an executable /bin/sh fixture")
    def test_local_hash_is_recorded_and_differs_from_package_digest(self):
        report = proto.dependency_report(self.stub("1.12.12"))
        self.assertEqual(len(report["sha256"]), 64)
        self.assertEqual(report["sha256"], proto.file_sha256(self.root / "sing-box"))
        self.assertEqual(report["integrity"], "LOCAL_SHA256_ONLY")


class PolicyPreparationTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()

    def test_policy_document_uses_default_deny_and_block_final(self):
        import app_proxy_policy as pol
        prototype = proto.prepare(identity=IDENTITY, exe=None, check=False,
                                  policy=pol.profile(pol.CLAUDE_CORE))
        self.assertEqual(prototype.policy, "claude_core")
        self.assertEqual([item["tag"] for item in prototype.config["outbounds"]],
                         [cfg.EGRESS, cfg.BLOCK])
        self.assertEqual(prototype.config["route"]["final"], cfg.BLOCK)
        self.assertEqual(prototype.report()["policy"], "claude_core")


class SupervisionTests(unittest.TestCase):
    """17.5 / 17.6: real supervision chain, dual clock and independent timeout."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.storage = self.root / "consumed"
        self.prototype = verified(proto.prepare(identity=IDENTITY, exe=self.root / "sing-box",
                                                check=False, username="fixture-user",
                                                password="fixture-pass"))
        self.grant = grant_for(self.prototype)
        self.timers = []

    def timer_factory(self, interval, function):
        timer = FakeTimer(interval, function)
        self.timers.append(timer)
        return timer

    def session(self, child=None, **kwargs):
        child = child or FakeChild(pid=111)
        kwargs.setdefault("spawn", lambda argv, cwd: child)
        kwargs.setdefault("owner_lookup", lambda port: child.pid)
        kwargs.setdefault("timer_factory", self.timer_factory)
        return make_session(self.prototype, self.storage, **kwargs), child

    def test_deadline_guard_is_armed_and_cancelled(self):
        session, _child = self.session()
        session.start(authorization=self.grant)
        self.assertEqual(len(self.timers), 1)
        self.assertTrue(self.timers[0].started)
        self.assertEqual(self.timers[0].interval, 120)
        session.stop()
        self.assertTrue(self.timers[0].cancelled)

    def test_expired_deadline_stops_the_session_without_a_supervisor(self):
        session, child = self.session()
        session.start(authorization=self.grant)
        self.timers[0].function()
        self.assertTrue(session.deadline_fired)
        self.assertEqual(child.terminated, 1)
        self.assertIsNone(session.child)
        self.assertFalse(session.status()["core"] != "absent")

    def test_supervision_stops_when_the_core_exits(self):
        child = FakeChild(pid=111)
        session, _ = self.session(child=child)
        session.start(authorization=self.grant)
        child.returncode = 1
        result = session.supervise(lambda: (IDENTITY, None), sleep=lambda _s: None)
        self.assertEqual(result["reason"], "proxy_core_exited")
        self.assertIsNone(session.child)

    def test_supervision_stops_on_vpn_identity_change(self):
        session, child = self.session()
        session.start(authorization=self.grant)
        result = session.supervise(lambda: (Identity("utun9", 31, "10.9.0.2", 1), None),
                                   sleep=lambda _s: None)
        self.assertEqual(result["reason"], "vpn_identity_changed")
        self.assertEqual(child.terminated, 1)

    def test_supervision_stops_when_the_listener_leaves_the_core(self):
        """GPT-002 A：核心还活着但端口已易主，必须停止会话。"""
        child = FakeChild(pid=111)
        calls = {"count": 0}

        def owner(port):
            calls["count"] += 1
            return child.pid if calls["count"] == 1 else 222

        session, _ = self.session(child=child, owner_lookup=owner)
        session.start(authorization=self.grant)
        result = session.supervise(lambda: (IDENTITY, None), sleep=lambda _s: None)
        self.assertEqual(result["reason"], "port_unavailable")
        self.assertEqual(result["listener_owner"], 222)
        self.assertEqual(child.terminated, 1)
        self.assertIsNone(session.child)

    def test_supervision_runs_while_healthy(self):
        session, _child = self.session()
        session.start(authorization=self.grant)
        result = session.supervise(lambda: (IDENTITY, None), iterations=3, sleep=lambda _s: None)
        self.assertTrue(result["valid"])
        self.assertEqual(result["iterations"], 3)
        self.assertEqual(len(session.supervision), 3)

    def test_unreadable_vpn_during_supervision_stops_the_session(self):
        session, child = self.session()
        session.start(authorization=self.grant)
        result = session.supervise(lambda: (None, "无法核对隧道身份"), sleep=lambda _s: None)
        self.assertEqual(result["reason"], "vpn_identity_unknown")
        self.assertEqual(child.terminated, 1)

    def test_clock_going_backwards_stops_the_session(self):
        state = {"t": 100.0}
        session, child = self.session(clock=lambda: state["t"])
        session.start(authorization=self.grant)
        self.assertTrue(session.enforce(IDENTITY)["valid"])
        state["t"] = 50.0
        result = session.enforce(IDENTITY)
        self.assertEqual(result["reason"], "clock_discontinuity")
        self.assertEqual(child.terminated, 1)

    def test_sleep_is_reported_without_ending_the_session(self):
        state = {"t": 0.0}
        wall = {"t": 1000.0}
        session, _child = self.session(clock=lambda: state["t"], wall_clock=lambda: wall["t"])
        session.start(authorization=self.grant)
        state["t"] = 5.0
        wall["t"] = 1000.0 + 5.0 + 600.0
        result = session.enforce(IDENTITY)
        self.assertTrue(result["valid"])
        self.assertTrue(result["clock"]["slept"])

    def test_missing_consumption_store_is_refused(self):
        session = proto.Session(self.prototype, spawn=lambda argv, cwd: FakeChild(),
                                owner_lookup=lambda p: 111, verify_identity=keep_identity,
                                timer_factory=self.timer_factory)
        with self.assertRaises(auth.AuthorizationError):
            session.start(authorization=self.grant)
        self.assertIsNone(session.child)

    def test_identity_change_after_check_is_refused(self):
        def changed(record, **_kwargs):
            raise proto.identity_mod.IdentityError("核心文件身份已变化：sha256")

        session = make_session(self.prototype, self.storage, spawn=lambda argv, cwd: FakeChild(),
                               owner_lookup=lambda p: 111, verify_identity=changed,
                               timer_factory=self.timer_factory)
        with self.assertRaises(auth.AuthorizationError) as caught:
            session.start(authorization=self.grant)
        self.assertEqual(caught.exception.code, "core_changed")
        self.assertIsNone(session.child)

    def test_config_drift_after_check_is_refused(self):
        drifted = dataclasses.replace(self.prototype,
                                      config={**self.prototype.config, "log": {"level": "debug"}})
        session = make_session(drifted, self.storage, verify_identity=keep_identity,
                               timer_factory=self.timer_factory)
        with self.assertRaises(auth.AuthorizationError) as caught:
            session.start(authorization=self.grant)
        self.assertEqual(caught.exception.code, "config_changed")


class ProjectTunTests(unittest.TestCase):
    def test_default_inventory_rejects_a_live_project_tun(self):
        with patch.object(proto, "project_tun_interfaces", return_value=[IDENTITY.name]) as inventory, \
                self.assertRaises(proto.ProjectTunConflict):
            proto.discover_interface(vpn_lookup=lambda: IDENTITY)
        inventory.assert_called_once_with()


    def test_legacy_tun_is_refused_as_the_pinned_interface(self):
        legacy = Identity("utun5", 23, "172.19.0.1", 412)
        with self.assertRaises(proto.ProjectTunConflict):
            proto.discover_interface(vpn_lookup=lambda: legacy, tunnel_names=lambda: ["utun5"],
                                     tunnel_read=lambda name: legacy, route_of=lambda target: "utun5",
                                     project_tuns=["utun5"])

    def test_addresses_match_the_legacy_builder(self):
        import config_builder
        plan = config_builder.VpnPlan(interface="utun4", physical="en0", outer_peers=(),
                                      ipv4_routes=())
        self.assertEqual(tuple(proto.PROJECT_TUN_ADDRESSES), tuple(plan.tun_addresses))

    def test_ifconfig_text_detection(self):
        block = "utun5: flags=8051<UP>\n\tinet 172.19.0.1 --> 172.19.0.1 netmask 0xfffffffc\n"
        self.assertIn("172.19.0.1/30", proto.project_tun_addresses(block))
        harmless = "utun4: flags=8051<UP>\n\tinet 172.27.239.224 --> 172.27.232.1\n"
        self.assertEqual(proto.project_tun_addresses(harmless), [])


class WatchdogDelegationTests(unittest.TestCase):
    """9.3: the run path must let the watchdog own the core."""

    class FakeHandle:
        def __init__(self, **kwargs):
            self.kwargs = kwargs
            self.core_argv = kwargs["core_argv"]
            self.spawned = self.ready = self.started = 0
            self.stopped = 0
            self.closed = 0
            self.alive_state = True
            self.fail_at = kwargs.get("fail_at")   # None | "wait_ready" | "start_core"

        def spawn(self):
            self.spawned += 1
            return self

        def wait_ready(self):
            self.ready += 1
            if self.fail_at == "wait_ready":
                raise proto.watchdog_mod.WatchdogError("看门狗未就绪")
            return {"event": "ready"}

        def start_core(self):
            self.started += 1
            if self.fail_at == "start_core":
                raise proto.watchdog_mod.WatchdogError("核心未启动")
            return 777

        def alive(self):
            return self.alive_state

        def stop(self):
            self.stopped += 1
            self.alive_state = False
            return {"reclaimed": True, "error": "", "port_released": True}

        def close(self):
            self.closed += 1

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.storage = self.root / "consumed"
        self.prototype = verified(proto.prepare(identity=IDENTITY, exe=self.root / "sing-box",
                                                check=False, username="fixture-user",
                                                password="fixture-pass"))
        self.grant = grant_for(self.prototype)
        self.handles = []

    def factory(self, **kwargs):
        handle = self.FakeHandle(**kwargs)
        self.handles.append(handle)
        return handle

    def test_core_is_held_by_the_watchdog_not_by_this_process(self):
        spawned = []
        session = make_session(self.prototype, self.storage,
                               spawn=lambda argv, cwd: spawned.append(argv) or FakeChild(),
                               owner_lookup=lambda port: 777, timer_factory=FakeTimer)
        session._watchdog_factory = self.factory
        session.start(authorization=self.grant)
        self.assertEqual(spawned, [], "看门狗路径不得由本进程直接 spawn")
        (handle,) = self.handles
        self.assertEqual(handle.spawned, 1)
        self.assertEqual(handle.ready, 1)
        self.assertEqual(handle.started, 1)
        self.assertEqual(session.status()["pid"], 777)
        self.assertEqual(session.status()["core"], "running")

    def test_stop_is_forwarded_to_the_watchdog(self):
        session = make_session(self.prototype, self.storage,
                               owner_lookup=lambda port: 777, timer_factory=FakeTimer)
        session._watchdog_factory = self.factory
        session.start(authorization=self.grant)
        result = session.stop()
        (handle,) = self.handles
        self.assertEqual(handle.stopped, 1)
        self.assertTrue(result["reclaimed"])
        self.assertIsNone(session.watchdog)

    def test_watchdog_dying_makes_the_core_look_exited(self):
        session = make_session(self.prototype, self.storage,
                               owner_lookup=lambda port: 777, timer_factory=FakeTimer)
        session._watchdog_factory = self.factory
        session.start(authorization=self.grant)
        self.handles[0].alive_state = False
        self.assertEqual(session.status()["core"], "exited")

    def _fail_factory(self, fail_at):
        def factory(**kwargs):
            handle = self.FakeHandle(fail_at=fail_at, **kwargs)
            self.handles.append(handle)
            return handle
        return factory

    def test_watchdog_wait_ready_failure_reclaims_and_discards(self):
        session = make_session(self.prototype, self.storage,
                               owner_lookup=lambda port: 777, timer_factory=FakeTimer)
        session._watchdog_factory = self._fail_factory("wait_ready")
        with self.assertRaises(proto.CoreStartFailed):
            session.start(authorization=self.grant)
        (handle,) = self.handles
        self.assertEqual(handle.spawned, 1)
        self.assertGreaterEqual(handle.closed + handle.stopped, 1,
                                "启动失败必须回收看门狗")
        self.assertIsNone(session.config_path, "含凭据的临时配置必须被清理")
        self.assertIsNone(session.child)

    def test_watchdog_start_core_failure_reclaims_and_discards(self):
        session = make_session(self.prototype, self.storage,
                               owner_lookup=lambda port: 777, timer_factory=FakeTimer)
        session._watchdog_factory = self._fail_factory("start_core")
        with self.assertRaises(proto.CoreStartFailed):
            session.start(authorization=self.grant)
        (handle,) = self.handles
        self.assertEqual(handle.spawned, 1)
        self.assertGreaterEqual(handle.closed + handle.stopped, 1,
                                "启动失败必须回收看门狗")
        self.assertIsNone(session.config_path)
        self.assertIsNone(session.child)

    def test_stop_still_discards_workspace_when_watchdog_errors(self):
        session = make_session(self.prototype, self.storage,
                               owner_lookup=lambda port: 777, timer_factory=FakeTimer)
        session._watchdog_factory = self.factory
        session.start(authorization=self.grant)
        workspace = session._workspace
        config_path = session.config_path
        self.assertTrue(config_path.exists())
        self.handles[0].stop = lambda: {"reclaimed": False, "error": "看门狗停止失败",
                                        "port_released": False}
        result = session.stop()
        self.assertFalse(result["reclaimed"])
        self.assertFalse(config_path.exists(), "即使看门狗停止失败也必须清理含凭据配置")
        self.assertFalse(workspace.exists())


class OrphanReclaimTests(unittest.TestCase):
    """孤儿回收必须先用两个独立事实证明身份，再终止。"""

    def test_foreign_port_owner_is_refused(self):
        with patch.object(proto, "port_listener_pid", return_value=999), \
                patch.object(proto, "process_image", return_value="/tmp/core"), \
                patch.object(proto.os, "kill", side_effect=AssertionError("不该发信号")):
            result = proto.reclaim_orphan(4242, 50000, expected_path="/tmp/core")
        self.assertFalse(result["reclaimed"])
        self.assertEqual(result["reason"], "port_not_owned_by_pid")

    def test_binary_mismatch_is_refused(self):
        with patch.object(proto, "port_listener_pid", return_value=4242), \
                patch.object(proto, "process_image", return_value="/usr/bin/other"), \
                patch.object(proto.os, "kill", side_effect=AssertionError("不该发信号")):
            result = proto.reclaim_orphan(4242, 50000, expected_path="/tmp/core")
        self.assertFalse(result["reclaimed"])
        self.assertEqual(result["reason"], "binary_mismatch")

    def test_bare_pid_of_wrong_type_is_refused(self):
        for pid in (None, "4242", 0, -1):
            with self.subTest(pid=pid), self.assertRaises(proto.PrototypeError):
                proto.reclaim_orphan(pid, 50000, expected_path="/tmp/core")

    def test_verified_orphan_is_terminated_and_port_checked(self):
        calls = []
        resolved = str(Path("/tmp/core").resolve())
        with patch.object(proto, "port_listener_pid", return_value=4242), \
                patch.object(proto, "process_image", return_value=resolved), \
                patch.object(proto.os, "kill", side_effect=lambda pid, sig: calls.append((pid, sig))), \
                patch.object(proto, "port_free", return_value=True):
            result = proto.reclaim_orphan(4242, 50000, expected_path="/tmp/core")
        self.assertTrue(result["reclaimed"])
        self.assertEqual(result["reason"], "terminated")
        self.assertEqual(calls[0][0], 4242)


class OrphanStatusTests(unittest.TestCase):
    """TASK-P0-01：看门狗死了不等于核心死了。"""

    class DeadHandle:
        def __init__(self, port):
            self.port = port
            self.core_argv = ["/fixture/core", "run"]
            self.core_pid = None

        def alive(self):
            return False

        def stop(self):
            return {"reclaimed": False, "reason": "no_response"}

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.prototype = verified(proto.prepare(identity=IDENTITY, exe=self.root / "sing-box",
                                                check=False, username="fixture-user",
                                                password="fixture-pass"))

    def test_busy_port_with_unknown_owner_is_not_proof_of_exit(self):
        child = proto._WatchdogChild(self.DeadHandle(51234), 4242)
        with patch.object(proto, "port_listener_pid", return_value=None), \
                patch.object(proto, "port_free", side_effect=[False, True]):
            self.assertEqual(child.state(), "unconfirmed")
            self.assertEqual(child.state(), "exited")

    def test_status_is_unconfirmed_while_orphan_holds_the_port(self):
        import socket
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as held:
            held.bind(("127.0.0.1", 0))
            held.listen(1)
            port = held.getsockname()[1]
            handle = self.DeadHandle(port)
            session = proto.Session(self.prototype)
            session.child = proto._WatchdogChild(handle, os.getpid())

            status = session.status()
            self.assertNotEqual(status["core"], "exited", "孤儿仍在监听时不得报 exited")
            self.assertEqual(status["core"], "unconfirmed")
            self.assertEqual(status["listener"], "unconfirmed")
            self.assertIsNone(session.child.poll(), "poll 不应声称核心已退出")

        self.assertEqual(session.status()["core"], "exited")

    def test_pid_alive_without_our_port_is_not_claimed_as_running(self):
        """PID 复用防护：进程活着但不持有本次端口，不算我们的核心。"""
        handle = self.DeadHandle(self.free_port())
        session = proto.Session(self.prototype)
        session.child = proto._WatchdogChild(handle, os.getpid())
        self.assertEqual(session.status()["core"], "exited")

    def test_live_watchdog_reports_running(self):
        class LiveHandle(self.DeadHandle):
            def alive(self):
                return True
        handle = LiveHandle(self.free_port())
        session = proto.Session(self.prototype)
        session.child = proto._WatchdogChild(handle, 4242)
        self.assertEqual(session.status()["core"], "running")
        self.assertEqual(session.status()["listener"], "owned")

    @staticmethod
    def free_port():
        import socket
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            return probe.getsockname()[1]
