"""9.3: the watchdog must own the core and survive a dead supervisor."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

CORE = Path(__file__).resolve().parents[1] / "core"
sys.path.insert(0, str(CORE))

import app_proxy_watchdog as wd


class FakeChild:
    def __init__(self, args, returncode=None):
        self.args = list(args)
        self.pid = 4242
        self.returncode = returncode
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


def watcher(**kwargs):
    base = dict(core_argv=["/tmp/fake-core", "run"], core_path="/tmp/fake-core", port=51234,
                port_free=lambda port: True, clock=lambda: 0.0, sleep=lambda s: None)
    base.update(kwargs)
    return wd.Watchdog(**base)


class OrphanTests(unittest.TestCase):
    """Cases that must never signal a process this watchdog did not create."""

    def test_missing_child_is_refused(self):
        dog = watcher()
        result = dog.stop_core("test")
        self.assertFalse(result["reclaimed"])
        self.assertIn("没有可核验的子进程", result["error"])

    def test_child_with_foreign_argv_is_refused(self):
        dog = watcher()
        dog.child = FakeChild(["/usr/bin/other", "run"])
        result = dog.stop_core("test")
        self.assertFalse(result["reclaimed"])
        self.assertEqual(dog.child, None)
        self.assertIn("身份", result["error"])

    def test_bare_pid_is_never_a_kill_target(self):
        dog = watcher()
        with self.assertRaises(wd.WatchdogError):
            dog._verify_child(1234)
        self.assertIsNone(dog.child)

    def test_port_not_released_is_reported_as_unconfirmed(self):
        dog = watcher(port_free=lambda port: False)
        child = FakeChild(["/tmp/fake-core", "run"])
        dog.child = child
        result = dog.stop_core("test")
        self.assertEqual(child.terminated, 1)
        self.assertFalse(result["reclaimed"])
        self.assertFalse(result["port_released"])

    def test_repeated_stop_is_idempotent(self):
        dog = watcher()
        dog.child = FakeChild(["/tmp/fake-core", "run"])
        first = dog.stop_core("first")
        second = dog.stop_core("second")
        self.assertTrue(first["reclaimed"], first)
        self.assertIsNone(dog.child)
        # 重复停止不得把一次干净收尾改写成失败：返回同一终局并标记 repeated。
        self.assertEqual(second["reason"], "first")
        self.assertTrue(second["reclaimed"])
        self.assertTrue(second["repeated"])

    def test_deadline_uses_monotonic_elapsed(self):
        dog = watcher(max_seconds=5, clock=lambda: 100.0)
        dog.started_at = 0.0
        self.assertEqual(dog.deadline_exceeded(), "duration_exceeded")

    def test_utc_deadline_is_enforced(self):
        import datetime
        dog = watcher(deadline_utc="2020-01-01T00:00:00Z", clock=lambda: 0.0)
        dog.started_at = 0.0
        self.assertEqual(dog.deadline_exceeded(), "expired")

    def test_core_start_failure_is_reported(self):
        child = FakeChild(["/tmp/fake-core", "run"], returncode=1)
        dog = watcher(spawn=lambda argv: child)
        ok, error = dog.start_core()
        self.assertFalse(ok)
        self.assertIsNone(dog.child)
        self.assertIn("退出码 1", error)


@unittest.skipUnless(os.name == "posix", "real watchdog uses POSIX pass_fds and signals")
class IntegrationTests(unittest.TestCase):
    """Real process lifecycle with a harmless, non-networking dummy core."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.beat = self.root / "beat.txt"
        self.core = self.root / "dummy-core.py"
        self.core.write_text(
            "import pathlib, sys, time\n"
            f"beat = pathlib.Path({str(self.beat)!r})\n"
            "while True:\n"
            "    beat.write_text(str(time.time()))\n"
            "    time.sleep(0.2)\n", encoding="utf-8")
        self.exits = self.root / "exits.py"
        self.exits.write_text("import sys\nsys.exit(0)\n", encoding="utf-8")

    def handle(self, max_seconds=60, core=None):
        core = core or self.core
        return wd.WatchdogHandle(core_argv=[sys.executable, "-I", "-B", str(core)],
                                 core_path=str(core), port=self.port(), max_seconds=max_seconds)

    @staticmethod
    def port():
        import socket
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            return probe.getsockname()[1]

    @staticmethod
    def _reap(proc):
        """Ensure a subprocess and its stdout pipe are closed, even on failure."""
        if proc.poll() is None:
            proc.kill()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass
        if proc.stdout is not None:
            try:
                proc.stdout.close()
            except OSError:
                pass

    def wait_beat(self, timeout=8.0):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if self.beat.exists():
                return True
            time.sleep(0.05)
        return False

    def beat_stops(self, timeout=20.0):
        if not self.beat.exists():
            return True
        end = time.monotonic() + timeout
        last = self.beat.read_text()
        while time.monotonic() < end:
            time.sleep(0.4)
            try:
                now = self.beat.read_text()
            except OSError:
                return True
            if now == last:
                return True
            last = now
        return False

    def test_normal_start_and_stop_reclaims_the_core(self):
        handle = self.handle().spawn()
        self.addCleanup(handle.close)
        handle.wait_ready()
        pid = handle.start_core()
        self.assertIsInstance(pid, int)
        self.assertTrue(self.wait_beat())
        result = handle.stop()
        self.assertTrue(result["reclaimed"], result)
        self.assertTrue(self.beat_stops())

    def test_closing_the_command_pipe_stops_the_core(self):
        handle = self.handle().spawn()
        handle.wait_ready()
        handle.start_core()
        self.assertTrue(self.wait_beat())
        os.close(handle._cmd)          # supervisor disappears without sending stop
        handle._cmd = None
        self.assertTrue(self.beat_stops())
        handle.close()

    def test_core_exiting_by_itself_is_reported(self):
        handle = self.handle(core=self.exits).spawn()
        self.addCleanup(handle.close)
        handle.wait_ready()
        handle.send({"cmd": "start"})
        event = handle._read_event(8)
        self.assertIn(event.get("event"), ("stopped", "started"))
        if event.get("event") == "started":
            event = handle._read_event(8)
        self.assertEqual(event.get("reason"), "core_exited")

    def test_deadline_stops_the_core(self):
        handle = self.handle(max_seconds=1).spawn()
        self.addCleanup(handle.close)
        handle.wait_ready()
        handle.start_core()
        event = handle._read_event(12)
        self.assertEqual(event.get("reason"), "duration_exceeded")
        self.assertTrue(event.get("reclaimed"), event)

    def test_sigkilled_supervisor_still_stops_the_core(self):
        supervisor = self.root / "supervisor.py"
        port = self.port()
        supervisor.write_text(
            "import sys, time\n"
            f"sys.path.insert(0, {str(CORE)!r})\n"
            "import app_proxy_watchdog as wd\n"
            f"h = wd.WatchdogHandle(core_argv=[sys.executable, '-I', '-B', {str(self.core)!r}],\n"
            f"                      core_path={str(self.core)!r}, port={port}, max_seconds=60)\n"
            "h.spawn(); h.wait_ready(); pid = h.start_core()\n"
            "print(pid, flush=True)\n"
            "while True:\n    h.ping(); time.sleep(0.5)\n", encoding="utf-8")
        proc = subprocess.Popen([sys.executable, "-I", "-B", str(supervisor)],
                                stdout=subprocess.PIPE, text=True)
        self.addCleanup(self._reap, proc)
        self.assertIsNotNone(proc.stdout.readline(), "监督进程未报告核心 PID")
        self.assertTrue(self.wait_beat(), "核心未开始运行")
        proc.kill()                     # SIGKILL the supervisor
        proc.wait(timeout=10)
        proc.stdout.close()             # release the pipe handle, no ResourceWarning
        self.assertTrue(self.beat_stops(timeout=25), "监督进程被杀后核心仍在运行")

    def test_unfinished_watchdog_reports_no_reclaim(self):
        handle = self.handle().spawn()
        handle.wait_ready()
        handle.start_core()
        self.assertTrue(self.wait_beat())
        core_pid = handle.core_pid
        self.assertIsInstance(core_pid, int)
        # Guarantee the orphaned dummy-core is reaped even if the test is
        # interrupted before the assertions below run.
        self.addCleanup(self._kill_verified_core, core_pid)
        handle.child.kill()             # watchdog itself dies abnormally
        handle.child.wait(timeout=10)
        result = handle.stop(timeout=3)
        self.assertFalse(result["reclaimed"])
        self.addCleanup(self.beat_stops, 25)

    @staticmethod
    def _kill_verified_core(pid):
        """Terminate only a PID whose command line still names this dummy core.

        Uses ``ps`` rather than ``/proc`` so the guard also works on macOS,
        where ``/proc`` does not exist.
        """
        if not isinstance(pid, int):
            return
        try:
            out = subprocess.run(["ps", "-o", "command=", "-p", str(pid)],
                                 capture_output=True, text=True, timeout=10).stdout
        except (OSError, subprocess.SubprocessError):
            return
        if "dummy-core.py" not in out:
            return
        try:
            os.kill(pid, 9)
        except OSError:
            pass

    def test_watchdog_rejects_bad_arguments(self):
        result = subprocess.run([sys.executable, "-I", "-B", str(Path(wd.__file__)),
                                 "--cmd-fd", "999", "--status-fd", "998",
                                 "--core", "/nonexistent", "--port", "1"],
                                capture_output=True, text=True, timeout=20)
        self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()


class VpnMonitoringTests(unittest.TestCase):
    """TASK-P0-01：只看门狗不看 VPN 等于没有监测。"""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.core = self.root / "dummy-core.py"
        self.core.write_text("import time\nwhile True: time.sleep(0.2)\n", encoding="utf-8")

    def test_partial_vpn_arguments_are_rejected(self):
        result = subprocess.run(
            [sys.executable, "-I", "-B", "-X", "utf8", str(Path(wd.__file__)),
             "--cmd-fd", "0", "--status-fd", "1", "--core", str(self.core),
             "--port", "50000", "--vpn-name", "utun4"],
            capture_output=True, encoding="utf-8", timeout=20)
        self.assertEqual(result.returncode, 2)
        self.assertIn("成组", result.stderr)

    def test_non_integer_generation_is_rejected(self):
        result = subprocess.run(
            [sys.executable, "-I", "-B", "-X", "utf8", str(Path(wd.__file__)),
             "--cmd-fd", "0", "--status-fd", "1", "--core", str(self.core),
             "--port", "50000", "--vpn-name", "utun4",
             "--vpn-address", "10.0.0.1", "--vpn-generation", "abc"],
            capture_output=True, encoding="utf-8", timeout=20)
        self.assertEqual(result.returncode, 2)
        self.assertIn("整数", result.stderr)

    def test_probe_returns_false_when_query_fails(self):
        import runtime
        dog = watcher(vpn_identity={"name": "utun4", "address": "10.0.0.1", "generation": 7})
        with patch.object(runtime, "current_vpn", side_effect=RuntimeError("两个目标选择了不同的隧道")):
            self.assertFalse(dog._default_vpn_probe())

    def test_probe_compares_all_three_fields(self):
        import runtime
        identity = type("I", (), {"name": "utun4", "address": "10.0.0.1", "generation": 7})()
        dog = watcher(vpn_identity={"name": "utun4", "address": "10.0.0.1", "generation": 7})
        with patch.object(runtime, "current_vpn", return_value=identity):
            self.assertTrue(dog._default_vpn_probe())
        for change in ({"name": "utun9"}, {"address": "10.0.0.2"}, {"generation": 8}):
            moved = type("I", (), {**{"name": "utun4", "address": "10.0.0.1", "generation": 7},
                                   **change})()
            with patch.object(runtime, "current_vpn", return_value=moved):
                self.assertFalse(dog._default_vpn_probe(), change)

    def test_vpn_change_stops_the_real_core(self):
        import runtime
        try:
            identity = runtime.current_vpn()
        except (RuntimeError, ValueError):
            self.skipTest("本机没有可用的原 VPN，跳过真机探测用例")
        handle = wd.WatchdogHandle(
            core_argv=[sys.executable, "-I", "-B", str(self.core)],
            core_path=str(self.core), port=self._free_port(), max_seconds=60,
            vpn_identity={"name": identity.name, "address": identity.address,
                          "generation": identity.generation + 1})
        handle.spawn()
        self.addCleanup(handle.close)
        handle.wait_ready()
        handle.start_core()
        event = handle._read_event(8)
        self.assertEqual(event.get("event"), "stopped")
        self.assertEqual(event.get("reason"), "vpn_identity_changed")
        self.assertTrue(event.get("reclaimed"), event)

    def test_matching_vpn_keeps_the_real_core_alive(self):
        """正例：匹配的 VPN 身份不得被误杀（-I -B 真看门狗 + 真 VPN）。"""
        import runtime
        try:
            identity = runtime.current_vpn()
        except (RuntimeError, ValueError):
            self.skipTest("本机没有可用的原 VPN，跳过真机正例")
        handle = wd.WatchdogHandle(
            core_argv=[sys.executable, "-I", "-B", str(self.core)],
            core_path=str(self.core), port=self._free_port(), max_seconds=60,
            vpn_identity={"name": identity.name, "address": identity.address,
                          "generation": identity.generation})
        handle.spawn()
        self.addCleanup(handle.close)
        self.assertIsNotNone(handle.wait_ready())
        self.assertIsInstance(handle.start_core(), int)
        # 跨越至少 3 个 POLL_INTERVAL，确保探测真实执行过多轮。
        started = time.monotonic()
        while time.monotonic() - started < 1.5:
            handle.ping()
            time.sleep(0.3)
        elapsed = time.monotonic() - started
        self.assertGreaterEqual(elapsed, 1.5)
        self.assertIsNone(handle.terminal, f"匹配 VPN 却被停止：{handle.terminal}")
        self.assertTrue(handle.alive(), "匹配 VPN 下看门狗意外退出")
        result = handle.stop()
        self.assertEqual(result.get("reason"), "requested")
        self.assertTrue(result.get("reclaimed"), result)
        self.assertTrue(result.get("port_released"), result)

    def test_probe_import_survives_isolated_mode(self):
        """-I 抄本下 load_runtime 必须能加载，否则会被误判成 VPN 变化。"""
        code = (
            "import importlib.util, json, sys\n"
            "spec = importlib.util.spec_from_file_location('app_proxy_watchdog', sys.argv[1])\n"
            "module = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(module)\n"
            "print(json.dumps({'path_has_core': sys.argv[2] in sys.path,\n"
            "                  'has_current_vpn': hasattr(module.Watchdog.load_runtime(), 'current_vpn')}))\n"
        )
        result = subprocess.run(
            [sys.executable, "-I", "-B", "-c", code,
             str(CORE / "app_proxy_watchdog.py"), str(CORE)],
            capture_output=True, text=True, timeout=60,
            cwd=str(CORE.parent))
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertFalse(payload["path_has_core"], "-I 未剥离 core/，本用例失去意义")
        self.assertTrue(payload["has_current_vpn"], "隔离模式下 runtime 仍不可用")

    def test_missing_runtime_is_reported_as_probe_unavailable(self):
        """部署缺失必须单独报告，不能伪装成 vpn_identity_changed。"""
        import runtime
        try:
            identity = runtime.current_vpn()
        except (RuntimeError, ValueError):
            self.skipTest("本机没有可用的原 VPN，跳过")
        lone = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, lone, True)
        (lone / "app_proxy_watchdog.py").write_bytes(
            (CORE / "app_proxy_watchdog.py").read_bytes())
        handle = wd.WatchdogHandle(
            core_argv=[sys.executable, "-I", "-B", str(self.core)],
            core_path=str(self.core), port=self._free_port(), max_seconds=60,
            script=str(lone / "app_proxy_watchdog.py"),
            vpn_identity={"name": identity.name, "address": identity.address,
                          "generation": identity.generation})
        handle.spawn()
        self.addCleanup(handle.close)
        handle.wait_ready()
        handle.start_core()
        event = handle._read_event(10)
        self.assertEqual(event.get("event"), "stopped")
        self.assertEqual(event.get("reason"), "vpn_probe_unavailable")
        self.assertIn("runtime", event.get("error", ""))
        self.assertNotEqual(event.get("reason"), "vpn_identity_changed")
        self.assertTrue(event.get("reclaimed"), event)

    def test_probe_unavailable_is_not_a_false_verdict(self):
        """单元层：导入失败抛 ProbeUnavailable，而不是返回 False。"""
        dog = watcher(vpn_identity={"name": "utun4", "address": "10.0.0.1", "generation": 7})
        with patch.object(wd.Watchdog, "load_runtime",
                          side_effect=wd.ProbeUnavailable("无 runtime")), \
                patch.object(wd, "runtime", None, create=True):
            with self.assertRaises(wd.ProbeUnavailable):
                dog._default_vpn_probe()

    @staticmethod
    def _free_port():
        import socket
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            return probe.getsockname()[1]


class ListenerLivenessTests(unittest.TestCase):
    """GPT-002 A：进程还在但监听死了，必须停核，而不是继续显示“运行中”。"""

    CORE = "/tmp/fake-core"

    def dog(self, **kwargs):
        base = dict(core_argv=[self.CORE, "run"], core_path=self.CORE, port=51234,
                    port_free=lambda port: True, sleep=lambda seconds: None,
                    spawn=lambda argv: FakeChild([self.CORE, "run"]))
        base.update(kwargs)
        return wd.Watchdog(**base)

    @staticmethod
    def reasons(dog):
        return [event.get("reason") for event in dog.events
                if event.get("event") in ("stopped", "unconfirmed")]

    def test_port_disappearing_stops_the_core(self):
        dog = self.dog(port_ready=lambda: False, port_grace=2, clock=lambda: 0.0)
        dog.start_requested = True
        self.assertEqual(dog.run(), 0)
        self.assertIn("port_unavailable", self.reasons(dog))
        self.assertTrue(dog.events[-1].get("reclaimed"), dog.events[-1])
        self.assertIsNone(dog.child)

    def test_a_single_port_miss_is_tolerated(self):
        """启动瞬间的 listen() 抖动不能被当成故障杀掉核心。"""
        import itertools
        misses = itertools.chain([False], itertools.repeat(True))
        ticks = itertools.count()
        dog = self.dog(port_ready=lambda: next(misses), port_grace=2,
                       max_seconds=1, clock=lambda: next(ticks) * 0.6)
        dog.start_requested = True
        self.assertEqual(dog.run(), 0)
        self.assertNotIn("port_unavailable", self.reasons(dog))
        self.assertIn("duration_exceeded", self.reasons(dog))

    @unittest.skipUnless(os.name == "posix", "requires POSIX pipe transport")
    def test_check_port_is_forwarded_to_the_watchdog_process(self):
        recorded = {}

        def spawn(argv, cmd_r, status_w):
            recorded["argv"] = list(argv)
            return FakeChild(argv)

        handle = wd.WatchdogHandle(core_argv=[self.CORE, "run"], core_path=self.CORE,
                                   port=51234, max_seconds=5, check_port=True,
                                   spawn=spawn)
        handle.spawn()
        handle.close()
        self.assertIn("--check-port", recorded["argv"])

    @unittest.skipIf(os.name == "posix", "requires a host without POSIX descriptors")
    def test_unsupported_watchdog_fails_before_opening_pipes(self):
        handle = wd.WatchdogHandle(core_argv=[self.CORE], core_path=self.CORE, port=51234)
        with patch.object(wd.os, "pipe", side_effect=AssertionError("must not allocate pipes")):
            with self.assertRaisesRegex(wd.WatchdogError, "POSIX"):
                handle.spawn()
        self.assertIsNone(handle.child)

    @unittest.skipUnless(os.name == "posix", "requires POSIX pipe transport")
    def test_close_releases_pipes_and_reaps_the_watchdog(self):
        """会话残留：句柄关闭后不得留下打开的管道或未回收的子进程。"""
        handle = wd.WatchdogHandle(core_argv=[self.CORE, "run"], core_path=self.CORE,
                                   port=51234, max_seconds=5).spawn()
        handle.close()
        self.assertIsNone(handle._cmd)
        self.assertIsNone(handle._status)
        self.assertIsNotNone(handle.child.poll())
