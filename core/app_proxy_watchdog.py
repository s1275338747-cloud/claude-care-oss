"""Independent watchdog that owns the sing-box child process.

The supervisor may die for reasons a ``threading.Timer`` inside it cannot
survive (SIGKILL, crash, frozen main loop). This watchdog runs as its own
process, holds the core as a direct child, and stops the core when:

* the supervisor's command pipe reaches EOF (supervisor gone),
* heartbeats stop arriving,
* the core exits,
* the UTC deadline or the monotonic duration limit is reached,
* the pinned VPN identity changes.

It only ever terminates the child it created itself. A bare PID is never
accepted as a kill target, so PID reuse cannot redirect the signal.

This cannot cover every OS-level failure (panic, power loss, both processes
killed together). It narrows the window, and reports ``reclaimed=False`` when
it cannot confirm cleanup.
"""
import json
import os
import signal
import socket
import subprocess
import sys
import time

HEARTBEAT_TIMEOUT = 3.0
POLL_INTERVAL = 0.5
GRACE_SECONDS = 5.0
MAX_SECONDS_LIMIT = 600


class WatchdogError(RuntimeError):
    """The watchdog could not start, or refused an unsafe action."""


class ProbeUnavailable(WatchdogError):
    """The VPN probe could not run at all (missing module, broken install).

    Kept distinct from a probe that ran and returned False: one is a deployment
    fault, the other is a real identity change. Both stop the core, but they must
    never be reported as the same event.
    """


def _line(payload):
    return (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")


def unsend(fd, payload):
    try:
        os.write(fd, _line(payload))
    except OSError:
        pass


def port_released(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        try:
            probe.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


def port_listening(port, timeout=0.25):
    """True while something still accepts connections on the loopback port.

    A port that stops listening while the process is alive means the listener
    died even though the process table still shows the core. That is a real
    fault: the proxy is gone but the PID looks healthy. It is deliberately a
    different verdict from ``port_released`` (used after a stop).
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.settimeout(timeout)
        try:
            probe.connect(("127.0.0.1", int(port)))
        except OSError:
            return False
    return True


class Watchdog:
    """Process-side state machine, injectable so the lifecycle stays testable."""

    def __init__(self, *, core_argv, core_path, port, deadline_utc=None, max_seconds=0,
                 cmd_fd=None, status_fd=None, vpn_probe=None, port_free=None,
                 clock=None, sleep=None, heartbeat_timeout=HEARTBEAT_TIMEOUT,
                 spawn=None, log_path=None, vpn_identity=None,
                 port_ready=None, port_grace=3):
        self.core_argv = list(core_argv)
        self.core_path = str(core_path)
        self.port = port
        self.deadline_utc = deadline_utc
        self.max_seconds = min(int(max_seconds or 0), MAX_SECONDS_LIMIT)
        self.cmd_fd = cmd_fd
        self.status_fd = status_fd
        self.vpn_identity = vpn_identity
        self._vpn_probe = (vpn_probe or (self._default_vpn_probe if vpn_identity else None))
        self._port_free = port_free or port_released
        # Optional run-time listener liveness. ``None`` disables the check, so
        # the unit/integration dummy core (which never listens) keeps its
        # semantics; production sessions enable it explicitly.
        self._port_ready = port_ready
        self.port_grace = max(1, int(port_grace))
        self._port_failures = 0
        self._terminal = None
        self._clock = clock or time.monotonic
        self._sleep = sleep or time.sleep
        self.heartbeat_timeout = heartbeat_timeout
        self.log_path = log_path
        self._spawn = spawn or self._default_spawn
        self.child = None
        self.started_at = None
        self.last_ping = None
        self.start_requested = False
        self.events = []

    def _default_spawn(self, argv):
        sink = open(self.log_path, "ab") if self.log_path else subprocess.DEVNULL
        try:
            return subprocess.Popen(argv, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL, stderr=sink,
                                    start_new_session=True)
        finally:
            if self.log_path:
                sink.close()

    @staticmethod
    def load_runtime():
        """Import the routing helper even under ``-I``, or explain why not.

        ``-I`` strips the script directory from ``sys.path``, so a plain
        ``import runtime`` inside the isolated watchdog raises
        ModuleNotFoundError. The directory is re-added explicitly here. A failed
        import is a deployment problem, not a VPN change, so it raises
        ProbeUnavailable instead of being folded into a False verdict.

        ``runtime`` stays a lazy import: this module must not pull in the legacy
        launcher at import time, or the isolation gate fails.
        """
        core_dir = os.path.dirname(os.path.abspath(__file__))
        if core_dir not in sys.path:
            sys.path.insert(0, core_dir)
        try:
            import runtime
        except ImportError as exc:                 # noqa: BLE001 - re-raised
            raise ProbeUnavailable(f"无法加载 runtime：{exc}") from exc
        return runtime

    def _default_vpn_probe(self):
        """True only while the pinned (name, address, generation) still matches."""
        if not self.vpn_identity:
            return True
        runtime = self.load_runtime()
        try:
            current = runtime.current_vpn()
        except Exception:
            return False          # 查询异常等同于身份失效
        expected = self.vpn_identity
        try:
            return (current.name == expected["name"]
                    and current.address == expected["address"]
                    and int(current.generation) == int(expected["generation"]))
        except (KeyError, TypeError, ValueError):
            return False

    # -- reporting -------------------------------------------------------
    def emit(self, payload):
        self.events.append(payload)
        if self.status_fd is not None:
            unsend(self.status_fd, payload)

    # -- child handling --------------------------------------------------
    def _verify_child(self, child):
        """Refuse to signal anything that is not the argv we launched."""
        if child is None:
            raise WatchdogError("没有可核验的子进程")
        argv = getattr(child, "args", None)
        if not isinstance(argv, (list, tuple)) or self.core_path not in [str(item) for item in argv]:
            raise WatchdogError("子进程身份与启动参数不符，拒绝终止")
        return child

    def start_core(self):
        child = self._spawn(self.core_argv)
        self.child = child
        self.started_at = self._clock()
        self.last_ping = self.started_at
        self._port_failures = 0
        code = child.poll()
        if code is not None:
            self.child = None
            return False, f"代理核心启动即退出（退出码 {code}）"
        return True, None

    def stop_core(self, reason, error=""):
        """Terminate only our verified child, then verify exit and port release.

        ``error`` carries an existing diagnosis through to the event; the local
        ``failure`` name covers errors raised while stopping.

        Repeating a stop is not a new failure: once a terminal verdict exists,
        the same verdict is returned with ``repeated=True`` so a duplicate stop
        cannot turn a clean shutdown into "reclaimed=False" by accident.
        """
        if self.child is None and self._terminal is not None:
            return {**self._terminal, "repeated": True}
        child, self.child = self.child, None
        terminated = False
        failure = "" if child is not None else "没有可核验的子进程"
        if child is not None:
            try:
                self._verify_child(child)
                if child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=GRACE_SECONDS)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait(timeout=GRACE_SECONDS)
                terminated = True
            except (WatchdogError, OSError, subprocess.SubprocessError) as exc:
                failure = str(exc)[:160]
        alive = child is not None and child.poll() is None
        released = bool(self._port_free(self.port))
        # Reclamation is a statement about termination facts only. A diagnosis
        # carried in ``error`` (e.g. why the probe could not run) must not turn a
        # genuinely reclaimed core into "unconfirmed".
        reclaimed = bool(terminated and not alive and released)
        diagnosis = failure or error
        if not reclaimed:
            self.emit({"event": "unconfirmed", "reason": reason, "alive": alive,
                       "port_released": released, "error": diagnosis})
        result = {"event": "stopped", "reason": reason, "reclaimed": reclaimed,
                  "alive": alive, "port_released": released, "error": diagnosis}
        self._terminal = result
        return result

    # -- time ------------------------------------------------------------
    def elapsed(self):
        return 0.0 if self.started_at is None else max(0.0, self._clock() - self.started_at)

    def deadline_exceeded(self, now_utc=None):
        if self.max_seconds and self.elapsed() > self.max_seconds:
            return "duration_exceeded"
        if self.deadline_utc is not None:
            import datetime
            if isinstance(self.deadline_utc, str):
                self.deadline_utc = datetime.datetime.fromisoformat(
                    self.deadline_utc.replace("Z", "+00:00"))
            if now_utc is None:
                now_utc = datetime.datetime.now(datetime.timezone.utc)
            elif isinstance(now_utc, str):
                now_utc = datetime.datetime.fromisoformat(now_utc.replace("Z", "+00:00"))
            if now_utc >= self.deadline_utc:
                return "expired"
        return None

    # -- command pipe ----------------------------------------------------
    def _drain(self, buffer):
        if self.cmd_fd is None:
            return buffer, None
        try:
            chunk = os.read(self.cmd_fd, 4096)
        except BlockingIOError:
            return buffer, None
        except OSError:
            return buffer, "supervisor_eof"
        if not chunk:
            return buffer, "supervisor_eof"
        buffer += chunk
        while b"\n" in buffer:
            raw, buffer = buffer.split(b"\n", 1)
            try:
                message = json.loads(raw)
            except ValueError:
                continue
            command = message.get("cmd")
            if command == "ping":
                self.last_ping = self._clock()
            elif command == "start":
                self.start_requested = True
            elif command == "stop":
                return buffer, "requested"
        return buffer, None

    def run(self, *, ready_barrier=None):
        """Main loop: ready → wait for start → supervise → stop."""
        import datetime
        if self.deadline_utc is not None and isinstance(self.deadline_utc, str):
            self.deadline_utc = datetime.datetime.fromisoformat(
                self.deadline_utc.replace("Z", "+00:00"))
        if self.cmd_fd is not None:
            os.set_blocking(self.cmd_fd, False)
        self.emit({"event": "ready", "pid": os.getpid()})
        if ready_barrier is not None:
            ready_barrier.wait()
        buffer = b""
        started = False
        deadline_start = self._clock() + self.heartbeat_timeout
        while not started:
            buffer, stop = self._drain(buffer)
            if self.start_requested:
                started = True
                break
            if stop == "supervisor_eof":
                self.emit({"event": "stopped", "reason": "supervisor_eof", "reclaimed": True,
                           "alive": False, "port_released": True, "error": ""})
                return 0
            if stop == "requested":
                self.emit({"event": "stopped", "reason": "requested_before_start",
                           "reclaimed": True, "alive": False, "port_released": True, "error": ""})
                return 0
            if self._clock() > deadline_start:
                self.emit({"event": "stopped", "reason": "start_timeout", "reclaimed": True,
                           "alive": False, "port_released": True, "error": ""})
                return 0
            self._sleep(POLL_INTERVAL)
        ok, error = self.start_core()
        if not ok:
            self.emit({"event": "stopped", "reason": "core_start_failed", "reclaimed": True,
                       "alive": False, "port_released": True, "error": error})
            return 0
        self.emit({"event": "started", "pid": getattr(self.child, "pid", None)})
        while True:
            buffer, stop = self._drain(buffer)
            if stop:
                result = self.stop_core(stop)
                self.emit(result)
                return 0
            if self.child.poll() is not None:
                self.emit(self.stop_core("core_exited"))
                return 0
            if self._port_ready is not None:
                # A live PID whose listener died still looks healthy to
                # ``poll()``. Require several consecutive misses so a slow
                # listen() during startup is not misread as a fault.
                if self._port_ready():
                    self._port_failures = 0
                else:
                    self._port_failures += 1
                    if self._port_failures >= self.port_grace:
                        self.emit(self.stop_core("port_unavailable"))
                        return 0
            expired = self.deadline_exceeded()
            if expired:
                self.emit(self.stop_core(expired))
                return 0
            if self._vpn_probe is not None:
                try:
                    current = self._vpn_probe()
                except ProbeUnavailable as exc:
                    # 仍然停核（fail-closed），但原因必须区别于 VPN 变化。
                    self.emit(self.stop_core("vpn_probe_unavailable", str(exc)[:200]))
                    return 0
                except Exception:
                    current = False       # 探测抛错即视为身份不可信
                if current is False:
                    self.emit(self.stop_core("vpn_identity_changed"))
                    return 0
            if self.last_ping is not None and self._clock() - self.last_ping > self.heartbeat_timeout:
                self.emit(self.stop_core("heartbeat_lost"))
                return 0
            self._sleep(POLL_INTERVAL)


class WatchdogHandle:
    """Supervisor-side handle: spawn, wait for ready, start, ping, stop."""

    def __init__(self, *, core_argv, core_path, port, deadline_utc=None, max_seconds=0,
                 vpn_identity=None, vpn_probe=None, script=None, spawn=None, log_path=None,
                 check_port=False):
        self.core_argv = list(core_argv)
        self.core_path = str(core_path)
        self.port = port
        self.deadline_utc = deadline_utc
        self.max_seconds = max_seconds
        self.vpn_identity = vpn_identity
        self._vpn_probe = vpn_probe
        self.check_port = bool(check_port)
        self._script = script or os.path.abspath(__file__)
        self.log_path = log_path
        self._spawn = spawn
        self.child = None
        self.core_pid = None
        self.terminal = None
        self._cmd = self._status = None
        self._buffer = b""

    def spawn(self):
        if os.name != "posix":
            raise WatchdogError("实验代理看门狗需要 POSIX 文件描述符传递")
        cmd_r, cmd_w = os.pipe()
        status_r, status_w = os.pipe()
        argv = [sys.executable, "-I", "-B", self._script,
                "--cmd-fd", str(cmd_r), "--status-fd", str(status_w),
                "--core", self.core_path, "--port", str(self.port),
                "--max-seconds", str(self.max_seconds), "--core-argv", json.dumps(self.core_argv)]
        if self.deadline_utc:
            argv += ["--deadline", self.deadline_utc]
        if self.log_path:
            argv += ["--log", str(self.log_path)]
        if self.vpn_identity:
            argv += ["--vpn-name", str(self.vpn_identity["name"]),
                     "--vpn-address", str(self.vpn_identity["address"]),
                     "--vpn-generation", str(self.vpn_identity["generation"])]
        if self.check_port:
            argv += ["--check-port"]
        spawn = self._spawn or (lambda args, r, w: subprocess.Popen(
            args, pass_fds=(r, w), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, start_new_session=True))
        self.child = spawn(argv, cmd_r, status_w)
        os.close(cmd_r)
        os.close(status_w)
        self._cmd, self._status = cmd_w, status_r
        os.set_blocking(self._status, False)
        return self

    def send(self, payload):
        if self._cmd is None:
            raise WatchdogError("看门狗通道已关闭")
        os.write(self._cmd, _line(payload))

    def _take_buffered(self):
        """Parse one already-buffered line, if any.

        Without this, two events arriving in one read would leave the second
        line unparsed, and a process that then exits looks like "no event".
        """
        while b"\n" in self._buffer:
            raw, self._buffer = self._buffer.split(b"\n", 1)
            try:
                event = json.loads(raw)
            except ValueError:
                continue
            if event.get("event") in ("stopped", "unconfirmed", "failed"):
                self.terminal = event
            return event
        return None

    def _read_event(self, timeout):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            buffered = self._take_buffered()
            if buffered is not None:
                return buffered
            try:
                chunk = os.read(self._status, 4096)
            except BlockingIOError:
                chunk = b""
            if chunk:
                self._buffer += chunk
                event = self._take_buffered()
                if event is not None:
                    return event
                continue
            if self.child and self.child.poll() is not None:
                pending = self._take_buffered()
                if pending is not None:
                    return pending
                raise WatchdogError("看门狗已退出，未给出结束事件")
            time.sleep(0.05)
        return None

    def wait_ready(self, timeout=10.0):
        event = self._read_event(timeout)
        if not event or event.get("event") != "ready":
            raise WatchdogError(f"看门狗未就绪：{event}")
        return event

    def start_core(self, timeout=10.0):
        self.send({"cmd": "start"})
        event = self._read_event(timeout)
        if not event or event.get("event") != "started":
            raise WatchdogError(f"代理核心未启动：{event}")
        self.core_pid = event.get("pid")
        return self.core_pid

    def alive(self):
        """True while the watchdog process runs and has not reported a terminal state."""
        return self.child is not None and self.child.poll() is None and self.terminal is None

    def ping(self):
        try:
            self.send({"cmd": "ping"})
        except (OSError, WatchdogError):
            pass

    def stop(self, timeout=15.0):
        result = {"reclaimed": False, "reason": "no_response"}
        try:
            self.send({"cmd": "stop"})
        except (OSError, WatchdogError):
            pass
        try:
            event = self._read_event(timeout)
        except WatchdogError as exc:
            # 看门狗自己没了：不能声称已回收，只能如实报告未确认。
            event = {"event": "unconfirmed", "reclaimed": False, "reason": str(exc)}
        if event and event.get("event") in ("stopped", "unconfirmed"):
            result = event
        self.close()
        return result

    def close(self):
        """Close the pipes, then make sure the watchdog process is reaped.

        Closing the command pipe is the normal shutdown signal, but a watchdog
        that ignores it must not be left running or as a zombie behind us.
        """
        for fd in (self._cmd, self._status):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
        self._cmd = self._status = None
        child = self.child
        if child is None or child.poll() is not None:
            return
        for action in (None, child.terminate, child.kill):
            if action is not None:
                try:
                    action()
                except OSError:
                    pass
            try:
                child.wait(timeout=GRACE_SECONDS)
                return
            except subprocess.TimeoutExpired:
                continue


def main(argv=None):
    import argparse
    parser = argparse.ArgumentParser(description="Claude Care 应用代理看门狗")
    parser.add_argument("--cmd-fd", type=int, required=True)
    parser.add_argument("--status-fd", type=int, required=True)
    parser.add_argument("--core", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--max-seconds", type=int, default=0)
    parser.add_argument("--deadline", default=None)
    parser.add_argument("--core-argv", default=None)
    parser.add_argument("--log", default=None)
    parser.add_argument("--vpn-name", default=None)
    parser.add_argument("--vpn-address", default=None)
    parser.add_argument("--vpn-generation", default=None)
    parser.add_argument("--check-port", action="store_true",
                        help="运行期检测回环监听是否失效（端口消失即停核）")
    args = parser.parse_args(argv)
    vpn = (args.vpn_name, args.vpn_address, args.vpn_generation)
    if any(item is not None for item in vpn) and not all(item is not None for item in vpn):
        print("FAIL — --vpn-name/--vpn-address/--vpn-generation 必须成组提供或全部省略",
              file=sys.stderr)
        return 2
    vpn_identity = None
    if all(item is not None for item in vpn):
        try:
            vpn_identity = {"name": args.vpn_name, "address": args.vpn_address,
                            "generation": int(args.vpn_generation)}
        except ValueError:
            print("FAIL — --vpn-generation 必须是整数", file=sys.stderr)
            return 2
    core_argv = json.loads(args.core_argv) if args.core_argv else [args.core, "run"]
    watchdog = Watchdog(core_argv=core_argv, core_path=args.core, port=args.port,
                        deadline_utc=args.deadline, max_seconds=args.max_seconds,
                        cmd_fd=args.cmd_fd, status_fd=args.status_fd,
                        log_path=args.log, vpn_identity=vpn_identity,
                        port_ready=(port_listening if args.check_port else None))
    try:
        return watchdog.run()
    except Exception as exc:  # 初始化或运行时异常都必须报告，不能静默退出
        unsend(args.status_fd, {"event": "failed", "reason": str(exc)[:200]})
        return 1


if __name__ == "__main__":
    sys.exit(main())
