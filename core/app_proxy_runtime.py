"""Runtime half of the application-scoped proxy prototype.

Everything here is offline-safe: interface discovery only reads the routing
table through the existing runtime helpers, config checking only runs
``sing-box check``, and starting a real core requires a fully specified
``app_proxy_auth.Authorization`` record that this prototype never mints.
"""
import hashlib
import json
import os
import platform
import re
import secrets
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote, urlsplit

import app_proxy_auth as auth
import app_proxy_config as cfg
import app_proxy_consumption as consumption_mod
import app_proxy_identity as identity_mod
import app_proxy_policy as policy_mod
import app_proxy_watchdog as watchdog_mod
import runtime


class PrototypeError(RuntimeError):
    """A precondition of the prototype is not satisfied."""


class AmbiguousVpn(PrototypeError):
    """More than one tunnel could carry the traffic."""


class PortConflict(PrototypeError):
    """The loopback port is already taken."""


class CoreStartFailed(PrototypeError):
    """The proxy core refused to start or exited immediately."""


class ListenerUnverified(PrototypeError):
    """The listener cannot be attributed to this session's process."""


class ProjectTunConflict(PrototypeError):
    """The selected tunnel belongs to the legacy Claude Care instance."""


PROJECT_TUN_ADDRESSES = ("172.19.0.1/30", "fdfe:dcba:9876::1/126")
CORE_TARGET = "1.12.12"
CORE_SERIES = "1.12"
STATE_VERIFIED = "verified"
STATE_COMPATIBLE = "compatible_candidate"
STATE_VERSION_UNVERIFIED = "VERSION_UNVERIFIED"
STATE_INTEGRITY_UNVERIFIED = "INTEGRITY_UNVERIFIED"
STATE_DEPENDENCY_BLOCKED = "DEPENDENCY_BLOCKED"


def file_sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def config_sha256(config):
    """Stable digest of the exact document that would be launched."""
    payload = json.dumps(config, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def arch_name():
    machine = platform.machine() or ""
    return {"arm64": "arm64", "aarch64": "arm64", "x86_64": "amd64", "AMD64": "amd64"}.get(
        machine, machine or "unknown")


def core_state(version):
    """Classify a reported core version against the audited target."""
    if not isinstance(version, str) or not version:
        return STATE_VERSION_UNVERIFIED
    if version == CORE_TARGET:
        return STATE_VERIFIED
    if version.startswith(CORE_SERIES + "."):
        return STATE_COMPATIBLE
    return STATE_VERSION_UNVERIFIED


def core_fingerprint(exe, *, package_sha256=None):
    """Describe the local core with its full file identity."""
    try:
        record = identity_mod.read(exe, version_reader=core_version,
                                   package_sha256=package_sha256, architecture=arch_name())
    except identity_mod.IdentityError as exc:
        raise PrototypeError(str(exc)) from None
    return {**record.to_dict(), "path": record.resolved_path,
            "state": core_state(record.version)}


def dependency_report(exe=None, *, install_authorized=False):
    """Report dependency readiness. Never installs or downloads anything."""
    if exe is None:
        try:
            exe = runtime.find_sing_box()
        except (ValueError, OSError):
            return {"state": STATE_DEPENDENCY_BLOCKED, "path": None, "version": None,
                    "arch": arch_name(), "sha256": None, "target": CORE_TARGET,
                    "install_authorized": False, "integrity": "UNKNOWN",
                    "reason": "本机未找到 sing-box；本轮不下载、不安装、不升级"}
    try:
        fingerprint = core_fingerprint(exe)
    except (PrototypeError, OSError, subprocess.SubprocessError):
        return {"state": STATE_INTEGRITY_UNVERIFIED, "path": str(Path(exe).resolve()),
                "version": None, "arch": arch_name(), "sha256": None, "target": CORE_TARGET,
                "install_authorized": bool(install_authorized), "integrity": "UNVERIFIED",
                "reason": "无法读取核心版本或摘要"}
    return {**fingerprint, "target": CORE_TARGET, "integrity": "LOCAL_SHA256_ONLY",
            "install_authorized": bool(install_authorized),
            "reason": "本地摘要已记录；发行包摘要需单独核对，二者不可混用"}


def discover_interface(*, vpn_lookup=None, tunnel_names=None, tunnel_read=None,
                       route_of=None, project_tuns=None):
    """Pin the pre-existing VPN without assuming an interface number.

    Returns ``(identity, other_tunnels)``. Any disagreement between the probed
    routes raises :class:`AmbiguousVpn`, because starting on a guessed tunnel
    would put the user's traffic on an unconfirmed path.
    """
    vpn_lookup = vpn_lookup or runtime.current_vpn
    tunnel_names = tunnel_names or (lambda: [name for _, name in socket.if_nameindex()])
    tunnel_read = tunnel_read or runtime._read_vpn
    route_of = route_of or runtime._mac_ipv4_route_interface
    identity = vpn_lookup()
    project = project_tun_interfaces() if project_tuns is None else project_tuns
    if identity.name in project:
        raise ProjectTunConflict(
            f"路由选中的 {identity.name} 携带旧版 Claude Care 的 TUN 地址，"
            "它是项目自身残留而不是用户 VPN")
    chosen = {}
    for target in ("1.1.1.1", "9.9.9.9"):
        try:
            chosen[target] = route_of(target)
        except RuntimeError:
            chosen[target] = None
    selected = {name for name in chosen.values() if name}
    if len(selected) > 1:
        raise AmbiguousVpn("多个隧道分别承载公网探测目标，无法确认唯一出口")
    if selected and selected != {identity.name}:
        raise AmbiguousVpn("路由选中的出口与已确认的 VPN 不一致")
    others = []
    for name in sorted(set(tunnel_names())):
        if name == identity.name or not re.fullmatch(r"utun[0-9]{1,5}", name):
            continue
        try:
            tunnel_read(name)
        except (RuntimeError, ValueError):
            continue
        others.append(name)
    return identity, others


def port_free(port):
    """True when this loopback port can be bound right now."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        try:
            probe.bind((cfg.LOOPBACK, port))
        except OSError:
            return False
    return True


def claim_port(port):
    """Return a usable port or raise; a taken port is never killed."""
    if not port_free(port):
        raise PortConflict(f"本地端口 {port} 已被占用，原型不会结束陌生进程")
    return port


def assign_port(*, attempts=16):
    """Choose within the default grant, regardless of the OS ephemeral range."""
    low, high = auth.Authorization.port_min, auth.Authorization.port_max
    for _ in range(attempts):
        port = low + secrets.randbelow(high - low + 1)
        if port_free(port):
            return port
    raise PortConflict("未能取得可用的本地回环端口")


def core_version(exe):
    result = subprocess.run([str(exe), "version"], capture_output=True, text=True, timeout=10)
    match = re.search(r"sing-box version ([0-9]+\.[0-9]+\.[0-9]+[-\w.]*)", result.stdout or "")
    if result.returncode or not match:
        raise PrototypeError("无法读取代理核心版本")
    return match.group(1)


def check_config(exe, config, folder):
    """Run ``sing-box check`` in a throwaway directory; never echo the document."""
    with tempfile.TemporaryDirectory(dir=str(folder)) as work:
        path = Path(work) / "proto.app-proxy.json"
        path.write_text(cfg.dumps(config), encoding="utf-8")
        path.chmod(0o600)
        try:
            result = subprocess.run([str(exe), "check", "-c", str(path)],
                                    capture_output=True, text=True, timeout=20)
        except (OSError, subprocess.SubprocessError) as exc:
            raise cfg.ConfigurationError("无法执行 sing-box check") from exc
        if result.returncode:
            raise cfg.ConfigurationError("sing-box check 未通过，配置未进入启动准备")
    return True


@dataclass
class Prototype:
    identity: object
    port: int
    username: str
    password: str
    config: dict
    exe: Path
    version: str = ""
    checked: bool = False
    others: tuple = ()
    config_sha256: str = ""
    core_sha256: str = ""
    core_state: str = STATE_VERSION_UNVERIFIED
    policy: str = "deny_all"
    fingerprint: dict = field(default_factory=dict)
    core_identity: object = None
    target_ports: tuple = (443,)

    @property
    def proxy_url(self):
        if self.username is None or self.password is None:
            # No-auth loopback_http_test mode carries no credentials to embed.
            return f"http://{cfg.LOOPBACK}:{self.port}"
        return (f"http://{quote(self.username, safe='')}:{quote(self.password, safe='')}"
                f"@{cfg.LOOPBACK}:{self.port}")

    def safe_url(self):
        if self.username is None or self.password is None:
            return f"http://{cfg.LOOPBACK}:{self.port}"
        return f"http://<已隐藏>@{cfg.LOOPBACK}:{self.port}"

    def secrets(self):
        return tuple(secret for secret in (self.username, self.password)
                     if isinstance(secret, str) and secret)

    def report(self):
        return {**cfg.summary(self.config), "core_version": self.version,
                "core_state": self.core_state, "config_checked": self.checked,
                "config_sha256": self.config_sha256, "core_sha256": self.core_sha256,
                "policy": self.policy, "other_tunnels": list(self.others),
                "proxy_url": self.safe_url()}


def prepare(*, identity=None, exe=None, port=None, username=None, password=None,
            check=True, folder=None, discover=None, vpn_lookup=None, policy=None,
            package_sha256=None, auth=True):
    """Build, validate and (optionally) syntax-check the prototype config.

    No process is started and no system setting is changed.
    """
    others = ()
    if identity is None:
        if discover is not None:
            identity, others = discover()
        else:
            identity, others = discover_interface(
                **({"vpn_lookup": vpn_lookup} if vpn_lookup is not None else {}))
    if exe is None:
        # Without check=True a missing core is reported, not fatal: the plan
        # must still be reviewable on a machine that never installed sing-box.
        if check:
            exe = runtime.find_sing_box()
    else:
        exe = Path(exe)
    port = assign_port() if port is None else claim_port(port)
    if auth:
        username = username or secrets.token_urlsafe(18)
        password = password or secrets.token_urlsafe(24)
    if policy is not None:
        effective_policy = policy
        config = policy_mod.build_document(identity, port, username=username,
                                           password=password, policy=policy, auth=auth)
    else:
        # No explicit policy means the safest one: default-deny, block final,
        # no sniff and no DNS hijack. Never fall back to an open egress.
        effective_policy = policy_mod.profile(policy_mod.DENY_ALL)
        config = policy_mod.build_document(identity, port, username=username,
                                           password=password, policy=effective_policy,
                                           auth=auth)
    version, fingerprint, record = "", {}, None
    if check:
        folder = folder or tempfile.gettempdir()
        check_config(exe, config, folder)
        try:
            fingerprint = core_fingerprint(exe, package_sha256=package_sha256)
            record = identity_mod.read(exe, version_reader=core_version,
                                       package_sha256=package_sha256, architecture=arch_name())
            version = record.version
        except (PrototypeError, OSError, subprocess.SubprocessError, identity_mod.IdentityError):
            version, fingerprint, record = "", {}, None
    return Prototype(identity=identity, port=port, username=username, password=password,
                     config=config, exe=exe, version=version, checked=check,
                     others=tuple(others),
                     config_sha256=config_sha256(config),
                     core_sha256=fingerprint.get("sha256", ""),
                     core_state=fingerprint.get("state", STATE_VERSION_UNVERIFIED),
                     policy=effective_policy.name,
                     fingerprint=fingerprint, core_identity=record,
                     target_ports=tuple(effective_policy.ports))


def project_tun_addresses(text):
    """Report whether an ifconfig block carries a legacy project TUN address."""
    hits = [address for address in PROJECT_TUN_ADDRESSES if address.split("/")[0] in text]
    return hits


def project_tun_interfaces(*, names=None, reader=None):
    """Find live interfaces that carry the legacy Claude Care TUN addresses.

    A leftover TUN with routes still installed is as dangerous as a running
    one: traffic would be nested inside a stale tunnel. This check is about the
    interface and its addresses, not about whether some process claims to own it.
    """
    names = names or (lambda: [name for _, name in socket.if_nameindex()])
    reader = reader or (lambda name: subprocess.run(
        ["/sbin/ifconfig", name], capture_output=True, text=True, timeout=5).stdout)
    found = []
    for name in sorted(set(names())):
        if not re.fullmatch(r"utun[0-9]{1,5}", name):
            continue
        try:
            text = reader(name)
        except (OSError, subprocess.SubprocessError):
            continue
        if project_tun_addresses(text):
            found.append(name)
    return found


def port_listener_pid(port):
    """PID that owns the loopback listening socket, or None if ambiguous.

    Same binary resolution as ``listener_owner``: `lsof` is not on a minimal
    PATH, and both must agree on which process a port belongs to.
    """
    lsof = shutil.which("lsof") or "/usr/sbin/lsof"
    if not Path(lsof).exists():
        return None
    out = subprocess.run([lsof, "-nP", f"-iTCP:{int(port)}", "-sTCP:LISTEN", "-F", "p"],
                         capture_output=True, text=True, timeout=10).stdout
    pids = {int(line[1:]) for line in out.splitlines() if re.fullmatch(r"p[0-9]+", line)}
    return pids.pop() if len(pids) == 1 else None


def process_image(pid):
    """Absolute path of the executable a live PID is running, via lsof txt."""
    out = subprocess.run(["lsof", "-nP", "-a", "-p", str(int(pid)), "-d", "txt", "-F", "n"],
                         capture_output=True, text=True, timeout=10).stdout
    for line in out.splitlines():
        if line.startswith("n"):
            return str(Path(line[1:]).resolve())
    return None


def reclaim_orphan(core_pid, port, *, expected_path, grace=5.0):
    """Kill an orphanded core, but only after proving it is the one we started.

    Identity is established by two independent facts: the PID owns *this*
    session's listening port, and its executable image is the verified core.
    A bare PID alone is never enough.
    """
    if type(core_pid) is not int or core_pid <= 0:
        raise PrototypeError("孤儿回收需要可核验的 PID")
    if port_listener_pid(port) != core_pid:
        return {"reclaimed": False, "reason": "port_not_owned_by_pid"}
    if process_image(core_pid) != str(Path(expected_path).resolve()):
        return {"reclaimed": False, "reason": "binary_mismatch"}
    try:
        os.kill(core_pid, signal.SIGTERM)
    except OSError:
        return {"reclaimed": port_free(port), "reason": "already_gone"}
    deadline = time.monotonic() + grace
    while time.monotonic() < deadline:
        if port_free(port):
            return {"reclaimed": True, "reason": "terminated"}
        time.sleep(0.1)
    try:
        os.kill(core_pid, signal.SIGKILL)
    except OSError:
        pass
    deadline = time.monotonic() + grace
    while time.monotonic() < deadline:
        if port_free(port):
            return {"reclaimed": True, "reason": "killed"}
        time.sleep(0.1)
    return {"reclaimed": False, "reason": "port_still_bound"}


def listener_owner(port):
    """Return the PID listening on a loopback port, or None when unreadable."""
    lsof = shutil.which("lsof") or "/usr/sbin/lsof"
    if not Path(lsof).exists():
        return None
    result = subprocess.run([lsof, "-nP", f"-iTCP:{int(port)}", "-sTCP:LISTEN", "-Fp"],
                            capture_output=True, text=True, timeout=10)
    if result.returncode:
        return None
    pids = {int(line[1:]) for line in result.stdout.split() if re.fullmatch(r"p[0-9]+", line)}
    return pids.pop() if len(pids) == 1 else None


class _WatchdogChild:
    """Adapt a watchdog handle to the small child interface Session relies on."""

    def __init__(self, handle, pid):
        self.handle = handle
        self.pid = pid
        self.args = list(handle.core_argv)

    def state(self):
        """running / unconfirmed / exited, based on facts rather than the wrapper.

        A dead watchdog does not imply a dead core: the orphan may still hold
        the session port. Attribution is by port ownership, so PID reuse cannot
        turn someone else's process into "our core".
        """
        if self.handle.alive():
            return "running"
        port = getattr(self.handle, "port", None)
        if port is not None:
            owner = port_listener_pid(port)
            if owner == self.pid or (owner is None and not port_free(port)):
                # Missing ownership tools cannot prove that a busy port was released.
                return "unconfirmed"
        return "exited"

    def poll(self):
        # None means "might still be running"; supervision then lets the
        # session's own stop path decide, instead of claiming the core exited.
        return None if self.state() in ("running", "unconfirmed") else 0

    def terminate(self):
        return self.handle.stop()

    def kill(self):
        return self.handle.stop()

    def wait(self, timeout=None):
        return 0


class Session:
    """One prototype proxy process, with cleanup limited to what it created."""

    def __init__(self, prototype, *, spawn=None, owner_lookup=None, workspace=None,
                 exit_grace=2.0, authorization=None, clock=None, wall_clock=None,
                 consumption=None, timer_factory=None, verify_identity=None,
                 watchdog_factory=None):
        self.prototype = prototype
        self.authorization = authorization
        self._clock = clock or time.monotonic
        self._wall_clock = wall_clock or time.time
        self._started_at = None
        self._started_wall = None
        self._last_monotonic = None
        self._spawn = spawn or (lambda argv, cwd: subprocess.Popen(
            argv, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL))
        self._owner = owner_lookup or listener_owner
        self._workspace = Path(workspace) if workspace else None
        self._owns_workspace = workspace is None
        self._timer_factory = timer_factory
        self._verify_identity = verify_identity or identity_mod.verify
        self._watchdog_factory = watchdog_factory
        self.watchdog = None
        self.consumption = consumption
        self.child = None
        self.config_path = None
        self.exit_grace = exit_grace
        self.log = []
        self.reclaimed = None
        self.stop_error = ""
        self.deadline_fired = False
        self.core_pid_hint = None
        self._timer = None
        self.supervision = []

    def _record(self, message, *secrets):
        self.log.append(cfg.redact(message, secrets or self.prototype.secrets()))

    def elapsed(self):
        """Monotonic seconds since start; system clock changes do not extend it."""
        return 0.0 if self._started_at is None else max(0.0, self._clock() - self._started_at)

    def clock_report(self):
        """Compare the monotonic and wall clocks to detect sleep or clock edits.

        Monotonic time drives the duration limit; a monotonic reading that moves
        backwards means the clock source itself is unreliable, so the session
        stops instead of trusting either reading.
        """
        if self._started_at is None:
            return {"elapsed": 0.0, "wall_elapsed": 0.0, "slept": False, "discontinuity": False}
        raw = self._clock()
        monotonic_elapsed = max(0.0, raw - self._started_at)
        wall_elapsed = self._wall_clock() - self._started_wall
        discontinuity = self._last_monotonic is not None and raw < self._last_monotonic
        self._last_monotonic = raw
        return {"elapsed": round(monotonic_elapsed, 3), "wall_elapsed": round(wall_elapsed, 3),
                "slept": wall_elapsed - monotonic_elapsed > 60,
                "discontinuity": discontinuity}

    def _prepare_workspace(self):
        if self._workspace is None:
            self._workspace = Path(tempfile.mkdtemp(prefix="claude-care-app-proxy-"))
            self._owns_workspace = True
        self._workspace.mkdir(mode=0o700, exist_ok=True)
        os.chmod(self._workspace, 0o700)
        path = self._workspace / "proto.app-proxy.json"
        path.write_text(cfg.dumps(self.prototype.config), encoding="utf-8")
        path.chmod(0o600)
        return path

    def _arm_deadline(self):
        limit = min(int(self.authorization.max_duration_seconds or 0), auth.MAX_CORE_SECONDS)
        if limit <= 0:
            raise auth.AuthorizationError("duration_exceeded", "授权未给出有效时长")
        timer = (self._timer_factory or threading.Timer)(limit, self._deadline_fired)
        timer.daemon = True
        self._timer = timer
        timer.start()

    def _deadline_fired(self):
        """Independent timeout guard: runs even if nobody is supervising."""
        self.deadline_fired = True
        self._record("授权时长到期，独立超时保护已触发")
        self.stop()

    def start(self, *, authorization=None, watchdog=None):
        grant = authorization if authorization is not None else self.authorization
        if not isinstance(grant, auth.Authorization):
            raise auth.AuthorizationError("missing_authorization")
        if self.child is not None:
            raise PrototypeError("本次会话已持有代理核心")
        if not self.prototype.checked:
            raise PrototypeError("配置未通过 sing-box check，禁止启动")
        if self.prototype.exe is None:
            raise PrototypeError("未找到可执行的代理核心，无法启动")
        if not isinstance(self.prototype.core_identity, identity_mod.CoreIdentity):
            raise PrototypeError("核心文件身份未记录，禁止启动")
        if config_sha256(self.prototype.config) != self.prototype.config_sha256:
            raise auth.AuthorizationError("config_changed", "启动配置与检查时的配置不一致")
        auth.require(grant, port=self.prototype.port, host=cfg.LOOPBACK,
                     config_sha256=self.prototype.config_sha256,
                     core_sha256=self.prototype.core_sha256,
                     vpn_identity=self.prototype.identity.name, real_network=True,
                     target_ports=self.prototype.target_ports)
        if int(grant.max_duration_seconds or 0) <= 0:
            # Refuse before burning the grant or spawning: a zero or negative
            # window would otherwise leak a running core that _arm_deadline
            # can only reject after the fact.
            raise auth.AuthorizationError("duration_exceeded", "授权未给出有效时长")
        if not isinstance(self.consumption, consumption_mod.ConsumptionStore):
            raise auth.AuthorizationError("missing_authorization", "缺少持久化消费记录")
        # Persist the claim before spawning: a failed start still burns the grant.
        self.consumption.consume(grant.authorization_id, session_id=grant.session_id)
        self.authorization = grant
        self._started_at = self._clock()
        self._last_monotonic = self._started_at
        self._started_wall = self._wall_clock()
        self.config_path = self._prepare_workspace()
        try:
            self._verify_identity(self.prototype.core_identity, version_reader=core_version)
        except identity_mod.IdentityError as exc:
            self._discard_workspace()
            raise auth.AuthorizationError("core_changed", str(exc)) from None
        factory = watchdog if watchdog is not None else self._watchdog_factory
        handle = None
        try:
            if factory is not None:
                # The watchdog owns the core; this process only supervises it.
                handle = factory(core_argv=[str(self.prototype.core_identity.resolved_path),
                                            "run", "-c", str(self.config_path)],
                                 core_path=str(self.prototype.core_identity.resolved_path),
                                 port=self.prototype.port,
                                 deadline_utc=grant.expires_at_utc,
                                 max_seconds=grant.max_duration_seconds,
                                 vpn_identity={"name": self.prototype.identity.name,
                                               "address": self.prototype.identity.address,
                                               "generation": self.prototype.identity.generation},
                                 check_port=True)
                handle.spawn()
                handle.wait_ready()
                pid = handle.start_core()
                self.watchdog = handle
                self.core_pid_hint = pid
                child = _WatchdogChild(handle, pid)
            else:
                child = self._spawn([str(self.prototype.core_identity.resolved_path), "run",
                                     "-c", str(self.config_path)], str(self._workspace))
        except (OSError, subprocess.SubprocessError) as exc:
            self._discard_workspace()
            raise CoreStartFailed("代理核心无法启动") from exc
        except watchdog_mod.WatchdogError as exc:
            # A watchdog that spawned must not leak its process, pipes or the
            # credential-bearing temp config, no matter which step failed.
            self._reclaim_start_failure(handle)
            raise CoreStartFailed("看门狗启动失败") from exc
        self.child = child
        code = child.poll()
        if code is not None:
            self.child = None
            self._discard_workspace()
            raise CoreStartFailed(f"代理核心启动即退出（退出码 {code}）")
        owner = self._owner(self.prototype.port)
        if owner != getattr(child, "pid", None):
            self.stop()
            raise ListenerUnverified("无法确认本地监听端口由本次进程持有")
        self._arm_deadline()
        self.authorization = grant.consumed_copy()
        self._record(f"代理核心已启动，PID {child.pid}，回环端口 {self.prototype.port}")
        return self

    def status(self):
        grant = self.authorization
        info = {"authorization": None, "remaining_seconds": None,
                "elapsed_seconds": round(self.elapsed(), 3), "deadline_fired": self.deadline_fired}
        if isinstance(grant, auth.Authorization):
            info["authorization"] = {"id": grant.authorization_id, "consumed": grant.consumed,
                                     "scope": grant.scope}
            info["remaining_seconds"] = auth.remaining_seconds(grant, self.elapsed())
        if self.child is None:
            return {"core": "absent", "listener": "absent", "pid": None,
                    "reclaimed": self.reclaimed, "stop_error": self.stop_error,
                    "clock": self.clock_report(), **info}
        state = (self.child.state() if hasattr(self.child, "state")
                 else ("running" if self.child.poll() is None else "exited"))
        return {"core": state,
                "listener": {"running": "owned", "unconfirmed": "unconfirmed"}.get(state, "absent"),
                "pid": getattr(self.child, "pid", None),
                "reclaimed": self.reclaimed, "stop_error": self.stop_error,
                "clock": self.clock_report(), **info}

    def enforce(self, current_identity, *, now=None):
        """Stop the session when the grant or the pinned VPN is no longer valid."""
        if self.child is None:
            return {"valid": False, "reason": "no_session"}
        if current_identity is None:
            self.stop()
            return {"valid": False, "reason": "vpn_identity_unknown"}
        clock = self.clock_report()
        if clock["discontinuity"]:
            self.stop()
            return {"valid": False, "reason": "clock_discontinuity", "clock": clock}
        try:
            auth.require(self.authorization, vpn_identity=current_identity.name,
                         elapsed_seconds=clock["elapsed"], now=now, allow_consumed=True)
        except auth.AuthorizationError as exc:
            self.stop()
            return {"valid": False, "reason": exc.code, "clock": clock}
        return {"valid": True, "elapsed": clock["elapsed"], "clock": clock}

    def supervise(self, probe_identity, *, interval=1.0, iterations=None, sleep=None, now=None):
        """Run the real supervision chain until the session ends or fails."""
        sleep = sleep or time.sleep
        runs = 0
        while self.child is not None:
            runs += 1
            if self.child.poll() is not None:
                self._record("监督发现代理核心已退出")
                self.stop()
                result = {"valid": False, "reason": "proxy_core_exited", "iterations": runs}
                self.supervision.append(result)
                return result
            current, error = probe_identity()
            result = self.enforce(current, now=now)
            result["iterations"] = runs
            self.supervision.append(result)
            if not result["valid"]:
                if error:
                    self._record(f"VPN 读取失败：{error}")
                return result
            owner = self._owner(self.prototype.port)
            if owner is not None and getattr(self.child, "pid", None) not in (None, owner):
                # A core that is alive but no longer owns the loopback listener
                # is not protecting anything: another process has the port.
                self._record("监听端口已不属于本次核心，停止会话")
                self.stop()
                result = {"valid": False, "reason": "port_unavailable", "iterations": runs,
                          "listener_owner": owner}
                self.supervision.append(result)
                return result
            if iterations is not None and runs >= iterations:
                return {"valid": True, "reason": "iterations_reached", "iterations": runs}
            sleep(interval)
        return {"valid": False, "reason": "no_session", "iterations": runs}

    def stop(self):
        """Terminate only this session's child and report the real outcome."""
        if self._timer is not None:
            try:
                self._timer.cancel()
            except Exception:
                pass
            self._timer = None
        child, self.child = self.child, None
        stopped, error = False, ""
        if self.watchdog is not None:
            result = self.watchdog.stop()
            self.watchdog = None
            if not result.get("reclaimed") and self.core_pid_hint:
                # 看门狗自己没了：核心可能成了孤儿。先证明身份再回收。
                orphan = reclaim_orphan(self.core_pid_hint, self.prototype.port,
                                        expected_path=self.prototype.core_identity.resolved_path)
                if orphan.get("reclaimed"):
                    result = {**result, "reclaimed": True,
                              "port_released": True, "error": "",
                              "reclaimed_via": "orphan_" + orphan.get("reason", "")}
                else:
                    result = {**result, "orphan": orphan}
            error = result.get("error") or ""
            stopped = bool(result.get("reclaimed"))
            ws_error = self._discard_workspace()
            if ws_error:
                error = f"{error}；{ws_error}" if error else ws_error
            self.reclaimed = bool(result.get("reclaimed"))
            self.stop_error = error
            return {"stopped": stopped, "reclaimed": self.reclaimed, "error": error,
                    "alive": not result.get("reclaimed", False),
                    "port_released": bool(result.get("port_released", True))}
        if child is not None:
            try:
                if child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=self.exit_grace)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait(timeout=self.exit_grace)
                stopped = True
            except (OSError, subprocess.SubprocessError) as exc:
                error = str(exc)[:160]
            self._record(f"已结束本次代理核心 PID {getattr(child, 'pid', None)}")
        ws_error = self._discard_workspace()
        if ws_error:
            error = f"{error}；{ws_error}" if error else ws_error
        alive = child is not None and child.poll() is None
        self.reclaimed = bool(stopped and not alive and not error)
        self.stop_error = error
        if not self.reclaimed:
            self._record("停止未确认回收，未将本次资源标记为已清理")
        return {"stopped": stopped, "reclaimed": self.reclaimed, "error": error,
                "alive": alive, "port_released": bool(port_free(self.prototype.port))}

    def _reclaim_start_failure(self, handle):
        """Tear down a watchdog that failed partway through start.

        ``handle`` may be None (failure before the factory returned) or a
        handle whose ``spawn()``/``wait_ready()``/``start_core()`` raised. Either
        way the watchdog process, its pipes and the credential-bearing temp
        config must not survive a failed start.
        """
        if handle is not None:
            for closer in (getattr(handle, "stop", None), getattr(handle, "close", None)):
                if closer is None:
                    continue
                try:
                    closer()
                except (OSError, subprocess.SubprocessError, watchdog_mod.WatchdogError):
                    pass
        self._discard_workspace()

    def _discard_workspace(self):
        path, self.config_path = self.config_path, None
        error = ""
        if path is not None:
            try:
                Path(path).unlink()
            except FileNotFoundError:
                pass
            except OSError as exc:
                error = str(exc)[:120]
        if self._owns_workspace and self._workspace is not None:
            try:
                shutil.rmtree(self._workspace)
            except FileNotFoundError:
                self._workspace = None
            except OSError as exc:
                error = error or str(exc)[:120]
            else:
                self._workspace = None
        return error


def claude_running():
    """Read-only check: is a Claude.app instance already running?"""
    pgrep = "/usr/bin/pgrep"
    if not Path(pgrep).exists():
        return None
    result = subprocess.run([pgrep, "-f", "Claude.app/Contents/MacOS/Claude"],
                            capture_output=True, text=True, timeout=10)
    if result.returncode not in (0, 1):
        return None
    return result.returncode == 0


class ClaudeLauncher:
    """Launch a single child Claude process with process-scoped proxy settings."""

    def __init__(self, *, app=None, running=None, spawn=None, environ=None):
        self.app = Path(app or "/Applications/Claude.app")
        self._running = running or claude_running
        self._spawn = spawn or (lambda argv, env: subprocess.Popen(
            argv, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, start_new_session=True))
        self._environ = environ

    @property
    def executable(self):
        return self.app / "Contents" / "MacOS" / "Claude"

    def environment(self, proxy_url):
        base = dict(os.environ if self._environ is None else self._environ)
        # Only the child receives these values; the caller's environment is
        # untouched and no shell profile is written.
        return {**base, "HTTP_PROXY": proxy_url, "HTTPS_PROXY": proxy_url,
                "ALL_PROXY": proxy_url, "NO_PROXY": "127.0.0.1,localhost",
                "no_proxy": "127.0.0.1,localhost"}

    @staticmethod
    def _strip_credentials(proxy_url):
        """Return ``scheme://host:port`` with any ``user:pass@`` removed.

        Diagnostic summaries must not include embedded credentials, and
        putting them on the command line would leak them into the process list.
        The scheme and authority are preserved; everything userinfo-shaped is
        dropped so nothing secret ever reaches ``argv``.
        """
        if not isinstance(proxy_url, str) or not proxy_url:
            return proxy_url
        try:
            parts = urlsplit(proxy_url)
        except ValueError:
            return proxy_url
        if parts.scheme and parts.netloc:
            hostport = parts.netloc.rsplit("@", 1)[-1]
            return f"{parts.scheme}://{hostport}"
        return proxy_url

    @staticmethod
    def arguments(executable, proxy_url):
        # Signed Desktop rejects proxy switches. Keep argv free of both
        # switches and credentials, including in the experimental launcher.
        return [str(executable)]

    def launch(self, proxy_url, *, authorization=None):
        if not isinstance(authorization, auth.Authorization):
            raise auth.AuthorizationError("missing_authorization")
        auth.require(authorization, claude=True)
        running = self._running()
        if running is None:
            raise PrototypeError("无法确认 Claude 是否已在运行，拒绝重复启动")
        if running:
            raise PrototypeError("检测到 Claude 已在运行；原型不会接管或结束现有实例")
        if not Path(self.executable).exists():
            raise PrototypeError("未找到 Claude 可执行文件")
        # Environment delivery alone cannot prove application adoption.
        argv = self.arguments(self.executable, proxy_url)
        env = self.environment(proxy_url)
        return self._spawn(argv, env)
