"""Engine layer: turn an adapter verdict into a reviewed plan, then (optionally) start.

Two stages, deliberately separated:

``plan``  builds and validates the sing-box document from an adapter, chooses a
          loopback port, and reports every warning. No process starts.
``start`` wraps the already-reviewed ``app_proxy_runtime.Session`` and only
          accepts a plan whose adapter passed ``validate()``.

Tunnel plans can start today. Proxy-based plans are **gated**: they plan,
validate and report, but ``start`` refuses until a real end-to-end run has
been recorded. Refusing is the honest state; silently starting an unverified
egress path is not.
"""
import secrets
from dataclasses import dataclass, field

import app_proxy_config as cfg
import network_adapters as adapters


class EngineError(RuntimeError):
    """The engine refuses to continue; the message is user-facing."""


@dataclass
class Plan:
    adapter: object
    kind: str
    port: int
    config: dict = field(default=None, repr=False)
    identity: tuple = field(default=(), repr=False)
    auth: bool = True
    config_sha256: str = ""
    username: str = field(default="", repr=False)
    password: str = field(default="", repr=False)
    warnings: tuple = ()
    status: str = "SIMULATED"
    startable: bool = False

    def public(self, secrets_=()):
        return {"kind": self.kind, "port": self.port, "status": self.status,
                "startable": self.startable, "config_sha256": self.config_sha256,
                "warnings": [str(item) for item in self.warnings],
                "summary": cfg.summary(self.config) if self.config else None,
                "credentials": "generated" if self.username else "none"}


def _port_or_default(platform, port):
    if port is not None:
        if type(port) is not int or not 1024 <= port <= 65535:
            raise EngineError("本地代理端口必须是 1024-65535 的整数")
        return port
    import app_proxy_runtime as proto
    return proto.assign_port()


def plan(adapter, *, platform=None, port=None, auth=True, credentials=None):
    """Build a reviewed plan. Never starts a process, never probes the network
    beyond what ``adapter.validate()`` already does."""
    validation = adapter.validate()
    if not validation.ok:
        raise EngineError("适配尝试未通过验证：" + "；".join(validation.reasons))
    if adapter.kind == "unsupported":
        raise EngineError("当前网络环境明确不支持，未生成配置")
    if type(auth) is not bool or (not auth and credentials):
        raise EngineError("代理认证范围不匹配")
    username, password = (credentials or (None, None))
    if auth:
        username = username or secrets.token_urlsafe(18)
        password = password or secrets.token_urlsafe(24)
    chosen_port = _port_or_default(platform, port)
    built = adapter.build_config(port=chosen_port, username=username, password=password,
                                 auth=auth)
    if not built.ok:
        raise EngineError("适配器未生成配置")
    import app_proxy_runtime as proto
    digest = proto.config_sha256(built.document)
    startable = (adapter.kind == "tunnel" and auth and _is_tunnel_plan(adapter, built)
                 and adapter.platform.name != "windows")
    identity = tuple(sorted(adapter._identity.items())) if startable else ()
    return Plan(adapter=adapter, kind=adapter.kind, port=chosen_port, identity=identity, auth=auth,
                config=built.document, config_sha256=digest,
                username=username, password=password,
                warnings=tuple(validation.warnings) + tuple(built.warnings),
                status="SIMULATED", startable=startable)


def _is_tunnel_plan(adapter, built):
    """A plan is startable only when its egress is an interface-bound tunnel."""
    outbound = (built.document.get("outbounds") or [{}])[0]
    return bool(outbound.get("bind_interface")) and outbound.get("tag") == cfg.EGRESS


def start(plan_, *, authorization=None, platform=None, session_factory=None):
    """Start the reviewed plan. Proxy egress stays gated until verified."""
    if (not plan_.startable or plan_.kind != "tunnel" or not plan_.auth
            or not isinstance(plan_.adapter, adapters.TunnelAdapter)
            or plan_.adapter.platform.name == "windows"):
        raise EngineError(
            "该接入方式（%s）尚未通过实机验收，本轮只允许规划与验证，不允许启动" % plan_.kind)
    import app_proxy_runtime as proto
    import app_proxy_policy as policy
    import app_proxy_consumption as consumption
    import app_proxy_watchdog as watchdog

    def recheck():
        if (not plan_.adapter.validate().ok
                or tuple(sorted(plan_.adapter._identity.items())) != plan_.identity):
            raise EngineError("隧道身份或路由已变化，请重新识别")
        if proto.config_sha256(plan_.config) != plan_.config_sha256:
            raise EngineError("计划配置已变化，请重新预览")

    recheck()
    prototype = proto.prepare(identity=_identity_of(plan_.adapter), exe=_core_path(platform),
                              port=plan_.port, username=plan_.username, password=plan_.password,
                              policy=policy.profile(policy.CLAUDE_CORE), auth=plan_.auth, check=True)
    if (not prototype.checked or prototype.config != plan_.config
            or prototype.config_sha256 != plan_.config_sha256):
        raise EngineError("启动配置与已核对的方案不一致")
    recheck()
    session = (session_factory(prototype) if session_factory else
               proto.Session(prototype, consumption=consumption.ConsumptionStore(),
                             watchdog_factory=watchdog.WatchdogHandle))
    session.start(authorization=authorization)
    return session


def _identity_of(adapter):
    raw = getattr(adapter, "_identity", None)
    if not raw:
        raise EngineError("隧道身份未确认，无法启动")
    return type("Identity", (), {"name": raw["name"], "index": raw["index"],
                                 "address": raw["address"],
                                 "generation": raw["generation"]})()


def _core_path(platform):
    import runtime
    try:
        return runtime.find_sing_box()
    except ValueError as exc:
        raise EngineError(str(exc)) from None


def describe(detections, *, platform=None):
    """UI-facing snapshot: what was found, what is recommended, why not."""
    recommendation = adapters.recommend(detections)
    rows = adapters.matrix_rows(detections)
    return {"platform": (platform.report() if platform is not None else {}),
            "candidates": rows,
            "recommended": {"kind": recommendation["kind"], "label": recommendation["label"],
                            "summary": recommendation["summary"],
                            "status": recommendation["status"]},
            "startable": recommendation["kind"] == "tunnel",
            "note": "新引擎非默认；旧 TUN 模式仍是兼容路径，启动失败不会自动切换"}


def plan_for(kind, *, platform=None, targets=None, upstream=None, manual=None, port=None,
             auth=True):
    """Convenience: detect, pick the requested kind (or the recommendation), plan."""
    found = adapters.detect_environment(platform, targets=targets or adapters.PROBE_TARGETS,
                                        upstream=upstream, manual=manual)
    if kind in (None, "auto"):
        chosen = adapters.recommend(found)
        adapter = chosen["adapter"]
    else:
        adapter = next((item["adapter"] for item in found if item["adapter"].kind == kind), None)
        if adapter is None:
            raise EngineError(f"当前环境没有 {kind} 适配器")
    return plan(adapter, platform=platform, port=port, auth=auth)
