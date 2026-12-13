"""Status model for the application-scoped proxy prototype.

This module deliberately cannot report a PASS. A local listener, a live core
and a confirmed VPN prove that the pieces exist, not that Claude's traffic
went through them; the application dimension therefore stays ``unverified``
until a separate, authorized evidence step exists.
"""
import runtime

DIMENSIONS = ("proxy_core", "listener", "vpn", "application", "coverage", "recovery")


def vpn_state(expected, current):
    """Compare the pinned interface with the one visible now."""
    if expected is None:
        return "absent"
    if current is None:
        return "unknown"
    pinned = (getattr(expected, "name", None), getattr(expected, "address", None),
              getattr(expected, "generation", None))
    seen = (getattr(current, "name", None), getattr(current, "address", None),
            getattr(current, "generation", None))
    return "confirmed" if pinned == seen else "changed"


def observe_current():
    """Read the live VPN identity; never assumes success."""
    try:
        return runtime.current_vpn(), None
    except (RuntimeError, ValueError) as exc:
        return None, str(exc)


def status(session=None, *, identity=None, current=None, current_error=None):
    """Build the six-dimension prototype status.

    ``session`` is the mapping returned by ``app_proxy_runtime.Session.status``.
    """
    session = session if isinstance(session, dict) else {}
    core = session.get("core") if session.get("core") in ("running", "exited", "absent") else "unknown"
    listener = session.get("listener") if session.get("listener") in ("owned", "unconfirmed", "absent") else "unknown"
    vpn = vpn_state(identity, current)
    blocking = []
    if core == "absent":
        blocking.append("proxy_core_absent")
    elif core == "exited":
        blocking.append("proxy_core_exited")
    elif core == "unknown":
        blocking.append("proxy_core_unknown")
    if listener != "owned":
        blocking.append("listener_not_owned")
    if vpn == "changed":
        blocking.append("vpn_identity_changed")
    elif vpn != "confirmed":
        blocking.append("vpn_unconfirmed")
    if current_error:
        blocking.append("vpn_query_failed")
    return {
        "proxy_core": core,
        "listener": listener,
        "vpn": vpn,
        "application": {"status": "unverified", "coverage": "unknown"},
        "failure_policy": {"status": "unverified", "core_crash": "unverified",
                           "vpn_disconnect": "unverified"},
        "recovery": {"status": session.get("recovery", "unobserved")},
        "overall": {"level": "unverified", "blocking": blocking},
        "session_valid": not blocking,
    }


def describe(value):
    """One-line, non-committal summary for the CLI and the approval report."""
    words = {"running": "运行中", "exited": "已退出", "absent": "无", "unknown": "未知",
             "owned": "本进程持有", "unconfirmed": "未确认", "confirmed": "与固定接口一致",
             "changed": "接口已变化"}
    parts = [f"代理核心 {words.get(value['proxy_core'], value['proxy_core'])}",
             f"监听 {words.get(value['listener'], value['listener'])}",
             f"原 VPN {words.get(value['vpn'], value['vpn'])}",
             "应用覆盖 未验证",
             f"会话有效 {'是' if value['session_valid'] else '否'}"]
    return " · ".join(parts)
