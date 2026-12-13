"""Immutable session authorization for the T03-A prototype.

An authorization is a data record written by the user, not a permission the
program can mint. It binds one session to a scope, a port range, a target list,
the exact config and core hashes, and the pinned VPN identity. Every field is
checked again at start time and while the session runs.

This is in-process scope control only. It is not an operating-system sandbox
and must never be described as one.
"""
import datetime
import json
import os
import stat
from dataclasses import dataclass, replace
from pathlib import Path

import app_proxy_policy as policy_mod

SCOPES = ("offline_only", "real_network")
MAX_CORE_SECONDS = 900
REASONS = {
    "missing_authorization": "缺少会话授权",
    "authorization_consumed": "该启动授权已被使用，不能重复使用",
    "invalid_scope": "授权范围无效",
    "real_network_not_allowed": "授权未允许真实网络",
    "offline_scope_real_network": "使用离线授权执行真实网络操作",
    "claude_launch_not_allowed": "授权未允许启动 Claude",
    "host_not_loopback": "监听地址不是回环地址",
    "port_outside_range": "端口超出授权范围",
    "config_changed": "配置哈希与授权不一致",
    "core_changed": "核心哈希与授权不一致",
    "vpn_identity_changed": "VPN 接口身份与授权不一致",
    "expired": "授权已过期",
    "duration_exceeded": "超出授权的最长运行时长",
    "target_not_allowed": "目标不在授权白名单内",
    "unverified_core_or_config": "核心或配置未通过校验，不能用于真实网络",
    "target_port_not_allowed": "目标端口不在授权范围内",
    "policy_denies_network": "当前策略不允许任何真实网络目标",
    "invalid_authorization_field": "授权字段不合法",
}


class AuthorizationError(PermissionError):
    def __init__(self, code, detail=""):
        self.code = code
        self.detail = detail
        message = REASONS.get(code, "授权校验失败")
        super().__init__(f"{message}（{code}）" + (f"：{detail}" if detail else ""))


@dataclass(frozen=True)
class Authorization:
    authorization_id: str
    session_id: str
    scope: str = "offline_only"
    issued_at_utc: str = None
    expires_at_utc: str = None
    max_duration_seconds: int = 0
    allow_real_network: bool = False
    allow_claude_launch: bool = False
    allow_fault_injection: bool = False  # 无消费方；require() 明确拒绝其为真
    listen_host: str = "127.0.0.1"
    port_min: int = 49152
    port_max: int = 65535
    allowed_targets: tuple = ()
    allowed_ports: tuple = (443,)
    policy_profile: str = "deny_all"
    config_sha256: str = None
    core_sha256: str = None
    vpn_identity: str = None
    consumed: bool = False

    def __post_init__(self):
        """Freeze every container so the caller's input cannot change later."""
        object.__setattr__(self, "allowed_targets", _freeze_targets(self.allowed_targets))
        object.__setattr__(self, "allowed_ports", _freeze_ports(self.allowed_ports))
        if self.policy_profile not in policy_mod.PROFILES:
            raise AuthorizationError("invalid_authorization_field", "未知策略档案")
        if self.policy_profile == "deny_all" and self.allowed_targets:
            raise AuthorizationError("invalid_authorization_field", "deny_all 不得携带目标")
        if self.policy_profile != "deny_all" and not self.allowed_targets:
            raise AuthorizationError("invalid_authorization_field", "非空策略缺少目标")
        if self.allow_real_network and not self.expires_at_utc:
            raise AuthorizationError("invalid_authorization_field", "真实网络授权必须有到期时间")

    def consumed_copy(self):
        """Mark this grant as used by returning a new immutable record."""
        return replace(self, consumed=True)

    def to_dict(self):
        return {key: (list(value) if isinstance(value, tuple) else value)
                for key, value in self.__dict__.items()}


def _freeze_targets(values):
    if isinstance(values, (str, bytes)) or values is None:
        raise AuthorizationError("invalid_authorization_field", "目标必须是目标序列")
    if isinstance(values, (set, frozenset)):
        raise AuthorizationError("invalid_authorization_field", "目标集合必须有序")
    items = tuple(values)
    normalized = []
    for item in items:
        if isinstance(item, (list, dict, set, tuple)):
            raise AuthorizationError("invalid_authorization_field", "目标不能是嵌套容器")
        try:
            normalized.append(policy_mod.normalize_domain(item))
        except policy_mod.PolicyError as exc:
            raise AuthorizationError("invalid_authorization_field", str(exc)) from None
    if len(set(normalized)) != len(normalized):
        raise AuthorizationError("invalid_authorization_field", "目标存在重复或规范化冲突")
    return tuple(normalized)


def _freeze_ports(values):
    if isinstance(values, (str, bytes)) or values is None:
        raise AuthorizationError("invalid_authorization_field", "端口必须是端口序列")
    if isinstance(values, (set, frozenset)):
        raise AuthorizationError("invalid_authorization_field", "端口集合必须有序")
    items = tuple(values)
    if not items:
        raise AuthorizationError("invalid_authorization_field", "端口授权不能为空")
    for item in items:
        if type(item) is not int or not 1 <= item <= 65535:
            raise AuthorizationError("invalid_authorization_field", "端口取值无效")
    if len(set(items)) != len(items):
        raise AuthorizationError("invalid_authorization_field", "端口存在重复")
    return tuple(items)


def parse_time(value):
    if value is None:
        return None
    if not isinstance(value, str) or not value:
        raise AuthorizationError("invalid_scope", "时间字段不是 ISO 8601 字符串")
    try:
        parsed = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise AuthorizationError("invalid_scope", "时间字段无法解析") from None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=datetime.timezone.utc)


def require(authorization, *, port=None, host=None, config_sha256=None, core_sha256=None,
            vpn_identity=None, real_network=False, claude=False, targets=(), now=None,
            elapsed_seconds=None, allow_consumed=False, target_ports=()):
    """Validate the grant against the concrete operation. Raises on mismatch."""
    if not isinstance(authorization, Authorization):
        raise AuthorizationError("missing_authorization")
    if authorization.consumed and not allow_consumed:
        # 已消费只阻止再次启动；对进行中的会话做持续校验时由调用方显式豁免。
        raise AuthorizationError("authorization_consumed")
    if authorization.scope not in SCOPES:
        raise AuthorizationError("invalid_scope")
    if authorization.allow_fault_injection:
        # No code path implements fault injection yet; an authorization that
        # requests it must fail closed instead of silently granting a feature
        # that does not exist.
        raise AuthorizationError("invalid_authorization_field", "故障注入未被实现，授权不得开启")
    if real_network:
        if authorization.scope == "offline_only":
            raise AuthorizationError("offline_scope_real_network")
        if not authorization.allow_real_network:
            raise AuthorizationError("real_network_not_allowed")
        if not (isinstance(authorization.config_sha256, str) and len(authorization.config_sha256) == 64
                and isinstance(authorization.core_sha256, str) and len(authorization.core_sha256) == 64):
            raise AuthorizationError("unverified_core_or_config")
    if real_network and authorization.policy_profile == "deny_all":
        raise AuthorizationError("policy_denies_network")
    if claude and not authorization.allow_claude_launch:
        raise AuthorizationError("claude_launch_not_allowed")
    for port_number in target_ports:
        if port_number not in authorization.allowed_ports:
            raise AuthorizationError("target_port_not_allowed", str(port_number))
    if host is not None and host != authorization.listen_host:
        raise AuthorizationError("host_not_loopback")
    if authorization.listen_host != "127.0.0.1":
        raise AuthorizationError("host_not_loopback")
    if port is not None:
        if type(port) is not int or not authorization.port_min <= port <= authorization.port_max:
            raise AuthorizationError("port_outside_range", str(port))
    if config_sha256 is not None and config_sha256 != authorization.config_sha256:
        raise AuthorizationError("config_changed")
    if core_sha256 is not None and core_sha256 != authorization.core_sha256:
        raise AuthorizationError("core_changed")
    if vpn_identity is not None and vpn_identity != authorization.vpn_identity:
        raise AuthorizationError("vpn_identity_changed")
    for target in targets:
        if target not in authorization.allowed_targets:
            raise AuthorizationError("target_not_allowed", str(target))
    expires = parse_time(authorization.expires_at_utc)
    if expires is not None:
        moment = now or datetime.datetime.now(datetime.timezone.utc)
        if moment >= expires:
            raise AuthorizationError("expired")
    if elapsed_seconds is not None:
        limit = authorization.max_duration_seconds
        if limit <= 0 or elapsed_seconds > min(limit, MAX_CORE_SECONDS):
            raise AuthorizationError("duration_exceeded")
    return True


def remaining_seconds(authorization, elapsed_seconds):
    """Seconds left in the granted window, floored at zero."""
    limit = min(int(authorization.max_duration_seconds or 0), MAX_CORE_SECONDS)
    return max(0, limit - int(elapsed_seconds))


def load(path):
    """Read a user-authored grant file. This never creates or extends a grant."""
    path = Path(path)
    try:
        info = path.lstat()
    except OSError as exc:
        raise AuthorizationError("missing_authorization", str(exc)) from None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise AuthorizationError("missing_authorization", "授权文件必须是普通文件")
    if info.st_size > 8192:
        raise AuthorizationError("missing_authorization", "授权文件过大")
    if os.name != "posix":
        raise AuthorizationError("missing_authorization", "实验代理授权文件需要 POSIX 属主及权限校验")
    if stat.S_IMODE(info.st_mode) & 0o077:
        raise AuthorizationError("missing_authorization", "授权文件权限必须为 0600")
    if info.st_uid != os.getuid():
        raise AuthorizationError("missing_authorization", "授权文件不属于当前用户")
    try:
        data = json.loads(path.read_bytes())
    except (OSError, ValueError):
        raise AuthorizationError("missing_authorization", "授权文件不是有效 JSON") from None
    if not isinstance(data, dict):
        raise AuthorizationError("missing_authorization", "授权文件必须是 JSON 对象")
    allowed = set(Authorization.__dataclass_fields__)
    if set(data) - allowed:
        raise AuthorizationError("missing_authorization", "授权文件含未知字段")
    for key in ("allowed_targets",):
        if key in data:
            if not isinstance(data[key], list):
                raise AuthorizationError("missing_authorization", "白名单必须是数组")
            data[key] = tuple(data[key])
    if not isinstance(data.get("authorization_id"), str) or not isinstance(data.get("session_id"), str):
        raise AuthorizationError("missing_authorization", "缺少授权或会话标识")
    return Authorization(**data)
