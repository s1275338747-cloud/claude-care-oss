#!/usr/bin/env python3
"""Offline entry point for the V2.0 application-scoped proxy prototype.

``plan`` builds and validates the document without starting anything. ``start``
and ``claude`` refuse until the first approval node, so this script cannot
change the user's network by accident.
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))

import app_proxy_config as cfg
import app_proxy_monitor as monitor
import app_proxy_runtime as proto

REFUSAL = "FAIL — 第一审批节点前禁止启动真实代理核心或 Claude。请先提交原型报告并取得授权。"


def plan(as_json=False):
    exe = None
    try:
        import runtime
        exe = runtime.find_sing_box()
    except (ValueError, OSError):
        exe = None
    try:
        prototype = proto.prepare(exe=exe, check=exe is not None)
    except cfg.ConfigurationError as exc:
        print("FAIL — 配置未通过自检：" + str(exc))
        return 1
    except proto.PrototypeError as exc:
        print("FAIL — " + str(exc))
        return 1
    body = prototype.report()
    if as_json:
        print(json.dumps({"state": "prepared", "plan": body}, ensure_ascii=False, indent=2))
        return 0
    inbound, outbound = body["inbound"], body["outbound"]
    print("原型方案（离线生成，未启动任何进程，未修改系统网络）")
    print(f"- 本地入站：{inbound['type']} {inbound['listen']}:{inbound['port']}，要求认证")
    print(f"- 出站：{outbound['tag']} 绑定 {outbound['interface']} 的 IPv4 源地址（已隐藏）")
    print(f"- DNS：HTTPS 经同一出站 {body['dns']['detour']}")
    print("- TUN：无；系统代理：不改；auto_route/strict_route：关；直连回退：无；全局 IPv6 拒绝：无")
    print(f"- 代理核心：{prototype.version or '未定位（NOT_RUN）'}")
    print(f"- sing-box check：{'PASS' if prototype.checked else 'NOT_RUN'}")
    if prototype.others:
        print("- 其他可用隧道（未使用）：" + "、".join(prototype.others))
    print("- 应用覆盖：UNVERIFIED（本原型不声明 Claude 流量已受控）")
    print("状态：PREPARED")
    return 0


def status(as_json=False):
    current, error = monitor.observe_current()
    pinned = None
    if current is not None:
        try:
            pinned, _ = proto.discover_interface(vpn_lookup=lambda: current)
        except (RuntimeError, ValueError):
            pinned = None
    value = monitor.status(None, identity=pinned, current=current, current_error=error)
    if as_json:
        print(json.dumps(value, ensure_ascii=False, indent=2))
    else:
        print(monitor.describe(value))
        if error:
            print("VPN 读取失败：" + error)
    return 0 if not error else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description="Claude Care V2.0 应用专属代理原型（离线）")
    parser.add_argument("command", nargs="?", default="plan",
                        choices=("plan", "status", "start", "claude"))
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    if args.command in ("start", "claude"):
        print(REFUSAL, file=sys.stderr)
        return 2
    return plan(args.json) if args.command == "plan" else status(args.json)


if __name__ == "__main__":
    sys.exit(main())
