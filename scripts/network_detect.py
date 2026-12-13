"""Read-only network detection CLI.

    python3 scripts/network_detect.py                     # 检测并推荐
    python3 scripts/network_detect.py --upstream http://127.0.0.1:7890
    python3 scripts/network_detect.py --manual-interface utun7 --confirm
    python3 scripts/network_detect.py --plan tunnel --json

Nothing here starts a proxy, launches an app, or writes a route/DNS/proxy
setting. ``--plan`` builds and validates a document but never runs it.
"""
import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / "core"
if str(CORE) not in sys.path:
    sys.path.insert(0, str(CORE))

import app_proxy_config as cfg
import net_platform as net
import network_adapters as adapters
import vpn_engine as engine


def parse_upstream(text):
    """``http://host:port`` | ``socks5://host:port`` | ``host:port`` → adapter kwargs."""
    if not text:
        return None
    raw = text.strip()
    scheme = "http"
    if "://" in raw:
        scheme, raw = raw.split("://", 1)
    raw = raw.rstrip("/")
    if "@" in raw:
        raise SystemExit("代理凭据不接受写在 URL 里，请用 --proxy-user/--proxy-pass")
    host, _, port = raw.rpartition(":")
    if not host or not port.isdigit():
        raise SystemExit(f"无法解析代理地址：{text}")
    return {"scheme": scheme.lower(), "host": host.strip("[]"), "port": int(port)}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Claude Care 通用网络识别（只读）")
    parser.add_argument("--upstream", default=None, help="用户自己的上游代理 host:port")
    parser.add_argument("--proxy-user", default=None)
    parser.add_argument("--proxy-pass", default=None)
    parser.add_argument("--manual-interface", default=None)
    parser.add_argument("--confirm", action="store_true", help="确认手动指定的目标")
    parser.add_argument("--plan", default=None, help="为指定 kind 生成计划（不启动）")
    parser.add_argument("--port", type=int, default=None)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    platform = net.current_platform()
    upstream = parse_upstream(args.upstream)
    if upstream and (args.proxy_user or args.proxy_pass):
        upstream["username"] = args.proxy_user
        upstream["password"] = args.proxy_pass
    manual = None
    if args.manual_interface:
        manual = {"interface": args.manual_interface, "confirmed": bool(args.confirm)}

    detections = adapters.detect_environment(platform, upstream=upstream, manual=manual)
    payload = engine.describe(detections, platform=platform)
    if args.plan:
        try:
            planned = engine.plan_for(args.plan, platform=platform, upstream=upstream,
                                      manual=manual, port=args.port)
            payload["plan"] = planned.public()
        except engine.EngineError as exc:
            payload["plan"] = {"error": str(exc)}
    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(f"平台：{payload['platform'].get('platform')}（{payload['platform'].get('status')}）")
        for row in payload["candidates"]:
            mark = "✓" if row["found"] else "×"
            print(f"  {mark} {row['label']:<22} {row['status']:<11} {row['summary']}")
        print(f"推荐：{payload['recommended']['label']} — {payload['recommended']['summary']}")
        if "plan" in payload:
            print("计划：" + json.dumps(payload["plan"], ensure_ascii=False))
    return 0 if payload["recommended"]["kind"] != "unsupported" else 1


if __name__ == "__main__":
    sys.exit(main())
