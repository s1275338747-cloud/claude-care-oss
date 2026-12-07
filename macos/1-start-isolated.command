#!/bin/sh
set -eu
. "$(dirname "$0")/_stage.sh" "${1:-}"
case "${1:-}" in
    "") exec python3 -I -B core/runtime.py --dashboard-launch protection ;;
    --dry-run) exec python3 -I -B core/runner.py prepare --dry-run ;;
    --separate) exec python3 -I -B core/runner.py start --desktop ;;
    --vpn-check) exec python3 -I -B core/runner.py vpn-check --save ;;
    *) echo "未知启动参数" >&2; exit 2 ;;
esac
