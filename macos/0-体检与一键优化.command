#!/bin/sh
set -eu
. "$(dirname "$0")/_stage.sh" "${1:-}"
case "${1:-}" in
    "") exec python3 -I -B core/runtime.py --dashboard-launch overview ;;
    --dry-run) exec python3 -I -B core/runner.py prepare --dry-run ;;
    *) echo "未知启动参数" >&2; exit 2 ;;
esac
