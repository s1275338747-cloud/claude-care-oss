#!/bin/sh
set -eu
export PATH="/opt/homebrew/bin:/usr/local/bin:${PATH:-/usr/bin:/bin}:/usr/sbin:/sbin"
cd -P "$(dirname "$0")/.."
if ! command -v python3 >/dev/null || ! python3 -I -c 'import sys; sys.exit(sys.version_info < (3, 9))'; then
    /usr/bin/osascript -e 'display alert "Claude Care OSS" message "需要 Python 3.9 或更新版本。请从 python.org 安装后重新打开工作台。" as critical'
    exit 1
fi
case "${1:-}" in
    "") exec python3 -I -B core/runtime.py --dashboard-launch protection ;;
    --dry-run) exec python3 -I -B core/runner.py prepare --dry-run ;;
    --separate) exec python3 -I -B core/runner.py start --desktop ;;
    --vpn-check) exec python3 -I -B core/runner.py vpn-check --save ;;
    *) echo "未知启动参数" >&2; exit 2 ;;
esac
