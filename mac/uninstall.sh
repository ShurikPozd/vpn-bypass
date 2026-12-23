#!/bin/bash
# Удаление помощника VPN-обхода с macOS: sudo bash ~/vpn-bypass/mac/uninstall.sh
# Список сайтов (bypass.json) остаётся в папке.
if [ "$(id -u)" != 0 ]; then echo "Нужно запустить через sudo: sudo bash $0"; exit 1; fi
DIR="$(cd "$(dirname "$0")/.." && pwd)"
PY="$DIR/python/bin/python3"     # свой Python кладёт get.sh
[ -x "$PY" ] || PY=/Library/Developer/CommandLineTools/usr/bin/python3
[ -x "$PY" ] || PY=/usr/bin/python3
launchctl bootout system/local.vpn-bypass 2>/dev/null
rm -f /Library/LaunchDaemons/local.vpn-bypass.plist
"$PY" -B "$DIR/mac/service.py" --cleanup && echo "Помощник удалён, его маршруты убраны"
