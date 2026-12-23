#!/bin/bash
# Установка помощника VPN-обхода на macOS: служба launchd от root.
# Запуск один раз: sudo bash ~/vpn-bypass/mac/install.sh
# Файлы остаются в папке пользователя (как на Windows): обновлять их можно без пароля,
# помощник сам перезапускается, когда меняется service.py.
set -e
if [ "$(id -u)" != 0 ]; then echo "Нужно запустить через sudo: sudo bash $0"; exit 1; fi
DIR="$(cd "$(dirname "$0")/.." && pwd)"
PY="$DIR/python/bin/python3"     # свой Python кладёт get.sh
[ -x "$PY" ] || PY=/Library/Developer/CommandLineTools/usr/bin/python3
[ -x "$PY" ] || PY=/usr/bin/python3
LABEL=local.vpn-bypass
PLIST=/Library/LaunchDaemons/$LABEL.plist

"$PY" -B -c 'import sys; compile(open(sys.argv[1], encoding="utf-8").read(), sys.argv[1], "exec")' "$DIR/mac/service.py"
cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key>
  <array><string>$PY</string><string>-B</string><string>$DIR/mac/service.py</string></array>
  <key>WorkingDirectory</key><string>$DIR</string>
  <key>EnvironmentVariables</key><dict><key>SSL_CERT_FILE</key><string>/etc/ssl/cert.pem</string></dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>5</integer>
  <key>StandardErrorPath</key><string>$DIR/mac/stderr.log</string>
</dict>
</plist>
EOF
chown root:wheel "$PLIST"; chmod 644 "$PLIST"
launchctl bootout system/$LABEL 2>/dev/null || true
launchctl bootstrap system "$PLIST"
# при повторной установке сначала читается база стран и ставятся 13 тысяч маршрутов: на старом Mac это дольше 10 секунд
for ((i = 0; i < 90; i++)); do
  sleep 1
  if curl -s -m 2 -H 'X-Bypass: 1' http://127.0.0.1:47800/api/ping | grep -q '"ok"'; then
    echo "Готово: помощник работает, список: http://127.0.0.1:47800/"; exit 0
  fi
done
echo "Помощник не ответил, смотрите $DIR/bypass.log и $DIR/mac/stderr.log"; exit 1
