#!/bin/bash
# Установка VPN-обхода на Mac одной строкой (запускать в Терминале, без sudo):
#   curl -fsSL https://raw.githubusercontent.com/ShurikPozd/vpn-bypass/main/mac/get.sh | bash
# Та же строка обновляет программу до последней версии, список сайтов остаётся.
# Программа ложится в /Library/Application Support/vpn-bypass: папка принадлежит root,
# поэтому подменить файлы службы без пароля администратора нельзя.
set -euo pipefail

REF="${VPN_BYPASS_REF:-refs/heads/main}"
DEST="/Library/Application Support/vpn-bypass"
API=http://127.0.0.1:47800
PLIST=/Library/LaunchDaemons/local.vpn-bypass.plist
# Свой Python, чтобы не ставить Command Line Tools (больше гигабайта). Версия закреплена суммой SHA-256.
PY_URL=https://github.com/astral-sh/python-build-standalone/releases/download/20261215/cpython-3.13.18%2B20261215
PY_SHA_arm64=d48c41b0e03bb060c3a87e18b00e4b1947671fb0286fa6c9066e1637f40c82c8
PY_SHA_x86_64=f42a1c210e73a27dcbecb5bafc0ef6733b5d9f2606c73fc714ecef3e3428cfc0

say() { printf '\n\033[1m%s\033[0m\n' "$*"; }
die() { printf '\n\033[31m%s\033[0m\n' "$*" >&2; exit 1; }

main() {
  [ "$(uname -s)" = Darwin ] || die "Эта команда для Mac. Для Windows есть своя, она в README."
  [ "$(id -u)" != 0 ] || die "Запустите без sudo: пароль спросится сам, когда понадобится."
  if [ -f "$PLIST" ] && ! grep -qF "<string>$DEST/mac/service.py</string>" "$PLIST"; then
    die "VPN-обход уже установлен из другой папки, ничего не меняю:
$(sed -n 's|.*<string>\(.*\)/mac/service.py</string>.*|\1|p' "$PLIST")"
  fi

  TMP="$(mktemp -d)"
  trap 'rm -rf "$TMP"' EXIT

  say "1/4 Скачиваю программу"
  curl -fL --retry 3 --progress-bar "https://codeload.github.com/ShurikPozd/vpn-bypass/tar.gz/$REF" -o "$TMP/src.tgz" \
    || die "Не скачалось. Проверьте интернет (GitHub должен открываться) и запустите ещё раз."
  mkdir "$TMP/src"
  tar -xzf "$TMP/src.tgz" -C "$TMP/src" --strip-components 1

  local arch sha
  arch="$(uname -m)"
  case "$arch" in
    arm64)  arch=aarch64; sha=$PY_SHA_arm64 ;;
    x86_64) sha=$PY_SHA_x86_64 ;;
    *) die "Неизвестный процессор: $arch" ;;
  esac
  if [ "$(cat "$DEST/python/.sha256" 2>/dev/null || true)" != "$sha" ]; then
    curl -fL --retry 3 --progress-bar "$PY_URL-$arch-apple-darwin-install_only_stripped.tar.gz" -o "$TMP/py.tgz" \
      || die "Не скачался Python. Запустите ещё раз."
    echo "$sha  $TMP/py.tgz" | shasum -a 256 -c - >/dev/null || die "Скачанный Python повреждён. Запустите ещё раз."
    tar -xzf "$TMP/py.tgz" -C "$TMP"      # папка python
    echo "$sha" > "$TMP/python/.sha256"
  fi

  say "2/4 Ставлю помощника"
  echo "Введите пароль от этого Mac (символы при вводе не видны) и нажмите Enter."
  sudo -v || die "Без пароля администратора помощника не поставить."
  sudo bash -s -- "$TMP" "$DEST" <<'ROOT'
set -euo pipefail
tmp="$1"; dest="$2"
mkdir -p "$dest"
if [ -d "$tmp/python" ]; then rm -rf "$dest/python"; mv "$tmp/python" "$dest/python"; fi
for d in ui mac extension; do rm -rf "${dest:?}/$d"; cp -R "$tmp/src/$d" "$dest/$d"; done
cp "$tmp/src/README.md" "$tmp/src/LICENSE" "$dest/"
chown -R root:wheel "$dest"
chmod -R u+rwX,go+rX,go-w "$dest"
ROOT
  sudo bash "$DEST/mac/install.sh"

  say "3/4 Включаю российские сайты мимо VPN"
  # только для нового списка: если человек уже настроил его сам, ничего не добавляем
  local list added s ok=1
  list="$(curl -s -m 10 -H 'X-Bypass: 1' $API/api/list | tr -d ' \n' || true)"
  if [[ "$list" == *'"entries":[]'* ]]; then
    # rugeo - все IP России, ru - зарубежные серверы Яндекса, VK, банков и маркетплейсов
    for s in rugeo ru; do
      added="$(curl -s -m 180 -H 'X-Bypass: 1' -H 'Content-Type: application/json' -d "{\"host\":\"set:$s\"}" $API/api/add || true)"
      [[ "$added" == *'"entry"'* ]] || ok=0
    done
    if [ $ok = 1 ]; then
      echo "Готово: российские сайты пойдут мимо VPN, остальные через VPN."
    else
      echo "Получилось не всё: включите готовые наборы кнопками на странице $API/"
    fi
  else
    echo "Список уже есть, оставляю как был."
  fi

  say "4/4 Осталось добавить кнопку в браузер"
  echo "Открываю страницу с тремя шагами: $API/setup.html"
  if [ -z "${VPN_BYPASS_NO_OPEN:-}" ]; then
    open -R "$DEST/extension" || true
    sleep 1
    open -a "Google Chrome" "$API/setup.html" 2>/dev/null || open "$API/setup.html" || true
  fi
}

main
