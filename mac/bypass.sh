#!/bin/bash
# Консоль для помощника на Mac (аналог bypass.ps1): прав администратора не нужно.
#   bypass.sh list | add <сайт> [заметка] | vpn <сайт> [заметка] | remove <сайт> | check <сайт> | status <сайт>
#   add set:rugeo - все российские сайты мимо VPN; vpn - наоборот, сайт всегда через VPN
API=http://127.0.0.1:47800
PY="$(cd "$(dirname "$0")/.." && pwd)/python/bin/python3"
[ -x "$PY" ] || PY=/usr/bin/python3
H=(-s -m 60 -H 'X-Bypass: 1')
json() { "$PY" -c 'import json,sys; print(json.dumps({"host":sys.argv[1],"note":sys.argv[2] if len(sys.argv)>2 else ""}))' "$@"; }
pretty() { "$PY" -m json.tool --no-ensure-ascii 2>/dev/null || cat; }
case "$1" in
  list)   curl "${H[@]}" $API/api/list | "$PY" -c 'import json,sys
d=json.load(sys.stdin)
for e in d["entries"]:
    print(("+" if e["active"] else "-"), e["target"], ("(%d подсетей)" % e["count"]) if e.get("kind")=="set" else ", ".join(e["ips"][:4]), ("- "+e["note"]) if e.get("note") else "")
for x in d["exclude"]: print("всегда через VPN:", x["target"])
print("шлюз:", d["gateway"], " VPN:", d["zapret"]["vpn"])' ;;
  add)    curl "${H[@]}" -X POST -H 'Content-Type: application/json' -d "$(json "$2" "$3")" $API/api/add | pretty ;;
  vpn)    curl "${H[@]}" -X POST -H 'Content-Type: application/json' -d "$(json "$2" "$3")" $API/api/exclude | "$PY" -c 'import json,sys
d=json.load(sys.stdin)
print(d.get("error") or "Всегда через VPN: %s %s" % (d["exclude"]["target"], ", ".join(d["exclude"]["ips"])))' ;;
  remove) curl "${H[@]}" -X POST -H 'Content-Type: application/json' -d "$(json "$2")" $API/api/remove | pretty ;;
  check)  curl "${H[@]}" "$API/api/check?host=$2" | pretty ;;
  status) curl "${H[@]}" "$API/api/status?host=$2" | pretty ;;
  *) echo "bypass.sh list | add <сайт> [заметка] | vpn <сайт> [заметка] | remove <сайт> | check <сайт> | status <сайт>" ;;
esac
