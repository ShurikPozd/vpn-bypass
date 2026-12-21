#!/usr/bin/env python3
# VPN-обход для macOS: фоновый помощник (порт service.ps1).
# Держит список сайтов, которые идут мимо VPN, и прописывает для них маршруты
# через шлюз физического адаптера (обычно роутер на en0). Работает от root
# (служба launchd), слушает только http://127.0.0.1:47800/ - то же API, что на
# Windows, поэтому расширение и страница ui/ работают без изменений.
# Только стандартная библиотека Python 3.9 (python3 из Command Line Tools).
import bisect, gzip, http.client, http.server, ipaddress, json, os, py_compile, re
import socket, ssl, subprocess, sys, threading, time, urllib.parse, urllib.request
from array import array
from datetime import datetime, timedelta

PORT = 47800
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # папка vpn-bypass
SELF = os.path.abspath(__file__)
DATA_FILE = os.path.join(ROOT, 'bypass.json')
LOG_FILE = os.path.join(ROOT, 'bypass.log')
ROUTES_FILE = os.path.join(ROOT, 'routes.json')
UI_DIR = os.path.join(ROOT, 'ui')
GEO_DIR = os.path.join(ROOT, 'geo')
GEO_FILE = os.path.join(GEO_DIR, 'dbip-country-lite.csv.gz')
MAX_IPS = 64
UA = 'vpn-bypass/1.0'

# Эти адреса никогда не пускаем мимо VPN: через них работает сам Claude.
DENY_HOSTS = ['anthropic.com', 'claude.ai', 'claude.com', 'anthropic.ai', 'claudeusercontent.com', 'clau.de']
DENY_PROBE = ['api.anthropic.com', 'claude.ai', 'claude.com', 'statsig.anthropic.com', 'anthropic.com']
# Общие адреса Cloudflare: на них тысячи сайтов (chatgpt.com и др.), по имени сайта их не берём.
SHARED_IPS = ['8.6.112.0', '8.47.69.0']
PRIVATE_NETS = ['0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16',
                '172.16.0.0/12', '192.168.0.0/16', '224.0.0.0/3']
VPN_PROBES = ['9.9.9.9', '208.67.222.222', '1.0.0.1']

LOCK = threading.RLock()
ENTRIES, EXCLUDE = [], []
APPLIED = {}          # prefix -> "gw|iface"
GW = None             # {'nextHop':..., 'iface':...}
DENY_IPS = []
VPN_STATE = None
RE_IP = re.compile(r'^\d{1,3}(\.\d{1,3}){3}$')
RE_NET = re.compile(r'^\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?$')
RE_CIDR = re.compile(r'^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$')


def log(msg):
    line = '%s %s\n' % (datetime.now().strftime('%Y-%m-%d %H:%M:%S'), msg)
    try:
        if os.path.exists(LOG_FILE) and os.path.getsize(LOG_FILE) > 1 << 20:
            os.replace(LOG_FILE, LOG_FILE + '.old')
        with open(LOG_FILE, 'a', encoding='utf-8') as f:
            f.write(line)
    except Exception:
        pass


def now_str():
    return datetime.now().strftime('%Y-%m-%d %H:%M')


# ---------- IPv4 ----------
def is_ipv4(s):
    if not isinstance(s, str) or not RE_IP.match(s):
        return False
    return all(int(p) <= 255 for p in s.split('.'))


def ip2int(ip):
    a, b, c, d = (int(x) for x in ip.split('.'))
    return (a << 24) | (b << 16) | (c << 8) | d


def int2ip(v):
    return '%d.%d.%d.%d' % ((v >> 24) & 255, (v >> 16) & 255, (v >> 8) & 255, v & 255)


def cidr_range(c):
    try:
        ip, _, ln = c.strip().partition('/')
        ln = int(ln) if ln else 32
        if not is_ipv4(ip) or not 0 <= ln <= 32:
            return None
        size = 1 << (32 - ln)
        start = ip2int(ip) & ~(size - 1) & 0xFFFFFFFF
        return start, start + size - 1
    except Exception:
        return None


def in_prefix(ip, prefix):
    r = cidr_range(prefix)
    return bool(r) and is_ipv4(ip) and r[0] <= ip2int(ip) <= r[1]


class RangeSet:
    """Быстрая проверка "IP входит в один из префиксов"."""
    def __init__(self, prefixes):
        self.r = merge([x for x in (cidr_range(p) for p in prefixes) if x])
        self.starts = [a for a, _ in self.r]

    def has(self, ip):
        if not is_ipv4(ip):
            return False
        v = ip2int(ip)
        i = bisect.bisect_right(self.starts, v) - 1
        return i >= 0 and v <= self.r[i][1]


def merge(ranges):
    res = []
    for s, e in sorted(ranges):
        if res and s <= res[-1][1] + 1:
            if e > res[-1][1]:
                res[-1][1] = e
        else:
            res.append([s, e])
    return res


def subtract(include, exclude):
    inc = merge([x for x in (cidr_range(c) for c in include) if x])
    exc = merge([x for x in (cidr_range(c) for c in exclude) if x])
    res = []
    for s, e in inc:
        alive = True
        for xs, xe in exc:
            if not alive:
                break
            if xe < s or xs > e:
                continue
            if xs > s:
                res.append((s, xs - 1))
            if xe >= e:
                alive = False
            else:
                s = xe + 1
        if alive:
            res.append((s, e))
    out = []
    for s, e in merge(res):
        while s <= e:
            size = (1 << 32) if s == 0 else (s & -s)
            while s + size - 1 > e:
                size >>= 1
            out.append('%s/%d' % (int2ip(s), 32 - (size.bit_length() - 1)))
            s += size
    return out


PRIVATE_SET = None


def is_public(ip):
    return is_ipv4(ip) and not PRIVATE_SET.has(ip)


# ---------- hosts ----------
def host_name(s):
    if not s:
        return None
    s = str(s).strip().lower()
    if RE_CIDR.match(s):
        return s
    if re.match(r'^[a-z][a-z0-9+.-]*://', s):
        try:
            s = urllib.parse.urlsplit(s).hostname or ''
        except Exception:
            return None
    s = re.split(r'[/?#]', s)[0]
    m = re.match(r'^(.+):\d+$', s)
    if m:
        s = m.group(1)
    s = s.rstrip('.')
    if RE_NET.match(s):
        return s
    if not re.match(r'^[a-z0-9-]+(\.[a-z0-9-]+)+$', s):
        try:
            s = s.encode('idna').decode('ascii')
        except Exception:
            return None
        if not re.match(r'^[a-z0-9-]+(\.[a-z0-9-]+)+$', s):
            return None
    return s


def denied_host(h):
    return any(h == d or h.endswith('.' + d) for d in DENY_HOSTS)


def resolve(h, family=socket.AF_INET):
    try:
        res = socket.getaddrinfo(h, 443, family, socket.SOCK_STREAM)
        out = []
        for r in res:
            ip = r[4][0]
            if ip not in out:
                out.append(ip)
        return out
    except Exception:
        return []


def only_ipv6(h):
    return bool(resolve(h, socket.AF_INET6))


def update_deny_ips():
    global DENY_IPS
    ips = []
    for h in DENY_PROBE:
        ips += resolve(h)
    if ips:
        DENY_IPS = list(dict.fromkeys(ips))


# ---------- data ----------
def load_data():
    ent, exc = [], []
    if os.path.exists(DATA_FILE):
        try:
            with open(DATA_FILE, encoding='utf-8-sig') as f:
                obj = json.load(f)
            for e in obj.get('entries') or []:
                if not e.get('target'):
                    continue
                ent.append({
                    'target': str(e['target']), 'note': str(e.get('note') or ''), 'added': str(e.get('added') or ''),
                    'ips': [x for x in (e.get('ips') or []) if is_ipv4(x) and x not in SHARED_IPS],
                    'prefixes': [x for x in (e.get('prefixes') or []) if isinstance(x, str) and RE_CIDR.match(x)],
                    'updated': str(e.get('updated') or '')})
            for x in obj.get('exclude') or []:
                if x.get('target'):
                    exc.append({'target': str(x['target']), 'added': str(x.get('added') or ''),
                                'ips': [i for i in (x.get('ips') or []) if is_ipv4(i)]})
        except Exception as ex:
            log('Не прочитал bypass.json: %s' % ex)
    return ent, exc


def save_data():
    tmp = DATA_FILE + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump({'entries': ENTRIES, 'exclude': EXCLUDE}, f, ensure_ascii=False, indent=2)
    os.replace(tmp, DATA_FILE)
    chown_like_root_dir(DATA_FILE)


def chown_like_root_dir(path):
    # помощник работает от root, а папка принадлежит пользователю: файлы оставляем ему
    try:
        st = os.stat(ROOT)
        os.chown(path, st.st_uid, st.st_gid)
    except Exception:
        pass


def find_entry(t):
    return next((e for e in ENTRIES if e['target'] == t), None)


def find_exclude(t):
    return next((x for x in EXCLUDE if x['target'] == t), None)


def entry_prefixes(e):
    t = e['target']
    if t.startswith('set:'):
        return list(e.get('prefixes') or [])
    if RE_CIDR.match(t):
        return [t]
    if is_ipv4(t):
        return [t + '/32']
    return [ip + '/32' for ip in e.get('ips') or []]


def wanted_prefixes():
    allp = []
    for e in ENTRIES:
        allp += entry_prefixes(e)
    allp = list(dict.fromkeys(allp))
    ex = list(dict.fromkeys(ip for x in EXCLUDE for ip in x['ips']))
    if ex and allp:
        hit = [p for p in allp if any(in_prefix(ip, p) for ip in ex)]
        if hit:
            allp = [p for p in allp if p not in hit] + subtract(hit, [ip + '/32' for ip in ex])
    return [p for p in allp if not any(in_prefix(d, p) for d in DENY_IPS)]


# ---------- routes (macOS) ----------
def run(args, timeout=10):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or '') + (p.stderr or '')
    except Exception as ex:
        return -1, str(ex)


def norm_dest(dest, flags):
    dest = dest.split('%')[0]
    if dest == 'default':
        return '0.0.0.0/0'
    a, _, ln = dest.partition('/')
    parts = a.split('.')
    if not all(p.isdigit() for p in parts) or len(parts) > 4:
        return None
    if not ln:
        ln = '32' if len(parts) == 4 else str(8 * len(parts))
    parts += ['0'] * (4 - len(parts))
    return '%s/%s' % ('.'.join(parts), ln)


def route_table():
    """[(prefix, gateway, flags, iface)] из netstat -rn -f inet."""
    code, out = run(['/usr/sbin/netstat', '-rn', '-f', 'inet'])
    rows = []
    for line in out.splitlines():
        f = line.split()
        if len(f) < 4 or f[0] in ('Routing', 'Internet:', 'Destination'):
            continue
        p = norm_dest(f[0], f[2])
        if p:
            rows.append((p, f[1], f[2], f[3]))
    return rows


def is_tunnel(iface):
    return iface.startswith(('utun', 'ipsec', 'ppp', 'tun', 'tap', 'gif', 'stf'))


def get_gateway():
    rows = route_table()
    cands = [r for r in rows if r[0] == '0.0.0.0/0' and is_ipv4(r[1]) and not is_tunnel(r[3])]
    if cands:
        cands.sort(key=lambda r: (not r[3].startswith('en'), r[3]))
        return {'nextHop': cands[0][1], 'iface': cands[0][3]}
    # VPN убрал маршрут по умолчанию адаптера: берём самый частый шлюз-IP на физическом интерфейсе
    cnt = {}
    for p, g, fl, i in rows:
        if is_ipv4(g) and not is_tunnel(i) and 'G' in fl:
            cnt[(g, i)] = cnt.get((g, i), 0) + 1
    if cnt:
        (g, i), _ = max(cnt.items(), key=lambda kv: kv[1])
        return {'nextHop': g, 'iface': i}
    return None


def load_applied():
    try:
        with open(ROUTES_FILE, encoding='utf-8') as f:
            APPLIED.update({k: str(v) for k, v in json.load(f).items()})
    except Exception:
        pass


def save_applied():
    try:
        with open(ROUTES_FILE, 'w', encoding='utf-8') as f:
            json.dump(APPLIED, f)
        chown_like_root_dir(ROUTES_FILE)
    except Exception:
        pass


def route_cmd(op, prefix, gw=None):
    ip, ln = prefix.split('/')
    args = ['/sbin/route', '-n', '-q', op] + (['-host', ip] if ln == '32' else ['-net', prefix])
    if gw:
        args.append(gw)
    return run(args)


def sync_routes():
    global GW
    gw = get_gateway()
    if not gw:
        log('Нет основного шлюза, маршруты не трогаю')
        return
    GW = gw
    key = '%s|%s' % (gw['nextHop'], gw['iface'])
    wanted = wanted_prefixes()
    wset = set(wanted)
    before = sorted(APPLIED)
    for p in list(APPLIED):
        if p not in wset or APPLIED[p] != key:
            nh = APPLIED[p].split('|')[0]
            route_cmd('delete', p, nh)
            del APPLIED[p]
            log('Маршрут убран: %s' % p)
    rows = route_table()
    have = {p for p, g, fl, i in rows if g == gw['nextHop']}
    # адреса, к которым система уже подключалась через туннель, держат свои копии маршрута
    # (флаг W) - они точнее подсети, поэтому их убираем, иначе трафик так и идёт в VPN
    rs = RangeSet(wanted)
    for p, g, fl, i in rows:
        if 'W' in fl and is_tunnel(i) and p.endswith('/32') and rs.has(p[:-3]):
            route_cmd('delete', p)
    for p in wanted:
        if p not in have:
            code, out = route_cmd('add', p, gw['nextHop'])
            if code != 0 and 'exists' in out:
                route_cmd('delete', p)
                code, out = route_cmd('add', p, gw['nextHop'])
            if code != 0:
                log('Не добавил %s : %s' % (p, out.strip()))
                continue
            log('Маршрут добавлен: %s -> %s' % (p, gw['nextHop']))
        APPLIED[p] = key
    if sorted(APPLIED) != before:
        save_applied()


def cleanup_routes():
    load_applied()
    for p, v in list(APPLIED.items()):
        route_cmd('delete', p, v.split('|')[0])
    APPLIED.clear()
    save_applied()


def route_iface(ip):
    code, out = run(['/sbin/route', '-n', 'get', ip], timeout=5)
    m = re.search(r'interface:\s*(\S+)', out)
    return m.group(1) if m else None


# ---------- operations ----------
def add_target(target, extra_ips, note):
    if denied_host(target):
        raise ValueError('Адреса Claude/Anthropic в обход добавлять нельзя')
    is_net = bool(RE_NET.match(target))
    if is_net:
        ip_part = target.split('/')[0]
        if not is_public(ip_part):
            raise ValueError('Это не внешний адрес: %s' % target)
        m = re.search(r'/(\d+)$', target)
        if m and not 16 <= int(m.group(1)) <= 32:
            raise ValueError('Слишком широкая подсеть: %s (можно от /16 до /32)' % target)
        as_prefix = target if '/' in target else target + '/32'
        if any(in_prefix(d, as_prefix) for d in DENY_IPS):
            raise ValueError('Там адреса Claude: %s' % target)
    e = find_entry(target)
    is_new = e is None
    if is_new:
        e = {'target': target, 'note': note or '', 'added': now_str(), 'ips': []}
        ENTRIES.append(e)
    elif note and not e.get('note'):
        e['note'] = note
    if not is_net:
        found = resolve(target)
        if target.startswith('www.'):
            found += resolve(target[4:])
        elif target.count('.') == 1:
            found += resolve('www.' + target)
        ips = found + [x for x in (extra_ips or []) if x]
        ips = list(dict.fromkeys(x for x in ips if is_public(x) and x not in DENY_IPS and x not in SHARED_IPS))
        if not ips and not e['ips'] and any(x in SHARED_IPS for x in found):
            if is_new:
                ENTRIES.remove(e)
            raise ValueError('У %s только общие адреса Cloudflare: с ними мимо VPN пошли бы тысячи чужих сайтов' % target)
        if not ips and not e['ips']:
            if is_new:
                ENTRIES.remove(e)
            if only_ipv6(target):
                raise ValueError('У %s только IPv6-адрес, а обход работает только для IPv4' % target)
            raise ValueError('Не удалось узнать адрес %s' % target)
        e['ips'] = list(dict.fromkeys(e['ips'] + ips))[-MAX_IPS:]
    x = find_exclude(target)
    if x:
        EXCLUDE.remove(x)
    save_data()
    sync_routes()
    log('Добавлено: %s (%s)' % (target, ', '.join(e['ips'])))
    return e


def add_exclude(target, extra_ips):
    if RE_NET.match(target):
        raise ValueError('Нужно имя сайта')
    ips = list(dict.fromkeys(x for x in resolve(target) + [i for i in (extra_ips or []) if i] if is_public(x)))
    if not ips:
        raise ValueError('Не удалось узнать адрес %s' % target)
    e = find_entry(target)
    if e:
        ENTRIES.remove(e)
    x = find_exclude(target)
    if x:
        x['ips'] = list(dict.fromkeys(x['ips'] + ips))
    else:
        x = {'target': target, 'added': now_str(), 'ips': ips}
        EXCLUDE.append(x)
    save_data()
    sync_routes()
    log('Всегда через VPN: %s (%s)' % (target, ', '.join(ips)))
    return x


def remove_target(target):
    e = find_entry(target)
    if not e:
        x = find_exclude(target)
        if not x:
            raise ValueError('Нет в списке: %s' % target)
        EXCLUDE.remove(x)
        save_data()
        sync_routes()
        log("Снято 'всегда через VPN': %s" % target)
        return
    ENTRIES.remove(e)
    save_data()
    sync_routes()
    log('Убрано: %s' % target)


def update_all_hosts():
    changed = False
    for e in ENTRIES:
        if RE_NET.match(e['target']) or e['target'].startswith('set:'):
            continue
        new = [ip for ip in resolve(e['target'])
               if is_public(ip) and ip not in e['ips'] and ip not in DENY_IPS and ip not in SHARED_IPS]
        if new:
            e['ips'] = list(dict.fromkeys(e['ips'] + new))[-MAX_IPS:]
            changed = True
            log('Новые адреса %s: %s' % (e['target'], ', '.join(new)))
    if changed:
        save_data()


def route_kind(ip):
    via = route_iface(ip)
    return {'ip': ip, 'via': via, 'direct': bool(GW and via == GW['iface'])}


def test_site(h):
    ips = resolve(h)
    res = {'host': h, 'ok': False, 'status': None, 'ms': None, 'error': None,
           'routes': [route_kind(ip) for ip in ips[:4]]}
    if not ips:
        res['error'] = 'у сайта только IPv6-адрес' if only_ipv6(h) else 'имя не находится в DNS'
        return res
    t0 = time.time()
    conn = None
    try:
        conn = http.client.HTTPSConnection(h, 443, timeout=8, context=ssl.create_default_context())
        conn.request('GET', '/', headers={'User-Agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/131 Safari/537.36'})
        res['status'] = conn.getresponse().status
        res['ok'] = True
    except ssl.SSLCertVerificationError:
        res['ok'] = True
        res['error'] = 'ошибка сертификата'
    except socket.timeout:
        res['error'] = 'Timeout'
    except ssl.SSLError:
        res['error'] = 'SecureChannelFailure'
    except ConnectionError:
        res['error'] = 'ConnectFailure'
    except Exception as ex:
        res['error'] = str(ex) or type(ex).__name__
    finally:
        try:
            conn and conn.close()
        except Exception:
            pass
    res['ms'] = int((time.time() - t0) * 1000)
    return res


def host_status(h, seen_ip):
    e = find_entry(h)
    rs = RangeSet(list(APPLIED))
    ips = list(e['ips']) if e and e.get('ips') else resolve(h)
    covered = bool(ips) and all(rs.has(ip) for ip in ips)
    ip = seen_ip if seen_ip and is_public(seen_ip) else (ips[0] if ips else None)
    only6 = (not ips) and only_ipv6(h)
    return {'host': h, 'listed': bool(e), 'covered': covered, 'denied': denied_host(h), 'entry': e, 'ips': ips,
            'excluded': bool(find_exclude(h)), 'ip': ip, 'geo': get_geo(ip), 'direct': bool(ip and rs.has(ip)),
            'inSet': covering_set(ip), 'ipv6only': bool(only6)}


# ---------- страны по IP (база DB-IP Lite, CC BY 4.0, https://db-ip.com) ----------
GEO = {'starts': array('L'), 'ends': array('L'), 'codes': []}
COUNTRY_RU = dict(
    RU='Россия', BY='Беларусь', UA='Украина', KZ='Казахстан', UZ='Узбекистан', KG='Киргизия', TJ='Таджикистан',
    TM='Туркмения', AM='Армения', AZ='Азербайджан', GE='Грузия', MD='Молдавия', LV='Латвия', LT='Литва', EE='Эстония',
    FI='Финляндия', SE='Швеция', NO='Норвегия', DK='Дания', DE='Германия', NL='Нидерланды', BE='Бельгия', LU='Люксембург',
    FR='Франция', GB='Великобритания', IE='Ирландия', ES='Испания', PT='Португалия', IT='Италия', CH='Швейцария',
    AT='Австрия', PL='Польша', CZ='Чехия', SK='Словакия', HU='Венгрия', RO='Румыния', BG='Болгария', RS='Сербия',
    HR='Хорватия', SI='Словения', GR='Греция', CY='Кипр', TR='Турция', IL='Израиль', AE='ОАЭ', SA='Саудовская Аравия',
    IR='Иран', IN='Индия', CN='Китай', HK='Гонконг', TW='Тайвань', JP='Япония', KR='Южная Корея', SG='Сингапур',
    VN='Вьетнам', TH='Таиланд', ID='Индонезия', MY='Малайзия', AU='Австралия', NZ='Новая Зеландия', US='США',
    CA='Канада', MX='Мексика', BR='Бразилия', AR='Аргентина', CL='Чили', ZA='ЮАР', EG='Египет', IS='Исландия',
    MN='Монголия', RE='Реюньон', EU='Евросоюз', AP='Азия')


def geo_load(path):
    starts, ends, codes, pool = array('L'), array('L'), [], {}
    rows = []
    with gzip.open(path, 'rt', encoding='utf-8', errors='replace') as f:
        for line in f:
            if ':' in line:
                continue
            p = line.strip().split(',')
            if len(p) < 3:
                continue
            a, b, c = p[0].strip('"'), p[1].strip('"'), p[2].strip().strip('"').upper()
            if len(c) != 2 or not is_ipv4(a) or not is_ipv4(b):
                continue
            rows.append((ip2int(a), ip2int(b), pool.setdefault(c, c)))
    if len(rows) < 100000:
        raise ValueError('в базе слишком мало диапазонов: %d' % len(rows))
    rows.sort()
    for a, b, c in rows:
        starts.append(a)
        ends.append(b)
        codes.append(c)
    GEO.update(starts=starts, ends=ends, codes=codes)
    return len(rows)


def get_geo(ip):
    if not ip or not is_ipv4(ip) or not GEO['codes']:
        return None
    v = ip2int(ip)
    i = bisect.bisect_right(GEO['starts'], v) - 1
    if i < 0 or v > GEO['ends'][i] or GEO['codes'][i] == 'ZZ':
        return None
    c = GEO['codes'][i]
    return {'code': c, 'name': COUNTRY_RU.get(c, c)}


def http_get(url, timeout=60):
    req = urllib.request.Request(url, headers={'User-Agent': UA})
    with urllib.request.urlopen(req, timeout=timeout, context=ssl.create_default_context()) as r:
        return r.read()


def update_geo_db():
    try:
        os.makedirs(GEO_DIR, exist_ok=True)
        fresh = os.path.exists(GEO_FILE) and os.path.getmtime(GEO_FILE) > time.time() - 32 * 86400
        if not fresh:
            d = datetime.now()
            prev = (d.replace(day=1) - timedelta(days=1))
            for m in (d, prev):
                url = 'https://download.db-ip.com/free/dbip-country-lite-%s.csv.gz' % m.strftime('%Y-%m')
                tmp = GEO_FILE + '.part'
                try:
                    with open(tmp, 'wb') as f:
                        f.write(http_get(url, 300))
                    n = geo_load(tmp)
                    os.replace(tmp, GEO_FILE)
                    chown_like_root_dir(GEO_FILE)
                    log('База стран обновлена (%d диапазонов): %s' % (n, url))
                    return
                except Exception as ex:
                    log('База стран: не скачал %s (%s)' % (url, ex))
                    try:
                        os.remove(tmp)
                    except Exception:
                        pass
        if not GEO['codes'] and os.path.exists(GEO_FILE):
            log('База стран загружена: %d диапазонов' % geo_load(GEO_FILE))
    except Exception as ex:
        log('База стран: %s' % ex)


# ---------- наборы подсетей ----------
SET_DEFS = {
    'youtube': {'title': 'YouTube и Google', 'check': 'www.youtube.com', 'note': 'Подсети Google без Google Cloud (goog.json)'},
    'telegram': {'title': 'Telegram', 'check': 'web.telegram.org', 'note': 'Подсети Telegram (cidr.txt)'},
    'ru': {'title': 'Российские сервисы', 'check': 'www.avito.ru', 'note': 'Сети Яндекса, VK, банков, маркетплейсов и госсервисов (RIPE)'},
}
# сети (AS) российских сервисов - тот же список, что $RuAsns в service.ps1
RU_ASNS = [13238, 200350, 47541, 47764, 35237, 24823, 15632, 57073, 44386, 201012, 197482, 47724,
           196747, 43797, 51115, 201706]
RU_EXTRA = ['213.59.252.0/22', '212.164.136.0/21']


def set_prefixes(sid):
    if sid == 'youtube':
        g = [p.get('ipv4Prefix') for p in json.loads(http_get('https://www.gstatic.com/ipranges/goog.json'))['prefixes'] if p.get('ipv4Prefix')]
        c = [p.get('ipv4Prefix') for p in json.loads(http_get('https://www.gstatic.com/ipranges/cloud.json'))['prefixes'] if p.get('ipv4Prefix')]
        if len(g) < 20:
            raise ValueError('в goog.json слишком мало подсетей: %d' % len(g))
        r = subtract(g, c)
    elif sid == 'ru':
        allp = []
        for asn in RU_ASNS:
            d = json.loads(http_get('https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS%d&sourceapp=vpn-bypass' % asn))
            allp += [x['prefix'] for x in d['data']['prefixes'] if ':' not in x['prefix']]
        allp += RU_EXTRA
        if len(allp) < 50:
            raise ValueError('RIPE вернул слишком мало подсетей: %d' % len(allp))
        r = subtract(allp, [])
    elif sid == 'telegram':
        r = [x for x in http_get('https://core.telegram.org/resources/cidr.txt').decode().split() if RE_CIDR.match(x)]
    else:
        raise ValueError('Нет такого набора: %s' % sid)
    r = [p for p in r if RE_CIDR.match(p) and int(p.split('/')[1]) >= 8 and is_public(p.split('/')[0])]
    r = [p for p in r if not any(in_prefix(d, p) for d in DENY_IPS)]
    if len(r) < 3:
        raise ValueError('Список подсетей для %s пустой или битый' % sid)
    return r


def add_set(sid):
    if sid not in SET_DEFS:
        raise ValueError('Нет такого набора: %s' % sid)
    prefixes = set_prefixes(sid)
    t = 'set:' + sid
    e = find_entry(t)
    if not e:
        e = {'target': t, 'note': SET_DEFS[sid]['note'], 'added': now_str(), 'ips': [], 'prefixes': [], 'updated': ''}
        ENTRIES.append(e)
    e['prefixes'] = prefixes
    e['updated'] = now_str()
    save_data()
    log('Набор %s: %d подсетей, прописываю маршруты' % (SET_DEFS[sid]['title'], len(prefixes)))
    sync_routes()
    return e


def update_sets():
    for e in list(ENTRIES):
        if not e['target'].startswith('set:'):
            continue
        sid = e['target'][4:]
        try:
            old = datetime.strptime(e.get('updated') or '', '%Y-%m-%d %H:%M')
        except Exception:
            old = None
        if old and old > datetime.now() - timedelta(days=7) and e.get('prefixes'):
            continue
        try:
            new = set_prefixes(sid)
            if new != e.get('prefixes'):
                log('Набор %s обновлён: %d подсетей' % (sid, len(new)))
            with LOCK:
                e['prefixes'] = new
                e['updated'] = now_str()
                save_data()
                sync_routes()
        except Exception as ex:
            log('Набор %s не обновился: %s' % (sid, ex))


def covering_set(ip):
    if not ip:
        return None
    for e in ENTRIES:
        if e['target'].startswith('set:') and RangeSet(e.get('prefixes') or []).has(ip):
            return SET_DEFS.get(e['target'][4:], {}).get('title')
    return None


# ---------- состояние VPN (zapret на Mac нет) ----------
def update_vpn_state():
    global VPN_STATE
    if not GW:
        return
    rs = RangeSet(list(APPLIED))
    for probe in VPN_PROBES:
        if rs.has(probe):
            continue
        iface = route_iface(probe)
        if iface is None:
            return
        on = iface != GW['iface']
        if on != VPN_STATE:
            VPN_STATE = on
            log('VPN включён' if on else 'VPN выключен')
        return


def zapret_status():
    return {'auto': False, 'bat': '', 'name': '', 'vpn': VPN_STATE, 'running': False}


# ---------- HTTP ----------
MIME = {'.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
        '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon'}


def snapshot():
    routes = set(APPLIED)
    out = []
    for e in ENTRIES:
        pref = entry_prefixes(e)
        active = bool(pref) and all(p in routes for p in pref)
        if e['target'].startswith('set:'):
            d = SET_DEFS.get(e['target'][4:], {'title': e['target'], 'check': '', 'note': ''})
            out.append({'target': e['target'], 'kind': 'set', 'title': d['title'], 'check': d['check'], 'note': d['note'],
                        'added': e['added'], 'updated': e.get('updated', ''), 'count': len(pref), 'ips': [], 'geo': {},
                        'active': active})
            continue
        base = [e['target'].split('/')[0]] if RE_NET.match(e['target']) else e['ips']
        geo = {}
        for ip in base:
            g = get_geo(ip)
            if g:
                geo[ip] = g['code']
        out.append({'target': e['target'], 'note': e.get('note', ''), 'added': e['added'], 'ips': list(e['ips']),
                    'geo': geo, 'active': active})
    return {
        'gateway': {'nextHop': GW['nextHop'], 'alias': GW['iface']} if GW else None,
        'zapret': zapret_status(),
        'exclude': [{'target': x['target'], 'added': x['added'], 'ips': list(x['ips'])} for x in EXCLUDE],
        'sets': [{'id': k, 'title': v['title'], 'added': bool(find_entry('set:' + k))} for k, v in SET_DEFS.items()],
        'entries': out,
    }


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = 'vpn-bypass'
    sys_version = ''

    def log_message(self, *a):
        pass

    def send(self, code, body, ctype, extra=None):
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def json(self, code, obj):
        self.send(code, json.dumps(obj, ensure_ascii=False).encode('utf-8'), 'application/json; charset=utf-8')

    def allowed(self, path):
        hosts = ('127.0.0.1:%d' % PORT, 'localhost:%d' % PORT)
        if self.headers.get('Host') not in hosts:
            return False
        origin = self.headers.get('Origin')
        if origin and origin != 'null':
            if not (origin.startswith(('chrome-extension://', 'moz-extension://')) or origin in ('http://' + h for h in hosts)):
                return False
        if path.startswith('/api/') and self.headers.get('X-Bypass') != '1':
            return False
        return True

    def body(self):
        n = int(self.headers.get('Content-Length') or 0)
        if not n:
            return {}
        try:
            return json.loads(self.rfile.read(n).decode('utf-8')) or {}
        except Exception:
            return {}

    def do_OPTIONS(self):
        self.send(204, b'', 'text/plain')

    def do_GET(self):
        self.handle_req('GET')

    def do_POST(self):
        self.handle_req('POST')

    def handle_req(self, method):
        u = urllib.parse.urlsplit(self.path)
        path, q = u.path, urllib.parse.parse_qs(u.query)
        qs = lambda k: (q.get(k) or [''])[0]
        if not self.allowed(path):
            return self.json(403, {'error': 'forbidden'})
        try:
            if path == '/api/list':
                with LOCK:
                    return self.json(200, snapshot())
            if path == '/api/ping':
                return self.json(200, {'ok': True, 'version': '1.0', 'platform': 'mac'})
            if path == '/api/status':
                h = host_name(qs('host'))
                if not h:
                    return self.json(400, {'error': 'Неверный адрес'})
                with LOCK:
                    return self.json(200, host_status(h, qs('ip')))
            if path == '/api/zapret':
                if method == 'POST':
                    raise ValueError('На Mac zapret не используется')
                return self.json(200, zapret_status())
            if path == '/api/covered':
                with LOCK:
                    rs = RangeSet(list(APPLIED))
                ips = [i for i in qs('ips').split(',') if is_ipv4(i)][:200]
                return self.json(200, {ip: rs.has(ip) for ip in ips})
            if path == '/api/check':
                h = host_name(qs('host'))
                if not h or RE_NET.match(h):
                    return self.json(400, {'error': 'Нужно имя сайта'})
                return self.json(200, test_site(h))
            if path == '/api/exclude':
                if method != 'POST':
                    return self.json(405, {'error': 'POST'})
                b = self.body()
                t = host_name(b.get('host'))
                if not t:
                    return self.json(400, {'error': 'Неверный адрес'})
                with LOCK:
                    x = add_exclude(t, [i for i in (b.get('ips') or []) if is_ipv4(i)])
                    return self.json(200, {'exclude': x, 'list': snapshot()})
            if path in ('/api/add', '/api/remove'):
                if method != 'POST':
                    return self.json(405, {'error': 'POST'})
                b = self.body()
                raw = str(b.get('host') or '')
                m = re.match(r'^set:([a-z]+)$', raw)
                with LOCK:
                    if m:
                        if path == '/api/remove':
                            remove_target('set:' + m.group(1))
                            return self.json(200, snapshot())
                        e = add_set(m.group(1))
                        return self.json(200, {'entry': {'target': e['target'], 'ips': [], 'count': len(e['prefixes'])}, 'list': snapshot()})
                    t = host_name(raw)
                    if not t:
                        return self.json(400, {'error': 'Неверный адрес'})
                    if path == '/api/remove':
                        remove_target(t)
                        return self.json(200, snapshot())
                    if b.get('soft') and (find_exclude(t) or denied_host(t)):
                        return self.json(200, {'skipped': True})
                    e = add_target(t, [i for i in (b.get('ips') or []) if isinstance(i, str)], str(b.get('note') or ''))
                    return self.json(200, {'entry': e, 'list': snapshot()})
            if path.startswith('/api/'):
                return self.json(404, {'error': 'not found'})
            rel = 'index.html' if path == '/' else path.lstrip('/')
            if '..' in rel or '\\' in rel or ':' in rel:
                return self.json(404, {'error': 'not found'})
            f = os.path.join(UI_DIR, rel)
            if not os.path.isfile(f):
                return self.json(404, {'error': 'not found'})
            with open(f, 'rb') as fh:
                data = fh.read()
            csp = "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'"
            return self.send(200, data, MIME.get(os.path.splitext(f)[1].lower(), 'application/octet-stream'),
                             {'Content-Security-Policy': csp})
        except Exception as ex:
            log('Ошибка %s : %s' % (path, ex))
            try:
                self.json(400, {'error': str(ex)})
            except Exception:
                pass


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


# ---------- main ----------
def background():
    stamp = os.path.getmtime(SELF)
    next_gw = time.time() + 60
    next_resolve = time.time() + 15 * 60
    next_daily = time.time()
    while True:
        time.sleep(5)
        now = time.time()
        # файл помощника поменяли - выходим, launchd запустит новую версию
        try:
            s = os.path.getmtime(SELF)
            if s != stamp and s < now - 3:
                stamp = s
                py_compile.compile(SELF, cfile=os.devnull, doraise=True)
                log('Файл обновлён, перезапускаюсь')
                os._exit(0)
        except py_compile.PyCompileError as ex:
            log('Новая версия с ошибками, остаюсь на старой: %s' % ex.msg.strip().splitlines()[-1])
        except Exception:
            pass
        try:
            with LOCK:
                update_vpn_state()
        except Exception as ex:
            log('VPN: %s' % ex)
        if now >= next_gw:
            next_gw = now + 60
            try:
                with LOCK:
                    gw = get_gateway()
                    missing = False
                    if gw:
                        have = {p for p, g, fl, i in route_table() if g == gw['nextHop']}
                        missing = any(p not in have for p in APPLIED)
                    if gw and (not GW or gw != GW or missing):
                        log('Сеть поменялась, обновляю маршруты')
                        sync_routes()
            except Exception as ex:
                log('Проверка шлюза: %s' % ex)
        if now >= next_daily:
            next_daily = now + 24 * 3600
            update_geo_db()
            update_sets()
        if now >= next_resolve:
            next_resolve = now + 15 * 60
            try:
                with LOCK:
                    update_deny_ips()
                    update_all_hosts()
                    sync_routes()
            except Exception as ex:
                log('Перерезолв: %s' % ex)


def main():
    global PRIVATE_SET, ENTRIES, EXCLUDE
    PRIVATE_SET = RangeSet(PRIVATE_NETS)
    if '--cleanup' in sys.argv:
        cleanup_routes()
        return
    log('Старт помощника (pid %d)' % os.getpid())
    ENTRIES, EXCLUDE = load_data()
    load_applied()
    t0 = time.time()
    update_deny_ips()
    with LOCK:
        sync_routes()
    log('Маршруты прописаны за %d мс' % int((time.time() - t0) * 1000))
    if os.path.exists(GEO_FILE):
        threading.Thread(target=lambda: (log('База стран загружена: %d диапазонов' % geo_load(GEO_FILE))), daemon=True).start()
    srv = Server(('127.0.0.1', PORT), Handler)
    threading.Thread(target=background, daemon=True).start()
    srv.serve_forever()


if __name__ == '__main__':
    PRIVATE_SET = RangeSet(PRIVATE_NETS)
    main()
