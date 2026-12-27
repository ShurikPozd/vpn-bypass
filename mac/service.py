#!/usr/bin/env python3
# VPN-обход для macOS: фоновый помощник (порт service.ps1).
# Держит список сайтов, которые идут мимо VPN, и прописывает для них маршруты
# через шлюз физического адаптера (обычно роутер на en0). Работает от root
# (служба launchd), слушает только http://127.0.0.1:47800/ - то же API, что на
# Windows, поэтому расширение и страница ui/ работают без изменений.
# Только стандартная библиотека Python 3.9 (python3 из Command Line Tools).
import bisect, errno, gzip, http.client, http.server, ipaddress, json, os, re
import socket, ssl, struct, subprocess, sys, threading, time, urllib.parse, urllib.request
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
RU_GEO = []           # подсети России из базы стран (набор set:rugeo)
APPLIED_IDX = None    # RangeSet по APPLIED: "этот IP уже мимо VPN"
SET_OK_IDX = None     # то же вместе с "всегда через VPN": набор с вырезанным сайтом всё равно работает
SET_IDX = {}          # "set:<id>" -> RangeSet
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

    def overlaps(self, s, e):
        i = bisect.bisect_right(self.starts, e) - 1
        return i >= 0 and self.r[i][1] >= s

    def covers(self, prefix):
        x = cidr_range(prefix)
        if not x:
            return False
        i = bisect.bisect_right(self.starts, x[0]) - 1
        return i >= 0 and x[1] <= self.r[i][1]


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
    return subtract_ranges([x for x in (cidr_range(c) for c in include) if x], exclude)


def subtract_ranges(ranges, exclude):
    inc = merge(ranges)
    exc = merge([x for x in (cidr_range(c) for c in exclude) if x])
    res = []
    start = 0
    for s, e in inc:
        alive = True
        while start < len(exc) and exc[start][1] < s:
            start += 1
        k = start
        while alive and k < len(exc) and exc[k][0] <= e:
            xs, xe = exc[k]
            k += 1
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
                    exc.append({'target': str(x['target']), 'note': str(x.get('note') or ''), 'added': str(x.get('added') or ''),
                                'ips': [i for i in (x.get('ips') or []) if is_ipv4(i)]})
        except Exception as ex:
            log('Не прочитал bypass.json: %s' % ex)
    return ent, exc


# Имена Google в обход не берём: их адреса общие с YouTube, а он напрямую не открывается.
# Набор "YouTube и Google" в списке значит, что YouTube работает и без VPN.
RE_GOOGLE = re.compile(r'(^|\.)(google(\.com?)?\.[a-z]{2,3}|gstatic\.com|googleapis\.com|googleusercontent\.com|ggpht\.com|googletagmanager\.com|google-analytics\.com|googleadservices\.com|googlesyndication\.com|doubleclick\.net|recaptcha\.net|youtube\.com|youtube-nocookie\.com|youtu\.be|ytimg\.com|googlevideo\.com)$')


# Сети Google - тот же список, что $GoogleNets в service.ps1 (goog.json без Google Cloud): поиск, YouTube и серверы видео. В обход они не попадают ни именем,
# ни адресом, ни подсетью, ни через чужой сайт или набор. Одного адреса поиска хватает, чтобы сломать YouTube:
# Chrome шлёт его запросы по соединению с www.google.com, YouTube видит российский адрес, и видео не грузятся.
GOOGLE_NETS = [
    '64.15.112.0/20', '64.233.160.0/19', '66.102.0.0/20', '66.249.64.0/19', '70.32.128.0/19', '72.14.192.0/18',
    '74.125.0.0/16', '104.237.160.0/19', '108.170.192.0/18', '108.177.0.0/17', '142.250.0.0/15', '172.217.0.0/16',
    '172.253.0.0/16', '173.194.0.0/16', '192.178.0.0/15', '207.223.160.0/20', '208.65.152.0/22', '208.68.108.0/22',
    '208.81.188.0/22', '208.117.224.0/19', '209.85.128.0/17', '216.58.192.0/19', '216.73.80.0/20', '216.239.32.0/19',
    '216.252.220.0/22']
GOOGLE_IDX = RangeSet(GOOGLE_NETS)


def google_locked():
    return not find_entry('set:youtube')


def google_net(t):
    # адрес или подсеть лежит в сетях Google или захватывает их
    r = cidr_range(t if '/' in t else t + '/32')
    return bool(r) and GOOGLE_IDX.overlaps(*r)


def drop_google_entries():
    # адреса Google, которые остались в списке от прошлых версий
    if not google_locked():
        return
    old = [e for e in ENTRIES if RE_NET.match(e['target']) and GOOGLE_IDX.covers(e['target'] if '/' in e['target'] else e['target'] + '/32')]
    if not old:
        return
    for e in old:
        ENTRIES.remove(e)
    save_data()
    log('Адреса Google возвращены в VPN, иначе не грузится YouTube: %s' % ', '.join(e['target'] for e in old))


def lock_reason(h):
    if RE_NET.match(h):
        if google_locked() and google_net(h):
            return 'Это адрес Google: если пустить его мимо VPN, не загрузятся видео на YouTube. Поэтому он остаётся в VPN'
        return None
    if not RE_GOOGLE.search(h) or find_entry('set:youtube') or find_entry(h):
        return None
    if re.search('youtu|ytimg|googlevideo', h):
        return 'YouTube напрямую не открывается, поэтому всегда идёт через VPN'
    return 'Адреса Google общие с YouTube, а он напрямую не открывается. Поэтому Google остаётся в VPN'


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


def site_base(h):
    return h[4:] if h.startswith('www.') else h


def find_exclude_site(h):
    # само имя, вариант с www или сайт выше (m.site.ru -> site.ru), самое точное
    x = find_exclude(h)
    if x or RE_NET.match(h):
        return x
    fit = [x for x in EXCLUDE if not RE_NET.match(x['target'])
           and (h == site_base(x['target']) or h.endswith('.' + site_base(x['target'])))]
    return max(fit, key=lambda x: len(site_base(x['target'])), default=None)


def entry_prefixes(e):
    t = e['target']
    if t == 'set:rugeo':
        return RU_GEO
    if t.startswith('set:'):
        return list(e.get('prefixes') or [])
    if RE_CIDR.match(t):
        return [t]
    if is_ipv4(t):
        return [t + '/32']
    return [ip + '/32' for ip in e.get('ips') or []]


def excluded_prefixes():
    out = []
    for x in EXCLUDE:
        t = x['target']
        out += [t] if RE_CIDR.match(t) else [t + '/32'] if is_ipv4(t) else [ip + '/32' for ip in x['ips']]
    return list(dict.fromkeys(out))


def wanted_prefixes():
    ex, deny = excluded_prefixes() + (GOOGLE_NETS if google_locked() else []), RangeSet(DENY_IPS)
    exs = RangeSet(ex)
    keep, hit = {}, []
    for e in ENTRIES:
        for p in entry_prefixes(e):
            r = cidr_range(p)
            if not r:
                continue
            p = '%s/%s' % (int2ip(r[0]), p.partition('/')[2] or '32')
            if exs.overlaps(*r):
                hit.append(p)
            else:
                keep[p] = 1
    # сайты "всегда через VPN" и Google вырезаем даже из подсетей и наборов
    if hit:
        keep.update(dict.fromkeys(subtract(hit, ex)))
    return [p for p in keep if not deny.overlaps(*cidr_range(p))]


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


def update_index():
    global APPLIED_IDX, SET_OK_IDX
    APPLIED_IDX = RangeSet(APPLIED)
    SET_OK_IDX = RangeSet(list(APPLIED) + excluded_prefixes())


def load_applied():
    try:
        with open(ROUTES_FILE, encoding='utf-8') as f:
            APPLIED.update({k: str(v) for k, v in json.load(f).items()})
    except Exception:
        pass
    update_index()


def save_applied():
    try:
        with open(ROUTES_FILE, 'w', encoding='utf-8') as f:
            json.dump(APPLIED, f)
        chown_like_root_dir(ROUTES_FILE)
    except Exception:
        pass


RTM_ADD, RTM_DELETE = 1, 2


def route_msg(op, prefix, gw, seq=1):
    # сообщение ядру: rt_msghdr (92 байта) + адреса назначения, шлюза и маски (sockaddr_in)
    ip, ln = prefix.split('/')
    ln = int(ln)
    sa = lambda b: struct.pack('BBH4s8x', 16, socket.AF_INET, 0, b)
    body, addrs, flags = sa(socket.inet_aton(ip)), 1, 0x1 | 0x800   # UP, STATIC
    if gw:
        body, addrs, flags = body + sa(socket.inet_aton(gw)), addrs | 2, flags | 0x2   # GATEWAY
    if ln == 32:
        flags |= 0x4   # HOST
    else:
        body, addrs = body + sa(struct.pack('!I', (0xFFFFFFFF << (32 - ln)) & 0xFFFFFFFF)), addrs | 4
    head = struct.pack('=HBBHxxiiiiiiI56x', 92 + len(body), 5, op, 0, flags, addrs, 0, seq, 0, 0, 0)
    return head + body


def route_bulk(op, items):
    """Много маршрутов сразу через сокет PF_ROUTE: запускать /sbin/route тысячи раз - это минуты.
    items: [(prefix, gateway)]. Возвращает {prefix: ошибка}."""
    errs = {}
    if not items:
        return errs
    s = socket.socket(17, socket.SOCK_RAW, 0)   # 17 = PF_ROUTE
    try:
        s.shutdown(socket.SHUT_RD)   # ответы ядра не читаем, иначе переполнится буфер
        for i, (p, gw) in enumerate(items):
            if i and i % 200 == 0:
                time.sleep(0.01)   # порциями, чтобы не занимать систему рывком
            for attempt in range(5):
                try:
                    s.send(route_msg(op, p, gw, i + 1))
                except OSError as ex:
                    if ex.errno == errno.ENOBUFS and attempt < 4:
                        time.sleep(0.05)
                        continue
                    if not (op == RTM_DELETE and ex.errno == errno.ESRCH):   # уже нет - и хорошо
                        errs[p] = ex.errno
                break
    finally:
        s.close()
    return errs


def log_routes(what, prefixes, tail=''):
    if len(prefixes) <= 10:
        for p in prefixes:
            log('Маршрут %s: %s%s' % (what, p, tail))
    else:
        log('Маршрутов %sо: %d%s' % (what, len(prefixes), tail))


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
    drop = [(p, v.split('|')[0]) for p, v in APPLIED.items() if p not in wset or v != key]
    if drop:
        bad = route_bulk(RTM_DELETE, drop)
        for p in list(bad)[:10]:
            log('Не убрал %s : %s' % (p, os.strerror(bad[p])))
        if len(bad) > 10:
            log('Не убрано маршрутов: %d' % len(bad))
        for p, _ in drop:
            del APPLIED[p]
        log_routes('убран', [p for p, _ in drop])
    rows = route_table()
    have = {p for p, g, fl, i in rows if g == gw['nextHop']}
    # адреса, к которым система уже подключалась через туннель, держат свои копии маршрута
    # (флаг W) - они точнее подсети, поэтому их убираем, иначе трафик так и идёт в VPN
    rs = RangeSet(wanted)
    clones = [(p, None) for p, g, fl, i in rows if 'W' in fl and is_tunnel(i) and p.endswith('/32') and rs.has(p[:-3])
              # свой маршрут на этот адрес уже есть: копия рядом с ним ничему не мешает, а удаление по
              # адресу сносит не её, а наш маршрут, и сайт до минуты уходил бы в VPN
              and p not in have]
    route_bulk(RTM_DELETE, clones)
    add = [(p, gw['nextHop']) for p in wanted if p not in have]
    new = [p for p in wanted if p not in APPLIED]
    APPLIED.update(dict.fromkeys(new, key))
    if new or drop:
        save_applied()   # до записи маршрутов: если помощника прервут, он знает, что убирать
    if add:
        errs = route_bulk(RTM_ADD, add)
        busy = [x for x in add if errs.get(x[0]) == errno.EEXIST]
        if busy:   # на этот адрес уже есть чужой маршрут (например, копия через туннель)
            route_bulk(RTM_DELETE, [(p, None) for p, _ in busy])
            for p, _ in busy:
                del errs[p]
            errs.update(route_bulk(RTM_ADD, busy))
        for p in errs:
            APPLIED.pop(p, None)
        for p in list(errs)[:10]:
            log('Не добавил %s : %s' % (p, os.strerror(errs[p])))
        if errs:
            log('Не добавлено маршрутов: %d' % len(errs))
            save_applied()
        done = [p for p, _ in add if p not in errs]
        if done:
            log_routes('добавлен', done, ' -> ' + gw['nextHop'])
    update_index()


def cleanup_routes():
    load_applied()
    route_bulk(RTM_DELETE, [(p, v.split('|')[0]) for p, v in APPLIED.items()])
    APPLIED.clear()
    save_applied()


def route_iface(ip):
    code, out = run(['/sbin/route', '-n', 'get', ip], timeout=5)
    m = re.search(r'interface:\s*(\S+)', out)
    return m.group(1) if m else None


# ---------- operations ----------
def resolve_site(h):
    # вместе с www: example.ru и www.example.ru часто на разных серверах
    found = resolve(h)
    if h.startswith('www.'):
        found += resolve(h[4:])
    elif h.count('.') == 1:
        found += resolve('www.' + h)
    return found


def add_target(target, extra_ips, note):
    if denied_host(target):
        raise ValueError('Адреса Claude/Anthropic в обход добавлять нельзя')
    lock = lock_reason(target)
    if lock:
        raise ValueError(lock)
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
        found = resolve_site(target)
        ips = found + [x for x in (extra_ips or []) if x]
        ips = list(dict.fromkeys(x for x in ips if is_public(x) and x not in DENY_IPS and x not in SHARED_IPS))
        if google_locked():
            own = [x for x in ips if not GOOGLE_IDX.has(x)]
            if ips and not own and not e['ips']:
                if is_new:
                    ENTRIES.remove(e)
                raise ValueError('Сайт %s стоит на адресах Google, а они общие с YouTube. Поэтому он остаётся в VPN' % target)
            ips = own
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
    for x in list(EXCLUDE):
        if x['target'] == target:
            EXCLUDE.remove(x)
        elif is_net:
            # адрес добавили в обход явно: у сайта "всегда через VPN" его забираем
            if not RE_NET.match(x['target']):
                x['ips'] = [ip for ip in x['ips'] if ip != target]
        elif RE_NET.match(x['target']):
            continue
        elif site_base(x['target']) == site_base(target):
            EXCLUDE.remove(x)
        elif target.endswith('.' + site_base(x['target'])):
            # поддомен сайта, который держат в VPN: сам сайт остаётся там, адреса поддомена отдаём в обход
            x['ips'] = [ip for ip in x['ips'] if ip not in e['ips']]
    save_data()
    sync_routes()
    log('Добавлено: %s (%s)' % (target, ', '.join(e['ips'])))
    return e


def add_verified(target, extra_ips, note):
    """Добавить и сразу проверить: не открывается напрямую, а через VPN открывается - возвращаем как было.
    Так случайное нажатие не ломает то, что без VPN не работает. Не отвечает ни так, ни так - запись
    остаётся: дело не в маршруте, решает пользователь. Возвращает запись или None, если вернули.
    Проверка идёт без LOCK: остальные запросы её не ждут."""
    is_set = target.startswith('set:')
    add = lambda: add_set(target[4:]) if is_set else add_target(target, extra_ips, note)
    with LOCK:
        known = bool(find_entry(target)) or bool(RE_NET.match(target))
        before = [dict(x, ips=list(x['ips'])) for x in EXCLUDE]
        e = add()
    if known:
        return e
    probe = SET_DEFS[target[4:]]['check'] if is_set else target
    c = test_site(probe, 5)
    # у набора сайт для проверки может держаться в VPN отдельно: тогда его ответ ничего не доказывает
    if c['ok'] and not (is_set and not all(r['direct'] for r in c['routes'])):
        return e
    with LOCK:
        if e in ENTRIES:
            ENTRIES.remove(e)
        for b in before:
            x = find_exclude(b['target'])
            if x:
                x['ips'] = list(dict.fromkeys(x['ips'] + b['ips']))
            else:
                EXCLUDE.append(b)
        save_data()
        sync_routes()
    if test_site(probe, 5)['ok']:
        log('Напрямую не открывается, возвращено в VPN: %s' % target)
        return None
    with LOCK:
        return add()


def add_exclude(target, extra_ips, note=''):
    ips = []
    if RE_NET.match(target):
        if not is_public(target.split('/')[0]):
            raise ValueError('Это не внешний адрес: %s' % target)
        if '/' in target and not 16 <= int(target.split('/')[1]) <= 32:
            raise ValueError('Слишком широкая подсеть: %s (можно от /16 до /32)' % target)
    else:
        ips = list(dict.fromkeys(x for x in resolve_site(target) + [i for i in (extra_ips or []) if i] if is_public(x)))
        # поиск Google добавлен отдельными адресами: карты или почта его из обхода не выбивают
        if RE_GOOGLE.search(target) and target not in ('google.com', 'www.google.com'):
            ips = [x for x in ips if not find_entry(x)]
    x = find_exclude(target)
    if not RE_NET.match(target) and not ips and not x:
        raise ValueError('Не удалось узнать адрес %s' % target)
    is_net = bool(RE_NET.match(target))
    old = [e for e in ENTRIES if e['target'] == target or (not is_net and site_base(e['target']) == site_base(target))]
    for e in old:
        ENTRIES.remove(e)
    if x:
        x['ips'] = list(dict.fromkeys(x['ips'] + ips))[-MAX_IPS:]
        if note and not x.get('note'):
            x['note'] = note
    else:
        x = {'target': target, 'note': note, 'added': now_str(), 'ips': ips}
        EXCLUDE.append(x)
    save_data()
    # адреса и так идут через VPN - тысячи маршрутов не перебираем
    if is_net or old or any(APPLIED_IDX.has(ip) for ip in ips):
        sync_routes()
    log('Всегда через VPN: %s (%s)' % (target, ', '.join(ips)))
    return x


def add_learned(target, new_ips, to_vpn):
    # Расширение увидело новый адрес сайта из списка. Только дополняет запись: если её уже убрали
    # или перенесли в другой список, ничего не делает (список у расширения бывает минутной давности).
    x = find_exclude(target) if to_vpn else find_entry(target)
    if not x or RE_NET.match(target):
        return False
    new = [ip for ip in dict.fromkeys(new_ips) if is_public(ip) and ip not in x['ips']
           and (to_vpn or (ip not in DENY_IPS and ip not in SHARED_IPS and not (google_locked() and GOOGLE_IDX.has(ip))))
           # Chrome шлёт запросы YouTube и по открытому соединению поиска Google: адрес, который
           # добавлен в обход явно, из-за этого в VPN не возвращаем
           and not (to_vpn and find_entry(ip))]
    if new:
        x['ips'] = (x['ips'] + new)[-MAX_IPS:]
        save_data()
        if any(APPLIED_IDX.has(ip) == to_vpn for ip in new):   # адрес сейчас идёт не туда
            sync_routes()
        log('Новые адреса %s%s: %s' % (target, ' (через VPN)' if to_vpn else '', ', '.join(new)))
    return True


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
    if target == 'set:youtube':
        drop_google_entries()
    sync_routes()
    log('Убрано: %s' % target)


def update_all_hosts():
    changed = False
    for e in ENTRIES:
        if RE_NET.match(e['target']) or e['target'].startswith('set:'):
            continue
        new = [ip for ip in resolve(e['target'])
               if is_public(ip) and ip not in e['ips'] and ip not in DENY_IPS and ip not in SHARED_IPS
               and not (google_locked() and GOOGLE_IDX.has(ip))]
        if new:
            e['ips'] = list(dict.fromkeys(e['ips'] + new))[-MAX_IPS:]
            changed = True
            log('Новые адреса %s: %s' % (e['target'], ', '.join(new)))
    # у сайтов "всегда через VPN" адреса тоже меняются: без этого новый адрес ушёл бы мимо VPN с набором
    for x in EXCLUDE:
        if RE_NET.match(x['target']):
            continue
        new = [ip for ip in resolve(x['target']) if is_public(ip) and ip not in x['ips']]
        if new:
            x['ips'] = list(dict.fromkeys(x['ips'] + new))[-MAX_IPS:]
            changed = True
            log('Новые адреса %s (через VPN): %s' % (x['target'], ', '.join(new)))
    if changed:
        save_data()


def route_kind(ip):
    via = route_iface(ip)
    return {'ip': ip, 'via': via, 'direct': bool(GW and via == GW['iface'])}


def test_site(h, timeout=8):
    ips = resolve(h)
    res = {'host': h, 'ok': False, 'status': None, 'ms': None, 'error': None,
           'routes': [route_kind(ip) for ip in ips[:4]]}
    if not ips:
        res['error'] = 'у сайта только IPv6-адрес' if only_ipv6(h) else 'имя не находится в DNS'
        return res
    t0 = time.time()
    conn = None
    try:
        conn = http.client.HTTPSConnection(h, 443, timeout=timeout)
        # только IPv4: обход и маршруты работают для него, а сама система могла бы пойти по IPv6
        for i, ip in enumerate(ips[:2]):
            try:
                sock = socket.create_connection((ip, 443), timeout / min(2, len(ips)))
                break
            except OSError:
                if i + 1 >= min(2, len(ips)):
                    raise
        sock.settimeout(timeout)
        conn.sock = ssl.create_default_context().wrap_socket(sock, server_hostname=h)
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
    rs = APPLIED_IDX
    ips = list(e['ips']) if e and e.get('ips') else [h] if is_ipv4(h) else resolve(h)
    covered = bool(ips) and all(rs.has(ip) for ip in ips)
    ip = seen_ip if seen_ip and is_public(seen_ip) else (ips[0] if ips else None)
    only6 = (not ips) and only_ipv6(h)
    x = find_exclude(h) or (find_exclude_site(h) if not e and not covered else None)
    return {'host': h, 'listed': bool(e), 'covered': covered, 'denied': denied_host(h), 'entry': e, 'ips': ips,
            'locked': lock_reason(h), 'excluded': bool(x), 'excludedAs': x['target'] if x else None, 'ip': ip, 'geo': get_geo(ip), 'direct': bool(ip and rs.has(ip)),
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


# ---------- все российские IP (набор set:rugeo) ----------
# Тот же список, что $NotRuNets в service.ps1: узлы Cloudflare и Google, которые база местами
# считает Россией. За ними зарубежные сайты, им место в VPN.
NOT_RU_NETS = [
    '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18', '108.162.192.0/18',
    '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
    '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22', '8.0.0.0/8', '138.249.126.0/24', '144.124.223.0/24',
    '34.64.0.0/10', '64.233.160.0/19', '66.102.0.0/20', '66.249.64.0/19', '72.14.192.0/18', '74.125.0.0/16',
    '108.177.0.0/17', '142.250.0.0/15', '172.217.0.0/16', '172.253.0.0/16', '173.194.0.0/16', '209.85.128.0/17',
    '216.58.192.0/19', '216.239.32.0/19'] + PRIVATE_NETS


def update_ru_geo():
    global RU_GEO
    r = subtract_ranges([(GEO['starts'][i], GEO['ends'][i]) for i, c in enumerate(GEO['codes']) if c == 'RU'], NOT_RU_NETS)
    # защита от битой базы: у России десятки миллионов адресов
    if len(r) < 1000:
        log('База стран: для России только %d подсетей, оставляю прежние' % len(r))
        return
    RU_GEO = r
    SET_IDX.pop('set:rugeo', None)


def apply_ru_geo():
    with LOCK:
        update_ru_geo()
        if find_entry('set:rugeo'):
            sync_routes()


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
                    apply_ru_geo()
                    return
                except Exception as ex:
                    log('База стран: не скачал %s (%s)' % (url, ex))
                    try:
                        os.remove(tmp)
                    except Exception:
                        pass
        if not GEO['codes'] and os.path.exists(GEO_FILE):
            log('База стран загружена: %d диапазонов' % geo_load(GEO_FILE))
            apply_ru_geo()
    except Exception as ex:
        log('База стран: %s' % ex)


# ---------- наборы подсетей ----------
SET_DEFS = {
    'rugeo': {'title': 'Все российские сайты', 'check': 'ria.ru', 'note': 'Все IP-адреса России по базе стран DB-IP'},
    'youtube': {'title': 'YouTube и Google', 'check': 'www.youtube.com', 'note': 'Подсети Google без Google Cloud (goog.json)'},
    'telegram': {'title': 'Telegram', 'check': 'web.telegram.org', 'note': 'Подсети Telegram (cidr.txt)'},
    'ru': {'title': 'Российские сервисы', 'check': 'www.avito.ru', 'note': 'Сети Яндекса, VK, банков, маркетплейсов и госсервисов (RIPE)'},
}
# сети (AS) российских сервисов - тот же список, что $RuAsns в service.ps1
RU_ASNS = [13238, 200350, 215013, 34879, 57363, 47541, 47764, 35237, 24823, 15632, 57073, 44386, 201012, 197482, 47724,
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
    if sid == 'rugeo':
        if not RU_GEO:
            update_geo_db()
        if not RU_GEO:
            raise ValueError('Нет базы стран: не удалось скачать')
        prefixes = []   # в bypass.json не пишем: их 13 тысяч, берутся из базы стран
    else:
        prefixes = set_prefixes(sid)
    t = 'set:' + sid
    e = find_entry(t)
    if not e:
        e = {'target': t, 'note': SET_DEFS[sid]['note'], 'added': now_str(), 'ips': [], 'prefixes': [], 'updated': ''}
        ENTRIES.append(e)
    e['prefixes'] = prefixes
    e['updated'] = now_str()
    SET_IDX.pop(t, None)
    save_data()
    log('Набор %s: %d подсетей, прописываю маршруты' % (SET_DEFS[sid]['title'], len(entry_prefixes(e))))
    sync_routes()
    return e


def update_sets():
    for e in list(ENTRIES):
        if not e['target'].startswith('set:'):
            continue
        sid = e['target'][4:]
        if sid == 'rugeo':
            continue   # обновляется вместе с базой стран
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
                SET_IDX.pop(e['target'], None)
                save_data()
                sync_routes()
        except Exception as ex:
            log('Набор %s не обновился: %s' % (sid, ex))


def covering_set(ip):
    if not ip:
        return None
    for e in ENTRIES:
        if not e['target'].startswith('set:'):
            continue
        if e['target'] not in SET_IDX:
            SET_IDX[e['target']] = RangeSet(entry_prefixes(e))
        if SET_IDX[e['target']].has(ip):
            return SET_DEFS.get(e['target'][4:], {}).get('title')
    return None


# ---------- состояние VPN (zapret на Mac нет) ----------
def update_vpn_state():
    global VPN_STATE
    if not GW:
        return
    rs = APPLIED_IDX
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
    out = []
    for e in ENTRIES:
        pref = entry_prefixes(e)
        active = any(APPLIED_IDX.covers(p) for p in pref) and all(SET_OK_IDX.covers(p) for p in pref)
        if e['target'].startswith('set:'):
            d = SET_DEFS.get(e['target'][4:], {'title': e['target'], 'check': '', 'note': ''})
            upd = e.get('updated', '')
            if e['target'] == 'set:rugeo' and os.path.exists(GEO_FILE):
                upd = datetime.fromtimestamp(os.path.getmtime(GEO_FILE)).strftime('%Y-%m-%d %H:%M')
            out.append({'target': e['target'], 'kind': 'set', 'title': d['title'], 'check': d['check'], 'note': d['note'],
                        'added': e['added'], 'updated': upd, 'count': len(pref), 'ips': [], 'geo': {},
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
        'exclude': [{'target': x['target'], 'note': x.get('note', ''), 'added': x['added'], 'ips': list(x['ips'])} for x in EXCLUDE],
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
                rs = APPLIED_IDX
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
                    if b.get('learn'):
                        return self.json(200, {'learned': add_learned(t, [i for i in (b.get('ips') or []) if is_ipv4(i)], True)})
                    x = add_exclude(t, [i for i in (b.get('ips') or []) if is_ipv4(i)], str(b.get('note') or ''))
                    return self.json(200, {'exclude': x, 'list': snapshot()})
            if path in ('/api/add', '/api/remove'):
                if method != 'POST':
                    return self.json(405, {'error': 'POST'})
                b = self.body()
                raw = str(b.get('host') or '')
                m = re.match(r'^set:([a-z]+)$', raw)
                if b.get('verify') and path == '/api/add':
                    t = raw if m else host_name(raw)
                    if not t:
                        return self.json(400, {'error': 'Неверный адрес'})
                    with LOCK:
                        if b.get('soft') and (find_exclude_site(t) or denied_host(t) or lock_reason(t)):
                            return self.json(200, {'skipped': True})
                    e = add_verified(t, [i for i in (b.get('ips') or []) if isinstance(i, str)], str(b.get('note') or ''))
                    with LOCK:
                        if not e:
                            return self.json(200, {'undone': True, 'host': t, 'list': snapshot()})
                        if m:
                            e = {'target': e['target'], 'ips': [], 'count': len(entry_prefixes(e))}
                        return self.json(200, {'entry': e, 'list': snapshot()})
                with LOCK:
                    if m:
                        if path == '/api/remove':
                            remove_target('set:' + m.group(1))
                            return self.json(200, snapshot())
                        e = add_set(m.group(1))
                        return self.json(200, {'entry': {'target': e['target'], 'ips': [], 'count': len(entry_prefixes(e))}, 'list': snapshot()})
                    t = host_name(raw)
                    if not t:
                        return self.json(400, {'error': 'Неверный адрес'})
                    if path == '/api/remove':
                        remove_target(t)
                        return self.json(200, snapshot())
                    if b.get('learn'):
                        return self.json(200, {'learned': add_learned(t, [i for i in (b.get('ips') or []) if is_ipv4(i)], False)})
                    if b.get('soft') and (find_exclude_site(t) or denied_host(t) or lock_reason(t)):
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
                with open(SELF, encoding='utf-8') as f:
                    compile(f.read(), SELF, 'exec')
                log('Файл обновлён, перезапускаюсь')
                os._exit(0)
        except (SyntaxError, ValueError) as ex:
            log('Новая версия с ошибками, остаюсь на старой: %s' % ex)
        except Exception as ex:
            log('Проверка новой версии: %s' % ex)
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
    # база стран нужна до маршрутов: из неё берётся набор "Все российские сайты"
    if os.path.exists(GEO_FILE):
        try:
            geo_load(GEO_FILE)
            update_ru_geo()
        except Exception as ex:
            log('База стран: %s' % ex)
    t1 = time.time()
    update_deny_ips()
    with LOCK:
        drop_google_entries()
        sync_routes()
    log('Запуск: база стран %d диапазонов %d мс, маршруты (%d) %d мс'
        % (len(GEO['codes']), (t1 - t0) * 1000, len(APPLIED), (time.time() - t1) * 1000))
    srv = Server(('127.0.0.1', PORT), Handler)
    threading.Thread(target=background, daemon=True).start()
    srv.serve_forever()


if __name__ == '__main__':
    PRIVATE_SET = RangeSet(PRIVATE_NETS)
    main()
