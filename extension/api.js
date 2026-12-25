'use strict';
// Общение с локальным помощником VPN-обхода (service.ps1 в папке программы).
const BYPASS_API = 'http://127.0.0.1:47800';

// обычный ответ приходит за доли секунды: 12 секунд тишины - помощник завис.
// Добавление и проверка сайта бывают дольше, их не обрываем.
async function bypassApi(path, body) {
  const opt = body
    ? { method: 'POST', headers: { 'X-Bypass': '1', 'Content-Type': 'application/json' }, body: JSON.stringify(body) }
    : { headers: { 'X-Bypass': '1' } };
  if (!body && !path.startsWith('/api/check')) opt.signal = AbortSignal.timeout(12000);
  let r;
  try {
    r = await fetch(BYPASS_API + path, opt);
  } catch {
    const e = new Error('Помощник не отвечает');
    e.offline = true;
    throw e;
  }
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || 'Ошибка ' + r.status);
  return data;
}

function hostOf(url) {
  try {
    const u = new URL(url);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    if (u.hostname === '127.0.0.1' || u.hostname === 'localhost') return null;
    return u.hostname.replace(/^\[|\]$/g, '');
  } catch {
    return null;
  }
}

// Адреса, которые никогда не пускаем мимо VPN (через них работает Claude).
const NEVER_HOSTS = /(^|\.)(anthropic\.com|claude\.ai|claude\.com)$/;

// Службы Google и Telegram: вместе с чужим сайтом их в обход не берём и не предлагаем. Адреса Google
// общие с YouTube, а YouTube и Telegram напрямую не работают.
const KEEP_IN_VPN = /(^|\.)(google(\.com?)?\.[a-z]{2,3}|gstatic\.com|googleapis\.com|googleusercontent\.com|ggpht\.com|googletagmanager\.com|google-analytics\.com|googleadservices\.com|googlesyndication\.com|doubleclick\.net|recaptcha\.net|youtube\.com|youtube-nocookie\.com|ytimg\.com|googlevideo\.com|telegram\.org|t\.me)$/;

// "Сайт" домена: последние две части имени (img.ozon.ru -> ozon.ru).
function siteOf(h) {
  return String(h || '').replace(/^www\./, '').split('.').slice(-2).join('.');
}

// Свой домен сайта, пусть и в другой зоне: static.aviasales.com для www.aviasales.ru
function sameBrand(a, b) {
  const x = siteOf(a).split('.')[0];
  const y = siteOf(b).split('.')[0];
  return x === y || (Math.min(x.length, y.length) >= 4 && (x.startsWith(y) || y.startsWith(x)));
}

// Что добавить в обход вместе с сайтом: адреса его поддоменов (идут в ту же запись)
// и чужие домены страницы, которые не загрузились (ошибка соединения или 403/451).
// Домены, которые через VPN грузятся нормально (реклама, счётчики), не трогаем.
function relatedHosts(state, host) {
  const sameIps = [];
  const other = [];
  if (!state || !state.hosts) return { sameIps, other };
  for (const [name, h] of Object.entries(state.hosts)) {
    if (name === host || NEVER_HOSTS.test(name) || (KEEP_IN_VPN.test(name) && siteOf(name) !== siteOf(host))) continue;
    const failing = h.fail > 0 && h.ok === 0;
    if (siteOf(name) === siteOf(host) && h.ips.length) sameIps.push(...h.ips);
    else if (failing) other.push({ name, ips: h.ips });
  }
  return { sameIps: [...new Set(sameIps)], other };
}

// Обратное добавление: сайт всегда идёт через VPN, даже если его адрес попал в обход
// через набор или чужую запись. Адреса его поддоменов уходят в ту же запись.
async function sendToVpn(state, host, ips) {
  // только сам сайт и его поддомены: seller.ozon.ru в VPN не должен утащить туда весь ozon.ru
  const base = host.replace(/^www\./, '');
  const own = Object.entries((state && state.hosts) || {})
    .filter(([name]) => name === base || name.endsWith('.' + base))
    .flatMap(([, h]) => h.ips);
  const r = await bypassApi('/api/exclude', { host, ips: [...new Set([...(ips || []), ...own])] });
  return r.exclude;
}

// ---------- поиск Google: российский или через VPN ----------
// Российский - www.google.com: его адреса в обходе. Через VPN - та же страница на ipv4.google.com:
// её адреса общие с другими службами Google и в обход не попадают, вход в аккаунт сохраняется.
// Одного VPN мало: страну выдачи Google берёт из аккаунта, поэтому её называет ещё и параметр gl.
const SEARCH_RU = 'www.google.com';
const SEARCH_VPN = 'ipv4.google.com';
const SEARCH_COUNTRY = 'us';
const SEARCH_KEEP = ['q', 'udm', 'tbm', 'tbs', 'hl', 'lr', 'safe'];

function isSearchPage(url) {
  try {
    const u = new URL(url);
    return (u.hostname === SEARCH_RU || u.hostname === SEARCH_VPN) && ['/', '/search', '/webhp', '/imghp'].includes(u.pathname);
  } catch {
    return false;
  }
}
// тот же запрос в другом поиске; служебные параметры прежней страницы не переносим
function searchLink(url, toVpn) {
  const from = new URL(url);
  const to = new URL('https://' + (toVpn ? SEARCH_VPN : SEARCH_RU) + from.pathname);
  for (const k of SEARCH_KEEP) if (from.searchParams.has(k)) to.searchParams.set(k, from.searchParams.get(k));
  if (toVpn) to.searchParams.set('gl', SEARCH_COUNTRY);
  return to.href;
}
// Поиск в обход - только отдельными IP. По имени www.google.com помощник и learnSubdomain
// собрали бы адреса всех служб Google, общие с YouTube, а он напрямую не работает.
async function addSearchDirect() {
  const status = (h) => bypassApi('/api/status?host=' + h);
  let s = await status(SEARCH_RU);
  if (s.excluded && /^(www\.)?google\.com$/.test(s.excludedAs)) {
    await bypassApi('/api/remove', { host: s.excludedAs });
    s = await status(SEARCH_RU);
  }
  if (s.covered) return;
  if (!(s.ips || []).length) throw new Error('Не удалось узнать адреса поиска Google');
  // добавляем только те адреса, что ещё идут через VPN: каждое добавление на Mac - около секунды
  const cov = await bypassApi('/api/covered?ips=' + encodeURIComponent(s.ips.join(',')));
  const youtube = (await status('www.youtube.com')).ips || [];
  const shared = s.ips.some((ip) => !cov[ip] && youtube.includes(ip));
  for (const ip of s.ips) if (!cov[ip] && !youtube.includes(ip)) await bypassApi('/api/add', { host: ip, note: 'Поиск Google' });
  if (shared) throw new Error('У поиска сейчас общий адрес с YouTube, мимо VPN его не пустить');
  if (!(await status(SEARCH_RU)).covered) throw new Error('Поиск пока идёт через VPN. Попробуйте ещё раз.');
}
async function openSearch(tab, toVpn) {
  if (!toVpn) await addSearchDirect();
  await chrome.tabs.update(tab.id, { url: searchLink(tab.pendingUrl || tab.url, toVpn) });
}

const keptText = (names) => 'Без VPN не ' + (names.length > 1 ? 'открываются' : 'открывается') + ': ' + names.join(', ') + '. Оставлено через VPN.';

// Домены, добавленные вместе с сайтом, помечены заметкой: видно, откуда они в списке,
// и вместе с сайтом они убираются.
const withNote = (host) => 'вместе с ' + host;
async function removeCompanions(host) {
  const { entries = [] } = await bypassApi('/api/list');
  const gone = entries.filter((e) => e.note === withNote(host)).map((e) => e.target);
  for (const h of gone) await bypassApi('/api/remove', { host: h });
  return gone;
}

// Добавить сайт и всё, что ему нужно. Возвращает запись сайта и имена добавленных доменов.
// verify: помощник сам проверяет, открывается ли сайт напрямую, и если нет - возвращает его в VPN.
async function addSiteWithRelated(state, host, ips, note, verify = true) {
  const rel = relatedHosts(state, host);
  const r = await bypassApi('/api/add', { host, ips: [...new Set([...(ips || []), ...rel.sameIps])], note, verify });
  if (r.undone) throw new Error(keptText([host]));
  const extra = [];
  for (const h of rel.other) {
    try {
      // soft: домены, которые вы сами держите в VPN, помощник пропустит
      const x = await bypassApi('/api/add', { host: h.name, ips: h.ips, soft: true, note: withNote(host), verify });
      if (!x.skipped && !x.undone) extra.push(h.name);
    } catch {
      // этот домен добавить нельзя (только IPv6, общий адрес) - не мешает остальным
    }
  }
  return { entry: r.entry, extra };
}
