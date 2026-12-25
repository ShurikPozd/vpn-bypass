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

// "Сайт" домена: последние две части имени (img.ozon.ru -> ozon.ru).
function siteOf(h) {
  return String(h || '').replace(/^www\./, '').split('.').slice(-2).join('.');
}

// Что добавить в обход вместе с сайтом: адреса его поддоменов (идут в ту же запись)
// и чужие домены страницы, которые не загрузились (ошибка соединения или 403/451).
// Домены, которые через VPN грузятся нормально (реклама, счётчики), не трогаем.
function relatedHosts(state, host) {
  const sameIps = [];
  const other = [];
  if (!state || !state.hosts) return { sameIps, other };
  for (const [name, h] of Object.entries(state.hosts)) {
    if (name === host || NEVER_HOSTS.test(name)) continue;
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

// Добавить сайт и всё, что ему нужно. Возвращает запись сайта и имена добавленных доменов.
async function addSiteWithRelated(state, host, ips, note) {
  const rel = relatedHosts(state, host);
  const r = await bypassApi('/api/add', { host, ips: [...new Set([...(ips || []), ...rel.sameIps])], note });
  const extra = [];
  for (const h of rel.other) {
    try {
      // soft: домены, которые вы сами держите в VPN, помощник пропустит
      const x = await bypassApi('/api/add', { host: h.name, ips: h.ips, soft: true });
      if (!x.skipped) extra.push(h.name);
    } catch {
      // этот домен добавить нельзя (только IPv6, общий адрес) - не мешает остальным
    }
  }
  return { entry: r.entry, extra };
}
