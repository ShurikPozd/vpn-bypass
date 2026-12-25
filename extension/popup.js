'use strict';

const $ = (id) => document.getElementById(id);
let tab = null;
let host = null;
let tabState = null;

function show(id) {
  for (const s of ['loading', 'offline', 'nopage', 'site', 'others']) $(s).hidden = s !== id;
}
const NEVER = NEVER_HOSTS;
// имя сайта переносится после точек, а не посреди слова
function setHost(box, name) {
  box.replaceChildren(...String(name).split(/(?<=\.)/).flatMap((part, i) => (i ? [document.createElement('wbr'), part] : [part])));
}
// ошибки браузера и помощника простыми словами; сам код виден в подсказке
function errText(code) {
  const c = String(code || '');
  if (/^HTTP (403|451)/.test(c)) return 'сайт не пускает';
  if (/TIMED_OUT|Timeout/.test(c)) return 'сайт не ответил';
  if (/SSL|QUIC|HTTP2|SecureChannel/.test(c)) return 'сбой защищённого соединения';
  if (/RESET|CLOSED|ABORTED|EMPTY|Closed|Receive/.test(c)) return 'соединение оборвалось';
  if (/DNS|NameResolution/.test(c)) return 'такого адреса нет';
  if (/IPv6/.test(c)) return 'адрес только нового типа (IPv6)';
  return 'не удалось соединиться';
}
// Другие адреса этой страницы, которые идут через VPN.
// Те, что не загрузились, а если сам сайт уже мимо VPN, то и его собственные домены (из-за них
// сайт может "видеть" VPN, как Ozon). Чужие домены, которые грузятся, не предлагаем: это реклама,
// счётчики и службы Google, им место в VPN.
async function otherHosts(mainCovered) {
  if (!tabState) return [];
  const all = Object.entries(tabState.hosts)
    .filter(([name]) => name !== host && !NEVER.test(name) && !KEEP_IN_VPN.test(name))
    .map(([name, h]) => ({ name, ...h, failing: h.fail > 0 && h.ok === 0 }));
  const ips = [...new Set(all.flatMap((h) => h.ips))];
  let cov = {};
  if (ips.length) {
    try { cov = await bypassApi('/api/covered?ips=' + encodeURIComponent(ips.join(','))); } catch { cov = {}; }
  }
  return all
    .filter((h) => (h.ips.length ? h.ips.some((ip) => !cov[ip]) : h.failing))
    .filter((h) => h.failing || (mainCovered && sameBrand(h.name, host)))
    .sort((a, b) => (b.failing - a.failing) || ((b.ok + b.fail) - (a.ok + a.fail)))
    .slice(0, 8);
}
// reload: рядом с сообщением кнопка "Обновить" - перезагружает вкладку без кэша
function setResult(text, kind, reload) {
  const r = $('result');
  r.hidden = !text;
  r.className = 'result' + (kind ? ' ' + kind : '') + (reload ? ' with-btn' : '');
  const span = document.createElement('span');
  span.textContent = text || '';
  r.replaceChildren(span);
  if (reload) {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'btn small';
    b.textContent = 'Обновить';
    b.onclick = () => {
      chrome.tabs.reload(tab.id, { bypassCache: true });
      b.disabled = true;
      span.textContent = 'Страница обновляется';
    };
    r.append(b);
  }
}

async function refresh() {
  let status;
  const seen = tabState && tabState.hosts[host] && tabState.hosts[host].ips[0];
  try {
    status = await bypassApi('/api/status?host=' + encodeURIComponent(host) + (seen ? '&ip=' + encodeURIComponent(seen) : ''));
  } catch (e) {
    if (e.offline) { show('offline'); $('openList').hidden = true; return; }
    throw e;
  }
  show('site');
  setHost($('host'), host);
  const on = status.covered;
  const pill = $('pill');
  pill.className = 'pill ' + (on ? 'on' : 'off');
  pill.textContent = on ? 'Сейчас мимо VPN' : (status.ipv6only ? 'Только IPv6' : 'Сейчас через VPN');

  // IP, к которому подключился браузер, и его страна (база DB-IP в помощнике)
  const where = $('where');
  where.replaceChildren();
  if (status.ip) {
    const ip = document.createElement('span');
    ip.className = 'ip';
    ip.textContent = status.ip;
    where.append(ip);
    if (status.geo) {
      const country = document.createElement('span');
      country.className = 'country';
      const flag = document.createElement('img');
      flag.className = 'flag';
      flag.alt = status.geo.code;
      flag.src = 'flags/' + status.geo.code.toLowerCase() + '.svg';
      flag.onerror = () => flag.remove();
      const name = document.createElement('span');
      name.textContent = status.geo.name;
      country.append(flag, name);
      where.append(country);
    }
  }
  where.hidden = !status.ip;
  $('ruHint').hidden = !(status.geo && status.geo.code === 'RU' && !status.listed && !status.covered && !status.denied && !status.excluded);

  const t = $('toggle');
  // если кнопку нажимать нельзя - вместо неё строка-пояснение, "Проверить" на всю ширину
  let note = '';
  let noButton = false;
  if (status.denied) { note = 'Этот сайт всегда идёт через VPN'; noButton = true; }
  // Google и YouTube: нажимать нечего, иначе YouTube перестал бы открываться
  else if (status.locked) { note = on ? 'Общий адрес с поиском Google, он идёт мимо VPN' : status.locked; noButton = true; }
  else if (status.excluded) note = status.excludedAs && status.excludedAs !== host ? 'Вы держите в VPN сайт ' + status.excludedAs : 'Вы держите этот сайт в VPN';
  else if (!status.listed && status.ipv6only) { note = 'Мимо VPN не пустить: у сайта адрес только нового типа (IPv6)'; noButton = true; }
  else if (!status.listed && status.inSet) note = 'Входит в набор «' + status.inSet + '»';
  else if (!status.listed && status.covered) note = 'Мимо VPN из-за другой записи в списке (общий адрес)';
  $('setNote').textContent = note;
  $('setNote').hidden = !note;
  t.hidden = noButton;
  $('acts').classList.toggle('single', noButton);
  t.disabled = false;
  // remove - убрать свою запись; back - снять "всегда через VPN"; exclude - сайт мимо VPN
  // из-за набора или чужой записи: помощник вырежет его адреса и будет держать сайт в VPN
  // (своя запись при наборе тоже exclude: без неё сайт всё равно остался бы мимо VPN)
  let mode = 'add';
  if (status.excluded) mode = 'back';
  else if (status.listed && !status.inSet) mode = 'remove';
  else if (status.listed || status.covered) mode = 'exclude';
  // цвет и значок показывают, куда сайт пойдёт после нажатия: primary - мимо VPN, vpn - через VPN
  const [label, cls] = {
    add: ['Добавить в обход', 'btn primary'],
    back: ['Вернуть в обход', 'btn primary'],
    remove: ['Убрать из обхода', 'btn vpn'],
    exclude: ['Пустить через VPN', 'btn vpn'],
  }[mode];
  $('toggleText').textContent = label;
  t.className = cls;
  t.dataset.mode = mode;
  t.dataset.held = status.excludedAs || host;

  const main = tabState && tabState.hosts[host];
  $('mainErr').hidden = !(main && main.fail > 0 && main.ok === 0);
  if (!$('mainErr').hidden) {
    $('mainErr').textContent = 'Страница не загрузилась: ' + errText(main.error);
    $('mainErr').title = main.error || '';
  }

  if (isSearchPage(pageUrl())) showSearch(status.covered && host !== SEARCH_VPN);
  else renderOthers(status.covered);
}

const pageUrl = () => (tab && (tab.pendingUrl || tab.url)) || '';
// Страница поиска Google: вместо кнопки обхода переключатель. Другие домены страницы не предлагаем:
// они общие с YouTube.
function showSearch(direct) {
  setHost($('host'), 'Поиск Google');
  $('acts').hidden = true;
  $('others').hidden = true;
  $('search').hidden = false;
  paintSearch(direct, false);
  const abroad = new URL(pageUrl()).searchParams.get('gl') === SEARCH_COUNTRY;
  $('setNote').textContent = abroad ? 'Результаты как в США' : 'Результаты для России';
  $('setNote').hidden = !abroad && !direct;
  // страна сервера Google рядом со страной выдачи только путает
  $('where').hidden = true;
}
function paintSearch(direct, busy) {
  $('search').classList.toggle('busy', busy);
  for (const [id, on, cls] of [['searchRu', direct, 'primary'], ['searchVpn', !direct, 'vpn']]) {
    const b = $(id);
    b.className = on ? 'btn ' + cls : 'btn';
    b.setAttribute('aria-pressed', String(on));
    b.onclick = on || busy ? null : () => switchSearch(id === 'searchVpn');
  }
}
// страница открылась (или прошло 15 секунд: дальше ждать нет смысла)
function pageLoaded(tabId) {
  return new Promise((resolve) => {
    const done = () => { clearTimeout(timer); chrome.tabs.onUpdated.removeListener(onUpdate); resolve(); };
    const onUpdate = (id, info) => { if (id === tabId && info.status === 'complete') done(); };
    const timer = setTimeout(done, 15000);
    chrome.tabs.onUpdated.addListener(onUpdate);
  });
}
// Нажатая половина закрашивается сразу, окошко остаётся открытым и после загрузки показывает,
// как поиск идёт на самом деле.
async function switchSearch(toVpn) {
  setResult('');
  paintSearch(!toVpn, true);
  $('pill').className = 'pill wait';
  $('pill').textContent = 'Переключаю...';
  $('setNote').textContent = toVpn ? 'Результаты как в США' : 'Результаты для России';
  $('setNote').hidden = false;   // строка на месте - кнопки не прыгают
  let error = '';
  try {
    const loaded = pageLoaded(tab.id);
    await openSearch(tab, toVpn);
    await loaded;
    tab = await chrome.tabs.get(tab.id);
    host = hostOf(tab.pendingUrl) || hostOf(tab.url) || host;
    const r = await chrome.runtime.sendMessage({ type: 'tab', tabId: tab.id });
    tabState = r && r.state;
  } catch (e) {
    error = e.message;
  }
  try { await refresh(); } catch (e) { error = error || e.message; }
  if (error) setResult(error, 'bad');
}

async function addOthers(items, btns) {
  btns.forEach((b) => { b.disabled = true; });
  setResult('Добавляю и проверяю...');
  const done = [];
  const kept = [];
  let error = '';
  for (const h of items) {
    try {
      if (h.name === SEARCH_RU) await addSearchDirect();
      else {
        const r = await bypassApi('/api/add', { host: h.name, ips: h.ips, note: withNote(host), verify: true });
        if (r.undone) { kept.push(h.name); continue; }
      }
      await chrome.runtime.sendMessage({ type: 'forget', tabId: tab.id, host: h.name });
      tabState.hosts[h.name].fail = 0;
      done.push(h.name);
    } catch (e) {
      error = h.name + ': ' + e.message;
    }
  }
  const text = [done.length && 'Добавлено: ' + done.join(', ') + '. Обновите страницу.', kept.length && keptText(kept), error].filter(Boolean).join(' ');
  setResult(text, done.length ? 'ok' : 'bad', done.length > 0);
  renderOthers(lastCovered);
}

let lastCovered = false;
async function renderOthers(mainCovered) {
  lastCovered = !!mainCovered;
  const list = $('otherList');
  const items = await otherHosts(lastCovered);
  list.replaceChildren();
  $('others').hidden = items.length === 0;
  const all = $('othersAll');
  all.hidden = items.length < 2;
  all.onclick = () => addOthers(items, [all, ...list.querySelectorAll('button')]);
  for (const h of items) {
    const row = document.createElement('div');
    row.className = 'other';
    const text = document.createElement('div');
    const name = document.createElement('div');
    name.className = 'name';
    setHost(name, h.name);
    const why = document.createElement('div');
    why.className = 'why';
    why.textContent = h.failing ? errText(h.error) : 'через VPN';
    if (h.failing) why.title = h.error || '';
    if (!h.failing) why.className = 'why muted';
    text.append(name, why);
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'btn small';
    btn.textContent = 'В обход';
    btn.onclick = () => addOthers([h], [btn]);
    row.append(text, btn);
    list.append(row);
  }
}

$('toggle').onclick = async () => {
  const t = $('toggle');
  t.disabled = true;
  setResult({ add: 'Добавляю и проверяю...', back: 'Возвращаю и проверяю...' }[t.dataset.mode] || 'Секунду...');
  try {
    const ips = tabState && tabState.hosts[host] ? tabState.hosts[host].ips : [];
    if (t.dataset.mode === 'remove') {
      await bypassApi('/api/remove', { host });
      const gone = await removeCompanions(host);
      setResult('Убрано из обхода' + (gone.length ? ' вместе с ' + gone.join(', ') : ''), 'ok');
    } else if (t.dataset.mode === 'exclude') {
      await sendToVpn(tabState, host, ips);
      await removeCompanions(host);
      setResult('Готово: сайт всегда идёт через VPN', 'ok');
    } else if (t.dataset.mode === 'back') {
      // снимаем "всегда через VPN"; если набора для сайта нет - добавляем его в обход записью
      await bypassApi('/api/remove', { host: t.dataset.held });
      const s = await bypassApi('/api/status?host=' + encodeURIComponent(host) + (ips[0] ? '&ip=' + ips[0] : ''));
      if (!s.covered) await addSiteWithRelated(tabState, host, ips);
      setResult('Готово: сайт снова идёт мимо VPN', 'ok');
    } else {
      const r = await addSiteWithRelated(tabState, host, ips);
      for (const h of r.extra) {
        await chrome.runtime.sendMessage({ type: 'forget', tabId: tab.id, host: h });
        if (tabState.hosts[h]) tabState.hosts[h].fail = 0;
      }
      setResult('Добавлено: ' + [host, ...r.extra].join(', '), 'ok');
    }
    await chrome.runtime.sendMessage({ type: 'changed' });
    chrome.tabs.reload(tab.id, { bypassCache: true });
    await refresh();
  } catch (e) {
    await refresh().catch(() => {});   // показать, как сайт идёт на самом деле
    setResult(e.message, 'bad');
  } finally {
    t.disabled = false;
  }
};

$('check').onclick = async () => {
  const b = $('check');
  b.disabled = true;
  setResult('Проверяю...');
  try {
    const c = await bypassApi('/api/check?host=' + encodeURIComponent(host));
    const via = (c.routes || []).some((r) => r.direct) ? 'мимо VPN' : 'через VPN';
    setResult(c.ok
      ? 'Отвечает ' + via + ', ' + c.ms + ' мс'
      : 'Не отвечает ' + via + ': ' + errText(c.error), c.ok ? 'ok' : 'bad');
  } catch (e) {
    setResult(e.message, 'bad');
  } finally {
    b.disabled = false;
  }
};

$('ver').textContent = 'Версия ' + chrome.runtime.getManifest().version;

$('openList').onclick = () => {
  chrome.tabs.create({ url: BYPASS_API + '/', index: tab ? tab.index + 1 : undefined });
  window.close();
};

async function init() {
  show('loading');
  for (const id of ['openList', 'pill', 'acts']) $(id).hidden = false;
  // ?tab=<id> - для проверки попапа, открытого обычной вкладкой
  const forced = Number(new URLSearchParams(location.search).get('tab'));
  [tab] = forced ? [await chrome.tabs.get(forced)] : await chrome.tabs.query({ active: true, currentWindow: true });
  // пока страница грузится (или висит), адрес лежит в pendingUrl, а url пустой или старый
  host = tab ? (hostOf(tab.pendingUrl) || hostOf(tab.url)) : null;
  // сразу показываем, какой сайт проверяем, пока помощник отвечает
  if (host) setHost($('loadHost'), host);
  const r = await chrome.runtime.sendMessage({ type: 'tab', tabId: tab && tab.id });
  tabState = r && r.state;
  // запасной вариант: сайт, на который вкладка переходила (запомнил фон расширения)
  if (!host && tabState && tabState.main) {
    host = tabState.main;
    setHost($('loadHost'), host);
  }
  if (!host) { show('nopage'); return; }
  try {
    await refresh();
    if (r && r.lastError) setResult(r.lastError, 'bad');
  } catch (e) {
    show('site');
    setHost($('host'), host);
    // статуса нет (адрес без точки вроде http://router, сбой помощника): нажимать нечего, только текст ошибки
    $('pill').hidden = true;
    $('acts').hidden = true;
    setResult(e.message, 'bad');
  }
}
$('retry').onclick = init;
init();
