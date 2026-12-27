'use strict';
importScripts('api.js');

// ---------- само перезагружается при новой версии ----------
// Расширение стоит из папки ("распакованное"). Когда в manifest.json на диске
// появляется другая версия (её поднимают при каждой правке), оно перезапускается
// само, без кнопки "Обновить" на chrome://extensions. Из магазина - ничего не делает.
async function devAutoReload() {
  try {
    const self = await chrome.management.getSelf();
    if (self.installType !== 'development') return;
    const disk = await (await fetch(chrome.runtime.getURL('manifest.json'), { cache: 'no-store' })).json();
    if (disk && disk.version && disk.version !== chrome.runtime.getManifest().version) chrome.runtime.reload();
  } catch {
    // файл в процессе записи - проверим в следующий раз
  }
}
chrome.alarms.create('dev-reload', { periodInMinutes: 0.5 });
chrome.alarms.onAlarm.addListener((a) => { if (a.name === 'dev-reload') devAutoReload(); });
devAutoReload();

// Ошибки, похожие на "VPN не пускает": соединение не устанавливается или рвётся.
const NET_ERRORS = new Set([
  'net::ERR_CONNECTION_TIMED_OUT', 'net::ERR_TIMED_OUT', 'net::ERR_CONNECTION_RESET',
  'net::ERR_CONNECTION_CLOSED', 'net::ERR_CONNECTION_REFUSED', 'net::ERR_CONNECTION_ABORTED',
  'net::ERR_CONNECTION_FAILED', 'net::ERR_EMPTY_RESPONSE', 'net::ERR_SSL_PROTOCOL_ERROR',
  'net::ERR_QUIC_PROTOCOL_ERROR', 'net::ERR_HTTP2_PROTOCOL_ERROR', 'net::ERR_ADDRESS_UNREACHABLE',
  'net::ERR_NETWORK_ACCESS_DENIED',
]);
const FILTER = { urls: ['http://*/*', 'https://*/*'] };

// tabId -> { main, hosts: { host: { ips: [], ok, fail, error } } }
let tabs = {};
const ready = chrome.storage.session.get('tabs').then((v) => { tabs = v.tabs || {}; });
let saveTimer = 0;
function save() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => chrome.storage.session.set({ tabs }), 300);
}

function failingHosts(t) {
  return Object.entries(t.hosts).filter(([, h]) => h.fail > 0 && h.ok === 0).map(([name]) => name);
}

function updateBadge(tabId) {
  const t = tabs[tabId];
  if (t && t.auto && t.auto.length) { setBadge(tabId, '✓', '#a0f923'); return; }   // до обновления страницы
  const n = t ? failingHosts(t).length : 0;
  chrome.action.setBadgeBackgroundColor({ tabId, color: '#d9822b' }).catch(() => {});
  if (chrome.action.setBadgeTextColor) chrome.action.setBadgeTextColor({ tabId, color: '#ffffff' }).catch(() => {});
  chrome.action.setBadgeText({ tabId, text: n ? String(n) : '' }).catch(() => {});
}

function setBadge(tabId, text, color) {
  chrome.action.setBadgeBackgroundColor({ tabId, color }).catch(() => {});
  if (chrome.action.setBadgeTextColor) chrome.action.setBadgeTextColor({ tabId, color: color === '#a0f923' ? '#14210b' : '#ffffff' }).catch(() => {});
  chrome.action.setBadgeText({ tabId, text }).catch(() => {});
}

function note(details, ok, error) {
  if (details.tabId < 0) return;
  const host = hostOf(details.url);
  if (!host) return;
  const t = tabs[details.tabId] || (tabs[details.tabId] = { main: null, hosts: {} });
  const h = t.hosts[host] || (t.hosts[host] = { ips: [], ok: 0, fail: 0, error: null });
  if (details.ip && /^\d+\.\d+\.\d+\.\d+$/.test(details.ip) && !h.ips.includes(details.ip)) h.ips.push(details.ip);
  if (ok) h.ok++;
  else { h.fail++; h.error = error; }
  save();
  updateBadge(details.tabId);
}

chrome.webRequest.onBeforeRequest.addListener((d) => {
  if (d.tabId < 0 || d.type !== 'main_frame') return;
  ready.then(() => {
    tabs[d.tabId] = { main: hostOf(d.url), hosts: {} };
    save();
    updateBadge(d.tabId);
  });
}, FILTER);

// ---------- весь сайт: поддомены сайтов из списка добавляются сами ----------
// В списке ozon.ru -> браузер сходил на xapi.ozon.ru (другой сервер) -> его IP
// дописывается в запись ozon.ru, и следующие запросы идут мимо VPN.
// То же для сайтов "всегда через VPN": их новые адреса дописываются туда.
let listed = [];
let listedAt = 0;
async function getListed() {
  if (Date.now() - listedAt < 60000) return listed;
  listedAt = Date.now();
  try {
    const s = await bypassApi('/api/list');
    dropSearchDirect(s.entries).catch(() => {});
    const rows = (items, path) => (items || [])
      .filter((e) => !e.kind && !/^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(e.target))
      .map((e) => ({ target: e.target, base: e.target.replace(/^www\./, ''), ips: new Set(e.ips || []), path }));
    // самое точное имя первым: ozon.ru в обходе, а seller.ozon.ru может быть в VPN
    listed = [...rows(s.entries, '/api/add'), ...rows(s.exclude, '/api/exclude')]
      .sort((a, b) => b.base.length - a.base.length);
  } catch {
    // помощник не запущен - попробуем позже
  }
  return listed;
}
const learning = new Set();
async function learnSubdomain(url, ip) {
  if (!ip || !/^\d+\.\d+\.\d+\.\d+$/.test(ip)) return;
  const h = hostOf(url);
  if (!h) return;
  const list = await getListed();
  const e = list.find((x) => h === x.base || h.endsWith('.' + x.base));
  if (!e || e.ips.has(ip)) return;
  const key = e.target + ' ' + ip;
  if (learning.has(key)) return;
  learning.add(key);
  try {
    // learn: помощник только дополнит запись, но не вернёт ту, что вы уже убрали или перенесли
    const r = await bypassApi(e.path, { host: e.target, ips: [ip], learn: true });
    if (r.learned) e.ips.add(ip);
    else listedAt = 0;
  } catch {
    // не вышло - попробуем при следующем запросе
  } finally {
    learning.delete(key);
  }
}

// Некоторые CDN не рвут соединение, а отвечают зарубежному IP кодом 403/451 вместо картинки.
// Для содержимого страницы (не для запросов к API) это тоже "не загрузилось".
const BLOCK_CODES = new Set([403, 451]);
const BLOCK_TYPES = new Set(['main_frame', 'sub_frame', 'image', 'media', 'font', 'stylesheet', 'script']);

chrome.webRequest.onResponseStarted.addListener((d) => {
  const blocked = BLOCK_CODES.has(d.statusCode) && BLOCK_TYPES.has(d.type);
  ready.then(() => note(d, !blocked, blocked ? 'HTTP ' + d.statusCode : undefined));
  learnSubdomain(d.url, d.ip);
}, FILTER);

chrome.webRequest.onErrorOccurred.addListener((d) => {
  learnSubdomain(d.url, d.ip);
  if (!NET_ERRORS.has(d.error)) return;
  ready.then(() => note(d, false, d.error.replace('net::', '')));
  if (d.tabId < 0) return;
  if (d.type === 'main_frame') autoAdd(d.tabId, d.url, d.ip);
  else autoAddPart(d.tabId, d.url);
}, FILTER);

// ---------- российский сайт не открылся через VPN - добавляем сам ----------
// Сайт добавляется, только если: страница не открылась из-за ошибки соединения, шла через VPN,
// IP в России и вы не убирали сайт из обхода сами. Потом помощник проверяет сайт напрямую:
// отвечает - вкладка перезагружается, нет - запись убирается и час сайт не трогаем.
const AUTO_NOTE = 'добавлен сам: не открывался через VPN';
const autoBusy = new Set();
async function autoAdd(tabId, url, ip) {
  const host = hostOf(url);
  if (!host || NEVER_HOSTS.test(host) || /^\d+\.\d+\.\d+\.\d+$/.test(host) || autoBusy.has(host)) return;
  autoBusy.add(host);
  try {
    const { autoTried = {} } = await chrome.storage.local.get('autoTried');
    if (Date.now() - (autoTried[host] || 0) < 3600e3) return;
    autoTried[host] = Date.now();
    for (const k of Object.keys(autoTried)) if (Date.now() - autoTried[k] > 86400e3) delete autoTried[k];
    await chrome.storage.local.set({ autoTried });

    const seen = ip && /^\d+\.\d+\.\d+\.\d+$/.test(ip) ? ip : '';
    const s = await bypassApi('/api/status?host=' + encodeURIComponent(host) + (seen ? '&ip=' + seen : ''));
    if (s.listed || s.covered || s.excluded || s.denied || s.ipv6only) return;
    if (!s.geo || s.geo.code !== 'RU') return;

    await ready;
    const r = await addSiteWithRelated(tabs[tabId], host, seen ? [seen] : [], AUTO_NOTE, false);   // проверка своя, ниже
    listedAt = 0;
    // перезагружаем сразу, а проверка идёт параллельно: так страница открывается быстрее
    chrome.tabs.reload(tabId, { bypassCache: true }).catch(() => {});
    flash(tabId, '✓', '#a0f923');
    const c = await bypassApi('/api/check?host=' + encodeURIComponent(host));
    if (!c.ok) {
      // напрямую тоже не отвечает - дело не в VPN, убираем за собой
      await bypassApi('/api/remove', { host }).catch(() => {});
      for (const h of r.extra) await bypassApi('/api/remove', { host: h }).catch(() => {});
      listedAt = 0;
    }
  } catch {
    // помощник не запущен или сайт не добавить - страница просто остаётся с ошибкой
  } finally {
    autoBusy.delete(host);
  }
}

// ---------- сайт мимо VPN, а его картинки через VPN не грузятся - добавляем их сами ----------
// Только собственные домены сайта (cdn.lemanapro.ru у lemanapro.ru). Помощник проверяет домен напрямую:
// не отвечает - возвращает как было. Страницу не перезагружаем: на ней могли уже что-то заполнить.
async function autoAddPart(tabId, url) {
  await ready;
  const t = tabs[tabId];
  const host = hostOf(url);
  const main = t && t.main;
  if (!host || !main || host === main || autoBusy.has(host) || /^\d+\.\d+\.\d+\.\d+$/.test(host)) return;
  if (NEVER_HOSTS.test(host) || KEEP_IN_VPN.test(host) || !sameBrand(host, main)) return;
  autoBusy.add(host);
  try {
    const { autoTried = {} } = await chrome.storage.local.get('autoTried');
    if (Date.now() - (autoTried[host] || 0) < 3600e3) return;
    const status = (h) => bypassApi('/api/status?host=' + encodeURIComponent(h));
    if (!(await status(main)).covered) return;
    const s = await status(host);
    if (s.listed || s.covered || s.excluded || s.denied || s.locked || s.ipv6only) return;
    const { autoTried: fresh = {} } = await chrome.storage.local.get('autoTried');
    fresh[host] = Date.now();
    await chrome.storage.local.set({ autoTried: fresh });
    const ips = t.hosts[host] ? t.hosts[host].ips : [];
    const r = await bypassApi('/api/add', { host, ips, note: withNote(main), soft: true, verify: true });
    if (r.undone || r.skipped) return;
    listedAt = 0;
    if (tabs[tabId] !== t) return;   // страницу уже сменили
    (t.auto || (t.auto = [])).push(host);
    if (t.hosts[host]) t.hosts[host].fail = 0;
    save();
    updateBadge(tabId);
  } catch {
    // помощник не запущен - домен останется в окошке, его можно добавить кнопкой
  } finally {
    autoBusy.delete(host);
  }
}

chrome.tabs.onRemoved.addListener((tabId) => {
  ready.then(() => { delete tabs[tabId]; save(); });
});

// ---------- контекстное меню ----------
chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({ id: 'bypass-add', title: 'Добавить сайт в обход VPN', contexts: ['page', 'frame', 'action'] });
    chrome.contextMenus.create({ id: 'vpn-add', title: 'Пустить сайт через VPN', contexts: ['page', 'frame', 'action'] });
    chrome.contextMenus.create({ id: 'bypass-open', title: 'Открыть список обхода VPN', contexts: ['action'] });
    chrome.contextMenus.create({ id: 'bypass-link', title: 'Добавить сайт ссылки в обход VPN', contexts: ['link'] });
    chrome.contextMenus.create({ id: 'vpn-link', title: 'Пустить сайт ссылки через VPN', contexts: ['link'] });
  });
});

async function flash(tabId, text, color) {
  await chrome.action.setBadgeBackgroundColor({ tabId, color }).catch(() => {});
  if (chrome.action.setBadgeTextColor) {
    await chrome.action.setBadgeTextColor({ tabId, color: color === '#a0f923' ? '#14210b' : '#ffffff' }).catch(() => {});
  }
  await chrome.action.setBadgeText({ tabId, text }).catch(() => {});
  setTimeout(() => updateBadge(tabId), 4000);
}

// toVpn: обратное действие - не в обход, а всегда через VPN
async function addTabHost(tab, toVpn) {
  await ready;
  const host = hostOf(tab.pendingUrl) || hostOf(tab.url) || (tabs[tab.id] && tabs[tab.id].main);
  if (!host) throw new Error('На этой странице добавлять нечего');
  const t = tabs[tab.id];
  const ips = t && t.hosts[host] ? t.hosts[host].ips : [];
  const r = toVpn ? { extra: [], entry: await sendToVpn(t, host, ips) } : await addSiteWithRelated(t, host, ips);
  if (t) for (const h of r.extra) if (t.hosts[h]) t.hosts[h].fail = 0;
  listedAt = 0;
  chrome.tabs.reload(tab.id, { bypassCache: true });
  return r;
}

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  if (info.menuItemId === 'bypass-open') {
    chrome.tabs.create({ url: BYPASS_API + '/', index: tab ? tab.index + 1 : undefined });
    return;
  }
  if (info.menuItemId === 'bypass-link' || info.menuItemId === 'vpn-link') {
    // сайт из ссылки: страницу не перезагружаем, только отмечаем на значке
    const h = hostOf(info.linkUrl);
    try {
      if (!h) throw new Error('В этой ссылке нет сайта');
      const r = await bypassApi(info.menuItemId === 'vpn-link' ? '/api/exclude' : '/api/add', { host: h, verify: true });
      if (r.undone) throw new Error(keptText([h]));
      listedAt = 0;
      if (tab) flash(tab.id, '✓', '#a0f923');
    } catch (e) {
      await chrome.storage.session.set({ lastError: e.message });
      if (tab) flash(tab.id, '×', '#c7362f');
    }
    return;
  }
  if ((info.menuItemId !== 'bypass-add' && info.menuItemId !== 'vpn-add') || !tab) return;
  try {
    await addTabHost(tab, info.menuItemId === 'vpn-add');
    flash(tab.id, '✓', '#a0f923');
  } catch (e) {
    await chrome.storage.session.set({ lastError: e.message });
    flash(tab.id, '×', '#c7362f');
  }
});

// ---------- для попапа ----------
chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  if (msg.type === 'tab') {
    ready.then(async () => {
      const { lastError } = await chrome.storage.session.get('lastError');
      if (lastError) chrome.storage.session.remove('lastError');
      reply({ state: tabs[msg.tabId] || null, lastError: lastError || null });
    });
    return true;
  }
  if (msg.type === 'changed') {
    // в попапе поменяли список - перечитать его при следующем запросе
    listedAt = 0;
    reply({});
    return false;
  }
  if (msg.type === 'forget') {
    ready.then(() => {
      const t = tabs[msg.tabId];
      if (t && t.hosts[msg.host]) { t.hosts[msg.host].fail = 0; save(); updateBadge(msg.tabId); }
      reply({});
    });
    return true;
  }
  return false;
});
