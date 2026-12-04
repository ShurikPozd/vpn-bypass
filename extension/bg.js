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
  const n = t ? failingHosts(t).length : 0;
  chrome.action.setBadgeBackgroundColor({ tabId, color: '#d9822b' }).catch(() => {});
  if (chrome.action.setBadgeTextColor) chrome.action.setBadgeTextColor({ tabId, color: '#ffffff' }).catch(() => {});
  chrome.action.setBadgeText({ tabId, text: n ? String(n) : '' }).catch(() => {});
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
let listed = [];
let listedAt = 0;
async function getListed() {
  if (Date.now() - listedAt < 60000) return listed;
  listedAt = Date.now();
  try {
    const s = await bypassApi('/api/list');
    listed = (s.entries || [])
      .filter((e) => !e.kind && /^[a-z]/i.test(e.target))
      .map((e) => ({ target: e.target, base: e.target.replace(/^www\./, ''), ips: new Set(e.ips || []) }));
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
    await bypassApi('/api/add', { host: e.target, ips: [ip] });
    e.ips.add(ip);
  } catch {
    // не вышло - попробуем при следующем запросе
  } finally {
    learning.delete(key);
  }
}

chrome.webRequest.onResponseStarted.addListener((d) => {
  ready.then(() => note(d, true));
  learnSubdomain(d.url, d.ip);
}, FILTER);

chrome.webRequest.onErrorOccurred.addListener((d) => {
  learnSubdomain(d.url, d.ip);
  if (!NET_ERRORS.has(d.error)) return;
  ready.then(() => note(d, false, d.error.replace('net::', '')));
}, FILTER);

chrome.tabs.onRemoved.addListener((tabId) => {
  ready.then(() => { delete tabs[tabId]; save(); });
});

// ---------- контекстное меню ----------
chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({ id: 'bypass-add', title: 'Добавить сайт в обход VPN', contexts: ['page', 'frame', 'action'] });
    chrome.contextMenus.create({ id: 'bypass-open', title: 'Открыть список обхода VPN', contexts: ['action'] });
    chrome.contextMenus.create({ id: 'bypass-link', title: 'Добавить сайт ссылки в обход VPN', contexts: ['link'] });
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

async function addTabHost(tab) {
  await ready;
  const host = hostOf(tab.pendingUrl) || hostOf(tab.url) || (tabs[tab.id] && tabs[tab.id].main);
  if (!host) throw new Error('На этой странице добавлять нечего');
  const t = tabs[tab.id];
  const ips = t && t.hosts[host] ? t.hosts[host].ips : [];
  const r = await bypassApi('/api/add', { host, ips });
  listedAt = 0;
  chrome.tabs.reload(tab.id, { bypassCache: true });
  return r;
}

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  if (info.menuItemId === 'bypass-open') {
    chrome.tabs.create({ url: BYPASS_API + '/', index: tab ? tab.index + 1 : undefined });
    return;
  }
  if (info.menuItemId === 'bypass-link') {
    // сайт из ссылки: страницу не перезагружаем, только отмечаем на значке
    const h = hostOf(info.linkUrl);
    try {
      if (!h) throw new Error('В этой ссылке нет сайта');
      await bypassApi('/api/add', { host: h });
      listedAt = 0;
      if (tab) flash(tab.id, '✓', '#a0f923');
    } catch (e) {
      await chrome.storage.session.set({ lastError: e.message });
      if (tab) flash(tab.id, '×', '#c7362f');
    }
    return;
  }
  if (info.menuItemId !== 'bypass-add' || !tab) return;
  try {
    await addTabHost(tab);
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
