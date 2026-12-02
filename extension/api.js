'use strict';
// Общение с локальным помощником VPN-обхода (service.ps1 в папке программы).
const BYPASS_API = 'http://127.0.0.1:47800';

async function bypassApi(path, body) {
  const opt = body
    ? { method: 'POST', headers: { 'X-Bypass': '1', 'Content-Type': 'application/json' }, body: JSON.stringify(body) }
    : { headers: { 'X-Bypass': '1' } };
  let r;
  try {
    r = await fetch(BYPASS_API + path, opt);
  } catch {
    const e = new Error('Помощник VPN-обхода не запущен');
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
