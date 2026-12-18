'use strict';

const $ = (id) => document.getElementById(id);
const H = { 'X-Bypass': '1' };

async function api(path, body) {
  const opt = body
    ? { method: 'POST', headers: { ...H, 'Content-Type': 'application/json' }, body: JSON.stringify(body) }
    : { headers: H };
  const r = await fetch(path, opt);
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || 'Ошибка ' + r.status);
  return data;
}

let toastTimer = 0;
function toast(text, undo) {
  const t = $('toast');
  $('toastText').textContent = text;
  const b = $('toastUndo');
  b.hidden = !undo;
  b.onclick = undo ? async () => { t.hidden = true; await undo(); } : null;
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, undo ? 8000 : 3500);
}

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
}

function render(snap) {
  const gw = snap.gateway;
  $('gw').textContent = gw
    ? 'Сайты из списка идут мимо VPN через ' + gw.nextHop + ' (' + gw.alias + ')'
    : 'Не найдено обычное подключение к интернету, маршруты не прописаны';

  const z = snap.zapret;
  $('zapret').hidden = !(z && z.auto);
  if (z && z.auto) {
    $('zapret').textContent = (z.vpn ? 'VPN включён: zapret выключен' : 'VPN выключен: zapret ' + (z.running ? 'работает' : 'запускается')) +
      ' (' + z.name + ', переключается сам)';
  }

  renderSets(snap.sets || []);

  const list = $('list');
  list.replaceChildren();
  const entries = snap.entries || [];
  $('empty').hidden = entries.length > 0;

  for (const e of entries) {
    const row = el('div', 'row');

    const isSet = e.kind === 'set';
    const name = el('div');
    name.append(el('div', 'name', isSet ? e.title : e.target));
    if (e.note) name.append(el('div', 'note', e.note));

    const ips = el('div', 'ips');
    const ipList = Array.isArray(e.ips) ? e.ips.filter((x) => typeof x === 'string') : [];
    const geo = e.geo && typeof e.geo === 'object' ? e.geo : {};
    const withCc = (text, ip) => {
      const s = el('span', 'addr', text);
      if (geo[ip]) {
        const cc = el('span', 'cc');
        const flag = el('img', 'flag');
        flag.alt = '';
        flag.src = 'flags/' + geo[ip].toLowerCase() + '.svg';
        flag.onerror = () => flag.remove();
        cc.append(flag, geo[ip]);
        s.append(cc);
      }
      return s;
    };
    if (isSet) {
      ips.append(el('span', 'addr kind', 'набор: ' + e.count + ' подсетей'));
      if (e.updated) ips.append(el('span', 'addr kind', 'обновлён ' + e.updated));
    } else if (ipList.length) for (const ip of ipList) ips.append(withCc(ip, ip));
    else {
      const base = e.target.split('/')[0];
      const kind = withCc(e.target.includes('/') ? 'вся подсеть' : 'один адрес', base);
      kind.classList.add('kind');
      ips.append(kind);
    }

    const pill = el('span', 'pill ' + (e.active ? 'on' : 'off'), e.active ? 'работает' : 'нет маршрута');

    const acts = el('div', 'acts');
    const isName = isSet || !/^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(e.target);
    const checkHost = isSet ? e.check : e.target;
    const result = el('div', 'result');
    result.hidden = true;

    if (isName) {
      const chk = el('button', 'btn', 'Проверить');
      chk.type = 'button';
      chk.onclick = async () => {
        chk.disabled = true;
        result.hidden = false;
        result.className = 'result';
        result.textContent = 'Проверяю...';
        try {
          const c = await api('/api/check?host=' + encodeURIComponent(checkHost));
          const via = (c.routes || []).map((r) => r.ip + (r.direct ? ' мимо VPN' : ' через ' + (r.via || '?'))).join(', ');
          result.className = 'result ' + (c.ok ? 'ok' : 'bad');
          result.textContent = (c.ok ? 'Отвечает' + (c.status ? ' (код ' + c.status + ')' : '') : 'Не отвечает: ' + (c.error || '')) +
            ', ' + c.ms + ' мс' + (via ? '. ' + via : '');
        } catch (err) {
          result.className = 'result bad';
          result.textContent = err.message;
        } finally {
          chk.disabled = false;
        }
      };
      acts.append(chk);
    }

    const del = el('button', 'btn danger', 'Убрать');
    del.type = 'button';
    del.onclick = async () => {
      del.disabled = true;
      try {
        render(await api('/api/remove', { host: e.target }));
        toast('Убрано: ' + e.target, async () => {
          try {
            const r = await api('/api/add', { host: e.target, note: e.note || '', ips: e.ips || [] });
            render(r.list);
            toast('Вернул: ' + e.target);
          } catch (err) {
            toast(err.message);
          }
        });
      } catch (err) {
        del.disabled = false;
        toast(err.message);
      }
    };
    acts.append(del);

    row.append(name, ips, pill, acts, result);
    list.append(row);
  }

  // сайты, которые убрали из обхода, хотя их адрес был в чужой записи: держатся в VPN
  for (const x of snap.exclude || []) {
    const row = el('div', 'row');
    const name = el('div');
    name.append(el('div', 'name', x.target), el('div', 'note', 'Всегда через VPN'));
    const ips = el('div', 'ips');
    for (const ip of x.ips || []) ips.append(el('span', 'addr', ip));
    const pill = el('span', 'pill off', 'через VPN');
    const acts = el('div', 'acts');
    const del = el('button', 'btn', 'Снять');
    del.type = 'button';
    del.onclick = async () => {
      del.disabled = true;
      try {
        render(await api('/api/remove', { host: x.target }));
        toast('Снято: ' + x.target, async () => {
          try {
            render((await api('/api/exclude', { host: x.target, ips: x.ips || [] })).list);
            toast('Вернул: ' + x.target);
          } catch (err) {
            toast(err.message);
          }
        });
      } catch (err) {
        del.disabled = false;
        toast(err.message);
      }
    };
    acts.append(del);
    row.append(name, ips, pill, acts);
    list.append(row);
  }
  if ((snap.exclude || []).length) $('empty').hidden = true;
}

let lastJson = '';
async function load() {
  try {
    const snap = await api('/api/list');
    const json = JSON.stringify(snap);
    if (json === lastJson) return;
    lastJson = json;
    render(snap);
  } catch (err) {
    $('gw').textContent = 'Помощник не отвечает: ' + err.message;
  }
}

$('addForm').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const host = $('addHost').value.trim();
  if (!host) return;
  const btn = ev.target.querySelector('button');
  btn.disabled = true;
  try {
    const r = await api('/api/add', { host, note: $('addNote').value.trim() });
    render(r.list);
    $('addHost').value = '';
    $('addNote').value = '';
    toast('Добавлено: ' + r.entry.target);
  } catch (err) {
    toast(err.message);
  } finally {
    btn.disabled = false;
  }
});

load();
setInterval(load, 30000);

// готовые наборы подсетей (YouTube и Google, Telegram)
function renderSets(sets) {
  const box = $('sets');
  const list = $('setList');
  list.replaceChildren();
  const free = sets.filter((s) => !s.added);
  box.hidden = free.length === 0;
  for (const s of free) {
    const b = el('button', 'btn', '+ ' + s.title);
    b.type = 'button';
    b.onclick = async () => {
      b.disabled = true;
      b.textContent = 'Добавляю ' + s.title + '...';
      try {
        const r = await api('/api/add', { host: 'set:' + s.id });
        render(r.list);
        toast('Добавлено: ' + s.title + ', ' + r.entry.count + ' подсетей');
      } catch (err) {
        b.disabled = false;
        b.textContent = '+ ' + s.title;
        toast(err.message);
      }
    };
    list.append(b);
  }
}
