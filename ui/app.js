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

// кнопка "Проверить": отвечает ли сайт и через что идёт, ответ пишется в строку под записью
function checkButton(host, result) {
  const chk = el('button', 'btn', 'Проверить');
  chk.type = 'button';
  chk.onclick = async () => {
    chk.disabled = true;
    result.hidden = false;
    result.className = 'result';
    result.textContent = 'Проверяю...';
    try {
      const c = await api('/api/check?host=' + encodeURIComponent(host));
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
  return chk;
}

// сайт "всегда через VPN": его адреса вырезаны из обхода, даже если входят в набор
function vpnRow(x) {
  const row = el('div', 'row');
  const name = el('div');
  name.append(el('div', 'name', x.target));
  if (x.note) name.append(el('div', 'note', x.note));
  const ips = el('div', 'ips');
  for (const ip of x.ips || []) ips.append(el('span', 'addr', ip));
  if (!(x.ips || []).length) ips.append(el('span', 'addr kind', x.target.includes('/') ? 'вся подсеть' : 'один адрес'));
  const pill = el('span', 'pill off', 'через VPN');
  const acts = el('div', 'acts');
  const result = el('div', 'result');
  result.hidden = true;
  if (!/^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(x.target)) acts.append(checkButton(x.target, result));
  const del = el('button', 'btn danger', 'Убрать');
  del.type = 'button';
  del.onclick = async () => {
    del.disabled = true;
    try {
      render(await api('/api/remove', { host: x.target }));
      toast('Убрано: ' + x.target, async () => {
        try {
          render((await api('/api/exclude', { host: x.target, ips: x.ips || [], note: x.note || '' })).list);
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
  row.append(name, ips, pill, acts, result);
  return row;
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
  // наборы первыми: в них тысячи адресов, а записи сайтов - дополнение к ним
  const all = snap.entries || [];
  const entries = [...all.filter((e) => e.kind === 'set'), ...all.filter((e) => e.kind !== 'set')];
  const viaVpn = snap.exclude || [];
  $('empty').hidden = entries.length + viaVpn.length > 0;

  if (viaVpn.length) {
    list.append(el('h2', 'group', 'Всегда через VPN'));
    for (const x of viaVpn) list.append(vpnRow(x));
    if (entries.length) list.append(el('h2', 'group', 'Мимо VPN'));
  }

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

    if (isName) acts.append(checkButton(checkHost, result));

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
  const toVpn = ev.submitter && ev.submitter.value === 'vpn';
  const btns = [...ev.target.querySelectorAll('button')];
  btns.forEach((b) => { b.disabled = true; });
  try {
    const r = await api(toVpn ? '/api/exclude' : '/api/add', { host, note: $('addNote').value.trim() });
    render(r.list);
    $('addHost').value = '';
    $('addNote').value = '';
    toast(toVpn ? 'Всегда через VPN: ' + r.exclude.target : 'Добавлено: ' + r.entry.target);
  } catch (err) {
    toast(err.message);
  } finally {
    btns.forEach((b) => { b.disabled = false; });
  }
});

load();
setInterval(load, 30000);

// готовые наборы подсетей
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
