'use strict';

const $ = (id) => document.getElementById(id);
const H = { 'X-Bypass': '1' };

const NO_HELPER = 'Помощник не отвечает';
// ждём ответа не дольше 12 секунд; добавление наборов и проверка сайта бывают дольше, их не обрываем
async function api(path, body) {
  const long = body || path.startsWith('/api/check');
  const opt = body
    ? { method: 'POST', headers: { ...H, 'Content-Type': 'application/json' }, body: JSON.stringify(body) }
    : { headers: H };
  if (!long) opt.signal = AbortSignal.timeout(12000);
  const slow = body && setTimeout(() => toast('Помощник ещё работает, подождите'), 12000);
  let r;
  try {
    r = await fetch(path, opt);
  } catch {
    throw new Error(NO_HELPER);
  } finally {
    clearTimeout(slow);
  }
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || 'Ошибка ' + r.status);
  return data;
}

// 1 подсеть, 2 подсети, 5 подсетей
function plural(n, one, few, many) {
  const d = n % 10, h = n % 100;
  const word = d === 1 && h !== 11 ? one : d >= 2 && d <= 4 && (h < 12 || h > 14) ? few : many;
  return n.toLocaleString('ru-RU') + '\u00a0' + word;
}
const subnets = (n) => plural(n, 'подсеть', 'подсети', 'подсетей');
// 2026-12-02 21:57 -> 02.12.2026, 21:57
const when = (t) => String(t).replace(/^(\d{4})-(\d\d)-(\d\d)\s*/, '$3.$2.$1, ').replace(/, $/, '');

let toastTimer = 0;
let toastMs = 0;
function hideToast() { clearTimeout(toastTimer); $('toast').hidden = true; }
function armToast() { clearTimeout(toastTimer); toastTimer = setTimeout(hideToast, toastMs); }
function toast(text, undo) {
  const t = $('toast');
  $('toastText').textContent = text;
  const b = $('toastUndo');
  b.hidden = !undo;
  b.onclick = undo ? async () => { hideToast(); await undo(); } : null;
  t.hidden = false;
  toastMs = undo ? 8000 : Math.max(3500, text.length * 70);   // длинное сообщение видно дольше
  armToast();
}
// пока на сообщение навели или стоят на его кнопке, оно не пропадает
$('toast').onmouseenter = () => clearTimeout(toastTimer);
$('toast').onmouseleave = armToast;
$('toast').addEventListener('focusin', () => clearTimeout(toastTimer));
$('toast').addEventListener('focusout', armToast);
document.addEventListener('keydown', (ev) => { if (ev.key === 'Escape') hideToast(); });

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
}

// имя сайта переносится после точек, а не посреди слова
function setHost(box, host) {
  box.replaceChildren(...host.split(/(?<=\.)/).flatMap((part, i) => (i ? [document.createElement('wbr'), part] : [part])));
}
const isNet = (t) => /^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(t);
const CHECK_ERRORS = {
  Timeout: 'сайт не ответил за 8 секунд',
  ConnectFailure: 'не удалось соединиться',
  SecureChannelFailure: 'сбой защищённого соединения',
  NameResolutionFailure: 'такого адреса нет',
  'имя не находится в DNS': 'такого адреса нет',
};
const COUNTRY = new Intl.DisplayNames('ru', { type: 'region' });
function countryName(code) { try { return COUNTRY.of(code); } catch { return code; } }

// ответ на "Проверить": отвечает ли сайт и как идёт; подробности по адресам - в подсказке
function checkText(c) {
  const routes = c.routes || [];
  const direct = routes.filter((r) => r.direct).length;
  const via = !routes.length ? '' : direct === routes.length ? ' мимо VPN' : direct ? ' частично мимо VPN' : ' через VPN';
  if (!c.ok) return 'Не отвечает' + via + ': ' + (CHECK_ERRORS[c.error] || 'соединение оборвалось');
  return 'Отвечает' + via + ', ' + c.ms + ' мс';
}

// Строка списка. Живёт, пока сайт в списке: при обновлении данных меняется только содержимое,
// поэтому ответ "Проверить", фокус и прокрутка остаются на месте.
function makeRow(vpn) {
  const row = el('div', 'row');
  const head = el('div');
  const name = el('div', 'name');
  const note = el('div', 'note');
  head.append(name, note);
  const ips = el('div', 'ips');
  const pill = el('span', 'pill');
  const acts = el('div', 'acts');
  const result = el('div', 'result');
  result.hidden = true;
  result.setAttribute('role', 'status');
  const chk = el('button', 'btn', 'Проверить');
  chk.type = 'button';
  const del = el('button', 'btn danger', 'Убрать');
  del.type = 'button';
  acts.append(chk, del);
  row.append(head, ips, pill, acts, result);

  let e = null;
  let json = '';
  const title = () => (e.kind === 'set' ? e.title : e.target);

  function addr(text, ip) {
    const s = el('span', 'addr', text);
    const code = e.geo && typeof e.geo === 'object' && e.geo[ip];
    if (code) {
      const cc = el('span', 'cc');
      cc.title = countryName(code);
      const flag = el('img', 'flag');
      flag.alt = '';
      flag.src = 'flags/' + code.toLowerCase() + '.svg';
      flag.onerror = () => flag.remove();
      cc.append(flag, code);
      s.append(cc);
    }
    return s;
  }
  function update(next) {
    const j = JSON.stringify(next);
    if (j === json) return;
    json = j;
    e = next;
    if (e.kind === 'set') name.textContent = e.title;
    else setHost(name, e.target);
    note.textContent = e.note || '';
    note.hidden = !e.note;
    const list = (Array.isArray(e.ips) ? e.ips : []).filter((x) => typeof x === 'string');
    if (e.kind === 'set') {
      ips.replaceChildren(el('span', 'addr kind', 'набор: ' + subnets(e.count)));
      if (e.updated) ips.append(el('span', 'addr kind', 'обновлён ' + when(e.updated)));
    } else if (list.length) ips.replaceChildren(...list.map((ip) => addr(ip, ip)));
    else {
      const one = addr(e.target.includes('/') ? 'вся подсеть' : 'один адрес', e.target.split('/')[0]);
      one.classList.add('kind');
      ips.replaceChildren(one);
    }
    const good = !vpn && e.active;
    pill.className = 'pill ' + (good ? 'on' : 'off');
    pill.textContent = vpn ? 'Через VPN' : good ? 'Работает' : 'Не работает';
    chk.hidden = e.kind !== 'set' && isNet(e.target);
  }

  chk.onclick = async () => {
    chk.disabled = true;
    result.hidden = false;
    result.className = 'result';
    result.title = '';
    result.textContent = 'Проверяю...';
    const slow = setTimeout(() => { result.textContent = 'Сайт долго не отвечает, жду ещё...'; }, 12000);
    try {
      const c = await api('/api/check?host=' + encodeURIComponent(e.kind === 'set' ? e.check : e.target));
      result.className = 'result ' + (c.ok ? 'ok' : 'bad');
      result.textContent = checkText(c);
      result.title = (c.routes || []).map((r) => r.ip + (r.direct ? ' мимо VPN' : ' через VPN')).join('\n');
    } catch (err) {
      result.className = 'result bad';
      result.textContent = err.message;
    } finally {
      clearTimeout(slow);
      chk.disabled = false;
    }
  };
  del.onclick = async () => {
    const gone = e;
    const label = title();
    const focused = document.activeElement === del;
    const near = row.nextElementSibling || row.previousElementSibling;
    del.disabled = true;
    try {
      render(await api('/api/remove', { host: gone.target }));
      // с клавиатуры: фокус переходит на соседнюю строку, а не в начало страницы
      if (focused) ((near && near.isConnected && near.querySelector('.btn.danger')) || $('addHost')).focus({ preventScroll: true });
      toast('Убрано: ' + label, async () => {
        try {
          const r = await api(vpn ? '/api/exclude' : '/api/add', { host: gone.target, note: gone.note || '', ips: gone.ips || [] });
          render(r.list);
          toast('Возвращено: ' + label);
        } catch (err) {
          toast(err.message);
        }
      });
    } catch (err) {
      toast(err.message);
    } finally {
      del.disabled = false;
    }
  };
  return { row, update };
}

const rows = new Map();   // ключ -> строка или заголовок группы
function render(snap) {
  lastJson = JSON.stringify(snap);
  $('retry').hidden = true;
  $('gw').className = 'sub';
  const gw = snap.gateway;
  $('gw').textContent = gw
    ? 'Сайты из списка идут мимо VPN через роутер ' + gw.nextHop + ' (' + gw.alias + ')'
    : 'Нет обычного подключения к интернету: сайты пока идут через VPN';

  const z = snap.zapret;
  $('zapret').hidden = !(z && z.auto);
  if (z && z.auto) {
    $('zapret').textContent = (z.vpn ? 'VPN включён: zapret выключен' : 'VPN выключен: zapret ' + (z.running ? 'работает' : 'запускается')) +
      ' (' + z.name + ', переключается сам)';
  }

  renderSets(snap.sets || []);

  // наборы первыми: в них тысячи адресов, а записи сайтов - дополнение к ним
  const all = snap.entries || [];
  const entries = [...all.filter((e) => e.kind === 'set'), ...all.filter((e) => e.kind !== 'set')];
  const viaVpn = snap.exclude || [];
  $('empty').hidden = entries.length + viaVpn.length > 0;

  const want = [];
  const take = (key, make) => {
    if (!rows.has(key)) rows.set(key, make());
    want.push(key);
    return rows.get(key);
  };
  const group = (text) => take('group ' + text, () => ({ row: el('h2', 'group', text) }));
  if (viaVpn.length) group('Всегда через VPN');
  for (const x of viaVpn) take('vpn ' + x.target, () => makeRow(true)).update(x);
  if (viaVpn.length && entries.length) group('Мимо VPN');
  for (const e of entries) take('direct ' + e.target, () => makeRow(false)).update(e);

  for (const [key, r] of rows) if (!want.includes(key)) { r.row.remove(); rows.delete(key); }
  // переставляем только то, что стоит не на своём месте: перестановка сбивает фокус
  let at = $('list').firstElementChild;
  for (const key of want) {
    const { row } = rows.get(key);
    if (row === at) at = at.nextElementSibling;
    else $('list').insertBefore(row, at);
  }
}

let lastJson = '';
async function load() {
  try {
    const snap = await api('/api/list');
    if (JSON.stringify(snap) !== lastJson) render(snap);
  } catch (err) {
    lastJson = '';   // связь вернётся - нарисуем заново, даже если список прежний
    $('gw').textContent = err.message;
    $('gw').className = 'sub bad';
    $('zapret').hidden = true;
    $('retry').hidden = false;
  }
}
$('retry').onclick = async () => {
  $('retry').disabled = true;
  $('gw').className = 'sub';
  $('gw').textContent = 'Подключаюсь к помощнику...';
  await load();
  $('retry').disabled = false;
};

$('addForm').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const host = $('addHost').value.trim();
  if (!host) return;
  const toVpn = ev.submitter && ev.submitter.value === 'vpn';
  const btns = [...ev.target.querySelectorAll('button')];
  btns.forEach((b) => { b.disabled = true; });
  toast(toVpn ? 'Добавляю...' : 'Добавляю и проверяю...');
  try {
    // verify: не открывается напрямую - помощник сам вернёт сайт в VPN
    const r = await api(toVpn ? '/api/exclude' : '/api/add', { host, note: $('addNote').value.trim(), verify: true });
    render(r.list);
    if (r.undone) { toast('Без VPN не открывается: ' + r.host + '. Оставлено через VPN.'); return; }
    $('addHost').value = '';
    $('addNote').value = '';
    toast(toVpn ? 'Всегда через VPN: ' + r.exclude.target : 'Добавлено: ' + r.entry.target);
  } catch (err) {
    toast(err.message);
  } finally {
    btns.forEach((b) => { b.disabled = false; });
  }
});

// готовые наборы подсетей
let setsKey = '';
function renderSets(sets) {
  const free = sets.filter((s) => !s.added);
  const key = JSON.stringify(free);
  if (key === setsKey) return;
  setsKey = key;
  $('sets').hidden = free.length === 0;
  $('setList').replaceChildren(...free.map((s) => {
    const b = $('setTpl').content.firstElementChild.cloneNode(true);
    const label = b.querySelector('span');
    label.textContent = s.title;
    b.onclick = async () => {
      b.disabled = true;
      label.textContent = 'Проверяю ' + s.title + '...';
      try {
        const r = await api('/api/add', { host: 'set:' + s.id, verify: true });
        render(r.list);
        if (r.undone) toast('Без VPN не открывается: ' + s.title + '. Оставлено через VPN.');
        else toast('Добавлено: ' + s.title + ', ' + subnets(r.entry.count));
      } catch (err) {
        toast(err.message);
      } finally {
        b.disabled = false;
        label.textContent = s.title;
      }
    };
    return b;
  }));
}

load();
setInterval(load, 30000);
