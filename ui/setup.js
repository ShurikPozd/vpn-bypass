'use strict';

const $ = (id) => document.getElementById(id);

async function api(path) {
  const r = await fetch(path, { headers: { 'X-Bypass': '1' }, signal: AbortSignal.timeout(12000) });
  if (!r.ok) throw new Error('Ошибка ' + r.status);
  return r.json();
}

// куда get.sh и get.ps1 кладут расширение
const DIRS = {
  mac: '/Library/Application Support/vpn-bypass/extension',
  win: 'C:\\Program Files\\vpn-bypass\\extension',
};
const isMac = /Mac/.test(navigator.userAgent);
$('dir').textContent = isMac ? DIRS.mac : DIRS.win;
$('where').textContent = isMac ? 'Окно Finder с этой папкой уже открыто.' : 'Окно Проводника с этой папкой уже открыто.';
if (isMac) $('alt').innerHTML = 'Нажмите «Загрузить распакованное», затем <kbd>⇧</kbd> <kbd>⌘</kbd> <kbd>G</kbd>, вставьте путь и нажмите <kbd>Enter</kbd>:';

$('other').hidden = /Chrome\//.test(navigator.userAgent);

for (const b of document.querySelectorAll('[data-copy]')) {
  b.onclick = async () => {
    const code = $(b.dataset.copy);
    try {
      await navigator.clipboard.writeText(code.textContent);
      b.textContent = 'Скопировано';
    } catch {
      getSelection().selectAllChildren(code);   // буфер недоступен: выделяем, останется нажать клавиши
      b.innerHTML = isMac ? 'Нажмите <kbd>⌘</kbd> <kbd>C</kbd>' : 'Нажмите <kbd>Ctrl</kbd> <kbd>C</kbd>';
    }
    clearTimeout(b.timer);
    b.timer = setTimeout(() => { b.textContent = 'Скопировать'; }, 3000);
  };
}

function state(text, good) {
  const s = $('state');
  if (s.textContent !== text) s.textContent = text;
  s.className = 'sub ' + (good ? 'ok' : 'bad');
}
let busy = false;
async function refresh() {
  if (busy) return;
  busy = true;
  try {
    const d = await api('/api/list');
    const ru = d.entries.some((e) => e.target === 'set:rugeo');
    const vpn = d.zapret && d.zapret.vpn;
    state((ru ? 'Российские сайты уже идут мимо VPN. ' : 'Помощник работает. ') +
      (vpn ? 'VPN включён.' : 'VPN сейчас выключен, включите его как обычно.'), vpn);
  } catch {
    state('Помощник не отвечает. Запустите команду установки ещё раз.', false);
  } finally {
    busy = false;
  }
}
refresh();
setInterval(refresh, 5000);
