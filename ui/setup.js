'use strict';

const $ = (id) => document.getElementById(id);

async function api(path) {
  const r = await fetch(path, { headers: { 'X-Bypass': '1' } });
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
if (isMac) $('alt').textContent = 'Нажмите «Загрузить распакованное», затем Cmd+Shift+G, вставьте путь и нажмите Enter:';

$('other').hidden = /Chrome\//.test(navigator.userAgent);

for (const b of document.querySelectorAll('[data-copy]')) {
  b.onclick = async () => {
    const code = $(b.dataset.copy);
    try {
      await navigator.clipboard.writeText(code.textContent);
      b.textContent = 'Скопировано';
      setTimeout(() => { b.textContent = 'Скопировать'; }, 2000);
    } catch {
      getSelection().selectAllChildren(code);   // буфер недоступен: выделяем, останется Ctrl+C / Cmd+C
    }
  };
}

async function refresh() {
  const s = $('state');
  try {
    const d = await api('/api/list');
    const ru = d.entries.some((e) => e.target === 'set:rugeo');
    const vpn = d.zapret && d.zapret.vpn;
    s.className = 'sub ' + (vpn ? 'ok' : 'bad');
    s.textContent = (ru ? 'Российские сайты уже идут мимо VPN. ' : 'Помощник работает. ') +
      (vpn ? 'VPN включён.' : 'VPN сейчас выключен, включите его как обычно.');
  } catch {
    s.className = 'sub bad';
    s.textContent = 'Помощник не отвечает. Запустите команду установки ещё раз.';
  }
}
refresh();
setInterval(refresh, 5000);
