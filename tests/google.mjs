// Google не должен попадать мимо VPN: ни кнопкой, ни из меню, ни голым адресом. Иначе вместе с поиском
// мимо VPN уходит YouTube, и видео не грузятся (так было 27.12.2026).
// Запуск: node tests/google.mjs   Помощники настоящие, но маршруты и список компьютера не трогают.
import { spawn } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const here = dirname(fileURLToPath(import.meta.url));
const ext = join(here, "..", "extension");
const tmp = mkdtempSync(join(tmpdir(), "vpn-bypass-test-"));
const DNS = {
  "www.google.com": ["142.251.150.119"], "google.com": ["142.251.150.100"], "www.youtube.com": ["142.251.39.142"],
  "on-google.ru": ["216.239.32.21"], "mixed.ru": ["93.184.216.34", "142.251.150.121"], "shop.ru": ["93.184.216.40"],
};
// адреса из сетей Google: поиск, YouTube, серверы видео
const GOOGLE = ["142.251.150.119", "142.251.157.119", "74.125.100.202", "173.194.24.74", "172.217.131.166", "192.178.183.101", "209.85.226.100", "208.117.224.10"];
const num = (ip) => ip.split(".").reduce((a, x) => a * 256 + +x, 0);
const has = (list, ip) => list.some((p) => { const [a, l] = p.split("/"); const n = 2 ** (32 - (l ?? 32)); return Math.floor(num(a) / n) === Math.floor(num(ip) / n); });
const OLD = [
  { target: "142.251.150.119", note: "Поиск Google", added: "2026-12-25 17:28", ips: [] },
  { target: "142.251.0.0/16", note: "", added: "2026-12-25 17:28", ips: [] },
  { target: "old.ru", note: "", added: "2026-12-01 10:00", ips: ["93.184.216.50", "74.125.100.202"] },
  { target: "93.184.0.0/16", note: "", added: "2026-12-01 10:00", ips: [] },
];
let bad = 0;

async function run(name, port, start) {
  const ok = (what, pass, extra) => { if (!pass) bad++; console.log(`${pass ? "ok  " : "ПЛОХО"} ${name}: ${what}${pass ? "" : "  " + JSON.stringify(extra)}`); };
  const dir = join(tmp, name);
  mkdirSync(dir);
  writeFileSync(join(dir, "bypass.json"), JSON.stringify({ entries: OLD, exclude: [{ target: "www.youtube.com", note: "", added: "", ips: ["142.251.39.142"] }] }));
  const proc = start(port, dir);
  let err = "";
  proc.stderr.on("data", (d) => (err += d));
  const api = async (path, body) => {
    const r = await fetch(`http://127.0.0.1:${port}${path}`, { method: body ? "POST" : "GET", headers: { "X-Bypass": "1", "Content-Type": "application/json" }, body: body && JSON.stringify(body) });
    return { code: r.status, ...(await r.json()) };
  };
  try {
    for (let i = 0; ; i++) {
      try { await api("/api/list"); break; } catch { if (i > 150) throw new Error("помощник не запустился: " + err.slice(-600)); await new Promise((r) => setTimeout(r, 200)); }
    }
    const wanted = () => [].concat(JSON.parse(readFileSync(join(dir, "wanted.json"), "utf8").replace(/^\uFEFF/, "")));
    const targets = async () => (await api("/api/list")).entries.map((e) => e.target);
    const clean = () => GOOGLE.filter((ip) => has(wanted(), ip));

    ok("старые адреса Google убраны при запуске, чужие записи целы", (await targets()).sort().join() === "93.184.0.0/16,old.ru", await targets());
    ok("маршрутов к Google нет", !clean().length && has(wanted(), "93.184.216.50"), clean());

    for (const [what, body] of [
      ["голый адрес", {}], ["расширение 1.8.8", { note: "Поиск Google" }], ["с проверкой", { verify: true }], ["вместе с сайтом", { soft: true, verify: true }], ["дописать", { learn: true, ips: [GOOGLE[0]] }],
    ]) {
      const got = [];
      for (const ip of GOOGLE) { const r = await api("/api/add", { host: ip, ...body }); if (r.entry) got.push(ip); }
      ok(what, !got.length && !clean().length && (await targets()).length === 2, got);
    }
    const why = await api("/api/add", { host: GOOGLE[0] });
    ok("отказ объяснён", why.code === 400 && /YouTube/.test(why.error), why);
    for (const net of ["142.251.150.0/24", "142.250.0.0/16", "74.125.0.0/16", "192.178.0.0/16"]) ok("подсеть " + net, (await api("/api/add", { host: net })).code === 400);
    for (const h of ["www.google.com", "google.com", "www.youtube.com", "rr1---sn-a.googlevideo.com"]) ok("имя " + h, (await api("/api/add", { host: h, ips: [GOOGLE[0]] })).code === 400);
    ok("сайт на адресах Google", (await api("/api/add", { host: "on-google.ru" })).code === 400);
    const mixed = await api("/api/add", { host: "mixed.ru", ips: [GOOGLE[2]] });
    ok("у обычного сайта адреса Google отброшены", mixed.entry?.ips.join() === "93.184.216.34", mixed);
    await api("/api/add", { host: "mixed.ru", learn: true, ips: [GOOGLE[3], "93.184.216.35"] });
    ok("дописан только свой адрес", (await api("/api/status?host=mixed.ru")).entry.ips.join() === "93.184.216.34,93.184.216.35");
    ok("обычный адрес добавляется", (await api("/api/add", { host: "1.1.1.1" })).code === 200 && has(wanted(), "1.1.1.1"));
    ok("после всего маршрутов к Google нет", !clean().length, clean());

    // само расширение: меню на странице поиска и на ссылке, соединения со страницы, переключатель
    const menu = [], seen = [], opened = [];
    const ev = (list) => ({ addListener: (f) => list?.push(f) });
    const any = () => new Proxy(function () {}, { get: (t, k) => (k === "then" ? undefined : any()), apply: () => any() });
    const chrome = new Proxy({
      runtime: { getURL: (x) => x, getManifest: () => ({ version: "0" }), onInstalled: ev(), onMessage: ev(), onStartup: ev() },
      management: { getSelf: async () => ({ installType: "normal" }) },
      alarms: { create() {}, onAlarm: ev() },
      storage: { session: { get: async () => ({}), set: async () => {}, remove: async () => {} }, local: { get: async () => ({}), set: async () => {} } },
      contextMenus: { onClicked: ev(menu), removeAll() {}, create() {} },
      webRequest: { onBeforeRequest: ev(), onResponseStarted: ev(seen), onErrorOccurred: ev(seen) },
      tabs: { onRemoved: ev(), onUpdated: ev(), update: async (id, o) => void opened.push(o.url), reload: async () => {}, create: async () => {}, get: async () => ({}), query: async () => [] },
      action: { setBadgeBackgroundColor: async () => {}, setBadgeTextColor: async () => {}, setBadgeText: async () => {}, setTitle: async () => {} },
    }, { get: (t, k) => t[k] ?? any() });
    const ctx = vm.createContext({ chrome, URL, URLSearchParams, AbortSignal, console, setTimeout: () => 0, clearTimeout() {}, fetch: (u, o) => fetch(String(u).replace(":47800", ":" + port), o), importScripts() {} });
    for (const f of ["api.js", "bg.js"]) vm.runInContext(readFileSync(join(ext, f), "utf8"), ctx, { filename: f });
    const tab = { id: 1, index: 0, url: "https://www.google.com/search?q=1" };
    await menu[0]({ menuItemId: "bypass-add" }, tab);
    await menu[0]({ menuItemId: "bypass-link", linkUrl: "https://www.google.com/search?q=1" }, tab);
    await menu[0]({ menuItemId: "bypass-link", linkUrl: "https://142.251.150.119/" }, tab);
    for (const f of seen) f({ url: "https://www.google.com/x", ip: GOOGLE[0], tabId: 1, type: "xmlhttprequest", statusCode: 200, error: "net::ERR_ABORTED" });
    for (const abroad of [false, true]) await vm.runInContext("openSearch", ctx)(tab, abroad);
    await new Promise((r) => setTimeout(r, 400));
    ok("меню, ссылка, переключатель: Google не добавлен", !clean().length && !(await targets()).some((t) => /google|^142\./.test(t)), await targets());
    ok("переключатель меняет только страну", opened.join() === "https://www.google.com/search?q=1&gl=ru,https://www.google.com/search?q=1&gl=us", opened);

    // кто сам включил набор «YouTube и Google» (например, с zapret), тому Google мимо VPN можно
    await api("/api/add", { host: "set:youtube" });
    ok("с набором YouTube адрес принимается", (await api("/api/add", { host: GOOGLE[0] })).code === 200 && has(wanted(), GOOGLE[0]) && has(wanted(), "74.125.1.1"));
    await api("/api/remove", { host: "set:youtube" });
    ok("набор убрали: Google снова весь в VPN", !clean().length && !(await targets()).includes(GOOGLE[0]), await targets());
  } catch (e) {
    ok("тест дошёл до конца", false, String(e.stack || e) + err.slice(-300));
  } finally {
    proc.kill();
  }
}

const py = process.env.PYTHON || (process.platform === "win32" ? "python" : "python3");
const jobs = [run("Mac", 47911, (port, dir) => spawn(py, [join(here, "helper_mac.py"), port, dir, JSON.stringify(DNS)]))];
if (process.platform === "win32") {
  writeFileSync(join(tmp, "dns.json"), JSON.stringify(DNS));
  jobs.push(run("Windows", 47912, (port, dir) => spawn("powershell", ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", join(here, "helper_win.ps1"), "-Port", port, "-Dir", dir, "-DnsFile", join(tmp, "dns.json")])));
}
await Promise.all(jobs);
await new Promise((r) => setTimeout(r, 300));
try { rmSync(tmp, { recursive: true, force: true }); } catch { /* папку ещё держит Windows - уберёт система */ }
console.log(bad ? `не прошло: ${bad}` : "всё прошло");
process.exit(bad ? 1 : 0);
