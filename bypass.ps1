# VPN-обход: команды для консоли.
#   bypass.ps1 list
#   bypass.ps1 add <сайт|ссылка|IP|подсеть> [заметка]
#   bypass.ps1 add set:rugeo           - все российские сайты (по IP) мимо VPN
#   bypass.ps1 add set:ru | set:youtube | set:telegram   - готовые наборы подсетей
#   bypass.ps1 vpn <сайт|IP|подсеть> [заметка]  - наоборот: всегда через VPN (отмена - remove)
#   bypass.ps1 remove <сайт|IP|подсеть>
#   bypass.ps1 check <сайт|ссылка>     - открывается ли сайт и через что идёт
#   bypass.ps1 status <сайт>           - в обходе или нет
#   bypass.ps1 open                    - открыть страницу со списком
#   bypass.ps1 zapret [on "<.bat>"|off] - zapret сам выключается при VPN и включается без него
param(
    [Parameter(Position = 0)][string]$Command = 'list',
    [Parameter(Position = 1)][string]$Target,
    [Parameter(Position = 2, ValueFromRemainingArguments = $true)][string[]]$Note
)
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch {}
$Base = 'http://127.0.0.1:47800'
$Headers = @{ 'X-Bypass' = '1' }

function Invoke-Api([string]$method, [string]$path, $body) {
    $p = @{ Uri = "$Base$path"; Method = $method; Headers = $Headers; TimeoutSec = 30; UseBasicParsing = $true }
    if ($body) {
        $p.Body = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json $body -Compress))
        $p.ContentType = 'application/json; charset=utf-8'
    }
    try {
        $r = Invoke-WebRequest @p
        return ([Text.Encoding]::UTF8.GetString($r.RawContentStream.ToArray()) | ConvertFrom-Json)
    } catch [System.Net.WebException] {
        if ($_.Exception.Response) {
            $msg = $null
            try { $msg = ($_.ErrorDetails.Message | ConvertFrom-Json).error } catch {}
            if (-not $msg) { $msg = "код $([int]$_.Exception.Response.StatusCode)" }
            throw $msg
        }
        throw 'Помощник VPN-обхода не отвечает. Запустите install.ps1 (или задачу "VPN Bypass" в Планировщике).'
    }
}
function Show-List($snap) {
    if ($snap.gateway) { "Шлюз мимо VPN: $($snap.gateway.nextHop) ($($snap.gateway.alias))" } else { 'Шлюз мимо VPN не найден' }
    if ($snap.exclude) {
        'Всегда через VPN:'
        foreach ($x in $snap.exclude) { "  $($x.target)$(if ($x.note) { " - $($x.note)" })" }
    }
    if (-not $snap.entries) { 'Список пуст'; return }
    $snap.entries | ForEach-Object {
        [pscustomobject]@{
            'Адрес'   = if ($_.kind -eq 'set') { "$($_.title) ($($_.target))" } else { $_.target }
            'Работает' = if ($_.active) { 'да' } else { 'нет' }
            'IP'      = if ($_.kind -eq 'set') { "$($_.count) подсетей" } else { (@($_.ips) -join ', ') }
            'Заметка' = $_.note
        }
    } | Format-Table -AutoSize -Wrap | Out-String -Width 200
}
function Show-Check($c) {
    $state = if ($c.ok) { "ОТВЕЧАЕТ (код $($c.status), $($c.ms) мс)" } else { "НЕ ОТВЕЧАЕТ ($($c.error), $($c.ms) мс)" }
    "$($c.host): $state"
    foreach ($r in @($c.routes)) {
        $via = if ($r.direct) { 'мимо VPN' } else { "через $($r.via)" }
        "  $($r.ip) - $via"
    }
}

try {
switch ($Command.ToLowerInvariant()) {
    'list'   { Show-List (Invoke-Api GET '/api/list') }
    'add'    {
        if (-not $Target) { throw 'Укажите сайт: bypass.ps1 add example.ru' }
        $r = Invoke-Api POST '/api/add' @{ host = $Target; note = ($Note -join ' ') }
        if ($r.entry.count) { "Добавлен набор $($r.entry.target): $($r.entry.count) подсетей" }
        else { "Добавлено: $($r.entry.target) -> $(@($r.entry.ips) -join ', ')" }
    }
    'vpn'    {
        if (-not $Target) { throw 'Укажите сайт: bypass.ps1 vpn example.ru' }
        $r = Invoke-Api POST '/api/exclude' @{ host = $Target; note = ($Note -join ' ') }
        "Всегда через VPN: $($r.exclude.target)$(if ($r.exclude.ips) { " -> $(@($r.exclude.ips) -join ', ')" })"
    }
    'remove' {
        if (-not $Target) { throw 'Укажите сайт: bypass.ps1 remove example.ru' }
        $null = Invoke-Api POST '/api/remove' @{ host = $Target }
        "Убрано: $Target"
    }
    'check'  {
        if (-not $Target) { throw 'Укажите сайт: bypass.ps1 check example.ru' }
        Show-Check (Invoke-Api GET ('/api/check?host=' + [Uri]::EscapeDataString($Target)))
    }
    'status' {
        if (-not $Target) { throw 'Укажите сайт: bypass.ps1 status example.ru' }
        $s = Invoke-Api GET ('/api/status?host=' + [Uri]::EscapeDataString($Target))
        $set = if (-not $s.listed -and $s.inSet) { ' (набор "' + $s.inSet + '")' }
        if ($s.covered) { "$($s.host): в обходе VPN$set" }
        elseif ($s.excluded) { "$($s.host): всегда через VPN (так задано вами)" }
        else { "$($s.host): идёт через VPN" }
    }
    'open'   { Start-Process "$Base/" }
    'zapret' {
        # bypass.ps1 zapret                      - состояние
        # bypass.ps1 zapret on "<путь к .bat>"   - VPN вкл -> zapret выкл, VPN выкл -> запустить .bat
        # bypass.ps1 zapret off                  - не трогать zapret
        $z = switch ($Target) {
            'on'  {
                $b = @{ auto = $true }
                if ($Note) { $b.bat = ($Note -join ' ') }
                Invoke-Api POST '/api/zapret' $b
            }
            'off' { Invoke-Api POST '/api/zapret' @{ auto = $false } }
            default { Invoke-Api GET '/api/zapret' }
        }
        "Автопереключение zapret: $(if ($z.auto) { 'включено' } else { 'выключено' })"
        if ($z.bat) { "Стратегия: $($z.bat)" }
        "VPN сейчас: $(if ($z.vpn) { 'включён' } elseif ($z.vpn -eq $false) { 'выключен' } else { 'не понятно' }), zapret: $(if ($z.running) { 'работает' } else { 'не запущен' })"
    }
    default  { throw "Неизвестная команда: $Command. Есть: list, add, vpn, remove, check, status, open, zapret" }
}
} catch {
    Write-Host "Ошибка: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
