# VPN-обход: фоновый помощник.
# Держит список сайтов, которые идут мимо VPN, и прописывает для них маршруты
# через основной шлюз (физический адаптер). Работает от SYSTEM (задача Планировщика),
# слушает только http://127.0.0.1:47800/.
param([int]$Port = 47800, [switch]$Cleanup)   # -Cleanup: убрать все свои маршруты и выйти (для uninstall.ps1)
# время файла запоминаем сразу, до загрузки: правка во время старта тоже вызовет перезапуск
$selfStamp = (Get-Item $PSCommandPath).LastWriteTimeUtc

$ErrorActionPreference = 'Stop'
$Root     = $PSScriptRoot
$DataFile = Join-Path $Root 'bypass.json'
$LogFile  = Join-Path $Root 'bypass.log'
$RoutesFile = Join-Path $Root 'routes.json'   # какие маршруты ставил помощник: чтобы после перезапуска убрать лишние
$UiDir    = Join-Path $Root 'ui'
$MaxIps   = 64

# Эти адреса никогда не пускаем мимо VPN: через них работает сам Claude.
$DenyHosts = @('anthropic.com', 'claude.ai', 'claude.com', 'anthropic.ai', 'claudeusercontent.com', 'clau.de')
$DenyProbe = @('api.anthropic.com', 'claude.ai', 'claude.com', 'statsig.anthropic.com', 'anthropic.com')

$mutex = New-Object System.Threading.Mutex($false, "Global\VpnBypassService$Port")
if ($Cleanup) {
    # помощника только что остановили: ждём, пока он отпустит мьютекс (или бросит его)
    try { if (-not $mutex.WaitOne(10000)) { throw 'Помощник ещё работает' } } catch [System.Threading.AbandonedMutexException] {}
} elseif (-not $mutex.WaitOne(0)) { exit 0 }
# Планировщик запускает задачи с пониженным приоритетом: на занятом компьютере загрузка
# базы стран тянулась до полуминуты, и всё это время помощник не отвечал.
try { [Diagnostics.Process]::GetCurrentProcess().PriorityClass = 'Normal' } catch {}

function Write-Log([string]$msg) {
    $line = '{0:yyyy-MM-dd HH:mm:ss} {1}' -f (Get-Date), $msg
    try {
        if ((Test-Path $LogFile) -and (Get-Item $LogFile).Length -gt 1MB) {
            Move-Item $LogFile "$LogFile.old" -Force
        }
        Add-Content -Path $LogFile -Value $line -Encoding UTF8
    } catch {}
}

# ---------- IPv4 helpers ----------
function ConvertTo-UInt32([string]$ip) {
    $b = ([System.Net.IPAddress]::Parse($ip)).GetAddressBytes()
    return [uint64]$b[0] * 16777216 + [uint64]$b[1] * 65536 + [uint64]$b[2] * 256 + [uint64]$b[3]
}
function Test-IPv4([string]$s) {
    if ($s -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { return $false }
    foreach ($p in $s.Split('.')) { if ([int]$p -gt 255) { return $false } }
    return $true
}
function Test-InPrefix([string]$ip, [string]$prefix) {
    $parts = $prefix.Split('/')
    $len = if ($parts.Count -gt 1) { [int]$parts[1] } else { 32 }
    if ($len -eq 0) { return $true }
    $mask = [uint64]4294967295 - ([uint64][math]::Pow(2, 32 - $len) - 1)
    return ((ConvertTo-UInt32 $ip) -band $mask) -eq ((ConvertTo-UInt32 $parts[0]) -band $mask)
}
$PrivateNets = @('0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16',
                 '172.16.0.0/12', '192.168.0.0/16', '224.0.0.0/3')
function Test-PublicIp([string]$ip) {
    if (-not (Test-IPv4 $ip)) { return $false }
    foreach ($n in $PrivateNets) { if (Test-InPrefix $ip $n) { return $false } }
    return $true
}

# ---------- hosts ----------
function Get-HostName([string]$s) {
    if (-not $s) { return $null }
    $s = $s.Trim().ToLowerInvariant()
    if ($s -match '^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$') { return $s }
    if ($s -match '^[a-z][a-z0-9+.-]*://') {
        try { $s = ([Uri]$s).Host } catch { return $null }
    }
    $s = ($s -split '[/?#]')[0]
    if ($s -match '^(.+):\d+$') { $s = $Matches[1] }
    $s = $s.TrimEnd('.')
    if ($s -match '^\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?$') { return $s }
    if ($s -notmatch '^[a-z0-9-]+(\.[a-z0-9-]+)+$' -and $s -notmatch '^xn--') {
        try { $s = (New-Object System.Globalization.IdnMapping).GetAscii($s) } catch { return $null }
        if ($s -notmatch '^[a-z0-9-]+(\.[a-z0-9-]+)+$') { return $null }
    }
    return $s
}
function Test-DeniedHost([string]$h) {
    foreach ($d in $DenyHosts) { if ($h -eq $d -or $h.EndsWith('.' + $d)) { return $true } }
    return $false
}
function Resolve-Host([string]$h) {
    try {
        return @(Resolve-DnsName -Name $h -Type A -DnsOnly -QuickTimeout -ErrorAction Stop |
            Where-Object { $_.Type -eq 'A' } | ForEach-Object { $_.IPAddress } | Select-Object -Unique)
    } catch { return @() }
}
# Общие адреса Cloudflare: на них сидят тысячи сайтов сразу (chatgpt.com, cdnjs, 24smi...).
# Если такой адрес попадёт в обход, мимо VPN пойдут и все эти сайты, поэтому по имени сайта их не берём.
$SharedIps = @('8.6.112.0', '8.47.69.0')
$script:DenyIps = @()
function Update-DenyIps {
    $ips = @()
    foreach ($h in $DenyProbe) { $ips += Resolve-Host $h }
    if ($ips.Count) { $script:DenyIps = @($ips | Select-Object -Unique) }
}

# ---------- data ----------
function Load-Data {
    if (Test-Path $DataFile) {
        try {
            $raw = [IO.File]::ReadAllText($DataFile, [Text.Encoding]::UTF8)
            $obj = $raw | ConvertFrom-Json
            $list = New-Object System.Collections.ArrayList
            foreach ($e in @($obj.entries)) {
                if (-not $e.target) { continue }
                [void]$list.Add([ordered]@{
                    target = [string]$e.target
                    note   = [string]$e.note
                    added  = [string]$e.added
                    ips    = @($e.ips | Where-Object { $_ -is [string] -and (Test-IPv4 $_) -and ($SharedIps -notcontains $_) })
                    prefixes = @($e.prefixes | Where-Object { $_ -is [string] -and $_ -match '^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$' })
                    updated  = [string]$e.updated
                })
            }
            return ,$list
        } catch { Write-Log "Не прочитал bypass.json: $_" }
    }
    return ,(New-Object System.Collections.ArrayList)
}
# Сайты, которые всегда идут через VPN, даже если их адрес попал в обход через другую запись
# (общий IP с другим сайтом, подсеть или набор).
function Load-Exclude {
    $list = New-Object System.Collections.ArrayList
    if (Test-Path $DataFile) {
        try {
            $obj = [IO.File]::ReadAllText($DataFile, [Text.Encoding]::UTF8) | ConvertFrom-Json
            foreach ($x in @($obj.exclude)) {
                if (-not $x.target) { continue }
                [void]$list.Add([ordered]@{
                    target = [string]$x.target
                    note   = [string]$x.note
                    added  = [string]$x.added
                    ips    = @($x.ips | Where-Object { $_ -is [string] -and (Test-IPv4 $_) })
                })
            }
        } catch {}
    }
    return ,$list
}
function Get-ExcludedPrefixes {
    return @($script:Exclude | ForEach-Object {
        if ($_.target -match '^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$') { $_.target }
        elseif (Test-IPv4 $_.target) { "$($_.target)/32" }
        else { $_.ips | ForEach-Object { "$_/32" } }
    } | Where-Object { $_ } | Select-Object -Unique)
}
function Find-Exclude([string]$target) {
    foreach ($x in $script:Exclude) { if ($x.target -eq $target) { return $x } }
    return $null
}
# запись "всегда через VPN", под которую попадает имя: само имя, вариант с www или сайт выше (m.site.ru -> site.ru)
function Get-SiteBase([string]$h) { return ($h -replace '^www\.', '') }
function Test-IsNet([string]$t) { return $t -match '^\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?$' }
function Find-ExcludeSite([string]$h) {
    $x = Find-Exclude $h
    if ($x -or (Test-IsNet $h)) { return $x }
    $best = $null
    foreach ($x in $script:Exclude) {
        if (Test-IsNet $x.target) { continue }
        $base = Get-SiteBase $x.target
        if (($h -eq $base -or $h.EndsWith(".$base")) -and (-not $best -or $base.Length -gt (Get-SiteBase $best.target).Length)) { $best = $x }
    }
    return $best
}
# Имена Google в обход не берём: их адреса общие с YouTube, а он напрямую не открывается.
# Набор "YouTube и Google" в списке значит, что YouTube работает и без VPN (например, с zapret).
$GoogleRe = '(^|\.)(google(\.com?)?\.[a-z]{2,3}|gstatic\.com|googleapis\.com|googleusercontent\.com|ggpht\.com|googletagmanager\.com|google-analytics\.com|googleadservices\.com|googlesyndication\.com|doubleclick\.net|recaptcha\.net|youtube\.com|youtube-nocookie\.com|youtu\.be|ytimg\.com|googlevideo\.com)$'
# Сети Google (goog.json без Google Cloud): поиск, YouTube и серверы видео. В обход они не попадают ни именем,
# ни адресом, ни подсетью, ни через чужой сайт или набор. Одного адреса поиска хватает, чтобы сломать YouTube:
# Chrome шлёт его запросы по соединению с www.google.com, YouTube видит российский адрес, и видео не грузятся.
$GoogleNets = @('64.15.112.0/20', '64.233.160.0/19', '66.102.0.0/20', '66.249.64.0/19', '70.32.128.0/19', '72.14.192.0/18',
               '74.125.0.0/16', '104.237.160.0/19', '108.170.192.0/18', '108.177.0.0/17', '142.250.0.0/15', '172.217.0.0/16',
               '172.253.0.0/16', '173.194.0.0/16', '192.178.0.0/15', '207.223.160.0/20', '208.65.152.0/22', '208.68.108.0/22',
               '208.81.188.0/22', '208.117.224.0/19', '209.85.128.0/17', '216.58.192.0/19', '216.73.80.0/20', '216.239.32.0/19',
               '216.252.220.0/22')
$script:GoogleIdx = $null
function Test-GoogleIp([string]$ip) {
    if (-not $script:GoogleIdx) { $script:GoogleIdx = New-Object VbRanges (,[string[]]$GoogleNets) }
    return $script:GoogleIdx.Has($ip)
}
# подсеть лежит в сетях Google или захватывает их
function Test-GoogleNet([string]$t) {
    if (Test-GoogleIp $t) { return $true }
    foreach ($g in $GoogleNets) { if (Test-InPrefix $g.Split('/')[0] $t) { return $true } }
    return $false
}
function Test-GoogleLocked { return -not (Find-Entry 'set:youtube') }
# адреса Google, которые остались в списке от прошлых версий
function Remove-GoogleEntries {
    if (-not (Test-GoogleLocked)) { return }
    $old = @($script:Entries | Where-Object { (Test-IsNet $_.target) -and (Test-GoogleIp $_.target) })
    if (-not $old.Count) { return }
    foreach ($e in $old) { $script:Entries.Remove($e) }
    Save-Data
    Write-Log "Адреса Google возвращены в VPN, иначе не грузится YouTube: $(@($old | ForEach-Object { $_.target }) -join ', ')"
}
function Get-LockReason([string]$h) {
    if (Test-IsNet $h) {
        if ((Test-GoogleLocked) -and (Test-GoogleNet $h)) { return 'Это адрес Google: если пустить его мимо VPN, не загрузятся видео на YouTube. Поэтому он остаётся в VPN' }
        return $null
    }
    if ($h -notmatch $GoogleRe -or (Find-Entry 'set:youtube') -or (Find-Entry $h)) { return $null }
    if ($h -match 'youtu|ytimg|googlevideo') { return 'YouTube напрямую не открывается, поэтому всегда идёт через VPN' }
    return 'Адреса Google общие с YouTube, а он напрямую не открывается. Поэтому Google остаётся в VPN'
}
function Save-Data {
    $obj = [ordered]@{ entries = @($script:Entries | ForEach-Object { $_ }); exclude = @($script:Exclude | ForEach-Object { $_ }) }
    $json = ConvertTo-Json $obj -Depth 6
    [IO.File]::WriteAllText($DataFile, $json, (New-Object System.Text.UTF8Encoding($false)))
}
function Find-Entry([string]$target) {
    foreach ($e in $script:Entries) { if ($e.target -eq $target) { return $e } }
    return $null
}
function Get-EntryPrefixes($e) {
    if ($e.target -eq 'set:rugeo') { return $script:RuGeo }
    if ($e.target -like 'set:*') { return @($e.prefixes) }
    if ($e.target -match '^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$') { return @($e.target) }
    if (Test-IPv4 $e.target) { return @("$($e.target)/32") }
    return @($e.ips | ForEach-Object { "$_/32" })
}
function Get-WantedPrefixes {
    $all = New-Object 'System.Collections.Generic.List[string]'
    foreach ($e in $script:Entries) { foreach ($p in @(Get-EntryPrefixes $e)) { if ($p) { $all.Add([string]$p) } } }
    $cut = @(Get-ExcludedPrefixes)
    if (Test-GoogleLocked) { $cut += $GoogleNets }
    # сайты "всегда через VPN" и Google вырезаем даже из подсетей и наборов; подсети с адресами Claude не берём вообще
    return [VbNet]::Wanted($all.ToArray(), [string[]]$cut, [string[]]@($script:DenyIps))
}

# ---------- routes ----------
function Get-IfAlias([int]$index) {
    foreach ($n in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        try { if ($n.GetIPProperties().GetIPv4Properties().Index -eq $index) { return $n.Name } } catch {}
    }
    return "интерфейс $index"
}
function Get-Gateway {
    $phys = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object Status -eq 'Up' | ForEach-Object ifIndex)
    $best = $null; $bestMetric = [int]::MaxValue
    foreach ($r in [VbRoutes]::Defaults()) {
        if ($phys -notcontains $r.IfIndex -or $r.NextHop -eq '0.0.0.0') { continue }
        $im = (Get-NetIPInterface -AddressFamily IPv4 -InterfaceIndex $r.IfIndex -ErrorAction SilentlyContinue).InterfaceMetric
        $m = [int]$r.Metric + [int]$im
        if ($m -lt $bestMetric) { $bestMetric = $m; $best = $r }
    }
    if ($best) {
        return [pscustomobject]@{ NextHop = $best.NextHop; IfIndex = $best.IfIndex; Alias = (Get-IfAlias $best.IfIndex) }
    }
    # Бывает, VPN-клиент убирает основной маршрут адаптера (0.0.0.0/0), оставляя свои маршруты
    # через роутер (10.0.0.0/8, 192.168.0.0/16, адрес VPN-сервера). Тогда роутер - самый частый
    # шлюз в маршрутах физического адаптера, лежащий в его же подсети.
    foreach ($if in $phys) {
        $addr = Get-NetIPAddress -AddressFamily IPv4 -InterfaceIndex $if -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $addr) { continue }
        $top = [VbRoutes]::TopHop($if, "$($addr.IPAddress)/$($addr.PrefixLength)")
        if ($top) { return [pscustomobject]@{ NextHop = $top; IfIndex = $if; Alias = (Get-IfAlias $if) } }
    }
    return $null
}

$script:Applied = @{}   # prefix -> "nexthop|ifIndex"
$script:Gw = $null
# быстрый поиск "этот IP уже мимо VPN": диапазоны из Applied, пересобираются при каждой их смене
$script:AppliedIdx = $null
$script:SetOkIdx = $null    # то же вместе с "всегда через VPN": набор с вырезанным сайтом всё равно работает
function Update-RouteIndex {
    [string[]]$a = @($script:Applied.Keys)
    $script:AppliedIdx = New-Object VbRanges (,$a)
    [string[]]$b = $a + @(Get-ExcludedPrefixes)
    $script:SetOkIdx = New-Object VbRanges (,$b)
}
function Load-Applied {
    if (Test-Path $RoutesFile) {
        try {
            foreach ($m in [regex]::Matches([IO.File]::ReadAllText($RoutesFile), '"([\d./]+)"\s*:\s*"([\d.]+\|\d+)"')) {
                $script:Applied[$m.Groups[1].Value] = $m.Groups[2].Value
            }
        } catch {}
    }
    Update-RouteIndex
}
# пишем руками: ConvertTo-Json на тысячах маршрутов работает секунды
function Save-Applied {
    try {
        $rows = foreach ($k in $script:Applied.Keys) { '"' + $k + '":"' + $script:Applied[$k] + '"' }
        [IO.File]::WriteAllText($RoutesFile, '{' + ($rows -join ",`n") + '}')
    } catch {}
}
function Write-RouteLog([string]$what, [string[]]$prefixes, [string]$tail) {
    if ($prefixes.Count -le 10) { foreach ($p in $prefixes) { Write-Log "Маршрут ${what}: $p$tail" } }
    else { Write-Log "Маршрутов ${what}о: $($prefixes.Count)$tail" }
}
# старые ручные "route -p" для адресов из списка: список теперь главный
function Clear-ManualRoutes($want) {
    foreach ($r in @(Get-NetRoute -AddressFamily IPv4 -PolicyStore PersistentStore -ErrorAction SilentlyContinue)) {
        if ($want.Contains([string]$r.DestinationPrefix) -and $r.NextHop -ne '0.0.0.0') {
            $r | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
            Write-Log "Убрана постоянная копия маршрута $($r.DestinationPrefix)"
        }
    }
    # то же для записей "route -p" без интерфейса (лежат прямо в реестре)
    $regKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\PersistentRoutes'
    try {
        foreach ($name in @((Get-Item $regKey -ErrorAction Stop).GetValueNames())) {
            $f = $name.Split(',')
            if ($f.Count -lt 3 -or -not (Test-IPv4 $f[0]) -or -not (Test-IPv4 $f[1])) { continue }
            $len = 0; foreach ($o in $f[1].Split('.')) { $len += ([Convert]::ToString([int]$o, 2) -replace '0').Length }
            if ($want.Contains("$($f[0])/$len") -and $f[2] -ne '0.0.0.0') {
                Remove-ItemProperty -Path $regKey -Name $name -ErrorAction SilentlyContinue
                Write-Log "Убрана запись реестра route -p: $name"
            }
        }
    } catch {}
}
$script:ManualChecked = $false
function Sync-Routes {
    $gw = Get-Gateway
    if (-not $gw) { Write-Log 'Нет основного шлюза, маршруты не трогаю'; return }
    $script:Gw = $gw
    $key = "$($gw.NextHop)|$($gw.IfIndex)"
    [string[]]$wanted = @(Get-WantedPrefixes)
    $want = New-Object 'System.Collections.Generic.HashSet[string]' (,$wanted)
    $have = [VbRoutes]::Have($gw.NextHop, $gw.IfIndex)
    # общие адреса Cloudflare мимо VPN не пускаем никогда, даже если маршрут остался с прошлого раза
    foreach ($s in $SharedIps) {
        if (-not $want.Contains("$s/32") -and $have.Contains("$s/32")) { $script:Applied["$s/32"] = $key }
    }

    # убрать лишние и те, что висят на старом шлюзе
    $drop = @{}
    foreach ($p in @($script:Applied.Keys)) {
        $v = $script:Applied[$p]
        if ($v -ne $key -or -not $want.Contains($p)) {
            if (-not $drop.ContainsKey($v)) { $drop[$v] = New-Object 'System.Collections.Generic.List[string]' }
            $drop[$v].Add($p)
            $script:Applied.Remove($p)
        }
    }
    foreach ($v in $drop.Keys) {
        $nh, $if = $v.Split('|')
        $list = $drop[$v].ToArray()
        $errs = @([VbRoutes]::Delete($list, $nh, [int]$if))
        # адаптер мог исчезнуть вместе со всеми маршрутами: тысячи строк в журнал не пишем
        foreach ($err in ($errs | Select-Object -First 10)) { Write-Log "Не убрал $err" }
        if ($errs.Count -gt 10) { Write-Log "Не убрано маршрутов: $($errs.Count)" }
        Write-RouteLog 'убран' $list ''
    }

    # добавить недостающие
    [string[]]$add = @(foreach ($p in $wanted) { if (-not $have.Contains($p)) { $p } })
    $new = $false
    foreach ($p in $wanted) { if (-not $script:Applied.ContainsKey($p)) { $script:Applied[$p] = $key; $new = $true } }
    if ($new -or $drop.Count) { Save-Applied }
    if ($add.Count) {
        $errs = @([VbRoutes]::Add($add, $gw.NextHop, $gw.IfIndex))
        foreach ($err in $errs) { $script:Applied.Remove($err.Split(' ')[0]) }
        foreach ($err in ($errs | Select-Object -First 10)) { Write-Log "Не добавил $err" }
        if ($errs.Count) { Write-Log "Не добавлено маршрутов: $($errs.Count)"; Save-Applied }
        if ($errs.Count -lt $add.Count) { Write-RouteLog 'добавлен' $add " -> $($gw.NextHop)" }
    }
    if ($add.Count -or -not $script:ManualChecked) { $script:ManualChecked = $true; Clear-ManualRoutes $want }
    Update-RouteIndex
}

# ---------- operations ----------
# адреса сайта вместе с www: example.ru и www.example.ru часто на разных серверах
function Resolve-Site([string]$h) {
    $found = @(Resolve-Host $h)
    if ($h.StartsWith('www.')) { $found += Resolve-Host $h.Substring(4) }
    elseif ($h.Split('.').Count -eq 2) { $found += Resolve-Host "www.$h" }
    return $found
}
# старые адреса + новые, не больше $MaxIps (выпадают самые старые)
function Join-Ips($old, $new) {
    $merged = @(@($old) + @($new) | Where-Object { $_ } | Select-Object -Unique)
    if ($merged.Count -gt $MaxIps) { $merged = $merged[($merged.Count - $MaxIps)..($merged.Count - 1)] }
    return ,$merged
}
function Add-Target([string]$target, [string[]]$extraIps, [string]$note) {
    if (Test-DeniedHost $target) { throw "Адреса Claude/Anthropic в обход добавлять нельзя" }
    $lock = Get-LockReason $target
    if ($lock) { throw $lock }
    $isNet = $target -match '^\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?$'
    if ($isNet) {
        $ipPart = $target.Split('/')[0]
        if (-not (Test-PublicIp $ipPart)) { throw "Это не внешний адрес: $target" }
        if ($target -match '/(\d+)$' -and ([int]$Matches[1] -lt 16 -or [int]$Matches[1] -gt 32)) {
            throw "Слишком широкая подсеть: $target (можно от /16 до /32)"
        }
        $asPrefix = if ($target.Contains('/')) { $target } else { "$target/32" }
        foreach ($d in $script:DenyIps) { if (Test-InPrefix $d $asPrefix) { throw "Там адреса Claude: $target" } }
    }
    $e = Find-Entry $target
    $isNew = -not $e
    if ($isNew) {
        $e = [ordered]@{ target = $target; note = $note; added = (Get-Date).ToString('yyyy-MM-dd HH:mm'); ips = @() }
        [void]$script:Entries.Add($e)
    } elseif ($note -and -not $e.note) { $e.note = $note }

    if (-not $isNet) {
        $found = @(Resolve-Site $target)
        $ips = @($found) + @($extraIps | Where-Object { $_ })
        $ips = @($ips | Where-Object { (Test-PublicIp $_) -and ($script:DenyIps -notcontains $_) -and ($SharedIps -notcontains $_) } | Select-Object -Unique)
        if (Test-GoogleLocked) {
            $own = @($ips | Where-Object { -not (Test-GoogleIp $_) })
            if ($ips.Count -and -not $own.Count -and -not $e.ips.Count) {
                if ($isNew) { $script:Entries.Remove($e) }
                throw "Сайт $target стоит на адресах Google, а они общие с YouTube. Поэтому он остаётся в VPN"
            }
            $ips = $own
        }
        if (-not $ips.Count -and -not $e.ips.Count -and @($found | Where-Object { $SharedIps -contains $_ }).Count) {
            if ($isNew) { $script:Entries.Remove($e) }
            throw "У $target только общие адреса Cloudflare: с ними мимо VPN пошли бы тысячи чужих сайтов"
        }
        if (-not $ips.Count -and -not $e.ips.Count) {
            if ($isNew) { $script:Entries.Remove($e) }
            if (Test-OnlyIpv6 $target) { throw "У $target только IPv6-адрес, а обход работает только для IPv4" }
            throw "Не удалось узнать адрес $target"
        }
        $e.ips = Join-Ips $e.ips $ips
    }
    # сам сайт был "всегда через VPN" - раз добавляют, это снимается
    foreach ($x in @($script:Exclude)) {
        if ($x.target -eq $target) { $script:Exclude.Remove($x); continue }
        if ($isNet) {
            # адрес добавили в обход явно: у сайта "всегда через VPN" его забираем
            if (-not (Test-IsNet $x.target)) { $x.ips = @($x.ips | Where-Object { $_ -ne $target }) }
            continue
        }
        if (Test-IsNet $x.target) { continue }
        $base = Get-SiteBase $x.target
        if ((Get-SiteBase $target) -eq $base) { $script:Exclude.Remove($x) }
        # поддомен сайта, который держат в VPN: сам сайт остаётся там, адреса поддомена отдаём в обход
        elseif ($target.EndsWith(".$base")) { $x.ips = @($x.ips | Where-Object { $e.ips -notcontains $_ }) }
    }
    Save-Data
    Sync-Routes
    Write-Log "Добавлено: $target ($(@($e.ips) -join ', '))"
    return $e
}
# Добавить и сразу проверить: не открывается напрямую, а через VPN открывается - возвращаем как было.
# Так случайное нажатие не ломает то, что без VPN не работает. Не отвечает ни так, ни так - запись
# остаётся: дело не в маршруте, решает пользователь.
function Add-Verified([string]$target, [string[]]$extraIps, [string]$note) {
    $isSet = $target -like 'set:*'
    $add = { if ($isSet) { Add-Set $target.Substring(4) } else { Add-Target $target $extraIps $note } }
    if ((Find-Entry $target) -or (Test-IsNet $target)) { return @{ entry = (& $add) } }
    $before = @($script:Exclude | ForEach-Object { [ordered]@{ target = $_.target; note = $_.note; added = $_.added; ips = @($_.ips) } })
    $e = & $add
    $probe = if ($isSet) { $SetDefs[$target.Substring(4)].check } else { $target }
    $c = Test-Site $probe 5000
    # у набора сайт для проверки может держаться в VPN отдельно: тогда его ответ ничего не доказывает
    if ($c.ok -and -not ($isSet -and @($c.routes | Where-Object { -not $_.direct }).Count)) { return @{ entry = $e } }
    $script:Entries.Remove($e)
    foreach ($b in $before) {
        $x = Find-Exclude $b.target
        if ($x) { $x.ips = @(@($x.ips) + @($b.ips) | Select-Object -Unique) } else { [void]$script:Exclude.Add($b) }
    }
    Save-Data
    Sync-Routes
    if ((Test-Site $probe 5000).ok) {
        Write-Log "Напрямую не открывается, возвращено в VPN: $target"
        return @{ undone = $true }
    }
    return @{ entry = (& $add) }
}
# Отправить сайт обратно в VPN, даже если его адрес в обходе из-за другой записи.
function Add-Exclude([string]$target, [string[]]$extraIps, [string]$note) {
    $isNet = $target -match '^\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?$'
    $ips = @()
    if ($isNet) {
        if (-not (Test-PublicIp $target.Split('/')[0])) { throw "Это не внешний адрес: $target" }
        if ($target -match '/(\d+)$' -and ([int]$Matches[1] -lt 16 -or [int]$Matches[1] -gt 32)) {
            throw "Слишком широкая подсеть: $target (можно от /16 до /32)"
        }
    } else {
        $ips = @(@(Resolve-Site $target) + @($extraIps | Where-Object { $_ }) | Where-Object { Test-PublicIp $_ } | Select-Object -Unique)
        # поиск Google добавлен отдельными адресами: карты или почта его из обхода не выбивают
        if ($target -match $GoogleRe -and $target -notmatch '^(www\.)?google\.com$') { $ips = @($ips | Where-Object { -not (Find-Entry $_) }) }
    }
    $x = Find-Exclude $target
    if (-not $isNet -and -not $ips.Count -and -not $x) { throw "Не удалось узнать адрес $target" }
    $removed = $false
    foreach ($e in @($script:Entries)) {
        if ($e.target -eq $target -or (-not $isNet -and (Get-SiteBase $e.target) -eq (Get-SiteBase $target))) { $script:Entries.Remove($e); $removed = $true }
    }
    if ($x) {
        $x.ips = Join-Ips $x.ips $ips
        if ($note -and -not $x.note) { $x.note = $note }
    } else {
        $x = [ordered]@{ target = $target; note = $note; added = (Get-Date).ToString('yyyy-MM-dd HH:mm'); ips = $ips }
        [void]$script:Exclude.Add($x)
    }
    Save-Data
    # адреса и так идут через VPN - тысячи маршрутов не перебираем
    if ($isNet -or $removed -or @($ips | Where-Object { $script:AppliedIdx.Has($_) }).Count) { Sync-Routes }
    Write-Log "Всегда через VPN: $target ($($ips -join ', '))"
    return $x
}
# Расширение увидело новый адрес сайта из списка. Только дополняет запись: если её уже убрали
# или перенесли в другой список, ничего не делает (список у расширения бывает минутной давности).
function Add-Learned([string]$target, [string[]]$newIps, [bool]$toVpn) {
    $x = if ($toVpn) { Find-Exclude $target } else { Find-Entry $target }
    if (-not $x -or $target -like 'set:*' -or (Test-IsNet $target)) { return $false }
    $new = @($newIps | Where-Object { $_ -and (Test-PublicIp $_) -and ($x.ips -notcontains $_) -and
        ($toVpn -or (($script:DenyIps -notcontains $_) -and ($SharedIps -notcontains $_) -and -not ((Test-GoogleLocked) -and (Test-GoogleIp $_)))) -and
        # Chrome шлёт запросы YouTube и по открытому соединению поиска Google: адрес, который
        # добавлен в обход явно, из-за этого в VPN не возвращаем
        -not ($toVpn -and (Find-Entry $_)) } | Select-Object -Unique)
    if (-not $new.Count) { return $true }
    $x.ips = Join-Ips $x.ips $new
    Save-Data
    # маршруты трогаем, только если адрес сейчас идёт не туда
    if (@($new | Where-Object { $script:AppliedIdx.Has($_) -eq $toVpn }).Count) { Sync-Routes }
    Write-Log "Новые адреса $target$(if ($toVpn) { ' (через VPN)' }): $($new -join ', ')"
    return $true
}
function Remove-Exclude([string]$target) {
    $x = Find-Exclude $target
    if (-not $x) { throw "Нет в списке: $target" }
    $script:Exclude.Remove($x)
    Save-Data
    Sync-Routes
    Write-Log "Снято 'всегда через VPN': $target"
}
function Remove-Target([string]$target) {
    $e = Find-Entry $target
    if (-not $e) {
        if (Find-Exclude $target) { Remove-Exclude $target; return }
        throw "Нет в списке: $target"
    }
    $script:Entries.Remove($e)
    Save-Data
    if ($target -eq 'set:youtube') { Remove-GoogleEntries }
    Sync-Routes
    Write-Log "Убрано: $target"
}
function Update-AllHosts {
    $changed = $false
    foreach ($e in @($script:Entries)) {
        if ($e.target -like 'set:*' -or $e.target -match '^\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?$') { continue }
        $new = @(Resolve-Host $e.target | Where-Object { (Test-PublicIp $_) -and ($e.ips -notcontains $_) -and ($script:DenyIps -notcontains $_) -and ($SharedIps -notcontains $_) -and -not ((Test-GoogleLocked) -and (Test-GoogleIp $_)) })
        if ($new.Count) {
            $e.ips = Join-Ips $e.ips $new; $changed = $true
            Write-Log "Новые адреса $($e.target): $($new -join ', ')"
        }
    }
    # у сайтов "всегда через VPN" адреса тоже меняются: без этого новый адрес ушёл бы мимо VPN с набором
    foreach ($x in @($script:Exclude)) {
        if ($x.target -match '^\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?$') { continue }
        $new = @(Resolve-Host $x.target | Where-Object { (Test-PublicIp $_) -and ($x.ips -notcontains $_) })
        if ($new.Count) {
            $x.ips = Join-Ips $x.ips $new; $changed = $true
            Write-Log "Новые адреса $($x.target) (через VPN): $($new -join ', ')"
        }
    }
    if ($changed) { Save-Data }
}

function Get-RouteKind([string]$ip) {
    $if = [VbRoutes]::BestIf($ip)
    if ($if -lt 0) { return [ordered]@{ ip = $ip; via = $null; direct = $false } }
    return [ordered]@{ ip = $ip; via = (Get-IfAlias $if); direct = [bool]($script:Gw -and $if -eq $script:Gw.IfIndex) }
}
function Test-Site([string]$h, [int]$ms = 8000) {
    $ips = @(Resolve-Host $h)
    $res = [ordered]@{ host = $h; ok = $false; status = $null; ms = $null; error = $null; routes = @($ips | Select-Object -First 4 | ForEach-Object { Get-RouteKind $_ }) }
    if (-not $ips.Count) {
        $res.error = if (Test-OnlyIpv6 $h) { 'у сайта только IPv6-адрес' } else { 'имя не находится в DNS' }
        return $res
    }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try {
        $req = [System.Net.HttpWebRequest]::Create("https://$h/")
        $req.Method = 'GET'; $req.Timeout = $ms; $req.ReadWriteTimeout = $ms
        $req.KeepAlive = $false   # каждая проверка - новое соединение: старое осталось бы на прежнем пути
        $req.AllowAutoRedirect = $false
        $req.UserAgent = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131 Safari/537.36'
        $resp = $req.GetResponse()
        $res.status = [int]$resp.StatusCode; $resp.Close(); $res.ok = $true
    } catch [System.Net.WebException] {
        $ex = $_.Exception
        if ($ex.Response) { $res.status = [int]$ex.Response.StatusCode; $ex.Response.Close(); $res.ok = $true }
        elseif ($ex.Status -eq 'TrustFailure') { $res.ok = $true; $res.error = 'ошибка сертификата' }
        else { $res.error = [string]$ex.Status }
    } catch { $res.error = $_.Exception.Message }
    $res.ms = [int]$sw.ElapsedMilliseconds
    return $res
}
function Test-OnlyIpv6([string]$h) {
    try {
        return [bool](Resolve-DnsName -Name $h -Type AAAA -DnsOnly -QuickTimeout -ErrorAction Stop | Where-Object { $_.Type -eq 'AAAA' })
    } catch { return $false }
}
function Get-HostStatus([string]$h, [string]$seenIp) {
    $e = Find-Entry $h
    $ips = @(if ($e -and @($e.ips).Count) { $e.ips } elseif (Test-IPv4 $h) { $h } else { Resolve-Host $h })
    $covered = $ips.Count -gt 0
    foreach ($ip in $ips) {
        if (-not $script:AppliedIdx.Has([string]$ip)) { $covered = $false; break }
    }
    $ip = if ($seenIp -and (Test-PublicIp $seenIp)) { $seenIp } elseif ($ips.Count) { [string]$ips[0] } else { $null }
    # "мимо VPN" считаем по своим маршрутам: быстро, без Find-NetRoute (он думает до 0,6 с)
    $direct = [bool]($ip -and $script:AppliedIdx.Has([string]$ip))
    $only6 = (-not $ips.Count) -and (Test-OnlyIpv6 $h)
    $x = Find-Exclude $h
    if (-not $x -and -not $e -and -not $covered) { $x = Find-ExcludeSite $h }
    return [ordered]@{ host = $h; listed = [bool]$e; covered = [bool]$covered; denied = (Test-DeniedHost $h); entry = $e; ips = $ips;
                       locked = (Get-LockReason $h); excluded = [bool]$x; excludedAs = $(if ($x) { $x.target } else { $null });
                       ip = $ip; geo = (Get-Geo $ip); direct = $direct; inSet = (Get-CoveringSet $ip); ipv6only = [bool]$only6 }
}

# ---------- страны по IP (база DB-IP Lite, CC BY 4.0, https://db-ip.com) ----------
$GeoDir  = Join-Path $Root 'geo'
$GeoFile = Join-Path $GeoDir 'dbip-country-lite.csv.gz'
if (-not ('VbGeo' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.IO.Compression;
using System.Collections.Generic;
public static class VbGeo {
    static uint[] starts = new uint[0];
    static uint[] ends = new uint[0];
    static string[] codes = new string[0];
    public static int Count { get { return starts.Length; } }
    static bool TryParse(string s, out uint v) {
        v = 0;
        var p = s.Trim().Trim('"').Split('.');
        if (p.Length != 4) return false;
        for (int i = 0; i < 4; i++) {
            uint b;
            if (!uint.TryParse(p[i], out b) || b > 255) return false;
            v = (v << 8) | b;
        }
        return true;
    }
    public static int Load(string path) {
        var s = new List<uint>(400000); var e = new List<uint>(400000); var c = new List<string>(400000);
        var pool = new Dictionary<string, string>();
        using (var fs = File.OpenRead(path))
        using (var gz = new GZipStream(fs, CompressionMode.Decompress))
        using (var r = new StreamReader(gz)) {
            string line;
            while ((line = r.ReadLine()) != null) {
                if (line.IndexOf(':') >= 0) continue;
                var f = line.Split(',');
                if (f.Length < 3) continue;
                uint a, b;
                if (!TryParse(f[0], out a) || !TryParse(f[1], out b) || b < a) continue;
                string code = f[2].Trim().Trim('"').ToUpperInvariant();
                if (code.Length != 2) continue;
                string pc;
                if (!pool.TryGetValue(code, out pc)) { pool[code] = code; pc = code; }
                s.Add(a); e.Add(b); c.Add(pc);
            }
        }
        if (s.Count < 100000) throw new InvalidDataException("в базе слишком мало диапазонов: " + s.Count);
        var sa = s.ToArray(); var idx = new int[sa.Length];
        for (int i = 0; i < idx.Length; i++) idx[i] = i;
        Array.Sort(sa, idx);
        var ea = new uint[idx.Length]; var ca = new string[idx.Length];
        for (int i = 0; i < idx.Length; i++) { ea[i] = e[idx[i]]; ca[i] = c[idx[i]]; }
        starts = sa; ends = ea; codes = ca;
        return sa.Length;
    }
    public static string Lookup(string ip) {
        uint v;
        if (ip == null || !TryParse(ip, out v) || starts.Length == 0) return null;
        int lo = 0, hi = starts.Length - 1;
        while (lo <= hi) { int mid = (lo + hi) >> 1; if (starts[mid] <= v) lo = mid + 1; else hi = mid - 1; }
        if (hi < 0 || v > ends[hi]) return null;
        return codes[hi] == "ZZ" ? null : codes[hi];
    }
    // все диапазоны страны строками "начало-конец"
    public static string[] Ranges(string code) {
        var res = new List<string>();
        for (int i = 0; i < codes.Length; i++) if (codes[i] == code) res.Add(starts[i] + "-" + ends[i]);
        return res.ToArray();
    }
}
'@
}
$CountryRu = @{
    RU = 'Россия'; BY = 'Беларусь'; UA = 'Украина'; KZ = 'Казахстан'; UZ = 'Узбекистан'; KG = 'Киргизия'; TJ = 'Таджикистан'
    TM = 'Туркмения'; AM = 'Армения'; AZ = 'Азербайджан'; GE = 'Грузия'; MD = 'Молдавия'; LV = 'Латвия'; LT = 'Литва'; EE = 'Эстония'
    FI = 'Финляндия'; SE = 'Швеция'; NO = 'Норвегия'; DK = 'Дания'; DE = 'Германия'; NL = 'Нидерланды'; BE = 'Бельгия'; LU = 'Люксембург'
    FR = 'Франция'; GB = 'Великобритания'; IE = 'Ирландия'; ES = 'Испания'; PT = 'Португалия'; IT = 'Италия'; CH = 'Швейцария'
    AT = 'Австрия'; PL = 'Польша'; CZ = 'Чехия'; SK = 'Словакия'; HU = 'Венгрия'; RO = 'Румыния'; BG = 'Болгария'; RS = 'Сербия'
    HR = 'Хорватия'; SI = 'Словения'; GR = 'Греция'; CY = 'Кипр'; TR = 'Турция'; IL = 'Израиль'; AE = 'ОАЭ'; SA = 'Саудовская Аравия'
    IR = 'Иран'; IN = 'Индия'; CN = 'Китай'; HK = 'Гонконг'; TW = 'Тайвань'; JP = 'Япония'; KR = 'Южная Корея'; SG = 'Сингапур'
    VN = 'Вьетнам'; TH = 'Таиланд'; ID = 'Индонезия'; MY = 'Малайзия'; AU = 'Австралия'; NZ = 'Новая Зеландия'; US = 'США'
    CA = 'Канада'; MX = 'Мексика'; BR = 'Бразилия'; AR = 'Аргентина'; CL = 'Чили'; ZA = 'ЮАР'; EG = 'Египет'; IS = 'Исландия'
    MN = 'Монголия'; RE = 'Реюньон'; EU = 'Евросоюз'; AP = 'Азия'
}
function Get-CountryName([string]$code) {
    if (-not $code) { return $null }
    if ($CountryRu.ContainsKey($code)) { return $CountryRu[$code] }
    try { return (New-Object Globalization.RegionInfo($code)).EnglishName } catch { return $code }
}
function Get-Geo([string]$ip) {
    if (-not $ip -or -not (Test-IPv4 $ip) -or [VbGeo]::Count -eq 0) { return $null }
    $code = [VbGeo]::Lookup($ip)
    if (-not $code) { return $null }
    return [ordered]@{ code = $code; name = (Get-CountryName $code) }
}
function Update-GeoDb {
    try {
        if (-not (Test-Path $GeoDir)) { New-Item -ItemType Directory -Path $GeoDir | Out-Null }
        $fresh = (Test-Path $GeoFile) -and ((Get-Item $GeoFile).LastWriteTime -gt (Get-Date).AddDays(-32))
        if (-not $fresh) {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            $tmp = "$GeoFile.part"
            foreach ($m in @((Get-Date), (Get-Date).AddMonths(-1))) {
                $url = 'https://download.db-ip.com/free/dbip-country-lite-{0:yyyy-MM}.csv.gz' -f $m
                try {
                    $wc = New-Object Net.WebClient
                    $wc.Headers['User-Agent'] = 'vpn-bypass/1.0'
                    $wc.DownloadFile($url, $tmp)
                    $n = [VbGeo]::Load($tmp)
                    Move-Item $tmp $GeoFile -Force
                    Write-Log "База стран обновлена ($n диапазонов): $url"
                    Update-RuGeo
                    if (Find-Entry 'set:rugeo') { Sync-Routes }
                    return
                } catch {
                    Write-Log "База стран: не скачал $url ($($_.Exception.Message))"
                    Remove-Item $tmp -ErrorAction SilentlyContinue
                }
            }
        }
        if ([VbGeo]::Count -eq 0 -and (Test-Path $GeoFile)) {
            $n = [VbGeo]::Load($GeoFile)
            Write-Log "База стран загружена: $n диапазонов"
            Update-RuGeo
            if (Find-Entry 'set:rugeo') { Sync-Routes }
        }
    } catch { Write-Log "База стран: $($_.Exception.Message)" }
}

# ---------- все российские IP (набор set:rugeo) ----------
# Подсети России берутся из базы стран и в bypass.json не пишутся: их около 13 тысяч.
# Куски Cloudflare и Google база тоже местами считает Россией, но это узлы зарубежных
# сайтов, им место в VPN. Плюс частные сети - на всякий случай.
$NotRuNets = @('173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18', '108.162.192.0/18',
               '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
               '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22', '8.0.0.0/8', '138.249.126.0/24', '144.124.223.0/24',
               '34.64.0.0/10', '64.233.160.0/19', '66.102.0.0/20', '66.249.64.0/19', '72.14.192.0/18', '74.125.0.0/16',
               '108.177.0.0/17', '142.250.0.0/15', '172.217.0.0/16', '172.253.0.0/16', '173.194.0.0/16', '209.85.128.0/17',
               '216.58.192.0/19', '216.239.32.0/19') + $PrivateNets
$script:RuGeo = [string[]]@()
function Update-RuGeo {
    if ([VbGeo]::Count -eq 0) { return }
    [string[]]$r = [VbNet]::Subtract([VbGeo]::Ranges('RU'), [string[]]$NotRuNets)
    # защита от битой базы: у России десятки миллионов адресов
    if ($r.Count -lt 1000) { Write-Log "База стран: для России только $($r.Count) подсетей, оставляю прежние"; return }
    $script:RuGeo = $r
    $script:SetIdx.Remove('set:rugeo')
}

# ---------- наборы подсетей (YouTube/Google, Telegram) ----------
if (-not ('VbNet' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Net;
using System.Runtime.InteropServices;
using System.Threading;
public static class VbNet {
    static bool TryIp(string s, out ulong v) {
        v = 0;
        var p = s.Trim().Split('.');
        if (p.Length != 4) return false;
        for (int i = 0; i < 4; i++) { uint b; if (!uint.TryParse(p[i], out b) || b > 255) return false; v = (v << 8) | b; }
        return true;
    }
    public static bool TryCidr(string c, out ulong start, out ulong end) {
        start = end = 0;
        if (c == null) return false;
        int dash = c.IndexOf('-');
        if (dash > 0) return ulong.TryParse(c.Substring(0, dash), out start) && ulong.TryParse(c.Substring(dash + 1), out end) && end >= start;
        var parts = c.Trim().Split('/');
        ulong ip; int len = 32;
        if (!TryIp(parts[0], out ip)) return false;
        if (parts.Length > 1 && (!int.TryParse(parts[1], out len) || len < 0 || len > 32)) return false;
        ulong size = 1UL << (32 - len);
        start = ip & ~(size - 1) & 0xFFFFFFFFUL;
        end = start + size - 1;
        return true;
    }
    static string Text(ulong s, int len) {
        return string.Format("{0}.{1}.{2}.{3}/{4}", (s >> 24) & 255, (s >> 16) & 255, (s >> 8) & 255, s & 255, len);
    }
    static List<ulong[]> Merge(List<ulong[]> list) {
        list.Sort((a, b) => a[0].CompareTo(b[0]));
        var res = new List<ulong[]>();
        foreach (var r in list) {
            if (res.Count > 0 && r[0] <= res[res.Count - 1][1] + 1) { if (r[1] > res[res.Count - 1][1]) res[res.Count - 1][1] = r[1]; }
            else res.Add(new[] { r[0], r[1] });
        }
        return res;
    }
    public static List<ulong[]> ToRanges(string[] cidrs) {
        var l = new List<ulong[]>();
        foreach (var c in cidrs) { ulong s, e; if (TryCidr(c, out s, out e)) l.Add(new[] { s, e }); }
        return Merge(l);
    }
    public static string[] Subtract(string[] include, string[] exclude) {
        var inc = ToRanges(include); var exc = ToRanges(exclude ?? new string[0]);
        var res = new List<ulong[]>();
        int from = 0;
        foreach (var r in inc) {
            ulong s = r[0], e = r[1]; bool alive = true;
            while (from < exc.Count && exc[from][1] < s) from++;
            for (int k = from; k < exc.Count && alive && exc[k][0] <= e; k++) {
                var x = exc[k];
                if (x[0] > s) res.Add(new[] { s, x[0] - 1 });
                if (x[1] >= e) alive = false; else s = x[1] + 1;
            }
            if (alive) res.Add(new[] { s, e });
        }
        var outList = new List<string>();
        foreach (var r in Merge(res)) {
            ulong s = r[0], e = r[1];
            while (s <= e) {
                ulong size = s == 0 ? (1UL << 32) : (s & (~s + 1));
                while (s + size - 1 > e) size >>= 1;
                int len = 32; ulong t = size; while (t > 1) { t >>= 1; len--; }
                outList.Add(Text(s, len));
                s += size;
            }
        }
        return outList.ToArray();
    }
    // какие маршруты нужны: всё из списка без повторов, минус "всегда через VPN" и подсети с адресами Claude
    public static string[] Wanted(string[] all, string[] exclude, string[] denyIps) {
        var ex = new VbRanges(exclude); var deny = new VbRanges(denyIps);
        var seen = new HashSet<string>(); var keep = new List<string>(); var hit = new List<string>();
        foreach (var c in all) {
            ulong s, e;
            if (!TryCidr(c, out s, out e)) continue;
            int len = 32; ulong size = e - s + 1; while (size > 1) { size >>= 1; len--; }
            var p = Text(s, len);
            if (!seen.Add(p)) continue;
            if (ex.Overlaps(s, e)) hit.Add(p); else keep.Add(p);
        }
        if (hit.Count > 0) foreach (var p in Subtract(hit.ToArray(), exclude)) if (seen.Add(p)) keep.Add(p);
        var res = new List<string>();
        foreach (var p in keep) { ulong s, e; TryCidr(p, out s, out e); if (!deny.Overlaps(s, e)) res.Add(p); }
        return res.ToArray();
    }
}
// набор диапазонов с быстрым поиском
public sealed class VbRanges {
    readonly List<ulong[]> r;
    public VbRanges(string[] cidrs) { r = VbNet.ToRanges(cidrs ?? new string[0]); }
    int Last(ulong v) {   // последний диапазон с началом <= v
        int lo = 0, hi = r.Count - 1;
        while (lo <= hi) { int mid = (lo + hi) >> 1; if (r[mid][0] <= v) lo = mid + 1; else hi = mid - 1; }
        return hi;
    }
    public bool Has(string ip) {
        ulong s, e;
        if (!VbNet.TryCidr(ip, out s, out e)) return false;
        int i = Last(s);
        return i >= 0 && r[i][1] >= e;
    }
    public bool Overlaps(ulong s, ulong e) { int i = Last(e); return i >= 0 && r[i][1] >= s; }
    public bool HasAny(string[] cidrs) {
        if (cidrs != null) foreach (var c in cidrs) if (Has(c)) return true;
        return false;
    }
    public bool CoversAll(string[] cidrs) {
        if (cidrs == null || cidrs.Length == 0) return false;
        foreach (var c in cidrs) if (!Has(c)) return false;
        return true;
    }
}
// маршруты Windows напрямую (iphlpapi): командлеты NetRoute на тысячах записей тратят минуты
public static class VbRoutes {
    public sealed class Row { public string Prefix; public string NextHop; public int IfIndex; public int Metric; }
    [DllImport("iphlpapi.dll")] static extern int GetIpForwardTable2(ushort family, out IntPtr table);
    [DllImport("iphlpapi.dll")] static extern void FreeMibTable(IntPtr table);
    [DllImport("iphlpapi.dll")] static extern void InitializeIpForwardEntry(IntPtr row);
    [DllImport("iphlpapi.dll")] static extern int CreateIpForwardEntry2(IntPtr row);
    [DllImport("iphlpapi.dll")] static extern int DeleteIpForwardEntry2(IntPtr row);
    [DllImport("iphlpapi.dll")] static extern int GetBestInterface(uint dest, out int index);
    // смещения полей MIB_IPFORWARD_ROW2 (одинаковы на x86 и x64)
    const int RowSize = 104, OIf = 8, OPrefix = 12, OLen = 40, OHop = 44, OMetric = 84, OProto = 88;
    static string Ip(IntPtr row, int o) {
        return Marshal.ReadByte(row, o + 4) + "." + Marshal.ReadByte(row, o + 5) + "." + Marshal.ReadByte(row, o + 6) + "." + Marshal.ReadByte(row, o + 7);
    }
    static void SetIp(IntPtr row, int o, string ip) {
        Marshal.WriteInt16(row, o, 2);
        var b = IPAddress.Parse(ip).GetAddressBytes();
        for (int i = 0; i < 4; i++) Marshal.WriteByte(row, o + 4 + i, b[i]);
    }
    public static List<Row> Read() {
        IntPtr t; int err = GetIpForwardTable2(2, out t);
        if (err != 0) throw new InvalidOperationException("GetIpForwardTable2: " + err);
        try {
            int n = Marshal.ReadInt32(t); var res = new List<Row>(n);
            for (int i = 0; i < n; i++) {
                var p = new IntPtr(t.ToInt64() + 8 + (long)i * RowSize);
                res.Add(new Row { Prefix = Ip(p, OPrefix) + "/" + Marshal.ReadByte(p, OLen), NextHop = Ip(p, OHop),
                                  IfIndex = Marshal.ReadInt32(p, OIf), Metric = Marshal.ReadInt32(p, OMetric) });
            }
            return res;
        } finally { FreeMibTable(t); }
    }
    public static Row[] Defaults() { return Read().FindAll(r => r.Prefix == "0.0.0.0/0").ToArray(); }
    public static HashSet<string> Have(string hop, int index) {
        var res = new HashSet<string>();
        foreach (var r in Read()) if (r.IfIndex == index && r.NextHop == hop) res.Add(r.Prefix);
        return res;
    }
    // самый частый шлюз адаптера, лежащий в его же подсети
    public static string TopHop(int index, string net) {
        var own = new VbRanges(new[] { net }); var n = new Dictionary<string, int>(); string best = null;
        foreach (var r in Read()) {
            if (r.IfIndex != index || r.NextHop == "0.0.0.0" || !own.Has(r.NextHop)) continue;
            int c; n.TryGetValue(r.NextHop, out c); n[r.NextHop] = c + 1;
            if (best == null || n[r.NextHop] > n[best]) best = r.NextHop;
        }
        return best;
    }
    // порциями с паузами, чтобы тысячи маршрутов не занимали процессор и сеть рывком
    static string[] Each(string[] prefixes, string hop, int index, bool add) {
        var errs = new List<string>(); var row = Marshal.AllocHGlobal(RowSize);
        try {
            for (int i = 0; i < prefixes.Length; i++) {
                if (i > 0 && i % 200 == 0) Thread.Sleep(5);
                var parts = prefixes[i].Split('/');
                InitializeIpForwardEntry(row);
                Marshal.WriteInt32(row, OIf, index);
                SetIp(row, OPrefix, parts[0]); Marshal.WriteByte(row, OLen, byte.Parse(parts[1]));
                SetIp(row, OHop, hop);
                Marshal.WriteInt32(row, OMetric, 1); Marshal.WriteInt32(row, OProto, 3);
                int err = add ? CreateIpForwardEntry2(row) : DeleteIpForwardEntry2(row);
                if (err != 0 && err != (add ? 5010 : 1168)) errs.Add(prefixes[i] + " (код " + err + ")");
            }
        } finally { Marshal.FreeHGlobal(row); }
        return errs.ToArray();
    }
    public static string[] Add(string[] prefixes, string hop, int index) { return Each(prefixes, hop, index, true); }
    public static string[] Delete(string[] prefixes, string hop, int index) { return Each(prefixes, hop, index, false); }
    // через какой интерфейс Windows пошлёт пакет на этот адрес; -1 - не знает
    public static int BestIf(string ip) {
        int index; return GetBestInterface(BitConverter.ToUInt32(IPAddress.Parse(ip).GetAddressBytes(), 0), out index) == 0 ? index : -1;
    }
}
'@
}
$SetDefs = [ordered]@{
    rugeo    = @{ title = 'Все российские сайты'; check = 'ria.ru'; note = 'Все IP-адреса России по базе стран DB-IP' }
    youtube  = @{ title = 'YouTube и Google'; check = 'www.youtube.com'; note = 'Подсети Google без Google Cloud (goog.json)' }
    telegram = @{ title = 'Telegram'; check = 'web.telegram.org'; note = 'Подсети Telegram (cidr.txt)' }
    ru       = @{ title = 'Российские сервисы'; check = 'www.avito.ru'; note = 'Сети Яндекса, VK, банков, маркетплейсов и госсервисов (RIPE)' }
}
# сети (AS) российских сервисов, которые не пускают через VPN
$RuAsns = @(
    13238,  # Яндекс
    200350, # Yandex Cloud
    # сети раздачи картинок и файлов: на них Лемана ПРО, Aviasales и многие другие. База стран часто
    # считает их зарубежными, а через VPN они не отвечают
    215013, # Yandex Cloud CDN
    34879,  # NGENIX
    57363,  # CDNvideo
    47541, 47764, # VK, Mail.ru, Одноклассники, Max
    35237,  # Сбер
    24823,  # ВТБ
    15632,  # Альфа-Банк
    57073,  # Wildberries
    44386,  # Ozon
    201012, # Авито
    197482, # 2ГИС
    47724,  # HeadHunter
    196747, # Госуслуги (электронное правительство)
    43797,  # pravo.gov.ru и др. госсайты
    51115,  # HLL: Т-Банк, Rutube, Лента, ВкусВилл
    201706  # Servicepipe: Lamoda, Самокат, МегаМаркет, ВсеИнструменты
)
# отдельные подсети в больших чужих сетях (Ростелеком)
$RuExtra = @('213.59.252.0/22', '212.164.136.0/21')
function Get-SetPrefixes([string]$id) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $wc = New-Object Net.WebClient
    $wc.Encoding = [Text.Encoding]::UTF8
    $wc.Headers['User-Agent'] = 'vpn-bypass/1.0'
    switch ($id) {
        'youtube' {
            $g = @(($wc.DownloadString('https://www.gstatic.com/ipranges/goog.json') | ConvertFrom-Json).prefixes | ForEach-Object { $_.ipv4Prefix } | Where-Object { $_ })
            $wc.Headers['User-Agent'] = 'vpn-bypass/1.0'
            $c = @(($wc.DownloadString('https://www.gstatic.com/ipranges/cloud.json') | ConvertFrom-Json).prefixes | ForEach-Object { $_.ipv4Prefix } | Where-Object { $_ })
            if ($g.Count -lt 20) { throw "в goog.json слишком мало подсетей: $($g.Count)" }
            $r = @([VbNet]::Subtract([string[]]$g, [string[]]$c))
        }
        'ru' {
            $all = New-Object System.Collections.Generic.List[string]
            foreach ($asn in $RuAsns) {
                $wc.Headers['User-Agent'] = 'vpn-bypass/1.0'
                $d = $wc.DownloadString("https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS$asn&sourceapp=vpn-bypass") | ConvertFrom-Json
                foreach ($x in @($d.data.prefixes)) { if ($x.prefix -notmatch ':') { $all.Add([string]$x.prefix) } }
            }
            foreach ($x in $RuExtra) { $all.Add($x) }
            if ($all.Count -lt 50) { throw "RIPE вернул слишком мало подсетей: $($all.Count)" }
            $r = @([VbNet]::Subtract($all.ToArray(), [string[]]@()))
        }
        'telegram' {
            $r = @($wc.DownloadString('https://core.telegram.org/resources/cidr.txt') -split '\s+' | Where-Object { $_ -match '^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$' })
        }
        default { throw "Нет такого набора: $id" }
    }
    # только нормальные внешние подсети не шире /8 и без адресов Claude
    $r = @($r | Where-Object {
        $_ -match '^(\d{1,3}(\.\d{1,3}){3})/(\d{1,2})$' -and [int]$Matches[3] -ge 8 -and (Test-PublicIp $Matches[1])
    })
    $r =@($r | Where-Object { $p = $_; -not ($script:DenyIps | Where-Object { Test-InPrefix $_ $p }) })
    if ($r.Count -lt 3) { throw "Список подсетей для $id пустой или битый" }
    return ,[string[]]$r
}
function Add-Set([string]$id) {
    if (-not $SetDefs.Contains($id)) { throw "Нет такого набора: $id" }
    $target = "set:$id"
    if ($id -eq 'rugeo') {
        if (-not $script:RuGeo.Count) { Update-GeoDb }
        if (-not $script:RuGeo.Count) { throw 'Нет базы стран: не удалось скачать' }
    } else { [string[]]$prefixes = Get-SetPrefixes $id }
    $e = Find-Entry $target
    if (-not $e) {
        $e = [ordered]@{ target = $target; note = $SetDefs[$id].note; added = (Get-Date).ToString('yyyy-MM-dd HH:mm'); ips = @(); prefixes = @(); updated = '' }
        [void]$script:Entries.Add($e)
    }
    if ($id -ne 'rugeo') { $e.prefixes = $prefixes }
    $e.updated = (Get-Date).ToString('yyyy-MM-dd HH:mm')
    $script:SetIdx.Remove($target)
    Save-Data
    Write-Log "Набор $($SetDefs[$id].title): $(@(Get-EntryPrefixes $e).Count) подсетей, прописываю маршруты"
    Sync-Routes
    return $e
}
$script:SetIdx = @{}   # "set:<id>" -> VbRanges, чтобы не разбирать тысячи подсетей на каждый запрос
function Update-Sets {
    foreach ($e in @($script:Entries)) {
        if ($e.target -notlike 'set:*') { continue }
        $id = $e.target.Substring(4)
        if ($id -eq 'rugeo') { continue }   # обновляется вместе с базой стран
        $old = $null
        try { $old = [datetime]::ParseExact([string]$e.updated, 'yyyy-MM-dd HH:mm', $null) } catch {}
        if ($old -and $old -gt (Get-Date).AddDays(-7) -and @($e.prefixes).Count) { continue }
        try {
            $new = Get-SetPrefixes $id
            if ((@($new) -join ',') -ne (@($e.prefixes) -join ',')) { Write-Log "Набор $id обновлён: $($new.Count) подсетей" }
            $e.prefixes = $new
            $script:SetIdx.Remove($e.target)
            $e.updated = (Get-Date).ToString('yyyy-MM-dd HH:mm')
            Save-Data
            Sync-Routes
        } catch { Write-Log "Набор $id не обновился: $($_.Exception.Message)" }
    }
}
function Get-CoveringSet([string]$ip) {
    if (-not $ip) { return $null }
    foreach ($e in $script:Entries) {
        if ($e.target -notlike 'set:*') { continue }
        if (-not $script:SetIdx.ContainsKey($e.target)) {
            [string[]]$p = @(Get-EntryPrefixes $e)
            $script:SetIdx[$e.target] = New-Object VbRanges (,$p)
        }
        if ($script:SetIdx[$e.target].Has($ip)) { return $SetDefs[$e.target.Substring(4)].title }
    }
    return $null
}

# ---------- zapret по состоянию VPN ----------
# VPN включён -> zapret остановлен (он ломает TLS внутри туннеля), YouTube идёт через VPN.
# VPN выключен -> запускается выбранная стратегия zapret (.bat из zapret-discord-youtube).
$SettingsFile = Join-Path $Root 'settings.json'
$WrapperFile  = Join-Path $Root 'zapret-start.cmd'
$VpnProbes    = @('9.9.9.9', '208.67.222.222', '1.0.0.1')

function Load-Settings {
    $s = [ordered]@{ zapretAuto = $false; zapretBat = '' }
    if (Test-Path $SettingsFile) {
        try {
            $o = [IO.File]::ReadAllText($SettingsFile, [Text.Encoding]::UTF8) | ConvertFrom-Json
            if ($null -ne $o.zapretAuto) { $s.zapretAuto = [bool]$o.zapretAuto }
            if ($o.zapretBat) { $s.zapretBat = [string]$o.zapretBat }
        } catch { Write-Log "Не прочитал settings.json: $($_.Exception.Message)" }
    }
    return $s
}
function Save-Settings {
    [IO.File]::WriteAllText($SettingsFile, (ConvertTo-Json $script:Settings), (New-Object System.Text.UTF8Encoding($false)))
}
function Test-ZapretBat([string]$p) {
    if (-not $p -or $p -notmatch '\.bat$') { return $false }
    if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { return $false }
    return (Test-Path -LiteralPath (Join-Path (Split-Path -LiteralPath $p) 'bin\winws.exe') -PathType Leaf)
}
function Test-VpnOn {
    $gw = $script:Gw
    if (-not $gw) { return $null }
    foreach ($probe in $VpnProbes) {
        if ($script:AppliedIdx.Has($probe)) { continue }
        $if = [VbRoutes]::BestIf($probe)
        if ($if -lt 0) { return $null }
        return ($if -ne $gw.IfIndex)
    }
    return $null
}
function Get-ZapretRunning { return [bool](Get-Process -Name winws -ErrorAction SilentlyContinue) }
function Start-Zapret {
    $bat = $script:Settings.zapretBat
    [IO.File]::WriteAllText($WrapperFile, "@echo off`r`nset NO_UPDATE_CHECK=1`r`ncall `"%VB_ZAPRET_BAT%`" < nul`r`n", [Text.Encoding]::ASCII)
    $env:VB_ZAPRET_BAT = $bat
    Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\cmd.exe') -ArgumentList @('/c', "`"$WrapperFile`"") `
        -WorkingDirectory (Split-Path -LiteralPath $bat) -WindowStyle Hidden
    $script:ZapretStartedAt = Get-Date
    Write-Log "VPN выключен: запускаю zapret ($(Split-Path -Leaf $bat))"
}
$script:VpnState = $null
$script:VpnSeen = $null
$script:VpnSeenCount = 0
$script:ZapretStartedAt = $null
function Update-ZapretMode([switch]$Now) {
    $on = Test-VpnOn
    if ($null -eq $on) { return }
    if ($on -ne $script:VpnSeen) { $script:VpnSeen = $on; $script:VpnSeenCount = 1 } else { $script:VpnSeenCount++ }
    # переключаемся, только когда состояние держится две проверки подряд
    if (-not $Now -and $null -ne $script:VpnState -and $script:VpnSeenCount -lt 2) { return }
    if ($on -ne $script:VpnState) {
        $script:VpnState = $on
        Write-Log $(if ($on) { 'VPN включён' } else { 'VPN выключен' })
    }
    if (-not $script:Settings.zapretAuto) { return }
    if ($on) {
        $procs = @(Get-Process -Name winws -ErrorAction SilentlyContinue)
        if ($procs.Count) {
            $procs | Stop-Process -Force -ErrorAction SilentlyContinue
            Write-Log 'VPN включён: zapret остановлен'
        }
    } elseif (-not (Get-ZapretRunning)) {
        if (-not (Test-ZapretBat $script:Settings.zapretBat)) { return }
        # если zapret не поднялся, повторять не чаще раза в минуту
        if ($script:ZapretStartedAt -and $script:ZapretStartedAt -gt (Get-Date).AddMinutes(-1)) { return }
        try { Start-Zapret } catch { Write-Log "Не запустил zapret: $($_.Exception.Message)" }
    }
}
function Get-ZapretStatus {
    return [ordered]@{
        auto    = [bool]$script:Settings.zapretAuto
        bat     = [string]$script:Settings.zapretBat
        name    = if ($script:Settings.zapretBat) { [IO.Path]::GetFileNameWithoutExtension($script:Settings.zapretBat) } else { '' }
        vpn     = $script:VpnState
        running = (Get-ZapretRunning)
    }
}

# ---------- HTTP ----------
$Mime = @{ '.html' = 'text/html; charset=utf-8'; '.css' = 'text/css; charset=utf-8'; '.js' = 'text/javascript; charset=utf-8';
           '.svg' = 'image/svg+xml'; '.png' = 'image/png'; '.ico' = 'image/x-icon' }

function Send-Bytes($ctx, [int]$code, [byte[]]$bytes, [string]$type) {
    $r = $ctx.Response
    $r.StatusCode = $code
    $r.ContentType = $type
    $r.Headers['Cache-Control'] = 'no-store'
    $r.Headers['X-Content-Type-Options'] = 'nosniff'
    $r.ContentLength64 = $bytes.Length
    $r.OutputStream.Write($bytes, 0, $bytes.Length)
    $r.OutputStream.Close()
}
function Send-Json($ctx, [int]$code, $obj) {
    $json = ConvertTo-Json $obj -Depth 8 -Compress
    Send-Bytes $ctx $code ([Text.Encoding]::UTF8.GetBytes($json)) 'application/json; charset=utf-8'
}
function Read-Body($ctx) {
    $sr = New-Object IO.StreamReader($ctx.Request.InputStream, [Text.Encoding]::UTF8)
    $t = $sr.ReadToEnd(); $sr.Close()
    if (-not $t) { return $null }
    return $t | ConvertFrom-Json
}
function Test-Allowed($ctx) {
    $req = $ctx.Request
    $hostHdr = [string]$req.Headers['Host']
    if ($hostHdr -ne "127.0.0.1:$Port" -and $hostHdr -ne "localhost:$Port") { return $false }
    $origin = [string]$req.Headers['Origin']
    if ($origin -and $origin -ne 'null') {
        if (-not ($origin.StartsWith('chrome-extension://') -or $origin.StartsWith('moz-extension://') -or
                  $origin -eq "http://127.0.0.1:$Port" -or $origin -eq "http://localhost:$Port")) { return $false }
    }
    if ($req.Url.AbsolutePath.StartsWith('/api/') -and $req.Headers['X-Bypass'] -ne '1') { return $false }
    return $true
}
function Get-Snapshot {
    return [ordered]@{
        gateway = if ($script:Gw) { [ordered]@{ nextHop = $script:Gw.NextHop; alias = $script:Gw.Alias } } else { $null }
        zapret = (Get-ZapretStatus)
        exclude = @($script:Exclude | ForEach-Object { [ordered]@{ target = $_.target; note = $_.note; added = $_.added; ips = @($_.ips) } })
        sets = @($SetDefs.Keys | ForEach-Object { [ordered]@{ id = $_; title = $SetDefs[$_].title; added = [bool](Find-Entry "set:$_") } })
        entries = @($script:Entries | ForEach-Object {
            $e = $_
            [string[]]$pref = @(Get-EntryPrefixes $e)
            if ($e.target -like 'set:*') {
                $id = $e.target.Substring(4)
                return [ordered]@{ target = $e.target; kind = 'set'; title = $SetDefs[$id].title; check = $SetDefs[$id].check; note = $SetDefs[$id].note;
                                   added = $e.added; updated = $(if ($id -eq 'rugeo' -and (Test-Path $GeoFile)) { (Get-Item $GeoFile).LastWriteTime.ToString('yyyy-MM-dd HH:mm') } else { $e.updated }); count = $pref.Count; ips = @(); geo = [ordered]@{};
                                   active = $script:SetOkIdx.CoversAll($pref) }
            }
            $geo = [ordered]@{}
            $base = if ($e.target -match '^\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?$') { @($e.target.Split('/')[0]) } else { @($e.ips) }
            foreach ($ip in $base) { $g = Get-Geo $ip; if ($g) { $geo[$ip] = $g.code } }
            [ordered]@{ target = $e.target; note = $e.note; added = $e.added; ips = @($e.ips); geo = $geo;
                        active = ($script:AppliedIdx.HasAny($pref) -and $script:SetOkIdx.CoversAll($pref)) }
        })
    }
}

function Invoke-Request($ctx) {
    $req = $ctx.Request
    $path = $req.Url.AbsolutePath
    if ($req.HttpMethod -eq 'OPTIONS') { Send-Bytes $ctx 204 ([byte[]]@()) 'text/plain'; return }
    if (-not (Test-Allowed $ctx)) { Send-Json $ctx 403 @{ error = 'forbidden' }; return }

    try {
        switch -Regex ($path) {
            '^/api/list$' { Send-Json $ctx 200 (Get-Snapshot); return }
            '^/api/ping$' { Send-Json $ctx 200 @{ ok = $true; version = '1.0' }; return }
            '^/api/status$' {
                $h = Get-HostName $req.QueryString['host']
                if (-not $h) { Send-Json $ctx 400 @{ error = 'Неверный адрес' }; return }
                Send-Json $ctx 200 (Get-HostStatus $h ([string]$req.QueryString['ip'])); return
            }
            '^/api/zapret$' {
                if ($req.HttpMethod -eq 'POST') {
                    $body = Read-Body $ctx
                    if ($body.bat) {
                        if (-not (Test-ZapretBat ([string]$body.bat))) { throw 'Это не .bat из папки zapret (рядом нет bin\winws.exe)' }
                        $script:Settings.zapretBat = [string]$body.bat
                    }
                    if ($null -ne $body.auto) {
                        if ($body.auto -and -not (Test-ZapretBat $script:Settings.zapretBat)) { throw 'Сначала укажите .bat zapret' }
                        $script:Settings.zapretAuto = [bool]$body.auto
                    }
                    Save-Settings
                    Write-Log "zapret: автопереключение=$($script:Settings.zapretAuto), $($script:Settings.zapretBat)"
                    Update-ZapretMode -Now
                }
                Send-Json $ctx 200 (Get-ZapretStatus); return
            }
            '^/api/covered$' {
                # какие из IP уже идут мимо VPN: ?ips=1.2.3.4,5.6.7.8
                $res = [ordered]@{}
                foreach ($ip in @(([string]$req.QueryString['ips']) -split ',' | Where-Object { Test-IPv4 $_ } | Select-Object -First 200)) {
                    $res[$ip] = $script:AppliedIdx.Has($ip)
                }
                Send-Json $ctx 200 $res; return
            }
            '^/api/check$' {
                $h = Get-HostName $req.QueryString['host']
                if (-not $h -or $h -match '^\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?$') { Send-Json $ctx 400 @{ error = 'Нужно имя сайта' }; return }
                Send-Json $ctx 200 (Test-Site $h); return
            }
            '^/api/exclude$' {
                # сайт всегда через VPN: {host, ips, note}
                if ($req.HttpMethod -ne 'POST') { Send-Json $ctx 405 @{ error = 'POST' }; return }
                $body = Read-Body $ctx
                $t = Get-HostName ([string]$body.host)
                if (-not $t) { Send-Json $ctx 400 @{ error = 'Неверный адрес' }; return }
                if ($body.learn) { Send-Json $ctx 200 @{ learned = (Add-Learned $t @($body.ips | Where-Object { $_ -is [string] -and (Test-IPv4 $_) }) $true) }; return }
                $x = Add-Exclude $t @($body.ips | Where-Object { $_ -is [string] -and (Test-IPv4 $_) }) ([string]$body.note)
                Send-Json $ctx 200 ([ordered]@{ exclude = $x; list = (Get-Snapshot) }); return
            }
            '^/api/(add|remove)$' {
                if ($req.HttpMethod -ne 'POST') { Send-Json $ctx 405 @{ error = 'POST' }; return }
                $body = Read-Body $ctx
                if ([string]$body.host -match '^set:([a-z]+)$') {
                    $sid = $Matches[1]
                    if ($path -eq '/api/remove') { Remove-Target "set:$sid"; Send-Json $ctx 200 (Get-Snapshot); return }
                    if ($body.verify) {
                        $r = Add-Verified "set:$sid" @() ''
                        if ($r.undone) { Send-Json $ctx 200 ([ordered]@{ undone = $true; list = (Get-Snapshot) }); return }
                        $e = $r.entry
                    } else { $e = Add-Set $sid }
                    Send-Json $ctx 200 ([ordered]@{ entry = [ordered]@{ target = $e.target; ips = @(); count = @(Get-EntryPrefixes $e).Count }; list = (Get-Snapshot) }); return
                }
                $t = Get-HostName ([string]$body.host)
                if (-not $t) { Send-Json $ctx 400 @{ error = 'Неверный адрес' }; return }
                if ($path -eq '/api/remove') { Remove-Target $t; Send-Json $ctx 200 (Get-Snapshot); return }
                # soft: добавление "заодно" с другим сайтом - то, что держат в VPN, не трогаем
                if ($body.learn) { Send-Json $ctx 200 @{ learned = (Add-Learned $t @($body.ips | Where-Object { $_ -is [string] -and (Test-IPv4 $_) }) $false) }; return }
                if ($body.soft -and ((Find-ExcludeSite $t) -or (Test-DeniedHost $t) -or (Get-LockReason $t))) { Send-Json $ctx 200 ([ordered]@{ skipped = $true }); return }
                if ($body.verify) {
                    $r = Add-Verified $t @($body.ips) ([string]$body.note)
                    if ($r.undone) { Send-Json $ctx 200 ([ordered]@{ undone = $true; host = $t; list = (Get-Snapshot) }); return }
                    $e = $r.entry
                } else { $e = Add-Target $t @($body.ips) ([string]$body.note) }
                Send-Json $ctx 200 ([ordered]@{ entry = $e; list = (Get-Snapshot) }); return
            }
            '^/api/' { Send-Json $ctx 404 @{ error = 'not found' }; return }
            default {
                $rel = if ($path -eq '/') { 'index.html' } else { $path.TrimStart('/') }
                if ($rel -match '\.\.|[\\:]') { Send-Json $ctx 404 @{ error = 'not found' }; return }
                $file = Join-Path $UiDir $rel
                if (-not (Test-Path $file -PathType Leaf)) { Send-Json $ctx 404 @{ error = 'not found' }; return }
                $ext = [IO.Path]::GetExtension($file).ToLowerInvariant()
                $type = if ($Mime[$ext]) { $Mime[$ext] } else { 'application/octet-stream' }
                $ctx.Response.Headers['Content-Security-Policy'] = "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'"
                Send-Bytes $ctx 200 ([IO.File]::ReadAllBytes($file)) $type; return
            }
        }
    } catch {
        Write-Log "Ошибка $path : $($_.Exception.Message)"
        try { Send-Json $ctx 400 @{ error = $_.Exception.Message } } catch {}
    }
}

# ---------- main ----------
if ($Cleanup) {
    $script:Exclude = New-Object System.Collections.ArrayList
    Load-Applied
    foreach ($g in @($script:Applied.GetEnumerator() | Group-Object Value)) {
        $nh, $if = $g.Name.Split('|')
        [string[]]$list = @($g.Group | ForEach-Object { $_.Key })
        $errs = @([VbRoutes]::Delete($list, $nh, [int]$if))
        Write-Log "Удаление программы: маршрутов убрано $($list.Count - $errs.Count) из $($list.Count)"
    }
    $script:Applied = @{}
    Save-Applied
    exit 0
}
Write-Log "Старт помощника (pid $PID)"
$script:Entries = Load-Data
$script:Exclude = Load-Exclude
Load-Applied
$script:Settings = Load-Settings
$sw = [Diagnostics.Stopwatch]::StartNew()
# база стран нужна до маршрутов: из неё берётся набор "Все российские сайты"
if (Test-Path $GeoFile) {
    try { $n = [VbGeo]::Load($GeoFile); Update-RuGeo } catch { Write-Log "База стран: $($_.Exception.Message)" }
}
$tGeo = $sw.ElapsedMilliseconds
Update-DenyIps
Remove-GoogleEntries
$tDeny = $sw.ElapsedMilliseconds - $tGeo
Sync-Routes
Write-Log "Запуск: база стран $([VbGeo]::Count) диапазонов $tGeo мс, адреса Claude $tDeny мс, маршруты ($($script:Applied.Count)) $($sw.ElapsedMilliseconds - $tGeo - $tDeny) мс"

try { Update-ZapretMode -Now } catch { Write-Log "zapret: $($_.Exception.Message)" }

$listener = New-Object System.Net.HttpListener
$listener.Prefixes.Add("http://127.0.0.1:$Port/")
$listener.Start()

$nextResolve = (Get-Date).AddMinutes(15)
$nextGeo = Get-Date
$nextGwCheck = (Get-Date).AddMinutes(1)
$restart = $false
try {
    while ($listener.IsListening -and -not $restart) {
        $async = $listener.BeginGetContext($null, $null)
        while (-not $async.AsyncWaitHandle.WaitOne(5000)) {
            $now = Get-Date
            # файл помощника поменяли - перезапуститься с новой версией
            try {
                $stamp = (Get-Item $PSCommandPath).LastWriteTimeUtc
                if ($stamp -ne $selfStamp -and $stamp -lt [DateTime]::UtcNow.AddSeconds(-3)) {
                    $errs = $null
                    [void][System.Management.Automation.Language.Parser]::ParseFile($PSCommandPath, [ref]$null, [ref]$errs)
                    $selfStamp = $stamp
                    if ($errs.Count) { Write-Log "Новая версия с ошибками, остаюсь на старой: $($errs[0].Message)" }
                    else { $restart = $true; break }
                }
            } catch {}
            try { Update-ZapretMode } catch { Write-Log "zapret: $($_.Exception.Message)" }
            if ($now -ge $nextGwCheck) {
                $nextGwCheck = $now.AddMinutes(1)
                try {
                    $gw = Get-Gateway
                    [string[]]$mine = @($script:Applied.Keys)
                    $missing = $gw -and -not [VbRoutes]::Have($gw.NextHop, $gw.IfIndex).IsSupersetOf($mine)
                    if ($gw -and (-not $script:Gw -or $gw.NextHop -ne $script:Gw.NextHop -or $gw.IfIndex -ne $script:Gw.IfIndex -or $missing)) {
                        Write-Log "Сеть поменялась, обновляю маршруты"
                        Sync-Routes
                    }
                } catch { Write-Log "Проверка шлюза: $($_.Exception.Message)" }
            }
            if ($now -ge $nextGeo) {
                $nextGeo = $now.AddHours(24)
                Update-GeoDb
                Update-Sets
            }
            if ($now -ge $nextResolve) {
                $nextResolve = $now.AddMinutes(15)
                try { Update-DenyIps; Update-AllHosts; Sync-Routes } catch { Write-Log "Перерезолв: $($_.Exception.Message)" }
            }
        }
        if ($restart) { break }
        $ctx = $listener.EndGetContext($async)
        Invoke-Request $ctx
    }
} finally {
    Write-Log $(if ($restart) { 'Файл обновлён, перезапускаюсь' } else { 'Остановка помощника' })
    try { $listener.Stop(); $listener.Close() } catch {}
    try { $mutex.ReleaseMutex() } catch {}
    if ($restart) {
        Start-Process powershell.exe -WindowStyle Hidden -ArgumentList @(
            '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden',
            '-File', "`"$PSCommandPath`"", '-Port', $Port)
    }
}
