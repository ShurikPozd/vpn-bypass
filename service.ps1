# VPN-обход: фоновый помощник.
# Держит список сайтов, которые идут мимо VPN, и прописывает для них маршруты
# через основной шлюз (физический адаптер). Работает от SYSTEM (задача Планировщика),
# слушает только http://127.0.0.1:47800/.
param([int]$Port = 47800)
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
if (-not $mutex.WaitOne(0)) { exit 0 }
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
                    added  = [string]$x.added
                    ips    = @($x.ips | Where-Object { $_ -is [string] -and (Test-IPv4 $_) })
                })
            }
        } catch {}
    }
    return ,$list
}
function Get-ExcludedIps {
    return @($script:Exclude | ForEach-Object { $_.ips } | Where-Object { $_ } | Select-Object -Unique)
}
function Find-Exclude([string]$target) {
    foreach ($x in $script:Exclude) { if ($x.target -eq $target) { return $x } }
    return $null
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
    if ($e.target -like 'set:*') { return @($e.prefixes) }
    if ($e.target -match '^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$') { return @($e.target) }
    if (Test-IPv4 $e.target) { return @("$($e.target)/32") }
    return @($e.ips | ForEach-Object { "$_/32" })
}
function Get-WantedPrefixes {
    $all = @()
    foreach ($e in $script:Entries) { $all += Get-EntryPrefixes $e }
    $all = @($all | Select-Object -Unique)
    # сайты "всегда через VPN": их адреса вырезаем даже из подсетей и наборов
    $ex = @(Get-ExcludedIps | ForEach-Object { "$_/32" })
    if ($ex.Count -and $all.Count) {
        $hit = @($all | Where-Object { $p = $_; $ex | Where-Object { Test-InPrefix $_.Split('/')[0] $p } })
        if ($hit.Count) {
            $all = @(@($all | Where-Object { $hit -notcontains $_ }) + @([VbNet]::Subtract([string[]]$hit, [string[]]$ex)))
        }
    }
    # на всякий случай: адреса Claude не трогаем
    return @($all | Where-Object {
        $p = $_
        -not ($script:DenyIps | Where-Object { Test-InPrefix $_ $p })
    })
}

# ---------- routes ----------
function Get-Gateway {
    $phys = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object Status -eq 'Up' | ForEach-Object ifIndex)
    $best = $null; $bestMetric = [int]::MaxValue
    foreach ($r in @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)) {
        if ($phys -notcontains $r.ifIndex -or $r.NextHop -eq '0.0.0.0') { continue }
        $im = (Get-NetIPInterface -AddressFamily IPv4 -InterfaceIndex $r.ifIndex -ErrorAction SilentlyContinue).InterfaceMetric
        $m = [int]$r.RouteMetric + [int]$im
        if ($m -lt $bestMetric) { $bestMetric = $m; $best = $r }
    }
    if ($best) {
        return [pscustomobject]@{ NextHop = $best.NextHop; IfIndex = $best.ifIndex; Alias = $best.InterfaceAlias }
    }
    # Бывает, VPN-клиент убирает основной маршрут адаптера (0.0.0.0/0), оставляя свои маршруты
    # через роутер (10.0.0.0/8, 192.168.0.0/16, адрес VPN-сервера). Тогда роутер - самый частый
    # шлюз в маршрутах физического адаптера, лежащий в его же подсети.
    foreach ($if in $phys) {
        $addr = Get-NetIPAddress -AddressFamily IPv4 -InterfaceIndex $if -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $addr) { continue }
        $net = "$($addr.IPAddress)/$($addr.PrefixLength)"
        $top = Get-NetRoute -AddressFamily IPv4 -InterfaceIndex $if -ErrorAction SilentlyContinue |
            Where-Object { $_.NextHop -ne '0.0.0.0' -and (Test-InPrefix $_.NextHop $net) } |
            Group-Object NextHop | Sort-Object Count -Descending | Select-Object -First 1
        if ($top) {
            $alias = (Get-NetAdapter -InterfaceIndex $if -ErrorAction SilentlyContinue).Name
            return [pscustomobject]@{ NextHop = $top.Name; IfIndex = $if; Alias = $alias }
        }
    }
    return $null
}

$script:Applied = @{}   # prefix -> "nexthop|ifIndex"
$script:Gw = $null
function Load-Applied {
    if (-not (Test-Path $RoutesFile)) { return }
    try {
        $obj = [IO.File]::ReadAllText($RoutesFile) | ConvertFrom-Json
        foreach ($p in $obj.PSObject.Properties) { $script:Applied[$p.Name] = [string]$p.Value }
    } catch {}
}
function Save-Applied {
    try { [IO.File]::WriteAllText($RoutesFile, (ConvertTo-Json $script:Applied -Compress)) } catch {}
}

function Sync-Routes {
    $gw = Get-Gateway
    if (-not $gw) { Write-Log 'Нет основного шлюза, маршруты не трогаю'; return }
    $script:Gw = $gw
    $key = "$($gw.NextHop)|$($gw.IfIndex)"
    $wanted = Get-WantedPrefixes
    $before = ($script:Applied.Keys | Sort-Object) -join ','
    # общие адреса Cloudflare мимо VPN не пускаем никогда, даже если маршрут остался с прошлого раза
    foreach ($s in $SharedIps) {
        if ($wanted -notcontains "$s/32" -and -not $script:Applied.ContainsKey("$s/32") -and
            (Get-NetRoute -AddressFamily IPv4 -DestinationPrefix "$s/32" -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -eq $gw.NextHop })) {
            $script:Applied["$s/32"] = $key
        }
    }

    # убрать лишние и те, что висят на старом шлюзе
    foreach ($p in @($script:Applied.Keys)) {
        if ($wanted -notcontains $p -or $script:Applied[$p] -ne $key) {
            $nh, $if = $script:Applied[$p].Split('|')
            Get-NetRoute -AddressFamily IPv4 -DestinationPrefix $p -ErrorAction SilentlyContinue |
                Where-Object { $_.NextHop -eq $nh -and $_.ifIndex -eq [int]$if } |
                Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
            $script:Applied.Remove($p)
            Write-Log "Маршрут убран: $p"
        }
    }
    # добавить недостающие
    $have = @{}
    foreach ($r in @(Get-NetRoute -AddressFamily IPv4 -InterfaceIndex $gw.IfIndex -ErrorAction SilentlyContinue)) {
        if ($r.NextHop -eq $gw.NextHop) { $have[$r.DestinationPrefix] = $true }
    }
    # старые ручные "route -p" для адресов из списка: список теперь главный
    foreach ($r in @(Get-NetRoute -AddressFamily IPv4 -PolicyStore PersistentStore -ErrorAction SilentlyContinue)) {
        if ($wanted -contains $r.DestinationPrefix -and $r.NextHop -ne '0.0.0.0') {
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
            if ($wanted -contains "$($f[0])/$len" -and $f[2] -ne '0.0.0.0') {
                Remove-ItemProperty -Path $regKey -Name $name -ErrorAction SilentlyContinue
                Write-Log "Убрана запись реестра route -p: $name"
            }
        }
    } catch {}
    foreach ($p in $wanted) {
        if (-not $have.ContainsKey($p)) {
            try {
                New-NetRoute -DestinationPrefix $p -NextHop $gw.NextHop -InterfaceIndex $gw.IfIndex `
                    -RouteMetric 1 -PolicyStore ActiveStore -ErrorAction Stop | Out-Null
                Write-Log "Маршрут добавлен: $p -> $($gw.NextHop)"
            } catch { Write-Log "Не добавил $p : $($_.Exception.Message)"; continue }
        }
        $script:Applied[$p] = $key
    }
    if ((($script:Applied.Keys | Sort-Object) -join ',') -ne $before) { Save-Applied }
}

# ---------- operations ----------
function Add-Target([string]$target, [string[]]$extraIps, [string]$note) {
    if (Test-DeniedHost $target) { throw "Адреса Claude/Anthropic в обход добавлять нельзя" }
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
        $found = @(Resolve-Host $target)
        if ($target.StartsWith('www.')) { $found += Resolve-Host $target.Substring(4) }
        elseif ($target.Split('.').Count -eq 2) { $found += Resolve-Host "www.$target" }
        $ips = @($found) + @($extraIps | Where-Object { $_ })
        $ips = @($ips | Where-Object { (Test-PublicIp $_) -and ($script:DenyIps -notcontains $_) -and ($SharedIps -notcontains $_) } | Select-Object -Unique)
        if (-not $ips.Count -and -not $e.ips.Count -and @($found | Where-Object { $SharedIps -contains $_ }).Count) {
            if ($isNew) { $script:Entries.Remove($e) }
            throw "У $target только общие адреса Cloudflare: с ними мимо VPN пошли бы тысячи чужих сайтов"
        }
        if (-not $ips.Count -and -not $e.ips.Count) {
            if ($isNew) { $script:Entries.Remove($e) }
            if (Test-OnlyIpv6 $target) { throw "У $target только IPv6-адрес, а обход работает только для IPv4" }
            throw "Не удалось узнать адрес $target"
        }
        $merged = @(@($e.ips) + $ips | Select-Object -Unique)
        if ($merged.Count -gt $MaxIps) { $merged = $merged[($merged.Count - $MaxIps)..($merged.Count - 1)] }
        $e.ips = $merged
    }
    # сам сайт был "всегда через VPN" - раз добавляют, это снимается
    $x = Find-Exclude $target
    if ($x) { $script:Exclude.Remove($x) }
    Save-Data
    Sync-Routes
    Write-Log "Добавлено: $target ($(@($e.ips) -join ', '))"
    return $e
}
# Отправить сайт обратно в VPN, даже если его адрес в обходе из-за другой записи.
function Add-Exclude([string]$target, [string[]]$extraIps) {
    if ($target -match '^\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?$') { throw 'Нужно имя сайта' }
    $ips = @(@(Resolve-Host $target) + @($extraIps | Where-Object { $_ }) | Where-Object { Test-PublicIp $_ } | Select-Object -Unique)
    if (-not $ips.Count) { throw "Не удалось узнать адрес $target" }
    $e = Find-Entry $target
    if ($e) { $script:Entries.Remove($e) }
    $x = Find-Exclude $target
    if ($x) { $x.ips = @(@($x.ips) + $ips | Select-Object -Unique) }
    else {
        $x = [ordered]@{ target = $target; added = (Get-Date).ToString('yyyy-MM-dd HH:mm'); ips = $ips }
        [void]$script:Exclude.Add($x)
    }
    Save-Data
    Sync-Routes
    Write-Log "Всегда через VPN: $target ($($ips -join ', '))"
    return $x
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
    Sync-Routes
    Write-Log "Убрано: $target"
}
function Update-AllHosts {
    $changed = $false
    foreach ($e in $script:Entries) {
        if ($e.target -match '^\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?$') { continue }
        $new = @(Resolve-Host $e.target | Where-Object { (Test-PublicIp $_) -and ($e.ips -notcontains $_) -and ($script:DenyIps -notcontains $_) -and ($SharedIps -notcontains $_) })
        if ($new.Count) {
            $merged = @(@($e.ips) + $new | Select-Object -Unique)
            if ($merged.Count -gt $MaxIps) { $merged = $merged[($merged.Count - $MaxIps)..($merged.Count - 1)] }
            $e.ips = $merged; $changed = $true
            Write-Log "Новые адреса $($e.target): $($new -join ', ')"
        }
    }
    if ($changed) { Save-Data }
}

function Get-RouteKind([string]$ip) {
    try {
        $r = Find-NetRoute -RemoteIPAddress $ip -ErrorAction Stop | Select-Object -First 1
        $alias = $r.InterfaceAlias
        $direct = $script:Gw -and ($r.InterfaceIndex -eq $script:Gw.IfIndex)
        return [ordered]@{ ip = $ip; via = $alias; direct = [bool]$direct }
    } catch { return [ordered]@{ ip = $ip; via = $null; direct = $false } }
}
function Test-Site([string]$h) {
    $ips = @(Resolve-Host $h)
    $res = [ordered]@{ host = $h; ok = $false; status = $null; ms = $null; error = $null; routes = @($ips | Select-Object -First 4 | ForEach-Object { Get-RouteKind $_ }) }
    if (-not $ips.Count) {
        $res.error = if (Test-OnlyIpv6 $h) { 'у сайта только IPv6-адрес' } else { 'имя не находится в DNS' }
        return $res
    }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try {
        $req = [System.Net.HttpWebRequest]::Create("https://$h/")
        $req.Method = 'GET'; $req.Timeout = 8000; $req.ReadWriteTimeout = 8000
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
    [string[]]$wanted = @($script:Applied.Keys)
    $ips = @(if ($e -and @($e.ips).Count) { $e.ips } else { Resolve-Host $h })
    $covered = $ips.Count -gt 0
    foreach ($ip in $ips) {
        if (-not [VbNet]::InAny([string]$ip, $wanted)) { $covered = $false; break }
    }
    $ip = if ($seenIp -and (Test-PublicIp $seenIp)) { $seenIp } elseif ($ips.Count) { [string]$ips[0] } else { $null }
    # "мимо VPN" считаем по своим маршрутам: быстро, без Find-NetRoute (он думает до 0,6 с)
    $direct = [bool]($ip -and [VbNet]::InAny([string]$ip, $wanted))
    $only6 = (-not $ips.Count) -and (Test-OnlyIpv6 $h)
    return [ordered]@{ host = $h; listed = [bool]$e; covered = [bool]$covered; denied = (Test-DeniedHost $h); entry = $e; ips = $ips;
                       excluded = [bool](Find-Exclude $h);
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
        }
    } catch { Write-Log "База стран: $($_.Exception.Message)" }
}

# ---------- наборы подсетей (YouTube/Google, Telegram) ----------
if (-not ('VbNet' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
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
        var parts = c.Trim().Split('/');
        ulong ip; int len = 32;
        if (!TryIp(parts[0], out ip)) return false;
        if (parts.Length > 1 && (!int.TryParse(parts[1], out len) || len < 0 || len > 32)) return false;
        ulong size = 1UL << (32 - len);
        start = ip & ~(size - 1) & 0xFFFFFFFFUL;
        end = start + size - 1;
        return true;
    }
    public static bool InAny(string ip, string[] prefixes) {
        ulong v; if (ip == null || !TryIp(ip, out v) || prefixes == null) return false;
        foreach (var p in prefixes) { ulong s, e; if (TryCidr(p, out s, out e) && v >= s && v <= e) return true; }
        return false;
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
    static List<ulong[]> ToRanges(string[] cidrs) {
        var l = new List<ulong[]>();
        foreach (var c in cidrs) { ulong s, e; if (TryCidr(c, out s, out e)) l.Add(new[] { s, e }); }
        return Merge(l);
    }
    public static string[] Subtract(string[] include, string[] exclude) {
        var inc = ToRanges(include); var exc = ToRanges(exclude ?? new string[0]);
        var res = new List<ulong[]>();
        foreach (var r in inc) {
            ulong s = r[0], e = r[1]; bool alive = true;
            foreach (var x in exc) {
                if (!alive) break;
                if (x[1] < s || x[0] > e) continue;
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
                outList.Add(string.Format("{0}.{1}.{2}.{3}/{4}", (s >> 24) & 255, (s >> 16) & 255, (s >> 8) & 255, s & 255, len));
                s += size;
            }
        }
        return outList.ToArray();
    }
}
'@
}
$SetDefs = [ordered]@{
    youtube  = @{ title = 'YouTube и Google'; check = 'www.youtube.com'; note = 'Подсети Google без Google Cloud (goog.json)' }
    telegram = @{ title = 'Telegram'; check = 'web.telegram.org'; note = 'Подсети Telegram (cidr.txt)' }
    ru       = @{ title = 'Российские сервисы'; check = 'www.avito.ru'; note = 'Сети Яндекса, VK, банков, маркетплейсов и госсервисов (RIPE)' }
}
# сети (AS) российских сервисов, которые не пускают через VPN
$RuAsns = @(
    13238,  # Яндекс
    200350, # Yandex Cloud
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
    $prefixes = Get-SetPrefixes $id
    $e = Find-Entry $target
    if (-not $e) {
        $e = [ordered]@{ target = $target; note = $SetDefs[$id].note; added = (Get-Date).ToString('yyyy-MM-dd HH:mm'); ips = @(); prefixes = @(); updated = '' }
        [void]$script:Entries.Add($e)
    }
    $e.prefixes = $prefixes
    $e.updated = (Get-Date).ToString('yyyy-MM-dd HH:mm')
    Save-Data
    Write-Log "Набор $($SetDefs[$id].title): $($prefixes.Count) подсетей, прописываю маршруты"
    Sync-Routes
    return $e
}
function Update-Sets {
    foreach ($e in @($script:Entries)) {
        if ($e.target -notlike 'set:*') { continue }
        $id = $e.target.Substring(4)
        $old = $null
        try { $old = [datetime]::ParseExact([string]$e.updated, 'yyyy-MM-dd HH:mm', $null) } catch {}
        if ($old -and $old -gt (Get-Date).AddDays(-7) -and @($e.prefixes).Count) { continue }
        try {
            $new = Get-SetPrefixes $id
            if ((@($new) -join ',') -ne (@($e.prefixes) -join ',')) { Write-Log "Набор $id обновлён: $($new.Count) подсетей" }
            $e.prefixes = $new
            $e.updated = (Get-Date).ToString('yyyy-MM-dd HH:mm')
            Save-Data
            Sync-Routes
        } catch { Write-Log "Набор $id не обновился: $($_.Exception.Message)" }
    }
}
function Get-CoveringSet([string]$ip) {
    if (-not $ip) { return $null }
    foreach ($e in $script:Entries) {
        if ($e.target -like 'set:*' -and [VbNet]::InAny($ip, [string[]]@($e.prefixes))) { return $SetDefs[$e.target.Substring(4)].title }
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
    [string[]]$applied = @($script:Applied.Keys)
    foreach ($probe in $VpnProbes) {
        if ([VbNet]::InAny($probe, $applied)) { continue }
        try {
            $r = Find-NetRoute -RemoteIPAddress $probe -ErrorAction Stop | Select-Object -First 1
            return ($r.InterfaceIndex -ne $gw.IfIndex)
        } catch { return $null }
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
    $routes = @{}
    foreach ($p in $script:Applied.Keys) { $routes[$p] = $true }
    return [ordered]@{
        gateway = if ($script:Gw) { [ordered]@{ nextHop = $script:Gw.NextHop; alias = $script:Gw.Alias } } else { $null }
        zapret = (Get-ZapretStatus)
        exclude = @($script:Exclude | ForEach-Object { [ordered]@{ target = $_.target; added = $_.added; ips = @($_.ips) } })
        sets = @($SetDefs.Keys | ForEach-Object { [ordered]@{ id = $_; title = $SetDefs[$_].title; added = [bool](Find-Entry "set:$_") } })
        entries = @($script:Entries | ForEach-Object {
            $e = $_
            $pref = @(Get-EntryPrefixes $e)
            if ($e.target -like 'set:*') {
                $id = $e.target.Substring(4)
                return [ordered]@{ target = $e.target; kind = 'set'; title = $SetDefs[$id].title; check = $SetDefs[$id].check; note = $SetDefs[$id].note;
                                   added = $e.added; updated = $e.updated; count = $pref.Count; ips = @(); geo = [ordered]@{};
                                   active = (@($pref | Where-Object { $routes.ContainsKey($_) }).Count -eq $pref.Count -and $pref.Count -gt 0) }
            }
            $geo = [ordered]@{}
            $base = if ($e.target -match '^\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?$') { @($e.target.Split('/')[0]) } else { @($e.ips) }
            foreach ($ip in $base) { $g = Get-Geo $ip; if ($g) { $geo[$ip] = $g.code } }
            [ordered]@{ target = $e.target; note = $e.note; added = $e.added; ips = @($e.ips); geo = $geo;
                        active = (@($pref | Where-Object { $routes.ContainsKey($_) }).Count -eq $pref.Count -and $pref.Count -gt 0) }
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
                [string[]]$wanted = @($script:Applied.Keys)
                $res = [ordered]@{}
                foreach ($ip in @(([string]$req.QueryString['ips']) -split ',' | Where-Object { Test-IPv4 $_ } | Select-Object -First 200)) {
                    $res[$ip] = [VbNet]::InAny($ip, $wanted)
                }
                Send-Json $ctx 200 $res; return
            }
            '^/api/check$' {
                $h = Get-HostName $req.QueryString['host']
                if (-not $h -or $h -match '^\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?$') { Send-Json $ctx 400 @{ error = 'Нужно имя сайта' }; return }
                Send-Json $ctx 200 (Test-Site $h); return
            }
            '^/api/exclude$' {
                # сайт всегда через VPN: {host, ips}
                if ($req.HttpMethod -ne 'POST') { Send-Json $ctx 405 @{ error = 'POST' }; return }
                $body = Read-Body $ctx
                $t = Get-HostName ([string]$body.host)
                if (-not $t) { Send-Json $ctx 400 @{ error = 'Неверный адрес' }; return }
                $x = Add-Exclude $t @($body.ips | Where-Object { $_ -is [string] -and (Test-IPv4 $_) })
                Send-Json $ctx 200 ([ordered]@{ exclude = $x; list = (Get-Snapshot) }); return
            }
            '^/api/(add|remove)$' {
                if ($req.HttpMethod -ne 'POST') { Send-Json $ctx 405 @{ error = 'POST' }; return }
                $body = Read-Body $ctx
                if ([string]$body.host -match '^set:([a-z]+)$') {
                    $sid = $Matches[1]
                    if ($path -eq '/api/remove') { Remove-Target "set:$sid"; Send-Json $ctx 200 (Get-Snapshot); return }
                    $e = Add-Set $sid
                    Send-Json $ctx 200 ([ordered]@{ entry = [ordered]@{ target = $e.target; ips = @(); count = @($e.prefixes).Count }; list = (Get-Snapshot) }); return
                }
                $t = Get-HostName ([string]$body.host)
                if (-not $t) { Send-Json $ctx 400 @{ error = 'Неверный адрес' }; return }
                if ($path -eq '/api/remove') { Remove-Target $t; Send-Json $ctx 200 (Get-Snapshot); return }
                # soft: добавление "заодно" с другим сайтом - то, что держат в VPN, не трогаем
                if ($body.soft -and ((Find-Exclude $t) -or (Test-DeniedHost $t))) { Send-Json $ctx 200 ([ordered]@{ skipped = $true }); return }
                $e = Add-Target $t @($body.ips) ([string]$body.note)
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
Write-Log "Старт помощника (pid $PID)"
$script:Entries = Load-Data
$script:Exclude = Load-Exclude
Load-Applied
$script:Settings = Load-Settings
$sw = [Diagnostics.Stopwatch]::StartNew()
Update-DenyIps
$tDeny = $sw.ElapsedMilliseconds
Sync-Routes
$tSync = $sw.ElapsedMilliseconds - $tDeny
if (Test-Path $GeoFile) {
    try { $n = [VbGeo]::Load($GeoFile); Write-Log "База стран загружена: $n диапазонов (запуск: адреса Claude $tDeny мс, маршруты $tSync мс, база $($sw.ElapsedMilliseconds - $tDeny - $tSync) мс)" }
    catch { Write-Log "База стран: $($_.Exception.Message)" }
}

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
                    $missing = $false
                    if ($gw) {
                        $haveNow = @{}
                        foreach ($r in @(Get-NetRoute -AddressFamily IPv4 -InterfaceIndex $gw.IfIndex -ErrorAction SilentlyContinue)) {
                            if ($r.NextHop -eq $gw.NextHop) { $haveNow[$r.DestinationPrefix] = $true }
                        }
                        foreach ($p in @($script:Applied.Keys)) { if (-not $haveNow.ContainsKey($p)) { $missing = $true; break } }
                    }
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
