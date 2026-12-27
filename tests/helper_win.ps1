# Помощник для Windows (service.ps1) для тестов: свой порт и папка, маршруты системы и DNS не трогает.
param([int]$Port, [string]$Dir, [string]$DnsFile)
$src = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\service.ps1'), [Text.Encoding]::UTF8)
$at = $src.IndexOf('# ---------- main ----------')
if ($at -lt 0) { throw 'main not found' }
$copy = Join-Path $Dir 'service-test.ps1'
[IO.File]::WriteAllText($copy, $src.Substring(0, $at), (New-Object Text.UTF8Encoding($true)))
. $copy -Port $Port
$Dns = [IO.File]::ReadAllText($DnsFile) | ConvertFrom-Json
function Resolve-Host([string]$h) { if ($Dns.PSObject.Properties[$h]) { return @($Dns.$h) }; return @() }
function Test-OnlyIpv6([string]$h) { return $false }
function Get-Geo([string]$ip) { return $null }
function Test-Site([string]$h, [int]$ms = 8000) { return [ordered]@{ ok = $true; routes = @() } }
function Get-SetPrefixes([string]$id) { return ,[string[]]@('142.250.0.0/15', '74.125.0.0/16', '8.8.8.0/24') }
function Get-Snapshot { return [ordered]@{ entries = @($script:Entries | ForEach-Object { $_ }); exclude = @($script:Exclude | ForEach-Object { $_ }) } }
function Sync-Routes {
    [string[]]$w = @(Get-WantedPrefixes)
    $script:Applied = @{}; foreach ($p in $w) { $script:Applied[$p] = 'test' }
    $script:AppliedIdx = New-Object VbRanges (,$w)
    [IO.File]::WriteAllText((Join-Path $Root 'wanted.json'), (ConvertTo-Json @($w | Sort-Object)))
}
$script:DenyIps = @()
$script:Entries = Load-Data
$script:Exclude = Load-Exclude
Remove-GoogleEntries
Sync-Routes
$listener = New-Object Net.HttpListener
$listener.Prefixes.Add("http://127.0.0.1:$Port/")
$listener.Start()
while ($true) { Invoke-Request ($listener.GetContext()) }
