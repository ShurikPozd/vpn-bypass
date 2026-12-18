# VPN-обход: удаление. Останавливает помощник, убирает задачу и маршруты из списка.
# Сам список bypass.json остаётся (на случай повторной установки).
$ErrorActionPreference = 'Stop'
$Root = $PSScriptRoot
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Start-Process powershell.exe -Verb RunAs -Wait -WindowStyle Hidden -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    Remove-Item (Join-Path ([Environment]::GetFolderPath('Desktop')) 'VPN обход.url') -ErrorAction SilentlyContinue
    'VPN-обход удалён'
    exit
}
Get-ScheduledTask -TaskName 'VPN Bypass' -ErrorAction SilentlyContinue | Stop-ScheduledTask -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName 'VPN Bypass' -Confirm:$false -ErrorAction SilentlyContinue
Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" |
    Where-Object { $_.CommandLine -like '*vpn-bypass\service.ps1*' } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
$data = Join-Path $Root 'bypass.json'
if (Test-Path $data) {
    foreach ($e in @(([IO.File]::ReadAllText($data, [Text.Encoding]::UTF8) | ConvertFrom-Json).entries)) {
        $prefixes = if ($e.target -match '/') { @($e.target) } elseif ($e.target -match '^\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?$') { @("$($e.target)/32") } else { @($e.ips | ForEach-Object { "$_/32" }) }
        foreach ($p in $prefixes) {
            Get-NetRoute -AddressFamily IPv4 -DestinationPrefix $p -ErrorAction SilentlyContinue |
                Where-Object { $_.RouteMetric -eq 1 } | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
        }
    }
}
