# VPN-обход: установка.
# Один раз спрашивает права администратора (UAC), регистрирует задачу Планировщика "VPN Bypass"
# (помощник от SYSTEM при старте Windows и при входе), переносит старые ручные маршруты
# в список bypass.json и делает ярлык "VPN обход" на рабочем столе.
param([switch]$Elevated)
$ErrorActionPreference = 'Stop'
$Root = $PSScriptRoot
$LogFile = Join-Path $Root 'install.log'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    $desktop = [Environment]::GetFolderPath('Desktop')
    Remove-Item $LogFile -ErrorAction SilentlyContinue
    $p = Start-Process powershell.exe -Verb RunAs -Wait -PassThru -WindowStyle Hidden -ArgumentList @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"", '-Elevated')
    if (Test-Path $LogFile) { Get-Content $LogFile -Encoding UTF8 }
    # ярлык делаем от имени пользователя, чтобы он лёг на его рабочий стол
    $lnk = Join-Path $desktop 'VPN обход.url'
    $ico = Join-Path $Root 'extension\icons\vpn.ico'
    $text = "[InternetShortcut]`r`nURL=http://127.0.0.1:47800/`r`n"
    if (Test-Path $ico) { $text += "IconFile=$ico`r`nIconIndex=0`r`n" }
    [IO.File]::WriteAllText($lnk, $text, [Text.Encoding]::ASCII)
    "Ярлык: $lnk"
    exit $p.ExitCode
}

function Log([string]$m) { Add-Content -Path $LogFile -Value $m -Encoding UTF8 }

try {
    # 1. остановить старый помощник
    Get-ScheduledTask -TaskName 'VPN Bypass' -ErrorAction SilentlyContinue | Stop-ScheduledTask -ErrorAction SilentlyContinue
    Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" |
        Where-Object { $_.CommandLine -like '*vpn-bypass\service.ps1*' } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }

    # 2. перенести старые ручные маршруты (route -p add <ip> mask ... <шлюз> metric 1)
    $dataFile = Join-Path $Root 'bypass.json'
    $persistent = @(Get-NetRoute -AddressFamily IPv4 -PolicyStore PersistentStore -ErrorAction SilentlyContinue |
        Where-Object { $_.DestinationPrefix -ne '0.0.0.0/0' -and $_.NextHop -ne '0.0.0.0' -and $_.RouteMetric -eq 1 })
    $entries = New-Object System.Collections.ArrayList
    if ($persistent.Count -and (Test-Path $dataFile)) {
        # существующий список сохраняем как есть, со всеми полями (наборы подсетей тоже)
        foreach ($e in @(([IO.File]::ReadAllText($dataFile, [Text.Encoding]::UTF8) | ConvertFrom-Json).entries)) {
            $copy = [ordered]@{}
            foreach ($prop in $e.PSObject.Properties) { $copy[$prop.Name] = $prop.Value }
            [void]$entries.Add($copy)
        }
    }
    $now = (Get-Date).ToString('yyyy-MM-dd HH:mm')
    $migrated = 0
    foreach ($r in $persistent) {
        $p = $r.DestinationPrefix
        $target = if ($p.EndsWith('/32')) { $p.Split('/')[0] } else { $p }
        $note = 'перенесено из старых маршрутов'
        if (-not ($entries | Where-Object { $_.target -eq $target })) {
            $migrated++
            [string[]]$ips = @()
            if ($target -match '^[a-z]') { $ips = @($p.Split('/')[0]) }
            [void]$entries.Add([ordered]@{ target = $target; note = $note; added = $now; ips = $ips })
            Log "Перенесён старый маршрут $p -> $target"
        }
        # постоянную копию убираем, рабочий маршрут остаётся до запуска помощника
        Remove-NetRoute -DestinationPrefix $p -NextHop $r.NextHop -PolicyStore PersistentStore -Confirm:$false -ErrorAction SilentlyContinue
    }
    if ($migrated) {
        $json = ConvertTo-Json ([ordered]@{ entries = @($entries | ForEach-Object { $_ }) }) -Depth 6
        [IO.File]::WriteAllText($dataFile, $json, (New-Object System.Text.UTF8Encoding($false)))
    }

    # 3. задача Планировщика
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' `
        -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$Root\service.ps1`""
    $triggers = @((New-ScheduledTaskTrigger -AtStartup), (New-ScheduledTaskTrigger -AtLogOn))
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
        -MultipleInstances IgnoreNew -StartWhenAvailable
    Register-ScheduledTask -TaskName 'VPN Bypass' -Action $action -Trigger $triggers -Principal $principal `
        -Settings $settings -Description "VPN-обход: сайты из списка $Root\bypass.json идут мимо VPN" -Force | Out-Null
    Start-ScheduledTask -TaskName 'VPN Bypass'
    Log 'Задача "VPN Bypass" зарегистрирована и запущена'

    # 4. дождаться помощника
    $ok = $false
    for ($i = 0; $i -lt 20 -and -not $ok; $i++) {
        Start-Sleep -Milliseconds 500
        try { $null = Invoke-WebRequest 'http://127.0.0.1:47800/api/ping' -Headers @{ 'X-Bypass' = '1' } -UseBasicParsing -TimeoutSec 2; $ok = $true } catch {}
    }
    Log $(if ($ok) { 'Помощник отвечает на http://127.0.0.1:47800/' } else { 'Помощник не ответил, смотрите bypass.log' })
    exit 0
} catch {
    Log "Ошибка установки: $($_.Exception.Message)"
    exit 1
}
