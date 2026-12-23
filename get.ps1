# Установка VPN-обхода на Windows одной строкой (в обычном окне PowerShell):
#   irm https://raw.githubusercontent.com/ShurikPozd/vpn-bypass/main/get.ps1 | iex
# Та же строка обновляет программу до последней версии, список сайтов остаётся.
# Файл намеренно без BOM: с ним "irm | iex" в PowerShell 5.1 падает на первой строке.
function Install-VpnBypass {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    $ref = if ($env:VPN_BYPASS_REF) { $env:VPN_BYPASS_REF } else { 'refs/heads/main' }
    if ($ref -notmatch '^[\w./-]+$') { throw 'Неверный VPN_BYPASS_REF' }
    $dest = Join-Path $env:ProgramFiles 'vpn-bypass'
    $api = 'http://127.0.0.1:47800'
    $h = @{ 'X-Bypass' = '1' }

    Write-Host "`n1/3 Ставлю помощника" -ForegroundColor Green
    Write-Host 'Windows спросит разрешение: нажмите "Да". Дальше около минуты.'

    # Часть с правами администратора: скачивает сразу в защищённую папку Program Files,
    # чтобы файлы службы никто не мог подменить по дороге.
    $admin = @'
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$dest = Join-Path $env:ProgramFiles 'vpn-bypass'
$new = Join-Path $env:ProgramFiles 'vpn-bypass.new'
New-Item -ItemType Directory -Force $dest | Out-Null
$log = Join-Path $dest 'get.log'
Set-Content $log '' -Encoding UTF8
try {
    $task = Get-ScheduledTask -TaskName 'VPN Bypass' -ErrorAction SilentlyContinue
    if ($task -and ([string]$task.Actions[0].Arguments) -notlike "*$dest\service.ps1*") {
        throw "VPN-обход уже установлен из другой папки, ничего не меняю: $($task.Actions[0].Arguments -replace '^.*-File\s*', '')"
    }
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    if (Test-Path $new) { Remove-Item $new -Recurse -Force }
    New-Item -ItemType Directory $new | Out-Null
    Invoke-WebRequest 'https://codeload.github.com/ShurikPozd/vpn-bypass/zip/__REF__' -OutFile "$new\src.zip" -UseBasicParsing
    Expand-Archive "$new\src.zip" "$new\src"
    $src = (Get-ChildItem "$new\src" -Directory | Select-Object -First 1).FullName
    foreach ($f in 'service.ps1', 'bypass.ps1', 'install.ps1', 'uninstall.ps1', 'README.md', 'LICENSE') { Copy-Item "$src\$f" $dest -Force }
    foreach ($d in 'ui', 'extension') {
        if (Test-Path "$dest\$d") { Remove-Item "$dest\$d" -Recurse -Force }
        Copy-Item "$src\$d" $dest -Recurse
    }
    & "$dest\install.ps1"
    if ($LASTEXITCODE) { throw "install.ps1: $(Get-Content "$dest\install.log" -Tail 1 -Encoding UTF8)" }
    $code = 0
} catch {
    Add-Content $log $_.Exception.Message -Encoding UTF8
    $code = 1
} finally {
    Remove-Item $new -Recurse -Force -ErrorAction SilentlyContinue
}
exit $code
'@.Replace('__REF__', $ref)
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($admin))
    try {
        $p = Start-Process powershell.exe -Verb RunAs -Wait -PassThru -WindowStyle Hidden -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $enc
    } catch {
        Write-Host 'Без разрешения помощника не поставить. Запустите команду ещё раз и нажмите "Да".' -ForegroundColor Red
        return
    }
    $ok = $false
    if ($p.ExitCode -eq 0) {
        for ($i = 0; $i -lt 160 -and -not $ok; $i++) {
            try { $null = Invoke-RestMethod "$api/api/ping" -Headers $h -TimeoutSec 2; $ok = $true } catch { Start-Sleep -Milliseconds 500 }
        }
    }
    if (-not $ok) {
        Write-Host 'Не получилось установить:' -ForegroundColor Red
        Get-Content (Join-Path $dest 'get.log') -Encoding UTF8 -ErrorAction SilentlyContinue | Where-Object { $_ } | Write-Host
        return
    }

    # ярлык на страницу со списком
    $lnk = Join-Path ([Environment]::GetFolderPath('Desktop')) 'VPN обход.url'
    [IO.File]::WriteAllText($lnk, "[InternetShortcut]`r`nURL=$api/`r`nIconFile=$dest\extension\icons\vpn.ico`r`nIconIndex=0`r`n", [Text.Encoding]::ASCII)

    Write-Host "`n2/3 Включаю российские сайты мимо VPN" -ForegroundColor Green
    # только для нового списка: если человек уже настроил его сам, ничего не добавляем
    try {
        if (@((Invoke-RestMethod "$api/api/list" -Headers $h -TimeoutSec 30).entries | Where-Object { $_ }).Count) {
            Write-Host 'Список уже есть, оставляю как был.'
        } else {
            # rugeo - все IP России, ru - зарубежные серверы Яндекса, VK, банков и маркетплейсов
            foreach ($s in 'rugeo', 'ru') {
                $null = Invoke-RestMethod "$api/api/add" -Method Post -Headers $h -ContentType 'application/json' -Body "{""host"":""set:$s""}" -TimeoutSec 180
            }
            Write-Host 'Готово: российские сайты пойдут мимо VPN, остальные через VPN.'
        }
    } catch {
        Write-Host "Получилось не всё: включите готовые наборы кнопками на странице $api/" -ForegroundColor Yellow
    }

    Write-Host "`n3/3 Осталось добавить кнопку в браузер" -ForegroundColor Green
    Write-Host "Открываю страницу с тремя шагами: $api/setup.html"
    if (-not $env:VPN_BYPASS_NO_OPEN) {
        Start-Process explorer.exe "/select,`"$dest\extension`""
        Start-Sleep 1
        try { Start-Process chrome.exe "$api/setup.html" } catch { Start-Process "$api/setup.html" }
    }
}
Install-VpnBypass
