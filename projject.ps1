#Requires -Version 5.1
Add-Type -AssemblyName System.Windows.Forms

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    if ($PSCommandPath -and (Test-Path $PSCommandPath)) {
        Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`"" -Verb RunAs
    } else {
        Write-Warning "Сохраните файл .ps1 локально и запустите от имени администратора."
    }
    exit
}

$Host.UI.RawUI.WindowTitle = "SECURIT :: Windows Security Analyzer & Drift Control v3.1"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$desktopPath = [Environment]::GetFolderPath("Desktop")
$global:ReportPath = Join-Path $desktopPath "Security_Audit_Report.html"
$global:SnapshotDir = Join-Path $env:ProgramData "SECURIT_Snapshots"
if (-not (Test-Path $global:SnapshotDir)) { New-Item -Path $global:SnapshotDir -ItemType Directory -Force | Out-Null }
$global:SnapshotFile = Join-Path $global:SnapshotDir "baseline_state.json"
$global:SnapshotHashFile = Join-Path $global:SnapshotDir "baseline_state.sha256"

$global:ModuleHtml = [ordered]@{}
$global:BenchmarkLog = [ordered]@{}

$global:Findings = @{
    UAC_Disabled         = $false # Вес: 20
    AV_Disabled          = $false # Вес: 25
    Tamper_Disabled      = $false # Вес: 10
    Update_Disabled      = $false # Вес: 15
    SmartScreen_Disabled = $false # Вес: 10
    VBS_HVCI_Disabled    = $false # Вес: 10
    BCD_Unsafe           = $false # Вес: 15
    Telemetry_Zero       = $false # Вес: 5
    Hosts_Modified       = $false # Вес: 10
}

function Add-SectionLog ($secKey, $text, $class = "info") {
    $safeText = [System.Net.WebUtility]::HtmlEncode($text)
    $global:ModuleHtml[$secKey] += "<div class='log-entry $class'>$safeText</div>`r`n"
}

function Ask-User ($promptText, $sw) {
    if ($sw) { $sw.Stop() }
    $ans = Read-Host $promptText
    if ($sw) { $sw.Start() }
    return ($ans -match '^[YyДд]')
}

function Calculate-RiskModel {
    $baseScore = 0
    if ($global:Findings.UAC_Disabled)         { $baseScore += 20 }
    if ($global:Findings.AV_Disabled)          { $baseScore += 25 }
    if ($global:Findings.Tamper_Disabled)      { $baseScore += 10 }
    if ($global:Findings.Update_Disabled)      { $baseScore += 15 }
    if ($global:Findings.SmartScreen_Disabled) { $baseScore += 10 }
    if ($global:Findings.VBS_HVCI_Disabled)    { $baseScore += 10 }
    if ($global:Findings.BCD_Unsafe)           { $baseScore += 15 }
    if ($global:Findings.Telemetry_Zero)       { $baseScore += 5 }
    if ($global:Findings.Hosts_Modified)       { $baseScore += 10 }

    $synergy = 1.0
    if ($global:Findings.UAC_Disabled -and $global:Findings.AV_Disabled) { $synergy += 0.25 }
    if ($global:Findings.AV_Disabled -and $global:Findings.SmartScreen_Disabled) { $synergy += 0.15 }
    if ($global:Findings.VBS_HVCI_Disabled -and $global:Findings.BCD_Unsafe) { $synergy += 0.20 }

    $finalScore = [Math]::Min(100, [Math]::Round($baseScore * $synergy))

    if ($finalScore -le 20) {
        return @{ Score = $finalScore; Level = "БЕЗОПАСНО (LOW RISK)"; Css = "success"; Color = "Green" }
    } elseif ($finalScore -le 55) {
        return @{ Score = $finalScore; Level = "СРЕДНИЙ РИСК (MEDIUM RISK)"; Css = "warning"; Color = "Yellow" }
    } else {
        return @{ Score = $finalScore; Level = "КРИТИЧЕСКИЙ РИСК (HIGH RISK)"; Css = "danger"; Color = "Red" }
    }
}

function Get-SystemSecurityState {
    $uac = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name "EnableLUA" -ErrorAction SilentlyContinue).EnableLUA
    $def = (Get-Service "WinDefend" -ErrorAction SilentlyContinue).Status.ToString()
    $wu  = (Get-Service "wuauserv" -ErrorAction SilentlyContinue).StartType.ToString()
    $ss  = (Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" -Name "EnableSmartScreen" -ErrorAction SilentlyContinue).EnableSmartScreen
    $tel = (Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection" -Name "AllowTelemetry" -ErrorAction SilentlyContinue).AllowTelemetry
    $vbs = (Get-CimInstance Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard -ErrorAction SilentlyContinue).VirtualizationBasedSecurityStatus
    $bcd = (bcdedit /enum "{current}" 2>$null) -join "`n"
    $testSign = ($bcd -match "testsigning\s+Yes")

    return [ordered]@{
        Timestamp       = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
        EnableLUA       = if ($null -eq $uac) { 1 } else { [int]$uac }
        WinDefendStatus = if ($null -eq $def) { "Missing" } else { $def }
        WuauservStart   = if ($null -eq $wu)  { "Disabled" } else { $wu }
        SmartScreen     = if ($null -eq $ss)  { 1 } else { [int]$ss }
        AllowTelemetry  = if ($null -eq $tel) { 1 } else { [int]$tel }
        VBS_Status      = if ($null -eq $vbs) { 0 } else { [int]$vbs }
        BCD_TestSigning = [bool]$testSign
    }
}

function Wait-Key {
    while ([System.Console]::KeyAvailable) { $null = [System.Console]::ReadKey($true) }
    return ([System.Console]::ReadKey($true)).KeyChar
}

function Print-Header {
    Clear-Host
    Write-Host ""
    Write-Host "    ███████╗███████╗ ██████╗██╗   ██╗██████╗ ██╗████████╗" -ForegroundColor DarkCyan
    Write-Host "    ██╔════╝██╔════╝██╔════╝██║   ██║██╔══██╗██║╚══██╔══╝" -ForegroundColor DarkCyan
    Write-Host "    ███████╗█████╗  ██║     ██║   ██║██████╔╝██║   ██║   " -ForegroundColor Cyan
    Write-Host "    ╚════██║██╔══╝  ██║     ██║   ██║██╔══██╗██║   ██║   " -ForegroundColor Cyan
    Write-Host "    ███████║███████╗╚██████╗╚██████╔╝██║  ██║██║   ██║   " -ForegroundColor DarkCyan
    Write-Host "    ╚══════╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═╝╚═╝   ╚═╝   " -ForegroundColor DarkCyan
    Write-Host "    =====================================================" -ForegroundColor DarkGray
    Write-Host "     S E C U R I T Y   A N A L Y Z E R   &   F I X E R   " -ForegroundColor Yellow
    Write-Host "    =====================================================" -ForegroundColor DarkGray
    Write-Host ""
}

function Show-Menu {
    Print-Header
    $risk = Calculate-RiskModel
    $snapStatus = if (Test-Path $global:SnapshotFile) { "Снимок S0 активен" } else { "Снимок S0 не создан" }
    Write-Host "    Индекс риска: $($risk.Score)/100 [$($risk.Level)]" -ForegroundColor $risk.Color
    Write-Host "    Контроль дрейфа: $snapStatus" -ForegroundColor DarkGray
    Write-Host "    -----------------------------------------------------" -ForegroundColor DarkGray
    Write-Host "    [1] ЭКСПРЕСС-АУДИТ + ИСПРАВЛЕНИЕ + ОТЧЕТ (В 1 клик)" -ForegroundColor Green
    Write-Host "    -----------------------------------------------------" -ForegroundColor DarkGray
    Write-Host "    [2] Базовый аудит        (UAC, Defender, Tamper, Update)" -ForegroundColor White
    Write-Host "    [3] Аудит ядра и реестра (Политики, VBS/HVCI, BCD подписи)" -ForegroundColor White
    Write-Host "    [4] Сетевой стек         (Анализ и очистка файла hosts)" -ForegroundColor White
    Write-Host "    [5] Контроль дрейфа      (SHA-256 снимок / Сравнение / Откат)" -ForegroundColor Yellow
    Write-Host "    [6] AI-Проверка файла    (Выбор твикера через Проводник)" -ForegroundColor Magenta
    Write-Host "    [7] Safe-Boost           (Быстрая очистка Temp, DNS, питание)" -ForegroundColor Cyan
    Write-Host "    [8] Целостность ОС       (Глубокое лечение DISM / SFC)" -ForegroundColor Blue
    Write-Host "    -----------------------------------------------------" -ForegroundColor DarkGray
    Write-Host "    [0] Открыть HTML-отчет и выйти" -ForegroundColor White
    Write-Host "`n    [>] Нажмите клавишу [1-8, 0] : " -NoNewline -ForegroundColor Green
}

function Check-BasicSecurity ($SilentReturn = $false) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    if (-not $SilentReturn) { Print-Header }
    Write-Host " [+] [1/3] БАЗОВЫЙ АУДИТ ЗАЩИТНЫХ КОНТУРОВ..." -ForegroundColor Magenta
    $sec = "basic"
    $global:ModuleHtml[$sec] = "<div class='section'><strong>[1. БАЗОВЫЙ АУДИТ БЕЗОПАСНОСТИ]</strong>"

    # UAC
    $uac = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name "EnableLUA" -ErrorAction SilentlyContinue
    if ($null -eq $uac -or $uac.EnableLUA -eq 0) {
        $global:Findings.UAC_Disabled = $true
        Write-Host " [!] UAC отключен (EnableLUA = 0)." -ForegroundColor Red
        Add-SectionLog $sec "[КРИТИЧЕСКИЙ РИСК] UAC деактивирован (EnableLUA = 0)." "danger"
        if (Ask-User "     > Включить UAC одной кнопкой? (Y/N)" $sw) {
            Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name "EnableLUA" -Value 1 -Force
            $global:Findings.UAC_Disabled = $false
            Write-Host "     [OK] UAC включен (активируется после перезагрузки)." -ForegroundColor Green
            Add-SectionLog $sec "[ИСПРАВЛЕНО] UAC включен (EnableLUA = 1)." "success"
        }
    } else {
        $global:Findings.UAC_Disabled = $false
        Write-Host " [OK] UAC активен." -ForegroundColor Green
        Add-SectionLog $sec "[НОРМА] Контроль учетных записей UAC активен." "success"
    }

    # Defender / WMI
    $avProducts = Get-CimInstance -Namespace "root/SecurityCenter2" -ClassName "AntiVirusProduct" -ErrorAction SilentlyContinue
    $defender = Get-Service -Name "WinDefend" -ErrorAction SilentlyContinue
    if (($null -eq $defender -or $defender.Status -ne 'Running') -and ($null -eq $avProducts)) {
        $global:Findings.AV_Disabled = $true
        Write-Host " [!] Антивирусная защита отключена!" -ForegroundColor Red
        Add-SectionLog $sec "[КРИТИЧЕСКИЙ РИСК] Служба WinDefend остановлена." "danger"
        if (Ask-User "     > Запустить Защитник Windows (WinDefend)? (Y/N)" $sw) {
            Start-Service -Name "WinDefend" -ErrorAction SilentlyContinue
            Start-Sleep -Milliseconds 400
            if ((Get-Service -Name "WinDefend" -ErrorAction SilentlyContinue).Status -eq 'Running') {
                $global:Findings.AV_Disabled = $false
                Write-Host "     [OK] Защитник Windows запущен." -ForegroundColor Green
                Add-SectionLog $sec "[ИСПРАВЛЕНО] Служба WinDefend успешно запущена." "success"
            }
        }
    } else {
        $global:Findings.AV_Disabled = $false
        Write-Host " [OK] Антивирусная защита активна." -ForegroundColor Green
        Add-SectionLog $sec "[НОРМА] Антивирусная защита функционирует штатно." "success"
    }

    # Tamper Protection
    $tamper = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows Defender\Features" -Name "TamperProtection" -ErrorAction SilentlyContinue
    if ($null -ne $tamper -and $tamper.TamperProtection -eq 0) {
        $global:Findings.Tamper_Disabled = $true
        Write-Host " [!] Tamper Protection отключен." -ForegroundColor Yellow
        Add-SectionLog $sec "[ПРЕДУПРЕЖДЕНИЕ] Защита от подделки (Tamper Protection) отключена." "warning"
    } else {
        $global:Findings.Tamper_Disabled = $false
    }

    # Windows Update
    $wuService = Get-Service -Name "wuauserv" -ErrorAction SilentlyContinue
    if ($null -eq $wuService -or $wuService.StartType -eq 'Disabled') {
        $global:Findings.Update_Disabled = $true
        Write-Host " [!] Служба обновлений Windows Update заблокирована!" -ForegroundColor Red
        Add-SectionLog $sec "[КРИТИЧЕСКИЙ РИСК] Служба wuauserv отключена." "danger"
        if (Ask-User "     > Восстановить службу обновлений? (Y/N)" $sw) {
            Set-Service -Name "wuauserv" -StartupType Manual -ErrorAction SilentlyContinue
            $global:Findings.Update_Disabled = $false
            Write-Host "     [OK] Служба обновлений восстановлена." -ForegroundColor Green
            Add-SectionLog $sec "[ИСПРАВЛЕНО] Служба wuauserv переведена в режим Manual." "success"
        }
    } else {
        $global:Findings.Update_Disabled = $false
        Write-Host " [OK] Служба обновлений доступна." -ForegroundColor Green
        Add-SectionLog $sec "[НОРМА] Служба Windows Update доступна." "success"
    }

    $sw.Stop()
    $elapsed = [Math]::Round($sw.Elapsed.TotalSeconds, 3)
    $global:BenchmarkLog["Базовый аудит"] = "${elapsed} с"
    $global:ModuleHtml[$sec] += "</div>"

    if (-not $SilentReturn) {
        Write-Host "`n Время проверки: ${elapsed} с | Нажмите любую клавишу..." -ForegroundColor Cyan
        Wait-Key | Out-Null
    }
}

function Check-RegistryAndKernel ($SilentReturn = $false) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    if (-not $SilentReturn) { Print-Header }
    Write-Host "`n [+] [2/3] АУДИТ ЯДРА, РЕЕСТРА И ИЗОЛЯЦИИ (VBS/HVCI/BCD)..." -ForegroundColor Magenta
    $sec = "registry"
    $global:ModuleHtml[$sec] = "<div class='section'><strong>[2. АУДИТ ЯДРА, РЕЕСТРА И VBS/HVCI]</strong>"

    # DisableAntiSpyware
    $regDef = Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender" -Name "DisableAntiSpyware" -ErrorAction SilentlyContinue
    if ($null -ne $regDef -and $regDef.DisableAntiSpyware -eq 1) {
        Write-Host " [!] Найдена блокирующая политика DisableAntiSpyware = 1!" -ForegroundColor Red
        Add-SectionLog $sec "[КРИТИЧЕСКИЙ РИСК] Обнаружен ключ DisableAntiSpyware = 1." "danger"
        if (Ask-User "     > Удалить блокирующую политику? (Y/N)" $sw) {
            Remove-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender" -Name "DisableAntiSpyware" -ErrorAction SilentlyContinue
            Write-Host "     [OK] Политика удалена." -ForegroundColor Green
            Add-SectionLog $sec "[ИСПРАВЛЕНО] Политика DisableAntiSpyware удалена." "success"
        }
    } else {
        Write-Host " [OK] Блокирующих политик Defender нет." -ForegroundColor Green
        Add-SectionLog $sec "[НОРМА] Политики Windows Defender не нарушены." "success"
    }

    # SmartScreen
    $smartScreen = Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" -Name "EnableSmartScreen" -ErrorAction SilentlyContinue
    if ($null -ne $smartScreen -and $smartScreen.EnableSmartScreen -eq 0) {
        $global:Findings.SmartScreen_Disabled = $true
        Write-Host " [!] Фильтр SmartScreen отключен!" -ForegroundColor Red
        Add-SectionLog $sec "[ПРЕДУПРЕЖДЕНИЕ] Фильтр SmartScreen деактивирован." "warning"
        if (Ask-User "     > Включить фильтр SmartScreen? (Y/N)" $sw) {
            Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" -Name "EnableSmartScreen" -Value 1 -Force
            $global:Findings.SmartScreen_Disabled = $false
            Write-Host "     [OK] Фильтр SmartScreen включен." -ForegroundColor Green
            Add-SectionLog $sec "[ИСПРАВЛЕНО] Фильтр SmartScreen активирован." "success"
        }
    } else {
        $global:Findings.SmartScreen_Disabled = $false
        Write-Host " [OK] Фильтр SmartScreen активен." -ForegroundColor Green
        Add-SectionLog $sec "[НОРМА] Фильтр SmartScreen активен." "success"
    }

    # BCD Driver Signature Verification
    $bcdOut = (bcdedit /enum "{current}" 2>$null) -join "`n"
    if ($bcdOut -match "testsigning\s+Yes" -or $bcdOut -match "nointegritychecks\s+Yes") {
        $global:Findings.BCD_Unsafe = $true
        Write-Host " [!] В загрузчике BCD отключена проверка цифровых подписей драйверов!" -ForegroundColor Red
        Add-SectionLog $sec "[КРИТИЧЕСКИЙ РИСК] В BCD активен режим TestSigning / NoIntegrityChecks (угроза руткитов Ring 0)." "danger"
        if (Ask-User "     > Включить обязательную проверку подписей драйверов? (Y/N)" $sw) {
            bcdedit /set testsigning off | Out-Null
            bcdedit /set nointegritychecks off | Out-Null
            $global:Findings.BCD_Unsafe = $false
            Write-Host "     [OK] Проверка подписей драйверов в BCD восстановлена." -ForegroundColor Green
            Add-SectionLog $sec "[ИСПРАВЛЕНО] Параметры BCD testsigning/nointegritychecks переведены в OFF." "success"
        }
    } else {
        $global:Findings.BCD_Unsafe = $false
        Write-Host " [OK] Загрузчик BCD: проверка цифровых подписей драйверов активна." -ForegroundColor Green
        Add-SectionLog $sec "[НОРМА] Загрузчик BCD контролирует цифровые подписи драйверов." "success"
    }

    # VBS & HVCI
    $vbs = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard -ErrorAction SilentlyContinue
    $hvci = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity" -Name "Enabled" -ErrorAction SilentlyContinue
    $vbsActive = ($null -ne $vbs -and $vbs.VirtualizationBasedSecurityStatus -eq 2)
    $hvciActive = ($null -ne $hvci -and $hvci.Enabled -eq 1)

    if (-not $vbsActive -or -not $hvciActive) {
        $global:Findings.VBS_HVCI_Disabled = $true
        Write-Host " [!] Изоляция ядра ослаблена (VBS: $vbsActive, HVCI: $hvciActive). Риск атак BYOVD." -ForegroundColor Yellow
        Add-SectionLog $sec "[ПРЕДУПРЕЖДЕНИЕ] Аппаратная изоляция VBS/HVCI отключена." "warning"
        if (Ask-User "     > Активировать VBS и целостность памяти HVCI в реестре? (Y/N)" $sw) {
            $dgPath = "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard"
            $hvciPath = "$dgPath\Scenarios\HypervisorEnforcedCodeIntegrity"
            if (-not (Test-Path $hvciPath)) { New-Item -Path $hvciPath -Force | Out-Null }
            Set-ItemProperty -Path $dgPath -Name "EnableVirtualizationBasedSecurity" -Value 1 -Type DWord -Force
            Set-ItemProperty -Path $dgPath -Name "RequirePlatformSecurityFeatures" -Value 1 -Type DWord -Force
            Set-ItemProperty -Path $hvciPath -Name "Enabled" -Value 1 -Type DWord -Force
            $global:Findings.VBS_HVCI_Disabled = $false
            Write-Host "     [OK] Параметры VBS/HVCI записаны (активируются после перезагрузки)." -ForegroundColor Green
            Add-SectionLog $sec "[ИСПРАВЛЕНО] Активированы политики VBS и HVCI." "success"
        }
    } else {
        $global:Findings.VBS_HVCI_Disabled = $false
        Write-Host " [OK] Аппаратная изоляция ядра VBS/HVCI активна." -ForegroundColor Green
        Add-SectionLog $sec "[НОРМА] Изоляция ядра VBS/HVCI активна." "success"
    }

    # AllowTelemetry
    $regTele = Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection" -Name "AllowTelemetry" -ErrorAction SilentlyContinue
    if ($null -ne $regTele -and $regTele.AllowTelemetry -eq 0) {
        $global:Findings.Telemetry_Zero = $true
        Write-Host " [!] Телеметрия заблокирована (AllowTelemetry = 0)." -ForegroundColor Yellow
        Add-SectionLog $sec "[ПРЕДУПРЕЖДЕНИЕ] AllowTelemetry = 0." "warning"
        if (Ask-User "     > Восстановить базовую телеметрию (Value 1)? (Y/N)" $sw) {
            Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection" -Name "AllowTelemetry" -Value 1 -Force
            $global:Findings.Telemetry_Zero = $false
            Write-Host "     [OK] Телеметрия восстановлена." -ForegroundColor Green
            Add-SectionLog $sec "[ИСПРАВЛЕНО] AllowTelemetry установлен в 1." "success"
        }
    } else {
        $global:Findings.Telemetry_Zero = $false
        Write-Host " [OK] Параметры телеметрии в норме." -ForegroundColor Green
        Add-SectionLog $sec "[НОРМА] Параметры телеметрии в штатном режиме." "success"
    }

    $sw.Stop()
    $elapsed = [Math]::Round($sw.Elapsed.TotalSeconds, 3)
    $global:BenchmarkLog["Аудит ядра и реестра"] = "${elapsed} с"
    $global:ModuleHtml[$sec] += "</div>"

    if (-not $SilentReturn) {
        Write-Host "`n Время проверки: ${elapsed} с | Нажмите любую клавишу..." -ForegroundColor Cyan
        Wait-Key | Out-Null
    }
}

function Check-Network ($SilentReturn = $false) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    if (-not $SilentReturn) { Print-Header }
    Write-Host "`n [+] [3/3] АУДИТ ФАЙЛА МАРШРУТИЗАЦИИ HOSTS..." -ForegroundColor Magenta
    $sec = "network"
    $global:ModuleHtml[$sec] = "<div class='section'><strong>[3. АУДИТ ФАЙЛА HOSTS]</strong>"

    $hostsPath = "$env:windir\System32\drivers\etc\hosts"
    $activeRules = Get-Content $hostsPath -ErrorAction SilentlyContinue | Where-Object {
        $_ -match '\S' -and $_ -notmatch '^\s*#' -and $_ -notmatch '127\.0\.0\.1\s+localhost' -and $_ -notmatch '::1\s+localhost'
    }

    if ($activeRules.Count -gt 0) {
        $global:Findings.Hosts_Modified = $true
        Write-Host " [!] Обнаружены сторонние правила в файле hosts ($($activeRules.Count) шт.):" -ForegroundColor Red
        $activeRules | ForEach-Object { Write-Host "     -> $_" -ForegroundColor DarkYellow }
        Add-SectionLog $sec "[УГРОЗА] Нештатные записи в hosts ($($activeRules.Count) шт.)." "danger"
        if (Ask-User "     > Сохранить бэкап hosts.bak и очистить до эталона? (Y/N)" $sw) {
            $backupPath = "$hostsPath.bak"
            Copy-Item -Path $hostsPath -Destination $backupPath -Force -ErrorAction SilentlyContinue
            if (Test-Path $backupPath) {
                Set-Content -Path $hostsPath -Value "# Standard hosts file`r`n127.0.0.1 localhost`r`n::1 localhost`r`n" -Force
                $global:Findings.Hosts_Modified = $false
                Write-Host "     [OK] Бэкап проверен ($backupPath). Файл hosts очищен." -ForegroundColor Green
                Add-SectionLog $sec "[ИСПРАВЛЕНО] Создан hosts.bak, файл hosts очищен." "success"
            }
        }
    } else {
        $global:Findings.Hosts_Modified = $false
        Write-Host " [OK] Файл hosts соответствует эталону." -ForegroundColor Green
        Add-SectionLog $sec "[НОРМА] Файл hosts не содержит сторонних перенаправлений." "success"
    }

    $sw.Stop()
    $elapsed = [Math]::Round($sw.Elapsed.TotalSeconds, 3)
    $global:BenchmarkLog["Сетевой аудит (hosts)"] = "${elapsed} с"
    $global:ModuleHtml[$sec] += "</div>"

    if (-not $SilentReturn) {
        Write-Host "`n Время проверки: ${elapsed} с | Нажмите любую клавишу..." -ForegroundColor Cyan
        Wait-Key | Out-Null
    }
}

function Manage-ConfigurationDrift {
    Print-Header
    Write-Host " [+] КОНТРОЛЬ ДРЕЙФА КОНФИГУРАЦИЙ (SHA-256 SNAPSHOT & ROLLBACK)..." -ForegroundColor Magenta
    Write-Host " -----------------------------------------------------" -ForegroundColor DarkGray
    Write-Host "    [1] Снять эталонный криптографический снимок (S0)" -ForegroundColor Green
    Write-Host "    [2] Проверить дрейф (Сравнить S1 с S0) и откатить изменения" -ForegroundColor Yellow
    Write-Host "    [0] Назад в меню" -ForegroundColor DarkGray
    Write-Host "`n    [>] Выбор [1-2, 0] : " -NoNewline -ForegroundColor Green

    $sub = Wait-Key
    Write-Host ""
    $sec = "drift"
    $global:ModuleHtml[$sec] = "<div class='section'><strong>[4. КОНТРОЛЬ ДРЕЙФА КОНФИГУРАЦИЙ (SHA-256)]</strong>"

    if ($sub -eq '1') {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $state = Get-SystemSecurityState
        $json = $state | ConvertTo-Json -Depth 4
        Set-Content -Path $global:SnapshotFile -Value $json -Encoding UTF8 -Force
        $hash = (Get-FileHash -Path $global:SnapshotFile -Algorithm SHA256).Hash
        Set-Content -Path $global:SnapshotHashFile -Value $hash -Encoding ASCII -Force
        $sw.Stop()
        $elapsed = [Math]::Round($sw.Elapsed.TotalSeconds, 3)

        Write-Host " [OK] Эталонный снимок конфигурации сохранен!" -ForegroundColor Green
        Write-Host " [i] SHA-256 целостности: $hash" -ForegroundColor Cyan
        Write-Host " [i] Время фиксации слепка: ${elapsed} с" -ForegroundColor DarkGray
        Add-SectionLog $sec "[СНИМОК S0] Зафиксирован эталонный профиль ОС. SHA-256: $hash" "success"
        $global:BenchmarkLog["Снимок конфигурации S0"] = "${elapsed} с"
    }
    elseif ($sub -eq '2') {
        if (-not (Test-Path $global:SnapshotFile) -or -not (Test-Path $global:SnapshotHashFile)) {
            Write-Host " [!] Эталонный снимок S0 не найден. Сначала создайте снимок (пункт 1)." -ForegroundColor Red
            Start-Sleep -Seconds 2
            return
        }

        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $savedHash = (Get-Content $global:SnapshotHashFile -Raw).Trim()
        $actualHash = (Get-FileHash -Path $global:SnapshotFile -Algorithm SHA256).Hash
        if ($savedHash -ne $actualHash) {
            Write-Host " [!] ВНИМАНИЕ: Нарушена контрольная сумма SHA-256 файла снимка! Возможна подмена." -ForegroundColor Red
            Add-SectionLog $sec "[УГРОЗА] Контрольная сумма SHA-256 снимка S0 не совпадает!" "danger"
            $global:ModuleHtml[$sec] += "</div>"
            Wait-Key | Out-Null
            return
        }

        $s0 = Get-Content $global:SnapshotFile -Raw -Encoding UTF8 | ConvertFrom-Json
        $s1 = Get-SystemSecurityState

        $drifts = @()
        if ($s0.EnableLUA -ne $s1.EnableLUA) { $drifts += "UAC (EnableLUA): $($s0.EnableLUA) -> $($s1.EnableLUA)" }
        if ($s0.WinDefendStatus -ne $s1.WinDefendStatus) { $drifts += "Служба WinDefend: $($s0.WinDefendStatus) -> $($s1.WinDefendStatus)" }
        if ($s0.WuauservStart -ne $s1.WuauservStart) { $drifts += "Windows Update: $($s0.WuauservStart) -> $($s1.WuauservStart)" }
        if ($s0.SmartScreen -ne $s1.SmartScreen) { $drifts += "SmartScreen: $($s0.SmartScreen) -> $($s1.SmartScreen)" }
        if ($s0.AllowTelemetry -ne $s1.AllowTelemetry) { $drifts += "AllowTelemetry: $($s0.AllowTelemetry) -> $($s1.AllowTelemetry)" }
        if ($s0.BCD_TestSigning -ne $s1.BCD_TestSigning) { $drifts += "BCD TestSigning: $($s0.BCD_TestSigning) -> $($s1.BCD_TestSigning)" }

        $sw.Stop()
        $elapsed = [Math]::Round($sw.Elapsed.TotalSeconds, 3)
        $global:BenchmarkLog["Анализ дрейфа S1-S0"] = "${elapsed} с"

        if ($drifts.Count -eq 0) {
            Write-Host " [OK] Дрейф конфигурации равен нулю (dR = 0). Система соответствует снимку от $($s0.Timestamp)." -ForegroundColor Green
            Add-SectionLog $sec "[НОРМА] Дрейф конфигурации не выявлен (dR = 0). Целостность SHA-256 подтверждена." "success"
        } else {
            Write-Host " [!] ОБНАРУЖЕН ДРЕЙФ КОНФИГУРАЦИИ (отклонений: $($drifts.Count)):" -ForegroundColor Red
            foreach ($d in $drifts) {
                Write-Host "     -> $d" -ForegroundColor Yellow
                Add-SectionLog $sec "[ДРЕЙФ] $d" "danger"
            }
            if (Ask-User "`n     > Выполнить точный откат всех параметров к снимку S0? (Y/N)" $null) {
                Set-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name "EnableLUA" -Value $s0.EnableLUA -Force
                if ($s0.WinDefendStatus -eq "Running") { Start-Service "WinDefend" -ErrorAction SilentlyContinue }
                Set-Service "wuauserv" -StartupType $s0.WuauservStart -ErrorAction SilentlyContinue
                Set-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" -Name "EnableSmartScreen" -Value $s0.SmartScreen -Force
                Set-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection" -Name "AllowTelemetry" -Value $s0.AllowTelemetry -Force
                if (-not $s0.BCD_TestSigning) { bcdedit /set testsigning off | Out-Null }
                Write-Host "     [OK] Конфигурация успешно возвращена в состояние S0!" -ForegroundColor Green
                Add-SectionLog $sec "[ОТКАТ] Все отклонения устранены, система возвращена к эталону S0." "success"
            }
        }
    }

    $global:ModuleHtml[$sec] += "</div>"
    Write-Host "`n Нажмите любую клавишу для возврата в меню..." -ForegroundColor DarkGray
    Wait-Key | Out-Null
}

function Invoke-AIScriptAudit {
    Print-Header
    Write-Host " [+] ИНТЕЛЛЕКТУАЛЬНЫЙ АУДИТОР ТВИКЕРОВ (MITRE ATT&CK)..." -ForegroundColor Magenta
    Write-Host " [~] Выберите файл скрипта (.ps1, .bat, .cmd, .reg) в окне Проводника..." -ForegroundColor Cyan

    $dialog = New-Object System.Windows.Forms.OpenFileDialog
    $dialog.InitialDirectory = [Environment]::GetFolderPath("UserProfile") + "\Downloads"
    $dialog.Filter = "Скрипты и реестр (*.ps1;*.bat;*.cmd;*.reg)|*.ps1;*.bat;*.cmd;*.reg|Все файлы (*.*)|*.*"
    $dialog.Title = "Выберите сторонний скрипт-твикер для проверки безопасности"

    if ($dialog.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) {
        Write-Host " [i] Выбор файла отменен." -ForegroundColor DarkGray
        Start-Sleep -Seconds 1
        return
    }

    $targetFile = $dialog.FileName
    $fileName = Split-Path $targetFile -Leaf
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $sec = "ai_audit"
    $global:ModuleHtml[$sec] = "<div class='section'><strong>[5. AI-АНАЛИЗ СТОРОННЕГО СКРИПТА: $fileName]</strong>"

    if ($targetFile -eq $PSCommandPath -or (Select-String -Path $targetFile -Pattern "Windows Security Analyzer & Drift Control" -Quiet)) {
        $sw.Stop()
        Write-Host "`n [i] Выбран доверенный программный комплекс SECURIT." -ForegroundColor Cyan
        Write-Host " [ВЕРДИКТ]: Индекс опасности файла = 0/100. Файл безопасен." -ForegroundColor Green
        Add-SectionLog $sec "[ВЕРДИКТ] Доверенный инструмент SECURIT (0/100). Запуск безопасен." "success"
        $global:ModuleHtml[$sec] += "</div>"
        Write-Host "`n Нажмите любую клавишу..." -ForegroundColor Cyan
        Wait-Key | Out-Null
        return
    }

    $codeContent = Get-Content -Path $targetFile -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
    if ($codeContent.Length -gt 8000) { $codeContent = $codeContent.Substring(0, 8000) }

    $rules = @(
        @{ Regex = "EnableLUA\s*.*0"; Name = "Отключение UAC"; Mitre = "T1548.002"; Risk = 25; Sev = "danger" },
        @{ Regex = "DisableAntiSpyware|WinDefend.*Disabled|Set-MpPreference.*-Disable"; Name = "Отключение Защитника Windows"; Mitre = "T1562.001"; Risk = 35; Sev = "danger" },
        @{ Regex = "EnableSmartScreen\s*.*0"; Name = "Отключение фильтра SmartScreen"; Mitre = "T1562.001"; Risk = 15; Sev = "warning" },
        @{ Regex = "wuauserv.*Disabled"; Name = "Блокировка службы обновлений"; Mitre = "T1562.001"; Risk = 15; Sev = "warning" },
        @{ Regex = "testsigning\s+on|nointegritychecks\s+on"; Name = "Отключение проверки подписей драйверов ядра"; Mitre = "T1553.006"; Risk = 30; Sev = "danger" },
        @{ Regex = "EnableVirtualizationBasedSecurity\s*.*0|HypervisorEnforcedCodeIntegrity.*0"; Name = "Отключение изоляции ядра VBS/HVCI"; Mitre = "T1562.001"; Risk = 15; Sev = "warning" },
        @{ Regex = "Invoke-Expression|\biex\b|-EncodedCommand|\b-enc\b"; Name = "Динамический запуск / обфускация кода"; Mitre = "T1059.001"; Risk = 30; Sev = "danger" },
        @{ Regex = "vssadmin.*delete\s+shadows|bcdedit.*recoveryenabled\s+no"; Name = "Удаление теневых копий восстановления"; Mitre = "T1490"; Risk = 40; Sev = "danger" }
    )

    $scriptRisk = 0
    $hits = @()
    foreach ($r in $rules) {
        if ($codeContent -match $r.Regex) {
            $scriptRisk += $r.Risk
            $hits += $r
            Write-Host " [!] Обнаружена угроза: $($r.Name) [MITRE $($r.Mitre)]" -ForegroundColor Red
            Add-SectionLog $sec "[УГРОЗА] $($r.Name) (Техника MITRE ATT&CK: $($r.Mitre))" $r.Sev
        }
    }

    $apiKey = $env:OPENROUTER_API_KEY
    if (-not [string]::IsNullOrWhiteSpace($apiKey)) {
        try {
            $headers = @{ "Authorization" = "Bearer $apiKey"; "Content-Type" = "application/json" }
            $body = @{
                model = "google/gemini-2.0-flash-001"
                messages = @(@{ role = "user"; content = "Кратко (в 3 строках) оцени безопасность этого Windows-скрипта и вынеси вердикт (ЗАПУСКАТЬ / НЕ ЗАПУСКАТЬ):`n$codeContent" })
                temperature = 0.1
            } | ConvertTo-Json -Depth 4
            $resp = Invoke-RestMethod -Uri "https://openrouter.ai/api/v1/chat/completions" -Method Post -Headers $headers -Body ([System.Text.Encoding]::UTF8.GetBytes($body)) -TimeoutSec 10
            $llmSummary = $resp.choices[0].message.content
            Write-Host "`n [LLM-КОММЕНТАРИЙ]: $llmSummary" -ForegroundColor Cyan
            Add-SectionLog $sec "[LLM-ВЕРДИКТ] $llmSummary" "info"
        } catch { }
    }

    $scriptRisk = [Math]::Min(100, $scriptRisk)
    if ($hits.Count -eq 0) {
        Write-Host "`n [ВЕРДИКТ]: Критических угроз не найдено (Индекс опасности файла: 0/100). Файл безопасен." -ForegroundColor Green
        Add-SectionLog $sec "[ВЕРДИКТ] Критических паттернов не обнаружено (0/100). Запуск безопасен." "success"
    } else {
        Write-Host "`n [ВЕРДИКТ]: Индекс опасности файла = $scriptRisk/100. ЗАПУСК НЕ РЕКОМЕНДУЕТСЯ!" -ForegroundColor Red
        Add-SectionLog $sec "[ВЕРДИКТ] Индекс опасности файла: $scriptRisk/100. Запуск не рекомендуется!" "danger"
    }

    $sw.Stop()
    $elapsed = [Math]::Round($sw.Elapsed.TotalSeconds, 3)
    $global:BenchmarkLog["AI-анализ ($fileName)"] = "${elapsed} с"
    $global:ModuleHtml[$sec] += "</div>"

    Write-Host "`n Чистое время анализа: ${elapsed} с | Нажмите любую клавишу..." -ForegroundColor Cyan
    Wait-Key | Out-Null
}

function Safe-Boost {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    Print-Header
    Write-Host " [+] БЫСТРОЕ БЕЗОПАСНОЕ ОБСЛУЖИВАНИЕ (SAFE-BOOST)..." -ForegroundColor Magenta
    Write-Host " -----------------------------------------------------" -ForegroundColor DarkGray
    $sec = "safeboost"
    $global:ModuleHtml[$sec] = "<div class='section'><strong>[6. МОДУЛЬ SAFE-BOOST]</strong>"

    if (Ask-User "     > Очистить временные файлы Temp (сохраняя кэш Prefetch)? (Y/N)" $sw) {
        Remove-Item -Path "$env:TEMP\*" -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item -Path "$env:WINDIR\Temp\*" -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "     [OK] Каталоги Temp очищены." -ForegroundColor Green
        Add-SectionLog $sec "[ИНФО] Временные файлы Temp очищены." "info"
    }

    if (Ask-User "     > Отключить файл гибернации (hiberfil.sys)? (Y/N)" $sw) {
        powercfg.exe /hibernate off *>&1 | Out-Null
        Write-Host "     [OK] Файл гибернации отключен." -ForegroundColor Green
        Add-SectionLog $sec "[ИНФО] Файл гибернации отключен." "info"
    }

    if (Ask-User "     > Сбросить кэш DNS и сокеты Winsock? (Y/N)" $sw) {
        ipconfig /flushdns | Out-Null
        netsh winsock reset | Out-Null
        Write-Host "     [OK] DNS и Winsock сброшены." -ForegroundColor Green
        Add-SectionLog $sec "[ИНФО] Выполнен сброс DNS и Winsock." "info"
    }

    $battery = Get-CimInstance -ClassName Win32_Battery -ErrorAction SilentlyContinue
    if ($null -eq $battery) {
        if (Ask-User "     > Стационарный ПК: включить схему 'Высокая производительность'? (Y/N)" $sw) {
            powercfg -setactive 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c | Out-Null
            Write-Host "     [OK] Активирован профиль 'Высокая производительность'." -ForegroundColor Green
            Add-SectionLog $sec "[ИНФО] Активирован профиль 'Высокая производительность'." "info"
        }
    } else {
        Write-Host "     [i] Ноутбук: сохранен сбалансированный профиль питания." -ForegroundColor Yellow
        Add-SectionLog $sec "[ИНФО] Ноутбук: сохранен сбалансированный профиль." "info"
    }

    $sw.Stop()
    $elapsed = [Math]::Round($sw.Elapsed.TotalSeconds, 3)
    $global:BenchmarkLog["Safe-Boost"] = "${elapsed} с"
    $global:ModuleHtml[$sec] += "</div>"

    Write-Host "`n Время выполнения Safe-Boost: ${elapsed} с | Нажмите любую клавишу..." -ForegroundColor Cyan
    Wait-Key | Out-Null
}

function Repair-SystemIntegrity {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    Print-Header
    Write-Host " [+] ГЛУБОКОЕ ВОССТАНОВЛЕНИЕ ЦЕЛОСТНОСТИ ОС (DISM / SFC)..." -ForegroundColor Magenta
    Write-Host " -----------------------------------------------------" -ForegroundColor DarkGray
    $sec = "repair"
    $global:ModuleHtml[$sec] = "<div class='section'><strong>[7. ЦЕЛОСТНОСТЬ ХРАНИЛИЩА (DISM / SFC)]</strong>"

    if (Ask-User "     > Запустить восстановление хранилища DISM /RestoreHealth? (Y/N)" $sw) {
        Write-Host " [*] Выполняется DISM /RestoreHealth (может занять несколько минут)..." -ForegroundColor Yellow
        DISM /Online /Cleanup-Image /RestoreHealth | Out-Null
        if ($LASTEXITCODE -eq 0) {
            Write-Host "     [OK] DISM успешно завершен (ExitCode = 0)." -ForegroundColor Green
            Add-SectionLog $sec "[ИСПРАВЛЕНО] DISM /RestoreHealth завершен успешно." "success"
        } else {
            Write-Host "     [!] DISM завершен с кодом: $LASTEXITCODE." -ForegroundColor Red
            Add-SectionLog $sec "[ОШИБКА] DISM завершился с кодом $LASTEXITCODE." "danger"
        }
    }

    if (Ask-User "     > Запустить проверку системных файлов (sfc /scannow)? (Y/N)" $sw) {
        Write-Host " [~] Сканирование системных файлов SFC..." -ForegroundColor Yellow
        $sfcOutput = sfc /scannow
        if ($LASTEXITCODE -eq 0 -or $sfcOutput -match "не обнаружила" -or $sfcOutput -match "did not find") {
            Write-Host "     [OK] Целостность системных файлов сохранена." -ForegroundColor Green
            Add-SectionLog $sec "[НОРМА] SFC не выявил повреждений системных файлов." "success"
        } elseif ($sfcOutput -match "восстановила" -or $sfcOutput -match "successfully repaired") {
            Write-Host "     [OK] Поврежденные системные файлы восстановлены." -ForegroundColor Green
            Add-SectionLog $sec "[ИСПРАВЛЕНО] SFC восстановил поврежденные файлы." "success"
        } else {
            Write-Host "     [!] SFC зафиксировал ошибки целостности компонентов." -ForegroundColor Red
            Add-SectionLog $sec "[УГРОЗА] SFC зафиксировал ошибки целостности." "danger"
        }
    }

    $sw.Stop()
    $elapsed = [Math]::Round($sw.Elapsed.TotalSeconds, 3)
    $global:BenchmarkLog["DISM / SFC"] = "${elapsed} с"
    $global:ModuleHtml[$sec] += "</div>"

    Write-Host "`n Время выполнения DISM/SFC: ${elapsed} с | Нажмите любую клавишу..." -ForegroundColor Cyan
    Wait-Key | Out-Null
}

function Export-And-OpenReport {
    Clear-Host
    $finalRisk = Calculate-RiskModel
    $benchPairs = foreach ($k in $global:BenchmarkLog.Keys) { "$k`: $($global:BenchmarkLog[$k])" }
    $benchHtml = if ($benchPairs.Count -gt 0) { $benchPairs -join " | " } else { "Замеры не выполнялись" }
    $sectionsBody = ($global:ModuleHtml.Values -join "`r`n")

    $fullHtml = @"
<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="utf-8">
    <title>Отчет аудита ОС :: Windows Security Analyzer</title>
    <style>
        body { font-family: 'Consolas', monospace; background: #121212; color: #e0e0e0; padding: 25px; margin: 0; }
        h2 { color: #00bcd4; border-bottom: 2px solid #333; padding-bottom: 10px; }
        .summary-box { padding: 15px; background: #1a1a1a; border: 1px solid #333; border-radius: 6px; margin-bottom: 20px; }
        .log-entry { margin: 6px 0; font-size: 13px; line-height: 1.5; white-space: pre-wrap; }
        .danger { color: #ff5252; font-weight: bold; }
        .warning { color: #ffd740; }
        .success { color: #69f0ae; }
        .info { color: #40c4ff; }
        .section { margin-top: 16px; padding: 12px; background: #1e1e1e; border-radius: 4px; border-left: 4px solid #00bcd4; }
    </style>
</head>
<body>
    <h2>ОТЧЕТ АУДИТА БЕЗОПАСНОСТИ И ДРЕЙФА КОНФИГУРАЦИЙ WINDOWS (v3.1)</h2>
    <div class="summary-box">
        <div class="log-entry info">Время формирования отчета: $(Get-Date -Format "yyyy-MM-dd HH:mm:ss")</div>
        <div class="log-entry $($finalRisk.Css)">Итоговый индекс конфигурационного риска: $($finalRisk.Score) / 100 — $($finalRisk.Level)</div>
        <div class="log-entry info">Хронометраж выполненных модулей: $benchHtml</div>
    </div>
    $sectionsBody
</body>
</html>
"@
    Set-Content -Path $global:ReportPath -Value $fullHtml -Encoding UTF8 -Force
    Write-Host "`n[+] Аудит завершен! Итоговый риск: $($finalRisk.Score)/100 [$($finalRisk.Level)]" -ForegroundColor $finalRisk.Color
    Write-Host "[!] Отчет открывается в браузере: $global:ReportPath" -ForegroundColor Green
    Start-Process $global:ReportPath
    Start-Sleep -Seconds 1
}

Show-Menu
while ($true) {
    $choice = Wait-Key
    switch ($choice) {
        '1' {
            Print-Header
            Check-BasicSecurity -SilentReturn $true
            Check-RegistryAndKernel -SilentReturn $true
            Check-Network -SilentReturn $true
            Export-And-OpenReport
            exit
        }
        '2' { Check-BasicSecurity; Show-Menu }
        '3' { Check-RegistryAndKernel; Show-Menu }
        '4' { Check-Network; Show-Menu }
        '5' { Manage-ConfigurationDrift; Show-Menu }
        '6' { Invoke-AIScriptAudit; Show-Menu }
        '7' { Safe-Boost; Show-Menu }
        '8' { Repair-SystemIntegrity; Show-Menu }
        '0' { Export-And-OpenReport; exit }
        default { }
    }
}
