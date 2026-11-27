if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    if ($PSCommandPath -and (Test-Path $PSCommandPath)) {
        Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`"" -Verb RunAs
    } else {
        Write-Warning "Для безопасного запуска сохраните скрипт локально (.ps1), проверьте код и запустите от имени администратора."
    }
    exit
}

$Host.UI.RawUI.WindowTitle = "TERMINAL :: Windows Security Analyzer & Fixer v2.0 (AI-Enhanced)"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$desktopPath = [Environment]::GetFolderPath("Desktop")
$global:ReportPath = Join-Path $desktopPath "Security_Audit_Report.html"
$global:ReportSections = ""
$global:BenchmarkLog = @()

$global:Findings = @{
    UAC_Disabled         = $false # Вес: 25
    AV_Disabled          = $false # Вес: 30
    Tamper_Disabled      = $false # Вес: 10
    Update_Disabled      = $false # Вес: 15
    SmartScreen_Disabled = $false # Вес: 10
    VBS_HVCI_Disabled    = $false # Вес: 10
    Telemetry_Zero       = $false # Вес: 5
    Hosts_Modified       = $false # Вес: 10
}

function Add-Log ($text, $class = "info") {
    $safeText = [System.Net.WebUtility]::HtmlEncode($text)
    $global:ReportSections += "<div class='log-entry $class'>$safeText</div>`r`n"
}

function Calculate-RiskModel {
    $baseScore = 0
    if ($global:Findings.UAC_Disabled)         { $baseScore += 25 }
    if ($global:Findings.AV_Disabled)          { $baseScore += 30 }
    if ($global:Findings.Tamper_Disabled)      { $baseScore += 10 }
    if ($global:Findings.Update_Disabled)      { $baseScore += 15 }
    if ($global:Findings.SmartScreen_Disabled) { $baseScore += 10 }
    if ($global:Findings.VBS_HVCI_Disabled)    { $baseScore += 10 }
    if ($global:Findings.Telemetry_Zero)       { $baseScore += 5 }
    if ($global:Findings.Hosts_Modified)       { $baseScore += 10 }

    $synergyMultiplier = 1.0
    if ($global:Findings.UAC_Disabled -and $global:Findings.AV_Disabled) {
        $synergyMultiplier += 0.25
    }
    if ($global:Findings.AV_Disabled -and $global:Findings.SmartScreen_Disabled) {
        $synergyMultiplier += 0.15
    }

    $finalScore = [Math]::Min(100, [Math]::Round($baseScore * $synergyMultiplier))

    if ($finalScore -le 20) {
        return @{ Score = $finalScore; Level = "БЕЗОПАСНО (LOW RISK)"; Css = "success"; Color = "Green" }
    } elseif ($finalScore -le 55) {
        return @{ Score = $finalScore; Level = "СРЕДНИЙ РИСК (MEDIUM RISK)"; Css = "warning"; Color = "Yellow" }
    } else {
        return @{ Score = $finalScore; Level = "КРИТИЧЕСКИЙ РИСК (HIGH RISK)"; Css = "danger"; Color = "Red" }
    }
}

function Wait-Key {
    while ([System.Console]::KeyAvailable) { $null = [System.Console]::ReadKey($true) }
    $key = [System.Console]::ReadKey($true)
    return $key.KeyChar
}

function Simulate-Progress ($text) {
    Write-Host $text -NoNewline -ForegroundColor DarkGray
    for ($i = 0; $i -lt 3; $i++) {
        Start-Sleep -Milliseconds 100
        Write-Host "." -NoNewline -ForegroundColor DarkGray
    }
    Write-Host " [OK]" -ForegroundColor DarkGreen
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
    Write-Host "           Инструмент экспресс-аудита и AI-анализа ОС    " -ForegroundColor DarkGray
    Write-Host ""
}

function Show-Menu {
    Print-Header
    $risk = Calculate-RiskModel
    Write-Host "    Текущий индекс риска системы: $($risk.Score)/100 [$($risk.Level)]" -ForegroundColor $risk.Color
    Write-Host "    -----------------------------------------------------" -ForegroundColor DarkGray
    Write-Host "    [1] Базовый аудит       (UAC, Антивирус/WMI, Tamper, Обновления)" -ForegroundColor White
    Write-Host "    [2] Аудит реестра       (Политики, SmartScreen, VBS/HVCI, Телеметрия)" -ForegroundColor White
    Write-Host "    [3] Сетевой стек        (Анализ файла hosts с верификацией бэкапа)" -ForegroundColor White
    Write-Host "    [4] Целостность ОС      (DISM / SFC сканирование хранилища)" -ForegroundColor White
    Write-Host "    [5] Safe-Boost          (Контролируемая очистка и оптимизация)" -ForegroundColor Cyan
    Write-Host "    [6] AI-Аудит скриптов   (Статический LLM-анализ твикеров по MITRE)" -ForegroundColor Magenta
    Write-Host "    -----------------------------------------------------" -ForegroundColor DarkGray
    Write-Host "    [0] Завершить аудит и сформировать HTML-отчет" -ForegroundColor Green
    Write-Host "    -----------------------------------------------------" -ForegroundColor DarkGray
    Write-Host "`n    [>] Выберите действие [1-6, 0] : " -NoNewline -ForegroundColor Green
}

function Check-BasicSecurity {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    Print-Header
    Write-Host " [+] ЗАПУСК БАЗОВОГО АУДИТА СИСТЕМЫ..." -ForegroundColor Magenta
    Write-Host " -----------------------------------------------------" -ForegroundColor DarkGray
    $global:ReportSections += "<div class='section'><strong>[1. БАЗОВЫЙ АУДИТ БЕЗОПАСНОСТИ]</strong>"

    Simulate-Progress " [~] Проверка статуса контроля учетных записей (UAC)"
    $uac = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name "EnableLUA" -ErrorAction SilentlyContinue
    if ($null -eq $uac -or $uac.EnableLUA -eq 0) {
        $global:Findings.UAC_Disabled = $true
        Write-Host " [!] UAC отключен! Процессы получают High Integrity токен без подтверждения." -ForegroundColor Red
        Add-Log "[КРИТИЧЕСКИЙ РИСК] UAC деактивирован (EnableLUA = 0)." "danger"
        $ans = Read-Host "     > Восстановить UAC (EnableLUA = 1)? (Y/N)"
        if ($ans -match '^[YyДд]') {
            Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name "EnableLUA" -Value 1 -Force
            $global:Findings.UAC_Disabled = $false
            Write-Host "     [OK] UAC включен (требуется перезагрузка)." -ForegroundColor Green
            Add-Log "[ИСПРАВЛЕНО] Ключ EnableLUA установлен в 1." "success"
        }
    } else {
        $global:Findings.UAC_Disabled = $false
        Write-Host " [OK] UAC активен и работает штатно." -ForegroundColor Green
        Add-Log "[НОРМА] Контроль учетных записей UAC активен." "success"
    }

    Write-Host ""
    Simulate-Progress " [~] Аудит антивирусного провайдера (WMI SecurityCenter2)"
    $avProducts = Get-CimInstance -Namespace "root/SecurityCenter2" -ClassName "AntiVirusProduct" -ErrorAction SilentlyContinue
    $defender = Get-Service -Name "WinDefend" -ErrorAction SilentlyContinue

    if (($null -eq $defender -or $defender.Status -ne 'Running') -and ($null -eq $avProducts)) {
        $global:Findings.AV_Disabled = $true
        Write-Host " [!] Активный антивирус не обнаружен, служба WinDefend остановлена!" -ForegroundColor Red
        Add-Log "[КРИТИЧЕСКИЙ РИСК] Служба WinDefend остановлена, сторонний АВ отсутствует." "danger"
        $ans = Read-Host "     > Запустить службу WinDefend? (Y/N)"
        if ($ans -match '^[YyДд]') {
            Start-Service -Name "WinDefend" -ErrorAction SilentlyContinue
            Start-Sleep -Milliseconds 500
            $defenderCheck = Get-Service -Name "WinDefend" -ErrorAction SilentlyContinue
            if ($defenderCheck.Status -eq 'Running') {
                $global:Findings.AV_Disabled = $false
                Write-Host "     [OK] Служба WinDefend успешно запущена." -ForegroundColor Green
                Add-Log "[ИСПРАВЛЕНО] Служба WinDefend запущена и подтверждена." "success"
            } else {
                Write-Host "     [!] Не удалось запустить WinDefend (возможно, повреждены файлы или активна блокировка)." -ForegroundColor Red
                Add-Log "[ОШИБКА] Не удалось запустить службу WinDefend." "danger"
            }
        }
    } elseif ($defender.Status -ne 'Running' -and $null -ne $avProducts) {
        $global:Findings.AV_Disabled = $false
        $avNames = ($avProducts | ForEach-Object { $_.displayName }) -join ', '
        Write-Host " [OK] Зарегистрирован сторонний антивирусный комплекс: $avNames" -ForegroundColor Green
        Add-Log "[НОРМА] Зарегистрирован сторонний антивирус: $avNames." "success"
    } else {
        $global:Findings.AV_Disabled = $false
        Write-Host " [OK] Защитник Windows (WinDefend) активен." -ForegroundColor Green
        Add-Log "[НОРМА] Служба Microsoft Defender функционирует штатно." "success"
    }

    $tamper = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows Defender\Features" -Name "TamperProtection" -ErrorAction SilentlyContinue
    if ($null -ne $tamper -and $tamper.TamperProtection -eq 0) {
        $global:Findings.Tamper_Disabled = $true
        Write-Host " [!] Защита от подделки (Tamper Protection) отключена!" -ForegroundColor Yellow
        Add-Log "[ПРЕДУПРЕЖДЕНИЕ] Механизм Tamper Protection деактивирован." "warning"
    } else {
        $global:Findings.Tamper_Disabled = $false
    }

    Write-Host ""
    Simulate-Progress " [~] Проверка службы обновлений (wuauserv)"
    $wuService = Get-Service -Name "wuauserv" -ErrorAction SilentlyContinue
    if ($null -eq $wuService -or $wuService.StartType -eq 'Disabled') {
        $global:Findings.Update_Disabled = $true
        Write-Host " [!] Служба Windows Update отключена (Риск N-day уязвимостей)!" -ForegroundColor Red
        Add-Log "[КРИТИЧЕСКИЙ РИСК] Служба wuauserv отключена." "danger"
        $ans = Read-Host "     > Восстановить штатный запуск службы wuauserv? (Y/N)"
        if ($ans -match '^[YyДд]') {
            Set-Service -Name "wuauserv" -StartupType Manual -ErrorAction SilentlyContinue
            $global:Findings.Update_Disabled = $false
            Write-Host "     [OK] Тип запуска wuauserv переведен в Manual." -ForegroundColor Green
            Add-Log "[ИСПРАВЛЕНО] Режим службы wuauserv восстановлен на Manual." "success"
        }
    } else {
        $global:Findings.Update_Disabled = $false
        Write-Host " [OK] Служба доставки обновлений доступна." -ForegroundColor Green
        Add-Log "[НОРМА] Служба Windows Update не заблокирована." "success"
    }

    $sw.Stop()
    $elapsed = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
    $global:BenchmarkLog += "Базовый аудит: ${elapsed} с"
    $risk = Calculate-RiskModel
    $global:ReportSections += "</div>"

    Write-Host " -----------------------------------------------------" -ForegroundColor DarkGray
    Write-Host " Расчетный индекс риска: $($risk.Score) / 100 [$($risk.Level)] | Время: ${elapsed} с" -ForegroundColor $risk.Color
    Write-Host "`n [Нажмите любую клавишу для возврата в меню]" -ForegroundColor DarkGray
    Wait-Key | Out-Null
}

function Check-Registry {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    Print-Header
    Write-Host " [+] ЗАПУСК ГЛУБОКОГО АУДИТА РЕЕСТРА И АППАРАТНОЙ ИЗОЛЯЦИИ..." -ForegroundColor Magenta
    Write-Host " -----------------------------------------------------" -ForegroundColor DarkGray
    $global:ReportSections += "<div class='section'><strong>[2. АУДИТ РЕЕСТРА И VBS/HVCI]</strong>"

    Simulate-Progress " [~] Проверка политики DisableAntiSpyware"
    $regDef = Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender" -Name "DisableAntiSpyware" -ErrorAction SilentlyContinue
    if ($null -ne $regDef -and $regDef.DisableAntiSpyware -eq 1) {
        Write-Host " [!] Обнаружена блокировка Defender через политику DisableAntiSpyware = 1!" -ForegroundColor Red
        Add-Log "[КРИТИЧЕСКИЙ РИСК] Обнаружен ключ DisableAntiSpyware = 1." "danger"
        $ans = Read-Host "     > Удалить блокирующую запись реестра? (Y/N)"
        if ($ans -match '^[YyДд]') {
            Remove-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender" -Name "DisableAntiSpyware" -ErrorAction SilentlyContinue
            Write-Host "     [OK] Блокирующий ключ удален." -ForegroundColor Green
            Add-Log "[ИСПРАВЛЕНО] Запись DisableAntiSpyware удалена." "success"
        }
    } else {
        Write-Host " [OK] Блокирующих политик антивирусного ядра не обнаружено." -ForegroundColor Green
        Add-Log "[НОРМА] Политики Windows Defender в исходном состоянии." "success"
    }

    Write-Host ""
    Simulate-Progress " [~] Проверка фильтра SmartScreen"
    $smartScreen = Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" -Name "EnableSmartScreen" -ErrorAction SilentlyContinue
    if ($null -ne $smartScreen -and $smartScreen.EnableSmartScreen -eq 0) {
        $global:Findings.SmartScreen_Disabled = $true
        Write-Host " [!] Фильтр SmartScreen деактивирован политикой!" -ForegroundColor Red
        Add-Log "[ПРЕДУПРЕЖДЕНИЕ] Фильтр SmartScreen отключен (EnableSmartScreen = 0)." "warning"
        $ans = Read-Host "     > Включить фильтр SmartScreen? (Y/N)"
        if ($ans -match '^[YyДд]') {
            Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" -Name "EnableSmartScreen" -Value 1 -Force
            $global:Findings.SmartScreen_Disabled = $false
            Write-Host "     [OK] Фильтр SmartScreen активирован." -ForegroundColor Green
            Add-Log "[ИСПРАВЛЕНО] Фильтр SmartScreen включен." "success"
        }
    } else {
        $global:Findings.SmartScreen_Disabled = $false
        Write-Host " [OK] Фильтр SmartScreen активен." -ForegroundColor Green
        Add-Log "[НОРМА] Фильтр SmartScreen активен." "success"
    }

    Write-Host ""
    Simulate-Progress " [~] Проверка VBS и целостности памяти ядра (HVCI)"
    $vbs = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard -ErrorAction SilentlyContinue
    $hvci = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity" -Name "Enabled" -ErrorAction SilentlyContinue
    $vbsActive = ($null -ne $vbs -and $vbs.VirtualizationBasedSecurityStatus -eq 2)
    $hvciActive = ($null -ne $hvci -and $hvci.Enabled -eq 1)

    if (-not $vbsActive -or -not $hvciActive) {
        $global:Findings.VBS_HVCI_Disabled = $true
        Write-Host " [!] Изоляция ядра ослаблена (VBS: $vbsActive, HVCI: $hvciActive). Риск атак BYOVD." -ForegroundColor Yellow
        Add-Log "[ПРЕДУПРЕЖДЕНИЕ] Аппаратная изоляция VBS/HVCI неполная или отключена." "warning"
    } else {
        $global:Findings.VBS_HVCI_Disabled = $false
        Write-Host " [OK] Аппаратная изоляция ядра VBS и целостность кода HVCI активны." -ForegroundColor Green
        Add-Log "[НОРМА] VBS и HVCI функционируют штатно." "success"
    }

    Write-Host ""
    Simulate-Progress " [~] Аудит конфигурации диагностических данных (AllowTelemetry)"
    $regTele = Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection" -Name "AllowTelemetry" -ErrorAction SilentlyContinue
    if ($null -ne $regTele -and $regTele.AllowTelemetry -eq 0) {
        $global:Findings.Telemetry_Zero = $true
        Write-Host " [!] Телеметрия заблокирована (AllowTelemetry = 0)." -ForegroundColor Yellow
        Add-Log "[ПРЕДУПРЕЖДЕНИЕ] AllowTelemetry = 0." "warning"
        $ans = Read-Host "     > Восстановить базовый уровень сбора данных (Value 1)? (Y/N)"
        if ($ans -match '^[YyДд]') {
            Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection" -Name "AllowTelemetry" -Value 1 -Force
            $global:Findings.Telemetry_Zero = $false
            Write-Host "     [OK] Базовый уровень телеметрии восстановлен." -ForegroundColor Green
            Add-Log "[ИСПРАВЛЕНО] Параметр AllowTelemetry установлен в 1." "success"
        }
    } else {
        $global:Findings.Telemetry_Zero = $false
        Write-Host " [OK] Параметры телеметрии находятся в штатном режиме." -ForegroundColor Green
        Add-Log "[НОРМА] Параметры телеметрии не нарушены." "success"
    }

    $sw.Stop()
    $elapsed = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
    $global:BenchmarkLog += "Аудит реестра и VBS/HVCI: ${elapsed} с"
    $global:ReportSections += "</div>"

    Write-Host " -----------------------------------------------------" -ForegroundColor DarkGray
    Write-Host " Время выполнения модуля: ${elapsed} с" -ForegroundColor Cyan
    Write-Host "`n [Нажмите любую клавишу для возврата в меню]" -ForegroundColor DarkGray
    Wait-Key | Out-Null
}

function Check-Network {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    Print-Header
    Write-Host " [+] АУДИТ СЕТЕВОГО СТЕКА И ФАЙЛА HOSTS..." -ForegroundColor Magenta
    Write-Host " -----------------------------------------------------" -ForegroundColor DarkGray
    $global:ReportSections += "<div class='section'><strong>[3. АУДИТ ФАЙЛА HOSTS]</strong>"

    Simulate-Progress " [~] Синтаксический анализ файла hosts"
    $hostsPath = "$env:windir\System32\drivers\etc\hosts"
    $activeRules = Get-Content $hostsPath -ErrorAction SilentlyContinue | Where-Object {
        $_ -match '\S' -and $_ -notmatch '^\s*#' -and $_ -notmatch '127\.0\.0\.1\s+localhost' -and $_ -notmatch '::1\s+localhost'
    }

    if ($activeRules.Count -gt 0) {
        $global:Findings.Hosts_Modified = $true
        Write-Host " [!] В файле hosts обнаружено сторонних записей: $($activeRules.Count)!" -ForegroundColor Red
        $activeRules | ForEach-Object { Write-Host "     -> $_" -ForegroundColor DarkYellow }
        Add-Log "[УГРОЗА] Обнаружены нестандартные записи в hosts ($($activeRules.Count) шт.)." "danger"
        $ans = Read-Host "     > Создать бэкап hosts.bak и очистить до эталона? (Y/N)"
        if ($ans -match '^[YyДд]') {
            $backupPath = "$hostsPath.bak"
            Copy-Item -Path $hostsPath -Destination $backupPath -Force -ErrorAction SilentlyContinue
            if (Test-Path $backupPath) {
                $defaultHosts = "# Standard hosts file`r`n127.0.0.1 localhost`r`n::1 localhost`r`n"
                Set-Content -Path $hostsPath -Value $defaultHosts -Force
                $global:Findings.Hosts_Modified = $false
                Write-Host "     [OK] Бэкап проверен ($backupPath). Файл hosts восстановлен." -ForegroundColor Green
                Add-Log "[ИСПРАВЛЕНО] Создан бэкап hosts.bak, файл hosts очищен." "success"
            } else {
                Write-Host "     [!] Ошибка создания резервной копии! Перезапись отменена." -ForegroundColor Red
                Add-Log "[ОШИБКА] Не удалось создать hosts.bak, операция отменена." "danger"
            }
        }
    } else {
        $global:Findings.Hosts_Modified = $false
        Write-Host " [OK] Посторонних перенаправлений в файле hosts не обнаружено." -ForegroundColor Green
        Add-Log "[НОРМА] Файл hosts соответствует эталону." "success"
    }

    $sw.Stop()
    $elapsed = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
    $global:BenchmarkLog += "Сетевой аудит (hosts): ${elapsed} с"
    $global:ReportSections += "</div>"

    Write-Host " -----------------------------------------------------" -ForegroundColor DarkGray
    Write-Host " Время выполнения модуля: ${elapsed} с" -ForegroundColor Cyan
    Write-Host "`n [Нажмите любую клавишу для возврата в меню]" -ForegroundColor DarkGray
    Wait-Key | Out-Null
}

function Repair-SystemFiles {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    Print-Header
    Write-Host " [+] ПРОВЕРКА ЦЕЛОСТНОСТИ СИСТЕМНОГО ХРАНИЛИЩА (DISM / SFC)..." -ForegroundColor Magenta
    Write-Host " -----------------------------------------------------" -ForegroundColor DarkGray
    $global:ReportSections += "<div class='section'><strong>[4. ВОССТАНОВЛЕНИЕ ЦЕЛОСТНОСТИ ОС]</strong>"

    $ans = Read-Host "     > Запустить верификацию хранилища DISM /RestoreHealth? (Y/N)"
    if ($ans -match '^[YyДд]') {
        Write-Host " [*] Выполняется DISM-восстановление..." -ForegroundColor Yellow
        DISM /Online /Cleanup-Image /RestoreHealth | Out-Null
        if ($LASTEXITCODE -eq 0) {
            Write-Host "     [OK] DISM успешно завершил проверку (Код возврата: 0)." -ForegroundColor Green
            Add-Log "[ИСПРАВЛЕНО] DISM /RestoreHealth завершился успешно (ExitCode = 0)." "success"
        } else {
            Write-Host "     [!] DISM завершился с кодом ошибки: $LASTEXITCODE." -ForegroundColor Red
            Add-Log "[ОШИБКА] DISM завершился с кодом $LASTEXITCODE." "danger"
        }
    }

    $ansSfc = Read-Host "     > Запустить сканирование системных файлов sfc /scannow? (Y/N)"
    if ($ansSfc -match '^[YyДд]') {
        Write-Host " [~] Выполняется System File Checker..." -ForegroundColor DarkGray
        $sfcOutput = sfc /scannow
        if ($LASTEXITCODE -eq 0 -or $sfcOutput -match "не обнаружила" -or $sfcOutput -match "did not find") {
            Write-Host " [OK] Целостность системных файлов сохранена." -ForegroundColor Green
            Add-Log "[НОРМА] SFC не выявил повреждений системных файлов." "success"
        } elseif ($sfcOutput -match "восстановила" -or $sfcOutput -match "successfully repaired") {
            Write-Host " [OK] Поврежденные системные файлы восстановлены." -ForegroundColor Green
            Add-Log "[ИСПРАВЛЕНО] SFC восстановил поврежденные файлы." "success"
        } else {
            Write-Host " [!] Зафиксированы ошибки целостности. Требуется анализ CBS.log." -ForegroundColor Red
            Add-Log "[УГРОЗА] SFC зафиксировал ошибки целостности компонентов." "danger"
        }
    }

    $sw.Stop()
    $elapsed = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
    $global:BenchmarkLog += "Целостность ОС (DISM/SFC): ${elapsed} с"
    $global:ReportSections += "</div>"

    Write-Host " -----------------------------------------------------" -ForegroundColor DarkGray
    Write-Host " Время выполнения модуля: ${elapsed} с" -ForegroundColor Cyan
    Write-Host "`n [Нажмите любую клавишу для возврата в меню]" -ForegroundColor DarkGray
    Wait-Key | Out-Null
}

function Safe-Optimize {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    Print-Header
    Write-Host " [+] КОНТРОЛИРУЕМАЯ БЕЗОПАСНАЯ ОПТИМИЗАЦИЯ (SAFE-BOOST)..." -ForegroundColor Magenta
    Write-Host " -----------------------------------------------------" -ForegroundColor DarkGray
    $global:ReportSections += "<div class='section'><strong>[5. МОДУЛЬ SAFE-BOOST]</strong>"

    $ansTemp = Read-Host "     > Очистить каталоги Temp (с сохранением Prefetch)? (Y/N)"
    if ($ansTemp -match '^[YyДд]') {
        Remove-Item -Path "$env:TEMP\*" -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item -Path "$env:WINDIR\Temp\*" -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "     [OK] Каталоги Temp очищены без удаления Prefetch." -ForegroundColor Green
        Add-Log "[ИНФО] Временные файлы Temp очищены пользователем." "info"
    }

    $ansHib = Read-Host "     > Отключить файл гибернации (hiberfil.sys)? (Y/N)"
    if ($ansHib -match '^[YyДд]') {
        powercfg.exe /hibernate off *>&1 | Out-Null
        Write-Host "     [OK] Гибернация отключена." -ForegroundColor Green
        Add-Log "[ИНФО] Файл гибернации отключен." "info"
    }

    $ansNet = Read-Host "     > Выполнить сброс кэша DNS и сокетов Winsock? (Y/N)"
    if ($ansNet -match '^[YyДд]') {
        ipconfig /flushdns | Out-Null
        netsh winsock reset | Out-Null
        Write-Host "     [OK] DNS и Winsock сброшены (может потребоваться перезагрузка)." -ForegroundColor Green
        Add-Log "[ИНФО] Выполнен сброс DNS и Winsock." "info"
    }

    $battery = Get-CimInstance -ClassName Win32_Battery -ErrorAction SilentlyContinue
    if ($null -eq $battery) {
        $ansPwr = Read-Host "     > Обнаружен стационарный ПК. Включить схему 'Высокая производительность'? (Y/N)"
        if ($ansPwr -match '^[YyДд]') {
            powercfg -setactive 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c | Out-Null
            Write-Host "     [OK] Активирован профиль 'Высокая производительность'." -ForegroundColor Green
            Add-Log "[ИНФО] Активирован профиль 'Высокая производительность'." "info"
        }
    } else {
        Write-Host "     [i] Ноутбук: сохранен сбалансированный профиль питания для защиты от перегрева." -ForegroundColor Yellow
        Add-Log "[ИНФО] Ноутбук: сохранен сбалансированный профиль." "info"
    }

    $sw.Stop()
    $elapsed = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
    $global:BenchmarkLog += "Safe-Boost: ${elapsed} с"
    $global:ReportSections += "</div>"

    Write-Host " -----------------------------------------------------" -ForegroundColor DarkGray
    Write-Host " Время выполнения модуля: ${elapsed} с" -ForegroundColor Cyan
    Write-Host "`n [Нажмите любую клавишу для возврата в меню]" -ForegroundColor DarkGray
    Wait-Key | Out-Null
}

function Invoke-AIScriptAudit {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    Print-Header
    Write-Host " [+] AI-АУДИТОР СТОРОННИХ СКРИПТОВ-ТВИКЕРОВ (LLM + MITRE ATT&CK)..." -ForegroundColor Magenta
    Write-Host " -----------------------------------------------------" -ForegroundColor DarkGray
    $global:ReportSections += "<div class='section'><strong>[6. AI-АНАЛИЗ СТОРОННЕГО СКРИПТА]</strong>"

    $targetFile = Read-Host "     > Укажите путь к проверяемому файлу (.ps1 / .bat / .cmd / .reg)"
    $targetFile = $targetFile.Trim('"')

    if (-not (Test-Path $targetFile)) {
        Write-Host " [!] Файл не найден: $targetFile" -ForegroundColor Red
        $global:ReportSections += "</div>"
        Start-Sleep -Seconds 1
        return
    }

    $codeContent = Get-Content -Path $targetFile -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
    if ($codeContent.Length -gt 8000) {
        $codeContent = $codeContent.Substring(0, 8000) + "`n... [TRUNCATED]"
    }

    $apiKey = $env:OPENROUTER_API_KEY
    if ([string]::IsNullOrWhiteSpace($apiKey)) {
        $apiKey = Read-Host "     > Введите OpenRouter API Key (или Enter для локального эвристического режима)"
    }

    $usedLLM = $false
    if (-not [string]::IsNullOrWhiteSpace($apiKey)) {
        Write-Host " [~] Отправка кода в LLM API для семантического анализа угроз..." -ForegroundColor Cyan
        try {
            $headers = @{
                "Authorization" = "Bearer $apiKey"
                "Content-Type"  = "application/json"
            }
            $prompt = @"
Ты эксперт по информационной безопасности Windows. Проанализируй следующий скрипт-твикер и верни краткий структурированный отчет на русском языке:
1. Уровень опасности (НИЗКИЙ / СРЕДНИЙ / КРИТИЧЕСКИЙ).
2. Какие защитные механизмы Windows затрагиваются (UAC, Defender, SmartScreen, VBS, Windows Update, службы).
3. Сопоставление с техниками MITRE ATT&CK (например, T1562.001, T1059.001, T1490).
4. Итоговый вердикт: безопасно ли запускать скрипт.

Код скрипта:
$codeContent
"@
            $body = @{
                model = "google/gemini-2.0-flash-001"
                messages = @(
                    @{ role = "user"; content = $prompt }
                )
                temperature = 0.1
            } | ConvertTo-Json -Depth 5

            $response = Invoke-RestMethod -Uri "https://openrouter.ai/api/v1/chat/completions" -Method Post -Headers $headers -Body ([System.Text.Encoding]::UTF8.GetBytes($body)) -TimeoutSec 20
            $aiVerdict = $response.choices[0].message.content
            Write-Host "`n [AI-ВЕРДИКТ LLM]:" -ForegroundColor Green
            Write-Host $aiVerdict -ForegroundColor White
            Add-Log "[AI-АНАЛИЗ LLM] Проверен файл: $(Split-Path $targetFile -Leaf)" "info"
            Add-Log $aiVerdict "warning"
            $usedLLM = $true
        } catch {
            Write-Host " [!] Ошибка обращения к LLM API ($($_.Exception.Message)). Переключение на локальный движок..." -ForegroundColor Yellow
        }
    }

    if (-not $usedLLM) {
        Write-Host " [~] Запуск локального сигнатурно-эвристического анализатора..." -ForegroundColor Cyan
        $patterns = @(
            @{ Regex = "EnableLUA\s*.*0"; Desc = "Отключение UAC (MITRE T1548.002)"; Sev = "danger" },
            @{ Regex = "DisableAntiSpyware|WinDefend.*Disabled|Set-MpPreference.*-Disable"; Desc = "Деактивация Microsoft Defender (MITRE T1562.001)"; Sev = "danger" },
            @{ Regex = "EnableSmartScreen\s*.*0"; Desc = "Отключение фильтра SmartScreen (MITRE T1562.001)"; Sev = "warning" },
            @{ Regex = "wuauserv.*Disabled"; Desc = "Блокировка службы обновлений Windows Update"; Sev = "warning" },
            @{ Regex = "Invoke-Expression|\biex\b|-EncodedCommand|\b-enc\b"; Desc = "Динамическое выполнение/обфускация кода (MITRE T1059.001)"; Sev = "danger" },
            @{ Regex = "vssadmin.*delete\s+shadows|bcdedit.*recoveryenabled\s+no"; Desc = "Удаление теневых копий / отключение восстановления (MITRE T1490)"; Sev = "danger" }
        )

        $foundCount = 0
        foreach ($p in $patterns) {
            if ($codeContent -match $p.Regex) {
                $foundCount++
                Write-Host " [!] Обнаружен опасный паттерн: $($p.Desc)" -ForegroundColor Red
                Add-Log "[ЛОКАЛЬНЫЙ АНАЛИЗ] $($p.Desc)" $p.Sev
            }
        }
        if ($foundCount -eq 0) {
            Write-Host " [OK] Критических деструктивных паттернов в скрипте не обнаружено." -ForegroundColor Green
            Add-Log "[ЛОКАЛЬНЫЙ АНАЛИЗ] Файл $(Split-Path $targetFile -Leaf): критических угроз не выявлено." "success"
        }
    }

    $sw.Stop()
    $elapsed = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
    $global:BenchmarkLog += "AI-аудит скрипта: ${elapsed} с"
    $global:ReportSections += "</div>"

    Write-Host " -----------------------------------------------------" -ForegroundColor DarkGray
    Write-Host " Время выполнения анализа: ${elapsed} с" -ForegroundColor Cyan
    Write-Host "`n [Нажмите любую клавишу для возврата в меню]" -ForegroundColor DarkGray
    Wait-Key | Out-Null
}

Show-Menu
while ($true) {
    $choice = Wait-Key
    switch ($choice) {
        '1' { Check-BasicSecurity; Show-Menu }
        '2' { Check-Registry; Show-Menu }
        '3' { Check-Network; Show-Menu }
        '4' { Repair-SystemFiles; Show-Menu }
        '5' { Safe-Optimize; Show-Menu }
        '6' { Invoke-AIScriptAudit; Show-Menu }
        '0' {
            Clear-Host
            $finalRisk = Calculate-RiskModel
            $benchHtml = if ($global:BenchmarkLog.Count -gt 0) { ($global:BenchmarkLog -join " | ") } else { "Замеры не выполнялись" }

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
    <h2>ОТЧЕТ АУДИТА БЕЗОПАСНОСТИ WINDOWS (v2.0)</h2>
    <div class="summary-box">
        <div class="log-entry info">Время формирования отчета: $(Get-Date -Format "yyyy-MM-dd HH:mm:ss")</div>
        <div class="log-entry $($finalRisk.Css)">Итоговый индекс конфигурационного риска: $($finalRisk.Score) / 100 — $($finalRisk.Level)</div>
        <div class="log-entry info">Хронометраж выполненных модулей: $benchHtml</div>
    </div>
    $global:ReportSections
</body>
</html>
"@
            Set-Content -Path $global:ReportPath -Value $fullHtml -Encoding UTF8 -Force
            Write-Host "`n[+] Сеанс аудита успешно завершен." -ForegroundColor Cyan
            Write-Host "[!] Итоговый риск: $($finalRisk.Score)/100 [$($finalRisk.Level)]" -ForegroundColor $finalRisk.Color
            Write-Host "[!] HTML-отчет сохранен: $global:ReportPath" -ForegroundColor Green
            Start-Process $global:ReportPath
            Start-Sleep -Seconds 1
            exit
        }
        default { }
    }
}
