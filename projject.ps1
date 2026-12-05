#Requires -Version 5.1

Add-Type -AssemblyName System.Windows.Forms

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    if ($PSCommandPath -and (Test-Path -LiteralPath $PSCommandPath)) {
        $hostExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $argList = @('-NoProfile', '-STA', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath)
        try {
            Start-Process -FilePath $hostExe -ArgumentList $argList -Verb RunAs -ErrorAction Stop
        } catch {
            Write-Warning ("Повышение прав отменено или не удалось: {0}" -f $_.Exception.Message)
        }
    } else {
        Write-Warning "Сохраните скрипт в файл .ps1 и запустите его локально от имени администратора."
    }
    exit
}

try { $Host.UI.RawUI.WindowTitle = "SECURIT :: Windows Security Analyzer v3.4" } catch { }

$desktopPath = [Environment]::GetFolderPath("Desktop")
if ([string]::IsNullOrWhiteSpace($desktopPath)) { $desktopPath = $env:USERPROFILE }
$script:ReportPath = Join-Path $desktopPath "Security_Audit_Report.html"
$script:SnapshotDir = Join-Path $env:ProgramData "SECURIT_Snapshots"
$script:SnapshotFile = Join-Path $script:SnapshotDir "baseline_state.json"
$script:SnapshotHashFile = Join-Path $script:SnapshotDir "baseline_state.sha256"
$script:ModuleHtml = [ordered]@{}
$script:BenchmarkLog = [ordered]@{}
$script:AnyCheckDone = $false
$script:AutoFix = $false
$script:AuditOnly = $false
$script:Findings = @{
    UAC_Disabled             = $null
    AV_Disabled              = $null
    Tamper_Disabled          = $null
    Update_Disabled          = $null
    DefenderPolicy_Disabled  = $null
    SmartScreen_Disabled     = $null
    VBS_HVCI_Disabled        = $null
    BCD_Unsafe               = $null
    Hosts_Modified           = $null
    Telemetry_Zero           = $null
}

$script:RiskWeights = @{
    UAC_Disabled            = 20
    AV_Disabled             = 25
    Tamper_Disabled         = 10
    Update_Disabled         = 15
    DefenderPolicy_Disabled = 15
    SmartScreen_Disabled    = 10
    VBS_HVCI_Disabled       = 10
    BCD_Unsafe              = 15
    Hosts_Modified          = 10
}
$script:CoreFindings = @(
    'UAC_Disabled','AV_Disabled','Tamper_Disabled','Update_Disabled','DefenderPolicy_Disabled',
    'SmartScreen_Disabled','VBS_HVCI_Disabled','BCD_Unsafe','Hosts_Modified'
)

function Add-SectionLog {
    param(
        [Parameter(Mandatory = $true)][string]$Section,
        [Parameter(Mandatory = $true)][string]$Text,
        [string]$Class = 'info'
    )
    if ($Class -notin @('danger','warning','success','info')) { $Class = 'info' }
    $safe = [System.Net.WebUtility]::HtmlEncode($Text)
    if (-not $script:ModuleHtml.Contains($Section)) { $script:ModuleHtml[$Section] = "" }
    $script:ModuleHtml[$Section] += ("<div class='log-entry {0}'>{1}</div>`r`n" -f $Class, $safe)
}

function Read-UserYesNo {
    param(
        [Parameter(Mandatory = $true)][string]$Prompt,
        $Stopwatch = $null,
        [switch]$AlwaysAsk
    )
    if ($script:AuditOnly) { return $false }
    if ($script:AutoFix -and -not $AlwaysAsk) {
        Write-Host ("{0}  Y (авто)" -f $Prompt) -ForegroundColor DarkGray
        return $true
    }
    if ($Stopwatch) { $Stopwatch.Stop() }
    $answer = Read-Host $Prompt
    if ($Stopwatch) { $Stopwatch.Start() }
    if ([string]::IsNullOrWhiteSpace($answer)) { return $false }
    return ($answer.Trim() -match '^(y|yes|д|да)$')
}

function Read-MenuKey {
    try {
        while ([Console]::KeyAvailable) { $null = [Console]::ReadKey($true) }
        return ([string]([Console]::ReadKey($true).KeyChar)).ToLowerInvariant()
    } catch {
        Write-Host "Нет доступа к консоли. Запустите скрипт в окне powershell.exe, не в ISE и не через перенаправление ввода." -ForegroundColor Red
        exit 1
    }
}

function Write-Utf8File {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text,
        [switch]$Bom
    )
    $encoding = New-Object System.Text.UTF8Encoding -ArgumentList @([bool]$Bom.IsPresent)
    [System.IO.File]::WriteAllText($Path, $Text, $encoding)
}

function Get-RiskModel {
    $titles = @{
        UAC_Disabled = 'UAC'
        AV_Disabled = 'антивирус'
        Tamper_Disabled = 'Tamper Protection'
        Update_Disabled = 'Windows Update'
        DefenderPolicy_Disabled = 'DisableAntiSpyware'
        SmartScreen_Disabled = 'SmartScreen'
        VBS_HVCI_Disabled = 'VBS/HVCI'
        BCD_Unsafe = 'BCD'
        Hosts_Modified = 'hosts'
    }
    $any = $false
    $missing = $false
    $missingNames = New-Object System.Collections.Generic.List[string]
    $checkedMax = 0
    $base = 0
    foreach ($key in $script:CoreFindings) {
        $value = $script:Findings[$key]
        if ($null -eq $value) {
            $missing = $true
            $missingNames.Add([string]$titles[$key]) | Out-Null
            continue
        }
        $any = $true
        $checkedMax += [int]$script:RiskWeights[$key]
        if ($value -eq $true) { $base += [int]$script:RiskWeights[$key] }
    }
    $missingText = @($missingNames)
    if (-not $any) {
        return @{ Score = $null; Level = "НЕ ПРОВЕРЕНО"; Css = "info"; Color = "DarkGray"; Partial = $true; Checked = $false; CheckedMax = 0; Bonus = 0; Missing = @() }
    }
    $bonus = 0
    if (($script:Findings.UAC_Disabled -eq $true) -and ($script:Findings.AV_Disabled -eq $true)) { $bonus += 8 }
    if (($script:Findings.AV_Disabled -eq $true) -and ($script:Findings.SmartScreen_Disabled -eq $true)) { $bonus += 5 }
    if (($script:Findings.VBS_HVCI_Disabled -eq $true) -and ($script:Findings.BCD_Unsafe -eq $true)) { $bonus += 6 }
    $score = [int]([Math]::Min(100, $base + $bonus))
    if ($missing) {
        return @{ Score = $score; Level = "ЧАСТИЧНАЯ ПРОВЕРКА"; Css = "warning"; Color = "Yellow"; Partial = $true; Checked = $true; CheckedMax = $checkedMax; Bonus = $bonus; Missing = $missingText }
    }
    if ($score -le 20) {
        $level = "НИЗКИЙ РИСК"; $css = "success"; $color = "Green"
    } elseif ($score -le 55) {
        $level = "СРЕДНИЙ РИСК"; $css = "warning"; $color = "Yellow"
    } else {
        $level = "ВЫСОКИЙ РИСК"; $css = "danger"; $color = "Red"
    }
    return @{ Score = $score; Level = $level; Css = $css; Color = $color; Partial = $false; Checked = $true; CheckedMax = $checkedMax; Bonus = $bonus; Missing = @() }
}

function ConvertTo-NullableInt {
    param($Value)
    if ($null -eq $Value -or $Value -is [System.Array]) { return $null }
    $number = 0
    if ([int]::TryParse([string]$Value, [ref]$number)) { return [int]$number }
    return $null
}

function Get-RegValue {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Name
    )
    try {
        $item = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop
        return $item.$Name
    } catch {
        return $null
    }
}

function Set-RegDwordVerified {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][int]$Value
    )
    if (-not (Test-Path -LiteralPath $Path)) {
        New-Item -Path $Path -Force -ErrorAction Stop | Out-Null
    }
    New-ItemProperty -LiteralPath $Path -Name $Name -PropertyType DWord -Value $Value -Force -ErrorAction Stop | Out-Null
    $read = ConvertTo-NullableInt (Get-RegValue -Path $Path -Name $Name)
    return ($null -ne $read -and $read -eq $Value)
}

function Set-RegStringVerified {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Value
    )
    if (-not (Test-Path -LiteralPath $Path)) {
        New-Item -Path $Path -Force -ErrorAction Stop | Out-Null
    }
    New-ItemProperty -LiteralPath $Path -Name $Name -PropertyType String -Value $Value -Force -ErrorAction Stop | Out-Null
    $read = Get-RegValue -Path $Path -Name $Name
    return ([string]$read -eq $Value)
}

function Remove-RegValueVerified {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Name
    )
    if (-not (Test-Path -LiteralPath $Path)) { return $true }
    $current = Get-RegValue -Path $Path -Name $Name
    if ($null -eq $current) { return $true }
    Remove-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop
    return ($null -eq (Get-RegValue -Path $Path -Name $Name))
}

function Get-ServiceStatusSafe {
    param([Parameter(Mandatory = $true)][string]$Name)
    $service = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (-not $service) { return "Missing" }
    return [string]$service.Status
}

function Get-ServiceStartTypeSafe {
    param([Parameter(Mandatory = $true)][string]$Name)
    $service = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (-not $service) { return "Missing" }
    return [string]$service.StartType
}

function ConvertTo-TamperOn {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [bool]) { return [bool]$Value }
    $number = ConvertTo-NullableInt $Value
    if ($null -eq $number) { return $null }
    switch ($number) {
        0 { return $false }
        1 { return $true }
        4 { return $false }
        5 { return $true }
        default { return $null }
    }
}

function Get-DefenderStatus {
    $status = @{
        Service   = (Get-ServiceStatusSafe -Name "WinDefend")
        StartType = (Get-ServiceStartTypeSafe -Name "WinDefend")
        Realtime  = $null
        Antivirus = $null
        Ioav      = $null
        Nis       = $null
        Tamper    = $null
        Cmdlet    = $false
        Error     = $null
    }
    try { Import-Module Defender -ErrorAction SilentlyContinue | Out-Null } catch { }
    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        $status.Cmdlet = $true
        if ($null -ne $mp.PSObject.Properties['RealTimeProtectionEnabled'] -and $null -ne $mp.RealTimeProtectionEnabled) {
            $status.Realtime = [bool]$mp.RealTimeProtectionEnabled
        }
        if ($null -ne $mp.PSObject.Properties['AntivirusEnabled'] -and $null -ne $mp.AntivirusEnabled) {
            $status.Antivirus = [bool]$mp.AntivirusEnabled
        }
        if ($null -ne $mp.PSObject.Properties['IOAVProtectionEnabled'] -and $null -ne $mp.IOAVProtectionEnabled) {
            $status.Ioav = [bool]$mp.IOAVProtectionEnabled
        }
        if ($null -ne $mp.PSObject.Properties['NISEnabled'] -and $null -ne $mp.NISEnabled) {
            $status.Nis = [bool]$mp.NISEnabled
        }
        $tamper = $mp.PSObject.Properties['IsTamperProtected']
        if ($null -ne $tamper -and $null -ne $tamper.Value) {
            $status.Tamper = ConvertTo-TamperOn $tamper.Value
        }
        if ($null -eq $status.Tamper -and $null -ne $mp.PSObject.Properties['TamperProtection']) {
            $status.Tamper = ConvertTo-TamperOn $mp.TamperProtection
        }
    } catch {
        $status.Error = $_.Exception.Message
    }
    return $status
}

function Test-ThirdPartyAvActive {
    try {
        $products = @(Get-CimInstance -Namespace "root/SecurityCenter2" -ClassName AntiVirusProduct -ErrorAction Stop)
    } catch {
        return $false
    }
    foreach ($product in $products) {
        $name = [string]$product.displayName
        if ($name -match 'Windows Defender|Microsoft Defender|Защитник Windows') { continue }
        $stateNumber = ConvertTo-NullableInt $product.productState
        if ($null -eq $stateNumber) { continue }
        $hex = '{0:x6}' -f [uint32]($stateNumber -band 0xFFFFFF)
        if ($hex.Length -lt 4) { continue }
        $scanner = $hex.Substring(2, 2)
        if ($scanner -eq '10' -or $scanner -eq '11') { return $true }
    }
    return $false
}

function Start-WinDefendVerified {
    try {
        $service = Get-Service -Name "WinDefend" -ErrorAction SilentlyContinue
        if (-not $service) {
            Write-Host "     [!] Служба WinDefend не установлена." -ForegroundColor Red
            return $false
        }
        if ([string]$service.StartType -eq 'Disabled') {
            Set-Service -Name "WinDefend" -StartupType Automatic -ErrorAction Stop
        }
        $service = Get-Service -Name "WinDefend"
        if ($service.Status -ne 'Running') {
            Start-Service -Name "WinDefend" -ErrorAction Stop
            $service.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, [TimeSpan]::FromSeconds(15))
        }
        try { Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop } catch {
            Write-Host ("     [!] Realtime не переключился: {0}" -f $_.Exception.Message) -ForegroundColor Red
        }
        Start-Sleep -Seconds 1
        $check = Get-DefenderStatus
        return ($check.Realtime -eq $true)
    } catch {
        Write-Host ("     [!] WinDefend: {0}" -f $_.Exception.Message) -ForegroundColor Red
        return $false
    }
}

function Get-UacState {
    $path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
    $lua = ConvertTo-NullableInt (Get-RegValue -Path $path -Name "EnableLUA")
    $consent = ConvertTo-NullableInt (Get-RegValue -Path $path -Name "ConsentPromptBehaviorAdmin")
    $secure = ConvertTo-NullableInt (Get-RegValue -Path $path -Name "PromptOnSecureDesktop")
    $disabled = ($null -eq $lua -or $lua -ne 1 -or $consent -eq 0 -or $secure -eq 0)
    return @{
        EnableLUA = $lua
        Consent   = $consent
        Secure    = $secure
        Disabled  = [bool]$disabled
    }
}

function Repair-Uac {
    $path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
    try {
        $luaOk = Set-RegDwordVerified -Path $path -Name "EnableLUA" -Value 1
        $consentOk = Set-RegDwordVerified -Path $path -Name "ConsentPromptBehaviorAdmin" -Value 5
        $secureOk = Set-RegDwordVerified -Path $path -Name "PromptOnSecureDesktop" -Value 1
        $state = Get-UacState
        return ($luaOk -and $consentOk -and $secureOk -and -not $state.Disabled)
    } catch {
        Write-Host ("     [!] UAC: {0}" -f $_.Exception.Message) -ForegroundColor Red
        return $false
    }
}

function Get-UpdateState {
    $au = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU"
    $noAuto = ConvertTo-NullableInt (Get-RegValue -Path $au -Name "NoAutoUpdate")
    $start = Get-ServiceStartTypeSafe -Name "wuauserv"
    $status = Get-ServiceStatusSafe -Name "wuauserv"
    $disabled = ($start -eq 'Missing' -or $start -eq 'Disabled' -or $noAuto -eq 1)
    return @{ StartType = $start; Status = $status; NoAutoUpdate = $noAuto; Disabled = [bool]$disabled }
}

function Repair-WindowsUpdate {
    $ok = $true
    $state = Get-UpdateState
    try {
        if ($state.StartType -eq 'Missing') { return $false }
        if ($state.StartType -eq 'Disabled') {
            Set-Service -Name "wuauserv" -StartupType Manual -ErrorAction Stop
        }
    } catch {
        Write-Host ("     [!] wuauserv: {0}" -f $_.Exception.Message) -ForegroundColor Red
        $ok = $false
    }
    if ($state.NoAutoUpdate -eq 1) {
        try {
            $setOk = Set-RegDwordVerified -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" -Name "NoAutoUpdate" -Value 0
            if (-not $setOk) { $ok = $false }
        } catch {
            Write-Host ("     [!] NoAutoUpdate: {0}" -f $_.Exception.Message) -ForegroundColor Red
            $ok = $false
        }
    }
    $after = Get-UpdateState
    return ($ok -and -not $after.Disabled)
}

function Get-SmartScreenState {
    $policyPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System"
    $explorerPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer"
    $policy = ConvertTo-NullableInt (Get-RegValue -Path $policyPath -Name "EnableSmartScreen")
    $explorerRaw = Get-RegValue -Path $explorerPath -Name "SmartScreenEnabled"
    $explorer = $null
    if ($null -ne $explorerRaw -and -not [string]::IsNullOrWhiteSpace([string]$explorerRaw)) {
        $explorer = [string]$explorerRaw
    }
    $known = ($null -ne $policy -or $null -ne $explorer)
    $disabled = $false
    if ($policy -eq 0) { $disabled = $true }
    if ($explorer -match '^(Off|Disabled|0)$') { $disabled = $true }
    return @{ Policy = $policy; Explorer = $explorer; Known = [bool]$known; Disabled = [bool]$disabled }
}

function Repair-SmartScreen {
    $policyPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System"
    $explorerPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer"
    try {
        $before = Get-SmartScreenState
        $policyOk = $true
        $levelOk = $true
        $explorerOk = $true
        if ($before.Policy -ne 1) {
            $policyOk = Set-RegDwordVerified -Path $policyPath -Name "EnableSmartScreen" -Value 1
            $levelRaw = Get-RegValue -Path $policyPath -Name "ShellSmartScreenLevel"
            $level = ""
            if ($null -ne $levelRaw) { $level = [string]$levelRaw }
            if ([string]::IsNullOrWhiteSpace($level) -or $level -match '^(Off|Disabled|0)$') {
                $levelOk = Set-RegStringVerified -Path $policyPath -Name "ShellSmartScreenLevel" -Value "Warn"
            }
        }
        $explorer = ""
        if ($null -ne $before.Explorer) { $explorer = [string]$before.Explorer }
        if ([string]::IsNullOrWhiteSpace($explorer) -or $explorer -match '^(Off|Disabled|0)$') {
            $explorerOk = Set-RegStringVerified -Path $explorerPath -Name "SmartScreenEnabled" -Value "Warn"
        }
        $state = Get-SmartScreenState
        return ($policyOk -and $levelOk -and $explorerOk -and -not $state.Disabled)
    } catch {
        Write-Host ("     [!] SmartScreen: {0}" -f $_.Exception.Message) -ForegroundColor Red
        return $false
    }
}

function Get-BcdState {
    $output = ""
    $code = 1
    try {
        $output = (& bcdedit.exe /enum '{current}' 2>&1 | Out-String)
        $code = $LASTEXITCODE
    } catch {
        $output = $_.Exception.Message
        $code = 1
    }
    if ($code -ne 0 -or [string]::IsNullOrWhiteSpace($output)) {
        return @{ Readable = $false; TestSigning = $null; NoIntegrity = $null; Output = $output }
    }
    $testSigning = $false
    $noIntegrity = $false
    if ($output -match '(?im)^\s*testsigning\s+(\S+)\s*$') {
        $token = ($Matches[1] -replace '[^\p{L}\p{N}]', '')
        $testSigning = ($token -match '^(Yes|Da|Да|On|Вкл)$')
    }
    if ($output -match '(?im)^\s*nointegritychecks\s+(\S+)\s*$') {
        $token = ($Matches[1] -replace '[^\p{L}\p{N}]', '')
        $noIntegrity = ($token -match '^(Yes|Da|Да|On|Вкл)$')
    }
    return @{ Readable = $true; TestSigning = [bool]$testSigning; NoIntegrity = [bool]$noIntegrity; Output = $output }
}

function Set-BcdFlagVerified {
    param(
        [Parameter(Mandatory = $true)][ValidateSet('testsigning','nointegritychecks')][string]$Name,
        [Parameter(Mandatory = $true)][bool]$Enable
    )
    $word = $(if ($Enable) { 'on' } else { 'off' })
    & bcdedit.exe /set $Name $word | Out-Null
    $state = Get-BcdState
    if (-not $state.Readable) { return $false }
    if ($Name -eq 'testsigning') { return ($state.TestSigning -eq $Enable) }
    return ($state.NoIntegrity -eq $Enable)
}

function Get-VbsState {
    $status = $null
    $hvciRunning = $null
    try {
        $guard = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace "root\Microsoft\Windows\DeviceGuard" -ErrorAction Stop
        if ($guard) {
            $status = ConvertTo-NullableInt $guard.VirtualizationBasedSecurityStatus
            $running = @()
            if ($guard.SecurityServicesRunning) {
                $running = @($guard.SecurityServicesRunning | ForEach-Object { [int]$_ })
            }
            $hvciRunning = ($running -contains 2)
        }
    } catch { }
    $dg = "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard"
    $hvciPath = Join-Path $dg "Scenarios\HypervisorEnforcedCodeIntegrity"
    return @{
        VbsStatus    = $status
        HvciRunning  = $hvciRunning
        VbsRegistry  = (ConvertTo-NullableInt (Get-RegValue -Path $dg -Name "EnableVirtualizationBasedSecurity"))
        HvciRegistry = (ConvertTo-NullableInt (Get-RegValue -Path $hvciPath -Name "Enabled"))
        Readable     = ($null -ne $status)
        Active       = (($status -eq 2) -and ($hvciRunning -eq $true))
    }
}

function Test-VbsHardwareReady {
    $secureBoot = $false
    try { $secureBoot = [bool](Confirm-SecureBootUEFI) } catch { $secureBoot = $false }
    $virtualization = $false
    try {
        $cpu = Get-CimInstance -ClassName Win32_Processor -ErrorAction Stop | Select-Object -First 1
        if ($cpu) {
            $firmware = $null
            $slat = $null
            if ($cpu.PSObject.Properties.Name -contains 'VirtualizationFirmwareEnabled') {
                $firmware = [bool]$cpu.VirtualizationFirmwareEnabled
            }
            if ($cpu.PSObject.Properties.Name -contains 'SecondLevelAddressTranslationExtensions') {
                $slat = [bool]$cpu.SecondLevelAddressTranslationExtensions
            }
            if ($null -ne $firmware -and $null -ne $slat) { $virtualization = ($firmware -and $slat) }
            elseif ($null -ne $firmware) { $virtualization = $firmware }
            elseif ($null -ne $slat) { $virtualization = $slat }
        }
    } catch { }
    return @{ SecureBoot = [bool]$secureBoot; Virtualization = [bool]$virtualization; Ready = [bool]($secureBoot -and $virtualization) }
}

function Get-HostsReport {
    $path = Join-Path $env:SystemRoot "System32\drivers\etc\hosts"
    $report = @{ Path = $path; Missing = $false; Unreadable = $false; Rules = @(); Hash = $null; Base64 = $null }
    if (-not (Test-Path -LiteralPath $path)) {
        $report.Missing = $true
        return $report
    }
    try {
        $bytes = [System.IO.File]::ReadAllBytes($path)
    } catch {
        $report.Unreadable = $true
        return $report
    }
    $text = $null
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 239 -and $bytes[1] -eq 187 -and $bytes[2] -eq 191) {
        $text = [System.Text.Encoding]::UTF8.GetString($bytes, 3, $bytes.Length - 3)
    } else {
        $strict = New-Object System.Text.UTF8Encoding $false, $true
        try { $text = $strict.GetString($bytes) } catch {
            $text = [System.Text.Encoding]::Default.GetString($bytes)
        }
    }
    $lines = @($text -split '\r\n|\n|\r')
    $rules = New-Object System.Collections.Generic.List[string]
    $allowed = @('localhost','ip6-localhost','ip6-loopback','ip6-allnodes','ip6-allrouters')
    foreach ($line in $lines) {
        if ($null -eq $line) { continue }
        $trim = $line.Trim()
        if ($trim.Length -eq 0 -or $trim.StartsWith('#')) { continue }
        $body = $trim
        $hashIndex = $trim.IndexOf('#')
        if ($hashIndex -ge 0) { $body = $trim.Substring(0, $hashIndex).Trim() }
        if ($body.Length -eq 0) { continue }
        if ($body -match '^(127\.0\.0\.1|::1)\s+(\S.*)$') {
            $names = @($Matches[2] -split '\s+' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
            $foreign = $false
            foreach ($name in $names) {
                if ($allowed -notcontains $name.ToLowerInvariant()) { $foreign = $true }
            }
            if (-not $foreign) { continue }
        }
        $rules.Add($body) | Out-Null
    }
    $report.Rules = @($rules)
    try {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try { $report.Hash = ([System.BitConverter]::ToString($sha.ComputeHash($bytes))).Replace("-", "") } finally { $sha.Dispose() }
        if ($bytes.Length -le 200000) { $report.Base64 = [System.Convert]::ToBase64String($bytes) }
    } catch { }
    return $report
}

function Backup-FileVerified {
    param([Parameter(Mandatory = $true)][string]$Source)
    $folder = Split-Path -Parent $Source
    $leaf = Split-Path -Leaf $Source
    $dest = Join-Path $folder ("{0}.{1}.bak" -f $leaf, (Get-Date -Format "yyyyMMdd-HHmmss-fff"))
    Copy-Item -LiteralPath $Source -Destination $dest -Force -ErrorAction Stop
    $sourceHash = (Get-FileHash -LiteralPath $Source -Algorithm SHA256).Hash
    $destHash = (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash
    if ($sourceHash -ne $destHash) { throw "Резервная копия не совпала с исходным файлом." }
    return $dest
}

function Set-StandardHostsFile {
    param([Parameter(Mandatory = $true)][string]$Path)
    $folder = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $folder)) { throw "Каталог файла hosts не найден." }
    if (Test-Path -LiteralPath $Path) {
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if ($item.Attributes -band [System.IO.FileAttributes]::ReadOnly) {
            $item.Attributes = $item.Attributes -band (-bnot [System.IO.FileAttributes]::ReadOnly)
        }
    }
    $text = "# Standard hosts file`r`n127.0.0.1 localhost`r`n::1 localhost`r`n"
    Write-Utf8File -Path $Path -Text $text
}

function Get-SystemSecurityState {
    $uac = Get-UacState
    $defender = Get-DefenderStatus
    $update = Get-UpdateState
    $smart = Get-SmartScreenState
    $bcd = Get-BcdState
    $vbs = Get-VbsState
    $hosts = Get-HostsReport
    $telemetry = ConvertTo-NullableInt (Get-RegValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection" -Name "AllowTelemetry")
    $policy = ConvertTo-NullableInt (Get-RegValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender" -Name "DisableAntiSpyware")
    return @{
        Schema                       = 2
        Timestamp                    = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
        EnableLUA                    = $uac.EnableLUA
        ConsentPromptBehaviorAdmin   = $uac.Consent
        PromptOnSecureDesktop        = $uac.Secure
        WinDefendStatus              = [string]$defender.Service
        WinDefendStartType           = [string]$defender.StartType
        DefenderRealtime             = $defender.Realtime
        TamperProtection             = $defender.Tamper
        DisableAntiSpyware           = $(if ($policy -eq 1) { $true } else { $false })
        WuauservStatus               = [string]$update.Status
        WuauservStartType            = [string]$update.StartType
        NoAutoUpdate                 = $update.NoAutoUpdate
        SmartScreenPolicy            = $smart.Policy
        SmartScreenExplorer          = $smart.Explorer
        AllowTelemetry               = $telemetry
        VbsStatus                    = $vbs.VbsStatus
        HvciRunning                  = $vbs.HvciRunning
        VbsRegistry                  = $vbs.VbsRegistry
        HvciRegistry                 = $vbs.HvciRegistry
        BcdReadable                  = [bool]$bcd.Readable
        BcdTestSigning               = $bcd.TestSigning
        BcdNoIntegrity               = $bcd.NoIntegrity
        HostsMissing                 = [bool]$hosts.Missing
        HostsUnreadable              = [bool]$hosts.Unreadable
        HostsSha256                  = $hosts.Hash
        HostsBase64                  = $hosts.Base64
    }
}

function Write-SnapshotFiles {
    param($State)
    if (-not (Test-Path -LiteralPath $script:SnapshotDir)) {
        New-Item -ItemType Directory -Path $script:SnapshotDir -Force | Out-Null
    }
    try {
        $acl = New-Object System.Security.AccessControl.DirectorySecurity
        $acl.SetAccessRuleProtection($true, $false)
        $inherit = [System.Security.AccessControl.InheritanceFlags]"ContainerInherit,ObjectInherit"
        $none = [System.Security.AccessControl.PropagationFlags]::None
        $allow = [System.Security.AccessControl.AccessControlType]::Allow
        $rights = [System.Security.AccessControl.FileSystemRights]::FullControl
        foreach ($sidText in @('S-1-5-18','S-1-5-32-544')) {
            $sid = New-Object System.Security.Principal.SecurityIdentifier $sidText
            $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($sid, $rights, $inherit, $none, $allow)
            $acl.AddAccessRule($rule)
        }
        Set-Acl -LiteralPath $script:SnapshotDir -AclObject $acl
    } catch {
        Write-Host ("     [!] Не удалось сузить права каталога снимка: {0}" -f $_.Exception.Message) -ForegroundColor Yellow
    }
    $json = $State | ConvertTo-Json -Depth 6
    Write-Utf8File -Path $script:SnapshotFile -Text $json
    $hash = (Get-FileHash -LiteralPath $script:SnapshotFile -Algorithm SHA256).Hash
    Write-Utf8File -Path $script:SnapshotHashFile -Text $hash
    return $hash
}

function Read-SnapshotState {
    if (-not (Test-Path -LiteralPath $script:SnapshotFile) -or -not (Test-Path -LiteralPath $script:SnapshotHashFile)) {
        return $null
    }
    $saved = ([System.IO.File]::ReadAllText($script:SnapshotHashFile)).Trim()
    $actual = (Get-FileHash -LiteralPath $script:SnapshotFile -Algorithm SHA256).Hash
    if ($saved -ne $actual) { throw "SHA-256 файла снимка не совпал. Это ловит случайную порчу, но не защищает от подмены тем, у кого есть права администратора: он может переписать оба файла." }
    $raw = [System.IO.File]::ReadAllText($script:SnapshotFile)
    $state = $raw | ConvertFrom-Json
    if ([int]$state.Schema -ne 2) { throw "Снимок другой версии. Снимите новый эталон S0." }
    return $state
}

function Test-DriftEqual {
    param($Left, $Right)
    $leftNull = ($null -eq $Left)
    $rightNull = ($null -eq $Right)
    if ($leftNull -and $rightNull) { return $true }
    if ($leftNull -or $rightNull) { return $false }
    if ($Left -is [bool] -or $Right -is [bool]) {
        if (($Left -is [bool]) -and ($Right -is [bool])) { return ($Left -eq $Right) }
        return $false
    }
    return ([string]$Left -eq [string]$Right)
}

function Format-DriftValue {
    param($Value)
    if ($null -eq $Value) { return "не задано" }
    if ($Value -is [bool]) { if ($Value) { return "true" } else { return "false" } }
    return [string]$Value
}

function Write-Banner {
    Clear-Host
    Write-Host ""
    Write-Host "    ███████╗███████╗ ██████╗██╗   ██╗██████╗ ██╗████████╗" -ForegroundColor DarkCyan
    Write-Host "    ██╔════╝██╔════╝██╔════╝██║   ██║██╔══██╗██║╚══██╔══╝" -ForegroundColor DarkCyan
    Write-Host "    ███████╗█████╗  ██║     ██║   ██║██████╔╝██║   ██║   " -ForegroundColor Cyan
    Write-Host "    ╚════██║██╔══╝  ██║     ██║   ██║██╔══██╗██║   ██║   " -ForegroundColor Cyan
    Write-Host "    ███████║███████╗╚██████╗╚██████╔╝██║  ██║██║   ██║   " -ForegroundColor DarkCyan
    Write-Host "    ╚══════╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═╝╚═╝   ╚═╝   " -ForegroundColor DarkCyan
    Write-Host "    =====================================================" -ForegroundColor DarkGray
    Write-Host "     S E C U R I T Y   A N A L Y Z E R   v 3 . 4         " -ForegroundColor Yellow
    Write-Host "    =====================================================" -ForegroundColor DarkGray
    Write-Host ""
}

function Show-MainMenu {
    Write-Banner
    $risk = Get-RiskModel
    $snap = $(if (Test-Path -LiteralPath $script:SnapshotFile) { "Снимок S0 есть" } else { "Снимок S0 не создан" })
    if (-not $risk.Checked) {
        Write-Host "    Индекс риска: НЕ ПРОВЕРЕНО" -ForegroundColor DarkGray
    } elseif ($risk.Partial) {
        $miss = [string]::Join(', ', @($risk.Missing))
        Write-Host ("    Индекс: ЧАСТИЧНО, {0} баллов (потолок проверенных контуров {1}). Не прочитано: {2}." -f $risk.Score, $risk.CheckedMax, $miss) -ForegroundColor Yellow
    } else {
        Write-Host ("    Индекс риска: {0}/100 [{1}]" -f $risk.Score, $risk.Level) -ForegroundColor $risk.Color
    }
    Write-Host "    Контроль дрейфа: $snap" -ForegroundColor DarkGray
    Write-Host "    -----------------------------------------------------" -ForegroundColor DarkGray
    Write-Host "    [1] Экспресс-аудит (по умолчанию без изменений, затем отчёт)" -ForegroundColor Green
    Write-Host "    -----------------------------------------------------" -ForegroundColor DarkGray
    Write-Host "    [2] Базовый аудит        (UAC, Defender, Tamper, Update)" -ForegroundColor White
    Write-Host "    [3] Ядро и реестр        (SmartScreen, VBS/HVCI, BCD)" -ForegroundColor White
    Write-Host "    [4] Файл hosts           (разбор и очистка с проверкой бэкапа)" -ForegroundColor White
    Write-Host "    [5] Контроль дрейфа      (снимок / сравнение / откат)" -ForegroundColor Yellow
    Write-Host "    [6] Проверка файла       (сигнатуры, при наличии ключа — LLM)" -ForegroundColor Magenta
    Write-Host "    [7] Safe-Boost           (старый Temp, DNS, Winsock, питание)" -ForegroundColor Cyan
    Write-Host "    [8] Целостность ОС       (DISM / SFC)" -ForegroundColor Blue
    Write-Host "    -----------------------------------------------------" -ForegroundColor DarkGray
    Write-Host "    [0] HTML-отчёт и выход    [Q] Выход без отчёта" -ForegroundColor White
    Write-Host ""
    Write-Host "    [>] Клавиша: " -NoNewline -ForegroundColor Green
}

function Invoke-BasicSecurityAudit {
    param([switch]$SilentReturn, [switch]$Express)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    if (-not $SilentReturn) { Write-Banner }
    $step = $(if ($Express) { "[1/3] " } else { "" })
    Write-Host (" [+] {0}БАЗОВЫЙ АУДИТ ЗАЩИТНЫХ КОНТУРОВ..." -f $step) -ForegroundColor Magenta
    $section = "basic"
    $script:ModuleHtml[$section] = "<div class='section'><strong>[2. БАЗОВЫЙ АУДИТ БЕЗОПАСНОСТИ]</strong>"

    $uac = Get-UacState
    if ($uac.Disabled) {
        $script:Findings.UAC_Disabled = $true
        Write-Host (" [!] UAC ослаблен (EnableLUA={0}, Consent={1}, SecureDesktop={2})." -f (Format-DriftValue $uac.EnableLUA), (Format-DriftValue $uac.Consent), (Format-DriftValue $uac.Secure)) -ForegroundColor Red
        Add-SectionLog $section "UAC ослаблен: нет EnableLUA=1, либо ConsentPromptBehaviorAdmin=0, либо PromptOnSecureDesktop=0." "danger"
        if (Read-UserYesNo "     > Включить UAC (EnableLUA=1, запрос согласия, безопасный рабочий стол)? (Y/N)" $sw) {
            if (Repair-Uac) {
                $script:Findings.UAC_Disabled = $false
                Write-Host "     [OK] UAC записан и перечитан. Полностью применится после перезагрузки." -ForegroundColor Green
                Add-SectionLog $section "UAC включён и перечитан из реестра. Нужна перезагрузка." "success"
            } else {
                Write-Host "     [!] Запись UAC не подтвердилась." -ForegroundColor Red
                Add-SectionLog $section "Запись UAC не подтвердилась повторным чтением." "danger"
            }
        }
    } else {
        $script:Findings.UAC_Disabled = $false
        Write-Host " [OK] UAC включён, запрос согласия не подавлен." -ForegroundColor Green
        Add-SectionLog $section "UAC включён: EnableLUA=1, согласие администратора и безопасный рабочий стол не отключены." "success"
    }

    $defender = Get-DefenderStatus
    $thirdParty = Test-ThirdPartyAvActive
    $policy = ConvertTo-NullableInt (Get-RegValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender" -Name "DisableAntiSpyware")
    if ($policy -eq 1) {
        $script:Findings.DefenderPolicy_Disabled = $true
        Write-Host " [!] Политика DisableAntiSpyware = 1." -ForegroundColor Red
        Add-SectionLog $section "Найдена политика DisableAntiSpyware = 1." "danger"
        if (Read-UserYesNo "     > Удалить DisableAntiSpyware? (Y/N)" $sw) {
            try {
                if (Remove-RegValueVerified -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender" -Name "DisableAntiSpyware") {
                    $script:Findings.DefenderPolicy_Disabled = $false
                    Write-Host "     [OK] Политика удалена и это подтверждено чтением." -ForegroundColor Green
                    Add-SectionLog $section "DisableAntiSpyware удалён." "success"
                } else {
                    Write-Host "     [!] Политика осталась на месте." -ForegroundColor Red
                    Add-SectionLog $section "DisableAntiSpyware удалить не удалось." "danger"
                }
            } catch {
                Write-Host ("     [!] Политика: {0}" -f $_.Exception.Message) -ForegroundColor Red
                Add-SectionLog $section ("DisableAntiSpyware: {0}" -f $_.Exception.Message) "danger"
            }
        }
    } else {
        $script:Findings.DefenderPolicy_Disabled = $false
        Write-Host " [OK] Политики DisableAntiSpyware нет." -ForegroundColor Green
        Add-SectionLog $section "Политика DisableAntiSpyware не установлена в 1." "success"
    }

    if ($defender.Realtime -eq $true -or $thirdParty) {
        $script:Findings.AV_Disabled = $false
        if ($defender.Realtime -eq $true) {
            Write-Host " [OK] Microsoft Defender: защита в реальном времени включена." -ForegroundColor Green
            Add-SectionLog $section "RealTimeProtectionEnabled = true." "success"
        } else {
            Write-Host " [OK] Активен сторонний антивирус (Security Center). WinDefend не считается единственной защитой." -ForegroundColor Green
            Add-SectionLog $section "Сторонний антивирус сообщает активное состояние в Security Center." "success"
        }
    } elseif ($defender.Realtime -eq $false -or $defender.Service -ne 'Running') {
        $script:Findings.AV_Disabled = $true
        Write-Host " [!] Антивирусная защита не подтверждена (служба или realtime выключены, стороннего AV нет)." -ForegroundColor Red
        Add-SectionLog $section "Defender realtime выключен или служба не запущена, активный сторонний AV не найден." "danger"
        if (Read-UserYesNo "     > Включить службу WinDefend и realtime? (Y/N)" $sw) {
            if (Start-WinDefendVerified) {
                $script:Findings.AV_Disabled = $false
                Write-Host "     [OK] Realtime подтверждён повторным запросом." -ForegroundColor Green
                Add-SectionLog $section "WinDefend запущен, RealTimeProtectionEnabled подтверждён." "success"
            } else {
                Write-Host "     [!] Включение не подтвердилось. Часто мешает Tamper Protection или сторонняя политика." -ForegroundColor Red
                Add-SectionLog $section "Попытка включить Defender не подтвердилась." "danger"
            }
        }
    } else {
        $script:Findings.AV_Disabled = $null
        Write-Host " [!] Служба WinDefend запущена, но realtime прочитать нельзя. Это не считается нормой и в индекс не входит." -ForegroundColor Yellow
        Add-SectionLog $section "Статус realtime не прочитан. Защита не засчитана как включённая." "warning"
    }

    if ($defender.Tamper -eq $true) {
        $script:Findings.Tamper_Disabled = $false
        Write-Host " [OK] Tamper Protection включён (Get-MpComputerStatus)." -ForegroundColor Green
        Add-SectionLog $section "Tamper Protection включён по данным Defender." "success"
    } elseif ($defender.Tamper -eq $false) {
        $script:Findings.Tamper_Disabled = $true
        Write-Host " [!] Tamper Protection выключен. Из скрипта его надёжно не включить." -ForegroundColor Yellow
        Add-SectionLog $section "Tamper Protection выключен. Включите вручную: Безопасность Windows, защита от вирусов, защита от подделки." "warning"
    } else {
        $script:Findings.Tamper_Disabled = $null
        Write-Host " [!] Состояние Tamper Protection неизвестно. Пустой ключ реестра нормой не считается." -ForegroundColor Yellow
        Add-SectionLog $section "Tamper Protection не прочитан. Ключ реестра Features\TamperProtection не используется: его отсутствие не значит, что защита включена." "warning"
    }

    $update = Get-UpdateState
    if ($update.Disabled) {
        $script:Findings.Update_Disabled = $true
        Write-Host (" [!] Windows Update недоступен (запуск: {0}, NoAutoUpdate: {1})." -f $update.StartType, (Format-DriftValue $update.NoAutoUpdate)) -ForegroundColor Red
        Add-SectionLog $section "Служба wuauserv отключена или отсутствует, либо NoAutoUpdate = 1." "danger"
        if (Read-UserYesNo "     > Вернуть службе ручной запуск и снять NoAutoUpdate? (Y/N)" $sw) {
            if (Repair-WindowsUpdate) {
                $script:Findings.Update_Disabled = $false
                Write-Host "     [OK] Ограничение обновлений снято и перечитано. Automatic не понижался." -ForegroundColor Green
                Add-SectionLog $section "wuauserv больше не Disabled, NoAutoUpdate не равен 1." "success"
            } else {
                Write-Host "     [!] Восстановление Windows Update не подтвердилось." -ForegroundColor Red
                Add-SectionLog $section "Восстановление Windows Update не подтвердилось." "danger"
            }
        }
    } else {
        $script:Findings.Update_Disabled = $false
        Write-Host (" [OK] Windows Update не заблокирован (запуск: {0})." -f $update.StartType) -ForegroundColor Green
        Add-SectionLog $section "Служба wuauserv не Disabled и политика NoAutoUpdate не равна 1. Manual для этой службы является штатным." "success"
    }

    $sw.Stop()
    $elapsed = [Math]::Round($sw.Elapsed.TotalSeconds, 3)
    $script:BenchmarkLog["Базовый аудит"] = ("{0} с" -f $elapsed)
    $script:ModuleHtml[$section] += "</div>"
    $script:AnyCheckDone = $true
    if (-not $SilentReturn) {
        Write-Host ("`n Время проверки: {0} с | Нажмите любую клавишу..." -f $elapsed) -ForegroundColor Cyan
        Read-MenuKey | Out-Null
    }
}

function Invoke-RegistryKernelAudit {
    param([switch]$SilentReturn, [switch]$Express)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    if (-not $SilentReturn) { Write-Banner }
    $step = $(if ($Express) { "[2/3] " } else { "" })
    Write-Host ("`n [+] {0}АУДИТ SMARTSCREEN, BCD И VBS/HVCI..." -f $step) -ForegroundColor Magenta
    $section = "registry"
    $script:ModuleHtml[$section] = "<div class='section'><strong>[3. SMARTSCREEN, BCD, VBS/HVCI]</strong>"

    $smart = Get-SmartScreenState
    if ($smart.Disabled) {
        $script:Findings.SmartScreen_Disabled = $true
        Write-Host " [!] SmartScreen выключен политикой или значением Explorer\SmartScreenEnabled." -ForegroundColor Red
        Add-SectionLog $section "SmartScreen выключен (политика 0 или Explorer = Off)." "warning"
        if (Read-UserYesNo "     > Включить SmartScreen, не понижая Block или RequireAdmin до Warn? (Y/N)" $sw) {
            if (Repair-SmartScreen) {
                $script:Findings.SmartScreen_Disabled = $false
                Write-Host "     [OK] SmartScreen перечитан как включённый." -ForegroundColor Green
                Add-SectionLog $section "SmartScreen записан и перечитан." "success"
            } else {
                Write-Host "     [!] Запись SmartScreen не подтвердилась." -ForegroundColor Red
                Add-SectionLog $section "Запись SmartScreen не подтвердилась." "danger"
            }
        }
    } elseif (-not $smart.Known) {
        $script:Findings.SmartScreen_Disabled = $null
        Write-Host " [!] Явного выключения SmartScreen нет, но и подтверждения включения нет. В индекс это не входит." -ForegroundColor Yellow
        Add-SectionLog $section "Политика EnableSmartScreen и Explorer\SmartScreenEnabled не заданы. Это не доказательство, что фильтр включён." "warning"
    } else {
        $script:Findings.SmartScreen_Disabled = $false
        Write-Host " [OK] Явного выключения SmartScreen нет." -ForegroundColor Green
        Add-SectionLog $section "SmartScreen не найден в состоянии Off." "success"
    }

    $bcd = Get-BcdState
    if (-not $bcd.Readable) {
        $script:Findings.BCD_Unsafe = $null
        Write-Host " [!] BCD не прочитан. Подписи драйверов не считаются проверенными." -ForegroundColor Yellow
        Add-SectionLog $section "bcdedit не вернул загрузочную запись. Состояние testsigning неизвестно." "warning"
    } elseif ($bcd.TestSigning -or $bcd.NoIntegrity) {
        $script:Findings.BCD_Unsafe = $true
        Write-Host " [!] В BCD включён testsigning и/или nointegritychecks." -ForegroundColor Red
        Add-SectionLog $section "BCD разрешает неподписанные драйверы (testsigning/nointegritychecks)." "danger"
        if (Read-UserYesNo "     > Выключить небезопасные флаги BCD? Загрузка своих тестовых драйверов после этого сломается. (Y/N)" $sw -AlwaysAsk) {
            $ok = $true
            if ($bcd.TestSigning -and -not (Set-BcdFlagVerified -Name "testsigning" -Enable $false)) { $ok = $false }
            if ($bcd.NoIntegrity -and -not (Set-BcdFlagVerified -Name "nointegritychecks" -Enable $false)) { $ok = $false }
            if ($ok) {
                $script:Findings.BCD_Unsafe = $false
                Write-Host "     [OK] Флаги BCD перечитаны как выключенные. Нужна перезагрузка." -ForegroundColor Green
                Add-SectionLog $section "testsigning/nointegritychecks выключены и перечитаны." "success"
            } else {
                Write-Host "     [!] bcdedit не подтвердил изменение." -ForegroundColor Red
                Add-SectionLog $section "Изменение BCD не подтвердилось." "danger"
            }
        }
    } else {
        $script:Findings.BCD_Unsafe = $false
        Write-Host " [OK] BCD: testsigning и nointegritychecks не включены (учтены Yes и Да)." -ForegroundColor Green
        Add-SectionLog $section "BCD не содержит testsigning/nointegritychecks = Yes/Да." "success"
    }

    $vbs = Get-VbsState
    if (-not $vbs.Readable) {
        $script:Findings.VBS_HVCI_Disabled = $null
        Write-Host " [!] Состояние VBS прочитать нельзя. Изоляция ядра не засчитана." -ForegroundColor Yellow
        Add-SectionLog $section "Win32_DeviceGuard недоступен. VBS не засчитан как включённый." "warning"
    } elseif ($vbs.Active) {
        $script:Findings.VBS_HVCI_Disabled = $false
        Write-Host " [OK] VBS запущен и HVCI работает." -ForegroundColor Green
        Add-SectionLog $section "VirtualizationBasedSecurityStatus = 2 и HVCI в SecurityServicesRunning." "success"
    } else {
        $script:Findings.VBS_HVCI_Disabled = $true
        Write-Host (" [!] Изоляция ядра не активна (VBS={0}, HVCI running={1}, реестр HVCI={2})." -f (Format-DriftValue $vbs.VbsStatus), (Format-DriftValue $vbs.HvciRunning), (Format-DriftValue $vbs.HvciRegistry)) -ForegroundColor Yellow
        Add-SectionLog $section "VBS/HVCI не в рабочем состоянии. Запись в реестр сама по себе защитой не считается." "warning"
        $ready = Test-VbsHardwareReady
        if (-not $ready.Ready) {
            Write-Host ("     [!] Автозапись отменена: Secure Boot={0}, виртуализация CPU={1}. Иначе возможен сбой загрузки." -f $ready.SecureBoot, $ready.Virtualization) -ForegroundColor Yellow
            Add-SectionLog $section "VBS/HVCI не записывались: нет Secure Boot или аппаратной виртуализации." "warning"
        } elseif (Read-UserYesNo "     > Записать VBS/HVCI в реестр? Это не включит их до перезагрузки и может быть несовместимо с драйверами. (Y/N)" $sw -AlwaysAsk) {
            try {
                $dg = "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard"
                $hvciPath = Join-Path $dg "Scenarios\HypervisorEnforcedCodeIntegrity"
                $w1 = Set-RegDwordVerified -Path $dg -Name "EnableVirtualizationBasedSecurity" -Value 1
                $w2 = Set-RegDwordVerified -Path $dg -Name "RequirePlatformSecurityFeatures" -Value 1
                $w3 = Set-RegDwordVerified -Path $hvciPath -Name "Enabled" -Value 1
                if ($w1 -and $w2 -and $w3) {
                    Write-Host "     [OK] Реестр записан. Риск НЕ снят: VBS ещё не запущен. Нужна перезагрузка." -ForegroundColor Green
                    Add-SectionLog $section "Параметры VBS/HVCI записаны. Индекс не снижен, пока WMI не покажет рабочее состояние." "info"
                } else {
                    Write-Host "     [!] Часть значений VBS/HVCI не перечиталась." -ForegroundColor Red
                    Add-SectionLog $section "Запись VBS/HVCI подтвердилась не полностью." "danger"
                }
            } catch {
                Write-Host ("     [!] VBS/HVCI: {0}" -f $_.Exception.Message) -ForegroundColor Red
                Add-SectionLog $section ("VBS/HVCI: {0}" -f $_.Exception.Message) "danger"
            }
        }
    }

    $telemetry = ConvertTo-NullableInt (Get-RegValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection" -Name "AllowTelemetry")
    if ($telemetry -eq 0) {
        $script:Findings.Telemetry_Zero = $true
        Write-Host " [i] AllowTelemetry = 0. На индекс риска это не влияет." -ForegroundColor Yellow
        Add-SectionLog $section "AllowTelemetry = 0. Это ограничение телеметрии, не отдельная уязвимость, в индекс не входит." "info"
        if (Read-UserYesNo "     > Вернуть AllowTelemetry = 1? (Y/N)" $sw -AlwaysAsk) {
            try {
                if (Set-RegDwordVerified -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection" -Name "AllowTelemetry" -Value 1) {
                    $script:Findings.Telemetry_Zero = $false
                    Write-Host "     [OK] AllowTelemetry перечитан как 1." -ForegroundColor Green
                    Add-SectionLog $section "AllowTelemetry установлен в 1 и перечитан." "success"
                } else {
                    Write-Host "     [!] Значение телеметрии не подтвердилось." -ForegroundColor Red
                    Add-SectionLog $section "AllowTelemetry записать не удалось." "danger"
                }
            } catch {
                Write-Host ("     [!] Телеметрия: {0}" -f $_.Exception.Message) -ForegroundColor Red
            }
        }
    } else {
        $script:Findings.Telemetry_Zero = $false
        Write-Host " [OK] AllowTelemetry не заблокирован политикой 0." -ForegroundColor Green
        Add-SectionLog $section "AllowTelemetry отсутствует или не равен 0. В индекс риска телеметрия не входит." "info"
    }

    $sw.Stop()
    $elapsed = [Math]::Round($sw.Elapsed.TotalSeconds, 3)
    $script:BenchmarkLog["Аудит ядра и реестра"] = ("{0} с" -f $elapsed)
    $script:ModuleHtml[$section] += "</div>"
    $script:AnyCheckDone = $true
    if (-not $SilentReturn) {
        Write-Host ("`n Время проверки: {0} с | Нажмите любую клавишу..." -f $elapsed) -ForegroundColor Cyan
        Read-MenuKey | Out-Null
    }
}

function Invoke-HostsAudit {
    param([switch]$SilentReturn, [switch]$Express)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    if (-not $SilentReturn) { Write-Banner }
    $step = $(if ($Express) { "[3/3] " } else { "" })
    Write-Host ("`n [+] {0}АУДИТ ФАЙЛА HOSTS..." -f $step) -ForegroundColor Magenta
    $section = "network"
    $script:ModuleHtml[$section] = "<div class='section'><strong>[4. ФАЙЛ HOSTS]</strong>"
    $hosts = Get-HostsReport

    if ($hosts.Missing -or $hosts.Unreadable -or $hosts.Rules.Count -gt 0) {
        $script:Findings.Hosts_Modified = $true
        if ($hosts.Missing) {
            Write-Host " [!] Файл hosts отсутствует." -ForegroundColor Red
            Add-SectionLog $section "Файл hosts отсутствует." "danger"
            if (Read-UserYesNo "     > Создать эталонный hosts (localhost и ::1)? (Y/N)" $sw -AlwaysAsk) {
                try {
                    Set-StandardHostsFile -Path $hosts.Path
                    $after = Get-HostsReport
                    if (-not $after.Missing -and -not $after.Unreadable -and $after.Rules.Count -eq 0) {
                        $script:Findings.Hosts_Modified = $false
                        Write-Host "     [OK] Файл hosts создан и перечитан." -ForegroundColor Green
                        Add-SectionLog $section "Отсутствовавший hosts создан заново и перечитан." "success"
                    } else {
                        Write-Host "     [!] Файл hosts после создания не подтвердился." -ForegroundColor Red
                        Add-SectionLog $section "Создание hosts не подтвердилось повторным чтением." "danger"
                    }
                } catch {
                    Write-Host ("     [!] hosts не создан: {0}" -f $_.Exception.Message) -ForegroundColor Red
                    Add-SectionLog $section ("hosts не создан: {0}" -f $_.Exception.Message) "danger"
                }
            }
        } elseif ($hosts.Unreadable) {
            Write-Host " [!] Файл hosts не прочитан." -ForegroundColor Red
            Add-SectionLog $section "Файл hosts существует, но не прочитан." "danger"
        } else {
            Write-Host (" [!] Сторонние строки hosts: {0}." -f $hosts.Rules.Count) -ForegroundColor Red
            foreach ($rule in $hosts.Rules) { Write-Host ("     -> {0}" -f $rule) -ForegroundColor DarkYellow }
            Add-SectionLog $section ("Сторонние строки hosts: {0}. localhost и ip6-localhost/ip6-loopback не считаются." -f $hosts.Rules.Count) "danger"
            if (Read-UserYesNo "     > Сделать новый бэкап и вернуть эталонный hosts? (Y/N)" $sw -AlwaysAsk) {
                try {
                    $backup = Backup-FileVerified -Source $hosts.Path
                    Set-StandardHostsFile -Path $hosts.Path
                    $after = Get-HostsReport
                    if (-not $after.Unreadable -and $after.Rules.Count -eq 0) {
                        $script:Findings.Hosts_Modified = $false
                        Write-Host ("     [OK] Бэкап {0}. Файл перечитан, лишних строк нет." -f $backup) -ForegroundColor Green
                        Add-SectionLog $section ("hosts очищен после проверенного бэкапа {0}." -f $backup) "success"
                    } else {
                        Write-Host "     [!] После записи лишние строки остались или файл не перечитался. Старый hosts.bak не использовался как доказательство копии." -ForegroundColor Red
                        Add-SectionLog $section "Очистка hosts не подтвердилась повторным чтением." "danger"
                    }
                } catch {
                    Write-Host ("     [!] hosts не изменён: {0}" -f $_.Exception.Message) -ForegroundColor Red
                    Add-SectionLog $section ("hosts не изменён: {0}" -f $_.Exception.Message) "danger"
                }
            }
        }
    } else {
        $script:Findings.Hosts_Modified = $false
        Write-Host " [OK] В hosts только localhost / ip6-localhost / ip6-loopback." -ForegroundColor Green
        Add-SectionLog $section "hosts не содержит посторонних перенаправлений." "success"
    }

    $sw.Stop()
    $elapsed = [Math]::Round($sw.Elapsed.TotalSeconds, 3)
    $script:BenchmarkLog["Сетевой аудит (hosts)"] = ("{0} с" -f $elapsed)
    $script:ModuleHtml[$section] += "</div>"
    $script:AnyCheckDone = $true
    if (-not $SilentReturn) {
        Write-Host ("`n Время проверки: {0} с | Нажмите любую клавишу..." -f $elapsed) -ForegroundColor Cyan
        Read-MenuKey | Out-Null
    }
}

function Invoke-DriftControl {
    Write-Banner
    Write-Host " [+] КОНТРОЛЬ ДРЕЙФА (СНИМОК S0)" -ForegroundColor Magenta
    Write-Host "     SHA-256 рядом с JSON ловит случайную порчу файла, не злого администратора." -ForegroundColor DarkGray
    Write-Host "    [1] Снять снимок    [2] Сравнить и откатить    [0] Назад" -ForegroundColor White
    Write-Host "    [>] Клавиша: " -NoNewline -ForegroundColor Green
    $choice = Read-MenuKey
    Write-Host ""
    if ($choice -ne '1' -and $choice -ne '2') { return }
    $section = "drift"
    $script:ModuleHtml[$section] = "<div class='section'><strong>[5. КОНТРОЛЬ ДРЕЙФА]</strong>"
    if ($choice -eq '1') {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $state = Get-SystemSecurityState
        $hash = Write-SnapshotFiles -State $state
        $sw.Stop()
        $elapsed = [Math]::Round($sw.Elapsed.TotalSeconds, 3)
        Write-Host " [OK] Снимок S0 записан." -ForegroundColor Green
        Write-Host (" [i] SHA-256: {0}" -f $hash) -ForegroundColor Cyan
        Add-SectionLog $section ("Снимок S0 сохранён. SHA-256: {0}. Это контроль целостности файла, не подпись." -f $hash) "success"
        $script:BenchmarkLog["Снимок конфигурации S0"] = ("{0} с" -f $elapsed)
        $script:AnyCheckDone = $true
    } elseif ($choice -eq '2') {
        try {
            $saved = Read-SnapshotState
        } catch {
            Write-Host (" [!] {0}" -f $_.Exception.Message) -ForegroundColor Red
            Add-SectionLog $section $_.Exception.Message "danger"
            $script:ModuleHtml[$section] += "</div>"
            $script:AnyCheckDone = $true
            Write-Host "`n Нажмите любую клавишу..." -ForegroundColor DarkGray
            Read-MenuKey | Out-Null
            return
        }
        if ($null -eq $saved) {
            Write-Host " [!] Снимка S0 нет. Сначала пункт 1." -ForegroundColor Red
            Add-SectionLog $section "Снимок S0 отсутствует." "warning"
            $script:ModuleHtml[$section] += "</div>"
            Write-Host "`n Нажмите любую клавишу..." -ForegroundColor DarkGray
            Read-MenuKey | Out-Null
            return
        }
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $now = Get-SystemSecurityState
        $fields = @(
            'EnableLUA','ConsentPromptBehaviorAdmin','PromptOnSecureDesktop',
            'WinDefendStatus','WinDefendStartType','DefenderRealtime','TamperProtection','DisableAntiSpyware',
            'WuauservStatus','WuauservStartType','NoAutoUpdate',
            'SmartScreenPolicy','SmartScreenExplorer','AllowTelemetry',
            'VbsStatus','HvciRunning','VbsRegistry','HvciRegistry',
            'BcdReadable','BcdTestSigning','BcdNoIntegrity',
            'HostsMissing','HostsUnreadable','HostsSha256'
        )
        $drifts = New-Object System.Collections.Generic.List[string]
        $changed = @{}
        $diagnostic = @('DefenderRealtime','TamperProtection','WuauservStatus','VbsStatus','HvciRunning','BcdReadable','HostsMissing','HostsUnreadable')
        foreach ($field in $fields) {
            if (-not (Test-DriftEqual $saved.$field $now[$field])) {
                $line = "{0}: {1} -> {2}" -f $field, (Format-DriftValue $saved.$field), (Format-DriftValue $now[$field])
                $drifts.Add($line) | Out-Null
                $changed[$field] = $true
            }
        }
        $sw.Stop()
        $script:BenchmarkLog["Анализ дрейфа S1-S0"] = ("{0} с" -f [Math]::Round($sw.Elapsed.TotalSeconds, 3))
        $script:AnyCheckDone = $true
        if ($drifts.Count -eq 0) {
            Write-Host (" [OK] Дрейфа нет. Эталон от {0}." -f $saved.Timestamp) -ForegroundColor Green
            Add-SectionLog $section "Дрейф по сохранённым полям не найден." "success"
        } else {
            Write-Host (" [!] Отклонений: {0}" -f $drifts.Count) -ForegroundColor Red
            foreach ($line in $drifts) {
                Write-Host ("     -> {0}" -f $line) -ForegroundColor Yellow
                Add-SectionLog $section $line "danger"
            }
            $targets = @($changed.Keys | Where-Object { $_ -notin $diagnostic })
            if ($targets.Count -eq 0) {
                $msg = "Изменились только диагностические поля; откат не применяется."
                Write-Host "     [i] $msg" -ForegroundColor Yellow
                Add-SectionLog $section $msg "warning"
            } elseif (Read-UserYesNo "`n     > Откатить поддерживаемые настройки к S0? Слабые значения из снимка тоже могут вернуться. (Y/N)" $null -AlwaysAsk) {
                $failures = @(Invoke-SnapshotRollback -Saved $saved)
                foreach ($failure in $failures) {
                    Write-Host ("     [!] {0}" -f $failure) -ForegroundColor Red
                    Add-SectionLog $section $failure "danger"
                }

                try {
                    $after = Get-SystemSecurityState
                    $remaining = 0
                    foreach ($field in $fields) {
                        $same = Test-DriftEqual $saved.$field $after[$field]
                        if ($same -and -not $changed.ContainsKey($field)) { continue }
                        if ($same) {
                            $label = "Совпадает с S0 после отката"; $color = "Green"; $css = "success"
                        } elseif ($field -in $diagnostic) {
                            $label = "Осталось отличие (только диагностика)"; $color = "Yellow"; $css = "warning"
                        } else {
                            $label = "Осталось отличие"; $color = "Red"; $css = "danger"
                        }
                        if (-not $same) { $remaining++ }
                        $line = "{0}: {1} (S0: {2}; сейчас: {3})" -f $label, $field, (Format-DriftValue $saved.$field), (Format-DriftValue $after[$field])
                        Write-Host "     $line" -ForegroundColor $color
                        Add-SectionLog $section $line $css
                    }
                    if ($remaining -eq 0 -and $failures.Count -eq 0) {
                        $msg = "Повторная проверка: все сравниваемые поля совпадают с S0."
                        Write-Host "     [OK] $msg" -ForegroundColor Green
                        Add-SectionLog $section $msg "success"
                    } else {
                        $msg = "Полное совпадение с S0 не подтверждено: отличий $remaining, ошибок при откате $($failures.Count)."
                        Write-Host "     [!] $msg" -ForegroundColor Yellow
                        Add-SectionLog $section $msg "warning"
                    }
                } catch {
                    $msg = "Результат отката не подтверждён: повторное чтение не выполнено ($($_.Exception.Message))."
                    Write-Host "     [!] $msg" -ForegroundColor Red
                    Add-SectionLog $section $msg "danger"
                }
            }
        }
    }
    $script:ModuleHtml[$section] += "</div>"
    Write-Host "`n Нажмите любую клавишу для возврата в меню..." -ForegroundColor DarkGray
    Read-MenuKey | Out-Null
}

function Invoke-SnapshotRollback {
    param($Saved)
    $failures = New-Object System.Collections.Generic.List[string]
    $uacPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
    foreach ($pair in @(
        @{ Name = "EnableLUA"; Value = $Saved.EnableLUA },
        @{ Name = "ConsentPromptBehaviorAdmin"; Value = $Saved.ConsentPromptBehaviorAdmin },
        @{ Name = "PromptOnSecureDesktop"; Value = $Saved.PromptOnSecureDesktop }
    )) {
        try {
            $done = $false
            if ($null -eq $pair.Value) { $done = Remove-RegValueVerified -Path $uacPath -Name $pair.Name }
            else { $done = Set-RegDwordVerified -Path $uacPath -Name $pair.Name -Value ([int]$pair.Value) }
            if (-not $done) { $failures.Add("UAC $($pair.Name) не совпал после записи") | Out-Null }
        } catch { $failures.Add("UAC $($pair.Name): $($_.Exception.Message)") | Out-Null }
    }

    try {
        if ($Saved.DisableAntiSpyware -eq $true) {
            if (-not (Set-RegDwordVerified -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender" -Name "DisableAntiSpyware" -Value 1)) {
                $failures.Add("DisableAntiSpyware не записался") | Out-Null
            }
        } else {
            if (-not (Remove-RegValueVerified -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender" -Name "DisableAntiSpyware")) {
                $failures.Add("DisableAntiSpyware не удалился") | Out-Null
            }
        }
    } catch { $failures.Add("DisableAntiSpyware: $($_.Exception.Message)") | Out-Null }

    $startType = [string]$Saved.WinDefendStartType
    if ($startType -in @('Automatic','Manual','Disabled')) {
        try {
            Set-Service -Name "WinDefend" -StartupType $startType -ErrorAction Stop
            if ([string]$Saved.WinDefendStatus -eq 'Running') {
                Start-Service -Name "WinDefend" -ErrorAction Stop
                (Get-Service -Name "WinDefend").WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, [TimeSpan]::FromSeconds(15))
            } elseif ([string]$Saved.WinDefendStatus -eq 'Stopped') {
                Stop-Service -Name "WinDefend" -Force -ErrorAction Stop
            }
            $nowType = Get-ServiceStartTypeSafe -Name "WinDefend"
            $nowStatus = Get-ServiceStatusSafe -Name "WinDefend"
            if ($nowType -ne $startType) { $failures.Add("Тип запуска WinDefend не совпал с S0") | Out-Null }
            if ([string]$Saved.WinDefendStatus -in @('Running','Stopped') -and $nowStatus -ne [string]$Saved.WinDefendStatus) {
                $failures.Add("Статус WinDefend не совпал с S0") | Out-Null
            }
        } catch { $failures.Add("WinDefend: $($_.Exception.Message)") | Out-Null }
    }

    $wuType = [string]$Saved.WuauservStartType
    if ($wuType -in @('Automatic','Manual','Disabled')) {
        try {
            Set-Service -Name "wuauserv" -StartupType $wuType -ErrorAction Stop
            if ((Get-ServiceStartTypeSafe -Name "wuauserv") -ne $wuType) { $failures.Add("Тип запуска wuauserv не совпал с S0") | Out-Null }
        } catch { $failures.Add("wuauserv: $($_.Exception.Message)") | Out-Null }
    }
    try {
        $au = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU"
        $done = $false
        if ($null -eq $Saved.NoAutoUpdate) { $done = Remove-RegValueVerified -Path $au -Name "NoAutoUpdate" }
        else { $done = Set-RegDwordVerified -Path $au -Name "NoAutoUpdate" -Value ([int]$Saved.NoAutoUpdate) }
        if (-not $done) { $failures.Add("NoAutoUpdate не совпал после отката") | Out-Null }
    } catch { $failures.Add("NoAutoUpdate: $($_.Exception.Message)") | Out-Null }

    try {
        $policyPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System"
        $explorerPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer"
        $okPolicy = $true
        if ($null -eq $Saved.SmartScreenPolicy) { $okPolicy = Remove-RegValueVerified -Path $policyPath -Name "EnableSmartScreen" }
        else { $okPolicy = Set-RegDwordVerified -Path $policyPath -Name "EnableSmartScreen" -Value ([int]$Saved.SmartScreenPolicy) }
        $okExplorer = $true
        if ([string]::IsNullOrWhiteSpace([string]$Saved.SmartScreenExplorer)) { $okExplorer = Remove-RegValueVerified -Path $explorerPath -Name "SmartScreenEnabled" }
        else { $okExplorer = Set-RegStringVerified -Path $explorerPath -Name "SmartScreenEnabled" -Value ([string]$Saved.SmartScreenExplorer) }
        if (-not $okPolicy -or -not $okExplorer) { $failures.Add("SmartScreen не совпал после отката") | Out-Null }
    } catch { $failures.Add("SmartScreen: $($_.Exception.Message)") | Out-Null }

    try {
        $dataPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection"
        $done = $false
        if ($null -eq $Saved.AllowTelemetry) { $done = Remove-RegValueVerified -Path $dataPath -Name "AllowTelemetry" }
        else { $done = Set-RegDwordVerified -Path $dataPath -Name "AllowTelemetry" -Value ([int]$Saved.AllowTelemetry) }
        if (-not $done) { $failures.Add("AllowTelemetry не совпал после отката") | Out-Null }
    } catch { $failures.Add("AllowTelemetry: $($_.Exception.Message)") | Out-Null }

    if ($Saved.BcdReadable -eq $true) {
        if ($Saved.BcdTestSigning -eq $true -or $Saved.BcdTestSigning -eq $false) {
            if (-not (Set-BcdFlagVerified -Name "testsigning" -Enable ([bool]$Saved.BcdTestSigning))) {
                $failures.Add("BCD testsigning не подтверждён после отката") | Out-Null
            }
        }
        if ($Saved.BcdNoIntegrity -eq $true -or $Saved.BcdNoIntegrity -eq $false) {
            if (-not (Set-BcdFlagVerified -Name "nointegritychecks" -Enable ([bool]$Saved.BcdNoIntegrity))) {
                $failures.Add("BCD nointegritychecks не подтверждён после отката") | Out-Null
            }
        }
    }

    try {
        $dg = "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard"
        $hvciPath = Join-Path $dg "Scenarios\HypervisorEnforcedCodeIntegrity"
        $okV = $true
        $okH = $true
        if ($null -eq $Saved.VbsRegistry) { $okV = Remove-RegValueVerified -Path $dg -Name "EnableVirtualizationBasedSecurity" }
        else { $okV = Set-RegDwordVerified -Path $dg -Name "EnableVirtualizationBasedSecurity" -Value ([int]$Saved.VbsRegistry) }
        if ($null -eq $Saved.HvciRegistry) { $okH = Remove-RegValueVerified -Path $hvciPath -Name "Enabled" }
        else { $okH = Set-RegDwordVerified -Path $hvciPath -Name "Enabled" -Value ([int]$Saved.HvciRegistry) }
        if (-not $okV -or -not $okH) { $failures.Add("Реестр VBS/HVCI не совпал после отката") | Out-Null }
    } catch { $failures.Add("VBS/HVCI: $($_.Exception.Message)") | Out-Null }

    if (-not [string]::IsNullOrWhiteSpace([string]$Saved.HostsBase64)) {
        try {
            $hostsPath = Join-Path $env:SystemRoot "System32\drivers\etc\hosts"
            if (Test-Path -LiteralPath $hostsPath) {
                Backup-FileVerified -Source $hostsPath | Out-Null
                $item = Get-Item -LiteralPath $hostsPath -Force
                if ($item.Attributes -band [System.IO.FileAttributes]::ReadOnly) {
                    $item.Attributes = $item.Attributes -band (-bnot [System.IO.FileAttributes]::ReadOnly)
                }
            }
            $bytes = [System.Convert]::FromBase64String([string]$Saved.HostsBase64)
            [System.IO.File]::WriteAllBytes($hostsPath, $bytes)
            $hashNow = (Get-FileHash -LiteralPath $hostsPath -Algorithm SHA256).Hash
            if (-not [string]::IsNullOrWhiteSpace([string]$Saved.HostsSha256) -and $hashNow -ne [string]$Saved.HostsSha256) {
                $failures.Add("Хеш hosts после отката не равен S0") | Out-Null
            }
        } catch { $failures.Add("hosts: $($_.Exception.Message)") | Out-Null }
    } elseif ($Saved.HostsSha256) {
        $failures.Add("Содержимое hosts в снимке отсутствует (файл был слишком большим или не читался), откат hosts пропущен") | Out-Null
    }
    return @($failures)
}

function Read-TextSmart {
    param([Parameter(Mandatory = $true)][string]$Path)
    try {
        $bytes = [System.IO.File]::ReadAllBytes($Path)
    } catch {
        return $null
    }
    $text = $null
    if ($bytes.Length -ge 2 -and $bytes[0] -eq 255 -and $bytes[1] -eq 254) {
        $text = [System.Text.Encoding]::Unicode.GetString($bytes)
    } elseif ($bytes.Length -ge 2 -and $bytes[0] -eq 254 -and $bytes[1] -eq 255) {
        $text = [System.Text.Encoding]::BigEndianUnicode.GetString($bytes)
    } elseif ($bytes.Length -ge 3 -and $bytes[0] -eq 239 -and $bytes[1] -eq 187 -and $bytes[2] -eq 191) {
        $text = [System.Text.Encoding]::UTF8.GetString($bytes, 3, $bytes.Length - 3)
    } else {
        $asUnicode = $false
        $extension = [System.IO.Path]::GetExtension($Path)
        if ($extension -match '^\.reg$' -and $bytes.Length -gt 8) {
            $sample = [Math]::Min(200, $bytes.Length)
            $zeros = 0
            for ($i = 1; $i -lt $sample; $i += 2) { if ($bytes[$i] -eq 0) { $zeros++ } }
            if ($zeros -gt ($sample / 8)) { $asUnicode = $true }
        }
        if ($asUnicode) {
            $text = [System.Text.Encoding]::Unicode.GetString($bytes)
        } else {
            $strict = New-Object System.Text.UTF8Encoding $false, $true
            try { $text = $strict.GetString($bytes) } catch {
                $text = [System.Text.Encoding]::Default.GetString($bytes)
            }
        }
    }
    if ($null -ne $text -and $text.Length -gt 0 -and [int][char]$text[0] -eq 0xFEFF) {
        $text = $text.Substring(1)
    }
    return $text
}

function Invoke-ScriptRiskAudit {
    Write-Banner
    Write-Host " [+] ПРОВЕРКА ЧУЖОГО СКРИПТА ПО СИГНАТУРАМ" -ForegroundColor Magenta
    Write-Host " [~] Откроется проводник. Фраза внутри файла больше не делает его доверенным." -ForegroundColor Cyan
    if ([System.Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
        Write-Host " [!] PowerShell запущен не в STA, диалог файла недоступен." -ForegroundColor Red
        Write-Host "     powershell.exe -NoProfile -STA -ExecutionPolicy Bypass -File `"$PSCommandPath`"" -ForegroundColor Yellow
        Start-Sleep -Seconds 2
        return
    }
    [System.Windows.Forms.Application]::EnableVisualStyles()
    $dialog = New-Object System.Windows.Forms.OpenFileDialog
    $downloads = Join-Path ([Environment]::GetFolderPath("UserProfile")) "Downloads"
    if (Test-Path -LiteralPath $downloads) { $dialog.InitialDirectory = $downloads }
    $dialog.Filter = "Скрипты и реестр (*.ps1;*.bat;*.cmd;*.reg)|*.ps1;*.bat;*.cmd;*.reg|Все файлы (*.*)|*.*"
    $dialog.Title = "Выберите файл для проверки"
    $owner = New-Object System.Windows.Forms.Form
    $owner.TopMost = $true
    $owner.ShowInTaskbar = $false
    $owner.StartPosition = [System.Windows.Forms.FormStartPosition]::Manual
    $owner.Location = New-Object System.Drawing.Point -ArgumentList -32000, -32000
    $owner.Size = New-Object System.Drawing.Size -ArgumentList 1, 1
    $target = $null
    try {
        $owner.Show()
        $dialogResult = $dialog.ShowDialog($owner)
        if ($dialogResult -eq [System.Windows.Forms.DialogResult]::OK) {
            $target = $dialog.FileName
        }
    } finally {
        $owner.Close()
        $owner.Dispose()
        $dialog.Dispose()
    }
    if ([string]::IsNullOrWhiteSpace($target)) {
        Write-Host " [i] Выбор отменён." -ForegroundColor DarkGray
        Start-Sleep -Seconds 1
        return
    }
    $leaf = Split-Path -Leaf $target
    $safeLeaf = [System.Net.WebUtility]::HtmlEncode($leaf)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $section = "fileaudit"
    $script:ModuleHtml[$section] = "<div class='section'><strong>[6. ПРОВЕРКА ФАЙЛА: $safeLeaf]</strong>"
    $script:AnyCheckDone = $true

    if ($PSCommandPath -and ((Resolve-Path -LiteralPath $target).Path -eq (Resolve-Path -LiteralPath $PSCommandPath).Path)) {
        Write-Host " [i] Выбран этот же файл по пути. Автодоверия по тексту внутри больше нет, но самопроверка пропущена: лечащие команды совпали бы с сигнатурами." -ForegroundColor Cyan
        Add-SectionLog $section "Выбран сам SECURIT по полному пути. Совпадение строки внутри другого файла доверием не является." "info"
        $script:ModuleHtml[$section] += "</div>"
        Write-Host "`n Нажмите любую клавишу..." -ForegroundColor Cyan
        Read-MenuKey | Out-Null
        return
    }

    $text = Read-TextSmart -Path $target
    if ($null -eq $text) {
        Write-Host " [!] Файл не прочитан. Это не вердикт «безопасно»." -ForegroundColor Red
        Add-SectionLog $section "Файл не прочитан. Вердикт о безопасности не выносился." "danger"
        $script:ModuleHtml[$section] += "</div>"
        Read-MenuKey | Out-Null
        return
    }
    $truncated = $false
    if ($text.Length -gt 2000000) {
        $text = $text.Substring(0, 2000000)
        $truncated = $true
        Write-Host " [!] Разобраны только первые 2 000 000 символов. Чистый вердикт по такому файлу не ставится." -ForegroundColor Yellow
        Add-SectionLog $section "Файл обрезан. Отсутствие сигнатур в начале не считается безопасностью." "warning"
    }

    $rules = @(
        @{ Regex = 'EnableLUA\s*(?:=|-Value|/d)\s*0\b|EnableLUA.{0,80}(?:-Value|/d|=)\s*0\b|EnableLUA.{0,40}dword:0+\b'; Name = "Отключение UAC"; Mitre = "T1548.002"; Risk = 25; Sev = "danger" },
        @{ Regex = 'DisableAntiSpyware\s*(?:=|-Value|/d)\s*1\b|DisableAntiSpyware.{0,80}(?:-Value|/d|=)\s*1\b|DisableAntiSpyware.{0,40}dword:0*1\b|DisableRealtimeMonitoring\s+\$true|DisableIOAVProtection\s+\$true|DisableBehaviorMonitoring\s+\$true|sc(\.exe)?\s+config\s+WinDefend\b.{0,40}disabled'; Name = "Отключение Защитника"; Mitre = "T1562.001"; Risk = 35; Sev = "danger" },
        @{ Regex = 'EnableSmartScreen\s*(?:=|-Value|/d)\s*0\b|EnableSmartScreen.{0,80}(?:-Value|/d|=)\s*0\b|SmartScreenEnabled.{0,30}Off'; Name = "Отключение SmartScreen"; Mitre = "T1562.001"; Risk = 15; Sev = "warning" },
        @{ Regex = 'Set-Service\s+([''"]?)wuauserv\1.{0,40}-StartupType\s+Disabled|wuauserv.{0,40}start\s*=\s*disabled|NoAutoUpdate.{0,20}dword:0*1\b'; Name = "Блокировка обновлений"; Mitre = "T1562.001"; Risk = 15; Sev = "warning" },
        @{ Regex = 'testsigning\s+on|nointegritychecks\s+on'; Name = "Отключение проверки подписей драйверов"; Mitre = "T1553.006"; Risk = 30; Sev = "danger" },
        @{ Regex = 'EnableVirtualizationBasedSecurity\s*(?:=|-Value|/d)\s*0\b|EnableVirtualizationBasedSecurity.{0,80}(?:-Value|/d|=)\s*0\b|EnableVirtualizationBasedSecurity.{0,40}dword:0+\b|HypervisorEnforcedCodeIntegrity.{0,80}Enabled.{0,40}(?:=|-Value|/d)\s*0\b|HypervisorEnforcedCodeIntegrity.{0,80}Enabled.{0,20}dword:0+\b'; Name = "Отключение VBS/HVCI"; Mitre = "T1562.001"; Risk = 15; Sev = "warning" },
        @{ Regex = 'Invoke-Expression|\biex\b|-EncodedCommand|(?:^|\s)-enc\b|DownloadString|Invoke-WebRequest.{0,80}\|\s*iex'; Name = "Динамический запуск или загрузка кода"; Mitre = "T1059.001"; Risk = 30; Sev = "danger" },
        @{ Regex = 'vssadmin.{0,40}delete\s+shadows|recoveryenabled\s+no|Add-MpPreference.{0,80}-ExclusionPath'; Name = "Стирание восстановления или исключение Defender"; Mitre = "T1490"; Risk = 40; Sev = "danger" }
    )
    $score = 0
    $hits = 0
    foreach ($rule in $rules) {
        if ($text -match $rule.Regex) {
            $score += [int]$rule.Risk
            $hits++
            Write-Host (" [!] {0} [MITRE {1}]" -f $rule.Name, $rule.Mitre) -ForegroundColor Red
            Add-SectionLog $section ("{0} (MITRE {1})" -f $rule.Name, $rule.Mitre) $rule.Sev
        }
    }

    $apiKey = $env:OPENROUTER_API_KEY
    if (-not [string]::IsNullOrWhiteSpace($apiKey) -and
        (Read-UserYesNo "     > Отправить первые 8000 символов выбранного файла в OpenRouter для облачного пояснения? (Y/N)" $sw -AlwaysAsk)) {
        try {
            $sample = $text
            if ($sample.Length -gt 8000) { $sample = $sample.Substring(0, 8000) }
            $headers = @{ Authorization = ("Bearer {0}" -f $apiKey); "Content-Type" = "application/json" }
            $prompt = "Кратко, в трёх строках, оцени безопасность этого Windows-скрипта и закончи вердиктом ЗАПУСКАТЬ или НЕ ЗАПУСКАТЬ. Фрагмент может быть обрезан.`n" + $sample
            $bodyObject = @{
                model = "google/gemini-2.0-flash-001"
                messages = @(@{ role = "user"; content = $prompt })
                temperature = 0.1
            }
            $json = $bodyObject | ConvertTo-Json -Depth 6
            $response = Invoke-RestMethod -Uri "https://openrouter.ai/api/v1/chat/completions" -Method Post -Headers $headers -Body ([System.Text.Encoding]::UTF8.GetBytes($json)) -TimeoutSec 20
            $summary = [string]$response.choices[0].message.content
            Write-Host ("`n [LLM]: {0}" -f $summary) -ForegroundColor Cyan
            Add-SectionLog $section ("LLM (фрагмент до 8000 символов): {0}" -f $summary) "info"
        } catch {
            Write-Host (" [!] Запрос к LLM не выполнен: {0}" -f $_.Exception.Message) -ForegroundColor Yellow
            Add-SectionLog $section ("LLM не ответил: {0}" -f $_.Exception.Message) "warning"
        }
    }

    $score = [int]([Math]::Min(100, $score))
    if ($truncated) {
        Write-Host "`n [ВЕРДИКТ] Файл разобран не целиком. «Безопасно» не ставится." -ForegroundColor Yellow
        Add-SectionLog $section "Вердикт неполный: файл обрезан до разбора." "warning"
    } elseif ($hits -eq 0) {
        Write-Host "`n [ВЕРДИКТ] Грубых сигнатур нет (0/100). Это не доказательство, что файл безопасен." -ForegroundColor Green
        Add-SectionLog $section "Грубых сигнатур нет. Эвристика не доказывает безопасность." "success"
    } else {
        Write-Host ("`n [ВЕРДИКТ] Индекс эвристики {0}/100. Запуск не рекомендуется." -f $score) -ForegroundColor Red
        Add-SectionLog $section ("Индекс эвристики {0}/100. Запуск не рекомендуется." -f $score) "danger"
    }
    $sw.Stop()
    $script:BenchmarkLog[("Проверка файла ({0})" -f $leaf)] = ("{0} с" -f [Math]::Round($sw.Elapsed.TotalSeconds, 3))
    $script:ModuleHtml[$section] += "</div>"
    Write-Host "`n Нажмите любую клавишу..." -ForegroundColor Cyan
    Read-MenuKey | Out-Null
}

function Clear-OldTempFiles {
    param([Parameter(Mandatory = $true)][string]$Root)
    $removed = 0
    if (-not (Test-Path -LiteralPath $Root)) { return 0 }
    $limit = (Get-Date).AddDays(-2)
    foreach ($item in @(Get-ChildItem -LiteralPath $Root -Force -ErrorAction SilentlyContinue)) {
        if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { continue }
        if ($item.PSIsContainer) {
            $removed += [int](Clear-OldTempFiles -Root $item.FullName)
            $children = @(Get-ChildItem -LiteralPath $item.FullName -Force -ErrorAction SilentlyContinue)
            if ($children.Count -eq 0 -and $item.LastWriteTime -lt $limit) {
                try {
                    Remove-Item -LiteralPath $item.FullName -Force -ErrorAction Stop
                    $removed++
                } catch { }
            }
        } elseif ($item.LastWriteTime -lt $limit) {
            try {
                Remove-Item -LiteralPath $item.FullName -Force -ErrorAction Stop
                $removed++
            } catch { }
        }
    }
    return $removed
}

function Invoke-SafeBoost {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    Write-Banner
    Write-Host " [+] SAFE-BOOST" -ForegroundColor Magenta
    $section = "safeboost"
    $script:ModuleHtml[$section] = "<div class='section'><strong>[7. SAFE-BOOST]</strong>"
    $didAction = $false

    if (Read-UserYesNo "     > Удалить из Temp только объекты старше 2 дней, не трогая ссылки? (Y/N)" $sw -AlwaysAsk) {
        $didAction = $true
        $countUser = Clear-OldTempFiles -Root $env:TEMP
        $countWin = Clear-OldTempFiles -Root (Join-Path $env:WINDIR "Temp")
        Write-Host ("     [OK] Удалено объектов: пользовательский Temp {0}, Windows\Temp {1}." -f $countUser, $countWin) -ForegroundColor Green
        Add-SectionLog $section ("Удалены объекты Temp старше 2 дней: {0} + {1}. Свежие файлы и reparse points не трогались." -f $countUser, $countWin) "info"
    }
    if (Read-UserYesNo "     > Отключить гибернацию (исчезнет и быстрый запуск)? (Y/N)" $sw -AlwaysAsk) {
        $didAction = $true
        & powercfg.exe /hibernate off
        if ($LASTEXITCODE -eq 0) {
            Write-Host "     [OK] Гибернация отключена." -ForegroundColor Green
            Add-SectionLog $section "Гибернация отключена, код powercfg = 0." "info"
        } else {
            Write-Host ("     [!] powercfg /hibernate вернул {0}." -f $LASTEXITCODE) -ForegroundColor Red
            Add-SectionLog $section ("powercfg /hibernate завершился кодом {0}." -f $LASTEXITCODE) "danger"
        }
    }
    if (Read-UserYesNo "     > Сбросить только кэш DNS? (Y/N)" $sw -AlwaysAsk) {
        $didAction = $true
        & ipconfig.exe /flushdns | Out-Host
        if ($LASTEXITCODE -eq 0) {
            Write-Host "     [OK] Кэш DNS сброшен." -ForegroundColor Green
            Add-SectionLog $section "Выполнен ipconfig /flushdns." "info"
        } else {
            Write-Host ("     [!] flushdns вернул {0}." -f $LASTEXITCODE) -ForegroundColor Red
            Add-SectionLog $section ("flushdns завершился кодом {0}." -f $LASTEXITCODE) "warning"
        }
    }
    if (Read-UserYesNo "     > Сбросить Winsock? Это отключит VPN до перезагрузки. (Y/N)" $sw -AlwaysAsk) {
        $didAction = $true
        & netsh.exe winsock reset | Out-Host
        if ($LASTEXITCODE -eq 0) {
            Write-Host "     [OK] Winsock сброшен. Перезагрузите компьютер, иначе сеть и VPN могут не работать." -ForegroundColor Yellow
            Add-SectionLog $section "Winsock сброшен. Требуется перезагрузка." "warning"
        } else {
            Write-Host ("     [!] winsock reset вернул {0}." -f $LASTEXITCODE) -ForegroundColor Red
            Add-SectionLog $section ("winsock reset завершился кодом {0}." -f $LASTEXITCODE) "danger"
        }
    }
    $battery = Get-CimInstance -ClassName Win32_Battery -ErrorAction SilentlyContinue
    if ($battery) { Write-Host "     [i] Найдена батарея: высокая производительность быстрее сажает заряд." -ForegroundColor Yellow }
    if (Read-UserYesNo "     > Включить схему «Высокая производительность», если она есть в системе? (Y/N)" $sw -AlwaysAsk) {
        $didAction = $true
        $list = (& powercfg.exe /L | Out-String)
        $guid = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c"
        if ($list -notmatch $guid) {
            Write-Host "     [!] Встроенная схема высокой производительности в этом образе отсутствует. Ничего не переключено." -ForegroundColor Yellow
            Add-SectionLog $section "GUID высокой производительности отсутствует в powercfg /L." "warning"
        } else {
            & powercfg.exe -setactive $guid | Out-Null
            if ($LASTEXITCODE -eq 0) {
                Write-Host "     [OK] Схема высокой производительности включена." -ForegroundColor Green
                Add-SectionLog $section "Активирована схема 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c." "info"
            } else {
                Write-Host ("     [!] powercfg -setactive вернул {0}." -f $LASTEXITCODE) -ForegroundColor Red
                Add-SectionLog $section ("Схема питания не переключилась, код {0}." -f $LASTEXITCODE) "danger"
            }
        }
    }

    $sw.Stop()
    if ($didAction) {
        $script:BenchmarkLog["Safe-Boost"] = ("{0} с" -f [Math]::Round($sw.Elapsed.TotalSeconds, 3))
        $script:ModuleHtml[$section] += "</div>"
        $script:AnyCheckDone = $true
    } else {
        $script:ModuleHtml.Remove($section)
    }
    Write-Host "`n Нажмите любую клавишу..." -ForegroundColor Cyan
    Read-MenuKey | Out-Null
}

function Invoke-SystemRepair {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    Write-Banner
    Write-Host " [+] DISM / SFC" -ForegroundColor Magenta
    $section = "repair"
    $script:ModuleHtml[$section] = "<div class='section'><strong>[8. DISM / SFC]</strong>"
    $didAction = $false

    if (Read-UserYesNo "     > Запустить DISM /RestoreHealth? Вывод будет виден, это долго. (Y/N)" $sw -AlwaysAsk) {
        $didAction = $true
        & DISM.exe /Online /Cleanup-Image /RestoreHealth
        $code = $LASTEXITCODE
        if ($code -eq 0) {
            Write-Host "     [OK] DISM завершился с кодом 0." -ForegroundColor Green
            Add-SectionLog $section "DISM /RestoreHealth завершился с кодом 0." "success"
        } elseif ($code -eq 3010) {
            Write-Host "     [OK] DISM завершился с кодом 3010: успех, нужна перезагрузка." -ForegroundColor Green
            Add-SectionLog $section "DISM вернул 3010 (ERROR_SUCCESS_REBOOT_REQUIRED). Это успех, не ошибка." "success"
        } else {
            Write-Host ("     [!] DISM завершился с кодом {0}." -f $code) -ForegroundColor Red
            Add-SectionLog $section ("DISM завершился с кодом {0}." -f $code) "danger"
        }
    }
    if (Read-UserYesNo "     > Запустить sfc /scannow? (Y/N)" $sw -AlwaysAsk) {
        $didAction = $true
        $sfcLines = @(& sfc.exe /scannow | Tee-Object -Variable sfcCapture | Out-Host)
        $code = $LASTEXITCODE
        $sfcText = ($sfcCapture | Out-String)
        if ($code -eq 0) {
            Write-Host "     [OK] SFC завершился с кодом 0." -ForegroundColor Green
            Add-SectionLog $section "SFC завершился с кодом 0." "success"
        } elseif ($sfcText -match 'восстановила|successfully repaired') {
            Write-Host "     [OK] SFC сообщает, что файлы восстановлены." -ForegroundColor Green
            Add-SectionLog $section "SFC восстановил файлы." "success"
        } elseif ($sfcText -match 'не может восстановить|unable to fix|could not') {
            Write-Host "     [!] SFC нашёл повреждения и не всё восстановил." -ForegroundColor Red
            Add-SectionLog $section "SFC не смог восстановить часть файлов." "danger"
        } else {
            Write-Host ("     [!] SFC вернул код {0}. Смотрите вывод выше; несовпадение русской фразы само по себе ошибкой целостности не считается." -f $code) -ForegroundColor Yellow
            Add-SectionLog $section ("SFC завершился с кодом {0}. Текст консоли не разобран однозначно." -f $code) "warning"
        }
    }

    $sw.Stop()
    if ($didAction) {
        $script:BenchmarkLog["DISM / SFC"] = ("{0} с" -f [Math]::Round($sw.Elapsed.TotalSeconds, 3))
        $script:ModuleHtml[$section] += "</div>"
        $script:AnyCheckDone = $true
    } else {
        $script:ModuleHtml.Remove($section)
    }
    Write-Host "`n Нажмите любую клавишу..." -ForegroundColor Cyan
    Read-MenuKey | Out-Null
}

function Export-AuditReport {
    if (-not $script:AnyCheckDone) {
        Write-Host "`n [!] Отчёт не создан: ни один модуль ещё не выполнялся. Индекс 0/100 в этом случае был бы ложью." -ForegroundColor Yellow
        return $false
    }
    $risk = Get-RiskModel
    $pairs = @()
    foreach ($key in $script:BenchmarkLog.Keys) { $pairs += ("{0}: {1}" -f $key, $script:BenchmarkLog[$key]) }
    $bench = "Замеры не выполнялись"
    if ($pairs.Count -gt 0) { $bench = [System.Net.WebUtility]::HtmlEncode(($pairs -join " | ")) }
    $sections = ""
    foreach ($value in $script:ModuleHtml.Values) { if ($value) { $sections += [string]$value } }
    $scoreText = "НЕ ПРОВЕРЕНО"
    $css = "info"
    if ($risk.Checked -and $risk.Partial) {
        $miss = [string]::Join(', ', @($risk.Missing))
        $scoreText = "{0} баллов из проверенных контуров (их потолок {1}, синергия +{2}). Не прочитано: {3}. Шкала /100 не выставлена." -f $risk.Score, $risk.CheckedMax, $risk.Bonus, $miss
        $css = "warning"
    } elseif ($risk.Checked) {
        $scoreText = "{0} / 100 — {1}. Формула: сумма весов + синергия (UAC+AV +8, AV+SmartScreen +5, VBS+BCD +6), потолок 100." -f $risk.Score, $risk.Level
        if ($risk.Css -in @('success','warning','danger','info')) { $css = $risk.Css }
    }
    $safeScore = [System.Net.WebUtility]::HtmlEncode($scoreText)
    $stamp = [System.Net.WebUtility]::HtmlEncode((Get-Date -Format "yyyy-MM-dd HH:mm:ss"))
    $html = @"
<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="utf-8">
    <title>Отчет аудита ОС :: SECURIT v3.4</title>
    <style>
        body { font-family: Consolas, monospace; background: #121212; color: #e0e0e0; padding: 25px; margin: 0; }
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
    <h2>ОТЧЕТ АУДИТА БЕЗОПАСНОСТИ WINDOWS (SECURIT v3.4)</h2>
    <div class="summary-box">
        <div class="log-entry info">Время формирования отчета: $stamp</div>
        <div class="log-entry $css">Индекс конфигурационного риска: $safeScore</div>
        <div class="log-entry info">Хронометраж: $bench</div>
        <div class="log-entry info">Телеметрия в индекс не входит. Непрочитанный контур не считается безопасным и не попадает в знаменатель 100.</div>
        <div class="log-entry info">Пункт 6 — гибридный статический анализатор: сигнатуры MITRE ATT&CK локально, LLM только при заданном OPENROUTER_API_KEY и отдельном согласии на отправку фрагмента файла.</div>
        <div class="log-entry info">Снимок S0: SHA-256 файла JSON и ACL SYSTEM/Administrators. Это защита от случайной порчи и непривилегированной записи, не от администратора.</div>
    </div>
    $sections
</body>
</html>
"@
    try {
        Write-Utf8File -Path $script:ReportPath -Text $html -Bom
    } catch {
        Write-Host (" [!] Отчёт не записан: {0}" -f $_.Exception.Message) -ForegroundColor Red
        return $false
    }
    $color = "Green"
    if ($risk.Checked) { $color = $risk.Color }
    Write-Host ("`n[+] Отчёт: {0}" -f $script:ReportPath) -ForegroundColor $color
    try { Start-Process -FilePath $script:ReportPath -ErrorAction Stop } catch {
        Write-Host (" [!] Отчёт записан, но не открылся: {0}" -f $_.Exception.Message) -ForegroundColor Yellow
    }
    Start-Sleep -Seconds 1
    return $true
}

Show-MainMenu
while ($true) {
    $choice = Read-MenuKey
    try {
        switch ($choice) {
            '1' {
                Write-Banner
                $script:AutoFix = Read-UserYesNo "     > Автоматически исправлять UAC, Defender, DisableAntiSpyware, Windows Update и SmartScreen? VBS, BCD, hosts и телеметрия всё равно спросят отдельно. (Y/N)" $null -AlwaysAsk
                $script:AuditOnly = -not $script:AutoFix
                try {
                    if ($script:AuditOnly) { Write-Host "     [i] Режим только аудита: настройки Windows не меняются." -ForegroundColor Cyan }
                    Invoke-BasicSecurityAudit -SilentReturn -Express
                    Invoke-RegistryKernelAudit -SilentReturn -Express
                    Invoke-HostsAudit -SilentReturn -Express
                    Export-AuditReport | Out-Null
                } finally {
                    $script:AuditOnly = $false
                    $script:AutoFix = $false
                }
                exit 0
            }
            '2' { $script:AutoFix = $false; Invoke-BasicSecurityAudit; Show-MainMenu }
            '3' { $script:AutoFix = $false; Invoke-RegistryKernelAudit; Show-MainMenu }
            '4' { $script:AutoFix = $false; Invoke-HostsAudit; Show-MainMenu }
            '5' { $script:AutoFix = $false; Invoke-DriftControl; Show-MainMenu }
            '6' { $script:AutoFix = $false; Invoke-ScriptRiskAudit; Show-MainMenu }
            '7' { $script:AutoFix = $false; Invoke-SafeBoost; Show-MainMenu }
            '8' { $script:AutoFix = $false; Invoke-SystemRepair; Show-MainMenu }
            '0' {
                if (Export-AuditReport) { exit 0 }
                Show-MainMenu
            }
            'q' { exit 0 }
            default {
                Write-Host "    Нет такого пункта. Нужны клавиши 0-8 или Q." -ForegroundColor Yellow
            }
        }
    } catch {
        Write-Host ("`n [!] Модуль прерван: {0}" -f $_.Exception.Message) -ForegroundColor Red
        Write-Host " Нажмите любую клавишу..." -ForegroundColor DarkGray
        Read-MenuKey | Out-Null
        Show-MainMenu
    }
}
