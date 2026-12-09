# Mahoraga Guardian installer for Windows 10 / 11 / Server 2016+
# Run in an ADMIN PowerShell:
#   Set-ExecutionPolicy -Scope Process Bypass -Force; .\install-windows.ps1
#Requires -RunAsAdministrator
param([switch]$NoSysmon)
$ErrorActionPreference = "Stop"
$Src    = Split-Path -Parent $MyInvocation.MyCommand.Path
$Prefix = Join-Path $env:ProgramFiles "Mahoraga"
$Data   = Join-Path $env:ProgramData "Mahoraga"
$Task   = "Mahoraga Guardian"
function Say($m) { Write-Host "`n==> $m" -ForegroundColor Cyan }

$code = "import sys; print(sys.executable if sys.version_info >= (3, 9) else '')"
function Get-PythonExe {
    foreach ($try in @({ py -3 -c $code }, { python -c $code })) {
        try {
            $out = & $try 2>$null
            if ($LASTEXITCODE -eq 0 -and $out -and (Test-Path ($out | Select-Object -Last 1).Trim())) {
                return ($out | Select-Object -Last 1).Trim()
            }
        } catch {}
    }
    $found = Get-ChildItem "$env:ProgramFiles\Python3*\python.exe" -ErrorAction SilentlyContinue |
             Sort-Object FullName -Descending | Select-Object -First 1
    if ($found) { return $found.FullName }
    return $null
}

Say "Finding Python 3.9+"
$python = Get-PythonExe
if (-not $python) {
    Say "Installing Python 3.12 for all users (winget)"
    winget install -e --id Python.Python.3.12 --scope machine --silent --accept-package-agreements --accept-source-agreements
    $python = Get-PythonExe
    if (-not $python) {
        throw "Python install failed. Install Python 3.12 from python.org (tick 'Install for all users'), then run this again."
    }
}
Write-Host "Using $python"

Say "Stopping any previous Mahoraga"
Stop-ScheduledTask -TaskName $Task -ErrorAction SilentlyContinue
Get-CimInstance Win32_Process -Filter "Name='pythonw.exe' OR Name='python.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -like "*Mahoraga\mahoraga.py*run*" } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }

Say "Creating folders (only Administrators and SYSTEM can touch Mahoraga data)"
New-Item -ItemType Directory -Force -Path $Prefix, $Data, "$Data\state", "$Data\logs", "$Data\run" | Out-Null
icacls $Data /inheritance:r /grant:r "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" | Out-Null

Say "Creating Python environment (takes a minute or two)"
if (-not (Test-Path "$Prefix\venv\Scripts\python.exe")) { & $python -m venv "$Prefix\venv" }
& "$Prefix\venv\Scripts\python.exe" -m pip install -q --upgrade pip
& "$Prefix\venv\Scripts\python.exe" -m pip install -q -r "$Src\requirements.txt"
if ($LASTEXITCODE -ne 0) { throw "pip install failed - check your internet connection" }
& "$Prefix\venv\Scripts\python.exe" -m pip install -q bleak
if ($LASTEXITCODE -ne 0) { Write-Host "Bluetooth tracker detection unavailable (bleak did not install)" -ForegroundColor Yellow }

Say "Installing Mahoraga"
Copy-Item "$Src\mahoraga.py" "$Prefix\mahoraga.py" -Force
Copy-Item "$Src\README.md" "$Prefix\README.md" -Force -ErrorAction SilentlyContinue
if (-not (Test-Path "$Data\config.yaml")) { Copy-Item "$Src\config.yaml" "$Data\config.yaml" }
else { Write-Host "Keeping your existing $Data\config.yaml" }
if (-not (Test-Path "$Data\bad_hashes.txt")) { Set-Content "$Data\bad_hashes.txt" "# one SHA-256 per line" }
Set-Content -Path "$Prefix\mahoraga.cmd" -Encoding ASCII `
    -Value "@`"$Prefix\venv\Scripts\python.exe`" `"$Prefix\mahoraga.py`" %*"
$machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine")
if ($machinePath -notlike "*$Prefix*") {
    [Environment]::SetEnvironmentVariable("Path", "$machinePath;$Prefix", "Machine")
}
$env:Path += ";$Prefix"

Say "Turning on security auditing (logons, new accounts, admin-group changes)"
auditpol /set /subcategory:"{0CCE9215-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:"{0CCE9235-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:"{0CCE9237-69AE-11D9-BED3-505054503030}" /success:enable | Out-Null

Say "Logging blocked connections (lets Mahoraga spot port scans and floods)"
Set-NetFirewallProfile -All -LogBlocked True -LogMaxSizeKilobytes 16384 -ErrorAction SilentlyContinue

if (-not $NoSysmon) {
    Say "Installing Microsoft Sysmon (lets Mahoraga see code injection, password dumping and process hollowing)"
    try {
        $sys = Join-Path $Prefix "sysmon"
        New-Item -ItemType Directory -Force -Path $sys | Out-Null
        Copy-Item "$Src\sysmon-mahoraga.xml" "$sys\sysmon-mahoraga.xml" -Force
        $existing = Get-Service -Name Sysmon64, Sysmon, Sysmon64a -ErrorAction SilentlyContinue
        if ($existing) {
            Write-Host "Sysmon is already installed with your own config - leaving it alone."
        } else {
            Invoke-WebRequest "https://download.sysinternals.com/files/Sysmon.zip" -OutFile "$sys\Sysmon.zip" -UseBasicParsing
            Expand-Archive "$sys\Sysmon.zip" -DestinationPath $sys -Force
            $exe = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "$sys\Sysmon64a.exe" } else { "$sys\Sysmon64.exe" }
            & $exe -accepteula -i "$sys\sysmon-mahoraga.xml" | Out-Null
            if ($LASTEXITCODE -eq 0) { Set-Content "$sys\installed-by-mahoraga" $exe; Write-Host "Sysmon is running." }
            else { Write-Host "Sysmon install returned $LASTEXITCODE - Mahoraga works without it." -ForegroundColor Yellow }
        }
    } catch {
        Write-Host "Sysmon install skipped ($_) - Mahoraga works without it." -ForegroundColor Yellow
    }
}

Say "Checking Microsoft Defender"
try {
    $mp = Get-MpComputerStatus
    Write-Host "Defender real-time protection: $($mp.RealTimeProtectionEnabled)  (Mahoraga also uses it as a scan engine)"
} catch {
    Write-Host "Defender not available - Mahoraga will use its own detection. Installing ClamAV for Windows adds signatures."
}

Say "Registering background task (runs as SYSTEM, starts with Windows, restarts if it stops)"
$action    = New-ScheduledTaskAction -Execute "$Prefix\venv\Scripts\pythonw.exe" `
               -Argument "`"$Prefix\mahoraga.py`" --config `"$Data\config.yaml`" run" -WorkingDirectory $Prefix
$trigger   = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
               -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
               -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $Task -Action $action -Trigger $trigger -Principal $principal `
    -Settings $settings -Description "Mahoraga Guardian real-time protection" -Force | Out-Null
Start-ScheduledTask -TaskName $Task
Start-Sleep -Seconds 10
& "$Prefix\mahoraga.cmd" status

Write-Host @"

Mahoraga Guardian is installed and protecting this PC.
Open a NEW admin terminal, then:

  mahoraga status              what's running
  mahoraga test                prove real-time protection works (harmless test file)
  mahoraga events              recent alerts
  mahoraga scan C:\Users\$env:USERNAME\Downloads
  mahoraga quarantine list
  mahoraga bans list
  mahoraga decisions           what the AI decided by itself, and why
  mahoraga audit               check Windows security settings + installed packages

Phone alerts: edit $Data\config.yaml (alerts.ntfy_url), then
  Restart-ScheduledTask "$Task"   (or reboot)   and run:  mahoraga test-alert
The AI learns your normal behaviour for 24 h before it starts judging.
"@
