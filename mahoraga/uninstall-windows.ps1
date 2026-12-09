# Removes Mahoraga Guardian from Windows. Admin PowerShell:  .\uninstall-windows.ps1 [-Purge]
#Requires -RunAsAdministrator
param([switch]$Purge)
$Prefix = Join-Path $env:ProgramFiles "Mahoraga"
$Data   = Join-Path $env:ProgramData "Mahoraga"

Stop-ScheduledTask -TaskName "Mahoraga Guardian" -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName "Mahoraga Guardian" -Confirm:$false -ErrorAction SilentlyContinue
Get-CimInstance Win32_Process -Filter "Name='pythonw.exe' OR Name='python.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -like "*Mahoraga\mahoraga.py*" } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Get-NetFirewallRule -DisplayName "Mahoraga-*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
$marker = Join-Path $Prefix "sysmon\installed-by-mahoraga"
if (Test-Path $marker) {
    $sysmonExe = (Get-Content $marker -Raw).Trim()
    if (Test-Path $sysmonExe) { & $sysmonExe -u force | Out-Null; Write-Host "Removed Sysmon (Mahoraga installed it)." }
}
foreach ($f in "Documents", "Desktop", "Pictures") {
    Get-ChildItem "C:\Users\*\$f\!mahoraga-canary-do-not-touch.docx" -Force -ErrorAction SilentlyContinue |
        Remove-Item -Force -ErrorAction SilentlyContinue
}
$machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine")
$newPath = ($machinePath -split ";" | Where-Object { $_ -and $_ -ne $Prefix }) -join ";"
[Environment]::SetEnvironmentVariable("Path", $newPath, "Machine")
Remove-Item -Recurse -Force $Prefix -ErrorAction SilentlyContinue
if ($Purge) {
    Remove-Item -Recurse -Force $Data -ErrorAction SilentlyContinue
    Write-Host "Mahoraga removed completely (including quarantined files)."
} else {
    Write-Host "Mahoraga removed. Kept settings, logs and quarantine in $Data"
}
