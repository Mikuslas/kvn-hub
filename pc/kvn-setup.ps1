<#
 kvn-setup.ps1 - Install or uninstall kvn-tray program
 
 Run ONCE as administrator:
   powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\Documents\kvn\kvn-setup.ps1" -HubHost "192.168.1.10"
 
 Uninstall:
   powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\Documents\kvn\kvn-setup.ps1" -Uninstall

 Parameters:
   -HubHost    IP address of your kvn-hub server (required for install)
   -HubPort    Panel port (default: 8080)
   -Uninstall  Remove kvn-tray and all settings

 What install does:
   1. Removes temporary test settings (kvn-test NRPT rule and broad 100.64.0.0/10 route)
   2. Creates scheduled task "kvn-tray" to run at logon with admin rights
   3. Starts the program immediately (icon appears in system tray)
   
 What uninstall does:
   1. Stops the program and removes scheduled task
   2. Removes all kvn NRPT rules and routes
#>
param(
    [string]$HubHost,
    [int]$HubPort = 8080,
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"
$TaskName = "kvn-tray"
$Dir      = Join-Path $env:USERPROFILE "Documents\kvn"
$Tray     = Join-Path $Dir "kvn-tray.ps1"
$PS       = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
$ConfigFile = Join-Path $Dir "kvn-config.json"

# Administrator rights required
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) {
    Write-Host "Run PowerShell as Administrator and try again."
    exit 1
}

if (-not (Test-Path $Tray)) {
    Write-Host "Not found: $Tray"
    exit 1
}

function Stop-Tray {
    Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" |
        Where-Object { $_.CommandLine -like "*kvn-tray.ps1*" -and $_.ProcessId -ne $PID } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
}

if ($Uninstall) {
    Write-Host "1. Stopping program and removing scheduled task..."
    Stop-Tray
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    }
    Write-Host "2. Removing kvn NRPT rules and routes..."
    & $PS -NoProfile -ExecutionPolicy Bypass -File $Tray -Cleanup
    if (Test-Path $ConfigFile) {
        Remove-Item $ConfigFile -Force
    }
    Write-Host "Done. The kvn folder remains - you can delete it manually."
    exit 0
}

# Validate HubHost for install
if (-not $HubHost) {
    Write-Host "ERROR: -HubHost parameter is required."
    Write-Host "Example: .\kvn-setup.ps1 -HubHost 192.168.1.10"
    exit 1
}

# Validate IP address format
try {
    [System.Net.IPAddress]::Parse($HubHost) | Out-Null
} catch {
    Write-Host "ERROR: Invalid IP address: $HubHost"
    exit 1
}

# Save configuration
$config = @{
    HubHost = $HubHost
    HubPort = $HubPort
    ApiUrl = "http://${HubHost}:${HubPort}/api/config"
    PanelUrl = "http://${HubHost}:${HubPort}/"
}
$config | ConvertTo-Json | Set-Content -Path $ConfigFile -Encoding UTF8
Write-Host "Configuration saved to $ConfigFile"

Write-Host "1. Removing temporary test settings (kvn-test rule and broad 100.64.0.0/10 route)..."
Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq "kvn-test" } | Remove-DnsClientNrptRule -Force
Get-NetRoute -AddressFamily IPv4 -DestinationPrefix "100.64.0.0/10" -ErrorAction SilentlyContinue |
    Where-Object { $_.NextHop -eq $HubHost } | Remove-NetRoute -Confirm:$false

Write-Host "2. Creating scheduled task to run at logon with admin rights..."
Stop-Tray
$action    = New-ScheduledTaskAction -Execute $PS -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$Tray`""
$trigger   = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
$principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Highest
$settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null

Write-Host "3. Starting program (icon will appear in system tray)..."
Start-ScheduledTask -TaskName $TaskName
Start-Sleep -Seconds 8

Write-Host "NRPT Rules:"
Get-DnsClientNrptRule | Where-Object { $_.Comment -eq "kvn" } | Format-Table Namespace, NameServers -AutoSize
Write-Host "Routes:"
Get-NetRoute -AddressFamily IPv4 -NextHop $HubHost -ErrorAction SilentlyContinue | Format-Table DestinationPrefix, NextHop, InterfaceAlias -AutoSize
Write-Host "Done. To uninstall: add -Uninstall parameter."
