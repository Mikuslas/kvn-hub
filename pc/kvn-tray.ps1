<#
 kvn-tray.ps1 - Windows system tray program for KVN-HUB (fake IP routing)
 
 Runs as administrator (started by Task Scheduler at logon, see kvn-setup.ps1).
 Configuration is loaded from kvn-config.json (created by kvn-setup.ps1).

 What it does:
   1. Periodically reads /api/config from kvn-hub:
      list of clients, their domains, fake IP ranges, and VPN status
   2. Syncs Windows settings to match, touching ONLY its own entries:
        - one NRPT rule with tag "kvn": "these domains -> kvn-hub DNS"
        - routes to fake IP ranges (e.g., 100.65.0.0/16) through kvn-hub
      Other rules and routes are not modified.
   3. Shows tray icon:
        green  - all enabled VPNs connected
        yellow - some VPNs connected
        red    - no enabled VPNs connected
        grey   - no VPNs enabled, or kvn-hub unreachable
      Tooltip and menu show each enabled VPN's status.

 Run with -Cleanup to remove all kvn entries and exit.
 Routes are temporary (Windows store): gone after reboot, restored at logon.
 Does not use hosts file or netsh portproxy. No passwords involved.
#>
param([switch]$Cleanup)

$ErrorActionPreference = "Stop"

# Load configuration
$ConfigFile = Join-Path $PSScriptRoot "kvn-config.json"
if (-not (Test-Path $ConfigFile)) {
    Write-Host "Configuration file not found: $ConfigFile"
    Write-Host "Run kvn-setup.ps1 first to configure."
    exit 1
}

$config = Get-Content $ConfigFile -Raw | ConvertFrom-Json
$ApiUrl    = $config.ApiUrl
$Gateway   = $config.HubHost
$Tag       = "kvn"
$FakeSpace = "100.64.0.0/10"
$MinutesBetweenChecks = 5

# Helper functions
function Test-InFakeSpace([string]$Prefix) {
    $ip = [Net.IPAddress]::Parse(($Prefix -split "/")[0]).GetAddressBytes()
    $len = [int](($Prefix -split "/")[1])
    return ($ip[0] -eq 100) -and ($ip[1] -ge 64) -and ($ip[1] -le 127) -and ($len -ge 10)
}

function Get-OurRoutes {
    Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.NextHop -eq $Gateway -and (Test-InFakeSpace $_.DestinationPrefix) }
}

function Get-OurRules {
    Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq $Tag }
}

function Remove-OurEntries {
    Get-OurRules  | Remove-DnsClientNrptRule -Force
    Get-OurRoutes | Remove-NetRoute -Confirm:$false
}

if ($Cleanup) {
    Remove-OurEntries
    Write-Host "Removed all kvn entries."
    exit 0
}

function Get-EnabledClients($cfg) {
    @($cfg.clients | Where-Object { $_.enabled -ne $false })
}

function Sync-Rules($cfg) {
    $enabled = Get-EnabledClients $cfg
    
    # DNS: one NRPT rule with all domains from enabled clients
    $want = @($enabled | ForEach-Object { $_.suffixes } | Where-Object { $_ } |
              ForEach-Object { "." + $_.TrimStart(".") } | Sort-Object -Unique)
    $rules = @(Get-OurRules)
    $have = @($rules | ForEach-Object { $_.Namespace } | Sort-Object -Unique)
    $same = $rules.Count -eq 1 -and $have.Count -eq $want.Count -and
            -not (Compare-Object $have $want) -and $rules[0].NameServers -contains $cfg.dns_server
    
    if (-not $same) {
        $rules | Remove-DnsClientNrptRule -Force
        if ($want.Count -gt 0) {
            Add-DnsClientNrptRule -Namespace $want -NameServers $cfg.dns_server -Comment $Tag | Out-Null
        }
        Clear-DnsClientCache
    }
    
    # Routes: only to client pools, not the whole 100.64.0.0/10
    $pools = @($enabled | ForEach-Object { $_.pool } | Where-Object { $_ })
    $gw = $cfg.gateway
    
    foreach ($r in @(Get-OurRoutes)) {
        if ($pools -notcontains $r.DestinationPrefix) {
            $r | Remove-NetRoute -Confirm:$false
        }
    }
    
    $haveRoutes = @(Get-OurRoutes | ForEach-Object { $_.DestinationPrefix })
    foreach ($p in $pools) {
        if ($haveRoutes -notcontains $p) {
            $if = (Find-NetRoute -RemoteIPAddress $gw | Where-Object { $_.InterfaceIndex } | Select-Object -First 1).InterfaceIndex
            New-NetRoute -DestinationPrefix $p -NextHop $gw -InterfaceIndex $if -RouteMetric 5 -PolicyStore ActiveStore | Out-Null
        }
    }
}

# System tray setup
Add-Type -AssemblyName System.Windows.Forms, System.Drawing

$createdNew = $false
$mutex = New-Object Threading.Mutex($true, "Global\kvn-tray", [ref]$createdNew)
if (-not $createdNew) { exit 0 }

function New-DotIcon([System.Drawing.Color]$Color) {
    $bmp = New-Object Drawing.Bitmap 16, 16
    $g = [Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = "AntiAlias"
    $g.FillEllipse((New-Object Drawing.SolidBrush $Color), 1, 1, 13, 13)
    $g.DrawEllipse((New-Object Drawing.Pen ([Drawing.Color]::FromArgb(90, 0, 0, 0))), 1, 1, 13, 13)
    $g.Dispose()
    return [Drawing.Icon]::FromHandle($bmp.GetHicon())
}

$IconGreen  = New-DotIcon ([Drawing.Color]::FromArgb(46, 160, 67))
$IconYellow = New-DotIcon ([Drawing.Color]::FromArgb(240, 180, 20))
$IconRed    = New-DotIcon ([Drawing.Color]::FromArgb(205, 50, 50))
$IconGrey   = New-DotIcon ([Drawing.Color]::FromArgb(140, 140, 140))

$tray = New-Object Windows.Forms.NotifyIcon
$tray.Icon = $IconGrey
$tray.Text = "KVN-HUB: checking..."
$tray.Visible = $true

$menu = New-Object Windows.Forms.ContextMenuStrip
$script:PanelUrl = $config.PanelUrl
$script:Active = $true

function Update-Menu($cfg, [string]$problem) {
    $menu.Items.Clear()
    if ($cfg) {
        $list = Get-EnabledClients $cfg
        if ($list.Count -eq 0) {
            $menu.Items.Add("No enabled VPNs").Enabled = $false
        }
        foreach ($c in $list) {
            $ok = $c.state -eq "connected"
            $item = $menu.Items.Add(("{0} {1}: {2}" -f $(if ($ok) { "●" } else { "○" }), $c.title, $(if ($ok) { "connected" } else { "disconnected" })))
            $item.Enabled = $false
        }
    }
    if ($problem) {
        $menu.Items.Add($problem).Enabled = $false
    }
    $menu.Items.Add("-") | Out-Null
    $menu.Items.Add("Open KVN-HUB Panel", $null, { Start-Process $script:PanelUrl }) | Out-Null
    $menu.Items.Add("Refresh", $null, { Refresh }) | Out-Null
    $menu.Items.Add("-") | Out-Null
    $menu.Items.Add("Disable KVN-HUB on this PC", $null, { Disable-Kvn }) | Out-Null
}

function Refresh {
    if (-not $script:Active) { return }
    try {
        $cfg = Invoke-RestMethod -Uri $ApiUrl -TimeoutSec 8 -UseBasicParsing
        $script:PanelUrl = $cfg.panel
        Sync-Rules $cfg
        $list = Get-EnabledClients $cfg
        $on = @($list | Where-Object { $_.state -eq "connected" })
        
        if ($list.Count -eq 0) {
            $tray.Icon = $IconGrey
        } elseif ($on.Count -eq $list.Count) {
            $tray.Icon = $IconGreen
        } elseif ($on.Count -gt 0) {
            $tray.Icon = $IconYellow
        } else {
            $tray.Icon = $IconRed
        }
        
        $text = "KVN-HUB: " + $(if ($list.Count -eq 0) { "no VPNs enabled" } else {
            ($list | ForEach-Object { "{0} {1}" -f $_.title, $(if ($_.state -eq "connected") { "on" } else { "off" }) }) -join ", "
        })
        $tray.Text = $text.Substring(0, [Math]::Min(63, $text.Length))
        Update-Menu $cfg $null
    } catch {
        $tray.Icon = $IconGrey
        $tray.Text = "KVN-HUB: no connection"
        Update-Menu $null ("Error: " + $_.Exception.Message.Split("`n")[0])
    }
}

function Disable-Kvn {
    $script:Active = $false
    try { Remove-OurEntries } catch {}
    $tray.Visible = $false
    [Windows.Forms.Application]::Exit()
}

Update-Menu $null $null
$tray.ContextMenuStrip = $menu
$tray.add_DoubleClick({ Start-Process $script:PanelUrl })

$timer = New-Object Windows.Forms.Timer
$timer.Interval = $MinutesBetweenChecks * 60 * 1000
$timer.add_Tick({ Refresh })
$timer.Start()

Refresh
[Windows.Forms.Application]::Run()
$tray.Dispose()
$mutex.ReleaseMutex()
