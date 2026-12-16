#Requires -Version 7.4
<#
.SYNOPSIS
    Regenerates docs/screenshots/*.png from the live UI's own frame buffer and from real cmdlet output.
.DESCRIPTION
    Renders each view headlessly (PowerProcApp.RenderToCanvas), redacts the computer, user and domain
    names, writes an SVG "terminal window", and has headless Microsoft Edge turn it into a 2x PNG.
    Run elevated for the activity shots. Starts (and afterwards kills) one harmless cmd.exe loop that
    generates file/registry/network activity to show.
#>
[CmdletBinding()]
param(
    [string] $OutDir = (Join-Path $PSScriptRoot '..\docs\screenshots'),
    [string[]] $Only,          # regenerate just these shots, e.g. -Only pk
    [switch] $KeepSvg
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..\module\PowerProc') -Force
$OutDir = (New-Item -ItemType Directory -Force $OutDir).FullName
$edge = 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'
if (-not (Test-Path $edge)) { throw 'Microsoft Edge is needed to rasterize the SVGs.' }

# --- redaction: never publish machine, user or domain names --------------------------------------
$redact = [Collections.Generic.Dictionary[string, string]]::new()
$shortProfile = ($env:TEMP -split '\\')[2]                      # e.g. JOHNDO~1.ABC
if ($shortProfile -and $shortProfile -ne $env:USERNAME) { $redact[$shortProfile] = 'alex' }
$redact[$env:USERNAME] = 'alex'
$redact[$env:COMPUTERNAME] = 'DESKTOP-PC'
if ($env:USERDOMAIN -and $env:USERDOMAIN -ne $env:COMPUTERNAME) { $redact[$env:USERDOMAIN] = 'CORP' }
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$redact[$sid] = 'S-1-5-21-1004336348-1177238915-682003330-1001'
# Public addresses of this machine: replace with documentation ranges (2001:db8::/32, 203.0.113.0/24).
foreach ($a in Get-NetIPAddress -ErrorAction SilentlyContinue) {
    $ip = [Net.IPAddress]::Parse(($a.IPAddress -split '%')[0])
    if ([Net.IPAddress]::IsLoopback($ip) -or $ip.IsIPv6LinkLocal -or $ip.IsIPv6SiteLocal -or $ip.IsIPv6UniqueLocal) { continue }
    if ($ip.AddressFamily -eq 'InterNetworkV6') {
        # The /64 prefix identifies the network; tables often truncate the rest, so redact the prefix.
        $prefix = ($ip.ToString().Split(':')[0..3]) -join ':'
        $redact[$prefix] = '2001:0db8:0000:0000'
    }
    else {
        $b = $ip.GetAddressBytes()
        $private = $b[0] -eq 10 -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and $b[1] -eq 168) -or ($b[0] -eq 169 -and $b[1] -eq 254) -or ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127)
        if (-not $private) { $redact[$ip.ToString()] = '203.0.113.10' }
    }
}
foreach ($k in @($redact.Keys)) { if ($redact[$k].Length -gt $k.Length) { $redact[$k] = $redact[$k].Substring(0, $k.Length) } }

function Save-Shot([PowerProc.Tui.Canvas] $Canvas, [string] $Name, [string] $Title) {
    if ($Only -and $Only -notcontains $Name) { return }
    $Canvas.Redact($redact)
    $svg = $Canvas.ToSvg($Title, 15)
    $svgPath = Join-Path $OutDir "$Name.svg"
    [IO.File]::WriteAllText($svgPath, $svg)
    if ($svg -notmatch 'width="([\d.]+)" height="([\d.]+)"') { throw 'unexpected svg header' }
    $w = [math]::Ceiling([double]$Matches[1]); $h = [math]::Ceiling([double]$Matches[2])
    $png = Join-Path $OutDir "$Name.png"
    if (Test-Path $png) { [IO.File]::Delete($png) }
    for ($attempt = 1; $attempt -le 3 -and -not (Test-Path $png); $attempt++) {
        # A fresh profile per shot: a still-exiting previous instance can hold the old one and fail silently.
        $profileDir = Join-Path $env:TEMP "pp-edge-shots-$([guid]::NewGuid().ToString('n'))"
        $p = Start-Process $edge -PassThru -WindowStyle Hidden -ArgumentList @(
            '--headless=new', '--disable-gpu', '--hide-scrollbars', '--force-device-scale-factor=2',
            '--default-background-color=00000000', "--user-data-dir=$profileDir", "--window-size=$w,$h",
            "--screenshot=$png", ([Uri]$svgPath).AbsoluteUri)
        if (-not $p.WaitForExit(30000)) { $p.Kill($true) }
        for ($i = 0; $i -lt 20 -and -not (Test-Path $png); $i++) { Start-Sleep -Milliseconds 250 }
        # Headless Edge can outlive the launcher; stop anything still using this shot's profile.
        $leftover = Get-PpProcess msedge -SampleMilliseconds 0 | Where-Object { $_.CommandLine -and $_.CommandLine.Contains($profileDir) }
        foreach ($l in $leftover) { Stop-PpProcess -Id $l.Id -Tree -Confirm:$false -ErrorAction SilentlyContinue }
        try { [IO.Directory]::Delete($profileDir, $true) } catch { }
    }
    if (-not (Test-Path $png)) { throw "Edge did not produce $Name.png" }
    if (-not $KeepSvg) { [IO.File]::Delete($svgPath) }
    Write-Host "  $Name.png  ($w x $h)"
}

function Get-Ui([string] $View, [string[]] $Keys = @(), [int] $Width = 140, [int] $Height = 36, [int] $ProcessId, [int] $ActivityProcessId, [switch] $Stacks) {
    $o = [PowerProc.Tui.PowerProcOptions]::new()
    $o.StartView = $View
    $o.Stacks = [bool]$Stacks
    if ($ProcessId) { $o.ProcessId = $ProcessId }
    if ($ActivityProcessId) { $o.ActivityProcessId = $ActivityProcessId }
    [PowerProc.Tui.PowerProcApp]::RenderToCanvas($o, $Width, $Height, [string[]]$Keys)
}

# Renders "PS> command" followed by the command's real, colored output.
function Get-Console([string] $Command, [object[]] $Output, [int] $Width = 150) {
    $saved = $PSStyle.OutputRendering
    $PSStyle.OutputRendering = 'Ansi'
    try { $text = ($Output | Out-String -Width $Width).TrimEnd() }
    finally { $PSStyle.OutputRendering = $saved }
    $prompt = "`e[38;2;122;162;247mPS`e[0m `e[38;2;115;218;202mC:\demo`e[0m`e[38;2;192;202;245m>`e[0m `e[38;2;224;175;104m$Command`e[0m"
    [PowerProc.Tui.Canvas]::FromAnsi("$prompt`n$text`n", $Width)
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators')

# A harmless loop with child processes that touches files, the registry and the network.
$loop = 'for /l %i in (1,1,1000) do (reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" /v Hidden >nul 2>&1 & dir C:\Windows\System32\drivers\etc >nul & type C:\Windows\win.ini >nul & curl.exe -s -o nul https://example.com & ping -n 2 127.0.0.1 >nul)'
function Start-Generator { Start-Process cmd -ArgumentList '/c', $loop -WindowStyle Hidden -PassThru }
$gen = Start-Generator
try {
    Write-Host 'Live UI views:'
    Save-Shot (Get-Ui Processes) 'processes' 'pp — Processes (tree)'
    $history = @(1..40 | ForEach-Object { 'wait:200' })
    Save-Shot (Get-Ui Processes -ProcessId $PID -Keys $history) 'details' 'pp — process details'
    Save-Shot (Get-Ui Processes -ProcessId $PID -Keys (@('Right') + $history[0..4])) 'threads' 'pp — threads with resolved start addresses'
    Save-Shot (Get-Ui Services -Keys 'g', '/', 'W', 'i', 'n', 'd', 'o', 'w', 's', 'Enter', 'wait:300') 'services' 'pp — Services'
    Save-Shot (Get-Ui Network -Keys '/', '0', '.', '0', '.', '0', '.', '0', 'Enter') 'network' 'pp — Network'
    $waits = @('5') + @(1..60 | ForEach-Object { 'wait:250' })
    Save-Shot (Get-Ui System -Keys $waits) 'system' 'pp — System'
    if ($isAdmin) {
        if ($gen.HasExited) { $gen = Start-Generator }
        Save-Shot (Get-Ui Activity -ActivityProcessId $gen.Id -Keys 'wait:5000' -Width 160) 'activity' 'pp — live activity (following cmd.exe and its children)'
        if (-not $Only -or $Only -contains 'activity-stack') {
            if ($gen.HasExited) { $gen = Start-Generator }
            # Warm the symbol cache so the dialog shows names, not module+offset.
            $null = [PowerProc.Symbols.ThreadStacks]::Capture($gen.Id, (Get-Process -Id $gen.Id).Threads[0].Id).Frames.Symbol
            $keys = @('wait:6000', '/') + @('w', 'i', 'n', '.', 'i', 'n', 'i') + @('Enter', 'Home', 'Down', 'Enter', 'wait:8000')
            Save-Shot (Get-Ui Activity -ActivityProcessId $gen.Id -Stacks -Keys $keys -Width 150 -Height 44) 'activity-stack' 'pp — an event and the call stack that caused it'
        }
    }

    Write-Host 'Cmdlets:'
    $tree = Get-Console 'Get-PpProcessTree -Id $PID' (Get-PpProcessTree -Id $PID -SampleMilliseconds 500)
    Save-Shot $tree 'cmdlet-tree' 'Get-PpProcessTree'
    Save-Shot (Get-Console 'Get-PpConnection -State Listen -ProcessName svchost, lsass, System | Select-Object -First 10' (Get-PpConnection -State Listen -ProcessName svchost, lsass, System | Select-Object -First 10)) 'cmdlet-connections' 'Get-PpConnection'
    if ($isAdmin) {
        if ($gen.HasExited) { $gen = Start-Generator }
        $paths = 'win.ini', 'drivers\etc', 'Explorer\Advanced', 'example.com'
        $events = Watch-PpActivity -ProcessId $gen.Id -IncludeChildren -Kind File, Registry, Network, Dns -Path $paths -Seconds 8 | Select-Object -First 22
        Save-Shot (Get-Console 'Watch-PpActivity -ProcessId $loop.Id -IncludeChildren -Path win.ini, drivers\etc, Explorer\Advanced, example.com' $events 190) 'cmdlet-activity' 'Watch-PpActivity'
        $summary = Trace-PpCommand -Summary {
            cmd /c 'echo hello> %TEMP%\demo.txt & reg add HKCU\Software\PowerProcDemo /v Enabled /d 1 /f >nul & curl.exe -s -o nul https://example.com & del %TEMP%\demo.txt & reg delete HKCU\Software\PowerProcDemo /f >nul'
        }
        $summary.Command = 'cmd /c "echo hello> %TEMP%\demo.txt & reg add HKCU\Software\PowerProcDemo ... & curl.exe https://example.com & del ..."'
        Save-Shot (Get-Console 'Trace-PpCommand { cmd /c "..." } -Summary' ($summary | Format-List) 160) 'cmdlet-trace' 'Trace-PpCommand -Summary'
    }

    if (-not $Only -or $Only -contains 'cmdlet-stack') {
        $sp = Start-Process "$env:windir\System32\cmd.exe" -ArgumentList '/k' -WindowStyle Hidden -PassThru
        try {
            Start-Sleep -Milliseconds 800
            $st = Get-PpThreadStack -Id $sp.Id | Select-Object -First 1
            Save-Shot (Get-Console 'Get-PpThreadStack -Id $cmd.Id' $st 110) 'cmdlet-stack' 'Get-PpThreadStack'
        }
        finally { Stop-Process -Id $sp.Id -Force -ErrorAction SilentlyContinue }
    }

    # pk: the inline picker, filled with this machine's real "edge" matches.
    if (-not $Only -or $Only -contains 'pk') {
        $prov = [PowerProc.ProcessProvider]::new()
        $null = $prov.Refresh($true); Start-Sleep -Milliseconds 500; $null = $prov.Refresh($true)
        $found = [PowerProc.Tui.KillCandidate[]]@([PowerProc.Tui.KillPicker]::FindCandidates($prov, [regex]::new('edge', 'IgnoreCase'), $false))
        $picker = [PowerProc.Tui.KillPicker]::RenderToCanvas($found, 'edge', 128, [string[]]@('Down'))
        Save-Shot (Get-Console 'pk edge' $picker.ToAnsi() 130) 'pk' 'pk — pick what to kill'
    }
}
finally {
    if (-not $gen.HasExited) { Stop-PpProcess -Id $gen.Id -Tree -Confirm:$false -ErrorAction SilentlyContinue }
}
Write-Host "Screenshots written to $OutDir"
