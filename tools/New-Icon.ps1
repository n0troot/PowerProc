#Requires -Version 7.4
<#
.SYNOPSIS
    Rasterizes assets/logo.svg into assets/PowerProc.ico, the icon embedded in pp.exe.
.DESCRIPTION
    The SVG is the source of truth (the README shows it directly). Headless Chrome or Edge renders
    it once at 1024 px on a transparent background; the render is then halved down to every size
    Windows asks for and written as a PNG-compressed .ico.
#>
[CmdletBinding()]
param(
    [string]$Browser
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$root = Split-Path $PSScriptRoot -Parent
$svg = Join-Path $root 'assets\logo.svg'
$work = Join-Path $root 'out\icon'
$null = New-Item -ItemType Directory -Force $work
$master = Join-Path $work 'icon-1024.png'

if (-not $Browser) {
    $Browser = @(
        "$env:ProgramFiles\Google\Chrome\Application\chrome.exe"
        "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
        "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe"
    ) | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $Browser) { throw 'Chrome or Edge is needed to render the SVG; pass -Browser.' }
}

$data = [Convert]::ToBase64String([IO.File]::ReadAllBytes($svg))
$page = Join-Path $work 'render.html'
Set-Content $page "<html><body style='margin:0;background:transparent'><img width=1024 height=1024 style='display:block' src='data:image/svg+xml;base64,$data'></body></html>"
Remove-Item $master -ErrorAction SilentlyContinue
& $Browser --headless=new --disable-gpu --hide-scrollbars --force-device-scale-factor=1 `
    --default-background-color=00000000 --user-data-dir="$work\profile" --window-size=1024,1024 `
    --screenshot="$master" "file:///$($page -replace '\\', '/')" 2>$null | Out-Null
# The browser hands off to a child process and returns before the screenshot is written.
$deadline = [DateTime]::UtcNow.AddSeconds(30)
while (-not ((Test-Path $master) -and (Get-Item $master).Length -gt 0) -and [DateTime]::UtcNow -lt $deadline) {
    Start-Sleep -Milliseconds 250
}
Start-Sleep -Milliseconds 500
if (-not (Test-Path $master)) { throw 'The browser did not produce a render.' }

function Scale([System.Drawing.Image]$img, [int]$size) {
    $bmp = [System.Drawing.Bitmap]::new($size, $size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.InterpolationMode = 'HighQualityBicubic'
    $g.PixelOffsetMode = 'HighQuality'
    $g.CompositingQuality = 'HighQuality'
    $g.DrawImage($img, 0, 0, $size, $size)
    $g.Dispose()
    $bmp
}

$src = [System.Drawing.Image]::FromFile($master)
$sizes = 16, 20, 24, 32, 40, 48, 64, 96, 128, 256
try {
    $pngs = foreach ($s in $sizes) {
        # Halve in steps so the small sizes stay crisp instead of aliased.
        $cur = $src
        while ($cur.Width / 2 -ge $s * 1.5) { $cur = Scale $cur ([int]($cur.Width / 2)) }
        $bmp = Scale $cur $s
        $ms = [IO.MemoryStream]::new()
        $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
        $bmp.Dispose()
        , $ms.ToArray()
    }
}
finally { $src.Dispose() }

# ICONDIR, one ICONDIRENTRY per size, then the PNG images.
$out = [IO.MemoryStream]::new()
$w = [IO.BinaryWriter]::new($out)
$w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]$sizes.Count)
$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $s = $sizes[$i]
    $w.Write([byte]($s % 256)); $w.Write([byte]($s % 256))
    $w.Write([byte]0); $w.Write([byte]0)
    $w.Write([uint16]1); $w.Write([uint16]32)
    $w.Write([uint32]$pngs[$i].Length); $w.Write([uint32]$offset)
    $offset += $pngs[$i].Length
}
foreach ($p in $pngs) { $w.Write($p) }
$w.Flush()
$ico = Join-Path $root 'assets\PowerProc.ico'
[IO.File]::WriteAllBytes($ico, $out.ToArray())
Get-Item $ico | Select-Object Name, Length
