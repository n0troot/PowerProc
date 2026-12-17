#Requires -Version 7.4
<#
.SYNOPSIS
    Renders the PowerProc icon with Blender and packs it into assets/PowerProc.ico.
.DESCRIPTION
    tools/icon.blend.py builds the scene (a leaning prompt tile and a magnifier whose lens shows
    an activity pulse) and renders it with Cycles on the CPU. This script then downsamples the
    render to every size Windows asks for and writes a PNG-compressed .ico plus a 256 px PNG.
    Pass -SkipRender to rebuild the .ico from an existing render.
#>
[CmdletBinding()]
param(
    [string]$Blender = 'C:\Program Files\Blender Foundation\Blender 5.2\blender.exe',
    [int]$Samples = 160,
    [switch]$SkipRender
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$root = Split-Path $PSScriptRoot -Parent
$assets = Join-Path $root 'assets'
$null = New-Item -ItemType Directory -Force $assets
$master = Join-Path $root 'out\icon-1024.png'
$null = New-Item -ItemType Directory -Force (Split-Path $master)

if (-not $SkipRender) {
    if (-not (Test-Path $Blender)) { throw "Blender not found at $Blender; pass -Blender." }
    & $Blender --background --factory-startup --python (Join-Path $PSScriptRoot 'icon.blend.py') -- $master 1024 $Samples | Out-Null
    if ($LASTEXITCODE -or -not (Test-Path $master)) { throw 'Blender render failed.' }
}

function Resize([System.Drawing.Image]$src, [int]$size) {
    # Halve in steps so small sizes stay crisp instead of aliased.
    $cur = $src
    while ($cur.Width / 2 -ge $size * 1.5) {
        $cur = Scale $cur ([int]($cur.Width / 2))
    }
    Scale $cur $size
}
function Scale([System.Drawing.Image]$img, [int]$size) {
    $bmp = [System.Drawing.Bitmap]::new($size, $size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.InterpolationMode = 'HighQualityBicubic'
    $g.PixelOffsetMode = 'HighQuality'
    $g.CompositingQuality = 'HighQuality'
    $g.SmoothingMode = 'HighQuality'
    $g.DrawImage($img, 0, 0, $size, $size)
    $g.Dispose()
    $bmp
}

$src = [System.Drawing.Image]::FromFile($master)
try {
    $sizes = 16, 20, 24, 32, 40, 48, 64, 96, 128, 256
    $pngs = foreach ($s in $sizes) {
        $bmp = Resize $src $s
        $ms = [IO.MemoryStream]::new()
        $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
        if ($s -eq 256) { $bmp.Save((Join-Path $assets 'icon-256.png'), [System.Drawing.Imaging.ImageFormat]::Png) }
        $bmp.Dispose()
        , $ms.ToArray()
    }
}
finally { $src.Dispose() }

# ICONDIR + one ICONDIRENTRY per image, every image stored as PNG.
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
$ico = Join-Path $assets 'PowerProc.ico'
[IO.File]::WriteAllBytes($ico, $out.ToArray())
Get-Item $ico, (Join-Path $assets 'icon-256.png') | Select-Object Name, Length
