#Requires -Version 7.4
<#
.SYNOPSIS
    Builds a release-ready PowerProc module (out/PowerProc) and zip, and optionally publishes it.
.DESCRIPTION
    The staged folder contains only what an installed module needs: manifest, script module, format
    file and the engine DLL. It is what install.ps1, the GitHub release zip and the PowerShell Gallery
    package are made from.
    With -Exe it also publishes out/exe/pp.exe, the self-contained single-file build (no PowerShell
    or .NET install needed on the target), for the release's pp.exe asset.
.EXAMPLE
    ./tools/Build-Package.ps1 -Exe
.EXAMPLE
    ./tools/Build-Package.ps1 -Publish -ApiKey $key            # PowerShell Gallery (Install-Module PowerProc)
.EXAMPLE
    ./tools/Build-Package.ps1 -Publish -Repository MyFeed       # any registered PSResource repository
#>
[CmdletBinding()]
param(
    [switch] $SkipBuild,
    [switch] $Exe,
    [switch] $Publish,
    [string] $Repository = 'PSGallery',
    [string] $ApiKey
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$src = Join-Path $root 'module\PowerProc'
$out = Join-Path $root 'out'
$stage = Join-Path $out 'PowerProc'

if (-not $SkipBuild) {
    & (Join-Path $root 'build.ps1')
}
$dll = Join-Path $src 'bin\PowerProc.Engine.dll'
if (-not (Test-Path $dll)) { throw "Engine not built: $dll" }

if (Test-Path $stage) { [IO.Directory]::Delete($stage, $true) }
New-Item -ItemType Directory -Force (Join-Path $stage 'bin') | Out-Null
foreach ($f in 'PowerProc.psd1', 'PowerProc.psm1', 'PowerProc.Format.ps1xml') { Copy-Item (Join-Path $src $f) $stage }
Copy-Item $dll (Join-Path $stage 'bin')
Copy-Item (Join-Path $root 'README.md') $stage

$manifest = Test-ModuleManifest (Join-Path $stage 'PowerProc.psd1')
$version = $manifest.Version
$zip = Join-Path $out "PowerProc-$version.zip"
if (Test-Path $zip) { [IO.File]::Delete($zip) }
Compress-Archive -Path $stage -DestinationPath $zip
Write-Host "Staged module : $stage" -ForegroundColor Green
Write-Host "Release zip   : $zip" -ForegroundColor Green

if ($Exe) {
    $exeOut = Join-Path $out 'exe'
    & dotnet publish (Join-Path $root 'src\PowerProc.Cli\PowerProc.Cli.csproj') -c Release -o $exeOut -nologo -v q
    if ($LASTEXITCODE -ne 0) { throw "Publishing pp.exe failed ($LASTEXITCODE)" }
    Write-Host "Single file   : $(Join-Path $exeOut 'pp.exe')" -ForegroundColor Green
}

if ($Publish) {
    $p = @{ Path = $stage; Repository = $Repository }
    if ($ApiKey) { $p.ApiKey = $ApiKey }
    Publish-PSResource @p
    Write-Host "Published PowerProc $version to $Repository" -ForegroundColor Green
}
