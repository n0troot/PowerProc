<#
.SYNOPSIS
    Installs PowerProc permanently so its commands and aliases (pp, ppps, pptree, ppwatch) work in
    every PowerShell session without Import-Module.
.DESCRIPTION
    Copies the module into a folder on $env:PSModulePath (versioned: PowerProc\<version>), where
    PowerShell's module auto-loading finds it. The source is, in order:
      -FromRelease : the latest GitHub release zip (uses gh when available, so private repos work)
                     (automatic when the script isn't run from a checkout, e.g. piped from the web)
      otherwise    : this checkout, building the engine first if needed (needs the .NET SDK)
.PARAMETER Scope
    CurrentUser (default): Documents\PowerShell\Modules, no admin needed.
    AllUsers: $env:ProgramFiles\PowerShell\Modules, needs an elevated shell.
.EXAMPLE
    ./install.ps1
.EXAMPLE
    ./install.ps1 -Scope AllUsers
.EXAMPLE
    ./install.ps1 -Uninstall
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateSet('CurrentUser', 'AllUsers')]
    [string] $Scope = 'CurrentUser',
    [switch] $FromRelease,
    [string] $Repo = 'n0troot/PowerProc',
    [switch] $Uninstall
)
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSVersion -lt [version]'7.4') { throw 'PowerProc needs PowerShell 7.4 or later (pwsh).' }
# Run from the web (not a checkout): install the latest GitHub release.
if (-not $PSScriptRoot -or -not (Test-Path (Join-Path $PSScriptRoot 'tools\Build-Package.ps1'))) { $FromRelease = $true }

$modules = if ($Scope -eq 'AllUsers') {
    Join-Path $env:ProgramFiles 'PowerShell\Modules'
} else {
    Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'PowerShell\Modules'
}
if ($Scope -eq 'AllUsers') {
    $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators')
    if (-not $admin) { throw '-Scope AllUsers needs an elevated PowerShell.' }
}
$target = Join-Path $modules 'PowerProc'

if (Get-Module PowerProc) {
    Write-Warning 'PowerProc is loaded in this session; its engine DLL is locked here. Run this from a fresh PowerShell.'
}

if ($Uninstall) {
    if (-not (Test-Path $target)) { Write-Host "PowerProc is not installed in $modules"; return }
    if ($PSCmdlet.ShouldProcess($target, 'Remove PowerProc')) {
        Remove-Item -LiteralPath $target -Recurse -Force
        Write-Host "Removed $target" -ForegroundColor Green
    }
    return
}

# --- get a staged module folder -------------------------------------------------------------------
$work = Join-Path ([IO.Path]::GetTempPath()) "powerproc-install-$([guid]::NewGuid().ToString('n'))"
New-Item -ItemType Directory $work -WhatIf:$false | Out-Null
try {
    if ($FromRelease) {
        $gh = Get-Command gh -ErrorAction SilentlyContinue
        if (-not $gh -and (Test-Path "$env:LOCALAPPDATA\Programs\gh\bin\gh.exe")) { $gh = Get-Command "$env:LOCALAPPDATA\Programs\gh\bin\gh.exe" }
        if ($gh) {
            & $gh release download --repo $Repo --pattern 'PowerProc-*.zip' --dir $work
            if ($LASTEXITCODE -ne 0) { throw "gh release download failed ($LASTEXITCODE)" }
        }
        else {
            $rel = Invoke-RestMethod "https://api.github.com/repos/$Repo/releases/latest"
            $asset = $rel.assets | Where-Object name -like 'PowerProc-*.zip' | Select-Object -First 1
            if (-not $asset) { throw "No PowerProc-*.zip asset on the latest release of $Repo" }
            Invoke-WebRequest $asset.browser_download_url -OutFile (Join-Path $work $asset.name)
        }
        $zip = Get-ChildItem $work -Filter 'PowerProc-*.zip' | Select-Object -First 1
        Expand-Archive $zip.FullName -DestinationPath $work
        $staged = Join-Path $work 'PowerProc'
    }
    else {
        $package = Join-Path $PSScriptRoot 'tools\Build-Package.ps1'
        if (-not (Test-Path $package)) { throw 'Run install.ps1 from a PowerProc checkout, or use -FromRelease.' }
        $engine = Join-Path $PSScriptRoot 'module\PowerProc\bin\PowerProc.Engine.dll'
        & $package -SkipBuild:(Test-Path $engine) | Out-Null
        $staged = Join-Path $PSScriptRoot 'out\PowerProc'
    }

    $version = (Import-PowerShellDataFile (Join-Path $staged 'PowerProc.psd1')).ModuleVersion
    $dest = Join-Path $target $version
    if ($PSCmdlet.ShouldProcess($dest, "Install PowerProc $version")) {
        if (Test-Path $dest) {
            try { Remove-Item -LiteralPath $dest -Recurse -Force }
            catch { throw "Can't replace $dest; close PowerShell windows that use PowerProc and retry. ($($_.Exception.Message))" }
        }
        New-Item -ItemType Directory -Force $dest | Out-Null
        Copy-Item (Join-Path $staged '*') $dest -Recurse -Force
        # Downloaded files carry Mark-of-the-Web; local installs shouldn't trip execution policy.
        Get-ChildItem $dest -Recurse -File | Unblock-File
    }
}
finally {
    [IO.Directory]::Delete($work, $true)
}

# --- verify in a fresh process: commands and aliases must auto-load ---------------------------------
if ($WhatIfPreference) { return }
$check = pwsh -NoProfile -Command "(Get-Command pp, ppwatch, Get-PpProcess -ErrorAction Stop | ForEach-Object Name) -join ', '" 2>&1
if ($LASTEXITCODE -eq 0) {
    Write-Host "Installed PowerProc $version to $dest" -ForegroundColor Green
    Write-Host "Auto-loads in every session: $check" -ForegroundColor Green
    if ($dest -like '*OneDrive*') { Write-Warning 'Your Documents folder is synced by OneDrive, so the module is too. Use -Scope AllUsers to keep it local.' }
}
else {
    Write-Warning "Installed to $dest, but a fresh session could not find the commands: $check"
}
