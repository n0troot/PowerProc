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

    It also installs pp.exe, the standalone single-file version (live UI, kill, trace, stacks, dumps)
    for cmd and other shells, and asks whether to add its folder to PATH.
.PARAMETER Scope
    CurrentUser (default): Documents\PowerShell\Modules and %LOCALAPPDATA%\Programs\PowerProc, no admin needed.
    AllUsers: $env:ProgramFiles\PowerShell\Modules and $env:ProgramFiles\PowerProc, needs an elevated shell.
.PARAMETER AddToPath
    Add pp.exe's folder to PATH (user PATH, or machine PATH with -Scope AllUsers) without asking.
.PARAMETER NoPath
    Don't add pp.exe to PATH and don't ask.
.PARAMETER NoExe
    Install only the PowerShell module, not pp.exe.
.EXAMPLE
    ./install.ps1
.EXAMPLE
    ./install.ps1 -Scope AllUsers -AddToPath
.EXAMPLE
    ./install.ps1 -Uninstall
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateSet('CurrentUser', 'AllUsers')]
    [string] $Scope = 'CurrentUser',
    [switch] $FromRelease,
    [string] $Repo = 'n0troot/PowerProc',
    [switch] $AddToPath,
    [switch] $NoPath,
    [switch] $NoExe,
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
$exeDir = if ($Scope -eq 'AllUsers') { Join-Path $env:ProgramFiles 'PowerProc' } else { Join-Path $env:LOCALAPPDATA 'Programs\PowerProc' }
$pathScope = if ($Scope -eq 'AllUsers') { 'Machine' } else { 'User' }

function Get-PathEntries {
    @(([Environment]::GetEnvironmentVariable('Path', $pathScope) ?? '') -split ';' | Where-Object { $_ })
}
function Set-PathEntries([string[]] $Entries) {
    [Environment]::SetEnvironmentVariable('Path', ($Entries -join ';'), $pathScope)
}

if (Get-Module PowerProc) {
    Write-Warning 'PowerProc is loaded in this session; its engine DLL is locked here. Run this from a fresh PowerShell.'
}

if ($Uninstall) {
    if (Test-Path $target) {
        if ($PSCmdlet.ShouldProcess($target, 'Remove PowerProc')) {
            Remove-Item -LiteralPath $target -Recurse -Force
            Write-Host "Removed $target" -ForegroundColor Green
        }
    }
    else { Write-Host "The PowerProc module is not installed in $modules" }
    if (Test-Path $exeDir) {
        if ($PSCmdlet.ShouldProcess($exeDir, 'Remove pp.exe')) {
            Remove-Item -LiteralPath $exeDir -Recurse -Force
            Write-Host "Removed $exeDir" -ForegroundColor Green
        }
    }
    $entries = Get-PathEntries
    if ($entries -contains $exeDir -and $PSCmdlet.ShouldProcess("$pathScope PATH", "Remove $exeDir")) {
        Set-PathEntries ($entries | Where-Object { $_ -ne $exeDir })
        Write-Host "Removed $exeDir from the $($pathScope.ToLower()) PATH" -ForegroundColor Green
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
            if (-not $NoExe) { & $gh release download --repo $Repo --pattern 'pp.exe' --dir $work 2>$null }
        }
        else {
            $rel = Invoke-RestMethod "https://api.github.com/repos/$Repo/releases/latest"
            $asset = $rel.assets | Where-Object name -like 'PowerProc-*.zip' | Select-Object -First 1
            if (-not $asset) { throw "No PowerProc-*.zip asset on the latest release of $Repo" }
            Invoke-WebRequest $asset.browser_download_url -OutFile (Join-Path $work $asset.name)
            $exeAsset = $rel.assets | Where-Object name -eq 'pp.exe' | Select-Object -First 1
            if ($exeAsset -and -not $NoExe) { Invoke-WebRequest $exeAsset.browser_download_url -OutFile (Join-Path $work 'pp.exe') }
        }
        $zip = Get-ChildItem $work -Filter 'PowerProc-*.zip' | Select-Object -First 1
        Expand-Archive $zip.FullName -DestinationPath $work -WhatIf:$false
        $staged = Join-Path $work 'PowerProc'
        $exe = Join-Path $work 'pp.exe'
    }
    else {
        $package = Join-Path $PSScriptRoot 'tools\Build-Package.ps1'
        if (-not (Test-Path $package)) { throw 'Run install.ps1 from a PowerProc checkout, or use -FromRelease.' }
        $engine = Join-Path $PSScriptRoot 'module\PowerProc\bin\PowerProc.Engine.dll'
        $exe = Join-Path $PSScriptRoot 'out\exe\pp.exe'
        & $package -SkipBuild:(Test-Path $engine) -Exe:(-not $NoExe -and -not (Test-Path $exe)) | Out-Null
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

    # --- pp.exe ------------------------------------------------------------------------------------
    $exeInstalled = $false
    if (-not $NoExe) {
        if (-not (Test-Path $exe)) {
            Write-Warning 'pp.exe is not available (no release asset, or it could not be built); installing the module only.'
        }
        elseif ($PSCmdlet.ShouldProcess($exeDir, 'Install pp.exe')) {
            New-Item -ItemType Directory -Force $exeDir | Out-Null
            try { Copy-Item $exe (Join-Path $exeDir 'pp.exe') -Force }
            catch { throw "Can't replace $exeDir\pp.exe; close running pp.exe windows and retry. ($($_.Exception.Message))" }
            Unblock-File (Join-Path $exeDir 'pp.exe')
            $exeInstalled = $true
        }
    }
}
finally {
    [IO.Directory]::Delete($work, $true)
}

if ($exeInstalled -and -not $WhatIfPreference) {
    Write-Host "Installed pp.exe to $exeDir" -ForegroundColor Green
    $entries = Get-PathEntries
    if ($entries -contains $exeDir) {
        Write-Host "pp.exe is already on the $($pathScope.ToLower()) PATH." -ForegroundColor Green
    }
    elseif (-not $NoPath) {
        $add = [bool]$AddToPath
        if (-not $add -and -not [Console]::IsInputRedirected) {
            $choice = $Host.UI.PromptForChoice('Add pp.exe to PATH?',
                "Adds $exeDir to your $($pathScope.ToLower()) PATH so 'pp' works in cmd, Windows Terminal and other shells. (In PowerShell the module's pp alias is used either way.)",
                [System.Management.Automation.Host.ChoiceDescription[]]@('&Yes', '&No'), 0)
            $add = $choice -eq 0
        }
        if ($add) {
            Set-PathEntries (@($entries) + $exeDir)
            $env:Path = "$env:Path;$exeDir"
            Write-Host "Added $exeDir to the $($pathScope.ToLower()) PATH. New terminals pick it up." -ForegroundColor Green
        }
        else {
            Write-Host "Not added to PATH. Run it as `"$exeDir\pp.exe`", or rerun with -AddToPath." -ForegroundColor DarkGray
        }
    }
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
