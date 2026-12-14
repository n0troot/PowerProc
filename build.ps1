#Requires -Version 7.4
<#
.SYNOPSIS
    Builds the PowerProc engine into module\PowerProc\bin and optionally runs the tests.
.EXAMPLE
    ./build.ps1
.EXAMPLE
    ./build.ps1 -Test
#>
[CmdletBinding()]
param(
    [ValidateSet('Release', 'Debug')]
    [string] $Configuration = 'Release',
    [switch] $Test
)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$project = Join-Path $root 'src\PowerProc.Engine\PowerProc.Engine.csproj'
$bin = Join-Path $root 'module\PowerProc\bin'

if (-not (Get-Command dotnet -ErrorAction SilentlyContinue)) {
    throw 'The .NET SDK (8.0 or later) is required: https://dot.net'
}

# A loaded engine DLL is locked by the PowerShell process that imported it.
$dll = Join-Path $bin 'PowerProc.Engine.dll'
if ((Test-Path $dll) -and ([AppDomain]::CurrentDomain.GetAssemblies() | Where-Object { $_.Location -eq $dll })) {
    throw "PowerProc is loaded in this session and its DLL is locked. Build from a new PowerShell window."
}

dotnet build $project -c $Configuration -nologo -v minimal
if ($LASTEXITCODE -ne 0) { throw "dotnet build failed ($LASTEXITCODE)" }
Write-Host "Engine built: $dll" -ForegroundColor Green

if ($Test) {
    $pester = Get-Module -ListAvailable Pester | Where-Object Version -ge '5.0' | Sort-Object Version -Descending | Select-Object -First 1
    if (-not $pester) { throw 'Pester 5 is required for -Test: Install-Module Pester -Scope CurrentUser' }
    # Tests import the module, which locks the DLL, so run them in a child process.
    pwsh -NoProfile -Command "Import-Module Pester -MinimumVersion 5.0; `$c = New-PesterConfiguration; `$c.Run.Path = '$root\tests'; `$c.Output.Verbosity = 'Detailed'; `$c.Run.Exit = `$true; Invoke-Pester -Configuration `$c"
    if ($LASTEXITCODE -ne 0) { throw "Tests failed ($LASTEXITCODE)" }
}
