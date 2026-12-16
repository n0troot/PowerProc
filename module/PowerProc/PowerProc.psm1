#Requires -Version 7.4
Set-StrictMode -Version 3.0

$script:EnginePath = Join-Path $PSScriptRoot 'bin\PowerProc.Engine.dll'
if (-not ('PowerProc.ProcessProvider' -as [type])) {
    if (-not (Test-Path -LiteralPath $script:EnginePath)) {
        throw "The PowerProc engine is not built. Run build.ps1 from the repository root first."
    }
    Add-Type -LiteralPath $script:EnginePath
}
# .NET can't unload an assembly: a session that imported an older PowerProc keeps its old engine.
if (-not ('PowerProc.Tracing.BootTrace' -as [type])) {
    throw 'An older PowerProc engine is already loaded in this PowerShell session, and .NET cannot unload it. Open a new PowerShell window to use the updated PowerProc.'
}

$script:Provider = [PowerProc.ProcessProvider]::new()
$script:LastSample = [datetime]::MinValue
$script:SignatureCache = @{}

# Stop this session's ETW traces if the module is removed (they also stop on process exit).
$ExecutionContext.SessionState.Module.OnRemove = { [PowerProc.Tracing.EtwSessions]::StopAllOwned() }

#region helpers

function Test-PpElevated {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    try { ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
    finally { $id.Dispose() }
}

function Assert-PpElevated([string] $What) {
    if (-not (Test-PpElevated)) {
        $ex = [UnauthorizedAccessException]::new("$What uses kernel ETW providers and needs an elevated PowerShell (Run as Administrator).")
        throw [Management.Automation.ErrorRecord]::new($ex, 'ElevationRequired', 'PermissionDenied', $null)
    }
}

# Refreshes the shared snapshot. CPU % needs two samples, so a stale provider is sampled twice.
function Update-PpSnapshot([int] $SampleMilliseconds = 300) {
    $age = ([datetime]::Now - $script:LastSample).TotalSeconds
    if ($age -gt 10 -and $SampleMilliseconds -gt 0) {
        $null = $script:Provider.Refresh($true)
        Start-Sleep -Milliseconds $SampleMilliseconds
    }
    $null = $script:Provider.Refresh($true)
    $script:LastSample = [datetime]::Now
    $script:Provider.Processes
}

# "chrome" matches chrome.exe; wildcards are honored.
function Test-PpName([string] $Value, [string[]] $Pattern) {
    foreach ($p in $Pattern) {
        if ($Value -like $p -or $Value -like "$p.exe") { return $true }
    }
    $false
}

function Resolve-PpTarget {
    param([int[]] $Id, [string[]] $Name)
    $procs = Update-PpSnapshot 0
    if ($Id) {
        foreach ($i in $Id) {
            $p = $script:Provider.Get($i)
            if ($p) { $p } else { Write-Error -Message "No process with ID $i." -Category ObjectNotFound -TargetObject $i }
        }
    }
    if ($Name) {
        $hits = @($procs | Where-Object { Test-PpName $_.Name $Name })
        if (-not $hits) { Write-Error -Message "No process named '$($Name -join "', '")'." -Category ObjectNotFound -TargetObject $Name }
        $hits
    }
}

function Write-PpActionResult([PowerProc.ActionResult] $Result, [switch] $PassThru) {
    if (-not $Result.Success) {
        $category = if ($Result.Message -like 'Blocked:*') { 'PermissionDenied' } else { 'InvalidOperation' }
        Write-Error -Message "$($Result.Action) $($Result.Name) ($($Result.ProcessId)): $($Result.Message)" -Category $category -TargetObject $Result
    }
    elseif ($PassThru) { $Result }
}

function Get-PpSignature([string] $Path) {
    if (-not $Path) { return $null }
    if (-not $script:SignatureCache.ContainsKey($Path)) {
        $sig = try { Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop } catch { $null }
        $script:SignatureCache[$Path] = if ($sig) {
            [pscustomobject]@{
                Status = [string]$sig.Status
                Signer = if ($sig.SignerCertificate) { $sig.SignerCertificate.GetNameInfo('SimpleName', $false) } else { $null }
            }
        } else { [pscustomobject]@{ Status = 'Unknown'; Signer = $null } }
    }
    $script:SignatureCache[$Path]
}

#endregion

#region live UI

<#
.SYNOPSIS
    Opens the full-screen live task manager: processes, services, network, live activity and system graphs.
.DESCRIPTION
    Views: Processes (tree, CPU/memory/I/O, kill/suspend/priority), Services, Network (connections with
    host names), Activity (live file/registry/network/DNS/process events; needs admin) and
    System (CPU, per-core, memory, I/O and network graphs). Press F1 inside for keys.
.EXAMPLE
    Show-PowerProc
.EXAMPLE
    Show-PowerProc -View Activity -ActivityProcessId (Get-Process code).Id
.EXAMPLE
    pp -Id $PID     # open straight into this process's details
#>
function Show-PowerProc {
    [CmdletBinding()]
    param(
        [ValidateSet('Processes', 'Services', 'Network', 'Activity', 'System')]
        [string] $View = 'Processes',
        [ValidateRange(250, 10000)]
        [int] $RefreshInterval = 1000,
        [string] $Filter,
        [Alias('ProcessId')]
        [int] $Id,
        [switch] $Flat,
        [int] $ActivityProcessId,
        # Open a saved .etl trace in the Activity view instead of tracing live.
        [Alias('Path')]
        [string] $TraceFile,
        # Activity view: capture call stacks from the start (toggle with k inside).
        [switch] $Stack
    )
    $o = [PowerProc.Tui.PowerProcOptions]::new()
    $o.StartView = $View
    $o.RefreshMilliseconds = $RefreshInterval
    $o.Filter = $Filter
    $o.Tree = -not $Flat
    $o.Stacks = [bool]$Stack
    if ($PSBoundParameters.ContainsKey('Id')) { $o.ProcessId = $Id }
    if ($PSBoundParameters.ContainsKey('ActivityProcessId')) { $o.ActivityProcessId = $ActivityProcessId; $o.StartView = 'Activity' }
    if ($TraceFile) {
        $o.TraceFile = (Resolve-Path -LiteralPath $TraceFile -ErrorAction Stop).ProviderPath
        $o.StartView = 'Activity'
    }
    [PowerProc.Tui.PowerProcApp]::Run($o)
}

#endregion

#region processes

<#
.SYNOPSIS
    Gets processes with System Informer-level detail: CPU %, memory, I/O rates, user, integrity,
    elevation, protection, architecture, command line, services hosted.
.PARAMETER Name
    Process names; "chrome" matches chrome.exe. Wildcards allowed.
.PARAMETER SampleMilliseconds
    CPU and I/O rates need two snapshots. When the last snapshot is older than 10 s, this is the gap
    between them. Repeated calls reuse the previous snapshot.
.EXAMPLE
    Get-PpProcess | Sort-Object CpuPercent -Descending | Select-Object -First 10
.EXAMPLE
    Get-PpProcess -CommandLine '*--type=renderer*'
.EXAMPLE
    Get-PpProcess svchost | Where-Object Services -contains 'Dnscache'
#>
function Get-PpProcess {
    [CmdletBinding(DefaultParameterSetName = 'Name')]
    [OutputType([PowerProc.ProcessInfo])]
    param(
        [Parameter(Position = 0, ParameterSetName = 'Name')]
        [SupportsWildcards()]
        [string[]] $Name,

        [Parameter(Mandatory, ParameterSetName = 'Id', ValueFromPipelineByPropertyName)]
        [Alias('ProcessId', 'PID')]
        [int[]] $Id,

        [SupportsWildcards()]
        [string] $User,

        [SupportsWildcards()]
        [string] $CommandLine,

        [switch] $ServiceHost,
        [switch] $Suspended,
        [switch] $Elevated,

        [ValidateRange(0, 10000)]
        [int] $SampleMilliseconds = 300
    )
    begin { $procs = Update-PpSnapshot $SampleMilliseconds }
    process {
        $result = $procs
        if ($PSCmdlet.ParameterSetName -eq 'Id') { $result = $result | Where-Object { $_.Id -in $Id } }
        elseif ($Name) { $result = $result | Where-Object { Test-PpName $_.Name $Name } }
        if ($User) { $result = $result | Where-Object { $_.UserName -like $User -or ($_.UserName -and ($_.UserName -split '\\')[-1] -like $User) } }
        if ($CommandLine) { $result = $result | Where-Object { $_.CommandLine -like $CommandLine } }
        if ($ServiceHost) { $result = $result | Where-Object IsService }
        if ($Suspended) { $result = $result | Where-Object IsSuspended }
        if ($Elevated) { $result = $result | Where-Object { $_.IsElevated -eq $true } }
        $result
    }
}

<#
.SYNOPSIS
    Shows processes as a parent/child tree.
.EXAMPLE
    Get-PpProcessTree
.EXAMPLE
    Get-PpProcessTree -Id $PID       # this shell and everything it started
.EXAMPLE
    Get-PpProcessTree explorer
#>
function Get-PpProcessTree {
    [CmdletBinding()]
    [OutputType([PowerProc.ProcessTreeNode])]
    param(
        [Parameter(Position = 0)]
        [SupportsWildcards()]
        [string[]] $Name,

        [Alias('ProcessId', 'PID')]
        [int] $Id,

        [ValidateRange(0, 10000)]
        [int] $SampleMilliseconds = 300
    )
    $procs = Update-PpSnapshot $SampleMilliseconds
    $subset = $procs
    if ($PSBoundParameters.ContainsKey('Id')) {
        $root = $script:Provider.Get($Id)
        if (-not $root) { Write-Error -Message "No process with ID $Id." -Category ObjectNotFound; return }
        $subset = @($root) + @($script:Provider.GetDescendants($Id))
    }
    elseif ($Name) {
        $seen = [Collections.Generic.HashSet[int]]::new()
        $subset = foreach ($p in $procs | Where-Object { Test-PpName $_.Name $Name }) {
            foreach ($q in @($p) + @($script:Provider.GetDescendants($p.Id))) { if ($seen.Add($q.Id)) { $q } }
        }
    }
    [PowerProc.ProcessTree]::Build([PowerProc.ProcessInfo[]]@($subset), $null, $null)
}

<#
.SYNOPSIS
    Gets the threads of a process with CPU %, state, wait reason and start address (module+offset).
.EXAMPLE
    Get-PpThread -Id $PID | Sort-Object CpuPercent -Descending
.EXAMPLE
    Get-PpProcess devenv | Get-PpThread
#>
function Get-PpThread {
    [CmdletBinding()]
    [OutputType([PowerProc.ThreadInfo])]
    param(
        [Parameter(Mandatory, Position = 0, ValueFromPipelineByPropertyName)]
        [Alias('ProcessId', 'PID')]
        [int[]] $Id,
        [switch] $NoSymbols
    )
    begin { $null = Update-PpSnapshot 300 }
    process {
        foreach ($i in $Id) {
            $p = $script:Provider.Get($i)
            if (-not $p) { Write-Error -Message "No process with ID $i." -Category ObjectNotFound -TargetObject $i; continue }
            $mods = $null
            if (-not $NoSymbols) { try { $mods = [PowerProc.ProcessMemory]::GetModules($i) } catch { } }
            foreach ($t in $p.Threads) {
                $t.StartSymbol = if ($NoSymbols) { [PowerProc.ProcessMemory]::ResolveAddress($t.Win32StartAddress, $mods) }
                else { [PowerProc.Symbols.SymbolResolver]::Describe($t.Win32StartAddress, $mods, $true) }
                $t
            }
        }
    }
}

<#
.SYNOPSIS
    Gets the modules (DLLs) loaded in a process, optionally checking their Authenticode signatures.
.EXAMPLE
    Get-PpModule -Id $PID -Name *clr*
.EXAMPLE
    Get-PpProcess notepad | Get-PpModule -UnsignedOnly
#>
function Get-PpModule {
    [CmdletBinding()]
    [OutputType([PowerProc.ModuleInfo])]
    param(
        [Parameter(Mandatory, Position = 0, ValueFromPipelineByPropertyName)]
        [Alias('ProcessId', 'PID')]
        [int[]] $Id,

        [SupportsWildcards()]
        [string] $Name,

        [switch] $VerifySignature,
        [switch] $UnsignedOnly
    )
    process {
        foreach ($i in $Id) {
            try { $mods = [PowerProc.ProcessMemory]::GetModules($i) }
            catch { Write-Error -Message "Process ${i}: $($_.Exception.InnerException.Message ?? $_.Exception.Message)" -Category ReadError -TargetObject $i; continue }
            foreach ($m in $mods) {
                if ($Name -and $m.Name -notlike $Name) { continue }
                if ($VerifySignature -or $UnsignedOnly) {
                    $sig = Get-PpSignature $m.Path
                    if ($UnsignedOnly -and $sig.Status -eq 'Valid') { continue }
                    $m | Add-Member -NotePropertyName Signature -NotePropertyValue $sig.Status -Force
                    $m | Add-Member -NotePropertyName Signer -NotePropertyValue $sig.Signer -Force
                }
                $m
            }
        }
    }
}

<#
.SYNOPSIS
    Gets the open handles of a process (files, registry keys, processes, threads, events, sections...).
.DESCRIPTION
    Unnamed handles are hidden unless -IncludeUnnamed is given. Handle names of credential stores and
    security products are never resolved.
.EXAMPLE
    Get-PpHandle -Id $PID -Type File
.EXAMPLE
    Get-PpHandle -Id (Get-Process code).Id -Name '*\.git\*'
#>
function Get-PpHandle {
    [CmdletBinding()]
    [OutputType([PowerProc.HandleInfo])]
    param(
        [Parameter(Mandatory, Position = 0, ValueFromPipelineByPropertyName)]
        [Alias('ProcessId', 'PID')]
        [int[]] $Id,

        [ArgumentCompleter({ param($c, $p, $w) 'File', 'Key', 'Process', 'Thread', 'Event', 'Mutant', 'Section', 'Semaphore', 'ALPC Port', 'Directory', 'Token', 'Desktop', 'WindowStation', 'Job', 'Timer' | Where-Object { $_ -like "$w*" } })]
        [string] $Type,

        [SupportsWildcards()]
        [string] $Name,

        [switch] $IncludeUnnamed
    )
    process {
        foreach ($i in $Id) {
            $p = Get-Process -Id $i -ErrorAction SilentlyContinue
            if ($p -and [PowerProc.ProcessGuard]::IsSensitive("$($p.ProcessName).exe")) {
                Write-Warning "$($p.ProcessName) is a credential store or security product: handle names are not resolved."
            }
            try { $handles = [PowerProc.HandleQuery]::GetHandles($i, $true, $(if ($Type) { $Type } else { $null })) }
            catch { Write-Error -Message "Process ${i}: $($_.Exception.Message)" -Category ReadError -TargetObject $i; continue }
            foreach ($h in $handles) {
                if (-not $IncludeUnnamed -and -not $h.Name) { continue }
                if ($Name -and $h.Name -notlike $Name) { continue }
                $h
            }
        }
    }
}

<#
.SYNOPSIS
    Finds which processes have a file, folder or registry key open (or a DLL loaded) — "who is locking this file?".
.EXAMPLE
    Find-PpHandle C:\temp\report.xlsx
.EXAMPLE
    Find-PpHandle 'node_modules' -Type File | Group-Object ProcessName
.EXAMPLE
    Find-PpHandle 'Software\Microsoft\Office' -Type Key
#>
function Find-PpHandle {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)]
        [string] $Name,

        [ValidateSet('File', 'Key', 'Process', 'Thread', 'Section', 'Mutant', 'Event', 'Directory', 'ALPC Port')]
        [string] $Type,

        [switch] $IncludeModules
    )
    if (-not (Test-PpElevated)) { Write-Warning 'Not elevated: handles of other users'' and system processes cannot be read.' }
    $wild = $Name.IndexOfAny([char[]]'*?') -ge 0
    # Name resolution is per object type; files and keys are what people look for.
    $types = if ($Type) { @($Type) } else { @('File', 'Key') }
    $handles = foreach ($t in $types) { [PowerProc.HandleQuery]::GetHandles($null, $true, $t) }
    foreach ($h in $handles) {
        if (-not $h.Name) { continue }
        $hit = if ($wild) { $h.Name -like $Name } else { $h.Name.IndexOf($Name, [StringComparison]::OrdinalIgnoreCase) -ge 0 }
        if ($hit) { $h }
    }
    if ($IncludeModules -or (-not $Type -and $Name -match '\.(dll|exe|sys|ocx|cpl|drv)$')) {
        foreach ($p in (Update-PpSnapshot 0)) {
            if ($p.Id -le 4 -or [PowerProc.ProcessGuard]::IsSensitive($p.Name)) { continue }
            $mods = try { [PowerProc.ProcessMemory]::GetModules($p.Id) } catch { continue }
            foreach ($m in $mods) {
                $hit = if ($wild) { $m.Path -like $Name } else { $m.Path -and $m.Path.IndexOf($Name, [StringComparison]::OrdinalIgnoreCase) -ge 0 }
                if ($hit) {
                    [pscustomobject]@{
                        PSTypeName  = 'PowerProc.HandleInfo'
                        ProcessId   = $p.Id
                        ProcessName = $p.Name
                        HandleHex   = $m.BaseAddressHex
                        Type        = 'DLL'
                        Name        = $m.Path
                    }
                }
            }
        }
    }
}

<#
.SYNOPSIS
    Lists the virtual memory regions of a process: type, protection, state and mapped file.
.EXAMPLE
    Get-PpMemoryRegion -Id 1234 -Suspicious     # private executable or RWX memory
#>
function Get-PpMemoryRegion {
    [CmdletBinding()]
    [OutputType([PowerProc.MemoryRegion])]
    param(
        [Parameter(Mandatory, Position = 0, ValueFromPipelineByPropertyName)]
        [Alias('ProcessId', 'PID')]
        [int[]] $Id,

        [ValidateSet('Image', 'Mapped', 'Private')]
        [string] $Type,

        [switch] $Executable,
        [switch] $Writable,
        [switch] $Suspicious,
        [switch] $IncludeFree
    )
    process {
        foreach ($i in $Id) {
            try { $regions = [PowerProc.ProcessMemory]::GetMemoryRegions($i, [bool]$IncludeFree) }
            catch { Write-Error -Message "Process ${i}: $($_.Exception.InnerException.Message ?? $_.Exception.Message)" -Category ReadError -TargetObject $i; continue }
            foreach ($r in $regions) {
                if ($Type -and $r.Type -ne $Type) { continue }
                if ($Executable -and -not $r.IsExecutable) { continue }
                if ($Writable -and -not $r.IsWritable) { continue }
                if ($Suspicious -and -not (($r.Type -eq 'Private' -and $r.IsExecutable) -or $r.Protection -like 'RWX*')) { continue }
                $r
            }
        }
    }
}

<#
.SYNOPSIS
    Gets a process token: user, integrity level, elevation, groups and privileges.
.EXAMPLE
    Get-PpToken -Id $PID
.EXAMPLE
    (Get-PpToken -Id $PID).Privileges | Where-Object Enabled
#>
function Get-PpToken {
    [CmdletBinding()]
    [OutputType([PowerProc.TokenInfo])]
    param(
        [Parameter(Mandatory, Position = 0, ValueFromPipelineByPropertyName)]
        [Alias('ProcessId', 'PID')]
        [int[]] $Id
    )
    process {
        foreach ($i in $Id) {
            try {
                $t = [PowerProc.ProcessInspector]::GetToken($i)
                $t.ProcessName = (Get-Process -Id $i -ErrorAction SilentlyContinue).ProcessName
                $t
            }
            catch { Write-Error -Message "Process ${i}: $($_.Exception.InnerException.Message ?? $_.Exception.Message)" -Category ReadError -TargetObject $i }
        }
    }
}

<#
.SYNOPSIS
    Gets TCP and UDP endpoints with their owning process, like netstat -ano but with names.
.EXAMPLE
    Get-PpConnection -State Established -ResolveHostName
.EXAMPLE
    Get-PpConnection -LocalPort 443, 8080 -State Listen
#>
function Get-PpConnection {
    [CmdletBinding()]
    [OutputType([PowerProc.ConnectionInfo])]
    param(
        [Parameter(Position = 0)]
        [SupportsWildcards()]
        [string[]] $ProcessName,

        [Alias('PID')]
        [int[]] $ProcessId,

        [ValidateSet('Listen', 'Established', 'TimeWait', 'CloseWait', 'SynSent', 'SynReceived', 'FinWait1', 'FinWait2', 'LastAck', 'Closing', 'Closed')]
        [string[]] $State,

        [ValidateSet('TCP', 'UDP')]
        [string] $Protocol,

        [int[]] $LocalPort,
        [int[]] $RemotePort,
        [switch] $ResolveHostName
    )
    $names = @{}
    foreach ($p in [PowerProc.ProcessProvider]::new().Refresh($false)) { $names[$p.Id] = $p.Name }
    $conns = [PowerProc.NetworkQuery]::GetConnections($Protocol -ne 'UDP', $Protocol -ne 'TCP')
    $conns = foreach ($c in $conns) {
        $c.ProcessName = $names[$c.ProcessId]
        if ($ProcessName -and -not (Test-PpName $c.ProcessName $ProcessName)) { continue }
        if ($ProcessId -and $c.ProcessId -notin $ProcessId) { continue }
        if ($State -and $c.State -notin $State) { continue }
        if ($LocalPort -and $c.LocalPort -notin $LocalPort) { continue }
        if ($RemotePort -and $c.RemotePort -notin $RemotePort) { continue }
        $c
    }
    if ($ResolveHostName) {
        foreach ($c in $conns) { $null = [PowerProc.HostNames]::Get($c.RemoteAddress, $true) }
        $deadline = [datetime]::Now.AddSeconds(3)
        do {
            $pending = @($conns | Where-Object { $_.RemoteAddress -and -not ($_.RemoteHost = [PowerProc.HostNames]::Get($_.RemoteAddress, $false)) })
            if ($pending.Count -eq 0) { break }
            Start-Sleep -Milliseconds 150
        } while ([datetime]::Now -lt $deadline)
    }
    else {
        foreach ($c in $conns) { $c.RemoteHost = [PowerProc.HostNames]::Get($c.RemoteAddress, $false) }
    }
    $conns
}

<#
.SYNOPSIS
    Gets Win32 services with state, start type, account, binary path and hosting process.
.EXAMPLE
    Get-PpService -Running | Group-Object ProcessId | Sort-Object Count -Descending
#>
function Get-PpService {
    [CmdletBinding()]
    [OutputType([PowerProc.ServiceInfo])]
    param(
        [Parameter(Position = 0)]
        [SupportsWildcards()]
        [string[]] $Name,
        [Alias('PID')]
        [int] $ProcessId,
        [switch] $Running
    )
    $names = @{}
    foreach ($p in [PowerProc.ProcessProvider]::new().Refresh($false)) { $names[$p.Id] = $p.Name }
    foreach ($s in [PowerProc.ServiceQuery]::GetServices($true)) {
        if ($Name -and -not ($Name | Where-Object { $s.Name -like $_ -or $s.DisplayName -like $_ })) { continue }
        if ($Running -and $s.State -ne 'Running') { continue }
        if ($PSBoundParameters.ContainsKey('ProcessId') -and $s.ProcessId -ne $ProcessId) { continue }
        if ($s.ProcessId) { $s.ProcessName = $names[$s.ProcessId] }
        $s
    }
}

<#
.SYNOPSIS
    System-wide CPU (total and per core), memory, commit, I/O and network throughput.
.EXAMPLE
    Get-PpSystem
.EXAMPLE
    (Get-PpSystem).CoreCpuPercent
#>
function Get-PpSystem {
    [CmdletBinding()]
    [OutputType([PowerProc.SystemStats])]
    param([ValidateRange(100, 10000)][int] $SampleMilliseconds = 500)
    $m = [PowerProc.SystemMonitor]::new()
    $null = $m.Sample()
    Start-Sleep -Milliseconds $SampleMilliseconds
    $m.Sample()
}

#endregion

#region process actions

<#
.SYNOPSIS
    Terminates processes, optionally with all their descendants.
.DESCRIPTION
    Asks for confirmation (ConfirmImpact High). Critical Windows processes (csrss, wininit, lsass, ...),
    processes marked critical, and security products are always refused. When the process came from the
    pipeline, its start time is checked so a recycled PID is never hit.
.EXAMPLE
    Stop-PpProcess -Name notepad
.EXAMPLE
    Get-PpProcess node | Stop-PpProcess -Tree -Confirm:$false
#>
function Stop-PpProcess {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High', DefaultParameterSetName = 'Id')]
    [OutputType([PowerProc.ActionResult])]
    param(
        [Parameter(Mandatory, Position = 0, ParameterSetName = 'Id', ValueFromPipelineByPropertyName)]
        [Alias('ProcessId', 'PID')]
        [int[]] $Id,

        [Parameter(Mandatory, ParameterSetName = 'Name')]
        [SupportsWildcards()]
        [string[]] $Name,

        [Parameter(ValueFromPipelineByPropertyName, ParameterSetName = 'Id')]
        [datetime] $StartTime,

        [switch] $Tree,
        [switch] $PassThru
    )
    process {
        foreach ($p in Resolve-PpTarget -Id $Id -Name $Name) {
            $expected = if ($PSBoundParameters.ContainsKey('StartTime') -and @($Id).Count -eq 1) { [Nullable[datetime]]$StartTime } else { [Nullable[datetime]]$p.StartTime }
            $reason = [PowerProc.ProcessGuard]::GetBlockReason($p.Id, 'Terminate', $p)
            if ($reason) {
                Write-Error -Message "Refusing to terminate $($p.Name) ($($p.Id)): $reason." -Category PermissionDenied -TargetObject $p
                continue
            }
            if ($Tree) {
                $kids = @($script:Provider.GetDescendants($p.Id))
                if ($PSCmdlet.ShouldProcess("$($p.Name) ($($p.Id)) and $($kids.Count) descendant(s): $(($kids | Select-Object -First 8 | ForEach-Object { "$($_.Name) ($($_.Id))" }) -join ', ')", 'Terminate process tree')) {
                    foreach ($r in [PowerProc.ProcessActions]::TerminateTree($p.Id, $expected)) { Write-PpActionResult $r -PassThru:$PassThru }
                }
            }
            elseif ($PSCmdlet.ShouldProcess("$($p.Name) ($($p.Id))", 'Terminate process')) {
                Write-PpActionResult ([PowerProc.ProcessActions]::Terminate($p.Id, $expected, 1)) -PassThru:$PassThru
            }
        }
    }
}

<#
.SYNOPSIS
    Finds processes by regex and kills the one you pick (alias pk).
.DESCRIPTION
    The pattern is a case-insensitive regex searched anywhere in the process name, so "edge" finds
    msedge.exe and msedgewebview2.exe. Matches that run under another match are folded into it, because
    killing a tree takes them too.

    One match: asks y/N, then kills it and its children. Several: opens a small picker below the prompt
    (Up/Down to move, Enter to kill, Space to mark several, a to mark all, t to toggle killing the
    whole tree or just the process, Esc to cancel).

    Critical Windows processes, security products and anything hosting this PowerShell session are
    shown as protected and can't be chosen.
.PARAMETER Pattern
    Regex matched against process names (case-insensitive). Text that isn't a valid regex is matched literally.
.PARAMETER MatchCommandLine
    Also match the pattern against each process's command line.
.PARAMETER All
    Kill every match without the picker (asks y/N once unless -Force).
.PARAMETER NoTree
    Kill only the chosen process, not its descendants.
.PARAMETER Force
    Skip the y/N question.
.EXAMPLE
    pk edge
.EXAMPLE
    pk '^node' -All -Force
.EXAMPLE
    pk 'vite|webpack' -MatchCommandLine
#>
function Stop-PpProcessMatch {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    [OutputType([PowerProc.ActionResult])]
    param(
        [Parameter(Mandatory, Position = 0)]
        [string] $Pattern,
        [switch] $MatchCommandLine,
        [switch] $All,
        [switch] $NoTree,
        [switch] $Force,
        [switch] $PassThru
    )
    $opts = [Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant'
    $regex = try { [regex]::new($Pattern, $opts) }
             catch { Write-Verbose "'$Pattern' is not a valid regex; matching it literally."; [regex]::new([regex]::Escape($Pattern), $opts) }

    $null = Update-PpSnapshot 250
    $found = @([PowerProc.Tui.KillPicker]::FindCandidates($script:Provider, $regex, [bool]$MatchCommandLine))
    $killable = @($found | Where-Object CanKill)
    if ($found.Count -eq 0) {
        Write-Error -Message "No process matches /$Pattern/." -Category ObjectNotFound -TargetObject $Pattern
        return
    }
    if ($killable.Count -eq 0) {
        foreach ($c in $found) { Write-Error -Message "Refusing to kill $($c.Name) ($($c.Id)): $($c.BlockReason)." -Category PermissionDenied -TargetObject $c }
        return
    }

    $interactive = -not ([Console]::IsInputRedirected -or [Console]::IsOutputRedirected)
    $tree = -not $NoTree
    if ($WhatIfPreference -or $All -or $killable.Count -eq 1) {
        $targets = $killable
        if (-not ($Force -or $WhatIfPreference)) {
            if (-not $interactive) { throw "Refusing to kill without confirmation in a non-interactive session; add -Force." }
            if ($killable.Count -eq 1) {
                if (-not [PowerProc.Tui.KillPicker]::Confirm($killable[0], $tree)) { return }
            }
            else {
                $list = ($killable | ForEach-Object { $_.ToString() }) -join ', '
                if (-not $PSCmdlet.ShouldContinue("Kill $($killable.Count) process trees: $list", 'Kill all matches')) { return }
            }
        }
    }
    else {
        if (-not $interactive) {
            throw "/$Pattern/ matches $($killable.Count) processes ($(($killable | ForEach-Object { $_.ToString() }) -join ', ')). Use a more specific pattern, or -All."
        }
        $pick = [PowerProc.Tui.KillPicker]::Pick([PowerProc.Tui.KillCandidate[]]$found, $Pattern)
        if (-not $pick) { return }
        $targets = $pick.Targets
        $tree = $pick.Tree -and -not $NoTree
    }

    foreach ($c in $targets) {
        $what = if ($tree -and $c.ChildCount) { "$($c.Name) ($($c.Id)) and $($c.ChildCount) child process(es)" } else { "$($c.Name) ($($c.Id))" }
        if (-not $PSCmdlet.ShouldProcess($what, $(if ($tree) { 'Kill process tree' } else { 'Kill process' }))) { continue }
        # @() around the whole if: an if used as a value unrolls a one-item array to a bare object,
        # and strict mode then rejects .Count on it.
        $results = @(if ($tree) { [PowerProc.ProcessActions]::TerminateTree($c.Id, $c.StartTime) }
                     else { [PowerProc.ProcessActions]::Terminate($c.Id, $c.StartTime, 1) })
        $failed = @($results | Where-Object { -not $_.Success })
        if ($failed.Count -eq 0) {
            $extra = if ($results.Count -gt 1) { " + $($results.Count - 1) child process$(if ($results.Count -gt 2) { 'es' })" } else { '' }
            Write-Host "$($PSStyle.Foreground.Green)✓$($PSStyle.Reset) killed $($PSStyle.Bold)$($c.Name)$($PSStyle.Reset) ($($c.Id))$extra"
        }
        foreach ($r in $failed) { Write-PpActionResult $r }
        if ($PassThru) { $results }
    }
}

<#
.SYNOPSIS
    Suspends (freezes) all threads of a process. Undo with Resume-PpProcess.
.EXAMPLE
    Suspend-PpProcess -Name Teams
#>
function Suspend-PpProcess {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High', DefaultParameterSetName = 'Id')]
    [OutputType([PowerProc.ActionResult])]
    param(
        [Parameter(Mandatory, Position = 0, ParameterSetName = 'Id', ValueFromPipelineByPropertyName)]
        [Alias('ProcessId', 'PID')]
        [int[]] $Id,
        [Parameter(Mandatory, ParameterSetName = 'Name')]
        [SupportsWildcards()]
        [string[]] $Name,
        [switch] $PassThru
    )
    process {
        foreach ($p in Resolve-PpTarget -Id $Id -Name $Name) {
            $reason = [PowerProc.ProcessGuard]::GetBlockReason($p.Id, 'Suspend', $p)
            if ($reason) { Write-Error -Message "Refusing to suspend $($p.Name) ($($p.Id)): $reason." -Category PermissionDenied -TargetObject $p; continue }
            if ($PSCmdlet.ShouldProcess("$($p.Name) ($($p.Id))", 'Suspend process')) {
                Write-PpActionResult ([PowerProc.ProcessActions]::Suspend($p.Id, $p.StartTime)) -PassThru:$PassThru
            }
        }
    }
}

<#
.SYNOPSIS
    Resumes a suspended process.
.EXAMPLE
    Get-PpProcess -Suspended | Resume-PpProcess
#>
function Resume-PpProcess {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Low', DefaultParameterSetName = 'Id')]
    [OutputType([PowerProc.ActionResult])]
    param(
        [Parameter(Mandatory, Position = 0, ParameterSetName = 'Id', ValueFromPipelineByPropertyName)]
        [Alias('ProcessId', 'PID')]
        [int[]] $Id,
        [Parameter(Mandatory, ParameterSetName = 'Name')]
        [SupportsWildcards()]
        [string[]] $Name,
        [switch] $PassThru
    )
    process {
        foreach ($p in Resolve-PpTarget -Id $Id -Name $Name) {
            if ($PSCmdlet.ShouldProcess("$($p.Name) ($($p.Id))", 'Resume process')) {
                Write-PpActionResult ([PowerProc.ProcessActions]::Resume($p.Id, $p.StartTime)) -PassThru:$PassThru
            }
        }
    }
}

<#
.SYNOPSIS
    Sets the priority class of a process. Realtime needs -Force (it can starve the whole machine).
.EXAMPLE
    Set-PpProcessPriority -Name 7z -Priority BelowNormal
#>
function Set-PpProcessPriority {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium', DefaultParameterSetName = 'Id')]
    [OutputType([PowerProc.ActionResult])]
    param(
        [Parameter(Mandatory, Position = 0, ParameterSetName = 'Id', ValueFromPipelineByPropertyName)]
        [Alias('ProcessId', 'PID')]
        [int[]] $Id,
        [Parameter(Mandatory, ParameterSetName = 'Name')]
        [SupportsWildcards()]
        [string[]] $Name,
        [Parameter(Mandatory, Position = 1)]
        [PowerProc.ProcessPriority] $Priority,
        [switch] $Force,
        [switch] $PassThru
    )
    process {
        foreach ($p in Resolve-PpTarget -Id $Id -Name $Name) {
            if ($PSCmdlet.ShouldProcess("$($p.Name) ($($p.Id))", "Set priority to $Priority")) {
                Write-PpActionResult ([PowerProc.ProcessActions]::SetPriority($p.Id, $Priority, [bool]$Force, $p.StartTime)) -PassThru:$PassThru
            }
        }
    }
}

<#
.SYNOPSIS
    Restricts a process to the given logical processors.
.EXAMPLE
    Set-PpProcessAffinity -Name ffmpeg -Processor 0, 1, 2, 3
#>
function Set-PpProcessAffinity {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium', DefaultParameterSetName = 'Id')]
    [OutputType([PowerProc.ActionResult])]
    param(
        [Parameter(Mandatory, Position = 0, ParameterSetName = 'Id', ValueFromPipelineByPropertyName)]
        [Alias('ProcessId', 'PID')]
        [int[]] $Id,
        [Parameter(Mandatory, ParameterSetName = 'Name')]
        [SupportsWildcards()]
        [string[]] $Name,
        [Parameter(Mandatory, Position = 1)]
        [ValidateRange(0, 63)]
        [int[]] $Processor,
        [switch] $PassThru
    )
    begin {
        [uint64] $mask = 0
        foreach ($c in $Processor) { $mask = $mask -bor ([uint64]1 -shl $c) }
    }
    process {
        foreach ($p in Resolve-PpTarget -Id $Id -Name $Name) {
            if ($PSCmdlet.ShouldProcess("$($p.Name) ($($p.Id))", "Set affinity to CPU $($Processor -join ',')")) {
                Write-PpActionResult ([PowerProc.ProcessActions]::SetAffinity($p.Id, $mask, $p.StartTime)) -PassThru:$PassThru
            }
        }
    }
}

#endregion

#region activity tracing

function New-PpActivityFilter {
    param($Bound, [PowerProc.Tracing.ActivityKinds] $Kind)
    $f = [PowerProc.Tracing.ActivityFilter]::new()
    $f.Kinds = $Kind
    if ($Bound.ContainsKey('ProcessName')) { $f.ProcessNames = $Bound.ProcessName }
    if ($Bound.ContainsKey('ProcessId')) { $f.ProcessIds = $Bound.ProcessId }
    if ($Bound.ContainsKey('ExcludeProcessName')) { $f.ExcludeProcessNames = $Bound.ExcludeProcessName }
    if ($Bound.ContainsKey('Path')) { $f.Paths = $Bound.Path }
    if ($Bound.ContainsKey('ExcludePath')) { $f.ExcludePaths = $Bound.ExcludePath }
    if ($Bound.ContainsKey('Operation')) { $f.Operations = $Bound.Operation }
    if ($Bound.ContainsKey('ExcludeOperation')) { $f.ExcludeOperations = $Bound.ExcludeOperation }
    if ($Bound.ContainsKey('Result')) { $f.Results = $Bound.Result }
    $f.FailuresOnly = [bool]$Bound['FailuresOnly']
    $f.IncludeChildren = [bool]$Bound['IncludeChildren']
    $f.ExcludeSelf = -not [bool]$Bound['IncludeSelf']
    $f.AllFileOperations = [bool]$Bound['AllFileOperations']
    $f
}

function Get-PpStackMode($Bound) {
    if ($Bound['AllStacks']) { [PowerProc.Tracing.ActivityStackMode]::All }
    elseif ($Bound['Stack']) { [PowerProc.Tracing.ActivityStackMode]::Default }
    else { [PowerProc.Tracing.ActivityStackMode]::Off }
}

function Resolve-PpOutFile([string] $Path) {
    if (-not $Path) { return $null }
    $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    if ([IO.Path]::GetExtension($full) -ne '.etl') { $full += '.etl' }
    $full
}

function Write-PpSavedTrace([PowerProc.Tracing.ActivityMonitor] $Monitor) {
    if (-not $Monitor.OutputFile) { return }
    if ($Monitor.MetaError) { Write-Warning "The trace was saved, but its metadata could not be written: $($Monitor.MetaError.Message)" }
    $f = Get-Item -LiteralPath $Monitor.OutputFile -ErrorAction SilentlyContinue
    if ($f) { Write-Host ("Saved trace: {0} ({1:N1} MB). Open it with: pp -TraceFile '{0}'  or  Read-PpTrace '{0}'" -f $f.FullName, ($f.Length / 1MB)) -ForegroundColor DarkGray }
}

function Write-PpTraceStatistics([PowerProc.Tracing.ActivityMonitor] $Monitor) {
    $s = $Monitor.GetStatistics()
    Write-Verbose ("Trace {0}: {1:N0} kernel events, {2:N0} emitted, {3:N0} filtered, in {4:N1} s" -f $s.SessionName, $s.RawEvents, $s.Emitted, $s.Filtered, $s.Elapsed.TotalSeconds)
    if ($s.Dropped -gt 0) { Write-Warning ("{0:N0} events were dropped because output could not keep up. Narrow the filter (-ProcessName, -Kind, -Path)." -f $s.Dropped) }
    if ($s.KernelEventsLost -gt 0) { Write-Warning ("ETW reported {0:N0} lost events." -f $s.KernelEventsLost) }
}

<#
.SYNOPSIS
    Live activity monitor: streams file, registry, network, DNS, process and image-load activity as objects.
.DESCRIPTION
    Starts a private real-time ETW session with the kernel Process/File/Registry/Network providers and the
    DNS client, and emits one ActivityEvent per operation, with Operation, Path, Result and
    Detail. File operations carry their result and duration; registry keys and files opened before the
    trace started are resolved from the handle table. Stop with Ctrl+C, -Seconds or -MaxEvents.
    The session is always stopped afterwards, and stale sessions from crashed shells are cleaned up.

    Patterns use wildcards. -Path and -Operation without wildcards match as "contains"; -ProcessName
    without wildcards matches the name with or without ".exe".
.PARAMETER Kind
    Which event families to capture: Process, Thread, Image, File, Registry, Network, Dns (default: all but Thread).
.PARAMETER IncludeChildren
    Also follow processes started by the matched processes while tracing.
.PARAMETER Stack
    Capture a call stack with the interesting events (process/thread start, image load, file create,
    write, delete and rename, registry create/set/delete, TCP connect/accept). Each event's Stack
    property lists the frames, kernel and user mode, resolved to function names with symbols
    downloaded from the Microsoft symbol server (Windows images only; see Set-PpSymbolOption).
.PARAMETER AllStacks
    Capture a stack with every event. Expensive on a busy machine; combine with a narrow filter.
.PARAMETER OutFile
    Also save the raw trace to this .etl file (plus a .ppmeta.json next to it with the state at start),
    to reopen later with Read-PpTrace or pp -TraceFile. Everything the kernel providers deliver is
    saved, not just the events that pass the filter, so a replay can use a different filter.
.EXAMPLE
    Watch-PpActivity -ProcessName notepad
.EXAMPLE
    Watch-PpActivity -ProcessName myapp -Kind File -Stack | Where-Object Operation -eq WriteFile | Select-Object -First 1 -ExpandProperty Stack
.EXAMPLE
    Watch-PpActivity -Seconds 60 -OutFile C:\traces\slow-login.etl | Out-Null
.EXAMPLE
    Watch-PpActivity -Kind Registry -Path 'HKCU\Software\Microsoft\Windows\CurrentVersion\Run' -Seconds 60
.EXAMPLE
    Watch-PpActivity -FailuresOnly -Kind File -ProcessName myapp | Group-Object Path | Sort-Object Count -Descending
.EXAMPLE
    Watch-PpActivity -Kind Dns,Network -Seconds 30 | Export-Csv net.csv
#>
function Watch-PpActivity {
    [CmdletBinding()]
    [OutputType([PowerProc.Tracing.ActivityEvent])]
    param(
        [Parameter(Position = 0)]
        [SupportsWildcards()]
        [string[]] $ProcessName,

        [Alias('PID')]
        [int[]] $ProcessId,

        [PowerProc.Tracing.ActivityKinds] $Kind = 'Default',

        [switch] $IncludeChildren,

        [SupportsWildcards()]
        [string[]] $Path,

        [SupportsWildcards()]
        [string[]] $ExcludePath,

        [SupportsWildcards()]
        [string[]] $Operation,

        [SupportsWildcards()]
        [string[]] $ExcludeOperation,

        [SupportsWildcards()]
        [string[]] $ExcludeProcessName,

        [SupportsWildcards()]
        [string[]] $Result,

        [switch] $FailuresOnly,
        [switch] $IncludeSelf,
        [switch] $AllFileOperations,
        [switch] $Stack,
        [switch] $AllStacks,
        [string] $OutFile,

        [ValidateRange(16, 65536)]
        [int] $MaxFileMB = 4096,

        [ValidateRange(1, 86400)]
        [int] $Seconds,

        [ValidateRange(1, [int]::MaxValue)]
        [int] $MaxEvents
    )
    Assert-PpElevated 'Watch-PpActivity'
    $filter = New-PpActivityFilter $PSBoundParameters $Kind
    $monitor = [PowerProc.Tracing.ActivityMonitor]::new($filter, 250000)
    $monitor.Stacks = Get-PpStackMode $PSBoundParameters
    $monitor.OutputFile = Resolve-PpOutFile $OutFile
    $monitor.MaxFileMB = $MaxFileMB
    try {
        $monitor.Start()
        Write-Verbose "Tracing in ETW session $($monitor.SessionName). Press Ctrl+C to stop."
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $count = 0
        $ev = $null
        while ($true) {
            if ($Seconds -and $sw.Elapsed.TotalSeconds -ge $Seconds) { break }
            if ($monitor.TryTake([ref]$ev, 100)) {
                $ev
                if ($MaxEvents -and ++$count -ge $MaxEvents) { break }
            }
            elseif ($monitor.Error) { throw $monitor.Error }
        }
        # Operations still waiting for their completion event belong to this window too.
        if (-not ($MaxEvents -and $count -ge $MaxEvents)) {
            $monitor.Stop()
            while ($monitor.TryTake([ref]$ev, 0)) {
                $ev
                if ($MaxEvents -and ++$count -ge $MaxEvents) { break }
            }
        }
        Write-PpTraceStatistics $monitor
    }
    finally {
        $monitor.Dispose()
        Write-PpSavedTrace $monitor
    }
}

<#
.SYNOPSIS
    Reads a trace saved with -OutFile (Watch-PpActivity, Trace-PpCommand, the live view's S key) or a
    boot trace, and streams its events through the same decoder and filters as a live trace.
.DESCRIPTION
    The .ppmeta.json saved next to the trace restores what an .etl alone can't: names of files,
    registry keys and processes that were already open when tracing started, and module lists so call
    stacks resolve (on another machine too: PDB signatures are saved, symbols come from the server).
    Reading a trace file does not need elevation.
.EXAMPLE
    Read-PpTrace C:\traces\slow-login.etl -ProcessName winlogon -Kind Registry
.EXAMPLE
    Read-PpTrace .\build.etl -FailuresOnly | Group-Object Path | Sort-Object Count -Descending
#>
function Read-PpTrace {
    [CmdletBinding()]
    [OutputType([PowerProc.Tracing.ActivityEvent])]
    param(
        [Parameter(Mandatory, Position = 0, ValueFromPipelineByPropertyName)]
        [Alias('FullName')]
        [string] $Path,

        [SupportsWildcards()]
        [string[]] $ProcessName,

        [Alias('PID')]
        [int[]] $ProcessId,

        [PowerProc.Tracing.ActivityKinds] $Kind = 'All',

        [switch] $IncludeChildren,
        # Only events whose path matches (the -Path filter of Watch-PpActivity).
        [SupportsWildcards()] [string[]] $EventPath,
        [SupportsWildcards()] [string[]] $ExcludePath,
        [SupportsWildcards()] [string[]] $Operation,
        [SupportsWildcards()] [string[]] $ExcludeOperation,
        [SupportsWildcards()] [string[]] $ExcludeProcessName,
        [SupportsWildcards()] [string[]] $Result,
        [switch] $FailuresOnly,

        [ValidateRange(1, [int]::MaxValue)]
        [int] $MaxEvents
    )
    process {
        $full = (Resolve-Path -LiteralPath $Path -ErrorAction Stop).ProviderPath
        $bound = @{} + $PSBoundParameters
        $bound.Remove('Path')
        if ($bound.ContainsKey('EventPath')) { $bound.Path = $bound.EventPath; $bound.Remove('EventPath') }
        $filter = New-PpActivityFilter $bound $Kind
        $filter.ExcludeSelf = $false
        $monitor = [PowerProc.Tracing.ActivityMonitor]::OpenTrace($full, $filter, 50000)
        if (-not $monitor.Meta) { Write-Verbose "No $([IO.Path]::GetFileName([PowerProc.Tracing.TraceMeta]::PathFor($full))) next to the trace: files and keys opened before it started will be unnamed." }
        try {
            $monitor.Start()
            $count = 0
            $ev = $null
            while ($true) {
                if ($monitor.TryTake([ref]$ev, 200)) {
                    $ev
                    if ($MaxEvents -and ++$count -ge $MaxEvents) { break }
                }
                elseif ($monitor.IsCompleted -and $monitor.QueueLength -eq 0) { break }
            }
            if ($monitor.Error) { Write-Error -Exception $monitor.Error }
        }
        finally {
            $monitor.Dispose()
        }
    }
}

<#
.SYNOPSIS
    Runs a command and records everything it and its child processes do: files, registry, network, DNS,
    processes. "What did this installer / build / script actually touch?"
.DESCRIPTION
    Traces processes started by this PowerShell session while the command runs (the shell itself is
    excluded). Pure in-process PowerShell work is not attributed; run external programs or use
    Start-Process inside the script block. With -Summary, returns one object that groups the activity:
    files created/written/deleted, registry values written, endpoints contacted, DNS names, processes.
.EXAMPLE
    Trace-PpCommand { git clone https://github.com/PowerShell/PSReadLine } -Summary
.EXAMPLE
    Trace-PpCommand -FilePath msiexec.exe -ArgumentList '/i', 'tool.msi', '/qn' -Summary | Format-List
.EXAMPLE
    Trace-PpCommand { npm install } | Where-Object Operation -eq 'TCP Connect'
#>
function Trace-PpCommand {
    [CmdletBinding(DefaultParameterSetName = 'ScriptBlock')]
    param(
        [Parameter(Mandatory, Position = 0, ParameterSetName = 'ScriptBlock')]
        [scriptblock] $ScriptBlock,

        [Parameter(Mandatory, ParameterSetName = 'FilePath')]
        [string] $FilePath,

        [Parameter(ParameterSetName = 'FilePath', Position = 1)]
        [string[]] $ArgumentList,

        [PowerProc.Tracing.ActivityKinds] $Kind = 'Default',
        [switch] $AllFileOperations,
        [switch] $Summary,
        # Capture call stacks (see Watch-PpActivity -Stack).
        [switch] $Stack,
        [switch] $AllStacks,
        # Also save the raw trace to this .etl file.
        [string] $OutFile,

        [ValidateRange(0, 30000)]
        [int] $SettleMilliseconds = 1000
    )
    Assert-PpElevated 'Trace-PpCommand'
    $filter = [PowerProc.Tracing.ActivityFilter]::new()
    $filter.Kinds = $Kind
    $filter.ChildrenOf = $PID
    $filter.ExcludeSelf = $true
    $filter.AllFileOperations = [bool]$AllFileOperations
    $monitor = [PowerProc.Tracing.ActivityMonitor]::new($filter, 1000000)
    $monitor.Stacks = Get-PpStackMode $PSBoundParameters
    $monitor.OutputFile = Resolve-PpOutFile $OutFile
    $events = [Collections.Generic.List[PowerProc.Tracing.ActivityEvent]]::new()
    $exitCode = $null
    $label = if ($ScriptBlock) { $ScriptBlock.ToString().Trim() } else { (@($FilePath) + @($ArgumentList)) -join ' ' }
    $sw = [Diagnostics.Stopwatch]::new()
    try {
        $monitor.Start()
        # Don't start the command until events are flowing, or its process start (and with it the
        # whole child tree) could be missed.
        if (-not $monitor.WaitUntilReceiving(5000)) { Write-Warning 'The trace session is not delivering events yet; early activity may be missed.' }
        $sw.Start()
        if ($ScriptBlock) {
            & $ScriptBlock | Out-Host
            $exitCode = $LASTEXITCODE
        }
        else {
            $sp = @{ FilePath = $FilePath; Wait = $true; PassThru = $true; NoNewWindow = $true }
            if ($ArgumentList) { $sp.ArgumentList = $ArgumentList }
            $proc = Start-Process @sp
            $exitCode = $proc.ExitCode
        }
        $sw.Stop()
        Start-Sleep -Milliseconds $SettleMilliseconds
        $monitor.Stop()
        $ev = $null
        while ($monitor.TryTake([ref]$ev, 0)) { $events.Add($ev) }
        Write-PpTraceStatistics $monitor
    }
    finally {
        $monitor.Dispose()
        Write-PpSavedTrace $monitor
    }

    if (-not $Summary) { return $events }

    $file = @($events | Where-Object Category -eq 'File')
    $reg = @($events | Where-Object Category -eq 'Registry')
    # Unique, sorted, always an array (even when empty or a single item).
    $uniq = { param($items) , [string[]]@($items | Where-Object { $_ } | Sort-Object -Unique) }
    [pscustomobject]@{
        PSTypeName      = 'PowerProc.TraceSummary'
        Command         = $label
        ExitCode        = $exitCode
        Duration        = $sw.Elapsed
        Processes       = [string[]]@($events | Where-Object Operation -eq 'Process Start' | ForEach-Object { "$($_.ProcessName) ($($_.ProcessId)): $($_.CommandLine)" })
        FilesCreated    = & $uniq ($file | Where-Object { $_.Operation -eq 'CreateFile' -and $_.Detail -like '*OpenResult: Created*' } | ForEach-Object Path)
        FilesWritten    = & $uniq ($file | Where-Object { $_.Operation -eq 'WriteFile' -and -not $_.IsFailure } | ForEach-Object Path)
        FilesDeleted    = & $uniq ($file | Where-Object { -not $_.IsFailure -and ($_.Operation -like 'SetDisposition*' -or ($_.Operation -eq 'CreateFile' -and $_.Detail -like '*Delete On Close*')) } | ForEach-Object Path)
        FilesRenamed    = & $uniq ($file | Where-Object { $_.Operation -like 'SetRename*' -and -not $_.IsFailure } | ForEach-Object { "$($_.Path) -> $($_.Detail -replace '^.*FileName: ', '')" })
        FilesRead       = (& $uniq ($file | Where-Object { $_.Operation -eq 'ReadFile' -and -not $_.IsFailure } | ForEach-Object Path)).Count
        RegistryWritten = & $uniq ($reg | Where-Object { $_.Operation -eq 'RegSetValue' -and -not $_.IsFailure } | ForEach-Object Path)
        RegistryCreated = & $uniq ($reg | Where-Object { $_.Operation -eq 'RegCreateKey' -and $_.Detail -like '*CREATED_NEW*' } | ForEach-Object Path)
        RegistryDeleted = & $uniq ($reg | Where-Object { $_.Operation -in 'RegDeleteKey', 'RegDeleteValue' -and -not $_.IsFailure } | ForEach-Object Path)
        Connections     = & $uniq ($events | Where-Object { $_.Operation -in 'TCP Connect', 'UDP Send' } | ForEach-Object { ($_.Path -split ' -> ', 2)[-1] })
        DnsQueries      = & $uniq ($events | Where-Object Category -eq 'Dns' | ForEach-Object { "$($_.Path) [$($_.Result)]" })
        Failures        = @($events | Where-Object IsFailure).Count
        EventCount      = $events.Count
        Events          = $events
    }
}

<#
.SYNOPSIS
    Lists ETW trace sessions running on this machine (PowerProc's and everyone else's).
.EXAMPLE
    Get-PpTraceSession | Sort-Object EventsLost -Descending
#>
function Get-PpTraceSession {
    [CmdletBinding()]
    [OutputType([PowerProc.Tracing.TraceSessionInfo])]
    param([switch] $PowerProcOnly)
    $all = [PowerProc.Tracing.EtwSessions]::List()
    if ($PowerProcOnly) { $all | Where-Object IsPowerProc } else { $all }
}

<#
.SYNOPSIS
    Stops leftover PowerProc ETW sessions (from shells that crashed or were killed mid-trace).
.DESCRIPTION
    Sessions are named PowerProc-<pid>-<n>. A session is stale when its PowerShell process is gone.
    Tracing cmdlets already do this automatically on start. Only PowerProc sessions are ever touched.
#>
function Clear-PpTraceSession {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Low')]
    param([switch] $IncludeCurrentProcess)
    $stale = Get-PpTraceSession -PowerProcOnly | Where-Object {
        $IncludeCurrentProcess -or -not $_.OwnerProcessId -or $_.OwnerProcessId -ne $PID
    }
    if (-not $stale) { Write-Verbose 'No PowerProc sessions to clean up.'; return }
    if ($PSCmdlet.ShouldProcess(($stale.Name -join ', '), 'Stop ETW session')) {
        if ($IncludeCurrentProcess) { [PowerProc.Tracing.EtwSessions]::StopAllOwned() }
        [PowerProc.Tracing.EtwSessions]::CleanupStale([bool]$IncludeCurrentProcess)
    }
}

<#
.SYNOPSIS
    Lists registered ETW providers.
.EXAMPLE
    Get-PpEtwProvider *PowerShell*
#>
function Get-PpEtwProvider {
    [CmdletBinding()]
    [OutputType([PowerProc.Tracing.EtwProviderInfo])]
    param([Parameter(Position = 0)][SupportsWildcards()][string] $Name = '*')
    [PowerProc.Tracing.EtwProviders]::GetAll() | Where-Object { $_.Name -like $Name -or $_.Id.ToString() -like $Name }
}

<#
.SYNOPSIS
    Streams decoded events from any ETW provider (manifest, MOF or TraceLogging).
.EXAMPLE
    Watch-PpEtwEvent Microsoft-Windows-PowerShell -Seconds 30
.EXAMPLE
    Watch-PpEtwEvent Microsoft-Windows-Kernel-Process -EventId 1 | Select-Object TimeStamp, @{n='Image';e={$_.Data.ImageName}}
#>
function Watch-PpEtwEvent {
    [CmdletBinding()]
    [OutputType([PowerProc.Tracing.EtwEvent])]
    param(
        [Parameter(Mandatory, Position = 0)]
        [ArgumentCompleter({ param($c, $p, $w) [PowerProc.Tracing.EtwProviders]::GetAll() | Where-Object Name -like "$w*" | Select-Object -First 50 | ForEach-Object Name })]
        [string[]] $Provider,

        [uint64] $Keyword = 0,

        [ValidateRange(1, 5)]
        [byte] $Level = 5,

        [int[]] $EventId,

        [Alias('PID')]
        [int] $ProcessId,

        [ValidateRange(1, 86400)]
        [int] $Seconds,

        [ValidateRange(1, [int]::MaxValue)]
        [int] $MaxEvents
    )
    Assert-PpElevated 'Watch-PpEtwEvent'
    $specs = foreach ($p in $Provider) {
        $info = [PowerProc.Tracing.EtwProviders]::Find($p)
        if (-not $info) { throw "Unknown ETW provider '$p'. See Get-PpEtwProvider." }
        $spec = [PowerProc.Tracing.EtwProviderSpec]::new()
        $spec.Id = $info.Id
        $spec.Name = $info.Name
        $spec.Level = $Level
        $spec.MatchAnyKeyword = $Keyword
        if ($EventId) { $spec.EventIds = $EventId }
        $spec
    }
    $names = @{}
    foreach ($p in [PowerProc.ProcessProvider]::new().Refresh($false)) { $names[$p.Id] = $p.Name }
    $pidFilter = if ($PSBoundParameters.ContainsKey('ProcessId')) { [Nullable[int]]$ProcessId } else { [Nullable[int]]$null }
    $trace = [PowerProc.Tracing.EtwTrace]::new([PowerProc.Tracing.EtwProviderSpec[]]@($specs), [int[]]@($EventId | Where-Object { $_ }), $pidFilter, 100000)
    try {
        Write-Verbose "Tracing in ETW session $($trace.SessionName). Press Ctrl+C to stop."
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $count = 0
        $ev = $null
        while (-not ($Seconds -and $sw.Elapsed.TotalSeconds -ge $Seconds)) {
            if (-not $trace.TryTake([ref]$ev, 100)) {
                if ($trace.Error) { throw $trace.Error }
                continue
            }
            if (-not $names.ContainsKey($ev.ProcessId)) {
                $names[$ev.ProcessId] = (Get-Process -Id $ev.ProcessId -ErrorAction SilentlyContinue).ProcessName
            }
            $ev.ProcessName = $names[$ev.ProcessId]
            $data = [ordered]@{}
            foreach ($kv in $ev.Properties) { $data[$kv.Key] = $kv.Value }
            $ev | Add-Member -NotePropertyName Data -NotePropertyValue ([pscustomobject]$data) -PassThru
            if ($MaxEvents -and ++$count -ge $MaxEvents) { break }
        }
        if ($trace.EventsDropped -gt 0) { Write-Warning ("{0:N0} events were dropped because output could not keep up." -f $trace.EventsDropped) }
    }
    finally {
        $trace.Dispose()
    }
}

#endregion

#region boot tracing

<#
.SYNOPSIS
    Records the next boot: registers an ETW AutoLogger so Windows starts a PowerProc trace during startup.
.DESCRIPTION
    This is the only PowerProc command that changes system configuration. It writes one registry key
    (HKLM\SYSTEM\CurrentControlSet\Control\WMI\Autologger\PowerProcBoot). After the reboot, the first
    elevated Import-Module PowerProc (or Disable-PpBootTrace) stops the boot session and deletes the
    key, so it runs once. The file is capped at -MaxFileMB; logging stops there.

    It starts later than a boot-start driver would: the very first moments of boot (before the
    AutoLogger sessions start) are not covered. Endpoint security software may report a new AutoLogger.
.EXAMPLE
    Enable-PpBootTrace; Restart-Computer
    # after logging back in, elevated:
    pp -TraceFile (Get-PpBootTrace).FilePath
#>
function Enable-PpBootTrace {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [string] $Path = [PowerProc.Tracing.BootTrace]::DefaultPath,
        [PowerProc.Tracing.ActivityKinds] $Kind = 'Process, Image, File, Network',
        [switch] $Stack,
        [ValidateRange(16, 16384)]
        [int] $MaxFileMB = 1024
    )
    Assert-PpElevated 'Enable-PpBootTrace'
    $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    if ($PSCmdlet.ShouldProcess('HKLM\SYSTEM\CurrentControlSet\Control\WMI\Autologger\PowerProcBoot', "Register a boot trace ($Kind) writing to $full, at most $MaxFileMB MB")) {
        [PowerProc.Tracing.BootTrace]::Enable($full, $Kind, [bool]$Stack, $MaxFileMB)
        Write-Host "Boot trace armed. Reboot; afterwards, an elevated Import-Module PowerProc collects it and removes the registry entry." -ForegroundColor Yellow
        [PowerProc.Tracing.BootTrace]::GetStatus()
    }
}

<#
.SYNOPSIS
    Stops a boot trace and removes its AutoLogger registry entry. Returns the trace file.
#>
function Disable-PpBootTrace {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Low')]
    param()
    Assert-PpElevated 'Disable-PpBootTrace'
    $s = [PowerProc.Tracing.BootTrace]::GetStatus()
    if (-not $s.Configured -and -not $s.Running) { Write-Verbose 'No boot trace is configured.'; return }
    if ($PSCmdlet.ShouldProcess('PowerProcBoot', 'Stop the boot trace and delete its AutoLogger entry')) {
        $file = [PowerProc.Tracing.BootTrace]::Disable()
        if ($file -and (Test-Path -LiteralPath $file)) { Get-Item -LiteralPath $file }
    }
}

<#
.SYNOPSIS
    Shows whether a boot trace is armed, running or recorded.
#>
function Get-PpBootTrace {
    [CmdletBinding()]
    [OutputType([PowerProc.Tracing.BootTraceStatus])]
    param()
    [PowerProc.Tracing.BootTrace]::GetStatus()
}

#endregion

#region deep inspection

<#
.SYNOPSIS
    Captures the user-mode call stack of threads in a process, with function names.
.DESCRIPTION
    Each thread is suspended for the moment it takes to read its registers and walk its stack, then
    resumed. Symbols for Windows modules are downloaded from the Microsoft symbol server on first use.
    Kernel frames would need a driver and are not shown. Not allowed on security products, credential
    stores, critical system processes or the current PowerShell process.
.EXAMPLE
    Get-PpThreadStack -Id (Get-Process notepad).Id
.EXAMPLE
    Get-PpThread -Id 1234 | Sort-Object CpuPercent -Descending | Select-Object -First 1 | Get-PpThreadStack
#>
function Get-PpThreadStack {
    [CmdletBinding()]
    [OutputType([PowerProc.Symbols.ThreadStack])]
    param(
        [Parameter(Mandatory, Position = 0, ValueFromPipelineByPropertyName)]
        [Alias('ProcessId', 'PID')]
        [int] $Id,

        [Parameter(Position = 1)]
        [int[]] $ThreadId
    )
    process {
        # Piping Get-PpThread passes the thread's own Id as -Id; map it back.
        $procId = $Id
        $tids = $ThreadId
        if ($_ -is [PowerProc.ThreadInfo]) { $procId = $_.ProcessId; $tids = @($_.Id) }
        if (-not $tids) {
            $null = Update-PpSnapshot 0
            $p = $script:Provider.Get($procId)
            if (-not $p) { Write-Error -Message "No process with ID $procId." -Category ObjectNotFound; return }
            $tids = $p.Threads.Id
        }
        foreach ($t in $tids) {
            try { [PowerProc.Symbols.ThreadStacks]::Capture($procId, $t) }
            catch { Write-Error -Message "Thread $t of process ${procId}: $($_.Exception.InnerException.Message ?? $_.Exception.Message)" -TargetObject $t }
        }
    }
}

<#
.SYNOPSIS
    Writes a memory dump of a process (.dmp) for a debugger.
.DESCRIPTION
    -Kind Mini (default) has threads, stacks, modules and handles: a few MB. -Kind Full adds all of the
    process's memory. Never allowed for security products, credential stores, critical Windows
    processes, this PowerShell process or a process that hosts it. A dump contains whatever was in
    the process's memory (documents, tokens, passwords): treat the file accordingly.
.EXAMPLE
    Save-PpProcessDump -Id (Get-Process myapp).Id -Path C:\dumps\myapp.dmp -Kind Full
#>
function Save-PpProcessDump {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    [OutputType([IO.FileInfo])]
    param(
        [Parameter(Mandatory, Position = 0, ValueFromPipelineByPropertyName)]
        [Alias('ProcessId', 'PID')]
        [int] $Id,

        [Parameter(Position = 1)]
        [string] $Path,

        [PowerProc.DumpKind] $Kind = 'Mini',

        [Parameter(ValueFromPipelineByPropertyName)]
        [datetime] $StartTime
    )
    process {
        $null = Update-PpSnapshot 0
        $p = $script:Provider.Get($Id)
        if (-not $p) { Write-Error -Message "No process with ID $Id." -Category ObjectNotFound; return }
        if (-not $Path) { $Path = Join-Path (Get-Location).ProviderPath ("{0}_{1}_{2:yyyyMMdd-HHmmss}.dmp" -f [IO.Path]::GetFileNameWithoutExtension($p.Name), $Id, (Get-Date)) }
        $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
        if ($PSCmdlet.ShouldProcess("$($p.Name) ($Id)", "Write a $Kind dump to $full")) {
            $start = if ($PSBoundParameters.ContainsKey('StartTime')) { [Nullable[datetime]]$StartTime } else { [Nullable[datetime]]$p.StartTime }
            try { [PowerProc.ProcessDump]::Write($Id, $full, $Kind, $start) }
            catch { Write-Error -Message ($_.Exception.InnerException.Message ?? $_.Exception.Message) -TargetObject $Id }
        }
    }
}

<#
.SYNOPSIS
    Closes a handle inside another process (the classic "file is locked by another process" fix).
.DESCRIPTION
    The handle is re-checked first: if its value now refers to a different object or type, nothing is
    closed. Closing a handle a program still uses can make it misbehave or crash, so this asks for
    confirmation (ConfirmImpact High). Never allowed for security products, credential stores,
    critical processes or the current PowerShell process.
.EXAMPLE
    Find-PpHandle 'C:\work\report.xlsx' | Close-PpHandle
#>
function Close-PpHandle {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    [OutputType([PowerProc.ActionResult])]
    param(
        [Parameter(Mandatory, Position = 0, ValueFromPipelineByPropertyName)]
        [Alias('PID', 'Id')]
        [int] $ProcessId,

        [Parameter(Mandatory, Position = 1, ValueFromPipelineByPropertyName)]
        [uint64] $Handle,

        [Parameter(ValueFromPipelineByPropertyName)]
        [uint64] $Object = 0,

        [Parameter(ValueFromPipelineByPropertyName)]
        [string] $Type,

        [Parameter(ValueFromPipelineByPropertyName)]
        [string] $Name,

        [switch] $PassThru
    )
    process {
        $what = "handle 0x{0:x}{1}{2}" -f $Handle, $(if ($Type) { " ($Type)" }), $(if ($Name) { " $Name" })
        $pname = [IO.Path]::GetFileName([PowerProc.ProcessInspector]::GetImagePath($ProcessId))
        if ($PSCmdlet.ShouldProcess("$pname ($ProcessId)", "Close $what")) {
            Write-PpActionResult ([PowerProc.HandleCloser]::Close($ProcessId, $Handle, $Object, $(if ($Type) { $Type } else { $null }))) -PassThru:$PassThru
        }
    }
}

<#
.SYNOPSIS
    Reads the environment variables of another process.
.EXAMPLE
    Get-PpEnvironment -Id (Get-Process code).Id | Where-Object Name -like '*PROXY*'
#>
function Get-PpEnvironment {
    [CmdletBinding()]
    [OutputType([PowerProc.EnvironmentVariable])]
    param(
        [Parameter(Mandatory, Position = 0, ValueFromPipelineByPropertyName)]
        [Alias('ProcessId', 'PID')]
        [int[]] $Id,
        [Parameter(Position = 1)]
        [SupportsWildcards()]
        [string] $Name = '*'
    )
    process {
        foreach ($i in $Id) {
            try { [PowerProc.ProcessEnvironment]::Get($i) | Where-Object Name -like $Name }
            catch { Write-Error -Message "Process ${i}: $($_.Exception.InnerException.Message ?? $_.Exception.Message)" -TargetObject $i }
        }
    }
}

<#
.SYNOPSIS
    Shows the job object a process belongs to: its limits, accounting and the other processes in it.
.EXAMPLE
    Get-PpJob -Id $PID
#>
function Get-PpJob {
    [CmdletBinding()]
    [OutputType([PowerProc.JobInfo])]
    param(
        [Parameter(Mandatory, Position = 0, ValueFromPipelineByPropertyName)]
        [Alias('ProcessId', 'PID')]
        [int[]] $Id
    )
    process {
        foreach ($i in $Id) {
            try {
                $j = [PowerProc.JobQuery]::Get($i)
                if ($j) { $j } else { Write-Verbose "Process $i is not in a job." }
            }
            catch { Write-Error -Message "Process ${i}: $($_.Exception.InnerException.Message ?? $_.Exception.Message)" -TargetObject $i }
        }
    }
}

<#
.SYNOPSIS
    Extracts printable strings (ASCII and UTF-16) from a file, a process's image, or a process's memory.
.EXAMPLE
    Get-PpString -Path .\tool.exe -MinLength 8 | Where-Object Text -match 'https?://'
.EXAMPLE
    Get-PpString -Id 1234 -Memory | Where-Object Text -like '*password*'
#>
function Get-PpString {
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    [OutputType([PowerProc.FoundString])]
    param(
        [Parameter(Mandatory, Position = 0, ParameterSetName = 'Path', ValueFromPipelineByPropertyName)]
        [Alias('FullName')]
        [string] $Path,

        [Parameter(Mandatory, ParameterSetName = 'Id', ValueFromPipelineByPropertyName)]
        [Alias('ProcessId', 'PID')]
        [int] $Id,

        # Scan the process's private memory instead of its image file.
        [Parameter(ParameterSetName = 'Id')]
        [switch] $Memory,

        [ValidateRange(3, 1024)]
        [int] $MinLength = 6,

        [ValidateSet('ASCII', 'Unicode')]
        [string] $Encoding
    )
    process {
        $source = if ($PSCmdlet.ParameterSetName -eq 'Path') {
            [PowerProc.StringExtractor]::FromFile((Resolve-Path -LiteralPath $Path -ErrorAction Stop).ProviderPath, $MinLength, 256MB)
        }
        elseif ($Memory) {
            $reason = [PowerProc.ProcessGuard]::GetBlockReason($Id, 'Inspect', $null)
            if ($reason) { Write-Error -Message "Skipped: $reason"; return }
            [PowerProc.StringExtractor]::FromProcess($Id, $MinLength, $false, 512MB)
        }
        else {
            $img = [PowerProc.ProcessInspector]::GetImagePath($Id)
            if (-not $img) { Write-Error -Message "Cannot read the image path of process $Id."; return }
            [PowerProc.StringExtractor]::FromFile($img, $MinLength, 256MB)
        }
        foreach ($s in $source) { if (-not $Encoding -or $s.Encoding -eq $Encoding) { $s } }
    }
}

<#
.SYNOPSIS
    Lists the .NET assemblies loaded in a process, with app domains and dynamic (in-memory) assemblies.
.DESCRIPTION
    Elevated, the runtime itself reports them (CLR rundown over ETW). Otherwise, falls back to mapped
    image files with a CLR header, which misses dynamic and in-memory assemblies.
.EXAMPLE
    Get-PpDotNetAssembly -Id (Get-Process pwsh).Id[0] | Where-Object IsDynamic
#>
function Get-PpDotNetAssembly {
    [CmdletBinding()]
    [OutputType([PowerProc.Tracing.DotNetAssembly])]
    param(
        [Parameter(Mandatory, Position = 0, ValueFromPipelineByPropertyName)]
        [Alias('ProcessId', 'PID')]
        [int[]] $Id
    )
    process {
        foreach ($i in $Id) {
            try {
                $r = $null
                if (-not [PowerProc.Tracing.DotNetAssemblies]::IsDotNet($i, [ref]$r)) { Write-Verbose "Process $i has no .NET runtime loaded."; continue }
                [PowerProc.Tracing.DotNetAssemblies]::Get($i, (Test-PpElevated), 5000)
            }
            catch { Write-Error -Message "Process ${i}: $($_.Exception.InnerException.Message ?? $_.Exception.Message)" -TargetObject $i }
        }
    }
}

<#
.SYNOPSIS
    Lists autostart locations (Run keys, Startup folders, services, drivers, scheduled tasks, Winlogon,
    IFEO debuggers, AppInit DLLs), or the ones that start a given process.
.EXAMPLE
    Get-PpAutostart -Category 'Run key', 'Startup folder' | Where-Object Enabled
.EXAMPLE
    Get-PpAutostart -Id (Get-Process teams).Id
.EXAMPLE
    Get-PpAutostart | Where-Object { -not $_.ImageExists }   # entries pointing at missing files
#>
function Get-PpAutostart {
    [CmdletBinding(DefaultParameterSetName = 'All')]
    [OutputType([PowerProc.AutostartEntry])]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Id', ValueFromPipelineByPropertyName)]
        [Alias('ProcessId', 'PID')]
        [int] $Id,

        [Parameter(Mandatory, ParameterSetName = 'Path')]
        [string] $Path,

        [ValidateSet('Run key', 'Startup folder', 'Service', 'Service DLL', 'Driver', 'Scheduled task', 'Winlogon', 'IFEO debugger', 'AppInit DLL')]
        [string[]] $Category
    )
    process {
        $entries = switch ($PSCmdlet.ParameterSetName) {
            'Id' {
                $img = [PowerProc.ProcessInspector]::GetImagePath($Id)
                if (-not $img) { Write-Error -Message "Cannot read the image path of process $Id."; return }
                [PowerProc.Autostart]::ForImage($img)
            }
            'Path' { [PowerProc.Autostart]::ForImage((Resolve-Path -LiteralPath $Path -ErrorAction Stop).ProviderPath) }
            default { [PowerProc.Autostart]::GetAll($true, $true) }
        }
        foreach ($e in $entries) { if (-not $Category -or $Category -contains $e.Category) { $e } }
    }
}

<#
.SYNOPSIS
    GPU utilization and memory per process (the "GPU Engine" performance counters Task Manager uses).
.EXAMPLE
    Get-PpGpuUsage | Sort-Object Percent -Descending | Select-Object -First 5
#>
function Get-PpGpuUsage {
    [CmdletBinding()]
    param(
        [Alias('ProcessId', 'PID')]
        [int[]] $Id,
        [ValidateRange(100, 10000)]
        [int] $SampleMilliseconds = 1000
    )
    $usage = [PowerProc.GpuMonitor]::Measure($SampleMilliseconds)
    $null = Update-PpSnapshot 0
    foreach ($u in $usage.Values) {
        if ($Id -and $Id -notcontains $u.ProcessId) { continue }
        [pscustomobject]@{
            PSTypeName   = 'PowerProc.GpuUsage'
            ProcessId    = $u.ProcessId
            Name         = $script:Provider.Get($u.ProcessId).Name
            Percent      = [math]::Round($u.Percent, 1)
            Engine       = $u.Engine
            DedicatedMB  = [math]::Round($u.DedicatedBytes / 1MB, 1)
            SharedMB     = [math]::Round($u.SharedBytes / 1MB, 1)
            Engines      = $u.Engines
        }
    }
}

<#
.SYNOPSIS
    Looks up a process's image (or any file) on VirusTotal by its SHA-256 hash. Never uploads files.
.DESCRIPTION
    Opt-in and hash-only: the file never leaves the machine, only its SHA-256 does, and only when you run
    this command. Needs a VirusTotal API key (-ApiKey or $env:VT_API_KEY; a free key allows 4
    lookups a minute). "Unknown" means VirusTotal has never seen the file.
.EXAMPLE
    $env:VT_API_KEY = '...'; Get-PpProcess | Where-Object Company -notlike '*Microsoft*' | Get-PpVirusTotal
.EXAMPLE
    Get-PpVirusTotal -Path .\download.exe
#>
function Get-PpVirusTotal {
    [CmdletBinding(DefaultParameterSetName = 'Id')]
    param(
        [Parameter(Mandatory, Position = 0, ParameterSetName = 'Id', ValueFromPipelineByPropertyName)]
        [Alias('ProcessId', 'PID')]
        [int[]] $Id,

        [Parameter(Mandatory, ParameterSetName = 'Path', ValueFromPipelineByPropertyName)]
        [Alias('FullName')]
        [string[]] $Path,

        [string] $ApiKey = $env:VT_API_KEY
    )
    begin {
        if (-not $ApiKey) { throw 'Get-PpVirusTotal needs a VirusTotal API key: -ApiKey or $env:VT_API_KEY. Only file hashes are sent; files are never uploaded.' }
        if (-not $script:VtCache) { $script:VtCache = @{} }
    }
    process {
        $files = if ($PSCmdlet.ParameterSetName -eq 'Id') {
            foreach ($i in $Id) {
                $img = [PowerProc.ProcessInspector]::GetImagePath($i)
                if ($img) { [pscustomobject]@{ Id = $i; Path = $img } } else { Write-Error -Message "Cannot read the image path of process $i." -TargetObject $i }
            }
        }
        else { foreach ($p in $Path) { [pscustomobject]@{ Id = $null; Path = (Resolve-Path -LiteralPath $p -ErrorAction Stop).ProviderPath } } }
        foreach ($f in $files) {
            $hash = (Get-FileHash -LiteralPath $f.Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
            if (-not $script:VtCache.ContainsKey($hash)) {
                $r = [ordered]@{ Status = 'Unknown'; Malicious = $null; Suspicious = $null; Harmless = $null; Undetected = $null; Engines = $null; LastAnalysis = $null; Name = $null }
                try {
                    $resp = Invoke-RestMethod -Uri "https://www.virustotal.com/api/v3/files/$hash" -Headers @{ 'x-apikey' = $ApiKey } -TimeoutSec 30 -ErrorAction Stop
                    $a = $resp.data.attributes
                    $s = $a.last_analysis_stats
                    $r.Malicious = $s.malicious; $r.Suspicious = $s.suspicious; $r.Harmless = $s.harmless; $r.Undetected = $s.undetected
                    $r.Engines = $s.malicious + $s.suspicious + $s.harmless + $s.undetected
                    $r.Status = if ($s.malicious -gt 0) { 'Malicious' } elseif ($s.suspicious -gt 0) { 'Suspicious' } else { 'Clean' }
                    if ($a.last_analysis_date) { $r.LastAnalysis = [DateTimeOffset]::FromUnixTimeSeconds($a.last_analysis_date).LocalDateTime }
                    $r.Name = $a.meaningful_name
                }
                catch {
                    $code = $_.Exception.Response.StatusCode.value__
                    if ($code -eq 404) { $r.Status = 'Unknown' }
                    elseif ($code -eq 429) { Write-Warning 'VirusTotal rate limit reached (a free key allows 4 lookups a minute).'; $r.Status = 'RateLimited' }
                    elseif ($code -eq 401) { throw 'VirusTotal rejected the API key.' }
                    else { Write-Error -Message "VirusTotal lookup failed for $($f.Path): $($_.Exception.Message)"; continue }
                }
                if ($r.Status -ne 'RateLimited') { $script:VtCache[$hash] = $r }
            }
            else { $r = $script:VtCache[$hash] }
            [pscustomobject]@{
                PSTypeName   = 'PowerProc.VirusTotalResult'
                ProcessId    = $f.Id
                Path         = $f.Path
                Sha256       = $hash
                Status       = $r.Status
                Detections   = if ($null -ne $r.Malicious) { "$($r.Malicious + $r.Suspicious)/$($r.Engines)" } else { $null }
                Malicious    = $r.Malicious
                Suspicious   = $r.Suspicious
                LastAnalysis = $r.LastAnalysis
                Link         = "https://www.virustotal.com/gui/file/$hash"
            }
        }
    }
}

<#
.SYNOPSIS
    Controls where symbols come from for stacks and thread start addresses.
.DESCRIPTION
    -Download Microsoft (default) fetches PDBs only for Windows and other Microsoft images, so the
    names of third-party modules never leave the machine. All fetches any module's PDB; None never
    downloads. Symbol servers come from _NT_SYMBOL_PATH (srv*cache*url) when set, else the Microsoft
    public server. PDBs are cached in the standard symbol store layout under -CachePath.
.EXAMPLE
    Set-PpSymbolOption -Download None
#>
function Set-PpSymbolOption {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Low')]
    param(
        [PowerProc.Symbols.SymbolDownload] $Download,
        [string] $CachePath,
        [string[]] $Server
    )
    if ($PSCmdlet.ShouldProcess('PowerProc symbol options', 'Change')) {
        if ($PSBoundParameters.ContainsKey('Download')) { [PowerProc.Symbols.SymbolStore]::DownloadPolicy = $Download }
        if ($CachePath) { [PowerProc.Symbols.SymbolStore]::CacheDirectory = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($CachePath) }
        if ($Server) { [PowerProc.Symbols.SymbolStore]::Servers = $Server }
        [PowerProc.Symbols.SymbolResolver]::Reset()
        Get-PpSymbolOption
    }
}

function Get-PpSymbolOption {
    [CmdletBinding()]
    param()
    $cache = [PowerProc.Symbols.SymbolStore]::CacheDirectory
    $size = if (Test-Path -LiteralPath $cache) { (Get-ChildItem -LiteralPath $cache -Recurse -File -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum } else { 0 }
    [pscustomobject]@{
        PSTypeName       = 'PowerProc.SymbolOption'
        Download         = [PowerProc.Symbols.SymbolStore]::DownloadPolicy
        Servers          = [PowerProc.Symbols.SymbolStore]::Servers
        CachePath        = $cache
        CacheSizeMB      = [math]::Round($size / 1MB, 1)
        PendingDownloads = [PowerProc.Symbols.SymbolStore]::PendingDownloads
        LastError        = [PowerProc.Symbols.SymbolStore]::LastError
    }
}

#endregion

Set-Alias -Name pp -Value Show-PowerProc
Set-Alias -Name ppps -Value Get-PpProcess
Set-Alias -Name pptree -Value Get-PpProcessTree
Set-Alias -Name ppwatch -Value Watch-PpActivity
Set-Alias -Name pk -Value Stop-PpProcessMatch
Set-Alias -Name Process-Kill -Value Stop-PpProcessMatch

Export-ModuleMember -Function @(
    'Show-PowerProc'
    'Get-PpProcess', 'Get-PpProcessTree', 'Get-PpThread', 'Get-PpModule', 'Get-PpHandle', 'Find-PpHandle'
    'Get-PpMemoryRegion', 'Get-PpToken', 'Get-PpConnection', 'Get-PpService', 'Get-PpSystem'
    'Stop-PpProcess', 'Stop-PpProcessMatch', 'Suspend-PpProcess', 'Resume-PpProcess', 'Set-PpProcessPriority', 'Set-PpProcessAffinity'
    'Watch-PpActivity', 'Trace-PpCommand', 'Read-PpTrace'
    'Get-PpTraceSession', 'Clear-PpTraceSession', 'Get-PpEtwProvider', 'Watch-PpEtwEvent'
    'Enable-PpBootTrace', 'Disable-PpBootTrace', 'Get-PpBootTrace'
    'Get-PpThreadStack', 'Save-PpProcessDump', 'Close-PpHandle', 'Get-PpEnvironment', 'Get-PpJob', 'Get-PpString'
    'Get-PpDotNetAssembly', 'Get-PpAutostart', 'Get-PpGpuUsage', 'Get-PpVirusTotal', 'Set-PpSymbolOption', 'Get-PpSymbolOption'
) -Alias 'pp', 'ppps', 'pptree', 'ppwatch', 'pk', 'Process-Kill'

# A boot trace armed before the last reboot has been recorded: collect it and remove the AutoLogger entry.
try {
    $bootTrace = [PowerProc.Tracing.BootTrace]::GetStatus()
    if ($bootTrace.HasRun) {
        if (Test-PpElevated) {
            $bootFile = [PowerProc.Tracing.BootTrace]::Disable()
            Write-Host "PowerProc: the boot trace was recorded and its AutoLogger entry removed. Open it with: pp -TraceFile '$bootFile'" -ForegroundColor Yellow
        }
        else {
            Write-Warning 'PowerProc: a boot trace was recorded. Run Disable-PpBootTrace in an elevated PowerShell to stop it and remove its AutoLogger entry.'
        }
    }
}
catch { Write-Verbose "Boot trace check failed: $_" }
