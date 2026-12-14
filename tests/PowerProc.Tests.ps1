#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
# Run with ./build.ps1 -Test (tests import the module, which locks the engine DLL for that process).
# Tracing tests need an elevated PowerShell and are skipped otherwise.
# Only processes started by these tests are ever suspended, reprioritized or killed.

BeforeDiscovery {
    $script:IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\module\PowerProc') -Force
    $script:IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

    function Start-Throwaway([int] $Seconds = 60) {
        Start-Process ping -ArgumentList '-n', $Seconds, '127.0.0.1' -WindowStyle Hidden -PassThru
    }
    function Wait-Until([scriptblock] $Condition, [int] $TimeoutMs = 5000) {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        while ($sw.ElapsedMilliseconds -lt $TimeoutMs) { if (& $Condition) { return $true }; Start-Sleep -Milliseconds 100 }
        return $false
    }
}

Describe 'Module' {
    It 'exports all commands and aliases' {
        (Get-Command -Module PowerProc -CommandType Function).Count | Should -Be 23
        (Get-Alias pp).Definition | Should -Be 'Show-PowerProc'
        (Get-Alias ppwatch).Definition | Should -Be 'Watch-PpActivity'
    }
    It 'has help for every command' {
        foreach ($c in Get-Command -Module PowerProc -CommandType Function) {
            (Get-Help $c.Name).Synopsis | Should -Not -BeNullOrEmpty -Because $c.Name
        }
    }
}

Describe 'Process inspection' {
    It 'describes the current process' {
        $me = Get-PpProcess -Id $PID
        $me.Name | Should -Be 'pwsh.exe'
        $me.ParentId | Should -Be (Get-CimInstance Win32_Process -Filter "ProcessId=$PID").ParentProcessId
        $me.Path | Should -Be (Get-Process -Id $PID).Path
        $me.CommandLine | Should -Not -BeNullOrEmpty
        $me.UserSid | Should -Be ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
        $me.IntegrityLevel | Should -BeIn 'Medium', 'High', 'System'
        $me.Architecture | Should -Be 'x64'
        $me.ThreadCount | Should -BeGreaterThan 0
        $me.PrivateBytes | Should -BeGreaterThan 1MB
        $me.CpuPercent | Should -BeGreaterOrEqual 0
    }
    It 'matches names with or without .exe and wildcards' {
        (Get-PpProcess pwsh).Id | Should -Contain $PID
        (Get-PpProcess 'pws*').Id | Should -Contain $PID
        (Get-PpProcess pwsh.exe).Id | Should -Contain $PID
    }
    It 'finds service hosts' {
        $svchost = Get-PpProcess -ServiceHost | Where-Object Services -contains 'EventLog'
        $svchost | Should -Not -BeNullOrEmpty
    }
    It 'builds a tree rooted at the current process' {
        $child = Start-Throwaway
        try {
            Start-Sleep -Milliseconds 300
            $tree = Get-PpProcessTree -Id $PID
            $tree[0].Process.Id | Should -Be $PID
            ($tree | Where-Object { $_.Process.Id -eq $child.Id }).Prefix | Should -Match '─ $'
        }
        finally { Stop-Process -Id $child.Id -ErrorAction SilentlyContinue }
    }
    It 'lists threads with resolved start addresses' {
        $threads = Get-PpThread -Id $PID
        $threads.Count | Should -BeGreaterThan 3
        $threads | ForEach-Object { $_.ProcessId | Should -Be $PID }
        ($threads | Where-Object StartSymbol -match '\.(dll|exe)\+0x').Count | Should -BeGreaterThan 0
    }
    It 'lists modules and verifies signatures' {
        $ntdll = Get-PpModule -Id $PID -Name ntdll.dll -VerifySignature
        $ntdll.Path | Should -BeLike '*\System32\ntdll.dll'
        $ntdll.Signature | Should -Be 'Valid'
    }
    It 'lists memory regions with mapped files' {
        $regions = Get-PpMemoryRegion -Id $PID -Type Image
        ($regions | Where-Object MappedFile -like '*ntdll.dll').Count | Should -BeGreaterThan 0
    }
    It 'reads the process token' {
        $t = Get-PpToken -Id $PID
        $t.UserSid | Should -Be ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
        $t.Privileges.Name | Should -Contain 'SeChangeNotifyPrivilege'
        $t.Groups.Count | Should -BeGreaterThan 2
    }
}

Describe 'Handles' {
    BeforeAll {
        $script:lockPath = Join-Path $env:TEMP "pp-test-$PID.lock"
        $script:lock = [IO.File]::Open($script:lockPath, 'Create', 'ReadWrite', 'None')
    }
    AfterAll {
        $script:lock.Dispose()
        [IO.File]::Delete($script:lockPath)
    }
    It 'lists the file handles of a process' {
        $h = Get-PpHandle -Id $PID -Type File -Name "*pp-test-$PID.lock"
        $h | Should -HaveCount 1
        $h.Handle | Should -Be $script:lock.SafeFileHandle.DangerousGetHandle().ToInt64()
    }
    It 'finds who has a file open' {
        $hits = Find-PpHandle "pp-test-$PID.lock"
        $hits.ProcessId | Should -Contain $PID
    }
    It 'resolves registry key handles to hive names' {
        (Get-PpHandle -Id $PID -Type Key).Name | Where-Object { $_ -like 'HKLM*' } | Should -Not -BeNullOrEmpty
    }
}

Describe 'Network, services, system' {
    It 'maps a listening socket to this process' {
        $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
        $listener.Start()
        try {
            $port = $listener.LocalEndpoint.Port
            $c = Get-PpConnection -LocalPort $port -State Listen
            $c.ProcessId | Should -Be $PID
            $c.ProcessName | Should -Be 'pwsh.exe'
            $c.Protocol | Should -Be 'TCP'
        }
        finally { $listener.Stop() }
    }
    It 'shows an established loopback connection on both ends' {
        $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
        $listener.Start()
        $client = [Net.Sockets.TcpClient]::new()
        try {
            $client.Connect([Net.IPAddress]::Loopback, $listener.LocalEndpoint.Port)
            $server = $listener.AcceptTcpClient()
            $est = Get-PpConnection -ProcessId $PID -State Established | Where-Object { $_.RemotePort -eq $listener.LocalEndpoint.Port -or $_.LocalPort -eq $listener.LocalEndpoint.Port }
            $est.Count | Should -Be 2
            $server.Dispose()
        }
        finally { $client.Dispose(); $listener.Stop() }
    }
    It 'lists services with their host process' {
        $s = Get-PpService -Name EventLog
        $s.State | Should -Be 'Running'
        $s.ProcessId | Should -BeGreaterThan 0
        $s.ProcessName | Should -Be 'svchost.exe'
        $s.StartType | Should -Be 'Automatic'
    }
    It 'samples system counters' {
        $s = Get-PpSystem -SampleMilliseconds 300
        $s.CpuPercent | Should -BeGreaterOrEqual 0
        $s.CpuPercent | Should -BeLessOrEqual 100
        $s.CoreCpuPercent.Count | Should -Be ([Environment]::ProcessorCount)
        $s.TotalMemory | Should -BeGreaterThan 1GB
        $s.ProcessCount | Should -BeGreaterThan 10
    }
}

Describe 'Process actions (on throwaway processes only)' {
    It 'suspends, resumes, reprioritizes and terminates' {
        $p = Start-Throwaway
        try {
            Start-Sleep -Milliseconds 300
            Suspend-PpProcess -Id $p.Id -Confirm:$false
            (Get-PpProcess -Id $p.Id -SampleMilliseconds 0).IsSuspended | Should -BeTrue
            Resume-PpProcess -Id $p.Id
            (Get-PpProcess -Id $p.Id -SampleMilliseconds 0).IsSuspended | Should -BeFalse
            Set-PpProcessPriority -Id $p.Id -Priority BelowNormal -Confirm:$false
            (Get-Process -Id $p.Id).PriorityClass | Should -Be 'BelowNormal'
            Set-PpProcessAffinity -Id $p.Id -Processor 0 -Confirm:$false
            (Get-Process -Id $p.Id).ProcessorAffinity | Should -Be 1
            $r = Stop-PpProcess -Id $p.Id -Confirm:$false -PassThru
            $r.Success | Should -BeTrue
            Wait-Until { $p.HasExited } | Should -BeTrue
        }
        finally { if (-not $p.HasExited) { $p.Kill() } }
    }
    It 'terminates a whole process tree' {
        $cmd = Start-Process cmd -ArgumentList '/c', 'ping -n 60 127.0.0.1 >nul' -WindowStyle Hidden -PassThru
        Start-Sleep -Milliseconds 800
        $ids = (Get-PpProcessTree -Id $cmd.Id).Process.Id
        $ids.Count | Should -BeGreaterThan 1
        $results = Stop-PpProcess -Id $cmd.Id -Tree -Confirm:$false -PassThru
        $results.Success | Should -Not -Contain $false
        Wait-Until { -not ($ids | Where-Object { Get-Process -Id $_ -ErrorAction SilentlyContinue }) } | Should -BeTrue
    }
    It 'refuses to hit a recycled PID' {
        $p = Start-Throwaway
        try {
            Start-Sleep -Milliseconds 300
            { Stop-PpProcess -Id $p.Id -StartTime ([datetime]'2000-01-01') -Confirm:$false -ErrorAction Stop } | Should -Throw '*reused*'
            $p.HasExited | Should -BeFalse
        }
        finally { $p.Kill() }
    }
    It 'supports -WhatIf' {
        $p = Start-Throwaway
        try {
            Stop-PpProcess -Id $p.Id -WhatIf
            Start-Sleep -Milliseconds 200
            $p.HasExited | Should -BeFalse
        }
        finally { $p.Kill() }
    }
}

Describe 'Safety guard' {
    It 'never terminates <_>' -ForEach 'csrss', 'wininit', 'lsass', 'smss', 'services' {
        $target = Get-Process -Name $_ -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $target) { Set-ItResult -Skipped -Because "$_ is not running"; return }
        { Stop-PpProcess -Id $target.Id -Confirm:$false -ErrorAction Stop } | Should -Throw '*critical Windows process*'
        Get-Process -Id $target.Id | Should -Not -BeNullOrEmpty
    }
    It 'never touches security software' {
        $mp = Get-Process MsMpEng -ErrorAction SilentlyContinue
        if (-not $mp) { Set-ItResult -Skipped -Because 'Defender is not running'; return }
        { Suspend-PpProcess -Id $mp.Id -Confirm:$false -ErrorAction Stop } | Should -Throw '*security product*'
    }
    It 'refuses to suspend the current shell' {
        { Suspend-PpProcess -Id $PID -Confirm:$false -ErrorAction Stop } | Should -Throw '*freeze this session*'
    }
    It 'refuses System and Idle' {
        { Stop-PpProcess -Id 4 -Confirm:$false -ErrorAction Stop } | Should -Throw '*cannot be touched*'
    }
    It 'refuses Realtime priority without -Force' {
        $p = Start-Throwaway
        try {
            { Set-PpProcessPriority -Id $p.Id -Priority Realtime -Confirm:$false -ErrorAction Stop } | Should -Throw '*Realtime*'
            (Get-Process -Id $p.Id).PriorityClass | Should -Not -Be 'RealTime'
        }
        finally { $p.Kill() }
    }
    It 'never inspects lsass' {
        $lsass = Get-Process lsass
        { Get-PpModule -Id $lsass.Id -ErrorAction Stop } | Should -Throw '*never inspected*'
        { Get-PpMemoryRegion -Id $lsass.Id -ErrorAction Stop } | Should -Throw '*never inspected*'
        Get-PpHandle -Id $lsass.Id -WarningAction SilentlyContinue | Where-Object Name | Should -BeNullOrEmpty
    }
}

Describe 'Activity tracing' -Skip:(-not $script:IsAdmin) {
    It 'records what a child command does, with results and command lines' {
        $file = Join-Path $env:TEMP "pp-trace-$PID.txt"
        $key = "HKCU\Software\PowerProcTest$PID"
        $s = Trace-PpCommand -Summary -ScriptBlock ([scriptblock]::Create(
            "cmd /c `"echo hi> $file & reg add $key /v Answer /d 42 /f >nul & reg delete $key /f >nul & del $file`""))
        $s.ExitCode | Should -Be 0
        $s.Processes | Where-Object { $_ -like 'reg.exe*reg*add*' } | Should -Not -BeNullOrEmpty
        $s.FilesCreated | Should -Contain $file
        $s.FilesWritten | Should -Contain $file
        $s.FilesDeleted | Should -Contain $file
        $s.RegistryCreated | Should -Contain $key
        $s.RegistryWritten | Should -Contain "$key\Answer"
        $s.RegistryDeleted | Should -Contain $key
        $create = $s.Events | Where-Object { $_.Operation -eq 'CreateFile' -and $_.Path -eq $file } | Select-Object -First 1
        $create.Result | Should -Be 'SUCCESS'
        $create.Duration | Should -Not -BeNullOrEmpty
    }
    It 'reports failures with NT status names' {
        $missingDir = "C:\pp-does-not-exist-$PID"
        $ev = Trace-PpCommand -Kind File -ScriptBlock ([scriptblock]::Create("cmd /c `"type $missingDir\nope.txt 2>nul`""))
        $hits = @($ev | Where-Object { $_.Path -like "$missingDir*" })
        $hits | Should -Not -BeNullOrEmpty
        $hits.Result | Where-Object { $_ -in 'NAME NOT FOUND', 'PATH NOT FOUND', 'NO SUCH FILE' } | Should -Not -BeNullOrEmpty
        $hits[0].IsFailure | Should -BeTrue
    }
    It 'streams events for a process with Watch-PpActivity' {
        $marker = Join-Path $env:TEMP "pp-watch-$PID.txt"
        $worker = Start-Process cmd -ArgumentList '/c', "ping -n 3 127.0.0.1 >nul & echo x> $marker & del $marker" -WindowStyle Hidden -PassThru
        $ev = Watch-PpActivity -ProcessId $worker.Id -Kind File -Path "pp-watch-$PID" -Seconds 8
        $ev.Operation | Should -Contain 'CreateFile'
        $ev.Operation | Should -Contain 'WriteFile'
        ($ev | Select-Object -First 1).ProcessName | Should -Be 'cmd.exe'
    }
    It 'resolves network peers from DNS answers' {
        $ev = Trace-PpCommand -Kind 'Network,Dns' -ScriptBlock { curl.exe -s -o NUL --max-time 5 https://example.com }
        $dns = $ev | Where-Object Category -eq 'Dns' | Select-Object -First 1
        if (-not $dns) { Set-ItResult -Inconclusive -Because 'no network access'; return }
        $dns.Path | Should -Be 'example.com'
        # curl may also talk to a local proxy; at least one connect must name the host from DNS.
        (($ev | Where-Object Operation -eq 'TCP Connect').Path -join "`n") | Should -Match 'example\.com'
    }
    It 'cleans up its ETW sessions' {
        Get-PpTraceSession -PowerProcOnly | Where-Object OwnerProcessId -eq $PID | Should -BeNullOrEmpty
    }
    It 'stops stale sessions left by dead shells' {
        $name = 'PowerProc-999999-1'
        logman start $name -ets -rt -p Microsoft-Windows-Kernel-Process 0x10 | Out-Null
        try {
            (Get-PpTraceSession -PowerProcOnly).Name | Should -Contain $name
            Clear-PpTraceSession -Confirm:$false | Should -Contain $name
            (Get-PpTraceSession -PowerProcOnly).Name | Should -Not -Contain $name
        }
        finally { logman stop $name -ets 2>$null | Out-Null }
    }
    It 'decodes arbitrary providers with Watch-PpEtwEvent' {
        # whoami.exe starts ~3 s from now, after the trace is up (ver would be a cmd built-in).
        Start-Process cmd -ArgumentList '/c', 'ping -n 4 127.0.0.1 >nul & whoami >nul' -WindowStyle Hidden
        $ev = Watch-PpEtwEvent Microsoft-Windows-Kernel-Process -Keyword 0x10 -EventId 1 -Seconds 8 -MaxEvents 1
        $ev | Should -Not -BeNullOrEmpty
        $ev.Data.ImageName | Should -Match '\.exe$'
        $ev.Data.ProcessID | Should -BeGreaterThan 0
    }
}

Describe 'Live UI (headless render)' {
    BeforeAll {
        function Render([string[]] $Keys, [int] $Id = 0, [string] $View = 'Processes') {
            $o = [PowerProc.Tui.PowerProcOptions]::new()
            $o.StartView = $View
            if ($Id) { $o.ProcessId = $Id }
            [PowerProc.Tui.PowerProcApp]::RenderToText($o, 140, 40, [string[]]$Keys)
        }
    }
    It 'renders the process view with the current process' {
        $screen = Render @('/', 'p', 'w', 's', 'h', 'Enter')
        $screen | Should -Match 'PowerProc'
        $screen | Should -Match "pwsh\.exe\s+$PID"
    }
    It 'renders services, network and system views' {
        Render @('2') | Should -Match 'services'
        Render @('3') | Should -Match 'endpoints'
        Render @('5', 'wait:300') | Should -Match 'logical processors'
    }
    It 'renders process details tabs' {
        Render @() -Id $PID | Should -Match 'Command line'
        Render @('Right') -Id $PID | Should -Match 'Start address'
        Render @('Right', 'Right') -Id $PID | Should -Match 'Base.+Size.+Path'
        Render @('Left') -Id $PID | Should -Match 'SeChangeNotifyPrivilege'
    }
    It 'shows help' {
        Render @('F1') | Should -Match 'Safety'
    }
    It 'renders live activity' -Skip:(-not $script:IsAdmin) {
        $screen = Render @('wait:2500') -View Activity
        $screen | Should -Match 'REC'
        $screen | Should -Match 'Operation'
    }
}
