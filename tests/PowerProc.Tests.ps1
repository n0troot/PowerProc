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
        (Get-Command -Module PowerProc -CommandType Function).Count | Should -Be 40
        (Get-Alias pp).Definition | Should -Be 'Show-PowerProc'
        (Get-Alias ppwatch).Definition | Should -Be 'Watch-PpActivity'
        (Get-Alias pk).Definition | Should -Be 'Stop-PpProcessMatch'
        (Get-Alias Process-Kill).Definition | Should -Be 'Stop-PpProcessMatch'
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
        # module!function+0x.. with symbols (ntdll's come from the Microsoft symbol server), module+0x.. without
        ($threads | Where-Object StartSymbol -match '^[\w.-]+(![\w:<>~`]+)?(\+0x[0-9a-f]+)?$').Count | Should -BeGreaterThan 0
        ($threads | Where-Object StartSymbol -like 'ntdll!*').Count | Should -BeGreaterThan 0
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

Describe 'Kill by pattern (pk)' {
    BeforeAll {
        # Each throwaway cmd.exe carries a unique marker in its command line, so only these can ever match.
        $script:marker = "pkmarker$([guid]::NewGuid().ToString('n').Substring(0, 12))"
        function Start-Marked([string] $Tag) {
            Start-Process cmd -ArgumentList '/c', "ping -n 60 127.0.0.1 >nul & rem $script:marker-$Tag" -WindowStyle Hidden -PassThru
        }
        function Get-Candidates([string] $Pattern, [switch] $CommandLine) {
            $prov = [PowerProc.ProcessProvider]::new()
            $null = $prov.Refresh($true)
            ,[PowerProc.Tui.KillCandidate[]]@([PowerProc.Tui.KillPicker]::FindCandidates($prov, [regex]::new($Pattern, 'IgnoreCase'), [bool]$CommandLine))
        }
    }
    It 'folds children into their matched parent and kills the whole tree' {
        $cmd = Start-Marked solo
        try {
            Start-Sleep -Milliseconds 800
            $c = Get-Candidates "$script:marker-solo" -CommandLine
            $c | Should -HaveCount 1
            $c[0].Id | Should -Be $cmd.Id
            $c[0].CanKill | Should -BeTrue
            $ids = @($cmd.Id) + $c[0].Descendants.Id
            $ids.Count | Should -BeGreaterThan 1
            $results = Stop-PpProcessMatch "$script:marker-solo" -MatchCommandLine -Force -PassThru
            $results.Success | Should -Not -Contain $false
            Wait-Until { -not ($ids | Where-Object { Get-Process -Id $_ -ErrorAction SilentlyContinue }) } | Should -BeTrue
        }
        finally { if (-not $cmd.HasExited) { Stop-PpProcess -Id $cmd.Id -Tree -Confirm:$false -ErrorAction SilentlyContinue } }
    }
    It 'picks with arrows, marks with Space, toggles tree mode and cancels' {
        $a = Start-Marked a; $b = Start-Marked b
        try {
            Start-Sleep -Milliseconds 800
            $c = Get-Candidates "$script:marker-[ab]" -CommandLine
            $c | Should -HaveCount 2
            $one = [PowerProc.Tui.KillPicker]::Simulate($c, 'x', 'Down', 'Enter')
            $one.Targets | Should -HaveCount 1
            $one.Targets[0].Id | Should -Be $c[1].Id
            $one.Tree | Should -BeTrue
            ([PowerProc.Tui.KillPicker]::Simulate($c, 'x', 'Space', 'Space', 'Enter')).Targets | Should -HaveCount 2
            ([PowerProc.Tui.KillPicker]::Simulate($c, 'x', 'a', 'Enter')).Targets | Should -HaveCount 2
            ([PowerProc.Tui.KillPicker]::Simulate($c, 'x', 't', 'Enter')).Tree | Should -BeFalse
            [PowerProc.Tui.KillPicker]::Simulate($c, 'x', 'Esc') | Should -BeNullOrEmpty
            $screen = [PowerProc.Tui.KillPicker]::RenderToText($c, 'edge', 110, 'Space')
            $screen | Should -Match '/edge/'
            $screen | Should -Match 'cmd\.exe'
            $screen | Should -Match '1 marked'
            $screen | Should -Match 'kill tree'
            $a.HasExited | Should -BeFalse
        }
        finally { foreach ($p in $a, $b) { if (-not $p.HasExited) { Stop-PpProcess -Id $p.Id -Tree -Confirm:$false -ErrorAction SilentlyContinue } } }
    }
    It 'supports -WhatIf' {
        $cmd = Start-Marked whatif
        try {
            Start-Sleep -Milliseconds 800
            Stop-PpProcessMatch "$script:marker-whatif" -MatchCommandLine -WhatIf
            Start-Sleep -Milliseconds 200
            $cmd.HasExited | Should -BeFalse
        }
        finally { Stop-PpProcess -Id $cmd.Id -Tree -Confirm:$false -ErrorAction SilentlyContinue }
    }
    It 'never offers this session or the processes hosting it' {
        $all = Get-Candidates '^pwsh\.exe$'
        $c = @($all | Where-Object { $_.Id -eq $PID -or $_.Descendants.Id -contains $PID })
        $c | Should -HaveCount 1
        $c.CanKill | Should -BeFalse
        $c.BlockReason | Should -Match 'current PowerShell session'
    }
    It 'never offers protected processes' {
        $c = Get-Candidates '^lsass\.exe$'
        $c.CanKill | Should -Not -Contain $true
        { Stop-PpProcessMatch '^lsass\.exe$' -Force -ErrorAction Stop } | Should -Throw '*Refusing*'
        Get-Process lsass | Should -Not -BeNullOrEmpty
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
        Render @('Left', 'Left', 'Left') -Id $PID | Should -Match 'SeChangeNotifyPrivilege'
        Render @('Left', 'Left') -Id $PID | Should -Match 'APPDATA'
    }
    It 'shows help' {
        Render @('F1') | Should -Match 'Safety'
    }
    It 'renders live activity' -Skip:(-not $script:IsAdmin) {
        $screen = Render @('wait:2500') -View Activity
        $screen | Should -Match 'REC'
        $screen | Should -Match 'Operation'
    }
    It 'shows a thread stack from the Threads tab' {
        $p = Start-Throwaway
        try {
            Start-Sleep -Milliseconds 500
            $screen = Render @('Right', 'wait:300', 'Enter', 'wait:300') -Id $p.Id
            $screen | Should -Match 'user-mode frames'
            $screen | Should -Match 'ntdll'
        }
        finally { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
    }
}

Describe 'Symbols and stacks' {
    It 'resolves ntdll addresses to function names' {
        $mods = Get-PpModule -Id $PID -Name ntdll.dll
        $img = [PowerProc.Symbols.PeFile]::Read($mods.Path)
        $img.PdbName | Should -Be 'ntdll.pdb'
        $p = $false
        $name = [PowerProc.Symbols.SymbolResolver]::Format('ntdll.dll', $img, 0x1000, $true, [ref]$p)
        $name | Should -Match '^ntdll[!+]'
    }
    It 'walks the stack of another process''s thread' {
        $p = Start-Throwaway
        try {
            Start-Sleep -Milliseconds 500
            $st = Get-PpThreadStack -Id $p.Id | Select-Object -First 1
            $st.Frames.Count | Should -BeGreaterThan 2
            ($st.Frames.Symbol -join "`n") | Should -Match 'ntdll'
        }
        finally { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
    }
    It 'refuses to walk this shell''s threads or lsass' {
        { Get-PpThreadStack -Id $PID -ThreadId ([AppDomain]::GetCurrentThreadId()) -ErrorAction Stop } | Should -Throw '*current PowerShell*'
        $l = Get-Process lsass
        { Get-PpThreadStack -Id $l.Id -ThreadId $l.Threads[0].Id -ErrorAction Stop } | Should -Throw '*never inspected*'
    }
}

Describe 'Deep inspection' {
    It 'reads another process''s environment' {
        $env:PP_TEST_ENV = "value-$PID"
        $p = Start-Throwaway
        try {
            (Get-PpEnvironment -Id $p.Id -Name PP_TEST_ENV).Value | Should -Be "value-$PID"
        }
        finally { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue; Remove-Item Env:PP_TEST_ENV }
    }
    It 'extracts strings from a file and from memory' {
        $s = @(Get-PpString -Path "$env:windir\System32\cmd.exe" -MinLength 10 | Select-Object -First 200)
        $s.Count | Should -BeGreaterThan 10
        $p = Start-Process cmd -ArgumentList '/k', "rem pp-memory-marker-$PID" -WindowStyle Hidden -PassThru
        try {
            Start-Sleep -Milliseconds 500
            (Get-PpString -Id $p.Id -Memory -MinLength 12 | Where-Object Text -like "*pp-memory-marker-$PID*" | Select-Object -First 1) | Should -Not -BeNullOrEmpty
        }
        finally { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
    }
    It 'writes a mini dump of a throwaway process, and never of lsass or itself' {
        $p = Start-Throwaway
        $path = Join-Path $env:TEMP "pp-test-$PID.dmp"
        try {
            $f = Save-PpProcessDump -Id $p.Id -Path $path -Confirm:$false
            $f.Length | Should -BeGreaterThan 1KB
            Save-PpProcessDump -Id (Get-Process lsass).Id -Path "$path.2" -Confirm:$false -ErrorAction SilentlyContinue -ErrorVariable e1
            $e1 | Should -Not -BeNullOrEmpty
            Save-PpProcessDump -Id $PID -Path "$path.3" -Confirm:$false -ErrorAction SilentlyContinue -ErrorVariable e2
            $e2 | Should -Not -BeNullOrEmpty
            Test-Path "$path.2", "$path.3" | Should -Not -Contain $true
        }
        finally { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue; Remove-Item $path -ErrorAction SilentlyContinue }
    }
    It 'closes a file handle held by another process' {
        $file = Join-Path $env:TEMP "pp-locked-$PID.txt"
        Set-Content $file 'locked'
        $holder = Start-Process pwsh -ArgumentList '-NoProfile', '-Command', "`$f = [IO.File]::Open('$file', 'Open', 'Read', 'None'); Start-Sleep 60" -WindowStyle Hidden -PassThru
        try {
            Wait-Until { @(Get-PpHandle -Id $holder.Id -Type File -Name "*pp-locked-$PID*").Count -gt 0 } 10000 | Should -BeTrue
            { Remove-Item $file -ErrorAction Stop } | Should -Throw
            $r = Get-PpHandle -Id $holder.Id -Type File -Name "*pp-locked-$PID*" | Close-PpHandle -Confirm:$false -PassThru
            $r.Success | Should -BeTrue
            { Remove-Item $file -ErrorAction Stop } | Should -Not -Throw
        }
        finally { Stop-Process -Id $holder.Id -Force -ErrorAction SilentlyContinue; Remove-Item $file -ErrorAction SilentlyContinue }
    }
    It 'refuses to close handles in this shell' {
        (Close-PpHandle -ProcessId $PID -Handle 4 -Confirm:$false -PassThru -ErrorAction SilentlyContinue).Success | Should -BeFalse
    }
    It 'lists .NET assemblies of a PowerShell process' {
        $p = Start-Process pwsh -ArgumentList '-NoProfile', '-NoExit', '-Command', '1' -WindowStyle Hidden -PassThru
        try {
            Start-Sleep 3
            (Get-PpDotNetAssembly -Id $p.Id).Name | Should -Contain 'System.Management.Automation'
        }
        finally { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
    }
    It 'lists autostart locations' {
        $all = Get-PpAutostart
        $all.Count | Should -BeGreaterThan 10
        ($all | Where-Object Category -eq 'Service').Count | Should -BeGreaterThan 0
        [PowerProc.Autostart]::ResolveImage('"C:\Program Files\x\y.exe" --flag') | Should -Be 'C:\Program Files\x\y.exe'
        [PowerProc.Autostart]::ResolveImage('%windir%\system32\notepad.exe /a') | Should -Be "$env:windir\system32\notepad.exe"
    }
    It 'reports job membership and GPU use without failing' {
        { Get-PpJob -Id $PID -ErrorAction Stop } | Should -Not -Throw
        try { $null = Get-PpGpuUsage -SampleMilliseconds 200 }
        catch { Set-ItResult -Inconclusive -Because "no GPU counters: $_" }
    }
    It 'refuses VirusTotal lookups without an API key and never uploads' {
        $saved = $env:VT_API_KEY
        Remove-Item Env:VT_API_KEY -ErrorAction SilentlyContinue
        try { { Get-PpVirusTotal -Id $PID -ApiKey '' } | Should -Throw '*API key*' }
        finally { if ($saved) { $env:VT_API_KEY = $saved } }
        (Get-Command Get-PpVirusTotal).Definition | Should -Not -Match 'Invoke-RestMethod[^\n]*-Method\s+Post'
    }
    It 'reports boot trace status and changes nothing with -WhatIf' -Skip:(-not $script:IsAdmin) {
        $before = Get-PpBootTrace
        Enable-PpBootTrace -WhatIf
        (Get-PpBootTrace).Configured | Should -Be $before.Configured
    }
}

Describe 'Stacks, saved traces and replay' -Skip:(-not $script:IsAdmin) {
    It 'captures stacks, saves an .etl and replays it with the same events' {
        $dir = Join-Path $env:TEMP "pp-etl-$PID"
        $etl = Join-Path $dir 'test.etl'
        $key = "HKCU\Software\PowerProcEtl$PID"
        try {
            # The value is read back when the event arrives (ETW flushes every second): give it time before the delete.
            $s = Trace-PpCommand -Summary -Kind 'Process, Registry' -Stack -OutFile $etl -ScriptBlock ([scriptblock]::Create("reg add $key /v Answer /d forty-two /f >`$null; Start-Sleep 3; reg delete $key /f >`$null"))
            Test-Path $etl | Should -BeTrue
            Test-Path (Join-Path $dir 'test.ppmeta.json') | Should -BeTrue
            $set = $s.Events | Where-Object { $_.Operation -eq 'RegSetValue' -and $_.Path -eq "$key\Answer" } | Select-Object -First 1
            $set | Should -Not -BeNullOrEmpty
            $set.HasStack | Should -BeTrue
            ($set.Stack.Symbol -join "`n") | Should -Match 'advapi32|KERNELBASE|reg!'
            $set.Detail | Should -Match 'read after write'

            $replay = @(Read-PpTrace $etl -ProcessName reg -Kind Registry)
            $rset = $replay | Where-Object { $_.Operation -eq 'RegSetValue' -and $_.Path -eq "$key\Answer" } | Select-Object -First 1
            $rset | Should -Not -BeNullOrEmpty
            $rset.HasStack | Should -BeTrue
        }
        finally { Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

Describe 'pp.exe' -Skip:(-not (Test-Path (Join-Path $PSScriptRoot '..\out\exe\pp.exe'))) {
    BeforeAll { $script:Exe = Join-Path $PSScriptRoot '..\out\exe\pp.exe' }
    It 'runs without PowerShell' {
        & $script:Exe version | Should -Match '^pp \d'
        (& $script:Exe ps pwsh) -join "`n" | Should -Match "$PID"
        & $script:Exe kill zzz-no-such-process 2>$null
        $LASTEXITCODE | Should -Be 1
    }
}
