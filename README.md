<p align="center">
  <img src="assets/logo.svg" alt="PowerProc logo" width="168">
</p>

<h1 align="center">PowerProc</h1>

<p align="center"><b>Deep process inspection and live system activity tracing, living in the PowerShell console.</b></p>

PowerProc is a PowerShell 7 module backed by a native C# engine. It uses documented Windows APIs only: no drivers, no services, no third-party dependencies. It gives you:

- **Inspection in the spirit of [System Informer](https://github.com/winsiderss/systeminformer):**
  - processes, threads, modules, handles, memory regions and tokens
  - network endpoints and services
  - all as objects you can pipe, sort and export
- **Live activity tracing:**
  - file, registry, network, DNS, process and image-load events from kernel ETW providers
  - each event has an operation, path, NT status result, detail and duration
  - plus `Trace-PpCommand { … }` to see what a command touched
  - **call stacks** on events, kernel and user mode, resolved to function names with symbols from the Microsoft symbol server
  - **save traces to .etl and reopen them** later, on this machine or another, through the same decoder
  - **boot tracing**, opt-in and self-removing
- **Debugger-grade extras:** on-demand thread stacks, memory dumps, closing a handle in another process, environment variables, job objects, strings, .NET assemblies, autostart locations, GPU usage and a VirusTotal hash lookup.
- **A full-screen live task manager** (`pp`): a process tree, services, network, a live activity view and system graphs, all keyboard-driven.
- **Kill by pattern** (`pk edge`): a regex search with a small inline picker to choose what to kill, tree and all.
- **`pp.exe`**: the live UI and the core commands as one self-contained file, for cmd and machines without PowerShell 7.

![pp: process tree](docs/screenshots/processes.png)

---

## Contents

- [Features](#features)
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick start](#quick-start)
- [The live UI (`pp`)](#the-live-ui-pp)
- [Command reference](#command-reference)
  - [Processes](#processes)
  - [Threads, modules, handles, memory, tokens](#threads-modules-handles-memory-tokens)
  - [Network, services, system](#network-services-system)
  - [Process actions](#process-actions)
  - [Activity tracing](#activity-tracing)
  - [Tracing a command](#tracing-a-command)
  - [Call stacks and symbols](#call-stacks-and-symbols)
  - [Saving and reopening traces](#saving-and-reopening-traces)
  - [Boot tracing](#boot-tracing)
  - [Deep inspection](#deep-inspection)
  - [Generic ETW](#generic-etw)
- [pp.exe (no PowerShell needed)](#ppexe-no-powershell-needed)
- [Activity event reference](#activity-event-reference)
- [Safety model](#safety-model)
- [How it works](#how-it-works)
- [Performance](#performance)
- [Troubleshooting](#troubleshooting)
- [Development](#development)
- [Limitations](#limitations)

---

## Features

| | |
|---|---|
| **Processes** | CPU %, private bytes, working set, I/O rates, threads, handles, user, integrity level, elevation, PPL protection, architecture, command line, hosted services, suspended state; parent/child tree with PID-reuse detection |
| **Threads** | Per-thread CPU %, state and wait reason, context switches/s, start address resolved to `module!function`; the full user-mode call stack of any thread on demand |
| **Modules** | Loaded DLLs with version info and optional Authenticode verification (`-UnsignedOnly`) |
| **Handles** | Every open handle with its name (file paths, `HKLM\…` keys, target processes and threads, sections, events…); find who has a file or key open, and close it |
| **Memory** | Full virtual memory map with protection, type and mapped file; spot private executable or RWX memory |
| **Tokens** | User, SID, integrity, elevation type, groups and privileges |
| **Network** | TCP/UDP endpoints with owning process; remote host names from observed DNS answers or reverse lookup |
| **Services** | State, start type, account, binary path and host process |
| **System** | Total and per-core CPU, memory, commit, cache and pools, I/O and network throughput, history graphs |
| **Actions** | Kill (and kill tree), suspend and resume, priority, affinity, guarded against hurting Windows; `pk` finds processes by regex and lets you pick what to kill |
| **Activity tracing** | File, registry, network, DNS, process and image events with results, durations, command lines and child-process following |
| **Command tracing** | Run anything and get a summary of the files, registry keys, processes, connections and DNS names it touched |
| **Call stacks** | Kernel and user stacks captured by ETW with the interesting events (stack walks are filtered to chosen event IDs), named with DbgHelp and PDBs from the Microsoft symbol server |
| **Saved traces** | Write `.etl` files plus a metadata file with the state at start (open files and keys, module lists, PDB signatures), reopen them in the UI or with `Read-PpTrace` |
| **Boot tracing** | One-shot ETW AutoLogger: record the next boot, collected and removed automatically afterwards |
| **More per-process detail** | Environment variables, job object and limits, .NET assemblies and app domains, autostart entries that launch it, GPU utilization and memory, strings in the image or in memory |
| **Dumps** | Mini or full memory dumps (MiniDumpWriteDump), behind the same guard as everything else |
| **VirusTotal** | Opt-in, hash-only lookup: files are never uploaded |
| **Registry values** | A `RegSetValue` without data in the event is read back right after it, labelled "read after write" |
| **Generic ETW** | Decode events from any manifest, MOF or TraceLogging provider; list providers and running trace sessions |

## Requirements

- Windows 10 or 11, x64
- PowerShell 7.4 or later (`pwsh`)
- **Administrator** rights for activity tracing (`Watch-PpActivity`, `Trace-PpCommand`, `Watch-PpEtwEvent` and the Activity view), because ETW kernel providers need elevation. Everything else works unelevated; you just see less detail about other users' and system processes.
- For the live UI, a terminal with 24-bit color and Unicode, such as Windows Terminal
- To build from source: the .NET SDK 8 or later
- `pp.exe` needs nothing at all: it carries its own .NET runtime

## Installation

### One-liner (latest GitHub release)

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/n0troot/PowerProc/main/install.ps1)))
```

This downloads the latest release and installs it into your PowerShell module path, versioned as `PowerProc\<version>`. Commands and aliases (`pp`, `pk`, `ppps`, `pptree`, `ppwatch`) then **auto-load in every session**, with no `Import-Module` and no profile edits.

It also installs **`pp.exe`** into `%LOCALAPPDATA%\Programs\PowerProc` (`%ProgramFiles%\PowerProc` with `-Scope AllUsers`) and **asks whether to add it to your PATH**, so `pp` works in cmd and other shells too. Skip the question with `-AddToPath` or `-NoPath`, or leave the exe out with `-NoExe`. Inside PowerShell, the module's `pp` alias takes precedence over `pp.exe`.

To install for all users (into `$env:ProgramFiles\PowerShell\Modules`), run it from an elevated shell:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/n0troot/PowerProc/main/install.ps1))) -Scope AllUsers
```

> If your Documents folder is synced by OneDrive, the per-user install is synced too. Use `-Scope AllUsers` to keep it local.

### From source

```powershell
git clone https://github.com/n0troot/PowerProc
cd PowerProc
./install.ps1                    # builds the engine if needed, then installs (CurrentUser)
./install.ps1 -Scope AllUsers    # elevated
```

### Without installing

```powershell
./build.ps1
Import-Module ./module/PowerProc
```

### PowerShell Gallery

The module is packaged for the PowerShell Gallery (`tools/Build-Package.ps1 -Publish`). Once published, it installs the standard way:

```powershell
Install-PSResource PowerProc      # or: Install-Module PowerProc -Scope CurrentUser
```

### Uninstall

```powershell
./install.ps1 -Uninstall                     # module, pp.exe and its PATH entry; or -Scope AllUsers -Uninstall
# from the web:
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/n0troot/PowerProc/main/install.ps1))) -Uninstall
```

## Quick start

```powershell
pp                                          # the live task manager (F1 shows every key)
pp -View Activity                           # straight into live activity (admin)
pp -Id 1234                                 # straight into one process's details
pk edge                                     # find msedge.exe & co. by regex, pick one, kill its tree

Get-PpProcess | Sort-Object CpuPercent -Descending | Select-Object -First 10
Get-PpProcessTree -Id $PID                    # this shell and everything it started
Find-PpHandle C:\temp\report.xlsx             # who is locking this file?
Get-PpConnection -State Established -ResolveHostName

Watch-PpActivity -ProcessName notepad         # live activity of one app (admin)
Trace-PpCommand { winget install jq } -Summary   # what did that install touch? (admin)

Watch-PpActivity -ProcessName myapp -Stack -OutFile C:\traces\myapp.etl   # with call stacks, saved (admin)
pp -TraceFile C:\traces\myapp.etl             # reopen it later, anywhere (no admin needed)
Get-PpThreadStack -Id 1234                    # where is every thread of that process right now?
Find-PpHandle C:\temp\report.xlsx | Close-PpHandle   # unlock the file (asks first)
Get-PpAutostart -Id (Get-Process teams).Id    # what starts this at logon?
```

---

## The live UI (`pp`)

`Show-PowerProc` (alias `pp`) takes over the terminal (alternate screen, restored on exit). It refreshes every second and redraws only the cells that changed.

```powershell
Show-PowerProc [-View Processes|Services|Network|Activity|System] [-RefreshInterval <ms>]
                 [-Filter <text>] [-Id <pid>] [-Flat] [-ActivityProcessId <pid>]
                 [-Stack] [-TraceFile <trace.etl>]
```

`-TraceFile` opens a saved trace in the Activity view instead of tracing live (no elevation needed). `-Stack` starts the Activity view with call stacks on.

### Processes

A tree or flat list with CPU, memory, I/O rates, threads, handles, user and description.

Row colors:
- **pink:** service host
- **blue:** system account
- **yellow:** elevated
- **cyan:** this shell
- **grey:** suspended
- **green background:** just started
- **red background:** just exited

Press `Enter` for details, or `a` to watch the selected process's live activity.

### Process details

`Enter` on any process opens seven tabs: General, Threads, Modules, Handles, Memory, Network and Token. General includes live CPU and private-bytes graphs.

![details](docs/screenshots/details.png)

The Threads tab resolves each thread's start address to `module+offset` and shows per-thread CPU and context-switch rates:

![threads](docs/screenshots/threads.png)

### Activity

A live event stream of file, registry, network, DNS, process and image-load activity, with NT status results (failures in red). Press `a` to follow one process and its children, and `f r n p i d` to toggle event families. `x` shows failures only, `/` filters, and `Enter` shows the full event with its raw ETW properties.

![activity](docs/screenshots/activity.png)

### System

CPU (with a kernel-time overlay), memory and commit, I/O and network history as braille graphs, plus per-core meters and system counters.

![system](docs/screenshots/system.png)

### Services and Network

![services](docs/screenshots/services.png)

![network](docs/screenshots/network.png)

In the Network view, new connections flash green, closed ones linger in red for a moment, and remote addresses show host names.

### Keys

| Where | Keys |
|---|---|
| Everywhere | `1`–`5` / `Tab` switch view · `Enter` process details · `/` filter · `Esc` back or clear filter · `Space` pause refresh · `[` `]` slower/faster refresh · `F5` refresh now · `F1` / `?` help · `q` / `Ctrl+C` quit |
| Processes | `t` tree/flat · `←` `→` collapse/expand (or jump to parent) · `-` `+` collapse/expand all · `<` `>` sort column · `o` reverse sort · `u` only my processes · `k` kill · `K` kill tree · `Del` kill · `s` suspend · `r` resume · `p` priority · `a` watch activity |
| Details | `←` `→` / `Tab` switch tab (General, Threads, Modules, Handles, Memory, Network, Token, Environment, .NET) · `Enter` on a thread: its call stack · `X` close the selected handle · `D` mini dump · `<` `>` `o` sort · `R` reload · `/` filter handles · `k` `K` `s` `r` `p` `a` as above · `Esc` back |
| Services | `g` running only · `Enter` host process · `<` `>` `o` sort |
| Network | `l` hide listeners and UDP · `Enter` owning process · `<` `>` `o` sort |
| Activity | `Space` pause/resume capture · `f` `r` `n` `p` `i` `d` toggle File/Registry/Network/Process/Image/DNS · `x` failures only · `a` follow the selected event's process (and children) · `A` follow all processes · `k` call stacks on/off · `S` start/stop saving to an `.etl` (in `Documents\PowerProc`) · `c` clear · `End` / `g` follow newest · `Enter` event details, with the call stack |

Every kill and suspend asks for confirmation. Protected processes are refused with the reason shown in the status bar.

---

## Command reference

All commands have comment-based help with examples: `Get-Help <command> -Examples`.

| Command | Alias | Summary |
|---|---|---|
| `Show-PowerProc` | `pp` | Full-screen live task manager |
| `Get-PpProcess` | `ppps` | Processes with rates and security details |
| `Get-PpProcessTree` | `pptree` | Parent/child tree |
| `Get-PpThread` | | Threads with resolved start addresses |
| `Get-PpModule` | | Loaded modules, optional signature check |
| `Get-PpHandle` | | Open handles of a process |
| `Find-PpHandle` | | Which processes hold a file/key/DLL |
| `Get-PpMemoryRegion` | | Virtual memory map |
| `Get-PpToken` | | Token user, integrity, groups, privileges |
| `Get-PpConnection` | | TCP/UDP endpoints with processes |
| `Get-PpService` | | Services with host processes |
| `Get-PpSystem` | | System-wide counters |
| `Stop-PpProcess` | | Kill (optionally the tree) |
| `Stop-PpProcessMatch` | `pk`, `Process-Kill` | Find by regex, pick from an inline list, kill the tree |
| `Suspend-PpProcess` / `Resume-PpProcess` | | Freeze/thaw |
| `Set-PpProcessPriority` / `Set-PpProcessAffinity` | | Priority class, CPU affinity |
| `Watch-PpActivity` | `ppwatch` | Live activity event stream, optional stacks and `.etl` output (admin) |
| `Trace-PpCommand` | | Record what a command does (admin) |
| `Read-PpTrace` | | Replay a saved `.etl` through the same decoder and filters |
| `Enable-PpBootTrace` / `Disable-PpBootTrace` / `Get-PpBootTrace` | | Record the next boot (admin) |
| `Get-PpThreadStack` | | User-mode call stacks of threads, with symbols |
| `Save-PpProcessDump` | | Mini or full memory dump |
| `Close-PpHandle` | | Close a handle inside another process |
| `Get-PpEnvironment` | | Another process's environment variables |
| `Get-PpJob` | | The job object a process is in: limits, accounting, members |
| `Get-PpString` | | Strings in a file, an image or process memory |
| `Get-PpDotNetAssembly` | | .NET assemblies and app domains of a process |
| `Get-PpAutostart` | | Autostart locations, or the ones that start a process |
| `Get-PpGpuUsage` | | GPU utilization and memory per process |
| `Get-PpVirusTotal` | | Opt-in VirusTotal lookup by SHA-256 (never uploads) |
| `Set-PpSymbolOption` / `Get-PpSymbolOption` | | Symbol download policy, servers and cache |
| `Watch-PpEtwEvent` | | Decode any ETW provider (admin) |
| `Get-PpEtwProvider` | | List ETW providers |
| `Get-PpTraceSession` / `Clear-PpTraceSession` | | List ETW sessions / stop leftover PowerProc sessions |

### Processes

```powershell
Get-PpProcess [[-Name] <string[]>] [-User <string>] [-CommandLine <string>] [-ServiceHost] [-Suspended] [-Elevated] [-SampleMilliseconds <int>]
Get-PpProcess -Id <int[]>
Get-PpProcessTree [[-Name] <string[]>] [-Id <int>]
```

- `-Name` accepts `chrome` or `chrome.exe`, with wildcards.
- CPU and I/O rates need two snapshots. The first call samples twice, `-SampleMilliseconds` apart (default 300); later calls reuse the previous snapshot.
- Output objects (`PowerProc.ProcessInfo`) include `CpuPercent, IoBytesPerSec, PrivateBytes, WorkingSet, UserName, IntegrityLevel, IsElevated, Protection, Architecture, CommandLine, Services, IsSuspended, ParentName, Threads…`. Use `Format-List *` to see them all.

```powershell
Get-PpProcess -CommandLine '*--type=renderer*' | Measure-Object PrivateBytes -Sum
Get-PpProcess svchost | Where-Object Services -contains 'Dnscache'
Get-PpProcess -Elevated | Select-Object Id, Name, UserName, IntegrityLevel
```

![Get-PpProcessTree](docs/screenshots/cmdlet-tree.png)

### Threads, modules, handles, memory, tokens

```powershell
Get-PpThread -Id <int[]> [-NoSymbols]
Get-PpModule -Id <int[]> [-Name <wildcard>] [-VerifySignature] [-UnsignedOnly]
Get-PpHandle -Id <int[]> [-Type File|Key|Process|Thread|Section|…] [-Name <wildcard>] [-IncludeUnnamed]
Find-PpHandle [-Name] <text|wildcard> [-Type File|Key|…] [-IncludeModules]
Get-PpMemoryRegion -Id <int[]> [-Type Image|Mapped|Private] [-Executable] [-Writable] [-Suspicious] [-IncludeFree]
Get-PpToken -Id <int[]>
```

All of these accept process objects from the pipeline: `Get-PpProcess code | Get-PpModule -UnsignedOnly`.

```powershell
Get-PpThread -Id $PID | Sort-Object CpuPercent -Descending | Select-Object -First 5
Get-PpModule -Id (Get-Process notepad).Id -UnsignedOnly
Find-PpHandle 'C:\temp\report.xlsx'                # "the file is open in another program"
Find-PpHandle 'Software\Policies' -Type Key
Find-PpHandle 'mydriver.dll'                       # DLL names also search loaded modules
Get-PpMemoryRegion -Id 1234 -Suspicious            # private executable / RWX memory
(Get-PpToken -Id $PID).Privileges | Where-Object Enabled
```

Unnamed handles are hidden unless you pass `-IncludeUnnamed`. Handle names, modules and memory of credential stores and security products are never read (see [Safety model](#safety-model)).

### Network, services, system

```powershell
Get-PpConnection [[-ProcessName] <string[]>] [-ProcessId <int[]>] [-State Listen|Established|…] [-Protocol TCP|UDP] [-LocalPort <int[]>] [-RemotePort <int[]>] [-ResolveHostName]
Get-PpService [[-Name] <string[]>] [-ProcessId <int>] [-Running]
Get-PpSystem [-SampleMilliseconds <int>]
```

![Get-PpConnection](docs/screenshots/cmdlet-connections.png)

```powershell
Get-PpConnection -LocalPort 3000, 8080 -State Listen     # what is using my port?
Get-PpConnection -State Established -ResolveHostName | Group-Object ProcessName
Get-PpService -Running | Group-Object ProcessId | Sort-Object Count -Descending
(Get-PpSystem).CoreCpuPercent
```

### Process actions

```powershell
Stop-PpProcess -Id <int[]> | -Name <string[]> [-Tree] [-PassThru] [-WhatIf] [-Confirm]
Suspend-PpProcess / Resume-PpProcess -Id <int[]> | -Name <string[]> [-PassThru]
Set-PpProcessPriority -Id <int[]> | -Name <string[]> -Priority Idle|BelowNormal|Normal|AboveNormal|High|Realtime [-Force]
Set-PpProcessAffinity -Id <int[]> | -Name <string[]> -Processor <int[]>
```

- Kill and suspend are `ConfirmImpact = High`, so they ask unless you pass `-Confirm:$false`.
- From the pipeline, the process's start time travels along. A PID that was recycled in the meantime is refused.
- `-Tree` kills top-down. If any member of the tree is protected, nothing is killed.
- `Realtime` priority needs `-Force`.

```powershell
Get-PpProcess node | Stop-PpProcess -Tree
Set-PpProcessPriority -Name ffmpeg -Priority BelowNormal
Set-PpProcessAffinity -Name 7z -Processor 0, 1, 2, 3
Get-PpProcess -Suspended | Resume-PpProcess
```

#### Kill by pattern: `pk`

```powershell
Stop-PpProcessMatch [-Pattern] <regex> [-MatchCommandLine] [-All] [-NoTree] [-Force] [-PassThru] [-WhatIf]
# aliases: pk, Process-Kill
```

`pk edge` searches process names with a case-insensitive regex, so it finds `msedge.exe`, `msedgewebview2.exe` and anything else with "edge" in its name. A match running under another match is folded into it, because killing the parent's tree takes it too; the `+N` column shows how many child processes go with each one.

- **One match:** shows what will die (name, PID, child count, memory, command line) and asks `[y/N]`.
- **Several matches:** opens a small picker right below the prompt. It's drawn in place, without the alternate screen, and is erased when you're done.

![pk: inline picker](docs/screenshots/pk.png)

| Key | Action |
|---|---|
| `↑` `↓` (or `k` `j`), `PgUp` `PgDn`, `Home` `End` | Move |
| `Enter` | Kill the highlighted entry, or every marked one, with their trees |
| `Space` | Mark or unmark, to kill several at once |
| `a` | Mark all or none |
| `t` | Toggle between killing the whole tree (default) and just the process |
| `Esc`, `q`, `Ctrl+C` | Cancel |

Protected processes and anything hosting the current shell (`pk pwsh` won't let you kill your own session or its terminal) are listed greyed out with the reason, and can't be chosen.

```powershell
pk edge                              # pick from msedge.exe, msedgewebview2.exe, ...
pk '^node\.exe$' -All -Force         # every node.exe tree, no questions
pk 'vite|webpack' -MatchCommandLine  # match dev servers by their command line
pk chrome -WhatIf                    # show what would be killed
```

Text that isn't a valid regex (`pk c++`) is matched literally. In a non-interactive session `pk` won't prompt: it needs `-Force` for one match, and `-All -Force` for several.

### Activity tracing

```powershell
Watch-PpActivity [[-ProcessName] <string[]>] [-ProcessId <int[]>] [-IncludeChildren]
                 [-Kind Process,Thread,Image,File,Registry,Network,Dns]
                 [-Path <string[]>] [-ExcludePath <string[]>] [-Operation <string[]>] [-ExcludeOperation <string[]>]
                 [-ExcludeProcessName <string[]>] [-Result <string[]>] [-FailuresOnly]
                 [-IncludeSelf] [-AllFileOperations] [-Seconds <int>] [-MaxEvents <int>]
```

`Watch-PpActivity` streams `ActivityEvent` objects until `Ctrl+C`, `-Seconds` or `-MaxEvents`. Filtering happens in the engine, before objects reach PowerShell:

- **Wildcards:** `-Path` and `-Operation` without wildcards match as "contains". `-ProcessName` matches `name` or `name.exe`.
- **`-IncludeChildren`** also follows processes started by the matched ones, recursively, while the trace runs.
- **`-Kind`** defaults to everything except `Thread`. `-AllFileOperations` adds the noisy file operations: query/set information, FSCTL, security, extended attributes, flush and change notifications.
- **Your own shell is excluded** by default; use `-IncludeSelf` to see it.

![Watch-PpActivity](docs/screenshots/cmdlet-activity.png)

```powershell
Watch-PpActivity -ProcessName myapp -IncludeChildren
Watch-PpActivity -Kind File -FailuresOnly -ProcessName myapp | Group-Object Path | Sort-Object Count -Descending
Watch-PpActivity -Path '*.dll' -Operation CreateFile -Result 'NAME NOT FOUND'      # DLL search-order misses
Watch-PpActivity -Kind Registry -Path 'CurrentVersion\Run' -Seconds 300           # autorun changes
Watch-PpActivity -Kind Dns, Network -Seconds 30 | Export-Csv net.csv
Watch-PpActivity -ExcludeProcessName MsMpEng, svchost -MaxEvents 500 | Format-List
```

### Tracing a command

```powershell
Trace-PpCommand [-ScriptBlock] <scriptblock> [-Kind …] [-AllFileOperations] [-Summary] [-SettleMilliseconds <int>]
Trace-PpCommand -FilePath <exe> [-ArgumentList <string[]>] …
```

`Trace-PpCommand` starts a trace, waits until events are flowing, runs the command, and records everything done by processes the current shell starts, including their children. Without `-Summary` it returns every event. With `-Summary` you get:

- the processes started, with full command lines (even ones that live for milliseconds)
- files created, written, deleted, renamed and read
- registry values written, and keys created and deleted
- remote endpoints contacted, labeled with DNS names
- DNS queries
- the exit code, duration and failure count
- an `Events` property holding every raw event

![Trace-PpCommand](docs/screenshots/cmdlet-trace.png)

```powershell
Trace-PpCommand { npm install } -Summary
Trace-PpCommand -FilePath msiexec.exe -ArgumentList '/i', 'tool.msi', '/qn' -Summary | Format-List
(Trace-PpCommand { ./build.cmd }) | Where-Object IsFailure | Group-Object Result
```

Work done inside PowerShell itself isn't attributed. Run external programs, or use `Start-Process`, inside the script block. `Trace-PpCommand` takes `-Stack`, `-AllStacks` and `-OutFile` like `Watch-PpActivity`.

### Call stacks and symbols

```powershell
Watch-PpActivity … -Stack        # stacks on the interesting events
Watch-PpActivity … -AllStacks    # stacks on every event (expensive; filter narrowly)
Get-PpThreadStack [-Id] <pid> [[-ThreadId] <int[]>]
Set-PpSymbolOption [-Download None|Microsoft|All] [-CachePath <dir>] [-Server <url[]>]
```

With `-Stack`, ETW walks the stack of the thread that caused the event, at the moment it happened, down into the kernel. Stack walks aren't free, so they're limited to the events worth explaining: process and thread start, image load, file create/write/set-information/delete/rename, registry create/set/delete, TCP connect/accept. Each event's `Stack` property lists `StackFrame`s, innermost first, already trimmed of ETW's own stack-walk frames:

```powershell
$e = Watch-PpActivity -ProcessName myapp -Kind File -Stack | Where-Object Operation -eq WriteFile | Select-Object -First 1
$e.Stack          # #  Mode    Address             Symbol
                  # 0  kernel  0xfffff8061b2c…     ntoskrnl!NtWriteFile+0x…
                  # 4  user    0x7ffc4e3a…         KERNELBASE!WriteFile+0x…
                  # 5  user    0x7ff6…             myapp!SaveSettings+0x…
```

![pp: an event and its call stack](docs/screenshots/activity-stack.png)

Addresses become function names through DbgHelp. Module lists come from the kernel's image rundown (every module loaded in every process when the trace starts) and image-load events, so stacks resolve even for processes that have already exited. PDBs are downloaded from the Microsoft public symbol server into `%LOCALAPPDATA%\PowerProc\Symbols` (the standard symbol-store layout, shareable with debuggers). **By default only Windows and other Microsoft modules are looked up**, so the names of your other software never leave the machine; `Set-PpSymbolOption -Download All` or `None` changes that, and `_NT_SYMBOL_PATH` (`srv*cache*url`) adds your own servers and caches. Modules without a PDB show their nearest export, or `module+0xoffset`.

![Get-PpThreadStack](docs/screenshots/cmdlet-stack.png)

`Get-PpThreadStack` captures a live thread's stack on demand: the thread is suspended for the moment it takes to read its registers and stack, unwound with StackWalk64 using the modules' unwind data, and resumed. 64-bit and 32-bit (WOW64) processes are supported; kernel frames would need a driver. In the UI, press `Enter` on a thread in the Threads tab. Thread start addresses everywhere also get function names now.

### Saving and reopening traces

```powershell
Watch-PpActivity … -OutFile <path.etl> [-MaxFileMB 4096]
Trace-PpCommand … -OutFile <path.etl>
Read-PpTrace [-Path] <path.etl> [-ProcessName …] [-Kind …] [-EventPath …] [-Operation …] [-FailuresOnly] …
pp -TraceFile <path.etl>
```

The trace session writes every raw event the kernel providers deliver to the `.etl`, not only those that pass your filter, so a replay can look at it differently. Next to it goes `name.ppmeta.json` with what an `.etl` can't carry: names of files, keys and processes that were already open when tracing started, the module lists of running processes, the PDB signature of every module (so stacks resolve on another machine, with symbols fetched by signature), learned host names and the drive-letter map. Replaying needs no elevation, and events come through the same decoder, filters and stack resolution as a live trace. In the UI, `S` in the Activity view starts and stops saving.

### Boot tracing

```powershell
Enable-PpBootTrace [-Path <file.etl>] [-Kind Process,Image,File,Network] [-Stack] [-MaxFileMB 1024]
Get-PpBootTrace
Disable-PpBootTrace
```

This is the **only PowerProc command that changes system configuration**, so it is explicit (`ConfirmImpact = High`) and removes itself. It writes one ETW AutoLogger key (`HKLM\SYSTEM\CurrentControlSet\Control\WMI\Autologger\PowerProcBoot`) that makes Windows start a trace session during the next boot. After you log back in, the first elevated `Import-Module PowerProc` (or `Disable-PpBootTrace`) stops the session, deletes the key, and tells you where the trace is; open it with `pp -TraceFile`. The file is capped at `-MaxFileMB` (logging stops there), and file events are limited to creates, deletes and renames because boot is busy. AutoLogger sessions start after the kernel's boot-start drivers, so the very first moments of boot aren't covered. Endpoint security software may report the new AutoLogger.

### Deep inspection

```powershell
Save-PpProcessDump [-Id] <pid> [[-Path] <file.dmp>] [-Kind Mini|Full]
Close-PpHandle [-ProcessId] <pid> [-Handle] <uint64>      # or pipe Get-PpHandle / Find-PpHandle into it
Get-PpEnvironment [-Id] <pid[]> [[-Name] <wildcard>]
Get-PpJob [-Id] <pid[]>
Get-PpString -Path <file> | -Id <pid> [-Memory] [-MinLength 6] [-Encoding ASCII|Unicode]
Get-PpDotNetAssembly [-Id] <pid[]>
Get-PpAutostart [-Id <pid> | -Path <exe>] [-Category …]
Get-PpGpuUsage [-Id <pid[]>] [-SampleMilliseconds 1000]
Get-PpVirusTotal [-Id] <pid[]> | -Path <file[]> [-ApiKey <key>]
```

- **Dumps** use MiniDumpWriteDump. `Mini` has threads, stacks, modules and handles; `Full` adds all of the process's memory. A dump holds whatever was in memory (documents, tokens, passwords), so treat the file accordingly. Never allowed for security products, credential stores, critical Windows processes, this shell, or a process hosting it.
- **Closing a handle** (the "file is locked" fix) uses DuplicateHandle with DUPLICATE_CLOSE_SOURCE. The handle is re-identified first, by object address and type, so a handle value reused since you listed it is never closed. Protected handles are refused, and it always asks first (`ConfirmImpact = High`). A program that still uses the handle may misbehave.
- **Environment** is read from the target's PEB. **Jobs** are found by checking the system's job handles with query-only access, since Windows has no "which job is this process in" call; you get the innermost job's limits, accounting and member processes.
- **.NET assemblies:** elevated, the runtime itself reports them through the CLR rundown ETW provider, including app domains and dynamic or in-memory assemblies. Unelevated, mapped images with a CLR header are listed instead.
- **Autostart** covers Run/RunOnce keys (including Task Manager's enabled/disabled state), Startup folders, services and service DLLs, drivers, scheduled tasks with boot/logon/time triggers, Winlogon, IFEO debuggers and AppInit DLLs. `-Id` shows which of them start that process; the details view shows it too.
- **GPU** comes from the "GPU Engine" and "GPU Process Memory" performance counters, the same source Task Manager uses. The process list has a GPU column.
- **VirusTotal** is opt-in and hash-only: only the SHA-256 is sent, and only when you run the command, with your API key (`-ApiKey` or `$env:VT_API_KEY`). Files are never uploaded. "Unknown" means VirusTotal has never seen the file.

### Generic ETW

```powershell
Get-PpEtwProvider [[-Name] <wildcard>]
Watch-PpEtwEvent [-Provider] <name|guid[]> [-Keyword <uint64>] [-Level 1-5] [-EventId <int[]>] [-ProcessId <int>] [-Seconds <int>] [-MaxEvents <int>]
Get-PpTraceSession [-PowerProcOnly]
Clear-PpTraceSession [-IncludeCurrentProcess] [-WhatIf]
```

`Watch-PpEtwEvent` decodes any provider's events through the Windows TDH schema API. Each event carries a `Data` object with its named properties:

```powershell
Get-PpEtwProvider *PowerShell*
Watch-PpEtwEvent Microsoft-Windows-PowerShell -Seconds 30
Watch-PpEtwEvent Microsoft-Windows-Kernel-Process -Keyword 0x10 -EventId 1 |
    Select-Object TimeStamp, @{ n = 'Image'; e = { $_.Data.ImageName } }
Get-PpTraceSession | Sort-Object EventsLost -Descending      # every ETW session on the machine
```

---

## pp.exe (no PowerShell needed)

`pp.exe` is the engine plus a small command line, published as one self-contained file (~35 MB, its own .NET runtime included). The installer puts it next to the module and offers to add it to PATH; it's also attached to each release.

```
pp                                 the live UI
pp ui [--view V] [--pid N] [--stack]
pp open <trace.etl>                reopen a saved trace
pp ps [regex]                      list processes
pp kill <regex> [--all] [--no-tree] [--force]     same picker as pk
pp trace [--pid N] [--children] [--name P] [--kind …] [--path P] [--failures] [--stack] [--out x.etl] [--seconds N]
pp read <trace.etl> [same filters]
pp stack <pid> [tid]               thread call stacks
pp dump <pid> [file.dmp] [--full]
```

Tracing still needs an elevated console. The PowerShell module remains the full toolkit: objects, filters, summaries and every command above.

---

## Activity event reference

Every `PowerProc.Tracing.ActivityEvent` has these properties:

| Property | |
|---|---|
| `TimeStamp`, `Sequence` | When it happened (100 ns precision), and the order of arrival |
| `ProcessName`, `ProcessId`, `ThreadId`, `ProcessPath` | Who did it |
| `Category` | `Process`, `Thread`, `Image`, `File`, `Registry`, `Network`, `Dns` |
| `Operation` | See below |
| `Path` | File path, `HKLM\…`/`HKCU\…` registry path, `local -> remote` endpoint, or DNS name |
| `Result`, `Status`, `IsFailure` | NT status as text (`SUCCESS`, `NAME NOT FOUND`, `ACCESS DENIED`, `END OF FILE`…), the raw value, and whether it's an error |
| `Detail` | Operation-specific details (disposition, options, offsets and lengths, value types…) |
| `Duration` | For file operations: time from request to completion |
| `CommandLine`, `ParentProcessId` | For `Process Start` and `Process Create` |
| `RemoteAddress`, `RemotePort`, `Length` | For network events |
| `Stack`, `HasStack` | The call stack, when captured with `-Stack` (reading `Stack` resolves symbols) |
| `RawProperties`, `RawEventName` | The underlying ETW event |

Operations by category:

| Category | Operations |
|---|---|
| File | `CreateFile`, `ReadFile`, `WriteFile`, `CloseFile`, `QueryDirectory`, `SetDispositionInformationFile`/`…Ex` (delete), `SetRenameInformationFile`/`…Ex`, `SetBasicInformationFile`, `SetEndOfFileInformationFile`, `SetAllocationInformationFile`. With `-AllFileOperations`: `Query*InformationFile`, `FileSystemControl`, `FlushBuffersFile`, `NotifyChangeDirectory`, `QuerySecurityFile`, `SetSecurityFile`, `QueryEAFile`, `SetEAFile` |
| Registry | `RegOpenKey`, `RegCreateKey`, `RegCloseKey`, `RegQueryKey`, `RegQueryValue`, `RegSetValue`, `RegDeleteKey`, `RegDeleteValue`, `RegEnumKey`, `RegEnumValue`, `RegQueryMultipleValueKey`, `RegSetInfoKey`, `RegFlushKey`, `RegQueryKeySecurity`, `RegSetKeySecurity` |
| Network | `TCP Connect`, `TCP Accept`, `TCP Send`, `TCP Receive`, `TCP Disconnect`, `TCP Reconnect`, `TCP Retransmit`, `TCP Fail`, `UDP Send`, `UDP Receive`, `UDP Fail` (IPv4 and IPv6) |
| DNS | `DNS Query` with the query type, status and resolved addresses |
| Process | `Process Create` (in the parent), `Process Start` (in the child), `Process Exit` with exit code and resource totals |
| Image | `Load Image` with base address and size |
| Thread | `Thread Create`, `Thread Exit` (opt-in: `-Kind Thread`) |

---

## Safety model

The design rule is that nothing here can break the computer it runs on. These rules live in the engine and have no override switches:

- **Nothing is installed in the system.** No drivers or services, and no system configuration is changed. Everything uses documented user-mode APIs. The one exception is `Enable-PpBootTrace`, which you run explicitly, which asks first, and which removes its registry key after the boot it records.
- **Critical processes are untouchable.** Kill and suspend are refused for:
  - System, Idle, Secure System, Registry and Memory Compression
  - smss, csrss, wininit, winlogon, services, lsass and LsaIso, when they run from the Windows directory
  - any process Windows has marked critical, because terminating one bugchecks the machine
- **Security software and credential stores are never touched or inspected.** This covers lsass, LsaIso, csrss and Defender/MDE processes. Their modules, memory, environment, threads and handle names are never read, they are never dumped, and their handles are never closed, so nothing looks like credential theft to endpoint protection. The engine never enables SeDebugPrivilege. In elevated sessions, .NET's own `Process` class (behind `Get-Process`) may enable it anyway; the guard doesn't rely on privileges.
- **Risky inspection is fenced too.** Thread-stack walks (which briefly suspend a thread), dumps and closing handles are refused for critical Windows processes and for the current shell. Dumps are also refused for processes hosting the shell. Closing a handle is refused for processes marked critical, always asks, and re-checks the handle first.
- **Nothing leaves the machine unless you ask.** Symbols are only fetched for Microsoft modules by default, and VirusTotal lookups send a hash only when you run `Get-PpVirusTotal` with your own key.
- **Confirmation first.** Kill and suspend ask (`ConfirmImpact = High`), in the UI too; `pk` asks `[y/N]` or makes you pick. `-WhatIf` is supported, and `Realtime` priority needs `-Force`.
- **No PID-reuse accidents.** The start time is verified before acting.
- **No self-freeze.** Suspending the current shell or a process hosting it, such as its terminal, is refused, and `pk` never offers them for killing.
- **Tree kills are all-or-nothing.** One protected member blocks the whole tree.
- **ETW sessions are always cleaned up.** Windows allows only 64 trace sessions, and a leaked one survives its process, so:
  - sessions are named `PowerProc-<pid>-<n>`
  - they are stopped on `Ctrl+C`, on errors, on module removal and on process exit
  - every new trace first stops sessions whose owner has died, and `Clear-PpTraceSession` does the same on demand
- **Handle naming can't hang.** Querying the name of a synchronous named pipe can block forever, so non-disk files are skipped and names are resolved on a worker thread with a timeout.

The test suite exercises these rules. It tries to kill csrss, lsass, wininit, smss, services and Defender, to suspend itself, and to inspect lsass, and it checks that each attempt is refused.

## How it works

```
module/PowerProc/        PowerShell layer: cmdlets, colored formatting, help
src/PowerProc.Engine/    C# engine (net8.0), P/Invoke only
  Processes/             NtQuerySystemInformation snapshots, per-process details, actions + guard,
                         modules (Toolhelp), memory (VirtualQueryEx), handles (SystemExtendedHandleInformation)
  System/                TCP/UDP tables (iphlpapi), services (SCM), system counters, host-name cache
  Tracing/               ETW sessions (real-time and .etl), TDH schema-driven decoder, activity monitor,
                         replay, trace metadata, boot AutoLogger, CLR rundown, generic tracer
  Symbols/               PE/CodeView reader, symbol store + downloader, DbgHelp resolver, module maps,
                         StackWalk64 thread stacks
  Tui/                   cell canvas with diff rendering, tables, braille graphs, views, SVG export
src/PowerProc.Cli/       pp.exe: single-file self-contained front end over the same engine
tools/                   packaging, screenshots
tests/                   Pester suite
```

- **Snapshots.** One `NtQuerySystemInformation(SystemExtendedProcessInformation)` call returns every process and thread with its counters. Rates are deltas between snapshots. Static details (path, command line, token, version info) are read once per process, in parallel, with only `PROCESS_QUERY_LIMITED_INFORMATION`.
- **Tracing.** A single private real-time ETW session enables `Microsoft-Windows-Kernel-Process`, `-Kernel-File`, `-Kernel-Registry`, `-Kernel-Network` and `Microsoft-Windows-DNS-Client`, with event-ID filtering done in the kernel. The session runs in system-logger mode, so the classic kernel process events, which carry full command lines, arrive too.
- **Naming kernel objects.** The kernel providers mostly report object pointers, so the monitor keeps state:
  - FILE_OBJECT → path, learned from Create events
  - FileKey → path, learned from NameCreate events
  - registry key object → path, learned from Open/Create events
  - files and keys opened *before* the trace started are named from the system handle table, read once at startup
- **Results and ordering.** File operations are held until their OperationEnd event, which supplies the NTSTATUS result and the duration. A new process's events are held until its command line is known, so `Process Start` always comes first. Processes started by a followed process are tracked automatically.
- **DNS-aware networking.** DNS answers seen by the tracer label later TCP/UDP events with host names. The Network view falls back to reverse DNS.
- **Stacks.** Providers are enabled with `EVENT_ENABLE_PROPERTY_STACK_TRACE` and an `EVENT_FILTER_TYPE_STACKWALK` filter listing the event IDs that get a stack. Stacks arrive as extended data items on each event. With stacks on, the system logger also enables image-load events, whose rundown lists every module in every process (and the kernel's drivers) at the start. Frames are mapped to module + offset when the event is emitted, and named lazily: the PE CodeView record gives the PDB signature, the PDB is found or downloaded, and each image is loaded once into a private DbgHelp session at a synthetic base.
- **Replay.** The session logs to a file and real time at once. A replay opens the file with `OpenTrace` and feeds the same callback. The clock used to expire held operations follows event timestamps, and live lookups (process paths, command lines, reverse DNS, registry reads) are switched off in favor of the saved metadata.
- **Live UI.** Each frame is drawn to an off-screen cell grid and flushed as a diff inside a synchronized-update block, so there's no flicker. The same grid renders to plain text for tests and to SVG for the screenshots in this README.

## Performance

Measured on a busy 14-core laptop:

| Tracing | CPU (one core) |
|---|---|
| Everything, including registry | ~40% |
| Everything except registry | ~17% |
| Process + network + DNS | ~3% |
| Scoped to one process (`-ProcessName`, `-ProcessId`, or `a` in the UI) | small: events from other processes are dropped before decoding |

No events were lost in testing. A process snapshot takes 15–70 ms; the first one takes longer while it collects per-process details.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `…needs an elevated PowerShell` | Activity tracing uses kernel ETW providers; run PowerShell as Administrator. |
| `Windows allows 64 ETW trace sessions and all are in use` | `Get-PpTraceSession` shows who holds them; `Clear-PpTraceSession` stops leftover PowerProc sessions. |
| `build.ps1`/`install.ps1` says the DLL is locked | A PowerShell session has the module loaded. Close it, or run from a new window. |
| The live UI shows odd characters | Use Windows Terminal or another terminal with Unicode and 24-bit color. |
| `Watch-PpActivity` warns events were dropped | Output couldn't keep up. Narrow with `-ProcessName`, `-Kind` or `-Path`. |
| Few details for some processes | Run elevated. Protected processes (PPL) only expose limited information by design. |

## Development

```powershell
./build.ps1 -Test                     # build + 64 Pester tests (tracing tests need admin)
./tools/New-Screenshots.ps1           # regenerate docs/screenshots (admin; uses headless Edge)
./tools/Build-Package.ps1             # stage out/PowerProc + out/PowerProc-<version>.zip
./tools/Build-Package.ps1 -Exe        # …and out/exe/pp.exe (single file, self-contained)
./tools/Build-Package.ps1 -Publish -ApiKey <key>   # publish to the PowerShell Gallery
```

- The tests only suspend, reprioritize or kill processes they started themselves, and they clean up their files, registry keys and trace sessions.
- The screenshots are rendered from the UI's own frame buffer. Computer, user and domain names, the user SID and public IP addresses are redacted automatically.
- The engine DLL is locked by any session that imported the module, so build from a fresh window.

## Limitations

- Tracing uses ETW, not a file-system minifilter driver. Paths of objects opened before the trace started come from the handle table, which covers most cases but not all.
- The kernel registry provider rarely includes `RegSetValue` data, so the value is read back from the registry when the event arrives ("read after write"). It can race: another write, or a delete, may land in between, and a value already deleted shows only its type and length.
- On-demand thread stacks are user mode only; kernel frames need a driver. ETW event stacks do include kernel frames.
- No minifilter-level completeness and no full access to protected (PPL) processes; both need a driver.
- Fast-I/O reads and writes that complete without an IRP may have an empty `Result`.
- `Trace-PpCommand` attributes child processes only, not work done inside PowerShell itself.
- x64 only, Windows 10/11 only. Thread stacks and `pp.exe` are x64 builds (32-bit processes are walked too).
