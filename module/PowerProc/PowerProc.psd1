@{
    RootModule           = 'PowerProc.psm1'
    ModuleVersion        = '0.3.0'
    GUID                 = 'c69ec25a-f48f-4f19-8bb7-9e5f4df8b631'
    Author               = 'n0troot'
    Copyright            = '(c) n0troot. All rights reserved.'
    Description          = 'Deep process inspection and live activity tracing for the PowerShell console: rich process, thread, module, handle, memory, token, network and service inspection, live ETW activity tracing (file, registry, network, DNS, process, image), and a full-screen live task manager.'
    PowerShellVersion    = '7.4'
    CompatiblePSEditions = @('Core')
    FormatsToProcess     = @('PowerProc.Format.ps1xml')
    FunctionsToExport    = @(
        'Show-PowerProc'
        'Get-PpProcess', 'Get-PpProcessTree', 'Get-PpThread', 'Get-PpModule', 'Get-PpHandle', 'Find-PpHandle'
        'Get-PpMemoryRegion', 'Get-PpToken', 'Get-PpConnection', 'Get-PpService', 'Get-PpSystem'
        'Stop-PpProcess', 'Stop-PpProcessMatch', 'Suspend-PpProcess', 'Resume-PpProcess', 'Set-PpProcessPriority', 'Set-PpProcessAffinity'
        'Watch-PpActivity', 'Trace-PpCommand', 'Read-PpTrace'
        'Get-PpTraceSession', 'Clear-PpTraceSession', 'Get-PpEtwProvider', 'Watch-PpEtwEvent'
        'Enable-PpBootTrace', 'Disable-PpBootTrace', 'Get-PpBootTrace'
        'Get-PpThreadStack', 'Save-PpProcessDump', 'Close-PpHandle', 'Get-PpEnvironment', 'Get-PpJob', 'Get-PpString'
        'Get-PpDotNetAssembly', 'Get-PpAutostart', 'Get-PpGpuUsage', 'Get-PpVirusTotal', 'Set-PpSymbolOption', 'Get-PpSymbolOption'
    )
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @('pp', 'ppps', 'pptree', 'ppwatch', 'pk', 'Process-Kill')
    PrivateData          = @{
        PSData = @{
            Tags       = @('Process', 'SystemInformer', 'Tracing', 'ETW', 'TaskManager', 'TUI', 'Windows', 'Symbols', 'StackTrace')
            ProjectUri   = 'https://github.com/n0troot/PowerProc'
            ReleaseNotes = '0.3.0: call stacks on traced events (kernel and user mode, with symbols), save and reopen traces (.etl), boot tracing, thread stacks, memory dumps, close handle, GPU usage, environment, job objects, strings, .NET assemblies, autostart locations, VirusTotal hash lookup, registry values read after write. 0.2.0: pk (Stop-PpProcessMatch) finds processes by regex and kills the one you pick from an inline list. 0.1.0: process inspection, live ETW activity tracing, Trace-PpCommand, live task manager (pp).'
        }
    }
}
