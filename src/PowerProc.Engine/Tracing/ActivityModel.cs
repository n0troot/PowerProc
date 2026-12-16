using System;
using System.Collections.Generic;
using System.Text.RegularExpressions;

namespace PowerProc.Tracing
{
    public enum ActivityCategory { Process, Thread, Image, File, Registry, Network, Dns }

    /// <summary>Which events get a call stack.</summary>
    public enum ActivityStackMode
    {
        Off,
        /// <summary>The interesting ones: process/thread start, image load, file create/write/delete/rename,
        /// registry create/delete/set, TCP connect/accept.</summary>
        Default,
        /// <summary>Every traced event. Expensive on a busy machine.</summary>
        All,
    }

    [Flags]
    public enum ActivityKinds
    {
        None = 0,
        Process = 1,
        Thread = 2,
        Image = 4,
        File = 8,
        Registry = 16,
        Network = 32,
        Dns = 64,
        Default = Process | Image | File | Registry | Network | Dns,
        All = Process | Thread | Image | File | Registry | Network | Dns,
    }

    /// <summary>One normalized activity event: process, operation, path, result, detail.</summary>
    public sealed class ActivityEvent
    {
        public long Sequence { get; internal set; }
        public DateTime TimeStamp { get; internal set; }
        public ActivityCategory Category { get; internal set; }
        public string Operation { get; internal set; }
        public string ProcessName { get; internal set; }
        public int ProcessId { get; internal set; }
        public int ThreadId { get; internal set; }
        public string Path { get; internal set; }
        public string Result { get; internal set; } = "SUCCESS";
        public string Detail { get; internal set; }
        public TimeSpan? Duration { get; internal set; }
        public uint Status { get; internal set; }
        public bool IsFailure { get; internal set; }
        public string ProcessPath { get; internal set; }
        /// <summary>Process Start / Process Create only.</summary>
        public int? ParentProcessId { get; internal set; }
        /// <summary>Process Start / Process Create only (best effort: very short-lived processes may be gone).</summary>
        public string CommandLine { get; internal set; }
        /// <summary>Network events only.</summary>
        public string RemoteAddress { get; internal set; }
        public int? RemotePort { get; internal set; }
        public long? Length { get; internal set; }
        private PowerProc.Symbols.StackFrame[] _stack;
        private bool _stackTrimmed;

        /// <summary>
        /// The call stack captured with the event (innermost frame first), when stacks were on, without
        /// ETW's own stack-walk frames. Reading it resolves symbols, which may download PDBs the first time.
        /// </summary>
        public PowerProc.Symbols.StackFrame[] Stack
        {
            get
            {
                if (_stack != null && !_stackTrimmed)
                {
                    _stack = PowerProc.Symbols.StackFrame.TrimTracing(_stack, true);
                    _stackTrimmed = true;
                }
                return _stack;
            }
        }

        /// <summary>The stack without waiting for symbol downloads (untrimmed while ntoskrnl's PDB is on its way).</summary>
        public PowerProc.Symbols.StackFrame[] StackNoWait
        {
            get
            {
                if (_stack == null || _stackTrimmed) return _stack;
                var t = PowerProc.Symbols.StackFrame.TrimTracing(_stack, false);
                if (t == null) return _stack;
                _stack = t;
                _stackTrimmed = true;
                return t;
            }
        }

        internal PowerProc.Symbols.StackFrame[] RawStack { set { _stack = value; _stackTrimmed = false; } }
        public bool HasStack => _stack != null && _stack.Length > 0;

        internal EtwEvent Raw;
        internal ulong Irp;

        /// <summary>The raw ETW properties behind this event.</summary>
        public IEnumerable<KeyValuePair<string, object>> RawProperties => Raw?.Properties ?? Array.Empty<KeyValuePair<string, object>>();
        public string RawEventName => Raw == null ? null : $"{Raw.ProviderName}/{Raw.EventId}";
        public string Time => TimeStamp.ToString("HH:mm:ss.fffffff");

        public override string ToString() => $"{TimeStamp:HH:mm:ss.fff} {ProcessName} ({ProcessId}) {Operation} {Path} {Result} {Detail}";
    }

    /// <summary>
    /// What to keep. Patterns use PowerShell wildcards (* and ?). A path or operation pattern without
    /// wildcards matches as "contains"; a process pattern without wildcards matches the exact name with
    /// or without ".exe".
    /// </summary>
    public sealed class ActivityFilter
    {
        public ActivityKinds Kinds { get; set; } = ActivityKinds.Default;
        public int[] ProcessIds { get; set; }
        public string[] ProcessNames { get; set; }
        public string[] ExcludeProcessNames { get; set; }
        public string[] Paths { get; set; }
        public string[] ExcludePaths { get; set; }
        public string[] Operations { get; set; }
        public string[] ExcludeOperations { get; set; }
        public string[] Results { get; set; }
        public bool FailuresOnly { get; set; }
        /// <summary>Drop events from the PowerShell process doing the tracing (default on).</summary>
        public bool ExcludeSelf { get; set; } = true;
        /// <summary>Also follow processes started by matching processes, for as long as the trace runs.</summary>
        public bool IncludeChildren { get; set; }
        /// <summary>
        /// Follow processes started (directly or indirectly) by this process during the trace, but not the
        /// process itself. Trace-PpCommand uses this with the current PowerShell process.
        /// </summary>
        public int? ChildrenOf { get; set; }
        /// <summary>Include rarely interesting file operations: query/set info, FSCTL, security, EA, flush, notifications.</summary>
        public bool AllFileOperations { get; set; }
        /// <summary>Free text matched against process, operation, path, result and detail (used by the live view).</summary>
        public string Text { get; set; }

        public ActivityFilter Clone() => (ActivityFilter)MemberwiseClone();

        internal CompiledFilter Compile() => new CompiledFilter(this);
    }

    internal sealed class CompiledFilter
    {
        public readonly ActivityFilter Source;
        public readonly ActivityKinds Kinds;
        private readonly HashSet<int> _pids;
        private readonly Regex _names, _excludeNames, _paths, _excludePaths, _ops, _excludeOps, _results;
        private readonly string _text;
        public bool HasProcessScope => _pids != null || _names != null || Source.ChildrenOf.HasValue;

        public CompiledFilter(ActivityFilter f)
        {
            Source = f;
            Kinds = f.Kinds;
            _pids = f.ProcessIds != null && f.ProcessIds.Length > 0 ? new HashSet<int>(f.ProcessIds) : null;
            _names = Build(f.ProcessNames, processName: true);
            _excludeNames = Build(f.ExcludeProcessNames, processName: true);
            _paths = Build(f.Paths, false);
            _excludePaths = Build(f.ExcludePaths, false);
            _ops = Build(f.Operations, false);
            _excludeOps = Build(f.ExcludeOperations, false);
            _results = Build(f.Results, false);
            _text = string.IsNullOrWhiteSpace(f.Text) ? null : f.Text.Trim();
        }

        private static Regex Build(string[] patterns, bool processName)
        {
            if (patterns == null || patterns.Length == 0) return null;
            var parts = new List<string>();
            foreach (var raw in patterns)
            {
                if (string.IsNullOrEmpty(raw)) continue;
                bool wild = raw.IndexOfAny(new[] { '*', '?' }) >= 0;
                string esc = Regex.Escape(raw).Replace(@"\*", ".*").Replace(@"\?", ".");
                if (wild) parts.Add("^" + esc + "$");
                else if (processName) parts.Add("^" + esc + @"(\.exe)?$");
                else parts.Add(esc);
            }
            if (parts.Count == 0) return null;
            return new Regex(string.Join("|", parts), RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);
        }

        public bool KindEnabled(ActivityCategory c) => (Kinds & (ActivityKinds)(1 << (int)c)) != 0;

        /// <summary>Process-level part of the filter. Cheap enough to run before decoding an event.</summary>
        public bool ProcessMatches(int pid, string name, bool tracked)
        {
            // An explicitly listed PID wins over ExcludeSelf.
            if (_pids != null && _pids.Contains(pid)) return true;
            if (Source.ExcludeSelf && pid == Environment.ProcessId) return false;
            if (_excludeNames != null && name != null && _excludeNames.IsMatch(name)) return false;
            if (!HasProcessScope) return true;
            if (tracked) return true;
            if (_pids != null && _pids.Contains(pid)) return true;
            if (_names != null && name != null && _names.IsMatch(name)) return true;
            return false;
        }

        public bool Matches(ActivityEvent e, bool tracked)
        {
            if (!KindEnabled(e.Category)) return false;
            if (!ProcessMatches(e.ProcessId, e.ProcessName, tracked)) return false;
            if (Source.FailuresOnly && !e.IsFailure) return false;
            if (_paths != null && (e.Path == null || !_paths.IsMatch(e.Path))) return false;
            if (_excludePaths != null && e.Path != null && _excludePaths.IsMatch(e.Path)) return false;
            if (_ops != null && !_ops.IsMatch(e.Operation)) return false;
            if (_excludeOps != null && _excludeOps.IsMatch(e.Operation)) return false;
            if (_results != null && !_results.IsMatch(e.Result ?? "")) return false;
            if (_text != null)
            {
                bool hit = Contains(e.ProcessName) || Contains(e.Operation) || Contains(e.Path) || Contains(e.Result) || Contains(e.Detail)
                           || e.ProcessId.ToString() == _text;
                if (!hit) return false;
            }
            return true;
        }

        private bool Contains(string s) => s != null && s.IndexOf(_text, StringComparison.OrdinalIgnoreCase) >= 0;
    }

    public sealed class ActivityStatistics
    {
        public long RawEvents { get; internal set; }
        public long Decoded { get; internal set; }
        public long Emitted { get; internal set; }
        public long Filtered { get; internal set; }
        public long Dropped { get; internal set; }
        public uint KernelEventsLost { get; internal set; }
        public uint KernelBuffersLost { get; internal set; }
        public int QueueLength { get; internal set; }
        public int PendingOperations { get; internal set; }
        public int KnownFileObjects { get; internal set; }
        public int KnownKeyObjects { get; internal set; }
        public TimeSpan Elapsed { get; internal set; }
        public string SessionName { get; internal set; }
        /// <summary>True when kernel (system logger) process events are available, which carry command lines.</summary>
        public bool SystemLogger { get; internal set; }
        public long KernelProcessEvents { get; internal set; }
        public string LastKernelProcessEvent { get; internal set; }
    }
}
