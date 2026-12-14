using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using PowerProc.Native;

namespace PowerProc.Tracing
{
    /// <summary>
    /// The activity monitor: one ETW session with the kernel Process, File, Registry and Network
    /// providers plus the DNS client, turned into normalized <see cref="ActivityEvent"/>s.
    ///
    /// The kernel providers only report object pointers for most operations, so this class keeps the
    /// state needed to name them: FILE_OBJECT → path (from Create), FileKey → path (from NameCreate),
    /// registry key object → path (from Open/Create). Objects opened before the trace started are named
    /// by walking the system handle table once at startup.
    /// File operations are held until their OperationEnd event arrives so they carry a result and duration.
    /// </summary>
    public sealed unsafe class ActivityMonitor : IDisposable
    {
        internal static readonly Guid FileProvider = new Guid("edd08927-9cc4-4e65-b970-c2560fb5c289");
        internal static readonly Guid RegistryProvider = new Guid("70eb4f03-c1de-4f73-a051-33d13d5413bd");
        internal static readonly Guid ProcessProvider = new Guid("22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716");
        internal static readonly Guid NetworkProvider = new Guid("7dd42a49-5329-4832-8dfd-43d979153a88");
        internal static readonly Guid DnsProvider = new Guid("1c95126e-7eea-49a9-a3fe-a378b03ddb4d");
        /// <summary>Classic kernel (MOF) process events from the system logger: these include the command line.</summary>
        internal static readonly Guid MofProcessGuid = new Guid("3d6fa8d0-fe05-11d0-9dda-00c04fd7ba7c");
        private const uint EVENT_TRACE_FLAG_PROCESS = 0x00000001;
        private const int HoldStartMs = 1500;

        private const int PendingTimeoutMs = 750;

        private sealed class ProcEntry
        {
            public string Name;
            public string Path;
            public long CreateTime;
            public int ParentId;
            public long ExitedTicks;
        }

        private readonly object _lock = new object();
        private readonly EventDecoder _decoder = new EventDecoder();
        private readonly BlockingCollection<ActivityEvent> _queue;
        private readonly Dictionary<int, ProcEntry> _procs = new Dictionary<int, ProcEntry>();
        private readonly Dictionary<int, bool> _pidMatchCache = new Dictionary<int, bool>();
        private readonly HashSet<int> _tracked = new HashSet<int>();
        private readonly Dictionary<ulong, string> _fileObjects = new Dictionary<ulong, string>();
        private readonly Dictionary<ulong, string> _fileKeys = new Dictionary<ulong, string>();
        private readonly Dictionary<ulong, string> _keyObjects = new Dictionary<ulong, string>();
        private readonly Dictionary<ulong, ActivityEvent> _pending = new Dictionary<ulong, ActivityEvent>();
        /// <summary>
        /// Process Create/Start (and the new process's image loads) are held until the new process does
        /// something else: by then its command line is readable, which it isn't at the start event itself.
        /// </summary>
        private readonly Dictionary<int, (long deadline, List<ActivityEvent> events)> _heldStarts = new Dictionary<int, (long, List<ActivityEvent>)>();
        private readonly Dictionary<int, string> _commandLines = new Dictionary<int, string>();
        private readonly Stopwatch _clock = new Stopwatch();
        private volatile CompiledFilter _filter;
        private TraceSession _session;
        private Timer _flushTimer;
        private long _sequence, _raw, _decoded, _emitted, _filtered, _dropped, _mofProcess;
        private string _lastMof;
        private int _selfPid = Environment.ProcessId;

        public ActivityMonitor(ActivityFilter filter = null, int capacity = 200_000)
        {
            _queue = new BlockingCollection<ActivityEvent>(capacity);
            _filter = (filter ?? new ActivityFilter()).Compile();
        }

        /// <summary>The filter can be swapped while running; kinds that weren't enabled at start stay off.</summary>
        public ActivityFilter Filter
        {
            get => _filter.Source;
            set
            {
                lock (_lock)
                {
                    _filter = (value ?? new ActivityFilter()).Compile();
                    _pidMatchCache.Clear();
                    SeedTracked();
                }
            }
        }

        public bool IsRunning => _session != null && _session.IsRunning;
        public Exception Error => _session?.ProcessingError;
        public string SessionName => _session?.Name;

        /// <summary>Raised on the ETW thread for every emitted event, in addition to the queue.</summary>
        public event Action<ActivityEvent> EventEmitted;
        /// <summary>When false, events are only raised through <see cref="EventEmitted"/>, not queued.</summary>
        public bool QueueEvents { get; set; } = true;

        public void Start()
        {
            if (_session != null) throw new InvalidOperationException("already started");
            var f = _filter;
            SeedProcesses();
            lock (_lock) SeedTracked();

            var providers = new List<EtwProviderSpec>
            {
                // Process start/stop is always needed to keep names and the child tree current.
                new EtwProviderSpec
                {
                    Name = "Microsoft-Windows-Kernel-Process", Id = ProcessProvider,
                    MatchAnyKeyword = 0x10 | (f.KindEnabled(ActivityCategory.Thread) ? 0x20UL : 0) | (f.KindEnabled(ActivityCategory.Image) ? 0x40UL : 0),
                    EventIds = new[] { 1, 2, 3, 4, 5 },
                },
            };
            if (f.KindEnabled(ActivityCategory.File))
            {
                var ids = new List<int> { 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 24, 26, 27, 28 };
                if (f.Source.AllFileOperations) ids.AddRange(new[] { 21, 22, 23, 25, 31, 32, 33, 34 });
                providers.Add(new EtwProviderSpec
                {
                    Name = "Microsoft-Windows-Kernel-File", Id = FileProvider,
                    MatchAnyKeyword = 0x10 | 0x20 | 0x40 | 0x80 | 0x100 | 0x200 | 0x400 | 0x800,
                    EventIds = ids.ToArray(),
                });
            }
            if (f.KindEnabled(ActivityCategory.Registry))
                providers.Add(new EtwProviderSpec { Name = "Microsoft-Windows-Kernel-Registry", Id = RegistryProvider, MatchAnyKeyword = 0xFFFF });
            if (f.KindEnabled(ActivityCategory.Network))
                providers.Add(new EtwProviderSpec { Name = "Microsoft-Windows-Kernel-Network", Id = NetworkProvider, MatchAnyKeyword = 0x30 });
            if (f.KindEnabled(ActivityCategory.Dns))
                providers.Add(new EtwProviderSpec { Name = "Microsoft-Windows-DNS-Client", Id = DnsProvider, EventIds = new[] { 3008 } });

            _clock.Start();
            _session = TraceSession.Start(providers, OnRecord, systemFlags: EVENT_TRACE_FLAG_PROCESS);
            _flushTimer = new Timer(_ => FlushPending(false), null, 100, 100);

            if (f.KindEnabled(ActivityCategory.File) || f.KindEnabled(ActivityCategory.Registry))
            {
                bool files = f.KindEnabled(ActivityCategory.File), keys = f.KindEnabled(ActivityCategory.Registry);
                Task.Run(() => SeedObjectNames(files, keys));
            }
        }

        public bool TryTake(out ActivityEvent ev, int timeoutMs) => _queue.TryTake(out ev, timeoutMs);

        /// <summary>
        /// Blocks until kernel events are actually arriving (the real-time consumer is attached and the
        /// first buffers are flushed), so activity that starts right after this returns is not missed.
        /// </summary>
        public bool WaitUntilReceiving(int timeoutMs = 3000)
        {
            var sw = Stopwatch.StartNew();
            long start = Interlocked.Read(ref _raw);
            while (sw.ElapsedMilliseconds < timeoutMs)
            {
                if (Interlocked.Read(ref _raw) > start) return true;
                Thread.Sleep(20);
            }
            return false;
        }

        public int QueueLength => _queue.Count;

        public ActivityStatistics GetStatistics()
        {
            var s = new ActivityStatistics
            {
                RawEvents = Interlocked.Read(ref _raw),
                Decoded = Interlocked.Read(ref _decoded),
                Emitted = Interlocked.Read(ref _emitted),
                Filtered = Interlocked.Read(ref _filtered),
                Dropped = Interlocked.Read(ref _dropped),
                QueueLength = _queue.Count,
                Elapsed = _clock.Elapsed,
                SessionName = _session?.Name,
                SystemLogger = _session?.IsSystemLogger ?? false,
                KernelProcessEvents = Interlocked.Read(ref _mofProcess),
                LastKernelProcessEvent = _lastMof,
            };
            lock (_lock)
            {
                s.PendingOperations = _pending.Count;
                s.KnownFileObjects = _fileObjects.Count + _fileKeys.Count;
                s.KnownKeyObjects = _keyObjects.Count;
            }
            var q = _session?.Query();
            if (q != null)
            {
                s.KernelEventsLost = q.EventsLost;
                s.KernelBuffersLost = q.RealTimeBuffersLost;
            }
            return s;
        }

        public void Stop()
        {
            _flushTimer?.Dispose();
            _flushTimer = null;
            _session?.Stop();
            FlushPending(true);
            _queue.CompleteAdding();
        }

        public void Dispose()
        {
            try { Stop(); } catch { }
            _session = null;
        }

        // ---------------------------------------------------------------- state seeding

        private void SeedProcesses()
        {
            List<ProcessInfo> list;
            try { list = SystemProcessQuery.Query(); } catch { return; }
            lock (_lock)
            {
                foreach (var p in list)
                {
                    _procs[p.Id] = new ProcEntry { Name = p.Name, CreateTime = p.CreateTimeRaw, ParentId = p.ParentId };
                }
            }
        }

        /// <summary>With IncludeChildren, start by following existing descendants of matching processes.</summary>
        private void SeedTracked()
        {
            _tracked.Clear();
            var f = _filter;
            if (!f.Source.IncludeChildren || !f.HasProcessScope) return;
            var children = new Dictionary<int, List<int>>();
            foreach (var kv in _procs)
            {
                if (!children.TryGetValue(kv.Value.ParentId, out var l)) children[kv.Value.ParentId] = l = new List<int>();
                l.Add(kv.Key);
            }
            var stack = new Stack<int>();
            foreach (var kv in _procs)
            {
                if (kv.Value.ExitedTicks == 0 && f.ProcessMatches(kv.Key, kv.Value.Name, false)) stack.Push(kv.Key);
            }
            while (stack.Count > 0)
            {
                int pid = stack.Pop();
                if (!children.TryGetValue(pid, out var kids)) continue;
                foreach (int k in kids)
                {
                    if (k == pid || !_procs.TryGetValue(k, out var ke) || !_procs.TryGetValue(pid, out var pe)) continue;
                    if (ke.CreateTime < pe.CreateTime) continue;
                    if (_tracked.Add(k)) stack.Push(k);
                }
            }
        }

        /// <summary>Names objects that were opened before the trace started, using the handle table.</summary>
        private void SeedObjectNames(bool files, bool keys)
        {
            try
            {
                if (keys)
                {
                    var handles = HandleQuery.GetHandles(null, true, "Key");
                    lock (_lock)
                    {
                        foreach (var h in handles)
                        {
                            if (h.Name != null && !_keyObjects.ContainsKey(h.Object)) _keyObjects[h.Object] = h.Name;
                        }
                    }
                }
                if (files)
                {
                    var handles = HandleQuery.GetHandles(null, true, "File");
                    lock (_lock)
                    {
                        foreach (var h in handles)
                        {
                            if (h.Name != null && !_fileObjects.ContainsKey(h.Object)) _fileObjects[h.Object] = h.Name;
                        }
                    }
                }
            }
            catch { /* best effort */ }
        }

        // ---------------------------------------------------------------- helpers

        private ProcEntry Proc(int pid)
        {
            if (_procs.TryGetValue(pid, out var e)) return e;
            string path = ProcessInspector.GetImagePath(pid);
            e = new ProcEntry { Name = path != null ? System.IO.Path.GetFileName(path) : $"<{pid}>", Path = path };
            _procs[pid] = e;
            return e;
        }

        private bool PidPasses(int pid)
        {
            var f = _filter;
            bool tracked = _tracked.Contains(pid);
            if (!f.HasProcessScope && !(f.Source.ExcludeSelf && pid == _selfPid) && f.Source.ExcludeProcessNames == null) return true;
            if (_pidMatchCache.TryGetValue(pid, out bool ok)) return ok || tracked;
            ok = f.ProcessMatches(pid, Proc(pid).Name, false);
            _pidMatchCache[pid] = ok;
            return ok || tracked;
        }

        private ActivityEvent NewEvent(EtwEvent raw, ActivityCategory cat, string op, int pid)
        {
            var p = Proc(pid);
            return new ActivityEvent
            {
                Sequence = Interlocked.Increment(ref _sequence),
                TimeStamp = raw.TimeStamp,
                Category = cat,
                Operation = op,
                ProcessId = pid,
                ProcessName = p.Name,
                ProcessPath = p.Path,
                ThreadId = raw.ThreadId,
                Raw = raw,
            };
        }

        private void SetStatus(ActivityEvent e, uint status)
        {
            e.Status = status;
            e.Result = NtStatus.ToText(status);
            e.IsFailure = NtStatus.IsFailure(status);
        }

        private void Emit(ActivityEvent e)
        {
            if (_heldStarts.Count > 0 && _heldStarts.TryGetValue(e.ProcessId, out var held) && !held.events.Contains(e))
            {
                // Keep the new process's events behind its Process Start until we know its command line.
                held.events.Add(e);
                return;
            }
            EmitNow(e);
        }

        private void ReleaseHeld(int pid)
        {
            if (!_heldStarts.TryGetValue(pid, out var held)) return;
            _heldStarts.Remove(pid);
            if (!_commandLines.TryGetValue(pid, out var cmd) || string.IsNullOrEmpty(cmd)) cmd = ProcessInspector.GetCommandLine(pid);
            foreach (var e in held.events)
            {
                if (e.Category == ActivityCategory.Process && !string.IsNullOrEmpty(cmd))
                {
                    e.CommandLine = cmd;
                    e.Detail = e.Detail?.Replace("Command line: ", "Command line: " + cmd);
                }
                EmitNow(e);
            }
        }

        private void EmitNow(ActivityEvent e)
        {
            var f = _filter;
            if (!f.Matches(e, _tracked.Contains(e.ProcessId)))
            {
                Interlocked.Increment(ref _filtered);
                return;
            }
            Interlocked.Increment(ref _emitted);
            try { EventEmitted?.Invoke(e); } catch { }
            if (QueueEvents && !_queue.IsAddingCompleted && !_queue.TryAdd(e)) Interlocked.Increment(ref _dropped);
        }

        private void FlushPending(bool all)
        {
            lock (_lock)
            {
                if (_heldStarts.Count > 0)
                {
                    long now = Environment.TickCount64;
                    var expired = new List<int>();
                    foreach (var kv in _heldStarts) if (all || kv.Value.deadline <= now) expired.Add(kv.Key);
                    foreach (int pid in expired) ReleaseHeld(pid);
                }
                if (_pending.Count == 0) return;
                DateTime cutoff = DateTime.Now.AddMilliseconds(-PendingTimeoutMs);
                List<ulong> done = null;
                foreach (var kv in _pending)
                {
                    if (all || kv.Value.TimeStamp < cutoff)
                    {
                        (done ??= new List<ulong>()).Add(kv.Key);
                    }
                }
                if (done == null) return;
                done.Sort((a, b) => _pending[a].Sequence.CompareTo(_pending[b].Sequence));
                foreach (var irp in done)
                {
                    var e = _pending[irp];
                    _pending.Remove(irp);
                    e.Result = "";
                    Emit(e);
                }
            }
        }

        private static void Trim<TK, TV>(Dictionary<TK, TV> d, int max)
        {
            if (d.Count > max) d.Clear();
        }

        // ---------------------------------------------------------------- dispatch

        private void OnRecord(EVENT_RECORD* r)
        {
            Interlocked.Increment(ref _raw);
            ref var h = ref r->EventHeader;
            int id = h.EventDescriptor.Id;
            lock (_lock)
            {
                if (h.ProviderId == FileProvider)
                {
                    // Hot path: OperationEnd only matters for operations we are holding.
                    if (id == 24)
                    {
                        if (_pending.Count == 0 || r->UserDataLength < 8) return;
                        ulong irp = *(ulong*)r->UserData;
                        if (!_pending.ContainsKey(irp)) return;
                    }
                    else if (id != 10 && id != 11 && id != 14 && !PidPasses(h.ProcessId)) return;
                    var ev = _decoder.Decode(r);
                    Interlocked.Increment(ref _decoded);
                    OnFile(ev);
                }
                else if (h.ProviderId == RegistryProvider)
                {
                    // Key objects are per-handle, so skipping other processes loses nothing we need.
                    if (!PidPasses(h.ProcessId))
                    {
                        if (id == 13 && _keyObjects.Count > 0 && r->UserDataLength >= 8) _keyObjects.Remove(*(ulong*)r->UserData);
                        return;
                    }
                    var ev = _decoder.Decode(r);
                    Interlocked.Increment(ref _decoded);
                    OnRegistry(ev);
                }
                else if (h.ProviderId == ProcessProvider)
                {
                    var ev = _decoder.Decode(r);
                    Interlocked.Increment(ref _decoded);
                    OnProcess(ev);
                }
                else if (h.ProviderId == NetworkProvider)
                {
                    var ev = _decoder.Decode(r);
                    Interlocked.Increment(ref _decoded);
                    OnNetwork(ev);
                }
                else if (h.ProviderId == MofProcessGuid)
                {
                    int opcode = h.EventDescriptor.Opcode;
                    Interlocked.Increment(ref _mofProcess);
                    if (opcode != 1) return; // Start only (3 = rundown of existing processes)
                    var ev = _decoder.Decode(r);
                    _lastMof = $"v{ev.Version} op{opcode} {ev.PropertiesText}";
                    int pid = (int)ev.GetUInt64("ProcessId");
                    string cmd = ev.GetString("CommandLine");
                    if (pid != 0 && !string.IsNullOrEmpty(cmd))
                    {
                        if (_commandLines.Count > 4096) _commandLines.Clear();
                        _commandLines[pid] = cmd;
                        if (_heldStarts.ContainsKey(pid)) ReleaseHeld(pid);
                    }
                }
                else if (h.ProviderId == DnsProvider)
                {
                    if (id != 3008) return;
                    var ev = _decoder.Decode(r);
                    Interlocked.Increment(ref _decoded);
                    OnDns(ev);
                }
            }
        }

        // ---------------------------------------------------------------- process

        private void OnProcess(EtwEvent ev)
        {
            int pid = (int)ev.GetUInt64("ProcessID");
            switch (ev.EventId)
            {
                case 1:
                {
                    int ppid = (int)ev.GetUInt64("ParentProcessID");
                    string image = DevicePath.ToDosPath(ev.GetString("ImageName"));
                    long create = ev.Get("CreateTime") is DateTime dt ? dt.ToFileTime() : 0;
                    var entry = new ProcEntry
                    {
                        Name = image != null ? System.IO.Path.GetFileName(image) : $"<{pid}>",
                        Path = image,
                        CreateTime = create,
                        ParentId = ppid,
                    };
                    _procs[pid] = entry;
                    _pidMatchCache.Remove(pid);
                    var src = _filter.Source;
                    if (src.ChildrenOf == ppid
                        || ((src.IncludeChildren || src.ChildrenOf.HasValue) && _tracked.Contains(ppid))
                        || (src.IncludeChildren && _filter.HasProcessScope && PidPasses(ppid)))
                        _tracked.Add(pid);

                    if (!_commandLines.TryGetValue(pid, out var cmd) || string.IsNullOrEmpty(cmd)) cmd = ProcessInspector.GetCommandLine(pid);
                    if (string.IsNullOrEmpty(cmd)) cmd = null;
                    var parent = Proc(ppid);
                    var create1 = NewEvent(ev, ActivityCategory.Process, "Process Create", ppid);
                    create1.Path = image;
                    create1.ParentProcessId = ppid;
                    create1.CommandLine = cmd;
                    create1.Detail = $"PID: {pid}, Command line: {cmd}";

                    var start = NewEvent(ev, ActivityCategory.Process, "Process Start", pid);
                    start.Path = image;
                    start.ParentProcessId = ppid;
                    start.CommandLine = cmd;
                    string elevated = ev.GetUInt64("ProcessTokenIsElevated") != 0 ? ", Elevated" : "";
                    start.Detail = $"Parent: {parent.Name} ({ppid}), Session: {ev.GetUInt64("SessionID")}{elevated}, Command line: {cmd}";
                    if (cmd != null)
                    {
                        Emit(create1);
                        Emit(start);
                    }
                    else
                    {
                        if (_heldStarts.ContainsKey(pid)) ReleaseHeld(pid);
                        _heldStarts[pid] = (Environment.TickCount64 + HoldStartMs, new List<ActivityEvent> { create1, start });
                    }
                    break;
                }
                case 2:
                {
                    ReleaseHeld(pid);
                    var e = NewEvent(ev, ActivityCategory.Process, "Process Exit", pid);
                    uint code = (uint)ev.GetUInt64("ExitCode");
                    e.Path = e.ProcessPath;
                    e.Detail = $"Exit Status: {code} (0x{code:x}), Peak Private Bytes: {FormatBytes(ev.GetUInt64("CommitPeak"))}, " +
                               $"Read: {ev.GetUInt64("ReadTransferKiloBytes")} KB, Written: {ev.GetUInt64("WriteTransferKiloBytes")} KB";
                    Emit(e);
                    if (_procs.TryGetValue(pid, out var pe)) pe.ExitedTicks = Environment.TickCount64;
                    _tracked.Remove(pid);
                    _pidMatchCache.Remove(pid);
                    _commandLines.Remove(pid);
                    PruneExited();
                    break;
                }
                case 3:
                case 4:
                {
                    var e = NewEvent(ev, ActivityCategory.Thread, ev.EventId == 3 ? "Thread Create" : "Thread Exit", pid);
                    e.Detail = $"Thread ID: {ev.GetUInt64("ThreadID")}, Start: 0x{ev.GetUInt64("Win32StartAddr"):x}";
                    e.Path = "";
                    Emit(e);
                    break;
                }
                case 5:
                {
                    var e = NewEvent(ev, ActivityCategory.Image, "Load Image", pid);
                    e.Path = DevicePath.ToDosPath(ev.GetString("ImageName"));
                    e.Detail = $"Image Base: 0x{ev.GetUInt64("ImageBase"):x}, Image Size: 0x{ev.GetUInt64("ImageSize"):x}";
                    Emit(e);
                    break;
                }
            }
        }

        private void PruneExited()
        {
            if (_procs.Count < 4096) return;
            long cutoff = Environment.TickCount64 - 60_000;
            var dead = new List<int>();
            foreach (var kv in _procs) if (kv.Value.ExitedTicks != 0 && kv.Value.ExitedTicks < cutoff) dead.Add(kv.Key);
            foreach (int d in dead) _procs.Remove(d);
        }

        // ---------------------------------------------------------------- file

        private string FileName(EtwEvent ev)
        {
            ulong fo = ev.GetUInt64("FileObject");
            if (fo != 0 && _fileObjects.TryGetValue(fo, out var n)) return n;
            ulong fk = ev.GetUInt64("FileKey");
            if (fk != 0 && _fileKeys.TryGetValue(fk, out n)) return n;
            return null;
        }

        private void HoldOrEmit(ActivityEvent e, EtwEvent ev)
        {
            ulong irp = ev.GetUInt64("Irp");
            if (irp == 0) { Emit(e); return; }
            e.Irp = irp;
            if (_pending.TryGetValue(irp, out var stale))
            {
                // IRP reused before we saw its completion; release the older one as-is.
                _pending.Remove(irp);
                stale.Result = "";
                Emit(stale);
            }
            _pending[irp] = e;
            if (_pending.Count > 50_000) FlushOldestHalf();
        }

        private void FlushOldestHalf()
        {
            var all = new List<ActivityEvent>(_pending.Values);
            all.Sort((a, b) => a.Sequence.CompareTo(b.Sequence));
            for (int i = 0; i < all.Count / 2; i++)
            {
                _pending.Remove(all[i].Irp);
                all[i].Result = "";
                Emit(all[i]);
            }
        }

        private void OnFile(EtwEvent ev)
        {
            int pid = ev.ProcessId;
            switch (ev.EventId)
            {
                case 10: // NameCreate
                {
                    string name = ev.GetString("FileName");
                    ulong key = ev.GetUInt64("FileKey");
                    if (key != 0 && !string.IsNullOrEmpty(name))
                    {
                        Trim(_fileKeys, 500_000);
                        _fileKeys[key] = DevicePath.ToDosPath(name);
                    }
                    return;
                }
                case 11: // NameDelete
                    _fileKeys.Remove(ev.GetUInt64("FileKey"));
                    return;
                case 14: // Close: the FILE_OBJECT is gone
                    _fileObjects.Remove(ev.GetUInt64("FileObject"));
                    return;
                case 24: // OperationEnd
                {
                    ulong irp = ev.GetUInt64("Irp");
                    if (!_pending.TryGetValue(irp, out var e)) return;
                    _pending.Remove(irp);
                    uint status = (uint)ev.GetUInt64("Status");
                    ulong extra = ev.GetUInt64("ExtraInformation");
                    SetStatus(e, status);
                    e.Duration = ev.TimeStamp - e.TimeStamp;
                    if (e.Operation == "CreateFile" && !e.IsFailure)
                        e.Detail += ", OpenResult: " + OpenResult(extra);
                    else if ((e.Operation == "ReadFile" || e.Operation == "WriteFile") && !e.IsFailure)
                        e.Length = (long)extra;
                    Emit(e);
                    return;
                }
                case 26: // DeletePath
                case 27: // RenamePath
                case 28: // SetLinkPath
                {
                    ulong irp = ev.GetUInt64("Irp");
                    string path = DevicePath.ToDosPath(ev.GetString("FilePath"));
                    if (_pending.TryGetValue(irp, out var e))
                    {
                        if (ev.EventId == 26) e.Path ??= path;
                        else e.Detail = (e.Detail == null ? "" : e.Detail + ", ") + "FileName: " + path;
                    }
                    return;
                }
            }

            var a = NewEvent(ev, ActivityCategory.File, null, pid);
            a.Path = FileName(ev);
            switch (ev.EventId)
            {
                case 12:
                {
                    string name = DevicePath.ToDosPath(ev.GetString("FileName"));
                    ulong fo = ev.GetUInt64("FileObject");
                    if (fo != 0 && name != null)
                    {
                        Trim(_fileObjects, 500_000);
                        _fileObjects[fo] = name;
                    }
                    a.Operation = "CreateFile";
                    a.Path = name;
                    a.Detail = CreateDetail((uint)ev.GetUInt64("CreateOptions"), (uint)ev.GetUInt64("CreateAttributes"), (uint)ev.GetUInt64("ShareAccess"));
                    break;
                }
                case 13: a.Operation = "CloseFile"; break;
                case 15:
                case 16:
                {
                    a.Operation = ev.EventId == 15 ? "ReadFile" : "WriteFile";
                    ulong size = ev.GetUInt64("IOSize");
                    a.Length = (long)size;
                    uint flags = (uint)ev.GetUInt64("IOFlags");
                    a.Detail = $"Offset: {ev.GetUInt64("ByteOffset"):N0}, Length: {size:N0}" + IoFlags(flags);
                    break;
                }
                case 17: a.Operation = SetInfoName((int)ev.GetUInt64("InfoClass")); break;
                case 18: a.Operation = "SetDispositionInformationFile"; a.Detail = "Delete: True"; break;
                case 19: a.Operation = ev.GetUInt64("InfoClass") == 65 ? "SetRenameInformationEx" : "SetRenameInformationFile"; break;
                case 20:
                {
                    a.Operation = "QueryDirectory";
                    string pattern = ev.GetString("FileName");
                    a.Detail = string.IsNullOrEmpty(pattern) ? null : "Filter: " + pattern;
                    break;
                }
                case 21: a.Operation = "FlushBuffersFile"; break;
                case 22: a.Operation = QueryInfoName((int)ev.GetUInt64("InfoClass")); break;
                case 23: a.Operation = "FileSystemControl"; a.Detail = $"Control: 0x{ev.GetUInt64("InfoClass"):x}"; break;
                case 25: a.Operation = "NotifyChangeDirectory"; break;
                case 31: a.Operation = "SetSecurityFile"; break;
                case 32: a.Operation = "QuerySecurityFile"; break;
                case 33: a.Operation = "SetEAFile"; break;
                case 34: a.Operation = "QueryEAFile"; break;
                default: return;
            }
            HoldOrEmit(a, ev);
        }

        private static string OpenResult(ulong info) => info switch
        {
            0 => "Superseded", 1 => "Opened", 2 => "Created", 3 => "Overwritten", 4 => "Exists", 5 => "DoesNotExist", _ => info.ToString(),
        };

        private static readonly string[] Dispositions = { "Supersede", "Open", "Create", "OpenIf", "Overwrite", "OverwriteIf" };

        private static string CreateDetail(uint options, uint attributes, uint share)
        {
            uint disp = options >> 24;
            var sb = new StringBuilder("Disposition: ");
            sb.Append(disp < Dispositions.Length ? Dispositions[disp] : disp.ToString());
            var opts = new List<string>();
            uint o = options & 0xFFFFFF;
            if ((o & 0x1) != 0) opts.Add("Directory");
            if ((o & 0x40) != 0) opts.Add("Non-Directory File");
            if ((o & 0x2) != 0) opts.Add("Write Through");
            if ((o & 0x4) != 0) opts.Add("Sequential Access");
            if ((o & 0x8) != 0) opts.Add("No Buffering");
            if ((o & 0x10) != 0) opts.Add("Synchronous IO Alert");
            if ((o & 0x20) != 0) opts.Add("Synchronous IO Non-Alert");
            if ((o & 0x800) != 0) opts.Add("Random Access");
            if ((o & 0x1000) != 0) opts.Add("Delete On Close");
            if ((o & 0x4000) != 0) opts.Add("Open For Backup");
            if ((o & 0x200000) != 0) opts.Add("Open Reparse Point");
            if (opts.Count > 0) sb.Append(", Options: ").Append(string.Join(", ", opts));
            if (attributes != 0) sb.Append(", Attributes: ").Append(Attr(attributes));
            sb.Append(", ShareMode: ");
            var sh = new List<string>();
            if ((share & 1) != 0) sh.Add("Read");
            if ((share & 2) != 0) sh.Add("Write");
            if ((share & 4) != 0) sh.Add("Delete");
            sb.Append(sh.Count == 0 ? "None" : string.Join(", ", sh));
            return sb.ToString();
        }

        private static string Attr(uint a)
        {
            var sb = new StringBuilder();
            if ((a & 0x1) != 0) sb.Append('R');
            if ((a & 0x2) != 0) sb.Append('H');
            if ((a & 0x4) != 0) sb.Append('S');
            if ((a & 0x10) != 0) sb.Append('D');
            if ((a & 0x20) != 0) sb.Append('A');
            if ((a & 0x80) != 0) sb.Append('N');
            if ((a & 0x100) != 0) sb.Append('T');
            if ((a & 0x400) != 0) sb.Append("RP");
            if ((a & 0x800) != 0) sb.Append('C');
            if ((a & 0x4000) != 0) sb.Append('E');
            return sb.Length == 0 ? "0x" + a.ToString("x") : sb.ToString();
        }

        private static string IoFlags(uint f)
        {
            var parts = new List<string>();
            if ((f & 0x1) != 0) parts.Add("Non-cached");
            if ((f & 0x2) != 0) parts.Add("Paging I/O");
            if ((f & 0x40) != 0) parts.Add("Synchronous Paging I/O");
            return parts.Count == 0 ? "" : ", I/O Flags: " + string.Join(", ", parts);
        }

        private static string SetInfoName(int cls) => cls switch
        {
            4 => "SetBasicInformationFile",
            10 => "SetRenameInformationFile",
            11 => "SetLinkInformationFile",
            13 => "SetDispositionInformationFile",
            14 => "SetPositionInformationFile",
            19 => "SetAllocationInformationFile",
            20 => "SetEndOfFileInformationFile",
            39 => "SetValidDataLengthInformationFile",
            64 => "SetDispositionInformationEx",
            65 => "SetRenameInformationEx",
            72 => "SetLinkInformationEx",
            _ => $"SetInformationFile ({cls})",
        };

        private static string QueryInfoName(int cls) => cls switch
        {
            4 => "QueryBasicInformationFile",
            5 => "QueryStandardInformationFile",
            6 => "QueryFileInternalInformationFile",
            7 => "QueryEaInformationFile",
            9 => "QueryNameInformationFile",
            14 => "QueryPositionInformationFile",
            18 => "QueryAllInformationFile",
            21 => "QueryAlternateNameInformationFile",
            22 => "QueryStreamInformationFile",
            28 => "QueryCompressionInformationFile",
            34 => "QueryNetworkOpenInformationFile",
            35 => "QueryAttributeTagFile",
            48 => "QueryNormalizedNameInformationFile",
            59 => "QueryIdInformationFile",
            68 => "QueryStatInformationFile",
            _ => $"QueryInformationFile ({cls})",
        };

        // ---------------------------------------------------------------- registry

        private static readonly Dictionary<int, string> RegOps = new Dictionary<int, string>
        {
            [1] = "RegCreateKey", [2] = "RegOpenKey", [3] = "RegDeleteKey", [4] = "RegQueryKey",
            [5] = "RegSetValue", [6] = "RegDeleteValue", [7] = "RegQueryValue", [8] = "RegEnumKey",
            [9] = "RegEnumValue", [10] = "RegQueryMultipleValueKey", [11] = "RegSetInfoKey",
            [12] = "RegFlushKey", [13] = "RegCloseKey", [14] = "RegQueryKeySecurity", [15] = "RegSetKeySecurity",
        };

        private string KeyPath(EtwEvent ev)
        {
            string name = ev.GetString("KeyName");
            if (!string.IsNullOrEmpty(name) && name.StartsWith(@"\REGISTRY", StringComparison.OrdinalIgnoreCase)) return name;
            ulong obj = ev.GetUInt64("KeyObject");
            if (obj != 0 && _keyObjects.TryGetValue(obj, out var known)) return known;
            return string.IsNullOrEmpty(name) ? null : name;
        }

        private string ResolveOpen(EtwEvent ev)
        {
            string rel = ev.GetString("RelativeName") ?? "";
            if (rel.StartsWith(@"\REGISTRY", StringComparison.OrdinalIgnoreCase)) return rel;
            string baseName = ev.GetString("BaseName");
            if (string.IsNullOrEmpty(baseName))
            {
                ulong baseObj = ev.GetUInt64("BaseObject");
                if (baseObj != 0) _keyObjects.TryGetValue(baseObj, out baseName);
            }
            if (string.IsNullOrEmpty(baseName)) return string.IsNullOrEmpty(rel) ? null : rel;
            return rel.Length == 0 ? baseName : baseName.TrimEnd('\\') + "\\" + rel;
        }

        private void OnRegistry(EtwEvent ev)
        {
            if (!RegOps.TryGetValue(ev.EventId, out var op)) return;
            var e = NewEvent(ev, ActivityCategory.Registry, op, ev.ProcessId);
            uint status = (uint)ev.GetUInt64("Status");
            SetStatus(e, status);
            string path;
            switch (ev.EventId)
            {
                case 1:
                case 2:
                {
                    path = ResolveOpen(ev);
                    ulong obj = ev.GetUInt64("KeyObject");
                    if (status == 0 && obj != 0 && path != null)
                    {
                        Trim(_keyObjects, 500_000);
                        _keyObjects[obj] = path;
                    }
                    if (ev.EventId == 1 && status == 0)
                    {
                        ulong disp = ev.GetUInt64("Disposition");
                        e.Detail = disp == 1 ? "Disposition: REG_CREATED_NEW_KEY" : disp == 2 ? "Disposition: REG_OPENED_EXISTING_KEY" : null;
                    }
                    break;
                }
                case 5:
                case 6:
                case 7:
                {
                    path = KeyPath(ev);
                    string value = ev.GetString("ValueName");
                    path = (path ?? "") + "\\" + (string.IsNullOrEmpty(value) ? "(Default)" : value);
                    if (ev.EventId == 5) e.Detail = SetValueDetail(ev);
                    else if (ev.EventId == 7) e.Detail = $"Length: {ev.GetUInt64("DataSize")}";
                    break;
                }
                case 4:
                    path = KeyPath(ev);
                    e.Detail = "Query: " + KeyInfoClass((int)ev.GetUInt64("InfoClass"));
                    break;
                case 8:
                case 9:
                    path = KeyPath(ev);
                    e.Detail = $"Index: {ev.GetUInt64("Index")}, Length: {ev.GetUInt64("DataSize")}";
                    break;
                case 13:
                    path = KeyPath(ev);
                    _keyObjects.Remove(ev.GetUInt64("KeyObject"));
                    break;
                default:
                    path = KeyPath(ev);
                    break;
            }
            e.Path = RegistryPath.Normalize(path);
            Emit(e);
        }

        private static string KeyInfoClass(int c) => c switch
        {
            0 => "Basic", 1 => "Node", 2 => "Full", 3 => "Name", 4 => "Cached", 5 => "Flags",
            6 => "Virtualization", 7 => "HandleTags", 8 => "Trust", 9 => "Layer", _ => c.ToString(),
        };

        private static string RegType(ulong t) => t switch
        {
            0 => "REG_NONE", 1 => "REG_SZ", 2 => "REG_EXPAND_SZ", 3 => "REG_BINARY", 4 => "REG_DWORD",
            5 => "REG_DWORD_BIG_ENDIAN", 6 => "REG_LINK", 7 => "REG_MULTI_SZ", 11 => "REG_QWORD", _ => "type " + t,
        };

        private static string SetValueDetail(EtwEvent ev)
        {
            ulong type = ev.GetUInt64("Type");
            var sb = new StringBuilder();
            sb.Append("Type: ").Append(RegType(type)).Append(", Length: ").Append(ev.GetUInt64("DataSize"));
            if (ev.Get("CapturedData") is byte[] data && data.Length > 0)
            {
                string shown = type switch
                {
                    4 when data.Length >= 4 => BitConverter.ToUInt32(data, 0).ToString(),
                    11 when data.Length >= 8 => BitConverter.ToUInt64(data, 0).ToString(),
                    1 or 2 or 7 => Encoding.Unicode.GetString(data).TrimEnd('\0').Replace('\0', ' '),
                    _ => BitConverter.ToString(data, 0, Math.Min(16, data.Length)),
                };
                sb.Append(", Data: ").Append(shown);
            }
            return sb.ToString();
        }

        // ---------------------------------------------------------------- network

        private static readonly Dictionary<int, string> NetOps = new Dictionary<int, string>
        {
            [10] = "TCP Send", [11] = "TCP Receive", [12] = "TCP Connect", [13] = "TCP Disconnect",
            [14] = "TCP Retransmit", [15] = "TCP Accept", [16] = "TCP Reconnect", [17] = "TCP Fail",
            [26] = "TCP Send", [27] = "TCP Receive", [28] = "TCP Connect", [29] = "TCP Disconnect",
            [30] = "TCP Retransmit", [31] = "TCP Accept", [32] = "TCP Reconnect", [34] = null,
            [42] = "UDP Send", [43] = "UDP Receive", [49] = "UDP Fail", [58] = "UDP Send", [59] = "UDP Receive",
        };

        private void OnNetwork(EtwEvent ev)
        {
            if (!NetOps.TryGetValue(ev.EventId, out var op) || op == null) return;
            int pid = (int)ev.GetUInt64("PID", (ulong)ev.ProcessId);
            if (!PidPasses(pid)) return;
            var e = NewEvent(ev, ActivityCategory.Network, op, pid);
            var remote = ev.Get("daddr") as IPAddress;
            var local = ev.Get("saddr") as IPAddress;
            int dport = (int)ev.GetUInt64("dport"), sport = (int)ev.GetUInt64("sport");
            string host = HostNames.Get(remote, lookup: true);
            string remoteText = remote == null ? "?" : (host != null ? $"{host} ({remote})" : remote.ToString());
            e.Path = $"{ConnectionInfo.Endpoint(local, sport)} -> {remoteText}:{dport}";
            e.RemoteAddress = remote?.ToString();
            e.RemotePort = dport;
            ulong size = ev.GetUInt64("size");
            e.Length = (long)size;
            e.Detail = $"Length: {size:N0}";
            if (op.EndsWith("Fail")) { e.Result = "FAILURE"; e.IsFailure = true; }
            Emit(e);
        }

        // ---------------------------------------------------------------- dns

        private static string DnsType(ulong t) => t switch
        {
            1 => "A", 2 => "NS", 5 => "CNAME", 6 => "SOA", 12 => "PTR", 15 => "MX", 16 => "TXT",
            28 => "AAAA", 33 => "SRV", 64 => "SVCB", 65 => "HTTPS", 255 => "ANY", _ => t.ToString(),
        };

        private static string DnsStatus(ulong s) => s switch
        {
            0 => "SUCCESS",
            87 => "INVALID PARAMETER",
            1460 => "TIMEOUT",
            9002 => "SERVER FAILURE",
            9003 => "NAME ERROR",
            9501 => "NO RECORDS",
            9560 => "NAME DOES NOT EXIST (DNSSEC)",
            11001 => "HOST NOT FOUND",
            _ => "DNS ERROR " + s,
        };

        private void OnDns(EtwEvent ev)
        {
            if (!PidPasses(ev.ProcessId)) return;
            string name = ev.GetString("QueryName");
            ulong status = ev.GetUInt64("QueryStatus");
            string results = ev.GetString("QueryResults") ?? "";
            var ips = new List<string>();
            foreach (var token in results.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                if (token.StartsWith("type:", StringComparison.OrdinalIgnoreCase)) continue;
                string t = token.StartsWith("::ffff:", StringComparison.OrdinalIgnoreCase) ? token.Substring(7) : token;
                if (IPAddress.TryParse(t, out var ip))
                {
                    ips.Add(ip.ToString());
                    HostNames.Observe(ip.ToString(), name);
                }
            }
            var e = NewEvent(ev, ActivityCategory.Dns, "DNS Query", ev.ProcessId);
            e.Path = name;
            e.Status = (uint)status;
            e.Result = DnsStatus(status);
            e.IsFailure = status != 0;
            e.Detail = $"Type: {DnsType(ev.GetUInt64("QueryType"))}" + (ips.Count > 0 ? ", Results: " + string.Join(", ", ips) : "");
            Emit(e);
        }

        private static string FormatBytes(ulong b)
        {
            if (b >= 1UL << 30) return $"{b / (double)(1UL << 30):0.0} GB";
            if (b >= 1UL << 20) return $"{b / (double)(1UL << 20):0.0} MB";
            if (b >= 1UL << 10) return $"{b / 1024.0:0.0} KB";
            return b + " B";
        }
    }
}
