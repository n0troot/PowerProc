using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;

namespace PowerProc.Tracing
{
    public sealed class EtwProviderSpec
    {
        public Guid Id { get; set; }
        public string Name { get; set; }
        public byte Level { get; set; } = 5;
        public ulong MatchAnyKeyword { get; set; }
        public ulong MatchAllKeyword { get; set; }
        /// <summary>Ask the provider to log its current state (rundown) after enabling.</summary>
        public bool CaptureState { get; set; }
        /// <summary>Only these event IDs are delivered (filtered by ETW itself where supported).</summary>
        public int[] EventIds { get; set; }
        /// <summary>Only events from these processes (up to 8; filtered by ETW itself where supported).</summary>
        public int[] ProcessIds { get; set; }
        /// <summary>Have ETW capture a call stack with each event.</summary>
        public bool Stacks { get; set; }
        /// <summary>With <see cref="Stacks"/>: only these event IDs get a stack (stack walks are not free).</summary>
        public int[] StackEventIds { get; set; }
        public override string ToString() => Name ?? Id.ToString();
    }

    public sealed class TraceSessionInfo
    {
        public string Name { get; internal set; }
        public uint BufferSizeKB { get; internal set; }
        public uint Buffers { get; internal set; }
        public uint FreeBuffers { get; internal set; }
        public uint EventsLost { get; internal set; }
        public uint BuffersWritten { get; internal set; }
        public uint RealTimeBuffersLost { get; internal set; }
        public string LogFile { get; internal set; }
        public string Mode { get; internal set; }
        public bool IsPowerProc => Name != null && Name.StartsWith(TraceSession.Prefix, StringComparison.Ordinal);
        public int? OwnerProcessId { get; internal set; }
    }

    internal unsafe delegate void RecordHandler(EVENT_RECORD* record);

    /// <summary>
    /// A private real-time ETW session. Sessions outlive the process that created them, so every
    /// session is named PowerProc-&lt;pid&gt;-&lt;n&gt;: on start we stop sessions whose owner is gone, and
    /// we stop our own sessions on dispose and on process exit.
    /// </summary>
    internal sealed unsafe class TraceSession : IDisposable
    {
        public const string Prefix = "PowerProc-";
        private const int PropertiesSize = 120;
        private const int NameChars = 1024;
        private const int BufferTotal = PropertiesSize + NameChars * 2 * 2;

        private static readonly List<TraceSession> Live = new List<TraceSession>();
        private static int _counter;
        private static bool _exitHooked;

        private readonly RecordHandler _handler;
        private readonly EventRecordCallback _callback;
        private readonly BufferCallback _bufferCallback;
        private IntPtr _props;
        private IntPtr _loggerNamePtr;
        private ulong _sessionHandle;
        private ulong _traceHandle = Etw.INVALID_PROCESSTRACE_HANDLE;
        private Thread _thread;
        private volatile bool _stopping;
        private int _stopped;

        public string Name { get; }
        public IReadOnlyList<EtwProviderSpec> Providers { get; }
        public Exception ProcessingError { get; private set; }
        public bool IsRunning => _thread != null && _thread.IsAlive;

        private TraceSession(string name, IReadOnlyList<EtwProviderSpec> providers, RecordHandler handler)
        {
            Name = name;
            Providers = providers;
            _handler = handler;
            _callback = OnEvent;
            _bufferCallback = _ => _stopping ? 0u : 1u;
        }

        /// <param name="systemFlags">
        /// EVENT_TRACE_FLAG_* values for the kernel system provider (e.g. 0x1 = process events, which carry
        /// command lines). Uses a system-logger session; falls back to a plain session if that's unavailable.
        /// </param>
        /// <param name="logFile">Also write every event to this .etl file (real-time delivery continues).</param>
        /// <param name="maxFileMB">Size cap for <paramref name="logFile"/>; logging to the file stops when it is reached.</param>
        public static TraceSession Start(IReadOnlyList<EtwProviderSpec> providers, RecordHandler handler, uint bufferKB = 64, uint maxBuffers = 256, uint systemFlags = 0,
            string logFile = null, uint maxFileMB = 0)
        {
            if (!Environment.Is64BitProcess) throw new PlatformNotSupportedException("PowerProc tracing requires 64-bit PowerShell.");
            CleanupStale();
            string name = $"{Prefix}{Environment.ProcessId}-{Interlocked.Increment(ref _counter)}";
            var s = new TraceSession(name, providers, handler) { LogFile = logFile, _maxFileMB = maxFileMB };
            try
            {
                s.StartSession(bufferKB, maxBuffers, systemFlags);
                s.EnableProviders();
                s.OpenAndProcess();
            }
            catch
            {
                s.Dispose();
                throw;
            }
            lock (Live)
            {
                Live.Add(s);
                if (!_exitHooked)
                {
                    AppDomain.CurrentDomain.ProcessExit += (_, __) => StopAll();
                    _exitHooked = true;
                }
            }
            return s;
        }

        private static IntPtr AllocProperties()
        {
            IntPtr p = Marshal.AllocHGlobal(BufferTotal);
            new Span<byte>((void*)p, BufferTotal).Clear();
            var props = (EVENT_TRACE_PROPERTIES*)p;
            props->Wnode.BufferSize = BufferTotal;
            props->LoggerNameOffset = PropertiesSize;
            props->LogFileNameOffset = PropertiesSize + NameChars * 2;
            return p;
        }

        public bool IsSystemLogger { get; private set; }
        public string LogFile { get; private set; }
        private uint _maxFileMB;

        private void StartSession(uint bufferKB, uint maxBuffers, uint systemFlags)
        {
            if (systemFlags != 0)
            {
                try
                {
                    StartSession(bufferKB, maxBuffers, systemFlags, true);
                    IsSystemLogger = true;
                    return;
                }
                catch (UnauthorizedAccessException) { throw; }
                catch (Win32Exception)
                {
                    // No free system-logger slot (Windows allows 8): carry on without kernel process events.
                    if (_props != IntPtr.Zero) { Marshal.FreeHGlobal(_props); _props = IntPtr.Zero; }
                }
            }
            StartSession(bufferKB, maxBuffers, 0, false);
        }

        private const uint EVENT_TRACE_SYSTEM_LOGGER_MODE = 0x02000000;

        private void StartSession(uint bufferKB, uint maxBuffers, uint systemFlags, bool systemLogger)
        {
            _props = AllocProperties();
            var props = (EVENT_TRACE_PROPERTIES*)_props;
            props->Wnode.Flags = Etw.WNODE_FLAG_TRACED_GUID;
            props->Wnode.ClientContext = 1; // QPC timestamps; the consumer converts them to FILETIME
            props->Wnode.Guid = Guid.NewGuid();
            props->BufferSize = bufferKB;
            props->MinimumBuffers = (uint)Math.Max(8, Environment.ProcessorCount * 2);
            props->MaximumBuffers = Math.Max(props->MinimumBuffers + 8, maxBuffers);
            props->LogFileMode = Etw.EVENT_TRACE_REAL_TIME_MODE | (systemLogger ? EVENT_TRACE_SYSTEM_LOGGER_MODE : 0);
            props->EnableFlags = systemFlags;
            props->FlushTimer = 1;
            props->LogFileNameOffset = 0;
            if (LogFile != null)
            {
                if (LogFile.Length >= NameChars) throw new ArgumentException("The trace file path is too long.");
                props->LogFileMode |= Etw.EVENT_TRACE_FILE_MODE_SEQUENTIAL;
                props->MaximumFileSize = _maxFileMB;
                props->LogFileNameOffset = PropertiesSize + NameChars * 2;
                fixed (char* src = LogFile)
                    Buffer.MemoryCopy(src, (byte*)_props + props->LogFileNameOffset, NameChars * 2, LogFile.Length * 2);
            }

            int err = Etw.StartTraceW(out _sessionHandle, Name, _props);
            if (err == Etw.ERROR_ALREADY_EXISTS)
            {
                StopByName(Name);
                err = Etw.StartTraceW(out _sessionHandle, Name, _props);
            }
            if (err == Etw.ERROR_ACCESS_DENIED)
                throw new UnauthorizedAccessException("Starting an ETW trace session requires an elevated (Run as Administrator) PowerShell.");
            if (err == 1450 /* ERROR_NO_SYSTEM_RESOURCES */)
                throw new Win32Exception(err, "Windows allows 64 ETW trace sessions and all are in use. See Get-PpTraceSession; Clear-PpTraceSession stops leftover PowerProc sessions.");
            if (err != 0) throw new Win32Exception(err, $"StartTrace failed: {new Win32Exception(err).Message}");
        }

        private void EnableProviders()
        {
            foreach (var p in Providers)
            {
                var id = p.Id;
                var allocations = new List<IntPtr>();
                try
                {
                    IntPtr parameters = BuildEnableParameters(p, allocations, true);
                    int err = Etw.EnableTraceEx2(_sessionHandle, ref id, Etw.EVENT_CONTROL_CODE_ENABLE_PROVIDER, p.Level, p.MatchAnyKeyword, p.MatchAllKeyword, 0, parameters);
                    if (err == 87 /* ERROR_INVALID_PARAMETER: filters unsupported */ && parameters != IntPtr.Zero)
                    {
                        // Keep the stack property if that's all the provider will take.
                        parameters = BuildEnableParameters(p, allocations, false);
                        err = Etw.EnableTraceEx2(_sessionHandle, ref id, Etw.EVENT_CONTROL_CODE_ENABLE_PROVIDER, p.Level, p.MatchAnyKeyword, p.MatchAllKeyword, 0, parameters);
                        if (err == 87 && parameters != IntPtr.Zero)
                            err = Etw.EnableTraceEx2(_sessionHandle, ref id, Etw.EVENT_CONTROL_CODE_ENABLE_PROVIDER, p.Level, p.MatchAnyKeyword, p.MatchAllKeyword, 0, IntPtr.Zero);
                    }
                    if (err != 0) throw new Win32Exception(err, $"Enabling provider {p} failed: {new Win32Exception(err).Message}");
                }
                finally
                {
                    foreach (var a in allocations) Marshal.FreeHGlobal(a);
                }
            }
        }

        private const uint EVENT_FILTER_TYPE_PID = 0x80000004;
        private const uint EVENT_FILTER_TYPE_EVENT_ID = 0x80000200;
        private const uint EVENT_FILTER_TYPE_STACKWALK = 0x80001000;

        /// <summary>
        /// Builds ENABLE_TRACE_PARAMETERS: event-ID, PID and stack-walk filter descriptors, and the stack
        /// trace property. Returns IntPtr.Zero when there is nothing to set.
        /// </summary>
        private static IntPtr BuildEnableParameters(EtwProviderSpec p, List<IntPtr> allocations, bool withFilters)
        {
            var filters = new List<(IntPtr ptr, int size, uint type)>();
            (IntPtr, int, uint) EventIdFilter(int[] ids, uint type)
            {
                int size = 4 + 2 * ids.Length;
                IntPtr f = Marshal.AllocHGlobal(size);
                allocations.Add(f);
                byte* b = (byte*)f;
                b[0] = 1; // FilterIn
                b[1] = 0;
                *(ushort*)(b + 2) = (ushort)ids.Length;
                for (int i = 0; i < ids.Length; i++) *(ushort*)(b + 4 + 2 * i) = (ushort)ids[i];
                return (f, size, type);
            }
            if (withFilters && p.EventIds != null && p.EventIds.Length > 0)
                filters.Add(EventIdFilter(p.EventIds, EVENT_FILTER_TYPE_EVENT_ID));
            if (withFilters && p.Stacks && p.StackEventIds != null && p.StackEventIds.Length > 0)
                filters.Add(EventIdFilter(p.StackEventIds, EVENT_FILTER_TYPE_STACKWALK));
            if (withFilters && p.ProcessIds != null && p.ProcessIds.Length > 0 && p.ProcessIds.Length <= 8)
            {
                int size = 4 * p.ProcessIds.Length;
                IntPtr f = Marshal.AllocHGlobal(size);
                allocations.Add(f);
                for (int i = 0; i < p.ProcessIds.Length; i++) ((int*)f)[i] = p.ProcessIds[i];
                filters.Add((f, size, EVENT_FILTER_TYPE_PID));
            }
            if (filters.Count == 0 && !p.Stacks) return IntPtr.Zero;

            IntPtr desc = Marshal.AllocHGlobal(16 * Math.Max(1, filters.Count));
            allocations.Add(desc);
            for (int i = 0; i < filters.Count; i++)
            {
                byte* d = (byte*)desc + 16 * i;
                *(ulong*)d = (ulong)filters[i].ptr;
                *(uint*)(d + 8) = (uint)filters[i].size;
                *(uint*)(d + 12) = filters[i].type;
            }
            IntPtr parameters = Marshal.AllocHGlobal(48);
            allocations.Add(parameters);
            new Span<byte>((void*)parameters, 48).Clear();
            byte* e = (byte*)parameters;
            *(uint*)e = 2; // ENABLE_TRACE_PARAMETERS_VERSION_2
            if (p.Stacks) *(uint*)(e + 4) = Etw.EVENT_ENABLE_PROPERTY_STACK_TRACE;
            if (filters.Count > 0)
            {
                *(IntPtr*)(e + 32) = desc;
                *(uint*)(e + 40) = (uint)filters.Count;
            }
            return parameters;
        }

        /// <summary>Requests rundown events from providers that asked for it (after the consumer is attached).</summary>
        public void CaptureState()
        {
            foreach (var p in Providers)
            {
                if (!p.CaptureState) continue;
                var id = p.Id;
                Etw.EnableTraceEx2(_sessionHandle, ref id, Etw.EVENT_CONTROL_CODE_CAPTURE_STATE, p.Level, p.MatchAnyKeyword, p.MatchAllKeyword, 0, IntPtr.Zero);
            }
        }

        private void OpenAndProcess()
        {
            _loggerNamePtr = Marshal.StringToHGlobalUni(Name);
            var logfile = new EVENT_TRACE_LOGFILEW
            {
                LoggerName = _loggerNamePtr,
                ProcessTraceMode = Etw.PROCESS_TRACE_MODE_REAL_TIME | Etw.PROCESS_TRACE_MODE_EVENT_RECORD,
                EventRecordCallback = Marshal.GetFunctionPointerForDelegate(_callback),
                BufferCallback = Marshal.GetFunctionPointerForDelegate(_bufferCallback),
            };
            _traceHandle = Etw.OpenTraceW(ref logfile);
            if (_traceHandle == Etw.INVALID_PROCESSTRACE_HANDLE)
                throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenTrace failed");

            _thread = new Thread(() =>
            {
                try
                {
                    int err = Etw.ProcessTrace(new[] { _traceHandle }, 1, IntPtr.Zero, IntPtr.Zero);
                    if (err != 0 && err != Etw.ERROR_CTX_CLOSE_PENDING && err != 1223 /* ERROR_CANCELLED */ && !_stopping)
                        ProcessingError = new Win32Exception(err, "ProcessTrace failed");
                }
                catch (Exception ex) { ProcessingError = ex; }
            })
            { IsBackground = true, Name = "PowerProc ETW " + Name };
            _thread.Start();
        }

        private void OnEvent(EVENT_RECORD* record)
        {
            if (_stopping) return;
            try { _handler(record); }
            catch (Exception ex) { ProcessingError ??= ex; }
        }

        public TraceSessionInfo Query() => QueryByName(Name);

        /// <summary>
        /// Stops the session. Events still in ETW's buffers are delivered first: stopping the session
        /// flushes them, and ProcessTrace returns once it has consumed them.
        /// </summary>
        public void Stop()
        {
            if (Interlocked.Exchange(ref _stopped, 1) != 0) return;
            if (_props != IntPtr.Zero && _sessionHandle != 0)
            {
                var props = AllocProperties();
                try { Etw.ControlTraceW(_sessionHandle, null, props, Etw.EVENT_TRACE_CONTROL_STOP); }
                finally { Marshal.FreeHGlobal(props); }
            }
            bool drained = _thread == null || _thread.Join(5000);
            if (!drained)
            {
                // The consumer didn't finish on its own: abandon the remaining buffers.
                _stopping = true;
                if (_traceHandle != Etw.INVALID_PROCESSTRACE_HANDLE) Etw.CloseTrace(_traceHandle);
                if (!_thread.Join(5000))
                {
                    // Leave the thread rather than free memory it may still use.
                    lock (Live) Live.Remove(this);
                    return;
                }
            }
            else if (_traceHandle != Etw.INVALID_PROCESSTRACE_HANDLE)
            {
                Etw.CloseTrace(_traceHandle);
            }
            _traceHandle = Etw.INVALID_PROCESSTRACE_HANDLE;
            if (_props != IntPtr.Zero) { Marshal.FreeHGlobal(_props); _props = IntPtr.Zero; }
            if (_loggerNamePtr != IntPtr.Zero) { Marshal.FreeHGlobal(_loggerNamePtr); _loggerNamePtr = IntPtr.Zero; }
            lock (Live) Live.Remove(this);
        }

        public void Dispose() => Stop();

        public static void StopAll()
        {
            TraceSession[] all;
            lock (Live) all = Live.ToArray();
            foreach (var s in all)
            {
                try { s.Stop(); } catch { }
            }
        }

        public static bool StopByName(string name)
        {
            var props = AllocProperties();
            try { return Etw.ControlTraceW(0, name, props, Etw.EVENT_TRACE_CONTROL_STOP) == 0; }
            finally { Marshal.FreeHGlobal(props); }
        }

        private static TraceSessionInfo FromProperties(IntPtr p)
        {
            var props = (EVENT_TRACE_PROPERTIES*)p;
            string name = props->LoggerNameOffset != 0 ? new string((char*)((byte*)p + props->LoggerNameOffset)) : null;
            string file = props->LogFileNameOffset != 0 ? new string((char*)((byte*)p + props->LogFileNameOffset)) : null;
            var info = new TraceSessionInfo
            {
                Name = name,
                LogFile = string.IsNullOrEmpty(file) ? null : file,
                BufferSizeKB = props->BufferSize,
                Buffers = props->NumberOfBuffers,
                FreeBuffers = props->FreeBuffers,
                EventsLost = props->EventsLost,
                BuffersWritten = props->BuffersWritten,
                RealTimeBuffersLost = props->RealTimeBuffersLost,
                Mode = (props->LogFileMode & Etw.EVENT_TRACE_REAL_TIME_MODE) != 0 ? "RealTime" : "File",
            };
            if (info.IsPowerProc)
            {
                var parts = name.Substring(Prefix.Length).Split('-');
                if (parts.Length > 0 && int.TryParse(parts[0], out int pid)) info.OwnerProcessId = pid;
            }
            return info;
        }

        public static TraceSessionInfo QueryByName(string name)
        {
            var props = AllocProperties();
            try
            {
                return Etw.ControlTraceW(0, name, props, Etw.EVENT_TRACE_CONTROL_QUERY) == 0 ? FromProperties(props) : null;
            }
            finally { Marshal.FreeHGlobal(props); }
        }

        public static List<TraceSessionInfo> ListSessions()
        {
            const int max = 64;
            var arr = new IntPtr[max];
            for (int i = 0; i < max; i++) arr[i] = AllocProperties();
            try
            {
                int err = Etw.QueryAllTracesW(arr, max, out uint count);
                if (err != 0 && err != Etw.ERROR_MORE_DATA) throw new Win32Exception(err);
                var list = new List<TraceSessionInfo>((int)count);
                for (int i = 0; i < count && i < max; i++) list.Add(FromProperties(arr[i]));
                list.Sort((a, b) => string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase));
                return list;
            }
            finally
            {
                foreach (var p in arr) Marshal.FreeHGlobal(p);
            }
        }

        /// <summary>Stops PowerProc sessions whose owning PowerShell process is gone.</summary>
        public static List<string> CleanupStale(bool includeOwnProcess = false)
        {
            var stopped = new List<string>();
            List<TraceSessionInfo> sessions;
            try { sessions = ListSessions(); } catch { return stopped; }
            HashSet<string> mine;
            lock (Live)
            {
                mine = new HashSet<string>();
                foreach (var s in Live) mine.Add(s.Name);
            }
            foreach (var s in sessions)
            {
                if (!s.IsPowerProc || mine.Contains(s.Name)) continue;
                bool stale;
                if (s.OwnerProcessId == null) stale = true;
                else if (s.OwnerProcessId == Environment.ProcessId) stale = includeOwnProcess;
                else stale = !IsPowerShell(s.OwnerProcessId.Value);
                if (stale && StopByName(s.Name)) stopped.Add(s.Name);
            }
            return stopped;
        }

        private static bool IsPowerShell(int pid)
        {
            try
            {
                using var p = Process.GetProcessById(pid);
                string n = p.ProcessName;
                return n.Equals("pwsh", StringComparison.OrdinalIgnoreCase) || n.Equals("powershell", StringComparison.OrdinalIgnoreCase);
            }
            catch { return false; }
        }
    }
}

namespace PowerProc.Tracing
{
    /// <summary>Plays a saved .etl file through a record handler on a background thread.</summary>
    internal sealed unsafe class TraceFileReader : IDisposable
    {
        private readonly RecordHandler _handler;
        private readonly EventRecordCallback _callback;
        private readonly BufferCallback _bufferCallback;
        private IntPtr _namePtr;
        private ulong _handle = Etw.INVALID_PROCESSTRACE_HANDLE;
        private Thread _thread;
        private volatile bool _cancel;

        public string Path { get; }
        public Exception Error { get; private set; }
        public bool IsRunning => _thread != null && _thread.IsAlive;
        /// <summary>Raised on the reader thread after the last event (or after an error or cancel).</summary>
        public event Action Completed;

        public TraceFileReader(string path, RecordHandler handler)
        {
            Path = System.IO.Path.GetFullPath(path);
            _handler = handler;
            _callback = OnEvent;
            _bufferCallback = _ => _cancel ? 0u : 1u;
        }

        public void Start()
        {
            if (!System.IO.File.Exists(Path)) throw new System.IO.FileNotFoundException("Trace file not found.", Path);
            _namePtr = Marshal.StringToHGlobalUni(Path);
            var logfile = new EVENT_TRACE_LOGFILEW
            {
                LogFileName = _namePtr,
                ProcessTraceMode = Etw.PROCESS_TRACE_MODE_EVENT_RECORD,
                EventRecordCallback = Marshal.GetFunctionPointerForDelegate(_callback),
                BufferCallback = Marshal.GetFunctionPointerForDelegate(_bufferCallback),
            };
            _handle = Etw.OpenTraceW(ref logfile);
            if (_handle == Etw.INVALID_PROCESSTRACE_HANDLE)
                throw new Win32Exception(Marshal.GetLastWin32Error(), $"Cannot open trace file {Path}");
            _thread = new Thread(() =>
            {
                try
                {
                    int err = Etw.ProcessTrace(new[] { _handle }, 1, IntPtr.Zero, IntPtr.Zero);
                    if (err != 0 && err != 1223 /* ERROR_CANCELLED */ && !_cancel)
                        Error = new Win32Exception(err, "Reading the trace file failed: " + new Win32Exception(err).Message);
                }
                catch (Exception ex) { Error = ex; }
                finally
                {
                    try { Completed?.Invoke(); } catch { }
                }
            })
            { IsBackground = true, Name = "PowerProc ETL reader" };
            _thread.Start();
        }

        private void OnEvent(EVENT_RECORD* record)
        {
            if (_cancel) return;
            try { _handler(record); }
            catch (Exception ex) { Error ??= ex; }
        }

        public bool Wait(int timeoutMs) => _thread == null || _thread.Join(timeoutMs);

        public void Cancel() => _cancel = true;
        public bool Cancelled => _cancel;

        public void Dispose()
        {
            _cancel = true;
            if (_thread != null && !_thread.Join(10000)) return; // leave memory the thread may still use
            if (_handle != Etw.INVALID_PROCESSTRACE_HANDLE) { Etw.CloseTrace(_handle); _handle = Etw.INVALID_PROCESSTRACE_HANDLE; }
            if (_namePtr != IntPtr.Zero) { Marshal.FreeHGlobal(_namePtr); _namePtr = IntPtr.Zero; }
        }
    }
}
