using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Threading;
using PowerProc.Native;

namespace PowerProc
{
    public sealed class HandleInfo
    {
        public int ProcessId { get; internal set; }
        public string ProcessName { get; internal set; }
        public ulong Handle { get; internal set; }
        public string Type { get; internal set; }
        public string Name { get; internal set; }
        public uint GrantedAccess { get; internal set; }
        public ulong Object { get; internal set; }
        public uint Attributes { get; internal set; }
        public string HandleHex => "0x" + Handle.ToString("x");
        public string GrantedAccessHex => "0x" + GrantedAccess.ToString("x");
        public bool Inherit => (Attributes & 0x2) != 0;
        public bool Protected => (Attributes & 0x1) != 0;
    }

    /// <summary>
    /// Enumerates handles system-wide and resolves object names.
    /// Querying the name of some file objects (synchronous named pipes) can block forever,
    /// so file names are resolved on a worker thread with a timeout, and non-disk files are skipped.
    /// </summary>
    public static unsafe class HandleQuery
    {
        private const uint FILE_TYPE_DISK = 1;
        private static Dictionary<int, string> _typeNames;
        private static readonly object TypeLock = new object();

        public static Dictionary<int, string> GetTypeNames()
        {
            lock (TypeLock)
            {
                if (_typeNames != null) return _typeNames;
                var map = new Dictionary<int, string>();
                int size = 64 * 1024;
                for (int attempt = 0; attempt < 6; attempt++)
                {
                    var buf = new byte[size];
                    fixed (byte* p = buf)
                    {
                        int st = Nt.NtQueryObject(IntPtr.Zero, Nt.ObjectTypesInformation, p, size, out int ret);
                        if (st == Nt.STATUS_INFO_LENGTH_MISMATCH || st == Nt.STATUS_BUFFER_TOO_SMALL || st == Nt.STATUS_BUFFER_OVERFLOW)
                        {
                            size = Math.Max(ret, size * 2);
                            continue;
                        }
                        if (st != 0) break;
                        uint count = *(uint*)p;
                        byte* t = p + IntPtr.Size; // first entry is pointer-aligned
                        for (int i = 0; i < count; i++)
                        {
                            ushort maxLen = *(ushort*)(t + 2);
                            string name = Nt.ReadUnicodeString(t);
                            byte typeIndex = *(t + 90); // OBJECT_TYPE_INFORMATION.TypeIndex
                            map[typeIndex] = name;
                            int structSize = (104 + 7) & ~7;
                            t += structSize + ((maxLen + 7) & ~7);
                        }
                        break;
                    }
                }
                _typeNames = map;
                return map;
            }
        }

        private struct RawHandle
        {
            public ulong Object;
            public int Pid;
            public ulong Value;
            public uint Access;
            public ushort TypeIndex;
            public uint Attributes;
        }

        private static List<RawHandle> QueryAll()
        {
            int size = 4 * 1024 * 1024;
            for (int attempt = 0; attempt < 8; attempt++)
            {
                var buf = new byte[size];
                fixed (byte* p = buf)
                {
                    int st = Nt.NtQuerySystemInformation(Nt.SystemExtendedHandleInformation, p, size, out int ret);
                    if (st == Nt.STATUS_INFO_LENGTH_MISMATCH)
                    {
                        size = Math.Max(ret + 1024 * 1024, size * 2);
                        continue;
                    }
                    if (st != 0) throw new Win32Exception(Nt.RtlNtStatusToDosError(st));
                    long count = *(long*)p;
                    var list = new List<RawHandle>((int)count);
                    byte* e = p + 16;
                    for (long i = 0; i < count; i++, e += 40)
                    {
                        list.Add(new RawHandle
                        {
                            Object = *(ulong*)e,
                            Pid = (int)*(long*)(e + 8),
                            Value = *(ulong*)(e + 16),
                            Access = *(uint*)(e + 24),
                            TypeIndex = *(ushort*)(e + 30),
                            Attributes = *(uint*)(e + 32),
                        });
                    }
                    return list;
                }
            }
            throw new InvalidOperationException("handle table kept growing; try again");
        }

        /// <param name="pid">Only this process, or null for every process.</param>
        /// <param name="typeFilter">Only handles of this object type (e.g. File, Key), or null.</param>
        public static List<HandleInfo> GetHandles(int? pid, bool resolveNames, string typeFilter = null)
        {
            var types = GetTypeNames();
            var raw = QueryAll();
            var names = new Dictionary<int, string>();
            foreach (var p in SystemProcessQuery.Query()) names[p.Id] = p.Name;

            var result = new List<HandleInfo>();
            var resolver = resolveNames ? new NameResolver() : null;
            try
            {
                int currentPid = -1;
                IntPtr source = IntPtr.Zero;
                bool sourceOwned = false, skipNames = false;
                foreach (var r in raw)
                {
                    if (pid.HasValue && r.Pid != pid.Value) continue;
                    string type = types.TryGetValue(r.TypeIndex, out var tn) ? tn : "Type" + r.TypeIndex;
                    if (typeFilter != null && !type.Equals(typeFilter, StringComparison.OrdinalIgnoreCase)) continue;

                    var info = new HandleInfo
                    {
                        ProcessId = r.Pid,
                        ProcessName = names.TryGetValue(r.Pid, out var pn) ? pn : null,
                        Handle = r.Value,
                        Type = type,
                        GrantedAccess = r.Access,
                        Object = r.Object,
                        Attributes = r.Attributes,
                    };
                    result.Add(info);
                    if (resolver == null) continue;

                    if (r.Pid != currentPid)
                    {
                        if (sourceOwned) K32.CloseHandle(source);
                        currentPid = r.Pid;
                        sourceOwned = false;
                        source = IntPtr.Zero;
                        skipNames = r.Pid == 4 || ProcessGuard.IsSensitive(info.ProcessName);
                        if (!skipNames)
                        {
                            if (r.Pid == Environment.ProcessId) source = K32.GetCurrentProcess();
                            else
                            {
                                source = K32.OpenProcess(K32.PROCESS_DUP_HANDLE, false, r.Pid);
                                sourceOwned = source != IntPtr.Zero;
                            }
                        }
                    }
                    if (skipNames || source == IntPtr.Zero) continue;
                    info.Name = resolver.Resolve(source, info);
                }
                if (sourceOwned) K32.CloseHandle(source);
            }
            finally
            {
                resolver?.Dispose();
            }
            return result;
        }

        /// <summary>Finds handles (and loaded modules) whose name contains <paramref name="fragment"/>.</summary>
        public static List<HandleInfo> Find(string fragment, string typeFilter = null)
        {
            var all = GetHandles(null, true, typeFilter);
            var hits = new List<HandleInfo>();
            foreach (var h in all)
            {
                if (h.Name != null && h.Name.IndexOf(fragment, StringComparison.OrdinalIgnoreCase) >= 0) hits.Add(h);
            }
            return hits;
        }

        private sealed class NameResolver : IDisposable
        {
            private TimedWorker _worker = new TimedWorker();
            private int _abandoned, _abandonedTotal, _abandonedPid = -1;
            private readonly Dictionary<int, string> _processNames = new Dictionary<int, string>();
            private bool _namesLoaded;

            public string Resolve(IntPtr source, HandleInfo info)
            {
                switch (info.Type)
                {
                    case "Process": return ResolveProcess(source, info);
                    case "Thread": return ResolveThread(source, info);
                    case "File": return ResolveFile(source, info);
                    case "EtwRegistration": case "EtwConsumer": case "Token": case "TpWorkerFactory":
                    case "IoCompletion": case "WaitCompletionPacket": case "IRTimer": case "TmTx":
                        return null;
                }
                if (!Duplicate(source, info.Handle, 0, out var dup)) return null;
                try
                {
                    string name = QueryName(dup);
                    if (name == null) return null;
                    return info.Type == "Key" ? RegistryPath.Normalize(name) : name;
                }
                finally { K32.CloseHandle(dup); }
            }

            private static bool Duplicate(IntPtr source, ulong handle, uint access, out IntPtr dup) =>
                K32.DuplicateHandle(source, (IntPtr)(long)handle, K32.GetCurrentProcess(), out dup, access, false, 0) && dup != IntPtr.Zero;

            private string ProcName(int pid)
            {
                if (!_namesLoaded)
                {
                    foreach (var p in SystemProcessQuery.Query()) _processNames[p.Id] = p.Name;
                    _namesLoaded = true;
                }
                return _processNames.TryGetValue(pid, out var n) ? n : "<exited>";
            }

            private string ResolveProcess(IntPtr source, HandleInfo info)
            {
                if ((info.GrantedAccess & (K32.PROCESS_QUERY_LIMITED_INFORMATION | K32.PROCESS_QUERY_INFORMATION)) == 0) return null;
                if (!Duplicate(source, info.Handle, K32.PROCESS_QUERY_LIMITED_INFORMATION, out var dup)) return null;
                try
                {
                    int target = K32.GetProcessId(dup);
                    return target == 0 ? null : $"{ProcName(target)} ({target})";
                }
                finally { K32.CloseHandle(dup); }
            }

            private string ResolveThread(IntPtr source, HandleInfo info)
            {
                const uint THREAD_QUERY_LIMITED_INFORMATION = 0x0800, THREAD_QUERY_INFORMATION = 0x0040;
                if ((info.GrantedAccess & (THREAD_QUERY_LIMITED_INFORMATION | THREAD_QUERY_INFORMATION)) == 0) return null;
                if (!Duplicate(source, info.Handle, THREAD_QUERY_LIMITED_INFORMATION, out var dup)) return null;
                try
                {
                    int tid = K32.GetThreadId(dup);
                    int owner = K32.GetProcessIdOfThread(dup);
                    return tid == 0 ? null : $"{ProcName(owner)} ({owner}): {tid}";
                }
                finally { K32.CloseHandle(dup); }
            }

            private string ResolveFile(IntPtr source, HandleInfo info)
            {
                if (info.ProcessId != _abandonedPid) { _abandonedPid = info.ProcessId; _abandoned = 0; }
                // Each stuck query leaves a blocked thread behind, so give up early on a bad process
                // and stop resolving file names altogether after too many.
                if (_abandoned >= 2 || _abandonedTotal >= 24) return null;
                if (!Duplicate(source, info.Handle, 0, out var dup)) return null;
                bool closeDup = true;
                try
                {
                    string name = null;
                    bool done = _worker.TryRun(() =>
                    {
                        if (K32.GetFileType(dup) != FILE_TYPE_DISK) return null;
                        return QueryName(dup);
                    }, 250, out name);
                    if (!done)
                    {
                        // The worker is stuck inside the kernel on this handle; leave both behind.
                        _abandoned++;
                        _abandonedTotal++;
                        _worker.Abandon();
                        _worker = new TimedWorker();
                        closeDup = false;
                        return null;
                    }
                    return name == null ? null : DevicePath.ToDosPath(name);
                }
                finally
                {
                    if (closeDup) K32.CloseHandle(dup);
                }
            }

            public void Dispose() => _worker.Dispose();
        }

        private static string QueryName(IntPtr handle)
        {
            int size = 2048;
            for (int attempt = 0; attempt < 3; attempt++)
            {
                var managed = new byte[size];
                fixed (byte* p = managed)
                {
                    int st = Nt.NtQueryObject(handle, Nt.ObjectNameInformation, p, size, out int ret);
                    if (st == Nt.STATUS_INFO_LENGTH_MISMATCH || st == Nt.STATUS_BUFFER_OVERFLOW || st == Nt.STATUS_BUFFER_TOO_SMALL)
                    {
                        size = Math.Max(ret, size * 2);
                        continue;
                    }
                    if (st != 0) return null;
                    string s = Nt.ReadUnicodeString(p);
                    return string.IsNullOrEmpty(s) ? null : s;
                }
            }
            return null;
        }
    }

    /// <summary>Runs one function at a time on a dedicated thread, giving up after a timeout.</summary>
    internal sealed class TimedWorker : IDisposable
    {
        private readonly Thread _thread;
        private readonly AutoResetEvent _go = new AutoResetEvent(false);
        private readonly AutoResetEvent _done = new AutoResetEvent(false);
        private Func<string> _work;
        private string _result;
        private volatile bool _stop;

        public TimedWorker()
        {
            _thread = new Thread(Loop) { IsBackground = true, Name = "PowerProc name query" };
            _thread.Start();
        }

        private void Loop()
        {
            while (true)
            {
                _go.WaitOne();
                if (_stop) return;
                try { _result = _work(); } catch { _result = null; }
                if (_stop) return;
                _done.Set();
            }
        }

        public bool TryRun(Func<string> work, int timeoutMs, out string result)
        {
            _work = work;
            _go.Set();
            if (_done.WaitOne(timeoutMs))
            {
                result = _result;
                return true;
            }
            result = null;
            return false;
        }

        public void Abandon() => _stop = true;

        public void Dispose()
        {
            _stop = true;
            _go.Set();
        }
    }
}
