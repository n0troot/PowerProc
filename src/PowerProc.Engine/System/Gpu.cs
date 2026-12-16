using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Threading;

namespace PowerProc
{
    public sealed class GpuUsage
    {
        public int ProcessId { get; internal set; }
        /// <summary>Busiest engine type's utilization (the number Task Manager shows), 0-100.</summary>
        public double Percent { get; internal set; }
        /// <summary>The engine type behind <see cref="Percent"/>: 3D, Copy, VideoDecode, Compute_0…</summary>
        public string Engine { get; internal set; }
        public ulong DedicatedBytes { get; internal set; }
        public ulong SharedBytes { get; internal set; }
        public Dictionary<string, double> Engines { get; } = new Dictionary<string, double>(StringComparer.OrdinalIgnoreCase);
        public override string ToString() => $"{Percent:0.0}% {Engine}";
    }

    /// <summary>
    /// Per-process GPU use from the "GPU Engine" and "GPU Process Memory" performance counters (the same
    /// source Task Manager uses). Utilization is a rate, so the first <see cref="Sample"/> only primes it.
    /// </summary>
    public sealed unsafe class GpuMonitor : IDisposable
    {
        private IntPtr _query, _engine, _dedicated, _shared;
        private bool _primed;
        private readonly object _lock = new object();
        public string Error { get; private set; }
        public bool Available => _query != IntPtr.Zero && Error == null;

        public GpuMonitor()
        {
            int st = PdhOpenQueryW(null, IntPtr.Zero, out _query);
            if (st != 0) { Error = $"PdhOpenQuery failed (0x{st:x})"; _query = IntPtr.Zero; return; }
            st = PdhAddEnglishCounterW(_query, @"\GPU Engine(*)\Utilization Percentage", IntPtr.Zero, out _engine);
            if (st != 0) { Error = "this machine has no GPU Engine performance counters"; return; }
            PdhAddEnglishCounterW(_query, @"\GPU Process Memory(*)\Dedicated Usage", IntPtr.Zero, out _dedicated);
            PdhAddEnglishCounterW(_query, @"\GPU Process Memory(*)\Shared Usage", IntPtr.Zero, out _shared);
        }

        /// <summary>One-shot: samples twice, <paramref name="intervalMs"/> apart.</summary>
        public static Dictionary<int, GpuUsage> Measure(int intervalMs = 500)
        {
            using var g = new GpuMonitor();
            if (!g.Available) throw new InvalidOperationException(g.Error);
            g.Sample();
            Thread.Sleep(intervalMs);
            return g.Sample();
        }

        /// <summary>Usage per process since the previous call. Processes with no GPU activity or memory are left out.</summary>
        public Dictionary<int, GpuUsage> Sample()
        {
            var result = new Dictionary<int, GpuUsage>();
            if (!Available) return result;
            lock (_lock)
            {
                if (PdhCollectQueryData(_query) != 0) return result;
                bool primed = _primed;
                _primed = true;
                GpuUsage Get(int pid)
                {
                    if (!result.TryGetValue(pid, out var u)) result[pid] = u = new GpuUsage { ProcessId = pid };
                    return u;
                }
                if (primed)
                {
                    foreach (var (name, value) in Read(_engine, PDH_FMT_DOUBLE))
                    {
                        // pid_1234_luid_0x00000000_0x0000D1A5_phys_0_eng_3_engtype_3D
                        int pid = ParsePid(name);
                        if (pid <= 0) continue;
                        int t = name.IndexOf("engtype_", StringComparison.Ordinal);
                        string type = t >= 0 ? name.Substring(t + 8) : "?";
                        var u = Get(pid);
                        u.Engines[type] = (u.Engines.TryGetValue(type, out var v) ? v : 0) + value;
                    }
                    foreach (var u in result.Values)
                    {
                        foreach (var kv in u.Engines)
                            if (kv.Value > u.Percent) { u.Percent = Math.Min(100, kv.Value); u.Engine = kv.Key; }
                    }
                }
                foreach (var (name, value) in Read(_dedicated, PDH_FMT_LARGE)) { int pid = ParsePid(name); if (pid > 0 && value > 0) Get(pid).DedicatedBytes += (ulong)value; }
                foreach (var (name, value) in Read(_shared, PDH_FMT_LARGE)) { int pid = ParsePid(name); if (pid > 0 && value > 0) Get(pid).SharedBytes += (ulong)value; }
                var empty = new List<int>();
                foreach (var kv in result) if (kv.Value.Percent < 0.05 && kv.Value.DedicatedBytes == 0 && kv.Value.SharedBytes == 0) empty.Add(kv.Key);
                foreach (var pid in empty) result.Remove(pid);
            }
            return result;
        }

        private static int ParsePid(string instance)
        {
            if (instance == null || !instance.StartsWith("pid_", StringComparison.Ordinal)) return -1;
            int end = instance.IndexOf('_', 4);
            return end > 4 && int.TryParse(instance.AsSpan(4, end - 4), out int pid) ? pid : -1;
        }

        private List<(string, double)> Read(IntPtr counter, uint format)
        {
            var list = new List<(string, double)>();
            if (counter == IntPtr.Zero) return list;
            uint size = 0, count = 0;
            int st = PdhGetFormattedCounterArrayW(counter, format | PDH_FMT_NOCAP100, ref size, out count, IntPtr.Zero);
            if (st != PDH_MORE_DATA || size == 0) return list;
            IntPtr buf = Marshal.AllocHGlobal((int)size);
            try
            {
                st = PdhGetFormattedCounterArrayW(counter, format | PDH_FMT_NOCAP100, ref size, out count, buf);
                if (st != 0) return list;
                // PDH_FMT_COUNTERVALUE_ITEM_W: LPWSTR szName; PDH_FMT_COUNTERVALUE { DWORD CStatus; union { double; LONGLONG } }
                for (int i = 0; i < count; i++)
                {
                    byte* item = (byte*)buf + i * 24;
                    string name = Marshal.PtrToStringUni(*(IntPtr*)item);
                    uint cstatus = *(uint*)(item + 8);
                    if (cstatus != 0 && cstatus != 1) continue; // PDH_CSTATUS_VALID_DATA / NEW_DATA
                    double v = format == PDH_FMT_LARGE ? *(long*)(item + 16) : *(double*)(item + 16);
                    list.Add((name, v));
                }
            }
            finally { Marshal.FreeHGlobal(buf); }
            return list;
        }

        public void Dispose()
        {
            if (_query != IntPtr.Zero) PdhCloseQuery(_query);
            _query = IntPtr.Zero;
        }

        private const uint PDH_FMT_DOUBLE = 0x200, PDH_FMT_LARGE = 0x400, PDH_FMT_NOCAP100 = 0x8000;
        private const int PDH_MORE_DATA = unchecked((int)0x800007D2);

        [DllImport("pdh.dll", CharSet = CharSet.Unicode)]
        private static extern int PdhOpenQueryW(string dataSource, IntPtr userData, out IntPtr query);

        [DllImport("pdh.dll", CharSet = CharSet.Unicode)]
        private static extern int PdhAddEnglishCounterW(IntPtr query, string path, IntPtr userData, out IntPtr counter);

        [DllImport("pdh.dll")]
        private static extern int PdhCollectQueryData(IntPtr query);

        [DllImport("pdh.dll", CharSet = CharSet.Unicode)]
        private static extern int PdhGetFormattedCounterArrayW(IntPtr counter, uint format, ref uint bufferSize, out uint itemCount, IntPtr items);

        [DllImport("pdh.dll")]
        private static extern int PdhCloseQuery(IntPtr query);
    }
}
