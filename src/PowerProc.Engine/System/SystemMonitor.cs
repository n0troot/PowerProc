using System;
using System.Diagnostics;
using System.Linq;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using PowerProc.Native;

namespace PowerProc
{
    public sealed class SystemStats
    {
        public DateTime Timestamp { get; internal set; }
        public string ComputerName { get; internal set; }
        public string OSVersion { get; internal set; }
        public string CpuName { get; internal set; }
        public int LogicalProcessors { get; internal set; }
        public double CpuPercent { get; internal set; }
        public double KernelCpuPercent { get; internal set; }
        public double[] CoreCpuPercent { get; internal set; } = Array.Empty<double>();
        public ulong TotalMemory { get; internal set; }
        public ulong AvailableMemory { get; internal set; }
        public ulong UsedMemory => TotalMemory - AvailableMemory;
        public double MemoryPercent => TotalMemory == 0 ? 0 : UsedMemory * 100.0 / TotalMemory;
        public ulong CommitTotal { get; internal set; }
        public ulong CommitLimit { get; internal set; }
        public ulong CommitPeak { get; internal set; }
        public ulong SystemCache { get; internal set; }
        public ulong KernelPaged { get; internal set; }
        public ulong KernelNonPaged { get; internal set; }
        public uint HandleCount { get; internal set; }
        public uint ProcessCount { get; internal set; }
        public uint ThreadCount { get; internal set; }
        public TimeSpan Uptime { get; internal set; }
        public DateTime BootTime => Timestamp - Uptime;
        public double IoReadBytesPerSec { get; internal set; }
        public double IoWriteBytesPerSec { get; internal set; }
        public double IoOtherBytesPerSec { get; internal set; }
        public double IoTotalBytesPerSec => IoReadBytesPerSec + IoWriteBytesPerSec + IoOtherBytesPerSec;
        public double NetReceiveBytesPerSec { get; internal set; }
        public double NetSendBytesPerSec { get; internal set; }
    }

    /// <summary>Samples system-wide counters and keeps a short history for graphs.</summary>
    public sealed unsafe class SystemMonitor
    {
        public const int HistoryLength = 300;

        private long _idle, _kernel, _user;
        private long[] _coreIdle, _coreTotal;
        private long _ioRead, _ioWrite, _ioOther;
        private long _netRx, _netTx;
        private long _lastTs;
        private string _cpuName;

        public RingBuffer CpuHistory { get; } = new RingBuffer(HistoryLength);
        public RingBuffer KernelHistory { get; } = new RingBuffer(HistoryLength);
        public RingBuffer MemoryHistory { get; } = new RingBuffer(HistoryLength);
        public RingBuffer CommitHistory { get; } = new RingBuffer(HistoryLength);
        public RingBuffer IoHistory { get; } = new RingBuffer(HistoryLength);
        public RingBuffer NetRxHistory { get; } = new RingBuffer(HistoryLength);
        public RingBuffer NetTxHistory { get; } = new RingBuffer(HistoryLength);
        public RingBuffer[] CoreHistory { get; private set; } = Array.Empty<RingBuffer>();
        public SystemStats Last { get; private set; }

        public SystemStats Sample()
        {
            var s = new SystemStats
            {
                Timestamp = DateTime.Now,
                ComputerName = Environment.MachineName,
                OSVersion = RuntimeInformation.OSDescription,
                LogicalProcessors = Environment.ProcessorCount,
                CpuName = _cpuName ??= ReadCpuName(),
                Uptime = TimeSpan.FromMilliseconds(Environment.TickCount64),
            };
            long ts = Stopwatch.GetTimestamp();
            double elapsed = _lastTs == 0 ? 0 : (ts - _lastTs) / (double)Stopwatch.Frequency;

            if (K32.GetSystemTimes(out long idle, out long kernel, out long user))
            {
                long dIdle = idle - _idle, dKernel = kernel - _kernel, dUser = user - _user;
                long total = dKernel + dUser;
                if (_lastTs != 0 && total > 0)
                {
                    s.CpuPercent = Clamp((total - dIdle) * 100.0 / total);
                    s.KernelCpuPercent = Clamp((dKernel - dIdle) * 100.0 / total);
                }
                _idle = idle; _kernel = kernel; _user = user;
            }

            s.CoreCpuPercent = SampleCores();

            var mem = new MEMORYSTATUSEX { dwLength = (uint)sizeof(MEMORYSTATUSEX) };
            if (K32.GlobalMemoryStatusEx(ref mem))
            {
                s.TotalMemory = mem.ullTotalPhys;
                s.AvailableMemory = mem.ullAvailPhys;
            }
            if (K32.K32GetPerformanceInfo(out var pi, sizeof(PERFORMANCE_INFORMATION)))
            {
                ulong page = (ulong)pi.PageSize;
                s.CommitTotal = (ulong)pi.CommitTotal * page;
                s.CommitLimit = (ulong)pi.CommitLimit * page;
                s.CommitPeak = (ulong)pi.CommitPeak * page;
                s.SystemCache = (ulong)pi.SystemCache * page;
                s.KernelPaged = (ulong)pi.KernelPaged * page;
                s.KernelNonPaged = (ulong)pi.KernelNonpaged * page;
                s.HandleCount = pi.HandleCount;
                s.ProcessCount = pi.ProcessCount;
                s.ThreadCount = pi.ThreadCount;
            }

            SampleIo(s, elapsed);
            SampleNet(s, elapsed);

            _lastTs = ts;
            Last = s;
            CpuHistory.Add(s.CpuPercent);
            KernelHistory.Add(s.KernelCpuPercent);
            MemoryHistory.Add(s.MemoryPercent);
            CommitHistory.Add(s.CommitLimit == 0 ? 0 : s.CommitTotal * 100.0 / s.CommitLimit);
            IoHistory.Add(s.IoTotalBytesPerSec);
            NetRxHistory.Add(s.NetReceiveBytesPerSec);
            NetTxHistory.Add(s.NetSendBytesPerSec);
            if (CoreHistory.Length != s.CoreCpuPercent.Length)
                CoreHistory = s.CoreCpuPercent.Select(_ => new RingBuffer(HistoryLength)).ToArray();
            for (int i = 0; i < CoreHistory.Length; i++) CoreHistory[i].Add(s.CoreCpuPercent[i]);
            return s;
        }

        private static double Clamp(double v) => v < 0 ? 0 : v > 100 ? 100 : v;

        private double[] SampleCores()
        {
            int n = Environment.ProcessorCount;
            int size = n * 48;
            var buf = new byte[size];
            fixed (byte* p = buf)
            {
                if (Nt.NtQuerySystemInformation(Nt.SystemProcessorPerformanceInformation, p, size, out int ret) != 0) return Array.Empty<double>();
                int count = ret / 48;
                var result = new double[count];
                bool first = _coreIdle == null || _coreIdle.Length != count;
                if (first) { _coreIdle = new long[count]; _coreTotal = new long[count]; }
                for (int i = 0; i < count; i++)
                {
                    long idle = *(long*)(p + i * 48);
                    long kernel = *(long*)(p + i * 48 + 8);
                    long user = *(long*)(p + i * 48 + 16);
                    long total = kernel + user;
                    long dTotal = total - _coreTotal[i], dIdle = idle - _coreIdle[i];
                    result[i] = first || dTotal <= 0 ? 0 : Clamp((dTotal - dIdle) * 100.0 / dTotal);
                    _coreIdle[i] = idle; _coreTotal[i] = total;
                }
                return result;
            }
        }

        private void SampleIo(SystemStats s, double elapsed)
        {
            var buf = new byte[4096];
            fixed (byte* p = buf)
            {
                if (Nt.NtQuerySystemInformation(Nt.SystemPerformanceInformation, p, buf.Length, out _) != 0) return;
                long r = *(long*)(p + 8), w = *(long*)(p + 16), o = *(long*)(p + 24);
                if (elapsed > 0)
                {
                    s.IoReadBytesPerSec = Math.Max(0, (r - _ioRead) / elapsed);
                    s.IoWriteBytesPerSec = Math.Max(0, (w - _ioWrite) / elapsed);
                    s.IoOtherBytesPerSec = Math.Max(0, (o - _ioOther) / elapsed);
                }
                _ioRead = r; _ioWrite = w; _ioOther = o;
            }
        }

        private void SampleNet(SystemStats s, double elapsed)
        {
            long rx = 0, tx = 0;
            try
            {
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up || ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    var st = ni.GetIPStatistics();
                    rx += st.BytesReceived;
                    tx += st.BytesSent;
                }
            }
            catch { return; }
            if (elapsed > 0 && _netRx > 0)
            {
                s.NetReceiveBytesPerSec = Math.Max(0, (rx - _netRx) / elapsed);
                s.NetSendBytesPerSec = Math.Max(0, (tx - _netTx) / elapsed);
            }
            _netRx = rx; _netTx = tx;
        }

        private static string ReadCpuName()
        {
            try
            {
                using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\CentralProcessor\0");
                return (key?.GetValue("ProcessorNameString") as string)?.Trim();
            }
            catch { return null; }
        }
    }

    /// <summary>Fixed-size history of samples, oldest first.</summary>
    public sealed class RingBuffer
    {
        private readonly double[] _data;
        private int _start, _count;
        public RingBuffer(int capacity) { _data = new double[capacity]; }
        public int Count => _count;
        public int Capacity => _data.Length;
        public void Add(double v)
        {
            if (_count < _data.Length) _data[(_start + _count++) % _data.Length] = v;
            else { _data[_start] = v; _start = (_start + 1) % _data.Length; }
        }
        public double this[int i] => _data[(_start + i) % _data.Length];
        public double Last => _count == 0 ? 0 : this[_count - 1];
        public double Max(int lastN)
        {
            double m = 0;
            for (int i = Math.Max(0, _count - lastN); i < _count; i++) m = Math.Max(m, this[i]);
            return m;
        }
        public double[] ToArray()
        {
            var a = new double[_count];
            for (int i = 0; i < _count; i++) a[i] = this[i];
            return a;
        }
    }
}
