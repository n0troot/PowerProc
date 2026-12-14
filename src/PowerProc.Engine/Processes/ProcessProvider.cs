using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;

namespace PowerProc
{
    /// <summary>
    /// Takes process snapshots and computes rates (CPU %, I/O/s) against the previous snapshot.
    /// Keep one instance alive to get meaningful rates; static details are cached per process.
    /// </summary>
    public sealed class ProcessProvider
    {
        private sealed class Sample
        {
            public long Cpu;
            public long Io;
            public long Read;
            public long Write;
            public long Private;
            public uint Faults;
            public ProcessInfo Details;
            public Dictionary<int, (long cpu, uint switches)> Threads;
        }

        private Dictionary<string, Sample> _samples = new Dictionary<string, Sample>();
        private long _lastTimestamp;
        private Dictionary<int, string[]> _serviceMap = new Dictionary<int, string[]>();
        private int _refreshCount;
        private readonly int _cpuCount = Environment.ProcessorCount;

        public IReadOnlyList<ProcessInfo> Processes { get; private set; } = Array.Empty<ProcessInfo>();
        public IReadOnlyDictionary<int, ProcessInfo> ById { get; private set; } = new Dictionary<int, ProcessInfo>();
        public IReadOnlyList<ProcessInfo> Added { get; private set; } = Array.Empty<ProcessInfo>();
        public IReadOnlyList<ProcessInfo> Removed { get; private set; } = Array.Empty<ProcessInfo>();
        public DateTime LastRefresh { get; private set; }
        public TimeSpan LastRefreshDuration { get; private set; }
        /// <summary>Seconds between the last two snapshots (0 on the first one).</summary>
        public double IntervalSeconds { get; private set; }

        /// <summary>How often (in refreshes) the PID→service map is rebuilt.</summary>
        public int ServiceRefreshEvery { get; set; } = 3;

        public IReadOnlyList<ProcessInfo> Refresh(bool includeDetails = true)
        {
            var sw = Stopwatch.StartNew();
            var list = SystemProcessQuery.Query();
            long now = Stopwatch.GetTimestamp();
            double elapsed = _lastTimestamp == 0 ? 0 : (now - _lastTimestamp) / (double)Stopwatch.Frequency;

            if (includeDetails && (_refreshCount % Math.Max(1, ServiceRefreshEvery) == 0))
            {
                try { _serviceMap = ServiceQuery.GetProcessServiceMap(); } catch { /* SCM unavailable */ }
            }
            _refreshCount++;

            var newSamples = new Dictionary<string, Sample>(list.Count);
            var added = new List<ProcessInfo>();
            var byId = new Dictionary<int, ProcessInfo>(list.Count);
            foreach (var p in list) byId[p.Id] = p;

            // Static details need a handle per process plus account and version lookups:
            // fetch them in parallel for processes we haven't seen before.
            Dictionary<string, ProcessInfo> fresh = null;
            if (includeDetails)
            {
                var missing = list.Where(p => !_samples.TryGetValue(p.Key, out var s) || s.Details == null).ToList();
                fresh = new Dictionary<string, ProcessInfo>(missing.Count);
                var results = new ProcessInfo[missing.Count];
                System.Threading.Tasks.Parallel.For(0, missing.Count, new System.Threading.Tasks.ParallelOptions { MaxDegreeOfParallelism = 8 }, i =>
                {
                    var d = new ProcessInfo { Id = missing[i].Id };
                    try { ProcessInspector.FillStaticDetails(d); } catch { }
                    results[i] = d;
                });
                for (int i = 0; i < missing.Count; i++) fresh[missing[i].Key] = results[i];
            }

            foreach (var p in list)
            {
                long cpu = p.UserTime.Ticks + p.KernelTime.Ticks;
                long io = p.ReadBytes + p.WriteBytes + p.OtherBytes;
                string key = p.Key;
                _samples.TryGetValue(key, out var prev);
                if (prev == null && _lastTimestamp != 0) added.Add(p);

                var sample = new Sample
                {
                    Cpu = cpu, Io = io, Read = p.ReadBytes, Write = p.WriteBytes,
                    Private = p.PrivateBytes, Faults = p.PageFaults,
                    Threads = new Dictionary<int, (long, uint)>(p.Threads.Length),
                };

                if (prev != null && elapsed > 0)
                {
                    p.CpuPercent = Math.Max(0, (cpu - prev.Cpu) / (elapsed * TimeSpan.TicksPerSecond * _cpuCount) * 100.0);
                    p.IoBytesPerSec = Math.Max(0, (io - prev.Io) / elapsed);
                    p.ReadBytesPerSec = Math.Max(0, (p.ReadBytes - prev.Read) / elapsed);
                    p.WriteBytesPerSec = Math.Max(0, (p.WriteBytes - prev.Write) / elapsed);
                    p.PrivateBytesDelta = p.PrivateBytes - prev.Private;
                    p.PageFaultsDelta = (long)p.PageFaults - prev.Faults;
                }

                foreach (var t in p.Threads)
                {
                    long tcpu = t.KernelTime.Ticks + t.UserTime.Ticks;
                    sample.Threads[t.Id] = (tcpu, t.ContextSwitches);
                    if (prev?.Threads != null && elapsed > 0 && prev.Threads.TryGetValue(t.Id, out var pt))
                    {
                        t.CpuPercent = Math.Max(0, (tcpu - pt.cpu) / (elapsed * TimeSpan.TicksPerSecond * _cpuCount) * 100.0);
                        t.ContextSwitchesPerSec = (uint)Math.Max(0, (t.ContextSwitches - pt.switches) / elapsed);
                    }
                }

                if (includeDetails)
                {
                    var details = prev?.Details;
                    if (details == null && !fresh.TryGetValue(key, out details)) details = new ProcessInfo { Id = p.Id };
                    sample.Details = details;
                    CopyDetails(details, p);
                    p.Services = _serviceMap.TryGetValue(p.Id, out var svcs) ? svcs : Array.Empty<string>();
                }

                if (byId.TryGetValue(p.ParentId, out var parent) && parent.CreateTimeRaw <= p.CreateTimeRaw && p.Id != p.ParentId)
                    p.ParentName = parent.Name;

                newSamples[key] = sample;
            }

            var removed = new List<ProcessInfo>();
            if (_lastTimestamp != 0)
            {
                var prevById = ById;
                foreach (var old in Processes)
                {
                    if (!newSamples.ContainsKey(old.Key)) removed.Add(old);
                }
            }

            _samples = newSamples;
            _lastTimestamp = now;
            IntervalSeconds = elapsed;
            Processes = list;
            ById = byId;
            Added = added;
            Removed = removed;
            LastRefresh = DateTime.Now;
            LastRefreshDuration = sw.Elapsed;
            return list;
        }

        private static void CopyDetails(ProcessInfo from, ProcessInfo to)
        {
            to.Path = from.Path;
            to.CommandLine = from.CommandLine;
            to.UserName = from.UserName;
            to.UserSid = from.UserSid;
            to.IntegrityLevel = from.IntegrityLevel;
            to.IsElevated = from.IsElevated;
            to.ElevationType = from.ElevationType;
            to.Architecture = from.Architecture;
            to.Protection = from.Protection;
            to.Description = from.Description;
            to.Company = from.Company;
            to.FileVersion = from.FileVersion;
        }

        public ProcessInfo Get(int pid) => ById.TryGetValue(pid, out var p) ? p : null;

        /// <summary>All live descendants of <paramref name="pid"/>, using creation times to ignore PID reuse.</summary>
        public List<ProcessInfo> GetDescendants(int pid)
        {
            var result = new List<ProcessInfo>();
            var root = Get(pid);
            if (root == null) return result;
            var children = Processes.Where(p => p.Id != p.ParentId).ToLookup(p => p.ParentId);
            var stack = new Stack<ProcessInfo>();
            stack.Push(root);
            var seen = new HashSet<int> { root.Id };
            while (stack.Count > 0)
            {
                var cur = stack.Pop();
                foreach (var c in children[cur.Id])
                {
                    if (c.CreateTimeRaw < cur.CreateTimeRaw || !seen.Add(c.Id)) continue;
                    result.Add(c);
                    stack.Push(c);
                }
            }
            return result;
        }
    }

    public sealed class ProcessTreeNode
    {
        public ProcessInfo Process { get; internal set; }
        public int Depth { get; internal set; }
        public string Prefix { get; internal set; }
        public bool HasChildren { get; internal set; }
        public string TreeName => Prefix + Process.Name;
    }

    public static class ProcessTree
    {
        /// <summary>
        /// Flattens processes into tree order. Siblings are ordered by <paramref name="siblingOrder"/>
        /// (default: start time). Processes in <paramref name="collapsed"/> hide their children.
        /// </summary>
        public static List<ProcessTreeNode> Build(IEnumerable<ProcessInfo> processes,
            Comparison<ProcessInfo> siblingOrder = null, ISet<int> collapsed = null)
        {
            var all = processes.ToList();
            var byId = new Dictionary<int, ProcessInfo>();
            foreach (var p in all) byId[p.Id] = p;
            siblingOrder ??= (a, b) => a.CreateTimeRaw.CompareTo(b.CreateTimeRaw);

            bool IsChildOf(ProcessInfo p, out ProcessInfo parent)
            {
                parent = null;
                if (p.Id == p.ParentId || p.Id == 0) return false;
                if (!byId.TryGetValue(p.ParentId, out parent)) return false;
                // A parent created after the child is a reused PID, not the real parent.
                // System (4) and Idle (0) have creation times that don't follow that rule.
                return parent.CreateTimeRaw <= p.CreateTimeRaw || parent.Id == 0 || parent.Id == 4;
            }

            var children = new Dictionary<int, List<ProcessInfo>>();
            var roots = new List<ProcessInfo>();
            foreach (var p in all)
            {
                if (IsChildOf(p, out var parent))
                {
                    if (!children.TryGetValue(parent.Id, out var l)) children[parent.Id] = l = new List<ProcessInfo>();
                    l.Add(p);
                }
                else roots.Add(p);
            }
            roots.Sort(siblingOrder);
            foreach (var l in children.Values) l.Sort(siblingOrder);

            var result = new List<ProcessTreeNode>(all.Count);
            var visited = new HashSet<int>();
            void Walk(ProcessInfo p, int depth, string indent, bool last, bool isRoot)
            {
                if (!visited.Add(p.Id)) return;
                bool has = children.TryGetValue(p.Id, out var kids) && kids.Count > 0;
                string prefix = isRoot ? string.Empty : indent + (last ? "└─ " : "├─ ");
                result.Add(new ProcessTreeNode { Process = p, Depth = depth, Prefix = prefix, HasChildren = has });
                if (!has || (collapsed != null && collapsed.Contains(p.Id))) return;
                string childIndent = isRoot ? string.Empty : indent + (last ? "   " : "│  ");
                for (int i = 0; i < kids.Count; i++) Walk(kids[i], depth + 1, childIndent, i == kids.Count - 1, false);
            }
            foreach (var r in roots) Walk(r, 0, string.Empty, true, true);
            return result;
        }
    }
}
