using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
using PowerProc.Native;

namespace PowerProc
{
    public enum DumpKind
    {
        /// <summary>Threads, stacks, modules, handles: a few MB, enough for "where is it stuck".</summary>
        Mini,
        /// <summary>Plus every private, heap and stack page the process has: everything a debugger needs.</summary>
        Full,
    }

    /// <summary>Memory dumps with MiniDumpWriteDump. Guarded: never security products, credential stores,
    /// critical system processes, this PowerShell process, or a process that hosts it.</summary>
    public static unsafe class ProcessDump
    {
        public static FileInfo Write(int pid, string path, DumpKind kind = DumpKind.Mini, DateTime? expectedStart = null)
        {
            string reason = ProcessGuard.GetBlockReason(pid, GuardAction.Dump);
            if (reason != null) throw new InvalidOperationException("Blocked: " + reason);
            if (expectedStart.HasValue)
            {
                var p = SystemProcessQuery.Query().Find(x => x.Id == pid);
                if (p == null) throw new InvalidOperationException($"Process {pid} has exited.");
                if (Math.Abs((p.StartTime - expectedStart.Value).TotalMilliseconds) > 1) throw new InvalidOperationException("Process ID was reused by a different process.");
            }
            path = Path.GetFullPath(path);
            if (File.Exists(path)) throw new IOException($"{path} already exists.");
            Directory.CreateDirectory(Path.GetDirectoryName(path));

            using var h = ScopedHandle.OpenProcess(pid, K32.PROCESS_QUERY_INFORMATION | K32.PROCESS_VM_READ | K32.PROCESS_DUP_HANDLE);
            if (!h.IsValid) throw new Win32Exception(Marshal.GetLastWin32Error(), $"Cannot open process {pid}");
            // MiniDumpWithThreadInfo | WithUnloadedModules | WithHandleData | WithFullMemoryInfo, plus full memory.
            uint type = 0x1000 | 0x20 | 0x4 | 0x800;
            if (kind == DumpKind.Full) type |= 0x2 | 0x40000 /* IgnoreInaccessibleMemory */;
            bool ok;
            using (var fs = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None))
            {
                ok = MiniDumpWriteDump(h.Value, pid, fs.SafeFileHandle, type, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
                if (!ok)
                {
                    int err = Marshal.GetLastWin32Error();
                    fs.Close();
                    try { File.Delete(path); } catch { }
                    throw new Win32Exception(err == 0 ? 5 : err & 0xFFFF, $"MiniDumpWriteDump failed for process {pid}");
                }
            }
            return new FileInfo(path);
        }

        [DllImport("dbghelp.dll", SetLastError = true)]
        private static extern bool MiniDumpWriteDump(IntPtr process, int pid, SafeFileHandle file, uint type, IntPtr exception, IntPtr userStream, IntPtr callback);
    }

    /// <summary>Closes a handle inside another process (DUPLICATE_CLOSE_SOURCE). The handle is re-identified
    /// first (same object, same type), so a handle value reused since it was listed is never closed.</summary>
    public static class HandleCloser
    {
        public static ActionResult Close(int pid, ulong handle, ulong expectedObject = 0, string expectedType = null)
        {
            string name = System.IO.Path.GetFileName(ProcessInspector.GetImagePath(pid) ?? "");
            var fail = new Func<string, ActionResult>(msg => new ActionResult { ProcessId = pid, Name = name, Action = "CloseHandle", Success = false, Message = msg });
            string reason = ProcessGuard.GetBlockReason(pid, GuardAction.CloseHandle);
            if (reason != null) return fail("Blocked: " + reason);
            var current = HandleQuery.GetHandles(pid, false).Find(x => x.Handle == handle);
            if (current == null) return fail($"handle 0x{handle:x} is not open in process {pid}");
            if (expectedObject != 0 && current.Object != expectedObject) return fail($"handle 0x{handle:x} now refers to a different object; not closed");
            if (expectedType != null && !current.Type.Equals(expectedType, StringComparison.OrdinalIgnoreCase)) return fail($"handle 0x{handle:x} is now a {current.Type} handle; not closed");
            if ((current.Attributes & 0x1) != 0) return fail("the handle is protected from closing (HANDLE_FLAG_PROTECT_FROM_CLOSE)");
            using var h = ScopedHandle.OpenProcess(pid, K32.PROCESS_DUP_HANDLE);
            if (!h.IsValid) return fail(new Win32Exception(Marshal.GetLastWin32Error()).Message);
            if (!K32.DuplicateHandle(h.Value, (IntPtr)(long)handle, IntPtr.Zero, out _, 0, false, 0x1 /* DUPLICATE_CLOSE_SOURCE */))
                return fail(new Win32Exception(Marshal.GetLastWin32Error()).Message);
            return new ActionResult { ProcessId = pid, Name = name, Action = "CloseHandle", Success = true, Message = $"closed {current.Type} handle 0x{handle:x}" + (current.Name != null ? $" ({current.Name})" : "") };
        }
    }

    public sealed class EnvironmentVariable
    {
        public int ProcessId { get; internal set; }
        public string Name { get; internal set; }
        public string Value { get; internal set; }
        public override string ToString() => $"{Name}={Value}";
    }

    /// <summary>Reads another process's environment block from its PEB (ProcessParameters->Environment).</summary>
    public static unsafe class ProcessEnvironment
    {
        public static List<EnvironmentVariable> Get(int pid)
        {
            string reason = ProcessGuard.GetBlockReason(pid, GuardAction.Inspect);
            if (reason != null) throw new InvalidOperationException("Skipped: " + reason);
            using var h = ScopedHandle.OpenProcess(pid, K32.PROCESS_QUERY_LIMITED_INFORMATION | K32.PROCESS_VM_READ);
            if (!h.IsValid) throw new Win32Exception(Marshal.GetLastWin32Error(), $"Cannot open process {pid}");
            var pbi = stackalloc byte[48];
            int st = Nt.NtQueryInformationProcess(h.Value, 0 /* ProcessBasicInformation */, pbi, 48, out _);
            if (st != 0) throw new Win32Exception(Nt.RtlNtStatusToDosError(st));
            ulong peb = *(ulong*)(pbi + 8);
            ulong parameters = Read<ulong>(h.Value, peb + 0x20);
            ulong env = Read<ulong>(h.Value, parameters + 0x80);
            ulong size = Read<ulong>(h.Value, parameters + 0x3F0); // EnvironmentSize (Windows 8+)
            if (env == 0) return new List<EnvironmentVariable>();
            if (size == 0 || size > 4 << 20) size = 64 * 1024;
            var buf = new byte[size];
            fixed (byte* b = buf)
            {
                if (!ReadProcessMemory(h.Value, env, b, (UIntPtr)size, out var got) || got == UIntPtr.Zero)
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Reading the environment block failed");
                size = (ulong)got;
            }
            var list = new List<EnvironmentVariable>();
            string block = Encoding.Unicode.GetString(buf, 0, (int)size & ~1);
            foreach (var entry in block.Split('\0'))
            {
                if (entry.Length == 0) { if (list.Count > 0) break; continue; }
                int eq = entry.IndexOf('=', 1); // "=C:=C:\dir" entries start with '='
                if (eq < 0) continue;
                list.Add(new EnvironmentVariable { ProcessId = pid, Name = entry.Substring(0, eq), Value = entry.Substring(eq + 1) });
            }
            return list;
        }

        internal static T Read<T>(IntPtr h, ulong address) where T : unmanaged
        {
            T value;
            if (!ReadProcessMemory(h, address, &value, (UIntPtr)sizeof(T), out _))
                throw new Win32Exception(Marshal.GetLastWin32Error(), $"ReadProcessMemory at 0x{address:x} failed");
            return value;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern bool ReadProcessMemory(IntPtr process, ulong address, void* buffer, UIntPtr size, out UIntPtr read);
    }

    public sealed class JobInfo
    {
        public int ProcessId { get; internal set; }
        public string Name { get; internal set; }
        public int[] ProcessIds { get; internal set; } = Array.Empty<int>();
        public int ActiveProcesses { get; internal set; }
        public int TotalProcesses { get; internal set; }
        public int TerminatedProcesses { get; internal set; }
        public TimeSpan UserTime { get; internal set; }
        public TimeSpan KernelTime { get; internal set; }
        public string Limits { get; internal set; }
        public ulong ProcessMemoryLimit { get; internal set; }
        public ulong JobMemoryLimit { get; internal set; }
        public ulong PeakProcessMemory { get; internal set; }
        public ulong PeakJobMemory { get; internal set; }
        public int ActiveProcessLimit { get; internal set; }
        /// <summary>Jobs nest; this is the innermost one (fewest processes) that contains the process.</summary>
        public int NestedJobCount { get; internal set; }
        public override string ToString() => Name ?? "(unnamed job)";
    }

    /// <summary>
    /// The job object a process belongs to. Windows has no "get the job of process X" call, so this finds
    /// job handles in the handle table, duplicates each with query-only access and asks IsProcessInJob.
    /// </summary>
    public static unsafe class JobQuery
    {
        public static bool? IsInJob(int pid)
        {
            using var h = ScopedHandle.OpenProcess(pid, K32.PROCESS_QUERY_LIMITED_INFORMATION);
            if (!h.IsValid) return null;
            return IsProcessInJob(h.Value, IntPtr.Zero, out bool r) ? r : null;
        }

        public static JobInfo Get(int pid)
        {
            using var target = ScopedHandle.OpenProcess(pid, K32.PROCESS_QUERY_LIMITED_INFORMATION);
            if (!target.IsValid) throw new Win32Exception(Marshal.GetLastWin32Error(), $"Cannot open process {pid}");
            if (!IsProcessInJob(target.Value, IntPtr.Zero, out bool inJob) || !inJob) return null;

            JobInfo best = null;
            int matches = 0;
            var seen = new HashSet<ulong>();
            var owners = new Dictionary<int, IntPtr>();
            try
            {
                foreach (var hi in HandleQuery.GetHandles(null, false, "Job"))
                {
                    if (!seen.Add(hi.Object) || hi.ProcessId == 4 || ProcessGuard.IsSensitive(hi.ProcessName)) continue;
                    if ((hi.GrantedAccess & 0x4) == 0) continue; // the owner's handle must allow JOB_OBJECT_QUERY
                    if (!owners.TryGetValue(hi.ProcessId, out var owner))
                    {
                        owner = hi.ProcessId == Environment.ProcessId ? K32.GetCurrentProcess() : K32.OpenProcess(K32.PROCESS_DUP_HANDLE, false, hi.ProcessId);
                        owners[hi.ProcessId] = owner;
                    }
                    if (owner == IntPtr.Zero) continue;
                    if (!K32.DuplicateHandle(owner, (IntPtr)(long)hi.Handle, K32.GetCurrentProcess(), out var job, 0x4 /* JOB_OBJECT_QUERY */, false, 0)) continue;
                    using var jh = new ScopedHandle(job);
                    if (!IsProcessInJob(target.Value, job, out bool contains) || !contains) continue;
                    matches++;
                    var info = Describe(job, pid);
                    if (best == null || info.ActiveProcesses < best.ActiveProcesses) best = info;
                }
            }
            finally
            {
                foreach (var kv in owners) if (kv.Value != IntPtr.Zero && kv.Key != Environment.ProcessId) K32.CloseHandle(kv.Value);
            }
            if (best == null) return new JobInfo { ProcessId = pid, Name = "(in a job; no readable handle to it)", ProcessIds = new[] { pid } };
            best.NestedJobCount = matches;
            return best;
        }

        private static JobInfo Describe(IntPtr job, int pid)
        {
            var info = new JobInfo { ProcessId = pid };
            var acct = stackalloc byte[48];
            if (QueryInformationJobObject(job, 1 /* BasicAccountingInformation */, acct, 48, out _))
            {
                info.UserTime = TimeSpan.FromTicks(*(long*)acct);
                info.KernelTime = TimeSpan.FromTicks(*(long*)(acct + 8));
                info.TotalProcesses = *(int*)(acct + 36);
                info.ActiveProcesses = *(int*)(acct + 40);
                info.TerminatedProcesses = *(int*)(acct + 44);
            }
            var ext = stackalloc byte[144];
            if (QueryInformationJobObject(job, 9 /* ExtendedLimitInformation */, ext, 144, out _))
            {
                uint flags = *(uint*)(ext + 16);
                info.ActiveProcessLimit = (flags & 0x8) != 0 ? *(int*)(ext + 40) : 0;
                info.ProcessMemoryLimit = (flags & 0x100) != 0 ? *(ulong*)(ext + 112) : 0;
                info.JobMemoryLimit = (flags & 0x200) != 0 ? *(ulong*)(ext + 120) : 0;
                info.PeakProcessMemory = *(ulong*)(ext + 128);
                info.PeakJobMemory = *(ulong*)(ext + 136);
                info.Limits = LimitText(flags);
            }
            int cap = 1024;
            var list = new byte[8 + 8 * cap];
            fixed (byte* l = list)
            {
                if (QueryInformationJobObject(job, 3 /* BasicProcessIdList */, l, list.Length, out _))
                {
                    int n = Math.Min(*(int*)(l + 4), cap);
                    info.ProcessIds = new int[n];
                    for (int i = 0; i < n; i++) info.ProcessIds[i] = (int)*(ulong*)(l + 8 + 8 * i);
                }
            }
            var name = stackalloc byte[2048];
            if (Nt.NtQueryObject(job, Nt.ObjectNameInformation, name, 2048, out _) == 0)
            {
                string n = Nt.ReadUnicodeString(name);
                info.Name = string.IsNullOrEmpty(n) ? null : n;
            }
            return info;
        }

        private static string LimitText(uint f)
        {
            var parts = new List<string>();
            if ((f & 0x1) != 0) parts.Add("working set");
            if ((f & 0x2) != 0) parts.Add("process time");
            if ((f & 0x4) != 0) parts.Add("job time");
            if ((f & 0x8) != 0) parts.Add("active processes");
            if ((f & 0x10) != 0) parts.Add("affinity");
            if ((f & 0x20) != 0) parts.Add("priority class");
            if ((f & 0x100) != 0) parts.Add("process memory");
            if ((f & 0x200) != 0) parts.Add("job memory");
            if ((f & 0x400) != 0) parts.Add("die on unhandled exception");
            if ((f & 0x800) != 0) parts.Add("breakaway OK");
            if ((f & 0x1000) != 0) parts.Add("silent breakaway OK");
            if ((f & 0x2000) != 0) parts.Add("kill on job close");
            return parts.Count == 0 ? "none" : string.Join(", ", parts);
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool IsProcessInJob(IntPtr process, IntPtr job, out bool result);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool QueryInformationJobObject(IntPtr job, int infoClass, void* info, int length, out int returned);
    }

    public sealed class FoundString
    {
        /// <summary>File offset, or the virtual address for memory strings.</summary>
        public ulong Offset { get; internal set; }
        public string OffsetHex => "0x" + Offset.ToString("x");
        public string Encoding { get; internal set; }
        public string Text { get; internal set; }
        /// <summary>Memory strings: Image, Mapped or Private.</summary>
        public string Region { get; internal set; }
        public override string ToString() => Text;
    }

    /// <summary>Printable ASCII and UTF-16LE strings in a file or in a process's memory.</summary>
    public static unsafe class StringExtractor
    {
        public static IEnumerable<FoundString> FromFile(string path, int minLength = 4, long maxBytes = 256L << 20)
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var buf = new byte[1 << 20];
            long offset = 0, limit = Math.Min(fs.Length, maxBytes);
            var results = new List<FoundString>();
            while (offset < limit)
            {
                int n = fs.Read(buf, 0, (int)Math.Min(buf.Length, limit - offset));
                if (n <= 0) break;
                results.Clear();
                Scan(buf, n, offset, minLength, null, results);
                foreach (var r in results) yield return r;
                // Overlap so a string crossing a chunk boundary isn't cut (at the cost of rare duplicates).
                long back = Math.Min(n, 1024);
                offset += n - (n == buf.Length ? back : 0);
                if (n == buf.Length) fs.Position = offset;
            }
        }

        public static IEnumerable<FoundString> FromProcess(int pid, int minLength = 6, bool includeImages = false, long maxBytes = 512L << 20)
        {
            var regions = ProcessMemory.GetMemoryRegions(pid);
            using var h = ScopedHandle.OpenProcess(pid, K32.PROCESS_QUERY_LIMITED_INFORMATION | K32.PROCESS_VM_READ);
            if (!h.IsValid) throw new Win32Exception(Marshal.GetLastWin32Error(), $"Cannot open process {pid}");
            long total = 0;
            var buf = new byte[1 << 20];
            var results = new List<FoundString>();
            foreach (var r in regions)
            {
                if (r.State != "Commit" || r.Protection == "" || r.Protection.StartsWith("NA") || r.Protection.Contains("+G")) continue;
                if (r.Type == "Image" && !includeImages) continue;
                for (ulong off = 0; off < r.Size && total < maxBytes; off += (ulong)buf.Length)
                {
                    int want = (int)Math.Min((ulong)buf.Length, r.Size - off);
                    int got = ReadChunk(h.Value, r.BaseAddress + off, buf, want);
                    if (got <= 0) break;
                    total += got;
                    results.Clear();
                    Scan(buf, got, (long)(r.BaseAddress + off), minLength, r.Type, results);
                    foreach (var s in results) yield return s;
                }
                if (total >= maxBytes) yield break;
            }
        }

        private static int ReadChunk(IntPtr h, ulong address, byte[] buf, int want)
        {
            fixed (byte* b = buf)
                return ProcessEnvironment.ReadProcessMemory(h, address, b, (UIntPtr)want, out var got) ? (int)got : 0;
        }

        private static bool Printable(byte c) => c >= 0x20 && c < 0x7F || c == '\t';

        private static void Scan(byte[] b, int n, long baseOffset, int min, string region, List<FoundString> output)
        {
            // ASCII
            int start = -1;
            for (int i = 0; i <= n; i++)
            {
                bool p = i < n && Printable(b[i]);
                if (p) { if (start < 0) start = i; continue; }
                if (start >= 0 && i - start >= min)
                    output.Add(new FoundString { Offset = (ulong)(baseOffset + start), Encoding = "ASCII", Text = System.Text.Encoding.ASCII.GetString(b, start, Math.Min(i - start, 4096)), Region = region });
                start = -1;
            }
            // UTF-16LE (ASCII-range characters only, which avoids most noise)
            for (int phase = 0; phase < 2; phase++)
            {
                start = -1;
                for (int i = phase; i + 1 <= n; i += 2)
                {
                    bool p = i + 1 < n && Printable(b[i]) && b[i + 1] == 0;
                    if (p) { if (start < 0) start = i; continue; }
                    if (start >= 0 && (i - start) / 2 >= min)
                        output.Add(new FoundString { Offset = (ulong)(baseOffset + start), Encoding = "Unicode", Text = System.Text.Encoding.Unicode.GetString(b, start, Math.Min(i - start, 8192)), Region = region });
                    start = -1;
                }
            }
        }
    }
}
