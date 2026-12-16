using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using PowerProc.Native;

namespace PowerProc.Symbols
{
    /// <summary>One module mapped into an address space.</summary>
    public sealed class LoadedModule
    {
        public string Path { get; internal set; }
        public string Name { get; internal set; }
        public ulong Base { get; internal set; }
        public ulong Size { get; internal set; }
        internal PeImageInfo Image;
        public bool Contains(ulong a) => a >= Base && a - Base < Size;
        public override string ToString() => $"{Name} 0x{Base:x}";
    }

    /// <summary>A stack frame: an address, the module it falls in, and (resolved on demand) the function.</summary>
    public sealed class StackFrame
    {
        private string _symbol;
        private bool _resolved;

        public int Index { get; internal set; }
        public ulong Address { get; internal set; }
        public string Module { get; internal set; }
        public string ModulePath { get; internal set; }
        public ulong Offset { get; internal set; }
        public bool IsKernel { get; internal set; }
        internal PeImageInfo Image;

        public string AddressHex => "0x" + Address.ToString("x");

        /// <summary>module!function+0x12 (downloads symbols if needed, so the first call can take a while).</summary>
        public string Symbol
        {
            get
            {
                if (!_resolved) Resolve(true);
                return _symbol;
            }
        }

        /// <summary>Resolves without waiting for downloads. Returns false while the PDB is still on its way.</summary>
        public bool Resolve(bool wait)
        {
            if (_resolved) return true;
            if (Module == null) { _symbol = AddressHex; _resolved = true; return true; }
            string s = SymbolResolver.Format(Module, Image, Offset, wait, out bool pending);
            if (pending) { _symbol = s; return false; }
            _symbol = s ?? AddressHex;
            _resolved = true;
            return true;
        }

        /// <summary>Whatever is known right now: the function name, or module+offset while symbols load.</summary>
        public string Text => _symbol ?? (Module != null ? System.IO.Path.GetFileNameWithoutExtension(Module) + "+0x" + Offset.ToString("x") : AddressHex);

        public override string ToString() => Symbol;

        private static readonly string[] TracingFrames =
        {
            "ntoskrnl!Etw", "ntoskrnl!KiExpandKernelStackAndCallout", "ntoskrnl!KeExpandKernelStackAndCallout",
        };

        /// <summary>
        /// Drops the frames at the top that belong to ETW's own stack walk (EtwWrite, EtwpStackWalk…), so a
        /// stack starts where the traced code is. Returns null when that can't be decided yet because
        /// ntoskrnl's symbols are still downloading (only with <paramref name="wait"/> false).
        /// </summary>
        public static StackFrame[] TrimTracing(StackFrame[] frames, bool wait)
        {
            if (frames == null) return null;
            int skip = 0;
            while (skip < frames.Length && frames[skip].IsKernel)
            {
                if (!frames[skip].Resolve(wait)) return null;
                string s = frames[skip].Symbol;
                bool tracing = false;
                foreach (var t in TracingFrames) if (s.StartsWith(t, StringComparison.OrdinalIgnoreCase)) { tracing = true; break; }
                if (!tracing) break;
                skip++;
            }
            // Only trim a run that ends in an ETW frame; if nothing is left, keep everything.
            if (skip == 0 || skip == frames.Length) return frames;
            var trimmed = new StackFrame[frames.Length - skip];
            for (int i = 0; i < trimmed.Length; i++)
            {
                var f = frames[skip + i];
                f.Index = i;
                trimmed[i] = f;
            }
            return trimmed;
        }
    }

    /// <summary>Modules of one address space, sorted by base, with binary search by address.</summary>
    public sealed class ModuleTable
    {
        private readonly List<LoadedModule> _list = new List<LoadedModule>();
        private readonly object _lock = new object();

        public int Count { get { lock (_lock) return _list.Count; } }

        public IReadOnlyList<LoadedModule> Snapshot()
        {
            lock (_lock) return _list.ToArray();
        }

        public void Add(LoadedModule m)
        {
            lock (_lock)
            {
                int i = LowerBound(m.Base);
                // Replace anything this module overlaps (an unload we never saw, or a duplicate report).
                while (i < _list.Count && _list[i].Base < m.Base + m.Size) _list.RemoveAt(i);
                if (i > 0 && _list[i - 1].Base + _list[i - 1].Size > m.Base) { _list.RemoveAt(i - 1); i--; }
                _list.Insert(i, m);
            }
        }

        public void Remove(ulong baseAddress)
        {
            lock (_lock)
            {
                int i = LowerBound(baseAddress);
                if (i < _list.Count && _list[i].Base == baseAddress) _list.RemoveAt(i);
            }
        }

        public LoadedModule Find(ulong address)
        {
            lock (_lock)
            {
                int i = LowerBound(address + 1) - 1; // last module with Base <= address
                if (i >= 0 && _list[i].Contains(address)) return _list[i];
                return null;
            }
        }

        private int LowerBound(ulong value)
        {
            int lo = 0, hi = _list.Count;
            while (lo < hi)
            {
                int mid = (lo + hi) >> 1;
                if (_list[mid].Base < value) lo = mid + 1; else hi = mid;
            }
            return lo;
        }
    }

    /// <summary>
    /// Module tables for every process seen in a trace, plus the kernel's. Fed by image load events (and
    /// the image rundown at trace start); in a live trace, a process with no table yet is read from the
    /// system on first use. Turns raw stack addresses into <see cref="StackFrame"/>s.
    /// </summary>
    public sealed unsafe class StackContext
    {
        public const ulong KernelStart = 0xFFFF800000000000;
        private readonly object _lock = new object();
        private readonly Dictionary<int, ModuleTable> _procs = new Dictionary<int, ModuleTable>();
        private readonly ModuleTable _kernel = new ModuleTable();
        private readonly Dictionary<string, PeImageInfo> _images = new Dictionary<string, PeImageInfo>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<int> _liveTried = new HashSet<int>();
        private bool _kernelTried;

        /// <summary>When true, processes and kernel modules with no recorded image events are read from the running system.</summary>
        public bool Live { get; set; }

        public ModuleTable Kernel => _kernel;

        public ModuleTable ForProcess(int pid, bool create = true)
        {
            lock (_lock)
            {
                if (_procs.TryGetValue(pid, out var t) || !create) return t;
                return _procs[pid] = new ModuleTable();
            }
        }

        public IReadOnlyDictionary<int, ModuleTable> Processes
        {
            get { lock (_lock) return new Dictionary<int, ModuleTable>(_procs); }
        }

        /// <summary>A new process: drop whatever an earlier process with this ID had.</summary>
        public void ProcessStarted(int pid)
        {
            lock (_lock)
            {
                _procs[pid] = new ModuleTable();
                _liveTried.Add(pid); // its modules arrive as image load events
            }
        }

        public void ImageLoaded(int pid, ulong baseAddress, ulong size, string path)
        {
            if (baseAddress == 0 || size == 0 || string.IsNullOrEmpty(path)) return;
            var m = new LoadedModule { Base = baseAddress, Size = size, Path = path, Name = Path.GetFileName(path) };
            if (baseAddress >= KernelStart) _kernel.Add(m);
            else ForProcess(pid).Add(m);
        }

        public void ImageUnloaded(int pid, ulong baseAddress)
        {
            if (baseAddress >= KernelStart) _kernel.Remove(baseAddress);
            else ForProcess(pid, false)?.Remove(baseAddress);
        }

        /// <summary>PE header facts for an image path (read from disk once, or taken from a saved trace).</summary>
        public PeImageInfo Image(string path)
        {
            if (path == null) return null;
            lock (_images)
            {
                if (_images.TryGetValue(path, out var i)) return i;
            }
            var info = PeFile.Read(path);
            lock (_images) _images[path] = info;
            return info;
        }

        internal void SetImage(string path, PeImageInfo info)
        {
            lock (_images) _images[path] = info;
        }

        public IEnumerable<KeyValuePair<string, PeImageInfo>> Images
        {
            get { lock (_images) return new List<KeyValuePair<string, PeImageInfo>>(_images); }
        }

        public StackFrame[] Map(int pid, ulong[] addresses)
        {
            if (addresses == null || addresses.Length == 0) return null;
            var frames = new StackFrame[addresses.Length];
            ModuleTable user = null;
            bool userLoaded = false;
            for (int i = 0; i < addresses.Length; i++)
            {
                ulong a = addresses[i];
                var f = new StackFrame { Index = i, Address = a, IsKernel = a >= KernelStart };
                LoadedModule m;
                if (f.IsKernel)
                {
                    m = _kernel.Find(a);
                    if (m == null && Live && !_kernelTried) { LoadKernelLive(); m = _kernel.Find(a); }
                }
                else
                {
                    if (!userLoaded) { user = UserTable(pid); userLoaded = true; }
                    m = user?.Find(a);
                }
                if (m != null)
                {
                    f.Module = m.Name;
                    f.ModulePath = m.Path;
                    f.Offset = a - m.Base;
                    f.Image = m.Image ??= Image(m.Path);
                }
                frames[i] = f;
            }
            return frames;
        }

        private ModuleTable UserTable(int pid)
        {
            ModuleTable t;
            bool tryLive;
            lock (_lock)
            {
                _procs.TryGetValue(pid, out t);
                tryLive = Live && (t == null || t.Count == 0) && _liveTried.Add(pid);
            }
            if (tryLive)
            {
                var live = LoadProcessLive(pid);
                if (live != null)
                {
                    t ??= ForProcess(pid);
                    foreach (var m in live) t.Add(m);
                }
            }
            return t;
        }

        /// <summary>Reads a running process's module list (no version info; fast). Null when it can't be read.</summary>
        public static List<LoadedModule> LoadProcessLive(int pid)
        {
            if (pid <= 4) return null;
            if (ProcessGuard.GetBlockReason(pid, GuardAction.Inspect) != null) return null;
            IntPtr snap = K32.INVALID_HANDLE_VALUE;
            for (int attempt = 0; attempt < 5; attempt++)
            {
                snap = K32.CreateToolhelp32Snapshot(K32.TH32CS_SNAPMODULE | K32.TH32CS_SNAPMODULE32, pid);
                if (snap != K32.INVALID_HANDLE_VALUE) break;
                if (Marshal.GetLastWin32Error() != 24) break;
            }
            if (snap == K32.INVALID_HANDLE_VALUE) return null;
            using var s = new ScopedHandle(snap);
            var list = new List<LoadedModule>();
            var me = new MODULEENTRY32W { dwSize = (uint)Marshal.SizeOf<MODULEENTRY32W>() };
            if (!K32.Module32FirstW(snap, ref me)) return list;
            do
            {
                list.Add(new LoadedModule { Base = (ulong)me.modBaseAddr.ToInt64(), Size = me.modBaseSize, Path = me.szExePath, Name = me.szModule });
            } while (K32.Module32NextW(snap, ref me));
            return list;
        }

        private void LoadKernelLive()
        {
            _kernelTried = true;
            foreach (var m in KernelModules.Query()) if (m.Base != 0) _kernel.Add(m);
        }
    }

    /// <summary>Loaded drivers and the kernel (SystemModuleInformation). Addresses need an elevated caller.</summary>
    public static unsafe class KernelModules
    {
        private static readonly string WindowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);

        public static List<LoadedModule> Query()
        {
            var list = new List<LoadedModule>();
            int size = 256 * 1024;
            for (int attempt = 0; attempt < 4; attempt++)
            {
                IntPtr buf = Marshal.AllocHGlobal(size);
                try
                {
                    int st = Nt.NtQuerySystemInformation(11 /* SystemModuleInformation */, (void*)buf, size, out int needed);
                    if (st == Nt.STATUS_INFO_LENGTH_MISMATCH) { size = Math.Max(size * 2, needed + 4096); continue; }
                    if (st != 0) return list;
                    int count = *(int*)buf;
                    byte* e = (byte*)buf + 8;
                    for (int i = 0; i < count; i++, e += 296)
                    {
                        ulong imageBase = *(ulong*)(e + 16);
                        uint imageSize = *(uint*)(e + 24);
                        string raw = Marshal.PtrToStringAnsi((IntPtr)(e + 40));
                        list.Add(new LoadedModule { Base = imageBase, Size = imageSize, Path = NormalizePath(raw), Name = Path.GetFileName(NormalizePath(raw)) });
                    }
                    return list;
                }
                finally { Marshal.FreeHGlobal(buf); }
            }
            return list;
        }

        /// <summary>\SystemRoot\..., \??\C:\..., \Device\HarddiskVolumeN\... → C:\...</summary>
        public static string NormalizePath(string p)
        {
            if (string.IsNullOrEmpty(p)) return p;
            if (p.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase)) return Path.Combine(WindowsDir, p.Substring(12));
            if (p.StartsWith(@"\??\", StringComparison.Ordinal)) return p.Substring(4);
            if (p.StartsWith(@"\Windows\", StringComparison.OrdinalIgnoreCase)) return Path.Combine(Path.GetPathRoot(WindowsDir), p.Substring(1));
            if (p.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase)) return DevicePath.ToDosPath(p);
            if (!p.Contains('\\')) return Path.Combine(WindowsDir, "System32", "drivers", p);
            return p;
        }
    }
}
