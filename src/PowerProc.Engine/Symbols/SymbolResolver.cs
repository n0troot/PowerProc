using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;

namespace PowerProc.Symbols
{
    /// <summary>
    /// Turns module + offset into function names with DbgHelp. Every distinct image is loaded once into a
    /// private DbgHelp session at a synthetic base address, so the same DLL loaded at different addresses
    /// in different processes (or in a trace from another boot) shares one symbol table.
    /// DbgHelp is single-threaded; everything here runs under one lock.
    /// </summary>
    public static unsafe class SymbolResolver
    {
        private sealed class Loaded
        {
            public ulong Base;
            public bool Ok;
            public bool HasPdb;
        }

        internal static readonly object Lock = new object();
        private static readonly IntPtr Session = new IntPtr(0x50500505);
        private static readonly Dictionary<string, Loaded> Modules = new Dictionary<string, Loaded>(StringComparer.OrdinalIgnoreCase);
        private static readonly Dictionary<string, bool> MicrosoftCache = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        private static bool _initialized;
        private static ulong _nextBase = 0x10_0000_0000;
        private static IntPtr _symbolBuffer;
        private static readonly string WindowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);

        private const int MaxName = 1024;
        private const int SymbolInfoSize = 88;

        private static void Init()
        {
            if (_initialized) return;
            // UNDNAME | LOAD_LINES | OMAP_FIND_NEAREST | FAIL_CRITICAL_ERRORS | IGNORE_NT_SYMPATH | AUTO_PUBLICS
            // | NO_PROMPTS | DISABLE_SYMSRV_AUTODETECT | EXACT_SYMBOLS. No deferred loads: the search path is
            // set per module just before it loads.
            Dbg.SymSetOptions(0x2 | 0x10 | 0x20 | 0x200 | 0x1000 | 0x10000 | 0x80000 | 0x2000000 | 0x400);
            if (!Dbg.SymInitializeW(Session, null, false))
                throw new InvalidOperationException("DbgHelp failed to initialize: " + new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error()).Message);
            _symbolBuffer = Marshal.AllocHGlobal(SymbolInfoSize + MaxName * 2);
            _initialized = true;
        }

        /// <summary>Windows and Microsoft-signed-looking images (by location or version resource).</summary>
        public static bool IsMicrosoftImage(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            lock (MicrosoftCache)
            {
                if (MicrosoftCache.TryGetValue(path, out bool v)) return v;
                v = path.StartsWith(WindowsDir, StringComparison.OrdinalIgnoreCase);
                if (!v)
                {
                    try
                    {
                        if (File.Exists(path))
                        {
                            var vi = FileVersionInfo.GetVersionInfo(path);
                            v = vi.CompanyName != null && vi.CompanyName.Contains("Microsoft", StringComparison.OrdinalIgnoreCase);
                        }
                    }
                    catch { }
                }
                MicrosoftCache[path] = v;
                return v;
            }
        }

        internal static void SetMicrosoft(string path, bool value)
        {
            if (path == null) return;
            lock (MicrosoftCache) MicrosoftCache[path] = value;
        }

        private static string Key(PeImageInfo img) =>
            img.HasPdb ? img.PdbName + "/" + img.PdbKey : (img.Path ?? "") + "/" + img.TimeDateStamp.ToString("x") + img.SizeOfImage.ToString("x");

        /// <summary>
        /// Resolves an offset inside an image. Returns false while the image's PDB is still downloading
        /// (only possible with <paramref name="wait"/> false); <paramref name="symbol"/> is then null.
        /// </summary>
        public static bool TryResolve(PeImageInfo img, ulong rva, bool wait, out string symbol, out ulong displacement, out string sourceLine)
        {
            symbol = null;
            displacement = 0;
            sourceLine = null;
            if (img == null) return true;
            bool ms = img.Path != null && IsMicrosoftImage(img.Path);
            string pdb = SymbolStore.GetPdb(img, ms, wait);
            if (pdb == null && !wait && SymbolStore.IsPending(img)) return false;
            lock (Lock)
            {
                Init();
                string key = Key(img);
                if (!Modules.TryGetValue(key, out var m))
                {
                    m = Load(img, pdb);
                    Modules[key] = m;
                }
                if (!m.Ok) return true;
                var si = (byte*)_symbolBuffer;
                new Span<byte>(si, SymbolInfoSize).Clear();
                *(uint*)si = SymbolInfoSize;
                *(uint*)(si + 80) = MaxName;
                ulong addr = m.Base + rva;
                if (Dbg.SymFromAddrW(Session, addr, out ulong disp, _symbolBuffer))
                {
                    uint len = Math.Min(*(uint*)(si + 76), MaxName);
                    symbol = new string((char*)(si + 84), 0, (int)len);
                    displacement = disp;
                }
                if (m.HasPdb)
                {
                    var line = new IMAGEHLP_LINEW64 { SizeOfStruct = (uint)sizeof(IMAGEHLP_LINEW64) };
                    if (Dbg.SymGetLineFromAddrW64(Session, addr, out _, ref line) && line.FileName != IntPtr.Zero)
                        sourceLine = Marshal.PtrToStringUni(line.FileName) + ":" + line.LineNumber;
                }
                return true;
            }
        }

        private static Loaded Load(PeImageInfo img, string pdb)
        {
            uint size = Math.Max(img.SizeOfImage, 0x10000u);
            var m = new Loaded { Base = _nextBase };
            _nextBase += ((ulong)size + 0xFFFFF) & ~0xFFFFFUL;
            bool imageExists = img.Path != null && File.Exists(img.Path);
            string search = pdb != null ? Path.GetDirectoryName(pdb) : (imageExists ? Path.GetDirectoryName(img.Path) : null);
            Dbg.SymSetSearchPathW(Session, search ?? "");
            string name = "m" + m.Base.ToString("x"); // unique module name: the same file name can occur twice
            ulong b = 0;
            if (imageExists) b = Dbg.SymLoadModuleExW(Session, IntPtr.Zero, img.Path, name, m.Base, size, IntPtr.Zero, 0);
            if (b == 0 && pdb != null) b = Dbg.SymLoadModuleExW(Session, IntPtr.Zero, pdb, name, m.Base, size, IntPtr.Zero, 0);
            m.Ok = b != 0;
            m.HasPdb = m.Ok && pdb != null;
            return m;
        }

        /// <summary>Forgets every loaded module (e.g. after PDBs were deleted or the policy changed).</summary>
        public static void Reset()
        {
            lock (Lock)
            {
                if (!_initialized) return;
                Dbg.SymCleanup(Session);
                Modules.Clear();
                _initialized = false;
                Marshal.FreeHGlobal(_symbolBuffer);
                _symbolBuffer = IntPtr.Zero;
            }
        }

        private static readonly Dictionary<string, PeImageInfo> Images = new Dictionary<string, PeImageInfo>(StringComparer.OrdinalIgnoreCase);

        /// <summary>PE header facts for an image on disk, read once per path.</summary>
        public static PeImageInfo ImageFor(string path)
        {
            if (string.IsNullOrEmpty(path)) return null;
            lock (Images)
            {
                if (Images.TryGetValue(path, out var i)) return i;
            }
            var info = PeFile.Read(path);
            lock (Images) Images[path] = info;
            return info;
        }

        /// <summary>
        /// Describes an address in a process given its module list: module!function+0x1a when symbols are
        /// available, module+0x1234 otherwise (or while they download, with <paramref name="wait"/> false).
        /// </summary>
        public static string Describe(ulong address, IReadOnlyList<ModuleInfo> modules, bool wait)
        {
            if (address == 0) return null;
            if (modules != null)
            {
                foreach (var m in modules)
                {
                    if (!m.Contains(address)) continue;
                    return Format(m.Name, ImageFor(m.Path), address - m.BaseAddress, wait, out _);
                }
            }
            return "0x" + address.ToString("x");
        }

        /// <summary>module!function+0x1a, or module+0x1234 when there are no symbols.</summary>
        public static string Format(string module, PeImageInfo img, ulong rva, bool wait, out bool pending)
        {
            pending = false;
            string mod = module == null ? null : Path.GetFileNameWithoutExtension(module);
            if (img != null)
            {
                if (!TryResolve(img, rva, wait, out var sym, out var disp, out _)) pending = true;
                else if (sym != null) return disp == 0 ? $"{mod}!{sym}" : $"{mod}!{sym}+0x{disp:x}";
            }
            return mod != null ? $"{mod}+0x{rva:x}" : null;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct IMAGEHLP_LINEW64
        {
            public uint SizeOfStruct;
            public IntPtr Key;
            public uint LineNumber;
            public IntPtr FileName;
            public ulong Address;
        }

        private static class Dbg
        {
            [DllImport("dbghelp.dll", CharSet = CharSet.Unicode, SetLastError = true)]
            public static extern bool SymInitializeW(IntPtr process, string searchPath, bool invade);

            [DllImport("dbghelp.dll")]
            public static extern uint SymSetOptions(uint options);

            [DllImport("dbghelp.dll", CharSet = CharSet.Unicode, SetLastError = true)]
            public static extern bool SymSetSearchPathW(IntPtr process, string searchPath);

            [DllImport("dbghelp.dll", CharSet = CharSet.Unicode, SetLastError = true)]
            public static extern ulong SymLoadModuleExW(IntPtr process, IntPtr file, string imageName, string moduleName, ulong baseOfDll, uint dllSize, IntPtr data, uint flags);

            [DllImport("dbghelp.dll", SetLastError = true)]
            public static extern bool SymFromAddrW(IntPtr process, ulong address, out ulong displacement, IntPtr symbol);

            [DllImport("dbghelp.dll", SetLastError = true)]
            public static extern bool SymGetLineFromAddrW64(IntPtr process, ulong address, out uint displacement, ref IMAGEHLP_LINEW64 line);

            [DllImport("dbghelp.dll", SetLastError = true)]
            public static extern bool SymCleanup(IntPtr process);
        }
    }
}
