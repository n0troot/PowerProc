using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using PowerProc.Native;

namespace PowerProc
{
    public sealed class ModuleInfo
    {
        public int ProcessId { get; internal set; }
        public string Name { get; internal set; }
        public string Path { get; internal set; }
        public ulong BaseAddress { get; internal set; }
        public uint Size { get; internal set; }
        public string Description { get; internal set; }
        public string Company { get; internal set; }
        public string FileVersion { get; internal set; }
        public string BaseAddressHex => "0x" + BaseAddress.ToString("x");
        public bool Contains(ulong address) => address >= BaseAddress && address < BaseAddress + Size;
        public override string ToString() => Name;
    }

    public sealed class MemoryRegion
    {
        public int ProcessId { get; internal set; }
        public ulong BaseAddress { get; internal set; }
        public ulong AllocationBase { get; internal set; }
        public ulong Size { get; internal set; }
        public string State { get; internal set; }
        public string Type { get; internal set; }
        public string Protection { get; internal set; }
        public string AllocationProtection { get; internal set; }
        public string MappedFile { get; internal set; }
        public bool IsExecutable { get; internal set; }
        public bool IsWritable { get; internal set; }
        public string BaseAddressHex => "0x" + BaseAddress.ToString("x");
    }

    public static unsafe class ProcessMemory
    {
        private static void EnsureInspectable(int pid)
        {
            string reason = ProcessGuard.GetBlockReason(pid, GuardAction.Inspect);
            if (reason != null) throw new InvalidOperationException("Skipped: " + reason);
        }

        public static List<ModuleInfo> GetModules(int pid)
        {
            EnsureInspectable(pid);
            var list = new List<ModuleInfo>();
            IntPtr snap = K32.INVALID_HANDLE_VALUE;
            for (int attempt = 0; attempt < 5; attempt++)
            {
                snap = K32.CreateToolhelp32Snapshot(K32.TH32CS_SNAPMODULE | K32.TH32CS_SNAPMODULE32, pid);
                if (snap != K32.INVALID_HANDLE_VALUE) break;
                if (Marshal.GetLastWin32Error() != 24 /* ERROR_BAD_LENGTH: target is changing, retry */) break;
            }
            if (snap == K32.INVALID_HANDLE_VALUE) throw new Win32Exception();
            using var s = new ScopedHandle(snap);
            var me = new MODULEENTRY32W { dwSize = (uint)Marshal.SizeOf<MODULEENTRY32W>() };
            if (!K32.Module32FirstW(snap, ref me)) return list;
            do
            {
                var m = new ModuleInfo
                {
                    ProcessId = pid,
                    Name = me.szModule,
                    Path = me.szExePath,
                    BaseAddress = (ulong)me.modBaseAddr.ToInt64(),
                    Size = me.modBaseSize,
                };
                var vi = ProcessInspector.GetVersionInfo(m.Path);
                if (vi != null)
                {
                    m.Description = string.IsNullOrWhiteSpace(vi.FileDescription) ? null : vi.FileDescription.Trim();
                    m.Company = string.IsNullOrWhiteSpace(vi.CompanyName) ? null : vi.CompanyName.Trim();
                    m.FileVersion = vi.FileVersion;
                }
                list.Add(m);
            } while (K32.Module32NextW(snap, ref me));
            list.Sort((a, b) => a.BaseAddress.CompareTo(b.BaseAddress));
            return list;
        }

        /// <summary>Formats an address as module+0xoffset using a module list.</summary>
        public static string ResolveAddress(ulong address, IReadOnlyList<ModuleInfo> modules)
        {
            if (address == 0) return null;
            if (modules != null)
            {
                foreach (var m in modules)
                {
                    if (m.Contains(address)) return m.Name + "+0x" + (address - m.BaseAddress).ToString("x");
                }
            }
            return "0x" + address.ToString("x");
        }

        public static string ProtectionText(uint p)
        {
            if (p == 0) return "";
            string s = (p & 0xFF) switch
            {
                0x01 => "NA",
                0x02 => "R",
                0x04 => "RW",
                0x08 => "WC",
                0x10 => "X",
                0x20 => "RX",
                0x40 => "RWX",
                0x80 => "WCX",
                _ => "0x" + (p & 0xFF).ToString("x"),
            };
            if ((p & 0x100) != 0) s += "+G";
            if ((p & 0x200) != 0) s += "+NC";
            if ((p & 0x400) != 0) s += "+WCM";
            return s;
        }

        public static List<MemoryRegion> GetMemoryRegions(int pid, bool includeFree = false)
        {
            EnsureInspectable(pid);
            using var h = ScopedHandle.OpenProcess(pid, K32.PROCESS_QUERY_INFORMATION);
            if (!h.IsValid) throw new Win32Exception();
            var list = new List<MemoryRegion>();
            ulong addr = 0;
            char* name = stackalloc char[1024];
            var mappedCache = new Dictionary<ulong, string>();
            while (true)
            {
                if (K32.VirtualQueryEx(h.Value, (UIntPtr)addr, out var mbi, (UIntPtr)sizeof(MEMORY_BASIC_INFORMATION)) == UIntPtr.Zero) break;
                ulong size = (ulong)mbi.RegionSize;
                ulong baseAddr = (ulong)mbi.BaseAddress;
                if (mbi.State != 0x10000 || includeFree)
                {
                    uint prot = mbi.Protect & 0xFF;
                    var r = new MemoryRegion
                    {
                        ProcessId = pid,
                        BaseAddress = baseAddr,
                        AllocationBase = (ulong)mbi.AllocationBase,
                        Size = size,
                        State = mbi.State switch { 0x1000 => "Commit", 0x2000 => "Reserve", 0x10000 => "Free", _ => "0x" + mbi.State.ToString("x") },
                        Type = mbi.Type switch { 0x1000000 => "Image", 0x40000 => "Mapped", 0x20000 => "Private", 0 => "", _ => "0x" + mbi.Type.ToString("x") },
                        Protection = ProtectionText(mbi.Protect),
                        AllocationProtection = ProtectionText(mbi.AllocationProtect),
                        IsExecutable = mbi.State == 0x1000 && (prot & 0xF0) != 0,
                        IsWritable = mbi.State == 0x1000 && (prot & 0xCC) != 0,
                    };
                    if (mbi.Type == 0x1000000 || mbi.Type == 0x40000)
                    {
                        ulong allocBase = r.AllocationBase;
                        if (!mappedCache.TryGetValue(allocBase, out var file))
                        {
                            uint n = K32.K32GetMappedFileNameW(h.Value, (UIntPtr)baseAddr, name, 1024);
                            file = n > 0 ? DevicePath.ToDosPath(new string(name, 0, (int)n)) : null;
                            mappedCache[allocBase] = file;
                        }
                        r.MappedFile = file;
                    }
                    list.Add(r);
                }
                ulong next = baseAddr + size;
                if (next <= addr) break;
                addr = next;
            }
            return list;
        }
    }
}
