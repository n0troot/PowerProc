using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using PowerProc.Symbols;

namespace PowerProc.Tracing
{
    public sealed class DotNetAssembly
    {
        public int ProcessId { get; internal set; }
        public string Name { get; internal set; }
        public string FullName { get; internal set; }
        public string Path { get; internal set; }
        public string NativeImagePath { get; internal set; }
        public string AppDomain { get; internal set; }
        /// <summary>Dynamic, Native (precompiled), DomainNeutral, Collectible.</summary>
        public string Flags { get; internal set; }
        public bool IsDynamic { get; internal set; }
        public int ClrInstance { get; internal set; }
        /// <summary>"Runtime rundown" (ETW, complete) or "Mapped image" (fallback without elevation).</summary>
        public string Source { get; internal set; }
        public override string ToString() => FullName ?? Name;
    }

    /// <summary>
    /// Assemblies loaded in a .NET process. Elevated: asks the runtime itself through the CLR rundown ETW
    /// provider, which also lists app domains and in-memory/dynamic assemblies. Otherwise: mapped image
    /// files that have a CLR header.
    /// </summary>
    public static class DotNetAssemblies
    {
        private static readonly Guid Rundown = new Guid("A669021C-C450-4609-A035-5AF59AF4DF18");
        private static readonly string[] RuntimeModules = { "clr.dll", "coreclr.dll", "mscorwks.dll", "mrt100_app.dll", "libcoreclr.dll" };

        /// <summary>True when the process has a .NET runtime loaded.</summary>
        public static bool IsDotNet(int pid, out string runtime)
        {
            runtime = null;
            var mods = StackContext.LoadProcessLive(pid);
            if (mods == null) return false;
            foreach (var m in mods)
            {
                foreach (var r in RuntimeModules)
                {
                    if (!m.Name.Equals(r, StringComparison.OrdinalIgnoreCase)) continue;
                    runtime = r == "coreclr.dll" ? ".NET (Core) " + FileVersionInfo.GetVersionInfo(m.Path).ProductVersion : r == "clr.dll" ? ".NET Framework 4" : r;
                    return true;
                }
            }
            return false;
        }

        public static List<DotNetAssembly> Get(int pid, bool elevated, int timeoutMs = 5000)
        {
            string reason = ProcessGuard.GetBlockReason(pid, GuardAction.Inspect);
            if (reason != null) throw new InvalidOperationException("Skipped: " + reason);
            if (!IsDotNet(pid, out _)) return new List<DotNetAssembly>();
            if (elevated)
            {
                try
                {
                    var list = FromRundown(pid, timeoutMs);
                    if (list.Count > 0) return list;
                }
                catch (UnauthorizedAccessException) { }
            }
            return FromMappedImages(pid);
        }

        private static List<DotNetAssembly> FromRundown(int pid, int timeoutMs)
        {
            var spec = new EtwProviderSpec
            {
                Id = Rundown,
                Name = "Microsoft-Windows-DotNETRuntimeRundown",
                Level = 5,
                MatchAnyKeyword = 0x8 | 0x40, // Loader | StartRundown
                ProcessIds = new[] { pid },
            };
            var domains = new Dictionary<ulong, string>();
            var assemblies = new Dictionary<(int clr, ulong id), DotNetAssembly>();
            var modules = new List<(int clr, ulong asm, string il, string native)>();
            using (var trace = new EtwTrace(new[] { spec }, null, pid))
            {
                var sw = Stopwatch.StartNew();
                bool done = false;
                while (!done && sw.ElapsedMilliseconds < timeoutMs)
                {
                    if (!trace.TryTake(out var ev, 100)) continue;
                    int clr = (int)ev.GetUInt64("ClrInstanceID");
                    switch (ev.EventId)
                    {
                        case 157: // AppDomainDCStart
                            domains[ev.GetUInt64("AppDomainID")] = ev.GetString("AppDomainName");
                            break;
                        case 155: // AssemblyDCStart
                        {
                            uint flags = (uint)ev.GetUInt64("AssemblyFlags");
                            string full = ev.GetString("FullyQualifiedAssemblyName");
                            var a = new DotNetAssembly
                            {
                                ProcessId = pid,
                                FullName = full,
                                Name = full?.Split(',')[0],
                                ClrInstance = clr,
                                IsDynamic = (flags & 0x2) != 0,
                                Flags = FlagText(flags),
                                Source = "Runtime rundown",
                                AppDomain = ev.GetUInt64("AppDomainID").ToString("x"),
                            };
                            assemblies[(clr, ev.GetUInt64("AssemblyID"))] = a;
                            break;
                        }
                        case 153: // ModuleDCStart
                            modules.Add((clr, ev.GetUInt64("AssemblyID"), ev.GetString("ModuleILPath"), ev.GetString("ModuleNativePath")));
                            break;
                        case 145: // DCStartComplete
                            done = true;
                            break;
                    }
                }
            }
            foreach (var (clr, asm, il, native) in modules)
            {
                if (!assemblies.TryGetValue((clr, asm), out var a)) continue;
                a.Path ??= string.IsNullOrEmpty(il) ? null : il;
                a.NativeImagePath ??= string.IsNullOrEmpty(native) ? null : native;
            }
            var list = new List<DotNetAssembly>(assemblies.Values);
            foreach (var a in list)
            {
                if (ulong.TryParse(a.AppDomain, System.Globalization.NumberStyles.HexNumber, null, out ulong id) && domains.TryGetValue(id, out var dn)) a.AppDomain = dn;
                if (a.Path != null && !System.IO.Path.IsPathRooted(a.Path)) a.Path = null; // in-memory: the "path" is the simple name
            }
            list.Sort((x, y) => string.Compare(x.Name, y.Name, StringComparison.OrdinalIgnoreCase));
            return list;
        }

        private static string FlagText(uint f)
        {
            var parts = new List<string>();
            if ((f & 0x1) != 0) parts.Add("DomainNeutral");
            if ((f & 0x2) != 0) parts.Add("Dynamic");
            if ((f & 0x4) != 0) parts.Add("Native");
            if ((f & 0x8) != 0) parts.Add("Collectible");
            return string.Join(", ", parts);
        }

        private static List<DotNetAssembly> FromMappedImages(int pid)
        {
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var list = new List<DotNetAssembly>();
            foreach (var r in ProcessMemory.GetMemoryRegions(pid))
            {
                if (r.Type != "Image" || r.MappedFile == null || !seen.Add(r.MappedFile)) continue;
                var pe = SymbolResolver.ImageFor(r.MappedFile);
                if (pe == null || !pe.IsManaged) continue;
                string name = System.IO.Path.GetFileNameWithoutExtension(r.MappedFile);
                string full = null;
                try { full = System.Reflection.AssemblyName.GetAssemblyName(r.MappedFile).FullName; } catch { }
                list.Add(new DotNetAssembly { ProcessId = pid, Name = name, FullName = full ?? name, Path = r.MappedFile, Source = "Mapped image" });
            }
            list.Sort((x, y) => string.Compare(x.Name, y.Name, StringComparison.OrdinalIgnoreCase));
            return list;
        }
    }
}
