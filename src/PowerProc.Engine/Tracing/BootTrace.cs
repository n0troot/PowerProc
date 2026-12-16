using System;
using System.IO;
using Microsoft.Win32;

namespace PowerProc.Tracing
{
    public sealed class BootTraceStatus
    {
        /// <summary>The AutoLogger registry entry exists: a trace will start (or started) at boot.</summary>
        public bool Configured { get; internal set; }
        /// <summary>The boot session is running right now.</summary>
        public bool Running { get; internal set; }
        public string FilePath { get; internal set; }
        public DateTime? EnabledAt { get; internal set; }
        public DateTime LastBoot { get; internal set; }
        /// <summary>The machine has rebooted since the entry was written, so the trace has been recorded.</summary>
        public bool HasRun => Configured && EnabledAt.HasValue && LastBoot > EnabledAt.Value;
        public long FileSize => FilePath != null && File.Exists(FilePath) ? new FileInfo(FilePath).Length : 0;
        public string Kinds { get; internal set; }
        public uint MaxFileMB { get; internal set; }
    }

    /// <summary>
    /// Boot-time tracing with an ETW AutoLogger: a registry entry that makes Windows start a trace
    /// session during boot, writing to an .etl file. This is the one PowerProc feature that changes
    /// system configuration, so it is explicit and removes itself: <see cref="Disable"/> stops the
    /// session and deletes the entry, and the module calls it automatically on first elevated use after
    /// the reboot. The AutoLogger starts after the kernel's own boot drivers, so the earliest moments of
    /// boot are not covered.
    /// </summary>
    public static class BootTrace
    {
        public const string SessionName = "PowerProcBoot"; // not "PowerProc-…": stale-session cleanup must never stop it
        private const string KeyPath = @"SYSTEM\CurrentControlSet\Control\WMI\Autologger\" + SessionName;

        public static string DefaultPath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "PowerProc", "Boot", "boot.etl");

        public static BootTraceStatus GetStatus()
        {
            var s = new BootTraceStatus { LastBoot = DateTime.Now - TimeSpan.FromMilliseconds(Environment.TickCount64) };
            using (var k = Registry.LocalMachine.OpenSubKey(KeyPath))
            {
                if (k != null)
                {
                    s.Configured = true;
                    s.FilePath = k.GetValue("FileName") as string;
                    if (k.GetValue("PowerProcEnabled") is long ft) s.EnabledAt = DateTime.FromFileTime(ft);
                    s.Kinds = k.GetValue("PowerProcKinds") as string;
                    if (k.GetValue("MaxFileSize") is int mb) s.MaxFileMB = (uint)mb;
                }
            }
            var q = TraceSession.QueryByName(SessionName);
            s.Running = q != null;
            if (q?.LogFile != null) s.FilePath ??= q.LogFile;
            return s;
        }

        public static void Enable(string path, ActivityKinds kinds, bool stacks, uint maxFileMB)
        {
            if (string.IsNullOrEmpty(path)) path = DefaultPath;
            path = Path.GetFullPath(path);
            if (!path.EndsWith(".etl", StringComparison.OrdinalIgnoreCase)) throw new ArgumentException("The boot trace file must end in .etl.");
            if (maxFileMB < 16 || maxFileMB > 16384) throw new ArgumentOutOfRangeException(nameof(maxFileMB), "Between 16 and 16384 MB.");
            Directory.CreateDirectory(Path.GetDirectoryName(path));
            using var k = Registry.LocalMachine.CreateSubKey(KeyPath, true);
            k.SetValue("Start", 1, RegistryValueKind.DWord);
            k.SetValue("Guid", Guid.NewGuid().ToString("B"), RegistryValueKind.String);
            k.SetValue("FileName", path, RegistryValueKind.String);
            k.SetValue("LogFileMode", unchecked((int)(Etw.EVENT_TRACE_FILE_MODE_SEQUENTIAL | 0x02000000 /* system logger */)), RegistryValueKind.DWord);
            k.SetValue("MaxFileSize", (int)maxFileMB, RegistryValueKind.DWord);
            k.SetValue("BufferSize", 256, RegistryValueKind.DWord);
            k.SetValue("MinimumBuffers", 64, RegistryValueKind.DWord);
            k.SetValue("MaximumBuffers", 256, RegistryValueKind.DWord);
            k.SetValue("FlushTimer", 1, RegistryValueKind.DWord);
            k.SetValue("ClockType", 2, RegistryValueKind.DWord); // system time
            // Classic kernel process events (with command lines) and image loads (module lists for stacks).
            var kernelFlags = new byte[32];
            BitConverter.GetBytes(0x1u | 0x4u).CopyTo(kernelFlags, 0);
            k.SetValue("EnableKernelFlags", kernelFlags, RegistryValueKind.Binary);
            k.SetValue("PowerProcEnabled", DateTime.Now.ToFileTime(), RegistryValueKind.QWord);
            k.SetValue("PowerProcKinds", kinds.ToString(), RegistryValueKind.String);

            void Provider(Guid id, ulong keywords, byte level = 5)
            {
                using var p = k.CreateSubKey(id.ToString("B"), true);
                p.SetValue("Enabled", 1, RegistryValueKind.DWord);
                p.SetValue("EnableLevel", (int)level, RegistryValueKind.DWord);
                p.SetValue("MatchAnyKeyword", unchecked((long)keywords), RegistryValueKind.QWord);
                if (stacks) p.SetValue("EnableProperty", (int)Etw.EVENT_ENABLE_PROPERTY_STACK_TRACE, RegistryValueKind.DWord);
            }
            Provider(ActivityMonitor.ProcessProvider, 0x10 | ((kinds & ActivityKinds.Thread) != 0 ? 0x20UL : 0) | 0x40);
            // Boot is busy, and an AutoLogger has no event-ID filter: no read/write I/O, only names,
            // creates (with their results), deletes and renames.
            if ((kinds & ActivityKinds.File) != 0) Provider(ActivityMonitor.FileProvider, 0x10 | 0x40 | 0x80 | 0x400 | 0x800);
            if ((kinds & ActivityKinds.Registry) != 0) Provider(ActivityMonitor.RegistryProvider, 0xFFFF);
            if ((kinds & ActivityKinds.Network) != 0) Provider(ActivityMonitor.NetworkProvider, 0x30);
            if ((kinds & ActivityKinds.Dns) != 0) Provider(ActivityMonitor.DnsProvider, 0x8000000000000000);
        }

        /// <summary>Stops the boot session if it is running and deletes the AutoLogger entry. Returns the .etl path.</summary>
        public static string Disable()
        {
            var status = GetStatus();
            if (status.Running) TraceSession.StopByName(SessionName);
            Registry.LocalMachine.DeleteSubKeyTree(KeyPath, false);
            if (status.FilePath != null && File.Exists(status.FilePath))
            {
                // The trace has no handle-table snapshot (nothing was open yet), but the drive map and the
                // kernel module list still help a replay.
                var meta = new TraceMeta { StartTime = status.LastBoot, StopTime = DateTime.Now, Kinds = status.Kinds, Stacks = "Boot", SystemLogger = true };
                meta.Devices.AddRange(PowerProc.Native.DevicePath.CurrentMap);
                foreach (var m in Symbols.KernelModules.Query())
                    if (m.Base != 0) meta.KernelModules.Add(new TraceMeta.Module { Base = m.Base, Size = m.Size, Path = m.Path });
                try { meta.Save(TraceMeta.PathFor(status.FilePath)); } catch { }
            }
            return status.FilePath;
        }
    }
}
