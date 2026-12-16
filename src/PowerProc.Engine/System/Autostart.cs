using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
using System.Text;
using System.Xml;
using Microsoft.Win32;

namespace PowerProc
{
    public sealed class AutostartEntry
    {
        /// <summary>Run key, Startup folder, Service, Driver, Scheduled task, Winlogon, IFEO debugger, AppInit DLL.</summary>
        public string Category { get; internal set; }
        /// <summary>Where it is configured: a registry key, folder or task path.</summary>
        public string Location { get; internal set; }
        public string Name { get; internal set; }
        public string Command { get; internal set; }
        /// <summary>The executable the command starts, resolved to a full path when possible.</summary>
        public string ImagePath { get; internal set; }
        /// <summary>False when disabled in Task Manager's Startup apps (StartupApproved), a disabled service/task, etc.</summary>
        public bool Enabled { get; internal set; } = true;
        public string Detail { get; internal set; }
        public bool ImageExists => ImagePath != null && File.Exists(ImagePath);
        public override string ToString() => $"{Category}: {Name} → {Command}";
    }

    /// <summary>The places Windows starts programs from automatically, and which of them start a given image.</summary>
    public static class Autostart
    {
        private static readonly string WinDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        private static List<AutostartEntry> _cache;
        private static DateTime _cacheTime;

        public static List<AutostartEntry> GetAll(bool includeServices = true, bool includeTasks = true)
        {
            var list = new List<AutostartEntry>();
            Safe(() => RunKeys(list));
            Safe(() => StartupFolders(list));
            Safe(() => Winlogon(list));
            Safe(() => Ifeo(list));
            Safe(() => AppInit(list));
            if (includeServices) Safe(() => Services(list));
            if (includeTasks) Safe(() => Tasks(list));
            return list;
        }

        /// <summary>Entries whose image is <paramref name="imagePath"/> (cached for a minute).</summary>
        public static List<AutostartEntry> ForImage(string imagePath)
        {
            var result = new List<AutostartEntry>();
            if (string.IsNullOrEmpty(imagePath)) return result;
            var all = _cache;
            if (all == null || DateTime.UtcNow - _cacheTime > TimeSpan.FromMinutes(1))
            {
                all = GetAll();
                _cache = all;
                _cacheTime = DateTime.UtcNow;
            }
            foreach (var e in all)
                if (e.ImagePath != null && e.ImagePath.Equals(imagePath, StringComparison.OrdinalIgnoreCase)) result.Add(e);
            return result;
        }

        private static void Safe(Action a)
        {
            try { a(); } catch { }
        }

        // ------------------------------------------------------------ registry

        private static readonly string[] RunSubkeys =
        {
            @"Software\Microsoft\Windows\CurrentVersion\Run",
            @"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
            @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
        };

        private static void RunKeys(List<AutostartEntry> list)
        {
            foreach (var (hive, label) in new[] { (Registry.LocalMachine, "HKLM"), (Registry.CurrentUser, "HKCU") })
            {
                foreach (var sub in RunSubkeys)
                {
                    using var k = hive.OpenSubKey(sub);
                    if (k == null) continue;
                    var approved = Approved(hive, sub);
                    foreach (var name in k.GetValueNames())
                    {
                        string cmd = k.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                        if (string.IsNullOrWhiteSpace(cmd)) continue;
                        list.Add(new AutostartEntry
                        {
                            Category = "Run key",
                            Location = $@"{label}\{sub}",
                            Name = name,
                            Command = cmd,
                            ImagePath = ResolveImage(cmd),
                            Enabled = !approved.TryGetValue(name, out bool on) || on,
                        });
                    }
                }
            }
        }

        /// <summary>Task Manager's "Startup apps" switches: StartupApproved\Run* binary values, first byte even = enabled.</summary>
        private static Dictionary<string, bool> Approved(RegistryKey hive, string runKey)
        {
            var d = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            string which = runKey.Contains("WOW6432Node") ? "Run32" : runKey.EndsWith("RunOnce") ? null : "Run";
            if (which == null) return d;
            using var k = hive.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\" + which);
            if (k == null) return d;
            foreach (var n in k.GetValueNames())
                if (k.GetValue(n) is byte[] b && b.Length > 0) d[n] = (b[0] & 1) == 0;
            return d;
        }

        private static void Winlogon(List<AutostartEntry> list)
        {
            using var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon");
            if (k == null) return;
            foreach (var name in new[] { "Shell", "Userinit", "Taskman", "AppSetup" })
            {
                if (!(k.GetValue(name) is string v) || string.IsNullOrWhiteSpace(v)) continue;
                foreach (var part in v.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                    list.Add(new AutostartEntry { Category = "Winlogon", Location = @"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", Name = name, Command = part, ImagePath = ResolveImage(part) });
            }
        }

        private static void Ifeo(List<AutostartEntry> list)
        {
            const string path = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
            using var k = Registry.LocalMachine.OpenSubKey(path);
            if (k == null) return;
            foreach (var exe in k.GetSubKeyNames())
            {
                using var sk = k.OpenSubKey(exe);
                if (!(sk?.GetValue("Debugger") is string dbg) || string.IsNullOrWhiteSpace(dbg)) continue;
                list.Add(new AutostartEntry { Category = "IFEO debugger", Location = $@"HKLM\{path}\{exe}", Name = exe, Command = dbg, ImagePath = ResolveImage(dbg), Detail = $"runs instead of {exe}" });
            }
        }

        private static void AppInit(List<AutostartEntry> list)
        {
            foreach (var path in new[] { @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", @"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows" })
            {
                using var k = Registry.LocalMachine.OpenSubKey(path);
                if (!(k?.GetValue("AppInit_DLLs") is string v) || string.IsNullOrWhiteSpace(v)) continue;
                bool load = k.GetValue("LoadAppInit_DLLs") is int i && i != 0;
                foreach (var dll in v.Split(new[] { ',', ' ' }, StringSplitOptions.RemoveEmptyEntries))
                    list.Add(new AutostartEntry { Category = "AppInit DLL", Location = $@"HKLM\{path}", Name = "AppInit_DLLs", Command = dll, ImagePath = ResolveImage(dll), Enabled = load });
            }
        }

        private static void Services(List<AutostartEntry> list)
        {
            using var k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            if (k == null) return;
            foreach (var name in k.GetSubKeyNames())
            {
                using var s = k.OpenSubKey(name);
                if (s == null || !(s.GetValue("Start") is int start) || start > 2) continue; // boot, system, automatic
                if (!(s.GetValue("ImagePath", null, RegistryValueOptions.DoNotExpandEnvironmentNames) is string image)) continue;
                int type = s.GetValue("Type") is int t ? t : 0;
                bool driver = (type & 0x3) != 0;
                string dll = null;
                using (var p = s.OpenSubKey("Parameters")) dll = p?.GetValue("ServiceDll", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                string resolved = driver ? Symbols.KernelModules.NormalizePath(Environment.ExpandEnvironmentVariables(image.Trim('"'))) : ResolveImage(image);
                list.Add(new AutostartEntry
                {
                    Category = driver ? "Driver" : "Service",
                    Location = $@"HKLM\SYSTEM\CurrentControlSet\Services\{name}",
                    Name = s.GetValue("DisplayName") is string dn && !dn.StartsWith("@") ? $"{name} ({dn})" : name,
                    Command = image,
                    ImagePath = resolved,
                    Detail = (start switch { 0 => "boot start", 1 => "system start", _ => (s.GetValue("DelayedAutostart") is int d && d != 0) ? "automatic (delayed)" : "automatic" })
                             + (dll != null ? ", ServiceDll " + Environment.ExpandEnvironmentVariables(dll) : ""),
                });
                if (dll != null)
                    list.Add(new AutostartEntry { Category = "Service DLL", Location = $@"HKLM\SYSTEM\CurrentControlSet\Services\{name}\Parameters", Name = name, Command = dll, ImagePath = ResolveImage(dll) });
            }
        }

        // ------------------------------------------------------------ files

        private static void StartupFolders(List<AutostartEntry> list)
        {
            foreach (var folder in new[] { Environment.GetFolderPath(Environment.SpecialFolder.Startup), Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup) })
            {
                if (string.IsNullOrEmpty(folder) || !Directory.Exists(folder)) continue;
                var approved = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
                var hive = folder.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), StringComparison.OrdinalIgnoreCase) ? Registry.CurrentUser : Registry.LocalMachine;
                using (var k = hive.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder"))
                    if (k != null) foreach (var n in k.GetValueNames()) if (k.GetValue(n) is byte[] b && b.Length > 0) approved[n] = (b[0] & 1) == 0;
                foreach (var file in Directory.GetFiles(folder))
                {
                    string fn = Path.GetFileName(file);
                    if (fn.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
                    string target = file, args = null;
                    if (file.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase)) (target, args) = ShortcutTarget(file);
                    list.Add(new AutostartEntry
                    {
                        Category = "Startup folder",
                        Location = folder,
                        Name = fn,
                        Command = args == null ? target : $"\"{target}\" {args}",
                        ImagePath = target,
                        Enabled = !approved.TryGetValue(fn, out bool on) || on,
                    });
                }
            }
        }

        private static void Tasks(List<AutostartEntry> list)
        {
            string root = Path.Combine(WinDir, "System32", "Tasks");
            if (!Directory.Exists(root)) return;
            var stack = new Stack<string>();
            stack.Push(root);
            while (stack.Count > 0)
            {
                string dir = stack.Pop();
                string[] files, dirs;
                try { files = Directory.GetFiles(dir); dirs = Directory.GetDirectories(dir); } catch { continue; }
                foreach (var d in dirs) stack.Push(d);
                foreach (var f in files)
                {
                    try { AddTask(list, f, f.Substring(root.Length)); } catch { }
                }
            }
        }

        private static void AddTask(List<AutostartEntry> list, string file, string taskPath)
        {
            var doc = new XmlDocument { XmlResolver = null };
            using (var r = XmlReader.Create(file, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null })) doc.Load(r);
            var ns = new XmlNamespaceManager(doc.NameTable);
            ns.AddNamespace("t", "http://schemas.microsoft.com/windows/2004/02/mit/task");
            var triggers = new List<string>();
            foreach (XmlNode t in doc.SelectNodes("/t:Task/t:Triggers/*", ns))
            {
                string n = t.LocalName.Replace("Trigger", "");
                if (n is "Logon" or "Boot" or "SessionStateChange" or "Idle" or "Registration" or "Calendar" or "Time" or "Event") triggers.Add(n);
            }
            if (triggers.Count == 0) return; // on demand only
            bool enabled = doc.SelectSingleNode("/t:Task/t:Settings/t:Enabled", ns)?.InnerText != "false";
            foreach (XmlNode exec in doc.SelectNodes("/t:Task/t:Actions/t:Exec", ns))
            {
                string cmd = exec.SelectSingleNode("t:Command", ns)?.InnerText?.Trim();
                if (string.IsNullOrEmpty(cmd)) continue;
                string args = exec.SelectSingleNode("t:Arguments", ns)?.InnerText;
                string full = cmd.Contains(' ') && !cmd.StartsWith("\"") ? $"\"{cmd}\"" : cmd;
                if (!string.IsNullOrEmpty(args)) full += " " + args;
                list.Add(new AutostartEntry
                {
                    Category = "Scheduled task",
                    Location = taskPath,
                    Name = Path.GetFileName(taskPath),
                    Command = full,
                    ImagePath = ResolveImage(full),
                    Enabled = enabled,
                    Detail = "triggers: " + string.Join(", ", triggers),
                });
            }
        }

        // ------------------------------------------------------------ command line → image

        /// <summary>The executable a command line runs: quotes and arguments stripped, environment expanded, searched on PATH.</summary>
        public static string ResolveImage(string command)
        {
            if (string.IsNullOrWhiteSpace(command)) return null;
            string c = Environment.ExpandEnvironmentVariables(command.Trim());
            if (c.StartsWith(@"\??\")) c = c.Substring(4);
            string exe;
            if (c.StartsWith("\""))
            {
                int end = c.IndexOf('"', 1);
                exe = end > 1 ? c.Substring(1, end - 1) : c.Trim('"');
            }
            else
            {
                exe = null;
                // Unquoted paths with spaces: take the longest prefix that is an existing file.
                int sp = -1;
                while ((sp = c.IndexOf(' ', sp + 1)) > 0)
                {
                    string candidate = c.Substring(0, sp);
                    if (File.Exists(candidate) || File.Exists(candidate + ".exe")) exe = File.Exists(candidate) ? candidate : candidate + ".exe";
                }
                exe ??= c.Split(' ')[0];
            }
            exe = exe.Trim().TrimEnd(',');
            if (exe.Length == 0) return null;
            if (exe.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase)) exe = Path.Combine(WinDir, exe.Substring(12));
            if (exe.StartsWith(@"system32\", StringComparison.OrdinalIgnoreCase)) exe = Path.Combine(WinDir, exe);
            if (Path.IsPathRooted(exe))
            {
                if (!File.Exists(exe) && !Path.HasExtension(exe) && File.Exists(exe + ".exe")) exe += ".exe";
                return exe;
            }
            string name = Path.HasExtension(exe) ? exe : exe + ".exe";
            foreach (var dir in new[] { Path.Combine(WinDir, "System32"), WinDir }.Concat((Environment.GetEnvironmentVariable("PATH") ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries)))
            {
                try
                {
                    string p = Path.Combine(dir.Trim(), name);
                    if (File.Exists(p)) return p;
                }
                catch { }
            }
            return name;
        }

        private static IEnumerable<string> Concat(this string[] a, string[] b)
        {
            foreach (var x in a) yield return x;
            foreach (var x in b) yield return x;
        }

        // ------------------------------------------------------------ .lnk

        private static (string target, string args) ShortcutTarget(string lnk)
        {
            try
            {
                var link = (IShellLinkW)new ShellLink();
                ((IPersistFile)link).Load(lnk, 0);
                var sb = new StringBuilder(1024);
                link.GetPath(sb, sb.Capacity, IntPtr.Zero, 0);
                var args = new StringBuilder(2048);
                link.GetArguments(args, args.Capacity);
                string t = sb.ToString();
                return (t.Length == 0 ? lnk : t, args.Length == 0 ? null : args.ToString());
            }
            catch { return (lnk, null); }
        }

        [ComImport, Guid("00021401-0000-0000-C000-000000000046")]
        private class ShellLink { }

        [ComImport, InterfaceType(ComInterfaceType.InterfaceIsIUnknown), Guid("000214F9-0000-0000-C000-000000000046")]
        private interface IShellLinkW
        {
            void GetPath([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder file, int cch, IntPtr findData, uint flags);
            void GetIDList(out IntPtr ppidl);
            void SetIDList(IntPtr pidl);
            void GetDescription([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder name, int cch);
            void SetDescription([MarshalAs(UnmanagedType.LPWStr)] string name);
            void GetWorkingDirectory([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder dir, int cch);
            void SetWorkingDirectory([MarshalAs(UnmanagedType.LPWStr)] string dir);
            void GetArguments([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder args, int cch);
        }
    }
}
