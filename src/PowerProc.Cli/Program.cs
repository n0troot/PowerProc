using System;
using System.Collections.Generic;
using Stopwatch = System.Diagnostics.Stopwatch;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using PowerProc.Symbols;
using PowerProc.Tracing;
using PowerProc.Tui;

namespace PowerProc.Cli
{
    /// <summary>pp.exe: the PowerProc engine without PowerShell.</summary>
    internal static class Program
    {
        private const string Usage = @"pp — deep process inspection and live activity tracing

usage:
  pp                         the live UI (processes, services, network, activity, system)
  pp ui [--view V] [--pid N] [--stack]
  pp open <trace.etl>        reopen a saved trace in the Activity view
  pp ps [regex]              list processes
  pp kill <regex> [--all] [--no-tree] [--force]
                                    find processes by regex and kill the one you pick
  pp trace [options]         stream activity as text (elevated); Ctrl+C stops
      --pid N  --children  --name P  --kind File,Registry,Network,Dns,Process,Image,Thread
      --path P  --failures  --stack  --out trace.etl  --seconds N
  pp read <trace.etl> [same filters as trace]
  pp stack <pid> [tid]       user-mode call stacks of a process's threads
  pp dump <pid> [file.dmp] [--full]
  pp version

In PowerShell, the module adds much more (and its pp alias wins over pp.exe there).";

        private static int Main(string[] args)
        {
            try
            {
                Console.OutputEncoding = new UTF8Encoding(false);
                string cmd = args.Length == 0 ? "ui" : args[0].ToLowerInvariant();
                var rest = args.Skip(1).ToArray();
                switch (cmd)
                {
                    case "ui": return Ui(rest, null);
                    case "open": return rest.Length == 0 ? Fail("open: which trace file?") : Ui(rest.Skip(1).ToArray(), rest[0]);
                    case "ps": return Ps(rest);
                    case "kill": case "pk": return Kill(rest);
                    case "trace": return Trace(rest, null);
                    case "read": return rest.Length == 0 ? Fail("read: which trace file?") : Trace(rest.Skip(1).ToArray(), rest[0]);
                    case "stack": return Stack(rest);
                    case "dump": return Dump(rest);
                    case "version": case "--version": case "-v":
                        Console.WriteLine("pp " + typeof(Program).Assembly.GetName().Version);
                        return 0;
                    case "help": case "--help": case "-h": case "/?":
                        Console.WriteLine(Usage);
                        return 0;
                    default:
                        return Fail($"unknown command '{args[0]}'\n\n{Usage}");
                }
            }
            catch (Exception ex)
            {
                return Fail(ex.GetBaseException().Message);
            }
        }

        private static int Fail(string message)
        {
            Console.Error.WriteLine("pp: " + message);
            return 1;
        }

        // ------------------------------------------------------------------ argument helpers

        private static bool Flag(string[] a, string name) => a.Any(x => x.Equals(name, StringComparison.OrdinalIgnoreCase));

        private static string Opt(string[] a, string name)
        {
            for (int i = 0; i < a.Length - 1; i++) if (a[i].Equals(name, StringComparison.OrdinalIgnoreCase)) return a[i + 1];
            return null;
        }

        private static int? IntOpt(string[] a, string name) => int.TryParse(Opt(a, name), out int v) ? v : null;

        private static IEnumerable<string> Positionals(string[] a, params string[] valueOptions)
        {
            for (int i = 0; i < a.Length; i++)
            {
                if (a[i].StartsWith("--"))
                {
                    if (valueOptions.Contains(a[i], StringComparer.OrdinalIgnoreCase)) i++;
                    continue;
                }
                yield return a[i];
            }
        }

        private static bool IsElevated()
        {
            using var id = System.Security.Principal.WindowsIdentity.GetCurrent();
            return new System.Security.Principal.WindowsPrincipal(id).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
        }

        // ------------------------------------------------------------------ commands

        private static int Ui(string[] a, string traceFile)
        {
            var o = new PowerProcOptions { Stacks = Flag(a, "--stack") };
            if (Opt(a, "--view") is string v) o.StartView = v;
            if (IntOpt(a, "--pid") is int pid) o.ProcessId = pid;
            if (traceFile != null)
            {
                o.TraceFile = System.IO.Path.GetFullPath(traceFile);
                o.StartView = "Activity";
            }
            PowerProcApp.Run(o);
            return 0;
        }

        private static int Ps(string[] a)
        {
            var provider = new ProcessProvider();
            provider.Refresh(true);
            Thread.Sleep(300);
            var list = provider.Refresh(true);
            var pattern = Positionals(a).FirstOrDefault();
            var rx = pattern == null ? null : new Regex(pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
            Console.WriteLine($"{"PID",7}  {"Name",-30} {"CPU%",6} {"Private",10}  {"User",-22} Command line");
            foreach (var p in list.OrderByDescending(p => p.CpuPercent).ThenBy(p => p.Name, StringComparer.OrdinalIgnoreCase))
            {
                if (rx != null && !rx.IsMatch(p.Name) && !(p.CommandLine != null && rx.IsMatch(p.CommandLine))) continue;
                string user = p.UserName == null ? "" : p.UserName.Split('\\').Last();
                string cmd = p.CommandLine ?? "";
                int room = Math.Max(20, SafeWidth() - 84);
                if (cmd.Length > room) cmd = cmd.Substring(0, room - 1) + "…";
                Console.WriteLine($"{p.Id,7}  {Trunc(p.Name, 30),-30} {p.CpuPercent,6:0.0} {Fmt.Bytes(p.PrivateBytes),10}  {Trunc(user, 22),-22} {cmd}");
            }
            return 0;
        }

        private static int SafeWidth()
        {
            try { return Console.IsOutputRedirected ? 200 : Console.WindowWidth; } catch { return 120; }
        }

        private static string Trunc(string s, int n) => s == null ? "" : s.Length <= n ? s : s.Substring(0, n - 1) + "…";

        private static int Kill(string[] a)
        {
            string pattern = Positionals(a).FirstOrDefault();
            if (pattern == null) return Fail("kill: which process? e.g. pp kill edge");
            Regex rx;
            try { rx = new Regex(pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant); }
            catch (ArgumentException) { rx = new Regex(Regex.Escape(pattern), RegexOptions.IgnoreCase | RegexOptions.CultureInvariant); }
            var provider = new ProcessProvider();
            provider.Refresh(true);
            Thread.Sleep(250);
            provider.Refresh(true);
            var found = KillPicker.FindCandidates(provider, rx, Flag(a, "--cmdline"));
            var killable = found.Where(c => c.CanKill).ToList();
            if (found.Count == 0) return Fail($"no process matches /{pattern}/");
            if (killable.Count == 0)
            {
                foreach (var c in found) Console.Error.WriteLine($"refusing to kill {c.Name} ({c.Id}): {c.BlockReason}");
                return 1;
            }
            bool tree = !Flag(a, "--no-tree"), force = Flag(a, "--force");
            bool interactive = !Console.IsInputRedirected && !Console.IsOutputRedirected;
            List<KillCandidate> targets;
            if (Flag(a, "--all") || killable.Count == 1)
            {
                targets = killable;
                if (!force)
                {
                    if (!interactive) return Fail("refusing to kill without confirmation when not interactive; add --force");
                    if (killable.Count == 1) { if (!KillPicker.Confirm(killable[0], tree)) return 0; }
                    else
                    {
                        Console.Write($"Kill {killable.Count} process trees ({string.Join(", ", killable)})? [y/N] ");
                        if (!string.Equals(Console.ReadLine()?.Trim(), "y", StringComparison.OrdinalIgnoreCase)) return 0;
                    }
                }
            }
            else
            {
                if (!interactive) return Fail($"/{pattern}/ matches {killable.Count} processes ({string.Join(", ", killable)}); be more specific or add --all");
                var pick = KillPicker.Pick(found, pattern);
                if (pick == null) return 0;
                targets = pick.Targets.ToList();
                tree = pick.Tree && tree;
            }
            int rc = 0;
            foreach (var c in targets)
            {
                var results = tree ? ProcessActions.TerminateTree(c.Id, c.StartTime) : new List<ActionResult> { ProcessActions.Terminate(c.Id, c.StartTime) };
                var failed = results.Where(r => !r.Success).ToList();
                if (failed.Count == 0)
                    Console.WriteLine($"{C("32", "✓")} killed {C("1", c.Name)} ({c.Id})" + (results.Count > 1 ? $" + {results.Count - 1} child process{(results.Count > 2 ? "es" : "")}" : ""));
                foreach (var f in failed) { Console.Error.WriteLine($"{f.Name} ({f.ProcessId}): {f.Message}"); rc = 1; }
            }
            return rc;
        }

        private static ActivityFilter FilterFrom(string[] a)
        {
            var f = new ActivityFilter();
            if (Opt(a, "--kind") is string k) f.Kinds = (ActivityKinds)Enum.Parse(typeof(ActivityKinds), k, true);
            if (IntOpt(a, "--pid") is int pid) f.ProcessIds = new[] { pid };
            if (Opt(a, "--name") is string n) f.ProcessNames = n.Split(',');
            if (Opt(a, "--path") is string p) f.Paths = p.Split(',');
            f.IncludeChildren = Flag(a, "--children");
            f.FailuresOnly = Flag(a, "--failures");
            return f;
        }

        private static int Trace(string[] a, string file)
        {
            var filter = FilterFrom(a);
            ActivityMonitor m;
            if (file != null)
            {
                if (Opt(a, "--kind") == null) filter.Kinds = ActivityKinds.All;
                filter.ExcludeSelf = false;
                m = ActivityMonitor.OpenTrace(file, filter, 50_000);
            }
            else
            {
                if (!IsElevated()) return Fail("tracing uses kernel ETW providers: run from an elevated (Administrator) console");
                m = new ActivityMonitor(filter, 250_000)
                {
                    Stacks = Flag(a, "--stack") ? ActivityStackMode.Default : ActivityStackMode.Off,
                    OutputFile = Opt(a, "--out"),
                };
            }
            bool stacks = Flag(a, "--stack");
            int? seconds = IntOpt(a, "--seconds");
            using var cts = new CancellationTokenSource();
            Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };
            var sw = Stopwatch.StartNew();
            using (m)
            {
                m.Start();
                if (file == null) Console.Error.WriteLine($"tracing ({m.SessionName}); Ctrl+C stops");
                while (!cts.IsCancellationRequested)
                {
                    if (seconds.HasValue && sw.Elapsed.TotalSeconds >= seconds.Value) break;
                    if (m.TryTake(out var e, 200)) Print(e, stacks);
                    else if (file != null && m.IsCompleted && m.QueueLength == 0) break;
                    else if (m.Error != null) return Fail(m.Error.Message);
                }
                if (file == null)
                {
                    m.Stop();
                    while (m.TryTake(out var e, 0)) Print(e, stacks);
                    if (m.OutputFile != null) Console.Error.WriteLine($"saved {m.OutputFile}  (reopen: pp open \"{m.OutputFile}\")");
                }
            }
            return 0;
        }

        private static readonly bool Color = !Console.IsOutputRedirected && Environment.GetEnvironmentVariable("NO_COLOR") == null;

        private static string C(string sgr, string text) => Color ? $"\x1b[{sgr}m{text}\x1b[0m" : text;

        private static void Print(ActivityEvent e, bool stacks)
        {
            string color = e.Category switch
            {
                ActivityCategory.File => "36", ActivityCategory.Registry => "35", ActivityCategory.Network => "32",
                ActivityCategory.Process => "33", ActivityCategory.Dns => "38;5;208", _ => "34",
            };
            string result = e.IsFailure ? C("31", e.Result) : e.Result;
            Console.WriteLine($"{e.TimeStamp:HH:mm:ss.fff} {e.ProcessName} ({e.ProcessId}) {C(color, e.Operation)} {e.Path} {result} {C("90", e.Detail)}");
            if (stacks && e.HasStack)
                foreach (var f in e.Stack) Console.WriteLine($"      {f.Index,3} {(f.IsKernel ? "K" : "U")} {f.Symbol}");
        }

        private static int Stack(string[] a)
        {
            var pos = Positionals(a).ToArray();
            if (pos.Length == 0 || !int.TryParse(pos[0], out int pid)) return Fail("stack: which process ID?");
            var tids = new List<int>();
            if (pos.Length > 1 && int.TryParse(pos[1], out int tid)) tids.Add(tid);
            else
            {
                var provider = new ProcessProvider();
                provider.Refresh(false);
                var p = provider.Get(pid);
                if (p == null) return Fail($"no process with ID {pid}");
                tids.AddRange(p.Threads.Select(t => t.Id));
            }
            foreach (int t in tids)
            {
                try
                {
                    var st = ThreadStacks.Capture(pid, t);
                    Console.WriteLine($"{C("1", $"thread {t}")} ({st.Frames.Length} frames{(st.Wow64 ? ", 32-bit" : "")})");
                    foreach (var f in st.Frames) Console.WriteLine($"  {f.Index,3} {f.Symbol}");
                }
                catch (Exception ex) { Console.Error.WriteLine($"thread {t}: {ex.Message}"); }
            }
            return 0;
        }

        private static int Dump(string[] a)
        {
            var pos = Positionals(a).ToArray();
            if (pos.Length == 0 || !int.TryParse(pos[0], out int pid)) return Fail("dump: which process ID?");
            string path = pos.Length > 1 ? pos[1] : $"{System.IO.Path.GetFileNameWithoutExtension(ProcessInspector.GetImagePath(pid) ?? "process")}_{pid}_{DateTime.Now:yyyyMMdd-HHmmss}.dmp";
            var fi = ProcessDump.Write(pid, path, Flag(a, "--full") ? DumpKind.Full : DumpKind.Mini);
            Console.WriteLine($"{fi.FullName} ({Fmt.Bytes(fi.Length)})");
            return 0;
        }
    }
}
