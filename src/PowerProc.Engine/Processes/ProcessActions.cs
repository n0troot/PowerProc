using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using PowerProc.Native;

namespace PowerProc
{
    public enum GuardAction { Terminate, Suspend, Resume, SetPriority, SetAffinity, Inspect, ThreadStack, Dump, CloseHandle }

    public enum ProcessPriority { Idle, BelowNormal, Normal, AboveNormal, High, Realtime }

    /// <summary>
    /// Refuses actions that would crash or destabilize Windows, or that look like credential theft
    /// to endpoint security software. These rules have no override on purpose.
    /// </summary>
    public static class ProcessGuard
    {
        private static readonly HashSet<string> CriticalNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "System", "System Idle Process", "Secure System", "Registry", "Memory Compression",
            "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe", "lsaiso.exe",
        };

        /// <summary>Security products and credential stores: never inspected deeply or modified.</summary>
        private static readonly HashSet<string> SensitiveNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "lsass.exe", "lsaiso.exe", "csrss.exe", "MsMpEng.exe", "MsSense.exe", "SenseIR.exe", "SenseNdr.exe",
            "SenseCncProxy.exe", "SenseTVM.exe", "NisSrv.exe", "MpDefenderCoreService.exe", "SecurityHealthService.exe",
            "SgrmBroker.exe", "smartscreen.exe",
        };

        private static string WindowsDir => Environment.GetFolderPath(Environment.SpecialFolder.Windows);

        public static bool IsSensitive(string name) => name != null && SensitiveNames.Contains(name);

        private static bool IsSystemImage(string path) =>
            path == null || path.StartsWith(WindowsDir, StringComparison.OrdinalIgnoreCase);

        /// <summary>Returns why the action is refused, or null when it is allowed.</summary>
        public static string GetBlockReason(int pid, GuardAction action, ProcessInfo info = null)
        {
            if (action == GuardAction.Resume) return null;
            if (pid == 0 || pid == 4) return "the System and Idle processes cannot be touched";

            string name = info?.Name;
            string path = info?.Path;
            if (name == null)
            {
                path = ProcessInspector.GetImagePath(pid);
                name = path != null ? System.IO.Path.GetFileName(path) : null;
            }

            if (action == GuardAction.Inspect)
            {
                return IsSensitive(name) ? $"{name} is a credential store or security product; it is never inspected" : null;
            }

            if (IsSensitive(name) && (action == GuardAction.ThreadStack || action == GuardAction.Dump))
                return $"{name} is a credential store or security product; it is never inspected";
            if (action == GuardAction.ThreadStack || action == GuardAction.Dump || action == GuardAction.CloseHandle)
            {
                if (pid == Environment.ProcessId)
                    return action switch
                    {
                        GuardAction.ThreadStack => "threads of the current PowerShell process can't be suspended for a stack walk",
                        GuardAction.Dump => "the current PowerShell process can't dump itself safely; dump it from another window",
                        _ => "closing handles inside the current PowerShell process could break this session",
                    };
            }
            if (action == GuardAction.Dump)
            {
                foreach (var ancestor in CurrentAncestors())
                    if (ancestor == pid) return "dumping suspends the process, and this one hosts the current session";
            }
            if (action == GuardAction.CloseHandle && ProcessInspector.IsCritical(pid) == true)
                return $"{name ?? "process " + pid} is marked critical; if closing a handle makes it fail, Windows bugchecks";

            if (name != null && CriticalNames.Contains(name) && IsSystemImage(path))
                return $"{name} is a critical Windows process; {Verb(action)} it would crash or hang Windows";

            if (IsSensitive(name))
                return $"{name} is a security product or credential store; PowerProc will not modify it";

            if (action == GuardAction.Terminate || action == GuardAction.Suspend)
            {
                if (ProcessInspector.IsCritical(pid) == true)
                    return $"{name ?? "process " + pid} is marked critical; {Verb(action)} it would bugcheck Windows";
            }

            if (action == GuardAction.Suspend)
            {
                if (pid == Environment.ProcessId) return "suspending the current PowerShell process would freeze this session";
                foreach (var ancestor in CurrentAncestors())
                {
                    if (ancestor == pid) return "suspending a process that hosts this session would freeze it";
                }
            }
            return null;
        }

        private static string Verb(GuardAction a) => a switch
        {
            GuardAction.Terminate => "terminating",
            GuardAction.Suspend => "suspending",
            GuardAction.SetPriority => "reprioritizing",
            GuardAction.SetAffinity => "changing affinity of",
            GuardAction.ThreadStack => "suspending threads of",
            GuardAction.Dump => "dumping",
            GuardAction.CloseHandle => "closing handles in",
            _ => "touching",
        };

        private static IEnumerable<int> CurrentAncestors()
        {
            var list = SystemProcessQuery.Query();
            var byId = new Dictionary<int, ProcessInfo>();
            foreach (var p in list) byId[p.Id] = p;
            int cur = Environment.ProcessId;
            var seen = new HashSet<int>();
            while (byId.TryGetValue(cur, out var p) && seen.Add(cur))
            {
                if (!byId.TryGetValue(p.ParentId, out var parent) || parent.CreateTimeRaw > p.CreateTimeRaw) yield break;
                yield return parent.Id;
                cur = parent.Id;
            }
        }
    }

    public sealed class ActionResult
    {
        public int ProcessId { get; internal set; }
        public string Name { get; internal set; }
        public string Action { get; internal set; }
        public bool Success { get; internal set; }
        public string Message { get; internal set; }
        public override string ToString() => $"{Action} {Name} ({ProcessId}): {(Success ? "OK" : Message)}";
    }

    public static class ProcessActions
    {
        private static ActionResult Fail(int pid, string name, string action, string msg) =>
            new ActionResult { ProcessId = pid, Name = name, Action = action, Success = false, Message = msg };

        private static ActionResult Ok(int pid, string name, string action, string msg = "OK") =>
            new ActionResult { ProcessId = pid, Name = name, Action = action, Success = true, Message = msg };

        private static string LastError() => new Win32Exception(Marshal.GetLastWin32Error()).Message;

        /// <summary>
        /// Re-reads the process and checks it is still the one the caller saw (same start time),
        /// so a PID recycled between listing and acting is never hit.
        /// </summary>
        private static ProcessInfo Resolve(int pid, DateTime? expectedStart, out string error)
        {
            error = null;
            foreach (var p in SystemProcessQuery.Query())
            {
                if (p.Id != pid) continue;
                if (expectedStart.HasValue && Math.Abs((p.StartTime - expectedStart.Value).TotalMilliseconds) > 1)
                {
                    error = "process ID was reused by a different process";
                    return null;
                }
                p.Path = ProcessInspector.GetImagePath(pid);
                return p;
            }
            error = "process not found (already exited?)";
            return null;
        }

        private static ActionResult Run(int pid, DateTime? expectedStart, GuardAction guard, string action, uint access,
            Func<IntPtr, ProcessInfo, ActionResult> body)
        {
            var p = Resolve(pid, expectedStart, out var err);
            if (p == null) return Fail(pid, null, action, err);
            string reason = ProcessGuard.GetBlockReason(pid, guard, p);
            if (reason != null) return Fail(pid, p.Name, action, "Blocked: " + reason);
            using var h = ScopedHandle.OpenProcess(pid, access);
            if (!h.IsValid) return Fail(pid, p.Name, action, LastError());
            return body(h.Value, p);
        }

        public static ActionResult Terminate(int pid, DateTime? expectedStart = null, uint exitCode = 1)
        {
            return Run(pid, expectedStart, GuardAction.Terminate, "Terminate", K32.PROCESS_TERMINATE | K32.SYNCHRONIZE, (h, p) =>
            {
                if (!K32.TerminateProcess(h, exitCode)) return Fail(pid, p.Name, "Terminate", LastError());
                K32.WaitForSingleObject(h, 2000);
                return Ok(pid, p.Name, "Terminate");
            });
        }

        /// <summary>Terminates a process and its descendants, deepest first.</summary>
        public static List<ActionResult> TerminateTree(int pid, DateTime? expectedStart = null)
        {
            var provider = new ProcessProvider();
            provider.Refresh(includeDetails: false);
            var results = new List<ActionResult>();
            var root = provider.Get(pid);
            if (root == null)
            {
                results.Add(Fail(pid, null, "Terminate", "process not found (already exited?)"));
                return results;
            }
            if (expectedStart.HasValue && Math.Abs((root.StartTime - expectedStart.Value).TotalMilliseconds) > 1)
            {
                results.Add(Fail(pid, root.Name, "Terminate", "process ID was reused by a different process"));
                return results;
            }
            // Refuse the whole tree if any member is protected, rather than half-killing it.
            // Kill top-down so a parent can't respawn children we just killed.
            var members = new List<ProcessInfo> { root };
            members.AddRange(provider.GetDescendants(pid));
            foreach (var m in members)
            {
                m.Path = ProcessInspector.GetImagePath(m.Id);
                string reason = ProcessGuard.GetBlockReason(m.Id, GuardAction.Terminate, m);
                if (reason != null)
                {
                    results.Add(Fail(m.Id, m.Name, "Terminate", $"Blocked: tree contains {m.Name} ({m.Id}): {reason}"));
                    return results;
                }
            }
            foreach (var m in members)
            {
                var r = Terminate(m.Id, m.StartTime);
                if (!r.Success && !StillRunning(m))
                {
                    // It went away on its own once its parent died (e.g. conhost.exe): that's the goal.
                    r = Ok(m.Id, m.Name, "Terminate", "exited");
                }
                results.Add(r);
            }
            return results;
        }

        private static bool StillRunning(ProcessInfo p)
        {
            System.Threading.Thread.Sleep(50);
            foreach (var q in SystemProcessQuery.Query())
                if (q.Id == p.Id && q.CreateTimeRaw == p.CreateTimeRaw) return true;
            return false;
        }

        public static ActionResult Suspend(int pid, DateTime? expectedStart = null)
        {
            return Run(pid, expectedStart, GuardAction.Suspend, "Suspend", K32.PROCESS_SUSPEND_RESUME, (h, p) =>
            {
                int st = Nt.NtSuspendProcess(h);
                return st == 0 ? Ok(pid, p.Name, "Suspend") : Fail(pid, p.Name, "Suspend", "NTSTATUS " + NtStatus.ToText((uint)st));
            });
        }

        public static ActionResult Resume(int pid, DateTime? expectedStart = null)
        {
            return Run(pid, expectedStart, GuardAction.Resume, "Resume", K32.PROCESS_SUSPEND_RESUME, (h, p) =>
            {
                int st = Nt.NtResumeProcess(h);
                return st == 0 ? Ok(pid, p.Name, "Resume") : Fail(pid, p.Name, "Resume", "NTSTATUS " + NtStatus.ToText((uint)st));
            });
        }

        public static uint PriorityClassValue(ProcessPriority p) => p switch
        {
            ProcessPriority.Idle => 0x40,
            ProcessPriority.BelowNormal => 0x4000,
            ProcessPriority.Normal => 0x20,
            ProcessPriority.AboveNormal => 0x8000,
            ProcessPriority.High => 0x80,
            ProcessPriority.Realtime => 0x100,
            _ => 0x20,
        };

        public static ProcessPriority? GetPriority(int pid)
        {
            using var h = ScopedHandle.OpenProcess(pid, K32.PROCESS_QUERY_LIMITED_INFORMATION);
            if (!h.IsValid) return null;
            return K32.GetPriorityClass(h.Value) switch
            {
                0x40 => ProcessPriority.Idle,
                0x4000 => ProcessPriority.BelowNormal,
                0x20 => ProcessPriority.Normal,
                0x8000 => ProcessPriority.AboveNormal,
                0x80 => ProcessPriority.High,
                0x100 => ProcessPriority.Realtime,
                _ => (ProcessPriority?)null,
            };
        }

        /// <summary>Realtime priority can starve the whole machine, so it needs <paramref name="allowRealtime"/>.</summary>
        public static ActionResult SetPriority(int pid, ProcessPriority priority, bool allowRealtime = false, DateTime? expectedStart = null)
        {
            if (priority == ProcessPriority.Realtime && !allowRealtime)
                return Fail(pid, null, "SetPriority", "Blocked: Realtime priority can freeze the machine; pass -Force to allow it");
            return Run(pid, expectedStart, GuardAction.SetPriority, "SetPriority", K32.PROCESS_SET_INFORMATION, (h, p) =>
                K32.SetPriorityClass(h, PriorityClassValue(priority))
                    ? Ok(pid, p.Name, "SetPriority", priority.ToString())
                    : Fail(pid, p.Name, "SetPriority", LastError()));
        }

        public static ActionResult SetAffinity(int pid, ulong mask, DateTime? expectedStart = null)
        {
            if (mask == 0) return Fail(pid, null, "SetAffinity", "affinity mask cannot be empty");
            return Run(pid, expectedStart, GuardAction.SetAffinity, "SetAffinity",
                K32.PROCESS_SET_INFORMATION | K32.PROCESS_QUERY_LIMITED_INFORMATION, (h, p) =>
                {
                    if (!K32.GetProcessAffinityMask(h, out _, out var system)) return Fail(pid, p.Name, "SetAffinity", LastError());
                    ulong effective = mask & (ulong)system;
                    if (effective == 0) return Fail(pid, p.Name, "SetAffinity", "mask selects no available CPU");
                    return K32.SetProcessAffinityMask(h, (UIntPtr)effective)
                        ? Ok(pid, p.Name, "SetAffinity", "0x" + effective.ToString("x"))
                        : Fail(pid, p.Name, "SetAffinity", LastError());
                });
        }
    }
}
