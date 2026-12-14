using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using PowerProc.Native;

namespace PowerProc
{
    public sealed class ServiceInfo
    {
        public string Name { get; internal set; }
        public string DisplayName { get; internal set; }
        public string State { get; internal set; }
        public int ProcessId { get; internal set; }
        public string ProcessName { get; set; }
        public string ServiceType { get; internal set; }
        public string StartType { get; internal set; }
        public string BinaryPath { get; internal set; }
        public string Account { get; internal set; }
        internal uint RawType;
        public override string ToString() => Name;
    }

    public static unsafe class ServiceQuery
    {
        private const uint SERVICE_WIN32 = 0x30;
        private const uint SERVICE_STATE_ALL = 0x3;

        private static readonly Dictionary<string, (string start, string path, string account)> ConfigCache =
            new Dictionary<string, (string, string, string)>(StringComparer.OrdinalIgnoreCase);

        public static string StateName(uint s) => s switch
        {
            1 => "Stopped", 2 => "StartPending", 3 => "StopPending", 4 => "Running",
            5 => "ContinuePending", 6 => "PausePending", 7 => "Paused", _ => "Unknown",
        };

        private static string TypeName(uint t)
        {
            if ((t & 0x40) != 0) return "UserService";
            if ((t & 0x10) != 0) return "OwnProcess";
            if ((t & 0x20) != 0) return "ShareProcess";
            return "0x" + t.ToString("x");
        }

        private static string StartName(uint s) => s switch
        {
            0 => "Boot", 1 => "System", 2 => "Automatic", 3 => "Manual", 4 => "Disabled", _ => "Unknown",
        };

        /// <summary>Enumerates Win32 services. Config (start type, path, account) is only read when asked for.</summary>
        public static List<ServiceInfo> GetServices(bool includeConfig)
        {
            var list = new List<ServiceInfo>(400);
            IntPtr scm = Adv.OpenSCManagerW(null, null, Adv.SC_MANAGER_CONNECT | Adv.SC_MANAGER_ENUMERATE_SERVICE);
            if (scm == IntPtr.Zero) throw new Win32Exception();
            try
            {
                int resume = 0;
                int size = 256 * 1024;
                while (true)
                {
                    var buf = new byte[size];
                    bool ok;
                    int needed, returned;
                    fixed (byte* p = buf)
                    {
                        ok = Adv.EnumServicesStatusExW(scm, 0, SERVICE_WIN32, SERVICE_STATE_ALL, p, size, out needed, out returned, ref resume, null);
                        int err = ok ? 0 : Marshal.GetLastWin32Error();
                        if (!ok && err != 234 /* ERROR_MORE_DATA */) throw new Win32Exception(err);
                        byte* e = p;
                        for (int i = 0; i < returned; i++, e += 56)
                        {
                            uint type = *(uint*)(e + 16);
                            list.Add(new ServiceInfo
                            {
                                Name = new string(*(char**)e),
                                DisplayName = new string(*(char**)(e + 8)),
                                RawType = type,
                                ServiceType = TypeName(type),
                                State = StateName(*(uint*)(e + 20)),
                                ProcessId = (int)*(uint*)(e + 44),
                            });
                        }
                    }
                    if (ok) break;
                    size = Math.Max(size, needed + 4096);
                }

                if (includeConfig)
                {
                    foreach (var s in list) FillConfig(scm, s);
                }
            }
            finally
            {
                Adv.CloseServiceHandle(scm);
            }
            return list;
        }

        private static void FillConfig(IntPtr scm, ServiceInfo s)
        {
            lock (ConfigCache)
            {
                if (ConfigCache.TryGetValue(s.Name, out var c))
                {
                    (s.StartType, s.BinaryPath, s.Account) = c;
                    return;
                }
            }
            IntPtr svc = Adv.OpenServiceW(scm, s.Name, Adv.SERVICE_QUERY_CONFIG);
            if (svc == IntPtr.Zero) return;
            try
            {
                Adv.QueryServiceConfigW(svc, null, 0, out int needed);
                if (needed <= 0) return;
                var buf = new byte[needed];
                fixed (byte* p = buf)
                {
                    if (!Adv.QueryServiceConfigW(svc, p, needed, out _)) return;
                    s.StartType = StartName(*(uint*)(p + 4));
                    char* path = *(char**)(p + 16);
                    char* acct = *(char**)(p + 48);
                    s.BinaryPath = path != null ? new string(path) : null;
                    s.Account = acct != null ? new string(acct) : null;
                }
                lock (ConfigCache) ConfigCache[s.Name] = (s.StartType, s.BinaryPath, s.Account);
            }
            finally
            {
                Adv.CloseServiceHandle(svc);
            }
        }

        /// <summary>PID → names of running services hosted in that process.</summary>
        public static Dictionary<int, string[]> GetProcessServiceMap()
        {
            var map = new Dictionary<int, List<string>>();
            foreach (var s in GetServices(false))
            {
                if (s.ProcessId == 0) continue;
                if (!map.TryGetValue(s.ProcessId, out var l)) map[s.ProcessId] = l = new List<string>();
                l.Add(s.Name);
            }
            var result = new Dictionary<int, string[]>(map.Count);
            foreach (var kv in map)
            {
                kv.Value.Sort(StringComparer.OrdinalIgnoreCase);
                result[kv.Key] = kv.Value.ToArray();
            }
            return result;
        }
    }
}
