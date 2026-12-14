using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using PowerProc.Native;

namespace PowerProc
{
    public sealed class TokenGroupInfo
    {
        public string Name { get; internal set; }
        public string Sid { get; internal set; }
        public string Flags { get; internal set; }
        public bool Enabled { get; internal set; }
    }

    public sealed class TokenPrivilegeInfo
    {
        public string Name { get; internal set; }
        public bool Enabled { get; internal set; }
        public bool EnabledByDefault { get; internal set; }
        public string Status => Enabled ? (EnabledByDefault ? "Default Enabled" : "Enabled") : "Disabled";
    }

    public sealed class TokenInfo
    {
        public int ProcessId { get; internal set; }
        public string ProcessName { get; set; }
        public string UserName { get; internal set; }
        public string UserSid { get; internal set; }
        public string IntegrityLevel { get; internal set; }
        public bool? IsElevated { get; internal set; }
        public string ElevationType { get; internal set; }
        public TokenGroupInfo[] Groups { get; internal set; } = Array.Empty<TokenGroupInfo>();
        public TokenPrivilegeInfo[] Privileges { get; internal set; } = Array.Empty<TokenPrivilegeInfo>();
    }

    /// <summary>Per-process queries that need a process handle. All are best effort.</summary>
    public static unsafe class ProcessInspector
    {
        private static readonly ConcurrentDictionary<string, FileVersionInfo> VersionCache =
            new ConcurrentDictionary<string, FileVersionInfo>(StringComparer.OrdinalIgnoreCase);

        public static string GetImagePath(int pid)
        {
            using var h = ScopedHandle.OpenProcess(pid, K32.PROCESS_QUERY_LIMITED_INFORMATION);
            return h.IsValid ? GetImagePath(h.Value) : null;
        }

        internal static string GetImagePath(IntPtr h)
        {
            char* buf = stackalloc char[1024];
            int size = 1024;
            return K32.QueryFullProcessImageNameW(h, 0, buf, ref size) ? new string(buf, 0, size) : null;
        }

        public static string GetCommandLine(int pid)
        {
            using var h = ScopedHandle.OpenProcess(pid, K32.PROCESS_QUERY_LIMITED_INFORMATION);
            return h.IsValid ? GetCommandLine(h.Value) : null;
        }

        internal static string GetCommandLine(IntPtr h)
        {
            int size = 4096;
            for (int attempt = 0; attempt < 3; attempt++)
            {
                var managed = new byte[size];
                fixed (byte* p = managed)
                {
                    int status = Nt.NtQueryInformationProcess(h, Nt.ProcessCommandLineInformation, p, size, out int ret);
                    if (status == Nt.STATUS_INFO_LENGTH_MISMATCH || status == Nt.STATUS_BUFFER_OVERFLOW || status == Nt.STATUS_BUFFER_TOO_SMALL)
                    {
                        size = Math.Max(ret, size * 2);
                        continue;
                    }
                    if (status != 0) return null;
                    return Nt.ReadUnicodeString(p);
                }
            }
            return null;
        }

        public static string GetTokenUserSid(int pid)
        {
            using var h = ScopedHandle.OpenProcess(pid, K32.PROCESS_QUERY_LIMITED_INFORMATION);
            if (!h.IsValid) return null;
            if (!Adv.OpenProcessToken(h.Value, Adv.TOKEN_QUERY, out var tok)) return null;
            using var t = new ScopedHandle(tok);
            var data = QueryToken(tok, Adv.TokenUser);
            if (data == null) return null;
            fixed (byte* p = data) return SidHelper.ToSddl(*(IntPtr*)p);
        }

        internal static byte[] QueryToken(IntPtr token, int cls)
        {
            Adv.GetTokenInformation(token, cls, null, 0, out int len);
            if (len <= 0) return null;
            var buf = new byte[len];
            fixed (byte* p = buf)
            {
                if (!Adv.GetTokenInformation(token, cls, p, len, out _)) return null;
            }
            return buf;
        }

        public static string IntegrityName(uint rid)
        {
            if (rid >= 0x5000) return "Protected";
            if (rid >= 0x4000) return "System";
            if (rid >= 0x3000) return "High";
            if (rid >= 0x2100) return "Medium+";
            if (rid >= 0x2000) return "Medium";
            if (rid >= 0x1000) return "Low";
            return "Untrusted";
        }

        /// <summary>Fills user, integrity, and elevation from the process token.</summary>
        internal static void FillToken(IntPtr process, ProcessInfo info)
        {
            if (!Adv.OpenProcessToken(process, Adv.TOKEN_QUERY, out var tok)) return;
            using var t = new ScopedHandle(tok);
            var user = QueryToken(tok, Adv.TokenUser);
            if (user != null)
            {
                fixed (byte* p = user)
                {
                    IntPtr sid = *(IntPtr*)p;
                    info.UserSid = SidHelper.ToSddl(sid);
                    info.UserName = SidHelper.ToAccountName(sid);
                }
            }
            var il = QueryToken(tok, Adv.TokenIntegrityLevel);
            if (il != null)
            {
                fixed (byte* p = il) info.IntegrityLevel = IntegrityName(SidHelper.LastSubAuthority(*(IntPtr*)p));
            }
            var el = QueryToken(tok, Adv.TokenElevation);
            if (el != null && el.Length >= 4) info.IsElevated = BitConverter.ToInt32(el, 0) != 0;
            var et = QueryToken(tok, Adv.TokenElevationType);
            if (et != null && et.Length >= 4)
            {
                info.ElevationType = BitConverter.ToInt32(et, 0) switch { 1 => "Default", 2 => "Full", 3 => "Limited", _ => null };
            }
        }

        public static TokenInfo GetToken(int pid)
        {
            var result = new TokenInfo { ProcessId = pid };
            using var h = ScopedHandle.OpenProcess(pid, K32.PROCESS_QUERY_LIMITED_INFORMATION);
            if (!h.IsValid) throw new System.ComponentModel.Win32Exception();
            if (!Adv.OpenProcessToken(h.Value, Adv.TOKEN_QUERY, out var tok)) throw new System.ComponentModel.Win32Exception();
            using var t = new ScopedHandle(tok);

            var tmp = new ProcessInfo();
            FillToken(h.Value, tmp);
            result.UserName = tmp.UserName;
            result.UserSid = tmp.UserSid;
            result.IntegrityLevel = tmp.IntegrityLevel;
            result.IsElevated = tmp.IsElevated;
            result.ElevationType = tmp.ElevationType;

            var groups = QueryToken(tok, Adv.TokenGroups);
            if (groups != null)
            {
                var list = new List<TokenGroupInfo>();
                fixed (byte* p = groups)
                {
                    uint count = *(uint*)p;
                    byte* entry = p + 8; // SID_AND_ATTRIBUTES array, pointer aligned
                    for (int i = 0; i < count; i++, entry += 16)
                    {
                        IntPtr sid = *(IntPtr*)entry;
                        uint attrs = *(uint*)(entry + 8);
                        list.Add(new TokenGroupInfo
                        {
                            Sid = SidHelper.ToSddl(sid),
                            Name = SidHelper.ToAccountName(sid),
                            Enabled = (attrs & 0x4) != 0,
                            Flags = GroupFlags(attrs),
                        });
                    }
                }
                result.Groups = list.ToArray();
            }

            var privs = QueryToken(tok, Adv.TokenPrivileges);
            if (privs != null)
            {
                var list = new List<TokenPrivilegeInfo>();
                fixed (byte* p = privs)
                {
                    uint count = *(uint*)p;
                    byte* entry = p + 4; // LUID_AND_ATTRIBUTES array (12 bytes each, 4-byte aligned)
                    char* name = stackalloc char[128];
                    for (int i = 0; i < count; i++, entry += 12)
                    {
                        LUID luid = *(LUID*)entry;
                        uint attrs = *(uint*)(entry + 8);
                        int cch = 128;
                        string n = Adv.LookupPrivilegeNameW(null, ref luid, name, ref cch) ? new string(name, 0, cch) : $"LUID {luid.HighPart}:{luid.LowPart}";
                        list.Add(new TokenPrivilegeInfo
                        {
                            Name = n,
                            Enabled = (attrs & 0x2) != 0,
                            EnabledByDefault = (attrs & 0x1) != 0,
                        });
                    }
                }
                result.Privileges = list.ToArray();
            }
            return result;
        }

        private static string GroupFlags(uint a)
        {
            var parts = new List<string>();
            if ((a & 0x1) != 0) parts.Add("Mandatory");
            if ((a & 0x4) != 0) parts.Add("Enabled");
            if ((a & 0x8) != 0) parts.Add("Owner");
            if ((a & 0x10) != 0) parts.Add("DenyOnly");
            if ((a & 0x20) != 0) parts.Add("Integrity");
            if ((a & 0x20000000) != 0) parts.Add("Resource");
            if ((a & 0xC0000000) == 0xC0000000) parts.Add("LogonId");
            return string.Join(", ", parts);
        }

        internal static string GetArchitecture(IntPtr h)
        {
            try
            {
                if (!K32.IsWow64Process2(h, out ushort proc, out ushort native)) return null;
                ushort m = proc != 0 ? proc : native;
                return m switch
                {
                    0x014c => "x86",
                    0x8664 => "x64",
                    0xAA64 => "ARM64",
                    0x01c4 => "ARM",
                    _ => "0x" + m.ToString("x4"),
                };
            }
            catch (EntryPointNotFoundException) { return null; }
        }

        internal static string GetProtection(IntPtr h)
        {
            byte prot = 0;
            if (Nt.NtQueryInformationProcess(h, Nt.ProcessProtectionInformation, &prot, 1, out _) != 0) return null;
            int type = prot & 0x7;
            int signer = (prot >> 4) & 0xF;
            if (type == 0) return "None";
            string signerName = signer switch
            {
                1 => "Authenticode", 2 => "CodeGen", 3 => "Antimalware", 4 => "Lsa",
                5 => "Windows", 6 => "WinTcb", 7 => "WinSystem", 8 => "App", _ => "Signer" + signer,
            };
            return (type == 1 ? "PPL " : "PP ") + signerName;
        }

        /// <summary>Whether the process is marked critical (terminating it bugchecks the machine).</summary>
        public static bool? IsCritical(int pid)
        {
            using var h = ScopedHandle.OpenProcess(pid, K32.PROCESS_QUERY_INFORMATION);
            if (!h.IsValid) return null;
            int value = 0;
            if (Nt.NtQueryInformationProcess(h.Value, Nt.ProcessBreakOnTermination, &value, 4, out _) != 0) return null;
            return value != 0;
        }

        internal static FileVersionInfo GetVersionInfo(string path)
        {
            if (string.IsNullOrEmpty(path)) return null;
            return VersionCache.GetOrAdd(path, p =>
            {
                try { return FileVersionInfo.GetVersionInfo(p); }
                catch { return null; }
            });
        }

        /// <summary>Fills the details that never change for the lifetime of a process.</summary>
        internal static void FillStaticDetails(ProcessInfo info)
        {
            if (info.Id == 0 || info.Id == 4) return;
            using var h = ScopedHandle.OpenProcess(info.Id, K32.PROCESS_QUERY_LIMITED_INFORMATION);
            if (!h.IsValid) return;
            info.Path = GetImagePath(h.Value);
            info.CommandLine = GetCommandLine(h.Value);
            FillToken(h.Value, info);
            info.Architecture = GetArchitecture(h.Value);
            info.Protection = GetProtection(h.Value);
            var vi = GetVersionInfo(info.Path);
            if (vi != null)
            {
                info.Description = string.IsNullOrWhiteSpace(vi.FileDescription) ? null : vi.FileDescription.Trim();
                info.Company = string.IsNullOrWhiteSpace(vi.CompanyName) ? null : vi.CompanyName.Trim();
                info.FileVersion = vi.FileVersion;
            }
        }
    }
}
