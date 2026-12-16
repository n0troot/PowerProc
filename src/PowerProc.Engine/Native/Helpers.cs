using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

namespace PowerProc.Native
{
    /// <summary>Owns a kernel handle and closes it on dispose.</summary>
    internal struct ScopedHandle : IDisposable
    {
        public IntPtr Value;
        public ScopedHandle(IntPtr h) { Value = h; }
        public bool IsValid => Value != IntPtr.Zero && Value != K32.INVALID_HANDLE_VALUE;
        public void Dispose()
        {
            if (IsValid) K32.CloseHandle(Value);
            Value = IntPtr.Zero;
        }
        public static ScopedHandle OpenProcess(int pid, uint access) => new ScopedHandle(K32.OpenProcess(access, false, pid));
    }

    internal static unsafe class SidHelper
    {
        private static readonly ConcurrentDictionary<string, string> AccountCache = new ConcurrentDictionary<string, string>();

        public static string ToSddl(IntPtr sid)
        {
            byte* p = (byte*)sid;
            byte revision = p[0];
            byte count = p[1];
            ulong authority = 0;
            for (int i = 2; i < 8; i++) authority = (authority << 8) | p[i];
            var sb = new StringBuilder("S-");
            sb.Append(revision).Append('-').Append(authority);
            uint* sub = (uint*)(p + 8);
            for (int i = 0; i < count; i++) sb.Append('-').Append(sub[i]);
            return sb.ToString();
        }

        public static int Length(IntPtr sid) => 8 + 4 * ((byte*)sid)[1];

        public static uint LastSubAuthority(IntPtr sid)
        {
            byte* p = (byte*)sid;
            byte count = p[1];
            if (count == 0) return 0;
            return ((uint*)(p + 8))[count - 1];
        }

        /// <summary>DOMAIN\User for a SID, cached. Falls back to the SDDL string.</summary>
        public static string ToAccountName(IntPtr sid)
        {
            string sddl = ToSddl(sid);
            if (AccountCache.TryGetValue(sddl, out var cached)) return cached;
            string result = sddl;
            char* name = stackalloc char[256];
            char* domain = stackalloc char[256];
            int cchName = 256, cchDomain = 256;
            if (Adv.LookupAccountSidW(null, sid, name, ref cchName, domain, ref cchDomain, out _))
            {
                string n = new string(name, 0, cchName);
                string d = new string(domain, 0, cchDomain);
                result = string.IsNullOrEmpty(d) ? n : d + "\\" + n;
            }
            AccountCache[sddl] = result;
            return result;
        }
    }

    /// <summary>Converts NT device paths (\Device\HarddiskVolume3\...) to DOS paths (C:\...).</summary>
    public static unsafe class DevicePath
    {
        private static volatile KeyValuePair<string, string>[] _map;
        private static DateTime _built;
        private static readonly object Lock = new object();

        private static KeyValuePair<string, string>[] Map
        {
            get
            {
                var m = _map;
                if (m == null || (DateTime.UtcNow - _built).TotalSeconds > 60)
                {
                    lock (Lock)
                    {
                        m = Build();
                        _map = m;
                        _built = DateTime.UtcNow;
                    }
                }
                return m;
            }
        }

        private static KeyValuePair<string, string>[] Build()
        {
            var list = new List<KeyValuePair<string, string>>();
            char* buf = stackalloc char[1024];
            for (char c = 'A'; c <= 'Z'; c++)
            {
                string drive = c + ":";
                uint n = K32.QueryDosDeviceW(drive, buf, 1024);
                if (n == 0) continue;
                string target = new string(buf); // first null-terminated entry
                if (target.Length > 0) list.Add(new KeyValuePair<string, string>(target, drive));
            }
            // Longest device names first so \Device\HarddiskVolume10 beats \Device\HarddiskVolume1.
            list.Sort((a, b) => b.Key.Length.CompareTo(a.Key.Length));
            return list.ToArray();
        }

        /// <summary>The current device → drive letter map (saved with traces).</summary>
        public static KeyValuePair<string, string>[] CurrentMap => Map;

        public static string ToDosPath(string path) => ToDosPath(path, null);

        /// <summary>Converts using <paramref name="map"/> (e.g. from a saved trace) instead of this machine's drives.</summary>
        public static string ToDosPath(string path, KeyValuePair<string, string>[] map)
        {
            if (string.IsNullOrEmpty(path)) return path;
            if (path.StartsWith(@"\??\", StringComparison.Ordinal))
            {
                path = path.Substring(4);
                if (path.StartsWith(@"UNC\", StringComparison.OrdinalIgnoreCase)) return @"\\" + path.Substring(4);
                return path;
            }
            if (path.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase))
                return Environment.GetFolderPath(Environment.SpecialFolder.Windows) + path.Substring(11);
            if (path.StartsWith(@"\Device\Mup\", StringComparison.OrdinalIgnoreCase))
                return @"\\" + path.Substring(12);
            if (!path.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase)) return path;
            foreach (var kv in map ?? Map)
            {
                if (path.StartsWith(kv.Key, StringComparison.OrdinalIgnoreCase) &&
                    (path.Length == kv.Key.Length || path[kv.Key.Length] == '\\'))
                {
                    return kv.Value + path.Substring(kv.Key.Length);
                }
            }
            return path;
        }
    }

    /// <summary>Converts kernel registry paths (\REGISTRY\MACHINE\...) to hive abbreviations (HKLM\...).</summary>
    public static class RegistryPath
    {
        private static readonly string CurrentUserSid = GetCurrentUserSid();

        private static string GetCurrentUserSid()
        {
            try { return ProcessInspector.GetTokenUserSid(Environment.ProcessId) ?? string.Empty; }
            catch { return string.Empty; }
        }

        public static string Normalize(string path)
        {
            if (string.IsNullOrEmpty(path)) return path;
            if (!path.StartsWith(@"\REGISTRY\", StringComparison.OrdinalIgnoreCase)) return path;
            string rest = path.Substring(10);
            if (rest.StartsWith(@"MACHINE\SOFTWARE\Classes", StringComparison.OrdinalIgnoreCase))
                return "HKCR" + rest.Substring(24);
            if (rest.StartsWith("MACHINE", StringComparison.OrdinalIgnoreCase))
                return "HKLM" + rest.Substring(7);
            if (rest.StartsWith("USER", StringComparison.OrdinalIgnoreCase))
            {
                string u = rest.Substring(4);
                if (CurrentUserSid.Length > 0 && u.StartsWith("\\" + CurrentUserSid, StringComparison.OrdinalIgnoreCase))
                {
                    string tail = u.Substring(CurrentUserSid.Length + 1);
                    if (tail.StartsWith("_Classes", StringComparison.OrdinalIgnoreCase))
                        return @"HKCU\Software\Classes" + tail.Substring(8);
                    return "HKCU" + tail;
                }
                return "HKU" + u;
            }
            if (rest.StartsWith("A\\", StringComparison.OrdinalIgnoreCase)) return @"HKAPP\" + rest.Substring(2);
            return path;
        }
    }

    /// <summary>Friendly upper-case names for common NTSTATUS values.</summary>
    public static class NtStatus
    {
        private static readonly Dictionary<uint, string> Names = new Dictionary<uint, string>
        {
            [0x00000000] = "SUCCESS",
            [0x00000102] = "TIMEOUT",
            [0x00000103] = "PENDING",
            [0x00000104] = "REPARSE",
            [0x00000105] = "MORE ENTRIES",
            [0x0000010B] = "NOTIFY CLEANUP",
            [0x0000010C] = "NOTIFY ENUM DIR",
            [0x80000005] = "BUFFER OVERFLOW",
            [0x80000006] = "NO MORE FILES",
            [0x8000001A] = "NO MORE ENTRIES",
            [0x80000011] = "DEVICE BUSY",
            [0xC0000001] = "UNSUCCESSFUL",
            [0xC0000002] = "NOT IMPLEMENTED",
            [0xC0000003] = "INVALID INFO CLASS",
            [0xC0000008] = "INVALID HANDLE",
            [0xC000000D] = "INVALID PARAMETER",
            [0xC000000F] = "NO SUCH FILE",
            [0xC0000010] = "INVALID DEVICE REQUEST",
            [0xC0000011] = "END OF FILE",
            [0xC0000022] = "ACCESS DENIED",
            [0xC0000023] = "BUFFER TOO SMALL",
            [0xC0000024] = "OBJECT TYPE MISMATCH",
            [0xC0000033] = "NAME INVALID",
            [0xC0000034] = "NAME NOT FOUND",
            [0xC0000035] = "NAME COLLISION",
            [0xC000003A] = "PATH NOT FOUND",
            [0xC000003B] = "PATH SYNTAX BAD",
            [0xC0000043] = "SHARING VIOLATION",
            [0xC0000054] = "FILE LOCK CONFLICT",
            [0xC0000056] = "DELETE PENDING",
            [0xC0000061] = "PRIVILEGE NOT HELD",
            [0xC000007F] = "DISK FULL",
            [0xC00000BA] = "IS DIRECTORY",
            [0xC00000BB] = "NOT SUPPORTED",
            [0xC00000C3] = "INVALID NETWORK RESPONSE",
            [0xC00000CC] = "BAD NETWORK NAME",
            [0xC0000101] = "DIRECTORY NOT EMPTY",
            [0xC0000103] = "NOT A DIRECTORY",
            [0xC0000120] = "CANCELLED",
            [0xC0000121] = "CANNOT DELETE",
            [0xC0000123] = "FILE DELETED",
            [0xC0000128] = "FILE CLOSED",
            [0xC0000184] = "INVALID DEVICE STATE",
            [0xC0000225] = "NOT FOUND",
            [0xC0000236] = "CONNECTION REFUSED",
            [0xC000023A] = "CONNECTION INVALID",
            [0xC0000241] = "CONNECTION ABORTED",
            [0xC000026E] = "VOLUME DISMOUNTED",
            [0xC0000275] = "NOT A REPARSE POINT",
            [0xC0000279] = "IO REPARSE TAG NOT HANDLED",
            [0xC00002F0] = "OBJECTID NOT FOUND",
            [0xC0000427] = "FILE NOT AVAILABLE",
            [0xC0000467] = "FILE NOT AVAILABLE",
            [0xC000046F] = "CLOUD FILE PROVIDER NOT RUNNING",
            [0xC000CF00] = "CLOUD FILE NOT SUPPORTED",
        };

        public static string ToText(uint status)
        {
            if (Names.TryGetValue(status, out var s)) return s;
            return "0x" + status.ToString("X8");
        }

        public static bool IsFailure(uint status) => (status & 0xC0000000) == 0xC0000000;
    }

    internal static class Format
    {
        public static string Hex(ulong v) => "0x" + v.ToString("x");
    }
}
