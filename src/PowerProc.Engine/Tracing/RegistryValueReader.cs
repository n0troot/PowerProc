using System;
using System.Text;
using Microsoft.Win32;

namespace PowerProc.Tracing
{
    /// <summary>
    /// Reads a registry value right after a trace saw it being set. The kernel provider rarely includes
    /// the data, so this is the next best thing, and it can race: another write may land in between.
    /// </summary>
    internal static class RegistryValueReader
    {
        private const int MaxText = 160;

        /// <param name="kernelKeyPath">\REGISTRY\MACHINE\... or \REGISTRY\USER\...</param>
        public static string Read(string kernelKeyPath, string valueName)
        {
            if (string.IsNullOrEmpty(kernelKeyPath)) return null;
            RegistryKey root;
            string sub;
            if (kernelKeyPath.StartsWith(@"\REGISTRY\MACHINE", StringComparison.OrdinalIgnoreCase)) { root = Registry.LocalMachine; sub = kernelKeyPath.Substring(17); }
            else if (kernelKeyPath.StartsWith(@"\REGISTRY\USER", StringComparison.OrdinalIgnoreCase)) { root = Registry.Users; sub = kernelKeyPath.Substring(14); }
            else return null;
            sub = sub.TrimStart('\\');
            try
            {
                using var key = sub.Length == 0 ? root : root.OpenSubKey(sub, false);
                if (key == null) return null;
                object v = key.GetValue(string.IsNullOrEmpty(valueName) ? null : valueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                if (v == null) return null;
                return Shorten(v switch
                {
                    string s => s,
                    string[] ms => string.Join(" | ", ms),
                    byte[] b => BitConverter.ToString(b, 0, Math.Min(b.Length, 48)).Replace("-", " ") + (b.Length > 48 ? $" … ({b.Length} bytes)" : ""),
                    int i => $"{i} (0x{i:x})",
                    long l => $"{l} (0x{l:x})",
                    _ => v.ToString(),
                });
            }
            catch { return null; }
        }

        private static string Shorten(string s)
        {
            if (s == null) return null;
            var sb = new StringBuilder(Math.Min(s.Length, MaxText + 1));
            foreach (char c in s)
            {
                if (sb.Length >= MaxText) { sb.Append('…'); break; }
                sb.Append(char.IsControl(c) ? ' ' : c);
            }
            return sb.ToString();
        }
    }
}
