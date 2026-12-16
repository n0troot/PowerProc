using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Net;
using System.Threading.Tasks;
using PowerProc.Native;

namespace PowerProc
{
    public sealed class ConnectionInfo
    {
        public string Protocol { get; internal set; }
        public IPAddress LocalAddress { get; internal set; }
        public int LocalPort { get; internal set; }
        public IPAddress RemoteAddress { get; internal set; }
        public int RemotePort { get; internal set; }
        public string State { get; internal set; }
        public int ProcessId { get; internal set; }
        public string ProcessName { get; set; }
        public string RemoteHost { get; set; }
        public string Local => Endpoint(LocalAddress, LocalPort);
        public string Remote => RemoteAddress == null ? "*" : Endpoint(RemoteAddress, RemotePort);
        public string Key => $"{Protocol}|{Local}|{Remote}|{ProcessId}";

        internal static string Endpoint(IPAddress a, int port)
        {
            if (a == null) return "*:" + port;
            return a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? $"[{a}]:{port}" : $"{a}:{port}";
        }
    }

    public static unsafe class NetworkQuery
    {
        private static readonly string[] TcpStates =
        {
            "Unknown", "Closed", "Listen", "SynSent", "SynReceived", "Established", "FinWait1", "FinWait2",
            "CloseWait", "Closing", "LastAck", "TimeWait", "DeleteTcb",
        };

        private static int Port(uint raw) => (int)(((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF));

        private static byte[] Fetch(bool tcp, int af)
        {
            int size = 64 * 1024;
            for (int attempt = 0; attempt < 6; attempt++)
            {
                var buf = new byte[size];
                uint err;
                fixed (byte* p = buf)
                {
                    err = tcp
                        ? IpHlp.GetExtendedTcpTable(p, ref size, true, af, IpHlp.TCP_TABLE_OWNER_PID_ALL, 0)
                        : IpHlp.GetExtendedUdpTable(p, ref size, true, af, IpHlp.UDP_TABLE_OWNER_PID, 0);
                }
                if (err == 0) return buf;
                if (err != 122) return null; // ERROR_INSUFFICIENT_BUFFER → size was updated, retry
                size += 16 * 1024;
            }
            return null;
        }

        public static List<ConnectionInfo> GetConnections(bool tcp = true, bool udp = true)
        {
            var list = new List<ConnectionInfo>(256);
            if (tcp)
            {
                var b4 = Fetch(true, IpHlp.AF_INET);
                if (b4 != null) fixed (byte* p = b4)
                {
                    uint n = *(uint*)p;
                    uint* row = (uint*)(p + 4);
                    for (int i = 0; i < n; i++, row += 6)
                    {
                        list.Add(new ConnectionInfo
                        {
                            Protocol = "TCP",
                            State = row[0] < TcpStates.Length ? TcpStates[row[0]] : row[0].ToString(),
                            LocalAddress = new IPAddress(row[1]),
                            LocalPort = Port(row[2]),
                            RemoteAddress = row[0] == 2 ? null : new IPAddress(row[3]),
                            RemotePort = row[0] == 2 ? 0 : Port(row[4]),
                            ProcessId = (int)row[5],
                        });
                    }
                }
                var b6 = Fetch(true, IpHlp.AF_INET6);
                if (b6 != null) fixed (byte* p = b6)
                {
                    uint n = *(uint*)p;
                    byte* row = p + 4;
                    for (int i = 0; i < n; i++, row += 56)
                    {
                        uint state = *(uint*)(row + 48);
                        list.Add(new ConnectionInfo
                        {
                            Protocol = "TCPv6",
                            LocalAddress = new IPAddress(new ReadOnlySpan<byte>(row, 16), *(uint*)(row + 16)),
                            LocalPort = Port(*(uint*)(row + 20)),
                            RemoteAddress = state == 2 ? null : new IPAddress(new ReadOnlySpan<byte>(row + 24, 16), *(uint*)(row + 40)),
                            RemotePort = state == 2 ? 0 : Port(*(uint*)(row + 44)),
                            State = state < TcpStates.Length ? TcpStates[state] : state.ToString(),
                            ProcessId = (int)*(uint*)(row + 52),
                        });
                    }
                }
            }
            if (udp)
            {
                var b4 = Fetch(false, IpHlp.AF_INET);
                if (b4 != null) fixed (byte* p = b4)
                {
                    uint n = *(uint*)p;
                    uint* row = (uint*)(p + 4);
                    for (int i = 0; i < n; i++, row += 3)
                    {
                        list.Add(new ConnectionInfo
                        {
                            Protocol = "UDP", State = "",
                            LocalAddress = new IPAddress(row[0]),
                            LocalPort = Port(row[1]),
                            ProcessId = (int)row[2],
                        });
                    }
                }
                var b6 = Fetch(false, IpHlp.AF_INET6);
                if (b6 != null) fixed (byte* p = b6)
                {
                    uint n = *(uint*)p;
                    byte* row = p + 4;
                    for (int i = 0; i < n; i++, row += 28)
                    {
                        list.Add(new ConnectionInfo
                        {
                            Protocol = "UDPv6", State = "",
                            LocalAddress = new IPAddress(new ReadOnlySpan<byte>(row, 16), *(uint*)(row + 16)),
                            LocalPort = Port(*(uint*)(row + 20)),
                            ProcessId = (int)*(uint*)(row + 24),
                        });
                    }
                }
            }
            return list;
        }
    }

    /// <summary>
    /// IP → host name. Names seen in DNS answers (from the activity tracer) win; otherwise
    /// a reverse lookup runs in the background and the result shows up on a later refresh.
    /// </summary>
    public static class HostNames
    {
        private static readonly ConcurrentDictionary<string, string> Observed = new ConcurrentDictionary<string, string>();
        private static readonly ConcurrentDictionary<string, string> Reverse = new ConcurrentDictionary<string, string>();
        private static readonly ConcurrentDictionary<string, byte> Pending = new ConcurrentDictionary<string, byte>();

        /// <summary>Every name learned so far (from DNS events and reverse lookups), by IP address.</summary>
        public static Dictionary<string, string> Export()
        {
            var d = new Dictionary<string, string>();
            foreach (var kv in Reverse) if (kv.Value.Length > 0) d[kv.Key] = kv.Value;
            foreach (var kv in Observed) d[kv.Key] = kv.Value;
            return d;
        }

        public static void Observe(string ip, string name)
        {
            if (string.IsNullOrEmpty(ip) || string.IsNullOrEmpty(name)) return;
            Observed[ip] = name.TrimEnd('.');
        }

        /// <summary>Returns a known name or null, kicking off a reverse lookup when <paramref name="lookup"/> is set.</summary>
        public static string Get(IPAddress address, bool lookup = true)
        {
            if (address == null) return null;
            if (IPAddress.IsLoopback(address)) return "localhost";
            if (address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any)) return null;
            string ip = address.IsIPv4MappedToIPv6 ? address.MapToIPv4().ToString() : address.ToString();
            if (Observed.TryGetValue(ip, out var n)) return n;
            if (Reverse.TryGetValue(ip, out n)) return n.Length == 0 ? null : n;
            if (lookup && Pending.TryAdd(ip, 0))
            {
                Task.Run(async () =>
                {
                    string result = string.Empty;
                    try
                    {
                        var lookupTask = Dns.GetHostEntryAsync(address);
                        if (await Task.WhenAny(lookupTask, Task.Delay(3000)).ConfigureAwait(false) == lookupTask)
                        {
                            var entry = await lookupTask.ConfigureAwait(false);
                            if (!string.IsNullOrEmpty(entry.HostName) && entry.HostName != ip) result = entry.HostName;
                        }
                    }
                    catch { }
                    Reverse[ip] = result;
                    Pending.TryRemove(ip, out _);
                });
            }
            return null;
        }
    }
}
