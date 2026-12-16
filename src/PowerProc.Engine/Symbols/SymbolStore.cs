using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Threading;

namespace PowerProc.Symbols
{
    /// <summary>Which PDBs PowerProc may fetch from a symbol server.</summary>
    public enum SymbolDownload
    {
        /// <summary>Never download; use PDBs already in a local cache, else exports.</summary>
        None,
        /// <summary>Only Windows and other Microsoft images (default): third-party module names never leave the machine.</summary>
        Microsoft,
        /// <summary>Any module with a PDB signature.</summary>
        All,
    }

    /// <summary>
    /// Finds PDBs by signature in local symbol caches and downloads missing ones from symbol servers
    /// (the Microsoft public server unless _NT_SYMBOL_PATH names others). The cache uses the standard
    /// symbol store layout (name.pdb\GUIDAGE\name.pdb), so other debuggers can share it.
    /// </summary>
    public static class SymbolStore
    {
        public const string MicrosoftServer = "https://msdl.microsoft.com/download/symbols";
        private static readonly TimeSpan RetryMissingAfter = TimeSpan.FromDays(1);
        private const long MaxDownloadBytes = 400L << 20;

        private static readonly object Lock = new object();
        private static readonly ConcurrentDictionary<string, string> Found = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private static readonly ConcurrentDictionary<string, byte> Queued = new ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase);
        private static readonly BlockingCollection<(PeImageInfo info, bool microsoft)> Queue = new BlockingCollection<(PeImageInfo, bool)>();
        private static Thread _worker;
        private static HttpClient _http;
        private static string[] _servers;
        private static string[] _caches;

        public static string CacheDirectory { get; set; } =
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "PowerProc", "Symbols");

        public static SymbolDownload DownloadPolicy { get; set; } = SymbolDownload.Microsoft;

        /// <summary>Downloads waiting or in progress.</summary>
        public static int PendingDownloads => Queued.Count;
        public static string LastError { get; private set; }
        /// <summary>Raised (on a background thread) when a queued download finishes, found or not.</summary>
        public static event Action<string> DownloadFinished;

        /// <summary>Symbol servers: from _NT_SYMBOL_PATH "srv*cache*url" entries, else the Microsoft server.</summary>
        public static IReadOnlyList<string> Servers
        {
            get { ParseSymbolPath(); return _servers; }
            set { lock (Lock) _servers = value == null ? null : new List<string>(value).ToArray(); }
        }

        private static void ParseSymbolPath()
        {
            if (_servers != null && _caches != null) return;
            lock (Lock)
            {
                var servers = new List<string>();
                var caches = new List<string>();
                string nt = Environment.GetEnvironmentVariable("_NT_SYMBOL_PATH") ?? "";
                foreach (var part in nt.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    if (part.StartsWith("srv*", StringComparison.OrdinalIgnoreCase) || part.StartsWith("symsrv*", StringComparison.OrdinalIgnoreCase))
                    {
                        foreach (var item in part.Split('*', StringSplitOptions.RemoveEmptyEntries))
                        {
                            if (item.Equals("srv", StringComparison.OrdinalIgnoreCase) || item.Equals("symsrv", StringComparison.OrdinalIgnoreCase) || item.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)) continue;
                            if (item.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || item.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) servers.Add(item.TrimEnd('/'));
                            else caches.Add(item);
                        }
                    }
                    else if (part.StartsWith("cache*", StringComparison.OrdinalIgnoreCase)) caches.Add(part.Substring(6));
                    else if (Directory.Exists(part)) caches.Add(part);
                }
                if (servers.Count == 0) servers.Add(MicrosoftServer);
                _servers ??= servers.ToArray();
                _caches = caches.ToArray();
            }
        }

        private static string StorePath(string root, PeImageInfo info) => Path.Combine(root, info.PdbName, info.PdbKey, info.PdbName);

        /// <summary>Looks for the PDB in the local caches only. Never blocks on the network.</summary>
        public static string FindLocal(PeImageInfo info)
        {
            if (info == null || !info.HasPdb) return null;
            string id = info.PdbName + "/" + info.PdbKey;
            if (Found.TryGetValue(id, out var hit)) return hit;
            ParseSymbolPath();
            foreach (var root in Roots())
            {
                string p = StorePath(root, info);
                if (File.Exists(p)) { Found[id] = p; return p; }
                string flat = Path.Combine(root, info.PdbName); // a plain folder of PDBs
                if (root != CacheDirectory && File.Exists(flat)) { Found[id] = flat; return flat; }
            }
            // A PDB next to the image (local builds).
            if (info.Path != null)
            {
                string side = Path.Combine(Path.GetDirectoryName(info.Path) ?? "", info.PdbName);
                if (File.Exists(side)) { Found[id] = side; return side; }
            }
            return null;
        }

        private static IEnumerable<string> Roots()
        {
            yield return CacheDirectory;
            foreach (var c in _caches) yield return c;
        }

        /// <summary>True when the policy lets this image's PDB be requested from a server.</summary>
        public static bool MayDownload(PeImageInfo info, bool microsoftImage)
        {
            if (info == null || !info.HasPdb) return false;
            return DownloadPolicy switch
            {
                SymbolDownload.All => true,
                SymbolDownload.Microsoft => microsoftImage,
                _ => false,
            };
        }

        private static string MissingMarker(PeImageInfo info) => Path.Combine(CacheDirectory, info.PdbName, info.PdbKey, ".missing");

        private static bool KnownMissing(PeImageInfo info)
        {
            try
            {
                var m = new FileInfo(MissingMarker(info));
                return m.Exists && DateTime.UtcNow - m.LastWriteTimeUtc < RetryMissingAfter;
            }
            catch { return false; }
        }

        /// <summary>
        /// Returns the local PDB path, downloading it first when allowed. With <paramref name="wait"/> false the
        /// download is queued in the background and null is returned until it lands.
        /// </summary>
        public static string GetPdb(PeImageInfo info, bool microsoftImage, bool wait)
        {
            string local = FindLocal(info);
            if (local != null || !MayDownload(info, microsoftImage) || KnownMissing(info)) return local;
            if (wait) return Download(info);
            string id = info.PdbName + "/" + info.PdbKey;
            if (Queued.TryAdd(id, 0))
            {
                Queue.Add((info, microsoftImage));
                EnsureWorker();
            }
            return null;
        }

        /// <summary>True when a background download for this PDB is queued or running.</summary>
        public static bool IsPending(PeImageInfo info) => info != null && info.HasPdb && Queued.ContainsKey(info.PdbName + "/" + info.PdbKey);

        private static void EnsureWorker()
        {
            lock (Lock)
            {
                if (_worker != null) return;
                _worker = new Thread(() =>
                {
                    foreach (var (info, _) in Queue.GetConsumingEnumerable())
                    {
                        string id = info.PdbName + "/" + info.PdbKey;
                        try { Download(info); } catch { }
                        Queued.TryRemove(id, out _);
                        try { DownloadFinished?.Invoke(id); } catch { }
                    }
                })
                { IsBackground = true, Name = "PowerProc symbol download" };
                _worker.Start();
            }
        }

        private static HttpClient Http
        {
            get
            {
                if (_http != null) return _http;
                lock (Lock)
                {
                    if (_http != null) return _http;
                    var handler = new HttpClientHandler
                    {
                        UseDefaultCredentials = true,
                        DefaultProxyCredentials = CredentialCache.DefaultCredentials,
                        AllowAutoRedirect = true,
                    };
                    var c = new HttpClient(handler) { Timeout = TimeSpan.FromMinutes(3) };
                    c.DefaultRequestHeaders.UserAgent.ParseAdd("Microsoft-Symbol-Server/10.0.0.0");
                    _http = c;
                    return c;
                }
            }
        }

        private static string Download(PeImageInfo info)
        {
            string local = FindLocal(info);
            if (local != null) return local;
            string target = StorePath(CacheDirectory, info);
            foreach (var server in Servers)
            {
                string url = $"{server}/{Uri.EscapeDataString(info.PdbName)}/{info.PdbKey}/{Uri.EscapeDataString(info.PdbName)}";
                try
                {
                    using var resp = Http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead).GetAwaiter().GetResult();
                    if (resp.StatusCode == HttpStatusCode.NotFound) continue;
                    if (!resp.IsSuccessStatusCode) { LastError = $"{url}: HTTP {(int)resp.StatusCode}"; continue; }
                    if (resp.Content.Headers.ContentLength > MaxDownloadBytes) { LastError = $"{info.PdbName} is larger than {MaxDownloadBytes >> 20} MB; skipped"; continue; }
                    Directory.CreateDirectory(Path.GetDirectoryName(target));
                    string tmp = target + "." + Guid.NewGuid().ToString("N") + ".tmp";
                    try
                    {
                        using (var src = resp.Content.ReadAsStream())
                        using (var dst = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                        {
                            var buf = new byte[81920];
                            long total = 0;
                            int n;
                            while ((n = src.Read(buf, 0, buf.Length)) > 0)
                            {
                                total += n;
                                if (total > MaxDownloadBytes) throw new IOException($"{info.PdbName} is larger than {MaxDownloadBytes >> 20} MB");
                                dst.Write(buf, 0, n);
                            }
                        }
                        if (!IsPdb(tmp)) { LastError = $"{url}: not a PDB (compressed or an error page)"; continue; }
                        File.Move(tmp, target, true);
                    }
                    finally
                    {
                        try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
                    }
                    Found[info.PdbName + "/" + info.PdbKey] = target;
                    return target;
                }
                catch (Exception ex)
                {
                    LastError = $"{info.PdbName}: {ex.GetBaseException().Message}";
                    return null; // network trouble: don't mark as missing, try again next time
                }
            }
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(target));
                File.WriteAllText(MissingMarker(info), DateTime.UtcNow.ToString("o"));
            }
            catch { }
            return null;
        }

        private static bool IsPdb(string path)
        {
            try
            {
                using var fs = File.OpenRead(path);
                var head = new byte[32];
                int n = fs.Read(head, 0, head.Length);
                string s = System.Text.Encoding.ASCII.GetString(head, 0, n);
                return s.StartsWith("Microsoft C/C++ MSF 7.00", StringComparison.Ordinal) || s.StartsWith("BSJB", StringComparison.Ordinal); // MSF or portable PDB
            }
            catch { return false; }
        }
    }
}
