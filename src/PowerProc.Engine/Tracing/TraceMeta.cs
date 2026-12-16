using System;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;
using PowerProc.Symbols;

namespace PowerProc.Tracing
{
    /// <summary>
    /// What an .etl file can't carry on its own: the state at the moment tracing started. Names of
    /// processes, files and registry keys that were already open, module lists of running processes,
    /// PDB signatures of every module (so stacks resolve on another machine), host names and the drive
    /// letter map. Saved next to the trace as name.ppmeta.json.
    /// </summary>
    public sealed class TraceMeta
    {
        public const string Format = "PowerProc.TraceMeta";
        public const int CurrentVersion = 1;

        public int Version { get; set; } = CurrentVersion;
        public DateTime StartTime { get; set; }
        public DateTime StopTime { get; set; }
        public string Kinds { get; set; }
        public string Stacks { get; set; }
        public bool SystemLogger { get; set; }
        public string EngineVersion { get; set; }

        public sealed class Proc
        {
            public int Id, ParentId;
            public string Name, Path, CommandLine;
            public long CreateTime;
        }

        public sealed class Module
        {
            public ulong Base, Size;
            public string Path;
        }

        public sealed class Image
        {
            public string Path, PdbName;
            public Guid PdbGuid;
            public int PdbAge;
            public uint SizeOfImage, TimeDateStamp;
            public bool Microsoft;
        }

        public List<Proc> Processes { get; } = new List<Proc>();
        public Dictionary<ulong, string> FileObjects { get; } = new Dictionary<ulong, string>();
        public Dictionary<ulong, string> KeyObjects { get; } = new Dictionary<ulong, string>();
        public Dictionary<int, List<Module>> Modules { get; } = new Dictionary<int, List<Module>>();
        public List<Module> KernelModules { get; } = new List<Module>();
        public List<Image> Images { get; } = new List<Image>();
        public Dictionary<string, string> HostNames { get; } = new Dictionary<string, string>();
        public List<KeyValuePair<string, string>> Devices { get; } = new List<KeyValuePair<string, string>>();

        public static string PathFor(string etlPath) => Path.ChangeExtension(etlPath, ".ppmeta.json");

        public void Save(string path)
        {
            using var fs = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None);
            using var w = new Utf8JsonWriter(fs, new JsonWriterOptions { Indented = false });
            w.WriteStartObject();
            w.WriteString("format", Format);
            w.WriteNumber("version", Version);
            w.WriteString("engineVersion", EngineVersion);
            w.WriteString("startTime", StartTime.ToUniversalTime());
            w.WriteString("stopTime", StopTime.ToUniversalTime());
            w.WriteString("kinds", Kinds);
            w.WriteString("stacks", Stacks);
            w.WriteBoolean("systemLogger", SystemLogger);

            w.WriteStartArray("processes");
            foreach (var p in Processes)
            {
                w.WriteStartArray();
                w.WriteNumberValue(p.Id); w.WriteNumberValue(p.ParentId); w.WriteStringValue(p.Name); w.WriteStringValue(p.Path);
                w.WriteNumberValue(p.CreateTime); w.WriteStringValue(p.CommandLine);
                w.WriteEndArray();
            }
            w.WriteEndArray();

            void Objects(string name, Dictionary<ulong, string> d)
            {
                w.WriteStartArray(name);
                foreach (var kv in d) { w.WriteStartArray(); w.WriteNumberValue(kv.Key); w.WriteStringValue(kv.Value); w.WriteEndArray(); }
                w.WriteEndArray();
            }
            Objects("fileObjects", FileObjects);
            Objects("keyObjects", KeyObjects);

            void Mods(List<Module> list)
            {
                w.WriteStartArray();
                foreach (var m in list) { w.WriteStartArray(); w.WriteNumberValue(m.Base); w.WriteNumberValue(m.Size); w.WriteStringValue(m.Path); w.WriteEndArray(); }
                w.WriteEndArray();
            }
            w.WriteStartObject("modules");
            foreach (var kv in Modules) { w.WritePropertyName(kv.Key.ToString()); Mods(kv.Value); }
            w.WriteEndObject();
            w.WritePropertyName("kernelModules");
            Mods(KernelModules);

            w.WriteStartArray("images");
            foreach (var i in Images)
            {
                w.WriteStartArray();
                w.WriteStringValue(i.Path); w.WriteStringValue(i.PdbName); w.WriteStringValue(i.PdbName == null ? null : i.PdbGuid.ToString("N"));
                w.WriteNumberValue(i.PdbAge); w.WriteNumberValue(i.SizeOfImage); w.WriteNumberValue(i.TimeDateStamp); w.WriteBooleanValue(i.Microsoft);
                w.WriteEndArray();
            }
            w.WriteEndArray();

            w.WriteStartObject("hostNames");
            foreach (var kv in HostNames) w.WriteString(kv.Key, kv.Value);
            w.WriteEndObject();
            w.WriteStartArray("devices");
            foreach (var kv in Devices) { w.WriteStartArray(); w.WriteStringValue(kv.Key); w.WriteStringValue(kv.Value); w.WriteEndArray(); }
            w.WriteEndArray();
            w.WriteEndObject();
        }

        public static TraceMeta Load(string path)
        {
            using var fs = File.OpenRead(path);
            using var doc = JsonDocument.Parse(fs, new JsonDocumentOptions { MaxDepth = 16 });
            var r = doc.RootElement;
            if (!r.TryGetProperty("format", out var f) || f.GetString() != Format) throw new InvalidDataException($"{path} is not a PowerProc trace metadata file.");
            var m = new TraceMeta { Version = r.GetProperty("version").GetInt32() };
            if (m.Version > CurrentVersion) throw new InvalidDataException($"{path} was written by a newer PowerProc (format {m.Version}).");
            string Str(JsonElement e) => e.ValueKind == JsonValueKind.String ? e.GetString() : null;
            if (r.TryGetProperty("engineVersion", out var ev)) m.EngineVersion = Str(ev);
            if (r.TryGetProperty("startTime", out var st)) m.StartTime = st.GetDateTime().ToLocalTime();
            if (r.TryGetProperty("stopTime", out var sp)) m.StopTime = sp.GetDateTime().ToLocalTime();
            if (r.TryGetProperty("kinds", out var k)) m.Kinds = Str(k);
            if (r.TryGetProperty("stacks", out var sk)) m.Stacks = Str(sk);
            if (r.TryGetProperty("systemLogger", out var sl)) m.SystemLogger = sl.GetBoolean();
            foreach (var p in r.GetProperty("processes").EnumerateArray())
                m.Processes.Add(new Proc { Id = p[0].GetInt32(), ParentId = p[1].GetInt32(), Name = Str(p[2]), Path = Str(p[3]), CreateTime = p[4].GetInt64(), CommandLine = Str(p[5]) });
            foreach (var o in r.GetProperty("fileObjects").EnumerateArray()) m.FileObjects[o[0].GetUInt64()] = Str(o[1]);
            foreach (var o in r.GetProperty("keyObjects").EnumerateArray()) m.KeyObjects[o[0].GetUInt64()] = Str(o[1]);
            List<Module> Mods(JsonElement a)
            {
                var list = new List<Module>();
                foreach (var x in a.EnumerateArray()) list.Add(new Module { Base = x[0].GetUInt64(), Size = x[1].GetUInt64(), Path = Str(x[2]) });
                return list;
            }
            foreach (var p in r.GetProperty("modules").EnumerateObject()) m.Modules[int.Parse(p.Name)] = Mods(p.Value);
            m.KernelModules.AddRange(Mods(r.GetProperty("kernelModules")));
            foreach (var i in r.GetProperty("images").EnumerateArray())
            {
                var img = new Image { Path = Str(i[0]), PdbName = Str(i[1]), PdbAge = i[3].GetInt32(), SizeOfImage = i[4].GetUInt32(), TimeDateStamp = i[5].GetUInt32(), Microsoft = i[6].GetBoolean() };
                if (Str(i[2]) is string g) img.PdbGuid = Guid.ParseExact(g, "N");
                m.Images.Add(img);
            }
            foreach (var h in r.GetProperty("hostNames").EnumerateObject()) m.HostNames[h.Name] = h.Value.GetString();
            foreach (var d in r.GetProperty("devices").EnumerateArray()) m.Devices.Add(new KeyValuePair<string, string>(Str(d[0]), Str(d[1])));
            return m;
        }

        internal static Image FromPe(string path, PeImageInfo pe) => new Image
        {
            Path = path,
            PdbName = pe?.PdbName,
            PdbGuid = pe?.PdbGuid ?? Guid.Empty,
            PdbAge = pe?.PdbAge ?? 0,
            SizeOfImage = pe?.SizeOfImage ?? 0,
            TimeDateStamp = pe?.TimeDateStamp ?? 0,
            Microsoft = SymbolResolver.IsMicrosoftImage(path),
        };

        internal static PeImageInfo ToPe(Image i) => new PeImageInfo
        {
            Path = i.Path,
            PdbName = i.PdbName,
            PdbGuid = i.PdbGuid,
            PdbAge = i.PdbAge,
            SizeOfImage = i.SizeOfImage,
            TimeDateStamp = i.TimeDateStamp,
            Is64Bit = true,
        };
    }
}
