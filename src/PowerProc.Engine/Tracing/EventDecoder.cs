using System;
using System.Collections.Generic;
using System.Net;
using System.Text;

namespace PowerProc.Tracing
{
    /// <summary>A decoded ETW event: header fields plus named properties from the provider's schema.</summary>
    public sealed class EtwEvent
    {
        public DateTime TimeStamp { get; internal set; }
        public Guid ProviderId { get; internal set; }
        public string ProviderName { get; internal set; }
        public int EventId { get; internal set; }
        public int Version { get; internal set; }
        public int Opcode { get; internal set; }
        public int Task { get; internal set; }
        public int Level { get; internal set; }
        public ulong Keywords { get; internal set; }
        public string TaskName { get; internal set; }
        public string OpcodeName { get; internal set; }
        public string EventName { get; internal set; }
        public int ProcessId { get; internal set; }
        public int ThreadId { get; internal set; }
        public string ProcessName { get; set; }
        /// <summary>Return addresses captured by ETW with the event (innermost first), when stacks were enabled.</summary>
        public ulong[] Stack { get; internal set; }

        internal EventSchema Schema;
        internal object[] Values;
        internal int ValueCount;

        public bool Has(string name) => Schema != null && Schema.Index.TryGetValue(name, out int i) && i < ValueCount;

        public object Get(string name)
        {
            if (Schema == null || !Schema.Index.TryGetValue(name, out int i) || i >= ValueCount) return null;
            return Values[i];
        }

        public string GetString(string name) => Get(name) as string;

        public ulong GetUInt64(string name, ulong fallback = 0) => ToUInt64(Get(name), fallback);

        public long GetInt64(string name, long fallback = 0) => unchecked((long)ToUInt64(Get(name), unchecked((ulong)fallback)));

        internal static ulong ToUInt64(object v, ulong fallback = 0) => v switch
        {
            byte b => b,
            sbyte sb => unchecked((ulong)sb),
            ushort us => us,
            short s => unchecked((ulong)s),
            uint ui => ui,
            int i => unchecked((ulong)i),
            ulong ul => ul,
            long l => unchecked((ulong)l),
            bool bo => bo ? 1UL : 0UL,
            _ => fallback,
        };

        /// <summary>Top-level properties in schema order.</summary>
        public IEnumerable<KeyValuePair<string, object>> Properties
        {
            get
            {
                if (Schema == null) yield break;
                int n = Math.Min(Schema.TopLevelCount, ValueCount);
                for (int i = 0; i < n; i++) yield return new KeyValuePair<string, object>(Schema.Names[i], Values[i]);
            }
        }

        public string PropertiesText
        {
            get
            {
                var sb = new StringBuilder();
                foreach (var kv in Properties)
                {
                    if (sb.Length > 0) sb.Append(", ");
                    sb.Append(kv.Key).Append('=').Append(EventDecoder.FormatValue(kv.Value));
                }
                return sb.ToString();
            }
        }
    }

    internal sealed class EventSchema
    {
        public string ProviderName, TaskName, OpcodeName, EventName;
        public string[] Names;
        public int[] Flags;
        public ushort[] InTypes, OutTypes;
        public ushort[] CountOrIndex, LengthOrIndex;
        public ushort[] StructStart, StructCount;
        public int TopLevelCount;
        public bool IsTraceLogging;
        public Dictionary<string, int> Index;
    }

    /// <summary>Decodes event payloads with the TDH schema API, caching schemas per event type.</summary>
    internal sealed unsafe class EventDecoder
    {
        private const int PropertyStruct = 0x1, PropertyParamLength = 0x2, PropertyParamCount = 0x4;
        private const int PropertyParamFixedLength = 0x10, PropertyParamFixedCount = 0x20;

        private readonly Dictionary<(Guid, ushort, byte, byte), EventSchema> _cache = new Dictionary<(Guid, ushort, byte, byte), EventSchema>();
        private byte[] _infoBuffer = new byte[8192];
        private static readonly EventSchema NoSchema = new EventSchema { Names = Array.Empty<string>(), Index = new Dictionary<string, int>() };

        public EtwEvent Decode(EVENT_RECORD* r)
        {
            ref var h = ref r->EventHeader;
            var ev = new EtwEvent
            {
                TimeStamp = DateTime.FromFileTime(h.TimeStamp),
                ProviderId = h.ProviderId,
                EventId = h.EventDescriptor.Id,
                Version = h.EventDescriptor.Version,
                Opcode = h.EventDescriptor.Opcode,
                Task = h.EventDescriptor.Task,
                Level = h.EventDescriptor.Level,
                Keywords = h.EventDescriptor.Keyword,
                ProcessId = h.ProcessId,
                ThreadId = h.ThreadId,
            };
            if (r->ExtendedDataCount > 0) ev.Stack = ReadStack(r);

            if ((h.Flags & Etw.EVENT_HEADER_FLAG_STRING_ONLY) != 0)
            {
                ev.Schema = StringOnlySchema;
                ev.Values = new object[] { new string((char*)r->UserData, 0, r->UserDataLength / 2).TrimEnd('\0') };
                ev.ValueCount = 1;
                return ev;
            }

            var schema = GetSchema(r);
            ev.Schema = schema;
            ev.ProviderName = schema.ProviderName;
            ev.TaskName = schema.TaskName;
            ev.OpcodeName = schema.OpcodeName;
            ev.EventName = schema.EventName;
            if (schema.Names.Length == 0) return ev;

            ev.Values = new object[schema.Names.Length];
            var numeric = new ulong[schema.Names.Length];
            byte* p = (byte*)r->UserData;
            byte* end = p + r->UserDataLength;
            int ptrSize = (h.Flags & Etw.EVENT_HEADER_FLAG_32_BIT_HEADER) != 0 ? 4 : 8;
            int decoded = 0;
            for (int i = 0; i < schema.TopLevelCount; i++)
            {
                if (!ReadProperty(schema, i, ref p, end, ptrSize, ev.Values, numeric)) break;
                decoded = i + 1;
            }
            ev.ValueCount = decoded;
            return ev;
        }

        private static readonly EventSchema StringOnlySchema = new EventSchema
        {
            Names = new[] { "Message" },
            TopLevelCount = 1,
            Index = new Dictionary<string, int> { ["Message"] = 0 },
        };

        private EventSchema GetSchema(EVENT_RECORD* r)
        {
            ref var d = ref r->EventHeader.EventDescriptor;
            var key = (r->EventHeader.ProviderId, d.Id, d.Version, d.Opcode);
            if (_cache.TryGetValue(key, out var cached)) return cached;
            var schema = LoadSchema(r);
            // TraceLogging events describe themselves; their layout can differ per event with the same ID.
            if (!schema.IsTraceLogging) _cache[key] = schema;
            return schema;
        }

        private EventSchema LoadSchema(EVENT_RECORD* r)
        {
            uint size = (uint)_infoBuffer.Length;
            int err;
            fixed (byte* b = _infoBuffer) err = Etw.TdhGetEventInformation(r, 0, IntPtr.Zero, b, ref size);
            if (err == Etw.ERROR_INSUFFICIENT_BUFFER)
            {
                _infoBuffer = new byte[size + 1024];
                fixed (byte* b = _infoBuffer) err = Etw.TdhGetEventInformation(r, 0, IntPtr.Zero, b, ref size);
            }
            if (err != 0) return NoSchema;

            fixed (byte* infoPinned = _infoBuffer)
            {
                byte* info = infoPinned;
                int decodingSource = *(int*)(info + 48);
                uint count = *(uint*)(info + 100);
                uint top = *(uint*)(info + 104);
                var s = new EventSchema
                {
                    ProviderName = Str(info, *(int*)(info + 52)),
                    TaskName = Str(info, *(int*)(info + 68)),
                    OpcodeName = Str(info, *(int*)(info + 72)),
                    EventName = Str(info, *(int*)(info + 92)),
                    IsTraceLogging = decodingSource == 3,
                    TopLevelCount = (int)top,
                    Names = new string[count],
                    Flags = new int[count],
                    InTypes = new ushort[count],
                    OutTypes = new ushort[count],
                    CountOrIndex = new ushort[count],
                    LengthOrIndex = new ushort[count],
                    StructStart = new ushort[count],
                    StructCount = new ushort[count],
                    Index = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase),
                };
                for (int i = 0; i < count; i++)
                {
                    byte* e = info + 112 + i * 24;
                    s.Flags[i] = *(int*)e;
                    s.Names[i] = Str(info, *(int*)(e + 4)) ?? ("Property" + i);
                    if ((s.Flags[i] & PropertyStruct) != 0)
                    {
                        s.StructStart[i] = *(ushort*)(e + 8);
                        s.StructCount[i] = *(ushort*)(e + 10);
                    }
                    else
                    {
                        s.InTypes[i] = *(ushort*)(e + 8);
                        s.OutTypes[i] = *(ushort*)(e + 10);
                    }
                    s.CountOrIndex[i] = *(ushort*)(e + 16);
                    s.LengthOrIndex[i] = *(ushort*)(e + 18);
                    if (i < top && !s.Index.ContainsKey(s.Names[i])) s.Index[s.Names[i]] = i;
                }
                return s;
            }
        }

        private static string Str(byte* info, int offset) => offset == 0 ? null : new string((char*)(info + offset)).Trim();

        private static bool ReadProperty(EventSchema s, int i, ref byte* p, byte* end, int ptrSize, object[] values, ulong[] numeric)
        {
            int flags = s.Flags[i];
            int count = 1;
            if ((flags & PropertyParamCount) != 0) count = (int)numeric[s.CountOrIndex[i]];
            else if (s.CountOrIndex[i] > 1 || (flags & PropertyParamFixedCount) != 0) count = s.CountOrIndex[i];
            int length = (flags & PropertyParamLength) != 0 ? (int)numeric[s.LengthOrIndex[i]] : s.LengthOrIndex[i];
            bool isArray = count != 1 || (flags & (PropertyParamCount | PropertyParamFixedCount)) != 0;
            if (count < 0 || count > 65535) return false;

            if ((flags & PropertyStruct) != 0)
            {
                var items = new object[count];
                for (int c = 0; c < count; c++)
                {
                    var dict = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
                    for (int m = s.StructStart[i]; m < s.StructStart[i] + s.StructCount[i]; m++)
                    {
                        if (!ReadProperty(s, m, ref p, end, ptrSize, values, numeric)) return false;
                        dict[s.Names[m]] = values[m];
                    }
                    items[c] = dict;
                }
                values[i] = isArray ? items : (count == 1 ? items[0] : null);
                return true;
            }

            ushort inType = s.InTypes[i], outType = s.OutTypes[i];
            if (isArray)
            {
                if (inType == 4 /* UINT8 */ || inType == 3)
                {
                    if (p + count > end) return false;
                    values[i] = new ReadOnlySpan<byte>(p, count).ToArray();
                    p += count;
                    return true;
                }
                var items = new object[count];
                for (int c = 0; c < count; c++)
                {
                    if (!ReadScalar(inType, outType, length, ptrSize, ref p, end, out items[c], out _)) return false;
                }
                values[i] = items;
                return true;
            }

            if (!ReadScalar(inType, outType, length, ptrSize, ref p, end, out var value, out ulong num)) return false;
            values[i] = value;
            numeric[i] = num;
            return true;
        }

        private static bool ReadScalar(ushort inType, ushort outType, int length, int ptrSize, ref byte* p, byte* end, out object value, out ulong num)
        {
            value = null;
            num = 0;
            long avail = end - p;
            switch (inType)
            {
                case 1: // UNICODESTRING
                {
                    if (length > 0)
                    {
                        int chars = (int)Math.Min(length, avail / 2);
                        value = new string((char*)p, 0, chars).TrimEnd('\0');
                        p += chars * 2;
                    }
                    else
                    {
                        char* c = (char*)p;
                        long max = avail / 2;
                        int n = 0;
                        while (n < max && c[n] != 0) n++;
                        value = new string(c, 0, n);
                        p += Math.Min((n + 1) * 2, avail);
                    }
                    return true;
                }
                case 2: // ANSISTRING
                {
                    int n;
                    if (length > 0) n = (int)Math.Min(length, avail);
                    else
                    {
                        n = 0;
                        while (n < avail && p[n] != 0) n++;
                    }
                    value = Encoding.UTF8.GetString(p, n).TrimEnd('\0');
                    p += length > 0 ? n : Math.Min(n + 1, avail);
                    return true;
                }
                case 3: if (avail < 1) return false; value = *(sbyte*)p; num = unchecked((ulong)*(sbyte*)p); p += 1; return true;
                case 4: if (avail < 1) return false; value = *p; num = *p; p += 1; return true;
                case 5: if (avail < 2) return false; value = *(short*)p; num = unchecked((ulong)*(short*)p); p += 2; return true;
                case 6: // UINT16
                {
                    if (avail < 2) return false;
                    ushort v = *(ushort*)p;
                    if (outType == 22) v = (ushort)((v >> 8) | (v << 8)); // PORT: network byte order
                    value = v; num = v; p += 2;
                    return true;
                }
                case 7: if (avail < 4) return false; value = *(int*)p; num = unchecked((ulong)*(int*)p); p += 4; return true;
                case 8: // UINT32
                case 20: // HEXINT32
                {
                    if (avail < 4) return false;
                    uint v = *(uint*)p;
                    value = outType == 23 ? new IPAddress(v) : (object)v;
                    num = v; p += 4;
                    return true;
                }
                case 9: if (avail < 8) return false; value = *(long*)p; num = *(ulong*)p; p += 8; return true;
                case 10: // UINT64
                case 21: // HEXINT64
                    if (avail < 8) return false; value = *(ulong*)p; num = *(ulong*)p; p += 8; return true;
                case 11: if (avail < 4) return false; value = *(float*)p; p += 4; return true;
                case 12: if (avail < 8) return false; value = *(double*)p; p += 8; return true;
                case 13: if (avail < 4) return false; value = *(int*)p != 0; num = *(uint*)p; p += 4; return true;
                case 14: // BINARY
                {
                    int n = (int)Math.Min(length, avail);
                    if (outType == 24 && n == 16) value = new IPAddress(new ReadOnlySpan<byte>(p, 16));
                    else if (outType == 25) value = ParseSockAddr(p, n);
                    else value = new ReadOnlySpan<byte>(p, n).ToArray();
                    p += n;
                    return true;
                }
                case 15: if (avail < 16) return false; value = *(Guid*)p; p += 16; return true;
                case 16: // POINTER
                {
                    if (avail < ptrSize) return false;
                    ulong v = ptrSize == 8 ? *(ulong*)p : *(uint*)p;
                    value = v; num = v; p += ptrSize;
                    return true;
                }
                case 17: // FILETIME
                {
                    if (avail < 8) return false;
                    long ft = *(long*)p;
                    value = ft > 0 && ft < DateTime.MaxValue.ToFileTimeUtc() ? DateTime.FromFileTime(ft) : (object)ft;
                    p += 8;
                    return true;
                }
                case 18: // SYSTEMTIME
                {
                    if (avail < 16) return false;
                    ushort* st = (ushort*)p;
                    try { value = new DateTime(st[0], st[1], st[3], st[4], st[5], st[6], st[7]); } catch { value = null; }
                    p += 16;
                    return true;
                }
                case 19: // SID
                {
                    if (avail < 8) return false;
                    int n = 8 + 4 * p[1];
                    if (n > avail) return false;
                    value = Native.SidHelper.ToSddl((IntPtr)p);
                    p += n;
                    return true;
                }
                case 310: // WBEMSID: TOKEN_USER (SID pointer + attributes) then the SID itself
                {
                    int skip = ptrSize * 2;
                    if (avail < skip + 8) return false;
                    byte* sid = p + skip;
                    int n = 8 + 4 * sid[1];
                    if (skip + n > avail) return false;
                    value = Native.SidHelper.ToSddl((IntPtr)sid);
                    p += skip + n;
                    return true;
                }
                case 22:  // MANIFEST_COUNTEDSTRING
                case 300: // COUNTEDSTRING
                case 302: // REVERSEDCOUNTEDSTRING
                {
                    if (avail < 2) return false;
                    int bytes = *(ushort*)p;
                    if (inType == 302) bytes = ((bytes & 0xFF) << 8) | (bytes >> 8);
                    p += 2;
                    bytes = (int)Math.Min(bytes, end - p);
                    value = new string((char*)p, 0, bytes / 2);
                    p += bytes;
                    return true;
                }
                case 23:  // MANIFEST_COUNTEDANSISTRING
                case 301: // COUNTEDANSISTRING
                case 303: // REVERSEDCOUNTEDANSISTRING
                {
                    if (avail < 2) return false;
                    int bytes = *(ushort*)p;
                    if (inType == 303) bytes = ((bytes & 0xFF) << 8) | (bytes >> 8);
                    p += 2;
                    bytes = (int)Math.Min(bytes, end - p);
                    value = Encoding.UTF8.GetString(p, bytes);
                    p += bytes;
                    return true;
                }
                case 25: // MANIFEST_COUNTEDBINARY
                {
                    if (avail < 2) return false;
                    int bytes = (int)Math.Min(*(ushort*)p, avail - 2);
                    value = new ReadOnlySpan<byte>(p + 2, bytes).ToArray();
                    p += 2 + bytes;
                    return true;
                }
                case 304: // NONNULLTERMINATEDSTRING
                    value = new string((char*)p, 0, (int)(avail / 2)); p = end; return true;
                case 305: // NONNULLTERMINATEDANSISTRING
                    value = Encoding.UTF8.GetString(p, (int)avail); p = end; return true;
                case 306: if (avail < 2) return false; value = *(char*)p; p += 2; return true;
                case 307: if (avail < 1) return false; value = (char)*p; p += 1; return true;
                case 308: // SIZET
                {
                    if (avail < ptrSize) return false;
                    ulong v = ptrSize == 8 ? *(ulong*)p : *(uint*)p;
                    value = v; num = v; p += ptrSize;
                    return true;
                }
                case 309: // HEXDUMP
                {
                    if (avail < 4) return false;
                    int n = (int)Math.Min(*(uint*)p, avail - 4);
                    value = new ReadOnlySpan<byte>(p + 4, n).ToArray();
                    p += 4 + n;
                    return true;
                }
                default:
                    return false;
            }
        }

        private static object ParseSockAddr(byte* p, int n)
        {
            if (n < 2) return null;
            ushort family = *(ushort*)p;
            int port = n >= 4 ? (p[2] << 8) | p[3] : 0;
            if (family == 2 && n >= 8) return new IPEndPoint(new IPAddress(*(uint*)(p + 4)), port);
            if (family == 23 && n >= 24) return new IPEndPoint(new IPAddress(new ReadOnlySpan<byte>(p + 8, 16)), port);
            return new ReadOnlySpan<byte>(p, n).ToArray();
        }

        /// <summary>The call stack ETW attached to the event (EVENT_ENABLE_PROPERTY_STACK_TRACE), or null.</summary>
        internal static ulong[] ReadStack(EVENT_RECORD* r)
        {
            var items = (EVENT_HEADER_EXTENDED_DATA_ITEM*)r->ExtendedData;
            for (int i = 0; i < r->ExtendedDataCount; i++)
            {
                var it = items[i];
                if (it.ExtType == Etw.EVENT_HEADER_EXT_TYPE_STACK_TRACE64 && it.DataSize > 8)
                {
                    int n = (it.DataSize - 8) / 8; // ULONG64 MatchId, then the addresses
                    var frames = new ulong[n];
                    ulong* a = (ulong*)(it.DataPtr + 8);
                    for (int j = 0; j < n; j++) frames[j] = a[j];
                    return frames;
                }
                if (it.ExtType == Etw.EVENT_HEADER_EXT_TYPE_STACK_TRACE32 && it.DataSize > 8)
                {
                    int n = (it.DataSize - 8) / 4;
                    var frames = new ulong[n];
                    uint* a = (uint*)(it.DataPtr + 8);
                    for (int j = 0; j < n; j++) frames[j] = a[j];
                    return frames;
                }
            }
            return null;
        }

        public static string FormatValue(object v) => v switch
        {
            null => "",
            string s => s,
            byte[] b => b.Length <= 32 ? BitConverter.ToString(b) : BitConverter.ToString(b, 0, 32) + $"... ({b.Length} bytes)",
            ulong ul => ul > 0xFFFFFF ? "0x" + ul.ToString("x") : ul.ToString(),
            object[] arr => "[" + string.Join(", ", Array.ConvertAll(arr, FormatValue)) + "]",
            Dictionary<string, object> d => "{" + string.Join(", ", System.Linq.Enumerable.Select(d, kv => kv.Key + "=" + FormatValue(kv.Value))) + "}",
            DateTime dt => dt.ToString("yyyy-MM-dd HH:mm:ss.fff"),
            _ => v.ToString(),
        };
    }
}
