using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Threading;

namespace PowerProc.Tracing
{
    public sealed class EtwProviderInfo
    {
        public string Name { get; internal set; }
        public Guid Id { get; internal set; }
        public string SchemaSource { get; internal set; }
        public override string ToString() => Name;
    }

    /// <summary>Registered ETW providers (manifest and MOF), looked up by name or GUID.</summary>
    public static unsafe class EtwProviders
    {
        private static List<EtwProviderInfo> _all;

        public static IReadOnlyList<EtwProviderInfo> GetAll()
        {
            if (_all != null) return _all;
            uint size = 0;
            Etw.TdhEnumerateProviders(null, ref size);
            var list = new List<EtwProviderInfo>();
            for (int attempt = 0; attempt < 4; attempt++)
            {
                var buf = new byte[size + 4096];
                size = (uint)buf.Length;
                fixed (byte* p = buf)
                {
                    int err = Etw.TdhEnumerateProviders(p, ref size);
                    if (err == Etw.ERROR_INSUFFICIENT_BUFFER) continue;
                    if (err != 0) throw new System.ComponentModel.Win32Exception(err);
                    uint count = *(uint*)p;
                    byte* e = p + 8;
                    for (int i = 0; i < count; i++, e += 24)
                    {
                        list.Add(new EtwProviderInfo
                        {
                            Id = *(Guid*)e,
                            SchemaSource = *(uint*)(e + 16) == 0 ? "Manifest" : "MOF",
                            Name = new string((char*)(p + *(uint*)(e + 20))),
                        });
                    }
                    break;
                }
            }
            list.Sort((a, b) => string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase));
            _all = list;
            return list;
        }

        public static EtwProviderInfo Find(string nameOrGuid)
        {
            if (Guid.TryParse(nameOrGuid, out var g))
            {
                foreach (var p in GetAll()) if (p.Id == g) return p;
                return new EtwProviderInfo { Id = g, Name = g.ToString(), SchemaSource = "Unknown" };
            }
            foreach (var p in GetAll())
                if (p.Name.Equals(nameOrGuid, StringComparison.OrdinalIgnoreCase)) return p;
            return null;
        }
    }

    /// <summary>
    /// Generic real-time trace of arbitrary providers. Events are decoded and queued;
    /// the consumer drains them with <see cref="TryTake"/>.
    /// </summary>
    public sealed unsafe class EtwTrace : IDisposable
    {
        private readonly BlockingCollection<EtwEvent> _queue;
        private readonly EventDecoder _decoder = new EventDecoder();
        private TraceSession _session;
        private long _received, _dropped;
        private readonly HashSet<int> _eventIds;
        private readonly int? _processId;

        public long EventsReceived => Interlocked.Read(ref _received);
        public long EventsDropped => Interlocked.Read(ref _dropped);
        public string SessionName => _session?.Name;
        public Exception Error => _session?.ProcessingError;

        public EtwTrace(IEnumerable<EtwProviderSpec> providers, IEnumerable<int> eventIds = null, int? processId = null, int capacity = 100_000)
        {
            _queue = new BlockingCollection<EtwEvent>(capacity);
            _eventIds = eventIds != null ? new HashSet<int>(eventIds) : null;
            if (_eventIds != null && _eventIds.Count == 0) _eventIds = null;
            _processId = processId;
            _session = TraceSession.Start(new List<EtwProviderSpec>(providers), OnRecord);
            _session.CaptureState();
        }

        private void OnRecord(EVENT_RECORD* r)
        {
            if (_eventIds != null && !_eventIds.Contains(r->EventHeader.EventDescriptor.Id)) return;
            if (_processId.HasValue && r->EventHeader.ProcessId != _processId.Value) return;
            var ev = _decoder.Decode(r);
            Interlocked.Increment(ref _received);
            if (!_queue.TryAdd(ev)) Interlocked.Increment(ref _dropped);
        }

        public bool TryTake(out EtwEvent ev, int timeoutMs) => _queue.TryTake(out ev, timeoutMs);

        public void Dispose()
        {
            _session?.Dispose();
            _session = null;
        }
    }

    public static class EtwSessions
    {
        public static List<TraceSessionInfo> List() => TraceSession.ListSessions();
        public static List<string> CleanupStale(bool includeOwnProcess = false) => TraceSession.CleanupStale(includeOwnProcess);
        public static void StopAllOwned() => TraceSession.StopAll();
    }
}
