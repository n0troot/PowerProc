using System;
using System.Collections.Generic;
using System.ComponentModel;
using PowerProc.Native;

namespace PowerProc
{
    /// <summary>
    /// One NtQuerySystemInformation call returns every process with its threads and counters.
    /// This is how System Informer enumerates processes; it is far cheaper than
    /// opening each process.
    /// </summary>
    internal static unsafe class SystemProcessQuery
    {
        private const int ProcessEntrySize = 256;
        private const int ThreadEntrySize = 80;
        private const int ExtendedThreadEntrySize = 136;

        private static readonly object Lock = new object();
        private static byte[] _buffer = new byte[2 * 1024 * 1024];
        private static bool _extendedBroken;

        public static List<ProcessInfo> Query()
        {
            lock (Lock)
            {
                if (!_extendedBroken)
                {
                    var result = QueryClass(Nt.SystemExtendedProcessInformation, ExtendedThreadEntrySize);
                    if (result != null) return result;
                    _extendedBroken = true;
                }
                return QueryClass(Nt.SystemProcessInformation, ThreadEntrySize);
            }
        }

        private static List<ProcessInfo> QueryClass(int infoClass, int threadStride)
        {
            int status;
            while (true)
            {
                int needed;
                fixed (byte* p = _buffer) status = Nt.NtQuerySystemInformation(infoClass, p, _buffer.Length, out needed);
                if (status == Nt.STATUS_INFO_LENGTH_MISMATCH || status == Nt.STATUS_BUFFER_TOO_SMALL)
                {
                    _buffer = new byte[Math.Max(needed + 256 * 1024, _buffer.Length * 2)];
                    continue;
                }
                break;
            }
            if (status != 0) throw new Win32Exception(Nt.RtlNtStatusToDosError(status));

            var list = new List<ProcessInfo>(512);
            fixed (byte* basePtr = _buffer)
            {
                int offset = 0;
                while (true)
                {
                    byte* e = basePtr + offset;
                    uint next = *(uint*)e;
                    int threadCount = (int)*(uint*)(e + 4);
                    var pi = new ProcessInfo
                    {
                        PrivateWorkingSet = *(long*)(e + 8),
                        HardFaults = *(uint*)(e + 16),
                        CycleTime = *(ulong*)(e + 24),
                        CreateTimeRaw = *(long*)(e + 32),
                        UserTime = TimeSpan.FromTicks(*(long*)(e + 40)),
                        KernelTime = TimeSpan.FromTicks(*(long*)(e + 48)),
                        Name = Nt.ReadUnicodeString(e + 56),
                        BasePriority = *(int*)(e + 72),
                        Id = (int)*(long*)(e + 80),
                        ParentId = (int)*(long*)(e + 88),
                        HandleCount = (int)*(uint*)(e + 96),
                        SessionId = (int)*(uint*)(e + 100),
                        VirtualSize = *(long*)(e + 120),
                        PageFaults = *(uint*)(e + 128),
                        PeakWorkingSet = *(long*)(e + 136),
                        WorkingSet = *(long*)(e + 144),
                        PagedPool = *(long*)(e + 160),
                        NonPagedPool = *(long*)(e + 176),
                        PrivateBytes = *(long*)(e + 184),
                        PeakPrivateBytes = *(long*)(e + 192),
                        ReadOperations = *(long*)(e + 208),
                        WriteOperations = *(long*)(e + 216),
                        OtherOperations = *(long*)(e + 224),
                        ReadBytes = *(long*)(e + 232),
                        WriteBytes = *(long*)(e + 240),
                        OtherBytes = *(long*)(e + 248),
                        ThreadCount = threadCount,
                    };
                    if (pi.Id == 0) pi.Name = "System Idle Process";
                    pi.StartTime = pi.CreateTimeRaw > 0 ? DateTime.FromFileTime(pi.CreateTimeRaw) : DateTime.MinValue;

                    var threads = new ThreadInfo[threadCount];
                    bool allSuspended = threadCount > 0;
                    byte* t = e + ProcessEntrySize;
                    for (int i = 0; i < threadCount; i++, t += threadStride)
                    {
                        int owner = (int)*(long*)(t + 40);
                        if (owner != pi.Id && infoClass == Nt.SystemExtendedProcessInformation)
                        {
                            return null; // layout mismatch: fall back to the basic class
                        }
                        int state = *(int*)(t + 68);
                        int wait = *(int*)(t + 72);
                        var ti = new ThreadInfo
                        {
                            KernelTime = TimeSpan.FromTicks(*(long*)t),
                            UserTime = TimeSpan.FromTicks(*(long*)(t + 8)),
                            CreateTimeRaw = *(long*)(t + 16),
                            StartAddress = *(ulong*)(t + 32),
                            ProcessId = owner,
                            Id = (int)*(long*)(t + 48),
                            Priority = *(int*)(t + 56),
                            BasePriority = *(int*)(t + 60),
                            ContextSwitches = *(uint*)(t + 64),
                            State = state >= 0 && state < (int)ThreadState.Unknown ? (ThreadState)state : ThreadState.Unknown,
                            WaitReason = wait >= 0 && wait < (int)WaitReason.Unknown ? (WaitReason)wait : WaitReason.Unknown,
                        };
                        if (threadStride == ExtendedThreadEntrySize)
                            ti.Win32StartAddress = *(ulong*)(t + 96);
                        else
                            ti.Win32StartAddress = ti.StartAddress;
                        ti.StartTime = ti.CreateTimeRaw > 0 ? DateTime.FromFileTime(ti.CreateTimeRaw) : DateTime.MinValue;
                        if (!(ti.State == ThreadState.Waiting && ti.WaitReason == WaitReason.Suspended)) allSuspended = false;
                        threads[i] = ti;
                    }
                    pi.Threads = threads;
                    // The System process and Idle have no user threads to "suspend".
                    pi.IsSuspended = allSuspended && pi.Id > 4;
                    list.Add(pi);

                    if (next == 0) break;
                    offset += (int)next;
                }
            }
            return list;
        }
    }
}
