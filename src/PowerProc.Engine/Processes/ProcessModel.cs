using System;

namespace PowerProc
{
    public enum ThreadState
    {
        Initialized, Ready, Running, Standby, Terminated, Waiting, Transition, DeferredReady,
        GateWaitObsolete, WaitingForProcessInSwap, Unknown
    }

    public enum WaitReason
    {
        Executive, FreePage, PageIn, PoolAllocation, DelayExecution, Suspended, UserRequest,
        WrExecutive, WrFreePage, WrPageIn, WrPoolAllocation, WrDelayExecution, WrSuspended,
        WrUserRequest, WrEventPair, WrQueue, WrLpcReceive, WrLpcReply, WrVirtualMemory, WrPageOut,
        WrRendezvous, WrKeyedEvent, WrTerminated, WrProcessInSwap, WrCpuRateControl, WrCalloutStack,
        WrKernel, WrResource, WrPushLock, WrMutex, WrQuantumEnd, WrDispatchInt, WrPreempted,
        WrYieldExecution, WrFastMutex, WrGuardedMutex, WrRundown, WrAlertByThreadId, WrDeferredPreempt,
        WrPhysicalFault, WrIoRing, WrMdlCache, Unknown
    }

    public sealed class ThreadInfo
    {
        public int Id { get; internal set; }
        public int ProcessId { get; internal set; }
        public ThreadState State { get; internal set; }
        public WaitReason WaitReason { get; internal set; }
        public int Priority { get; internal set; }
        public int BasePriority { get; internal set; }
        public TimeSpan KernelTime { get; internal set; }
        public TimeSpan UserTime { get; internal set; }
        public TimeSpan TotalTime => KernelTime + UserTime;
        public DateTime StartTime { get; internal set; }
        public ulong StartAddress { get; internal set; }
        public ulong Win32StartAddress { get; internal set; }
        public uint ContextSwitches { get; internal set; }
        public double CpuPercent { get; internal set; }
        public uint ContextSwitchesPerSec { get; internal set; }
        /// <summary>module!+offset for <see cref="Win32StartAddress"/>, filled in by Get-PpThread.</summary>
        public string StartSymbol { get; set; }
        internal long CreateTimeRaw;
        public string StateText => State == ThreadState.Waiting ? "Wait:" + WaitReason : State.ToString();
    }

    public sealed class ProcessInfo
    {
        public int Id { get; internal set; }
        public int ParentId { get; internal set; }
        public string Name { get; internal set; }
        public int SessionId { get; internal set; }
        public int ThreadCount { get; internal set; }
        public int HandleCount { get; internal set; }
        public int BasePriority { get; internal set; }
        public DateTime StartTime { get; internal set; }
        public long WorkingSet { get; internal set; }
        public long PrivateWorkingSet { get; internal set; }
        public long PrivateBytes { get; internal set; }
        public long PeakWorkingSet { get; internal set; }
        public long PeakPrivateBytes { get; internal set; }
        public long VirtualSize { get; internal set; }
        public long PagedPool { get; internal set; }
        public long NonPagedPool { get; internal set; }
        public uint PageFaults { get; internal set; }
        public uint HardFaults { get; internal set; }
        public long ReadBytes { get; internal set; }
        public long WriteBytes { get; internal set; }
        public long OtherBytes { get; internal set; }
        public long ReadOperations { get; internal set; }
        public long WriteOperations { get; internal set; }
        public long OtherOperations { get; internal set; }
        public TimeSpan UserTime { get; internal set; }
        public TimeSpan KernelTime { get; internal set; }
        public TimeSpan TotalProcessorTime => UserTime + KernelTime;
        public ulong CycleTime { get; internal set; }

        // Rates, computed against the previous refresh of the same ProcessProvider.
        public double CpuPercent { get; internal set; }
        public double IoBytesPerSec { get; internal set; }
        public double ReadBytesPerSec { get; internal set; }
        public double WriteBytesPerSec { get; internal set; }
        public long PrivateBytesDelta { get; internal set; }
        public long PageFaultsDelta { get; internal set; }

        public bool IsSuspended { get; internal set; }

        // Details (best effort: null when access is denied).
        public string Path { get; internal set; }
        public string CommandLine { get; internal set; }
        public string UserName { get; internal set; }
        public string UserSid { get; internal set; }
        public string IntegrityLevel { get; internal set; }
        public bool? IsElevated { get; internal set; }
        public string ElevationType { get; internal set; }
        public string Architecture { get; internal set; }
        public string Protection { get; internal set; }
        public bool? IsCritical { get; internal set; }
        public string Description { get; internal set; }
        public string Company { get; internal set; }
        public string FileVersion { get; internal set; }
        public string[] Services { get; internal set; } = Array.Empty<string>();
        public string ParentName { get; internal set; }
        public bool IsService => Services.Length > 0;

        public ThreadInfo[] Threads { get; internal set; } = Array.Empty<ThreadInfo>();

        internal long CreateTimeRaw;
        /// <summary>Unique across PID reuse: PID plus creation time.</summary>
        public string Key => Id + ":" + CreateTimeRaw;

        public string Status => IsSuspended ? "Suspended" : "Running";

        public override string ToString() => $"{Name} ({Id})";
    }
}
