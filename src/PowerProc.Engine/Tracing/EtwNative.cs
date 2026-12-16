using System;
using System.Runtime.InteropServices;

namespace PowerProc.Tracing
{
    [StructLayout(LayoutKind.Sequential)]
    internal struct WNODE_HEADER
    {
        public uint BufferSize;
        public uint ProviderId;
        public ulong HistoricalContext;
        public long TimeStamp;
        public Guid Guid;
        public uint ClientContext;
        public uint Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EVENT_TRACE_PROPERTIES
    {
        public WNODE_HEADER Wnode;
        public uint BufferSize;
        public uint MinimumBuffers;
        public uint MaximumBuffers;
        public uint MaximumFileSize;
        public uint LogFileMode;
        public uint FlushTimer;
        public uint EnableFlags;
        public int AgeLimit;
        public uint NumberOfBuffers;
        public uint FreeBuffers;
        public uint EventsLost;
        public uint BuffersWritten;
        public uint LogBuffersLost;
        public uint RealTimeBuffersLost;
        public IntPtr LoggerThreadId;
        public uint LogFileNameOffset;
        public uint LoggerNameOffset;
    }

    /// <summary>EVENT_TRACE_LOGFILEW, x64 layout. Only the fields we use are declared.</summary>
    [StructLayout(LayoutKind.Explicit, Size = 448)]
    internal struct EVENT_TRACE_LOGFILEW
    {
        [FieldOffset(0)] public IntPtr LogFileName;
        [FieldOffset(8)] public IntPtr LoggerName;
        [FieldOffset(28)] public uint ProcessTraceMode;
        [FieldOffset(400)] public IntPtr BufferCallback;
        [FieldOffset(424)] public IntPtr EventRecordCallback;
        [FieldOffset(440)] public IntPtr Context;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EVENT_DESCRIPTOR
    {
        public ushort Id;
        public byte Version;
        public byte Channel;
        public byte Level;
        public byte Opcode;
        public ushort Task;
        public ulong Keyword;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EVENT_HEADER
    {
        public ushort Size;
        public ushort HeaderType;
        public ushort Flags;
        public ushort EventProperty;
        public int ThreadId;
        public int ProcessId;
        public long TimeStamp;
        public Guid ProviderId;
        public EVENT_DESCRIPTOR EventDescriptor;
        public ulong ProcessorTime;
        public Guid ActivityId;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EVENT_RECORD
    {
        public EVENT_HEADER EventHeader;
        public uint BufferContext;
        public ushort ExtendedDataCount;
        public ushort UserDataLength;
        public IntPtr ExtendedData;
        public IntPtr UserData;
        public IntPtr UserContext;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EVENT_HEADER_EXTENDED_DATA_ITEM
    {
        public ushort Reserved1;
        public ushort ExtType;
        public ushort Linkage;
        public ushort DataSize;
        public ulong DataPtr;
    }

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    internal unsafe delegate void EventRecordCallback(EVENT_RECORD* record);

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    internal delegate uint BufferCallback(IntPtr logfile);

    internal static unsafe class Etw
    {
        public const uint WNODE_FLAG_TRACED_GUID = 0x00020000;
        public const uint EVENT_TRACE_REAL_TIME_MODE = 0x00000100;
        public const uint EVENT_TRACE_FILE_MODE_SEQUENTIAL = 0x00000001;
        public const uint EVENT_ENABLE_PROPERTY_STACK_TRACE = 0x00000004;
        public const ushort EVENT_HEADER_EXT_TYPE_STACK_TRACE32 = 5;
        public const ushort EVENT_HEADER_EXT_TYPE_STACK_TRACE64 = 6;
        public const uint PROCESS_TRACE_MODE_REAL_TIME = 0x00000100;
        public const uint PROCESS_TRACE_MODE_EVENT_RECORD = 0x10000000;
        public const uint EVENT_TRACE_CONTROL_QUERY = 0;
        public const uint EVENT_TRACE_CONTROL_STOP = 1;
        public const uint EVENT_CONTROL_CODE_DISABLE_PROVIDER = 0;
        public const uint EVENT_CONTROL_CODE_ENABLE_PROVIDER = 1;
        public const uint EVENT_CONTROL_CODE_CAPTURE_STATE = 2;
        public const ulong INVALID_PROCESSTRACE_HANDLE = 0xFFFFFFFFFFFFFFFF;

        public const ushort EVENT_HEADER_FLAG_STRING_ONLY = 0x0004;
        public const ushort EVENT_HEADER_FLAG_32_BIT_HEADER = 0x0020;

        public const int ERROR_SUCCESS = 0;
        public const int ERROR_ALREADY_EXISTS = 183;
        public const int ERROR_WMI_INSTANCE_NOT_FOUND = 4201;
        public const int ERROR_INSUFFICIENT_BUFFER = 122;
        public const int ERROR_MORE_DATA = 234;
        public const int ERROR_ACCESS_DENIED = 5;
        public const int ERROR_CTX_CLOSE_PENDING = 7007;

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        public static extern int StartTraceW(out ulong sessionHandle, string sessionName, IntPtr properties);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        public static extern int ControlTraceW(ulong sessionHandle, string sessionName, IntPtr properties, uint controlCode);

        [DllImport("advapi32.dll")]
        public static extern int EnableTraceEx2(ulong traceHandle, ref Guid providerId, uint controlCode, byte level,
            ulong matchAnyKeyword, ulong matchAllKeyword, uint timeout, IntPtr enableParameters);

        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern ulong OpenTraceW(ref EVENT_TRACE_LOGFILEW logfile);

        [DllImport("advapi32.dll")]
        public static extern int ProcessTrace(ulong[] handleArray, uint handleCount, IntPtr startTime, IntPtr endTime);

        [DllImport("advapi32.dll")]
        public static extern int CloseTrace(ulong traceHandle);

        [DllImport("advapi32.dll")]
        public static extern int QueryAllTracesW(IntPtr[] propertyArray, uint propertyArrayCount, out uint loggerCount);

        [DllImport("tdh.dll")]
        public static extern int TdhGetEventInformation(EVENT_RECORD* record, uint tdhContextCount, IntPtr tdhContext, byte* buffer, ref uint bufferSize);

        [DllImport("tdh.dll")]
        public static extern int TdhEnumerateProviders(byte* buffer, ref uint bufferSize);
    }
}
