using System;
using System.Runtime.InteropServices;

namespace PowerProc.Native
{
    internal static unsafe class Nt
    {
        public const int STATUS_SUCCESS = 0;
        public const int STATUS_INFO_LENGTH_MISMATCH = unchecked((int)0xC0000004);
        public const int STATUS_BUFFER_TOO_SMALL = unchecked((int)0xC0000023);
        public const int STATUS_BUFFER_OVERFLOW = unchecked((int)0x80000005);

        // SYSTEM_INFORMATION_CLASS
        public const int SystemPerformanceInformation = 2;
        public const int SystemProcessInformation = 5;
        public const int SystemProcessorPerformanceInformation = 8;
        public const int SystemExtendedProcessInformation = 57;
        public const int SystemExtendedHandleInformation = 64;

        // PROCESSINFOCLASS
        public const int ProcessBreakOnTermination = 29;
        public const int ProcessCommandLineInformation = 60;
        public const int ProcessProtectionInformation = 61;

        // OBJECT_INFORMATION_CLASS
        public const int ObjectNameInformation = 1;
        public const int ObjectTypeInformation = 2;
        public const int ObjectTypesInformation = 3;

        [DllImport("ntdll.dll")]
        public static extern int NtQuerySystemInformation(int infoClass, void* buffer, int length, out int returnLength);

        [DllImport("ntdll.dll")]
        public static extern int NtQueryInformationProcess(IntPtr process, int infoClass, void* buffer, int length, out int returnLength);

        [DllImport("ntdll.dll")]
        public static extern int NtQueryObject(IntPtr handle, int infoClass, void* buffer, int length, out int returnLength);

        [DllImport("ntdll.dll")]
        public static extern int NtSuspendProcess(IntPtr process);

        [DllImport("ntdll.dll")]
        public static extern int NtResumeProcess(IntPtr process);

        [DllImport("ntdll.dll")]
        public static extern int RtlNtStatusToDosError(int status);

        /// <summary>Reads a UNICODE_STRING laid out at <paramref name="p"/>.</summary>
        public static string ReadUnicodeString(byte* p)
        {
            ushort len = *(ushort*)p;
            char* buf = *(char**)(p + 8);
            if (len == 0 || buf == null) return string.Empty;
            return new string(buf, 0, len / 2);
        }
    }

    internal static unsafe class K32
    {
        public const uint PROCESS_TERMINATE = 0x0001;
        public const uint PROCESS_VM_READ = 0x0010;
        public const uint PROCESS_DUP_HANDLE = 0x0040;
        public const uint PROCESS_SET_INFORMATION = 0x0200;
        public const uint PROCESS_QUERY_INFORMATION = 0x0400;
        public const uint PROCESS_SUSPEND_RESUME = 0x0800;
        public const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
        public const uint SYNCHRONIZE = 0x00100000;

        public const uint TH32CS_SNAPMODULE = 0x8;
        public const uint TH32CS_SNAPMODULE32 = 0x10;

        public static readonly IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool CloseHandle(IntPtr h);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool QueryFullProcessImageNameW(IntPtr h, int flags, char* buffer, ref int size);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool IsWow64Process2(IntPtr h, out ushort processMachine, out ushort nativeMachine);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool TerminateProcess(IntPtr h, uint exitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool SetPriorityClass(IntPtr h, uint cls);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern uint GetPriorityClass(IntPtr h);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool SetProcessAffinityMask(IntPtr h, UIntPtr mask);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool GetProcessAffinityMask(IntPtr h, out UIntPtr processMask, out UIntPtr systemMask);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool DuplicateHandle(IntPtr srcProc, IntPtr srcHandle, IntPtr dstProc, out IntPtr dstHandle, uint access, bool inherit, uint options);

        [DllImport("kernel32.dll")]
        public static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern uint GetFileType(IntPtr h);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern uint QueryDosDeviceW(string deviceName, char* target, int max);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool GetSystemTimes(out long idle, out long kernel, out long user);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool GlobalMemoryStatusEx(ref MEMORYSTATUSEX m);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr CreateToolhelp32Snapshot(uint flags, int pid);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool Module32FirstW(IntPtr snap, ref MODULEENTRY32W me);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool Module32NextW(IntPtr snap, ref MODULEENTRY32W me);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern UIntPtr VirtualQueryEx(IntPtr h, UIntPtr addr, out MEMORY_BASIC_INFORMATION mbi, UIntPtr len);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern uint K32GetMappedFileNameW(IntPtr h, UIntPtr addr, char* name, uint size);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool K32GetPerformanceInfo(out PERFORMANCE_INFORMATION pi, int cb);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern int GetProcessId(IntPtr h);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern int GetThreadId(IntPtr h);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern int GetProcessIdOfThread(IntPtr h);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern uint WaitForSingleObject(IntPtr h, uint ms);
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct MEMORYSTATUSEX
    {
        public uint dwLength;
        public uint dwMemoryLoad;
        public ulong ullTotalPhys;
        public ulong ullAvailPhys;
        public ulong ullTotalPageFile;
        public ulong ullAvailPageFile;
        public ulong ullTotalVirtual;
        public ulong ullAvailVirtual;
        public ulong ullAvailExtendedVirtual;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    internal struct MODULEENTRY32W
    {
        public uint dwSize;
        public uint th32ModuleID;
        public uint th32ProcessID;
        public uint GlblcntUsage;
        public uint ProccntUsage;
        public IntPtr modBaseAddr;
        public uint modBaseSize;
        public IntPtr hModule;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string szModule;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string szExePath;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct MEMORY_BASIC_INFORMATION
    {
        public UIntPtr BaseAddress;
        public UIntPtr AllocationBase;
        public uint AllocationProtect;
        public ushort PartitionId;
        public UIntPtr RegionSize;
        public uint State;
        public uint Protect;
        public uint Type;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct PERFORMANCE_INFORMATION
    {
        public uint cb;
        public UIntPtr CommitTotal;
        public UIntPtr CommitLimit;
        public UIntPtr CommitPeak;
        public UIntPtr PhysicalTotal;
        public UIntPtr PhysicalAvailable;
        public UIntPtr SystemCache;
        public UIntPtr KernelTotal;
        public UIntPtr KernelPaged;
        public UIntPtr KernelNonpaged;
        public UIntPtr PageSize;
        public uint HandleCount;
        public uint ProcessCount;
        public uint ThreadCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct LUID
    {
        public uint LowPart;
        public int HighPart;
    }

    internal static unsafe class Adv
    {
        public const uint TOKEN_QUERY = 0x0008;

        // TOKEN_INFORMATION_CLASS
        public const int TokenUser = 1;
        public const int TokenGroups = 2;
        public const int TokenPrivileges = 3;
        public const int TokenElevationType = 18;
        public const int TokenElevation = 20;
        public const int TokenIntegrityLevel = 25;

        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool GetTokenInformation(IntPtr token, int cls, void* info, int len, out int retLen);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool LookupAccountSidW(string system, IntPtr sid, char* name, ref int cchName, char* domain, ref int cchDomain, out int use);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool LookupPrivilegeNameW(string system, ref LUID luid, char* name, ref int cch);

        // Service control manager
        public const uint SC_MANAGER_CONNECT = 0x0001;
        public const uint SC_MANAGER_ENUMERATE_SERVICE = 0x0004;
        public const uint SERVICE_QUERY_CONFIG = 0x0001;

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern IntPtr OpenSCManagerW(string machine, string database, uint access);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool EnumServicesStatusExW(IntPtr scm, int infoLevel, uint serviceType, uint serviceState,
            byte* buffer, int bufSize, out int bytesNeeded, out int servicesReturned, ref int resumeHandle, string group);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern IntPtr OpenServiceW(IntPtr scm, string name, uint access);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool QueryServiceConfigW(IntPtr svc, byte* buffer, int bufSize, out int bytesNeeded);

        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool CloseServiceHandle(IntPtr h);
    }

    internal static unsafe class IpHlp
    {
        public const int AF_INET = 2;
        public const int AF_INET6 = 23;
        public const int TCP_TABLE_OWNER_PID_ALL = 5;
        public const int UDP_TABLE_OWNER_PID = 1;

        [DllImport("iphlpapi.dll")]
        public static extern uint GetExtendedTcpTable(void* table, ref int size, bool order, int af, int tableClass, int reserved);

        [DllImport("iphlpapi.dll")]
        public static extern uint GetExtendedUdpTable(void* table, ref int size, bool order, int af, int tableClass, int reserved);
    }
}
