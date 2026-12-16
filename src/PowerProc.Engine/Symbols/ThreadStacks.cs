using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using PowerProc.Native;

namespace PowerProc.Symbols
{
    /// <summary>A thread's user-mode call stack, captured on demand.</summary>
    public sealed class ThreadStack
    {
        public int ProcessId { get; internal set; }
        public int ThreadId { get; internal set; }
        public string ProcessName { get; internal set; }
        public bool Wow64 { get; internal set; }
        public StackFrame[] Frames { get; internal set; } = Array.Empty<StackFrame>();
        public override string ToString() => $"{ProcessName} ({ProcessId}) thread {ThreadId}: {Frames.Length} frames";
    }

    /// <summary>
    /// Walks the user-mode stack of a thread in another process: suspend it for the moment it takes to
    /// read its registers and stack, unwind with DbgHelp's StackWalk64 (using the modules' unwind data),
    /// resume it. Names come from <see cref="SymbolResolver"/>. Kernel frames need a driver; not done.
    /// </summary>
    public static unsafe class ThreadStacks
    {
        private const uint THREAD_SUSPEND_RESUME = 0x0002, THREAD_GET_CONTEXT = 0x0008, THREAD_QUERY_INFORMATION = 0x0040;
        private const ushort IMAGE_FILE_MACHINE_I386 = 0x014c, IMAGE_FILE_MACHINE_AMD64 = 0x8664;
        private const int MaxFrames = 256;

        public static ThreadStack Capture(int pid, int tid)
        {
            string reason = ProcessGuard.GetBlockReason(pid, GuardAction.ThreadStack);
            if (reason != null) throw new InvalidOperationException("Blocked: " + reason);
            if (RuntimeInformation.ProcessArchitecture != Architecture.X64)
                throw new PlatformNotSupportedException("Thread stacks are implemented for x64 Windows.");

            using var proc = ScopedHandle.OpenProcess(pid, K32.PROCESS_QUERY_INFORMATION | K32.PROCESS_VM_READ);
            if (!proc.IsValid) throw new Win32Exception(Marshal.GetLastWin32Error(), $"Cannot open process {pid}");
            if (K32.GetProcessId(proc.Value) != pid) throw new InvalidOperationException("Process changed.");
            using var thread = new ScopedHandle(T.OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION, false, tid));
            if (!thread.IsValid) throw new Win32Exception(Marshal.GetLastWin32Error(), $"Cannot open thread {tid}");
            if (K32.GetProcessIdOfThread(thread.Value) != pid) throw new InvalidOperationException($"Thread {tid} does not belong to process {pid}.");

            K32.IsWow64Process2(proc.Value, out ushort processMachine, out _);
            bool wow64 = processMachine == IMAGE_FILE_MACHINE_I386;
            var modules = StackContext.LoadProcessLive(pid) ?? new List<LoadedModule>();
            var table = new ModuleTable();
            foreach (var m in modules) table.Add(m);

            var addresses = new List<ulong>();
            lock (SymbolResolver.Lock)
            {
                if (!D.SymInitializeW(proc.Value, "", false))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "DbgHelp could not attach to the process");
                try
                {
                    foreach (var m in modules)
                        D.SymLoadModuleExW(proc.Value, IntPtr.Zero, m.Path, null, m.Base, (uint)Math.Min(m.Size, uint.MaxValue), IntPtr.Zero, 0);
                    Walk(proc.Value, thread.Value, wow64, addresses);
                }
                finally
                {
                    D.SymCleanup(proc.Value);
                }
            }

            var ctx = new StackContext();
            var frames = new StackFrame[addresses.Count];
            for (int i = 0; i < addresses.Count; i++)
            {
                var f = new StackFrame { Index = i, Address = addresses[i] };
                var m = table.Find(addresses[i]);
                if (m != null)
                {
                    f.Module = m.Name;
                    f.ModulePath = m.Path;
                    f.Offset = addresses[i] - m.Base;
                    f.Image = ctx.Image(m.Path);
                }
                frames[i] = f;
            }
            return new ThreadStack
            {
                ProcessId = pid,
                ThreadId = tid,
                Wow64 = wow64,
                ProcessName = System.IO.Path.GetFileName(ProcessInspector.GetImagePath(pid) ?? pid.ToString()),
                Frames = frames,
            };
        }

        private static void Walk(IntPtr process, IntPtr thread, bool wow64, List<ulong> addresses)
        {
            // x64 CONTEXT must be 16-byte aligned; WOW64_CONTEXT is smaller and only needs 4.
            void* ctx = NativeMemory.AlignedAlloc(1232, 16);
            void* frame = NativeMemory.AllocZeroed(512);
            try
            {
                new Span<byte>(ctx, 1232).Clear();
                uint suspend = T.SuspendThread(thread);
                if (suspend == uint.MaxValue) throw new Win32Exception(Marshal.GetLastWin32Error(), "SuspendThread failed");
                try
                {
                    ulong pc, sp, fp;
                    ushort machine;
                    if (wow64)
                    {
                        *(uint*)ctx = 0x10007; // WOW64_CONTEXT_i386 | CONTROL | INTEGER | SEGMENTS
                        if (!T.Wow64GetThreadContext(thread, ctx)) throw new Win32Exception(Marshal.GetLastWin32Error(), "Wow64GetThreadContext failed");
                        byte* c = (byte*)ctx;
                        pc = *(uint*)(c + 0xB8); fp = *(uint*)(c + 0xB4); sp = *(uint*)(c + 0xC4);
                        machine = IMAGE_FILE_MACHINE_I386;
                    }
                    else
                    {
                        *(uint*)((byte*)ctx + 0x30) = 0x10000B; // CONTEXT_FULL
                        if (!T.GetThreadContext(thread, ctx)) throw new Win32Exception(Marshal.GetLastWin32Error(), "GetThreadContext failed");
                        byte* c = (byte*)ctx;
                        pc = *(ulong*)(c + 0xF8); sp = *(ulong*)(c + 0x98); fp = *(ulong*)(c + 0xA0);
                        machine = IMAGE_FILE_MACHINE_AMD64;
                    }
                    byte* f = (byte*)frame;
                    *(ulong*)(f + 0x00) = pc; *(uint*)(f + 0x0C) = 3; // AddrPC, AddrModeFlat
                    *(ulong*)(f + 0x20) = fp; *(uint*)(f + 0x2C) = 3; // AddrFrame
                    *(ulong*)(f + 0x30) = sp; *(uint*)(f + 0x3C) = 3; // AddrStack
                    IntPtr fta = D.FunctionTableAccess, gmb = D.GetModuleBase;
                    ulong lastPc = 0, lastSp = 0;
                    for (int i = 0; i < MaxFrames; i++)
                    {
                        if (!D.StackWalk64(machine, process, thread, frame, ctx, IntPtr.Zero, fta, gmb, IntPtr.Zero)) break;
                        ulong a = *(ulong*)f, s = *(ulong*)(f + 0x30);
                        if (a == 0 || (a == lastPc && s == lastSp)) break; // end of stack, or unwinding is stuck
                        addresses.Add(a);
                        lastPc = a;
                        lastSp = s;
                    }
                }
                finally
                {
                    T.ResumeThread(thread);
                }
            }
            finally
            {
                NativeMemory.AlignedFree(ctx);
                NativeMemory.Free(frame);
            }
        }

        private static class T
        {
            [DllImport("kernel32.dll", SetLastError = true)]
            public static extern IntPtr OpenThread(uint access, bool inherit, int tid);

            [DllImport("kernel32.dll", SetLastError = true)]
            public static extern uint SuspendThread(IntPtr thread);

            [DllImport("kernel32.dll", SetLastError = true)]
            public static extern uint ResumeThread(IntPtr thread);

            [DllImport("kernel32.dll", SetLastError = true)]
            public static extern bool GetThreadContext(IntPtr thread, void* context);

            [DllImport("kernel32.dll", SetLastError = true)]
            public static extern bool Wow64GetThreadContext(IntPtr thread, void* context);
        }

        private static class D
        {
            private static IntPtr _fta, _gmb;

            [DllImport("dbghelp.dll", CharSet = CharSet.Unicode, SetLastError = true)]
            public static extern bool SymInitializeW(IntPtr process, string searchPath, bool invade);

            [DllImport("dbghelp.dll", CharSet = CharSet.Unicode, SetLastError = true)]
            public static extern ulong SymLoadModuleExW(IntPtr process, IntPtr file, string imageName, string moduleName, ulong baseOfDll, uint dllSize, IntPtr data, uint flags);

            [DllImport("dbghelp.dll", SetLastError = true)]
            public static extern bool SymCleanup(IntPtr process);

            [DllImport("dbghelp.dll", SetLastError = true)]
            public static extern bool StackWalk64(uint machine, IntPtr process, IntPtr thread, void* frame, void* context,
                IntPtr readMemory, IntPtr functionTableAccess, IntPtr getModuleBase, IntPtr translateAddress);

            [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
            private static extern IntPtr GetModuleHandleW(string name);

            [DllImport("kernel32.dll", CharSet = CharSet.Ansi)]
            private static extern IntPtr GetProcAddress(IntPtr module, string name);

            private static IntPtr Export(ref IntPtr cache, string name)
            {
                if (cache != IntPtr.Zero) return cache;
                IntPtr h = GetModuleHandleW("dbghelp.dll");
                if (h == IntPtr.Zero) { SymCleanup(IntPtr.Zero); h = GetModuleHandleW("dbghelp.dll"); } // force the load
                cache = GetProcAddress(h, name);
                return cache;
            }

            public static IntPtr FunctionTableAccess => Export(ref _fta, "SymFunctionTableAccess64");
            public static IntPtr GetModuleBase => Export(ref _gmb, "SymGetModuleBase64");
        }
    }
}
