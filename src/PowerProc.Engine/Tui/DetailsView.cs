using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using PowerProc.Symbols;
using PowerProc.Tracing;

namespace PowerProc.Tui
{
    /// <summary>System Informer-style process properties, with tabs.</summary>
    internal sealed class DetailsView : View
    {
        private static readonly string[] Tabs = { "General", "Threads", "Modules", "Handles", "Memory", "Network", "Token", "Environment", ".NET" };

        private readonly int _pid;
        private readonly string _key;
        private ProcessInfo _p;
        private bool _exited;
        private int _tab;
        private readonly RingBuffer _cpu = new RingBuffer(SystemMonitor.HistoryLength);
        private readonly RingBuffer _mem = new RingBuffer(SystemMonitor.HistoryLength);
        private string _blocked;

        private readonly Table<ThreadInfo> _threads = new Table<ThreadInfo>();
        private readonly Table<ModuleInfo> _modules = new Table<ModuleInfo>();
        private readonly Table<HandleInfo> _handles = new Table<HandleInfo>();
        private readonly Table<MemoryRegion> _memory = new Table<MemoryRegion>();
        private readonly Table<ConnectionInfo> _net = new Table<ConnectionInfo>();
        private readonly Table<(string a, string b, string c)> _token = new Table<(string, string, string)>();
        private List<ModuleInfo> _moduleList;
        private List<HandleInfo> _handleList;
        private List<MemoryRegion> _memoryList;
        private string _loadError;
        private string _handleFilter = "";
        private int _scrollGeneral;
        private readonly Table<EnvironmentVariable> _env = new Table<EnvironmentVariable>();
        private readonly Table<DotNetAssembly> _asm = new Table<DotNetAssembly>();
        private volatile List<DotNetAssembly> _asmList;
        private volatile string _asmStatus;
        private volatile bool _asmChanged;
        // General tab extras, computed in the background on first view
        private volatile string _jobText, _autostartText, _runtimeText;
        private volatile bool _extrasChanged;
        private bool _extrasStarted;
        private long _nextSymbolRefresh;

        public DetailsView(PowerProcApp app, ProcessInfo p) : base(app)
        {
            _pid = p.Id;
            _key = p.Key;
            _p = p;
            _blocked = ProcessGuard.GetBlockReason(p.Id, GuardAction.Inspect, p);

            _threads.Columns.Add(new Column<ThreadInfo> { Title = "TID", Width = 7, AlignRight = true, Text = t => t.Id.ToString(), Sort = (a, b) => a.Id.CompareTo(b.Id) });
            _threads.Columns.Add(new Column<ThreadInfo> { Title = "CPU", Width = 6, AlignRight = true, Text = t => Fmt.Pct(t.CpuPercent), Style = (t, s) => s.WithFg(t.CpuPercent > 0.05 ? Theme.Heat(t.CpuPercent * 4) : Theme.FgDim), Sort = (a, b) => a.CpuPercent.CompareTo(b.CpuPercent) });
            _threads.Columns.Add(new Column<ThreadInfo> { Title = "Switches/s", Width = 10, AlignRight = true, Priority = 2, Text = t => t.ContextSwitchesPerSec == 0 ? "" : t.ContextSwitchesPerSec.ToString("N0"), Style = (t, s) => s.WithFg(Theme.FgDim), Sort = (a, b) => a.ContextSwitchesPerSec.CompareTo(b.ContextSwitchesPerSec) });
            _threads.Columns.Add(new Column<ThreadInfo> { Title = "Start address", Flex = true, Width = 36, Text = t => t.StartSymbol ?? "0x" + t.Win32StartAddress.ToString("x"), Sort = (a, b) => string.Compare(a.StartSymbol, b.StartSymbol, StringComparison.OrdinalIgnoreCase) });
            _threads.Columns.Add(new Column<ThreadInfo> { Title = "Pri", Width = 4, AlignRight = true, Text = t => t.Priority.ToString(), Style = (t, s) => s.WithFg(Theme.FgDim), Sort = (a, b) => a.Priority.CompareTo(b.Priority) });
            _threads.Columns.Add(new Column<ThreadInfo> { Title = "State", Width = 20, Text = t => t.StateText, Style = (t, s) => s.WithFg(t.State == ThreadState.Running ? Theme.Green : t.WaitReason == WaitReason.Suspended ? Theme.Yellow : Theme.FgDim), Sort = (a, b) => string.Compare(a.StateText, b.StateText, StringComparison.Ordinal) });
            _threads.Columns.Add(new Column<ThreadInfo> { Title = "CPU time", Width = 12, AlignRight = true, Priority = 1, Text = t => t.TotalTime.ToString(@"h\:mm\:ss\.ff"), Style = (t, s) => s.WithFg(Theme.FgDim), Sort = (a, b) => a.TotalTime.CompareTo(b.TotalTime) });
            _threads.SortColumn = 1;

            _modules.Columns.Add(new Column<ModuleInfo> { Title = "Name", Width = 26, Text = m => m.Name, Sort = (a, b) => string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase) });
            _modules.Columns.Add(new Column<ModuleInfo> { Title = "Base", Width = 16, Text = m => m.BaseAddressHex, Style = (m, s) => s.WithFg(Theme.FgDim), Sort = (a, b) => a.BaseAddress.CompareTo(b.BaseAddress) });
            _modules.Columns.Add(new Column<ModuleInfo> { Title = "Size", Width = 10, AlignRight = true, Text = m => Fmt.Bytes(m.Size), Sort = (a, b) => a.Size.CompareTo(b.Size) });
            _modules.Columns.Add(new Column<ModuleInfo> { Title = "Description", Width = 32, Priority = 2, Text = m => m.Description, Style = (m, s) => s.WithFg(Theme.FgDim) });
            _modules.Columns.Add(new Column<ModuleInfo> { Title = "Path", Flex = true, Width = 30, Text = m => m.Path, Style = (m, s) => s.WithFg(m.Company != null && m.Company.Contains("Microsoft") ? Theme.FgDim : Theme.Fg), Sort = (a, b) => string.Compare(a.Path, b.Path, StringComparison.OrdinalIgnoreCase) });
            _modules.SortColumn = 1;
            _modules.SortDescending = false;

            _handles.Columns.Add(new Column<HandleInfo> { Title = "Handle", Width = 8, Text = h => h.HandleHex, Style = (h, s) => s.WithFg(Theme.FgDim), Sort = (a, b) => a.Handle.CompareTo(b.Handle) });
            _handles.Columns.Add(new Column<HandleInfo> { Title = "Type", Width = 18, Text = h => h.Type, Style = (h, s) => s.WithFg(TypeColor(h.Type)), Sort = (a, b) => string.Compare(a.Type, b.Type, StringComparison.Ordinal) });
            _handles.Columns.Add(new Column<HandleInfo> { Title = "Name", Flex = true, Width = 40, Text = h => h.Name, Sort = (a, b) => string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase) });
            _handles.Columns.Add(new Column<HandleInfo> { Title = "Access", Width = 10, Priority = 1, Text = h => h.GrantedAccessHex, Style = (h, s) => s.WithFg(Theme.FgDim) });
            _handles.SortColumn = 1;
            _handles.SortDescending = false;

            _memory.Columns.Add(new Column<MemoryRegion> { Title = "Base", Width = 16, Text = m => m.BaseAddressHex, Style = (m, s) => s.WithFg(Theme.FgDim), Sort = (a, b) => a.BaseAddress.CompareTo(b.BaseAddress) });
            _memory.Columns.Add(new Column<MemoryRegion> { Title = "Type", Width = 8, Text = m => m.Type, Sort = (a, b) => string.Compare(a.Type, b.Type, StringComparison.Ordinal) });
            _memory.Columns.Add(new Column<MemoryRegion> { Title = "Size", Width = 10, AlignRight = true, Text = m => Fmt.Bytes(m.Size), Sort = (a, b) => a.Size.CompareTo(b.Size) });
            _memory.Columns.Add(new Column<MemoryRegion> { Title = "Protect", Width = 8, Text = m => m.Protection, Style = (m, s) => s.WithFg(ProtColor(m)), Sort = (a, b) => string.Compare(a.Protection, b.Protection, StringComparison.Ordinal) });
            _memory.Columns.Add(new Column<MemoryRegion> { Title = "State", Width = 8, Text = m => m.State, Style = (m, s) => s.WithFg(Theme.FgDim) });
            _memory.Columns.Add(new Column<MemoryRegion> { Title = "Mapped file", Flex = true, Width = 30, Text = m => m.MappedFile ?? (m.Type == "Private" && m.IsExecutable ? "⚠ private executable memory" : ""), Style = (m, s) => s.WithFg(m.Type == "Private" && m.IsExecutable ? Theme.Red : Theme.FgDim) });
            _memory.SortColumn = 0;
            _memory.SortDescending = false;

            _net.Columns.Add(new Column<ConnectionInfo> { Title = "Proto", Width = 6, Text = c => c.Protocol });
            _net.Columns.Add(new Column<ConnectionInfo> { Title = "Local", Width = 26, Text = c => c.Local, Style = (c, s) => s.WithFg(Theme.FgDim) });
            _net.Columns.Add(new Column<ConnectionInfo> { Title = "Remote", Flex = true, Width = 30, Text = c => c.RemoteAddress == null ? "" : (c.RemoteHost != null ? $"{c.RemoteHost}:{c.RemotePort}  ({c.RemoteAddress})" : c.Remote) });
            _net.Columns.Add(new Column<ConnectionInfo> { Title = "State", Width = 12, Text = c => c.State, Style = (c, s) => s.WithFg(c.State == "Established" ? Theme.Green : Theme.Accent) });

            _token.Columns.Add(new Column<(string, string, string)> { Title = "Kind", Width = 10, Text = t => t.Item1, Style = (t, s) => s.WithFg(Theme.FgDim) });
            _token.Columns.Add(new Column<(string, string, string)> { Title = "Name", Flex = true, Width = 40, Text = t => t.Item2 });
            _token.Columns.Add(new Column<(string, string, string)> { Title = "Flags", Width = 34, Text = t => t.Item3, Style = (t, s) => s.WithFg(t.Item3.Contains("Enabled") ? Theme.Green : Theme.FgDim) });

            _env.Columns.Add(new Column<EnvironmentVariable> { Title = "Name", Width = 28, Text = v => v.Name, Style = (v, s) => s.WithFg(Theme.Accent), Sort = (a, b) => string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase) });
            _env.Columns.Add(new Column<EnvironmentVariable> { Title = "Value", Flex = true, Width = 60, Text = v => v.Value });
            _env.SortColumn = 0;
            _env.SortDescending = false;

            _asm.Columns.Add(new Column<DotNetAssembly> { Title = "Assembly", Width = 34, Text = a => a.Name, Style = (a, s) => s.WithFg(a.IsDynamic ? Theme.Yellow : Theme.Fg), Sort = (a, b) => string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase) });
            _asm.Columns.Add(new Column<DotNetAssembly> { Title = "Flags", Width = 16, Priority = 2, Text = a => a.Flags, Style = (a, s) => s.WithFg(Theme.FgDim) });
            _asm.Columns.Add(new Column<DotNetAssembly> { Title = "App domain", Width = 14, Priority = 1, Text = a => a.AppDomain, Style = (a, s) => s.WithFg(Theme.FgDim) });
            _asm.Columns.Add(new Column<DotNetAssembly> { Title = "Path", Flex = true, Width = 40, Text = a => a.Path ?? (a.IsDynamic ? "(dynamic, in memory)" : "(in memory)"), Style = (a, s) => s.WithFg(a.Path == null ? Theme.Yellow : Theme.FgDim) });
            _asm.SortColumn = 0;
            _asm.SortDescending = false;
        }

        public override bool WantsRedraw
        {
            get
            {
                bool r = false;
                if (_asmChanged) { _asmChanged = false; if (_asmList != null) SortInto(_asm, _asmList); r = true; }
                if (_extrasChanged) { _extrasChanged = false; r = true; }
                if (_tab == 1 && Environment.TickCount64 >= _nextSymbolRefresh)
                {
                    // Thread start addresses gain function names as their PDBs finish downloading.
                    _nextSymbolRefresh = Environment.TickCount64 + 500;
                    if (_threads.Rows != null && _threads.Rows.Any(t => t.StartSymbol != null && !t.StartSymbol.Contains('!')) && SymbolStore.PendingDownloads == 0)
                    {
                        RefreshThreads();
                        r = true;
                    }
                }
                return r;
            }
        }

        private void StartExtras()
        {
            if (_extrasStarted || _blocked != null) return;
            _extrasStarted = true;
            int pid = _pid;
            string path = _p.Path;
            Task.Run(() =>
            {
                try
                {
                    if (DotNetAssemblies.IsDotNet(pid, out var rt)) _runtimeText = rt;
                    _extrasChanged = true;
                }
                catch { }
                try
                {
                    var j = JobQuery.IsInJob(pid) == true ? JobQuery.Get(pid) : null;
                    _jobText = j == null ? "none" : $"{j.Name ?? "unnamed"} · {j.ActiveProcesses} process(es) · limits: {j.Limits ?? "?"}";
                    _extrasChanged = true;
                }
                catch { _jobText = null; }
                try
                {
                    var auto = Autostart.ForImage(path);
                    _autostartText = auto.Count == 0 ? "not started automatically" : string.Join("; ", auto.Select(a => $"{a.Category} {a.Name}{(a.Enabled ? "" : " (disabled)")}"));
                    _extrasChanged = true;
                }
                catch { }
            });
        }

        public override string Title => $"{_p.Name} ({_pid}){(_exited ? " — exited" : "")}";

        public override string Hints => "←→ tabs  Esc back  k kill  s suspend  r resume  p priority  a activity  D dump  R reload"
            + (_tab == 1 ? "  Enter stack" : "") + (_tab == 3 ? "  / filter  X close handle" : "");

        private static int TypeColor(string t) => t switch
        {
            "File" => Theme.Cyan,
            "Key" => Theme.Magenta,
            "Process" => Theme.Yellow,
            "Thread" => Theme.Orange,
            "Event" or "Mutant" or "Semaphore" => Theme.Teal,
            "Section" => Theme.Accent,
            "ALPC Port" => Theme.Green,
            _ => Theme.FgDim,
        };

        private static int ProtColor(MemoryRegion m)
        {
            if (m.Protection.StartsWith("RWX") || m.Protection.StartsWith("WCX")) return Theme.Red;
            if (m.IsExecutable) return Theme.Yellow;
            if (m.IsWritable) return Theme.Fg;
            return Theme.FgDim;
        }

        public override void OnShow()
        {
            LoadTab();
            StartExtras();
        }

        public override void OnRefresh()
        {
            var p = App.Procs.Get(_pid);
            if (p == null || p.Key != _key)
            {
                _exited = true;
                return;
            }
            _p = p;
            _cpu.Add(p.CpuPercent);
            _mem.Add(p.PrivateBytes);
            if (_tab == 1) RefreshThreads();
            if (_tab == 5) RefreshNet();
        }

        private void RefreshThreads()
        {
            var list = _p.Threads.ToList();
            foreach (var t in list) t.StartSymbol = SymbolResolver.Describe(t.Win32StartAddress, _moduleList, false);
            var sel = _threads.SelectedItem?.Id;
            var cmp = _threads.CurrentComparison;
            if (cmp != null) list.Sort(cmp);
            _threads.Rows = list;
            if (sel.HasValue)
            {
                int i = list.FindIndex(t => t.Id == sel.Value);
                if (i >= 0) _threads.Selected = i;
            }
        }

        private void RefreshNet()
        {
            _net.Rows = App.Connections.Where(c => c.ProcessId == _pid).OrderBy(c => c.State).ToList();
        }

        private void LoadTab(bool reload = false)
        {
            _loadError = null;
            try
            {
                switch (_tab)
                {
                    case 1:
                        if (_moduleList == null && _blocked == null) { try { _moduleList = ProcessMemory.GetModules(_pid); } catch { } }
                        RefreshThreads();
                        break;
                    case 2:
                        if (_blocked != null) { _loadError = _blocked; break; }
                        if (_moduleList == null || reload) _moduleList = ProcessMemory.GetModules(_pid);
                        SortInto(_modules, _moduleList);
                        break;
                    case 3:
                        if (_blocked != null) { _loadError = _blocked; break; }
                        if (_handleList == null || reload) _handleList = HandleQuery.GetHandles(_pid, true);
                        ApplyHandleFilter();
                        break;
                    case 4:
                        if (_blocked != null) { _loadError = _blocked; break; }
                        if (_memoryList == null || reload) _memoryList = ProcessMemory.GetMemoryRegions(_pid);
                        SortInto(_memory, _memoryList);
                        break;
                    case 5:
                        RefreshNet();
                        break;
                    case 6:
                    {
                        var t = ProcessInspector.GetToken(_pid);
                        var rows = new List<(string, string, string)>
                        {
                            ("User", t.UserName, t.UserSid),
                            ("Integrity", t.IntegrityLevel, ""),
                            ("Elevation", t.IsElevated == true ? "Elevated" : "Not elevated", t.ElevationType ?? ""),
                        };
                        rows.AddRange(t.Privileges.Select(pr => ("Privilege", pr.Name, pr.Status)));
                        rows.AddRange(t.Groups.Select(g => ("Group", g.Name, g.Flags)));
                        _token.Rows = rows;
                        break;
                    }
                    case 7:
                        if (_blocked != null) { _loadError = _blocked; break; }
                        SortInto(_env, ProcessEnvironment.Get(_pid));
                        break;
                    case 8:
                        if (_blocked != null) { _loadError = _blocked; break; }
                        if (_asmList != null && !reload) break;
                        _asmStatus = "Asking the .NET runtime for its assemblies…";
                        int pid = _pid;
                        bool elevated = App.IsElevated;
                        Task.Run(() =>
                        {
                            try
                            {
                                if (!DotNetAssemblies.IsDotNet(pid, out _)) { _asmStatus = "Not a .NET process (no runtime loaded)."; _asmList = new List<DotNetAssembly>(); }
                                else
                                {
                                    var list = DotNetAssemblies.Get(pid, elevated, 5000);
                                    _asmStatus = list.Count == 0 ? "The runtime reported no assemblies." : null;
                                    _asmList = list;
                                }
                            }
                            catch (Exception ex) { _asmStatus = ex.Message; _asmList = new List<DotNetAssembly>(); }
                            _asmChanged = true;
                        });
                        break;
                }
            }
            catch (Exception ex)
            {
                _loadError = ex.Message;
            }
        }

        private static void SortInto<T>(Table<T> table, List<T> list)
        {
            var copy = new List<T>(list);
            var cmp = table.CurrentComparison;
            if (cmp != null) copy.Sort(cmp);
            table.Rows = copy;
        }

        private void ApplyHandleFilter()
        {
            if (_handleList == null) return;
            IEnumerable<HandleInfo> rows = _handleList;
            if (_handleFilter.Length > 0)
                rows = rows.Where(h => (h.Name?.Contains(_handleFilter, StringComparison.OrdinalIgnoreCase) ?? false) || h.Type.Contains(_handleFilter, StringComparison.OrdinalIgnoreCase));
            SortInto(_handles, rows.ToList());
        }

        private object CurrentTable => _tab switch
        {
            1 => _threads, 2 => _modules, 3 => _handles, 4 => _memory, 5 => _net, 6 => _token, 7 => _env, 8 => _asm, _ => null,
        };

        public override bool HandleKey(ConsoleKeyInfo k)
        {
            switch (k.Key)
            {
                case ConsoleKey.LeftArrow:
                    _tab = (_tab + Tabs.Length - 1) % Tabs.Length;
                    LoadTab();
                    return true;
                case ConsoleKey.RightArrow:
                case ConsoleKey.Tab:
                    _tab = (_tab + ((k.Modifiers & ConsoleModifiers.Shift) != 0 ? Tabs.Length - 1 : 1)) % Tabs.Length;
                    LoadTab();
                    return true;
                case ConsoleKey.Escape:
                    if (_tab == 3 && _handleFilter.Length > 0) { _handleFilter = ""; ApplyHandleFilter(); return true; }
                    App.CloseDetails();
                    return true;
            }
            bool moved = CurrentTable switch
            {
                Table<ThreadInfo> t => t.HandleKey(k, PageSize),
                Table<ModuleInfo> t => t.HandleKey(k, PageSize),
                Table<HandleInfo> t => t.HandleKey(k, PageSize),
                Table<MemoryRegion> t => t.HandleKey(k, PageSize),
                Table<ConnectionInfo> t => t.HandleKey(k, PageSize),
                Table<(string, string, string)> t => t.HandleKey(k, PageSize),
                Table<EnvironmentVariable> t => t.HandleKey(k, PageSize),
                Table<DotNetAssembly> t => t.HandleKey(k, PageSize),
                _ => false,
            };
            if (moved) return true;
            if (k.Key == ConsoleKey.Enter && _tab == 1) { ShowThreadStack(_threads.SelectedItem); return true; }
            if (_tab == 0)
            {
                if (k.Key == ConsoleKey.DownArrow) { _scrollGeneral++; return true; }
                if (k.Key == ConsoleKey.UpArrow) { _scrollGeneral = Math.Max(0, _scrollGeneral - 1); return true; }
            }
            var live = _exited ? null : _p;
            switch (k.KeyChar)
            {
                case 'k': App.KillProcess(live, false); return true;
                case 'K': App.KillProcess(live, true); return true;
                case 's': App.SuspendProcess(live); return true;
                case 'r': App.ResumeProcess(live); return true;
                case 'p': App.ChoosePriority(live); return true;
                case 'R': LoadTab(true); App.SetStatus("Reloaded"); return true;
                case 'D': DumpProcess(live); return true;
                case 'X':
                    if (_tab == 3) CloseHandle(_handles.SelectedItem);
                    return true;
                case 'a':
                    App.ActivityView.FollowProcess(_pid, true);
                    App.SwitchTo(App.ActivityView);
                    return true;
                case '/':
                    if (_tab == 3) App.BeginInput("Filter handles:", _handleFilter, f => { _handleFilter = f; ApplyHandleFilter(); });
                    return true;
                case '<': case ',': CycleSort(-1); return true;
                case '>': case '.': CycleSort(1); return true;
                case 'o': ReverseSort(); return true;
            }
            if (k.KeyChar >= '1' && k.KeyChar <= '9' && (k.Modifiers & ConsoleModifiers.Alt) != 0)
            {
                _tab = k.KeyChar - '1';
                LoadTab();
                return true;
            }
            return false;
        }

        private void ShowThreadStack(ThreadInfo t)
        {
            if (t == null || _exited) return;
            ThreadStack st;
            try { st = ThreadStacks.Capture(_pid, t.Id); }
            catch (Exception ex) { App.SetStatus(ex.Message, Theme.Red, 6000); return; }
            var head = new Style(Theme.Accent, Theme.Panel, Attr.Bold);
            List<(string, Style)> Build(out bool pending)
            {
                pending = false;
                var lines = new List<(string, Style)>();
                var rows = new List<(string, Style)>();
                foreach (var f in st.Frames)
                {
                    if (!f.Resolve(false)) pending = true;
                    rows.Add(($"  {f.Index,3}  {f.Text}", new Style(f.Module == null ? Theme.FgDim : Theme.Fg, Theme.Panel)));
                }
                string note = pending ? $"  (downloading symbols… {SymbolStore.PendingDownloads} left)" : "";
                lines.Add(($"{st.Frames.Length} user-mode frames{(st.Wow64 ? " (32-bit)" : "")}, innermost first · state {t.StateText}{note}", head));
                lines.AddRange(rows);
                if (st.Frames.Length == 0) lines.Add(("  (no frames: the thread may be in a state that can't be unwound)", new Style(Theme.FgDim, Theme.Panel)));
                return lines;
            }
            var d = App.Message($"Thread {t.Id} — {_p.Name} ({_pid})", Build(out bool waiting), 100);
            if (!waiting) return;
            long next = 0;
            d.Tick = () =>
            {
                long now = Environment.TickCount64;
                if (now < next || !waiting) return false;
                next = now + 250;
                var lines = Build(out waiting);
                d.Lines.Clear();
                d.Lines.AddRange(lines);
                return true;
            };
        }

        private void CloseHandle(HandleInfo h)
        {
            if (h == null || _exited) return;
            string reason = ProcessGuard.GetBlockReason(_pid, GuardAction.CloseHandle, _p);
            if (reason != null) { App.SetStatus("Blocked: " + reason, Theme.Red, 6000); return; }
            string what = $"{h.Type} handle {h.HandleHex}" + (h.Name != null ? $" ({h.Name})" : "");
            App.Confirm("Close handle", $"Close {what} in {_p.Name} ({_pid})? The program may misbehave if it still uses it.", () =>
            {
                var r = HandleCloser.Close(_pid, h.Handle, h.Object, h.Type);
                App.SetStatus(r.Success ? r.Message : r.Message, r.Success ? Theme.Green : Theme.Red, 6000);
                if (r.Success) LoadTab(true);
            }, Theme.Red);
        }

        private void DumpProcess(ProcessInfo p)
        {
            if (p == null) return;
            string reason = ProcessGuard.GetBlockReason(p.Id, GuardAction.Dump, p);
            if (reason != null) { App.SetStatus("Blocked: " + reason, Theme.Red, 6000); return; }
            string dir = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "PowerProc", "Dumps");
            string file = System.IO.Path.Combine(dir, $"{System.IO.Path.GetFileNameWithoutExtension(p.Name)}_{p.Id}_{DateTime.Now:yyyyMMdd-HHmmss}.dmp");
            App.Confirm("Mini dump", $"Write a mini dump of {p.Name} ({p.Id}) to {file}?", () =>
            {
                try
                {
                    var fi = ProcessDump.Write(p.Id, file, DumpKind.Mini, p.StartTime);
                    App.SetStatus($"Dump written: {fi.FullName} ({Fmt.Bytes(fi.Length)})", Theme.Green, 10000);
                }
                catch (Exception ex) { App.SetStatus(ex.Message, Theme.Red, 8000); }
            });
        }

        private void CycleSort(int d)
        {
            switch (CurrentTable)
            {
                case Table<ThreadInfo> t: t.CycleSort(d); RefreshThreads(); break;
                case Table<ModuleInfo> t: t.CycleSort(d); SortInto(t, _moduleList ?? new List<ModuleInfo>()); break;
                case Table<HandleInfo> t: t.CycleSort(d); ApplyHandleFilter(); break;
                case Table<MemoryRegion> t: t.CycleSort(d); SortInto(t, _memoryList ?? new List<MemoryRegion>()); break;
            }
        }

        private void ReverseSort()
        {
            switch (CurrentTable)
            {
                case Table<ThreadInfo> t: t.SortDescending = !t.SortDescending; RefreshThreads(); break;
                case Table<ModuleInfo> t: t.SortDescending = !t.SortDescending; SortInto(t, _moduleList ?? new List<ModuleInfo>()); break;
                case Table<HandleInfo> t: t.SortDescending = !t.SortDescending; ApplyHandleFilter(); break;
                case Table<MemoryRegion> t: t.SortDescending = !t.SortDescending; SortInto(t, _memoryList ?? new List<MemoryRegion>()); break;
            }
        }

        public override void Draw(Canvas c, Rect r)
        {
            // tab strip
            int x = 1;
            for (int i = 0; i < Tabs.Length; i++)
            {
                bool on = i == _tab;
                string label = $" {Tabs[i]} ";
                x += c.Text(x, r.Y, label, on ? new Style(Theme.Bg, Theme.Cyan, Attr.Bold) : new Style(Theme.FgDim, Theme.Panel));
                x += 1;
            }
            if (_exited) c.Text(x + 1, r.Y, "process has exited", new Style(Theme.Red, Theme.Bg, Attr.Bold));

            var body = new Rect(r.X, r.Y + 2, r.W, r.H - 2);
            SetPage(body);
            if (_loadError != null && _tab != 0)
            {
                c.Text(2, body.Y + 1, _loadError, new Style(Theme.Yellow, Theme.Bg), r.W - 4);
                return;
            }
            switch (_tab)
            {
                case 0: DrawGeneral(c, body); break;
                case 1: _threads.Draw(c, body); break;
                case 2: _modules.Draw(c, body); break;
                case 3:
                    if (_handleFilter.Length > 0) c.Text(r.W - 30, r.Y, $"filter: \"{_handleFilter}\"", new Style(Theme.Yellow, Theme.Bg));
                    _handles.Draw(c, body);
                    break;
                case 4:
                {
                    long exec = _memoryList?.Where(m => m.Type == "Private" && m.IsExecutable).Sum(m => (long)m.Size) ?? 0;
                    if (exec > 0) c.Text(r.W - 44, r.Y, $"⚠ {Fmt.Bytes(exec)} private executable", new Style(Theme.Red, Theme.Bg, Attr.Bold));
                    _memory.Draw(c, body);
                    break;
                }
                case 5: _net.Draw(c, body); break;
                case 6: _token.Draw(c, body); break;
                case 7: _env.Draw(c, body); break;
                case 8:
                    if (_asmStatus != null) c.Text(2, body.Y + (_asm.Rows?.Count > 0 ? body.H - 1 : 1), _asmStatus, Theme.Dim, r.W - 4);
                    if (_asm.Rows?.Count > 0) _asm.Draw(c, body);
                    break;
            }
        }

        private void DrawGeneral(Canvas c, Rect r)
        {
            var p = _p;
            int graphW = Math.Min(60, r.W / 2 - 2);
            bool graphs = r.W >= 100;
            int textW = graphs ? r.W - graphW - 4 : r.W - 2;
            var lines = new List<(string k, string v, int color)>
            {
                ("Name", p.Name, Theme.Fg),
                ("PID", $"{p.Id}   parent: {p.ParentName ?? "?"} ({p.ParentId})", Theme.Fg),
                ("Status", p.IsSuspended ? "Suspended" : _exited ? "Exited" : "Running", p.IsSuspended ? Theme.Yellow : _exited ? Theme.Red : Theme.Green),
                ("Path", p.Path ?? "(access denied)", Theme.Fg),
                ("Command line", p.CommandLine ?? "(access denied)", Theme.Fg),
                ("Description", p.Description, Theme.Fg),
                ("Company", p.Company, Theme.FgDim),
                ("Version", p.FileVersion, Theme.FgDim),
                ("User", p.UserName, Theme.Fg),
                ("Integrity", p.IntegrityLevel + (p.IsElevated == true ? " · elevated" : "") + (p.ElevationType != null ? $" · {p.ElevationType} token" : ""), Theme.Fg),
                ("Protection", p.Protection, p.Protection != null && p.Protection != "None" ? Theme.Yellow : Theme.FgDim),
                ("Architecture", p.Architecture, Theme.FgDim),
                ("Session", p.SessionId.ToString(), Theme.FgDim),
                ("Started", p.StartTime == DateTime.MinValue ? "" : $"{p.StartTime:yyyy-MM-dd HH:mm:ss}  ({Fmt.Duration(DateTime.Now - p.StartTime)} ago)", Theme.Fg),
                ("Services", p.Services.Length == 0 ? null : string.Join(", ", p.Services), Theme.Pink),
                ("", "", 0),
                ("CPU", $"{p.CpuPercent:0.00}%   total {p.TotalProcessorTime:h\\:mm\\:ss}  (user {p.UserTime:h\\:mm\\:ss}, kernel {p.KernelTime:h\\:mm\\:ss})", Theme.Fg),
                ("Priority", $"{ProcessActions.GetPriority(p.Id)?.ToString() ?? "?"} (base {p.BasePriority})", Theme.Fg),
                ("Private bytes", $"{Fmt.Bytes(p.PrivateBytes)}   peak {Fmt.Bytes(p.PeakPrivateBytes)}", Theme.Fg),
                ("Working set", $"{Fmt.Bytes(p.WorkingSet)}   private {Fmt.Bytes(p.PrivateWorkingSet)}   peak {Fmt.Bytes(p.PeakWorkingSet)}", Theme.Fg),
                ("Virtual size", Fmt.Bytes(p.VirtualSize), Theme.FgDim),
                ("Page faults", $"{p.PageFaults:N0}  (+{p.PageFaultsDelta:N0}/refresh)  hard {p.HardFaults:N0}", Theme.FgDim),
                ("I/O", $"read {Fmt.Bytes(p.ReadBytes)} ({p.ReadOperations:N0} ops)   write {Fmt.Bytes(p.WriteBytes)} ({p.WriteOperations:N0} ops)   other {Fmt.Bytes(p.OtherBytes)}", Theme.Fg),
                ("I/O rate", $"{Fmt.Rate(p.IoBytesPerSec)}", Theme.Teal),
                ("Threads", $"{p.ThreadCount}", Theme.Fg),
                ("Handles", $"{p.HandleCount:N0}", Theme.Fg),
                ("GPU", App.Gpu.TryGetValue(p.Id, out var gpu) ? $"{gpu.Percent:0.0}% {gpu.Engine}   dedicated {Fmt.Bytes(gpu.DedicatedBytes)}   shared {Fmt.Bytes(gpu.SharedBytes)}" : null, Theme.Fg),
                ("", "", 0),
                (".NET", _runtimeText, Theme.Accent),
                ("Job", _jobText, Theme.FgDim),
                ("Autostart", _autostartText ?? (_blocked == null ? "…" : null), _autostartText != null && !_autostartText.StartsWith("not") ? Theme.Yellow : Theme.FgDim),
            };
            if (_blocked != null) lines.Insert(0, ("Note", _blocked, Theme.Yellow));

            // wrap long values
            var rows = new List<(string k, string v, int color)>();
            int vw = Math.Max(10, textW - 16);
            foreach (var (k, v, col) in lines)
            {
                if (v == null) continue;
                if (v.Length <= vw) { rows.Add((k, v, col)); continue; }
                const int maxLines = 4;
                for (int i = 0, line = 0; i < v.Length && line < maxLines; i += vw, line++)
                {
                    string part = v.Substring(i, Math.Min(vw, v.Length - i));
                    if (line == maxLines - 1 && i + vw < v.Length) part = part.Substring(0, Math.Max(0, part.Length - 1)) + "…";
                    rows.Add((i == 0 ? k : "", part, col));
                }
            }
            _scrollGeneral = Math.Clamp(_scrollGeneral, 0, Math.Max(0, rows.Count - r.H));
            for (int i = 0; i < r.H && i + _scrollGeneral < rows.Count; i++)
            {
                var (k, v, col) = rows[i + _scrollGeneral];
                c.Text(r.X + 2, r.Y + i, k, Theme.Dim, 14);
                c.Text(r.X + 16, r.Y + i, v, new Style(col == 0 ? Theme.Fg : col, Theme.Bg), vw);
            }

            if (!graphs) return;
            int gx = r.Right - graphW - 2;
            int gh = Math.Max(4, Math.Min(10, r.H / 2 - 1));
            var cpuR = new Rect(gx, r.Y, graphW, gh);
            c.Box(cpuR, new Style(Theme.FgFaint, Theme.Bg), $"CPU {p.CpuPercent:0.00}%", new Style(Theme.Heat(p.CpuPercent * 4), Theme.Bg, Attr.Bold));
            double cmax = Math.Max(5, Graph.NiceMax(_cpu.Max(graphW * 2)));
            Graph.Braille(c, cpuR.Inset(1, 1), _cpu, cmax, v => Theme.Heat(v), Theme.Bg);
            var memR = new Rect(gx, r.Y + gh, graphW, gh);
            c.Box(memR, new Style(Theme.FgFaint, Theme.Bg), $"Private bytes {Fmt.Bytes(p.PrivateBytes)}", new Style(Theme.Magenta, Theme.Bg, Attr.Bold));
            Graph.Braille(c, memR.Inset(1, 1), _mem, 0, _ => Theme.Magenta, Theme.Bg);
        }
    }
}
