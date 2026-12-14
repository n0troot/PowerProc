using System;
using System.Collections.Generic;
using System.Linq;

namespace PowerProc.Tui
{
    /// <summary>System Informer-style process properties, with tabs.</summary>
    internal sealed class DetailsView : View
    {
        private static readonly string[] Tabs = { "General", "Threads", "Modules", "Handles", "Memory", "Network", "Token" };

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
        }

        public override string Title => $"{_p.Name} ({_pid}){(_exited ? " — exited" : "")}";

        public override string Hints => "←→ tabs  Esc back  k kill  s suspend  r resume  p priority  a activity  R reload" + (_tab == 3 ? "  / filter" : "");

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

        public override void OnShow() => LoadTab();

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
            foreach (var t in list) t.StartSymbol = ProcessMemory.ResolveAddress(t.Win32StartAddress, _moduleList);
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
            1 => _threads, 2 => _modules, 3 => _handles, 4 => _memory, 5 => _net, 6 => _token, _ => null,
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
                _ => false,
            };
            if (moved) return true;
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
            if (k.KeyChar >= '1' && k.KeyChar <= '7' && (k.Modifiers & ConsoleModifiers.Alt) != 0)
            {
                _tab = k.KeyChar - '1';
                LoadTab();
                return true;
            }
            return false;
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
