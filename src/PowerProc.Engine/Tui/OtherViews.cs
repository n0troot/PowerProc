using System;
using System.Collections.Generic;
using System.Linq;

namespace PowerProc.Tui
{
    internal sealed class ServicesView : View
    {
        private readonly Table<ServiceInfo> _table = new Table<ServiceInfo>();
        private string _filter = "";
        private bool _runningOnly;
        private string _selected;

        public ServicesView(PowerProcApp app) : base(app)
        {
            _table.Columns.Add(new Column<ServiceInfo> { Title = "Name", Width = 26, Text = s => s.Name, Style = (s, st) => st.WithFg(Theme.Pink), Sort = (a, b) => string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase) });
            _table.Columns.Add(new Column<ServiceInfo> { Title = "Display name", Flex = true, Width = 30, Text = s => s.DisplayName, Sort = (a, b) => string.Compare(a.DisplayName, b.DisplayName, StringComparison.OrdinalIgnoreCase) });
            _table.Columns.Add(new Column<ServiceInfo>
            {
                Title = "State", Width = 12, Text = s => s.State,
                Style = (s, st) => st.WithFg(s.State == "Running" ? Theme.Green : s.State == "Stopped" ? Theme.FgDim : Theme.Yellow),
                Sort = (a, b) => string.Compare(a.State, b.State, StringComparison.Ordinal),
            });
            _table.Columns.Add(new Column<ServiceInfo> { Title = "Start", Width = 10, Priority = 3, Text = s => s.StartType, Style = (s, st) => st.WithFg(s.StartType == "Disabled" ? Theme.FgFaint : Theme.FgDim), Sort = (a, b) => string.Compare(a.StartType, b.StartType, StringComparison.Ordinal) });
            _table.Columns.Add(new Column<ServiceInfo> { Title = "PID", Width = 7, AlignRight = true, Text = s => s.ProcessId == 0 ? "" : s.ProcessId.ToString(), Style = (s, st) => st.WithFg(Theme.FgDim), Sort = (a, b) => a.ProcessId.CompareTo(b.ProcessId) });
            _table.Columns.Add(new Column<ServiceInfo> { Title = "Process", Width = 16, Priority = 4, Text = s => s.ProcessName, Sort = (a, b) => string.Compare(a.ProcessName, b.ProcessName, StringComparison.OrdinalIgnoreCase) });
            _table.Columns.Add(new Column<ServiceInfo> { Title = "Account", Width = 22, Priority = 2, Text = s => s.Account, Style = (s, st) => st.WithFg(Theme.FgDim), Sort = (a, b) => string.Compare(a.Account, b.Account, StringComparison.OrdinalIgnoreCase) });
            _table.Columns.Add(new Column<ServiceInfo> { Title = "Type", Width = 12, Priority = 1, Text = s => s.ServiceType, Style = (s, st) => st.WithFg(Theme.FgDim) });
            _table.SortColumn = 0;
            _table.SortDescending = false;
        }

        public override string Title => "Services";
        public override string Hints => "/ filter  Enter host process  g running only  <> sort  o reverse";

        public override void OnRefresh() => Rebuild();
        public override void OnShow() => Rebuild();

        private void Rebuild()
        {
            _selected = _table.SelectedItem?.Name ?? _selected;
            IEnumerable<ServiceInfo> rows = App.Services;
            if (_runningOnly) rows = rows.Where(s => s.State == "Running");
            if (_filter.Length > 0)
                rows = rows.Where(s => s.Name.Contains(_filter, StringComparison.OrdinalIgnoreCase)
                                       || (s.DisplayName?.Contains(_filter, StringComparison.OrdinalIgnoreCase) ?? false)
                                       || (s.ProcessName?.Contains(_filter, StringComparison.OrdinalIgnoreCase) ?? false)
                                       || s.ProcessId.ToString() == _filter);
            var list = rows.ToList();
            var cmp = _table.CurrentComparison;
            if (cmp != null) list.Sort(cmp);
            _table.Rows = list;
            if (_selected != null)
            {
                int i = list.FindIndex(s => s.Name == _selected);
                if (i >= 0) _table.Selected = i;
            }
        }

        public override bool HandleKey(ConsoleKeyInfo k)
        {
            if (_table.HandleKey(k, PageSize)) { _selected = _table.SelectedItem?.Name; return true; }
            switch (k.Key)
            {
                case ConsoleKey.Enter:
                {
                    var s = _table.SelectedItem;
                    var p = s != null && s.ProcessId != 0 ? App.Procs.Get(s.ProcessId) : null;
                    if (p != null) App.OpenDetails(p);
                    else App.SetStatus("Service is not running", Theme.Yellow);
                    return true;
                }
                case ConsoleKey.Escape:
                    if (_filter.Length > 0) { _filter = ""; Rebuild(); return true; }
                    return false;
            }
            switch (k.KeyChar)
            {
                case '/': App.BeginInput("Filter:", _filter, f => { _filter = f; Rebuild(); }); return true;
                case 'g': _runningOnly = !_runningOnly; Rebuild(); return true;
                case '<': case ',': _table.CycleSort(-1); Rebuild(); return true;
                case '>': case '.': _table.CycleSort(1); Rebuild(); return true;
                case 'o': _table.SortDescending = !_table.SortDescending; Rebuild(); return true;
            }
            return false;
        }

        public override void Draw(Canvas c, Rect r)
        {
            int running = App.Services.Count(s => s.State == "Running");
            string line = $" {_table.Rows.Count} services · {running} running{(_runningOnly ? " · running only" : "")}";
            int x = c.Text(0, r.Y, line, Theme.Dim);
            if (_filter.Length > 0) c.Text(x + 2, r.Y, $"filter: \"{_filter}\"", new Style(Theme.Yellow, Theme.Bg));
            var tr = new Rect(r.X, r.Y + 1, r.W, r.H - 1);
            SetPage(tr);
            _table.Draw(c, tr);
        }
    }

    internal sealed class NetworkView : View
    {
        private sealed class Row
        {
            public ConnectionInfo C;
            public bool New, Gone;
        }

        private readonly Table<Row> _table = new Table<Row>();
        private readonly Dictionary<string, (ConnectionInfo c, int ttl)> _ghosts = new Dictionary<string, (ConnectionInfo, int)>();
        private readonly Dictionary<string, int> _fresh = new Dictionary<string, int>();
        private HashSet<string> _known;
        private string _filter = "";
        private bool _hideListen;
        private string _selected;

        public NetworkView(PowerProcApp app) : base(app)
        {
            _table.Columns.Add(new Column<Row> { Title = "Process", Width = 20, Text = r => r.C.ProcessName ?? "", Style = (r, s) => s.WithFg(Theme.Fg), Sort = (a, b) => string.Compare(a.C.ProcessName, b.C.ProcessName, StringComparison.OrdinalIgnoreCase) });
            _table.Columns.Add(new Column<Row> { Title = "PID", Width = 7, AlignRight = true, Text = r => r.C.ProcessId.ToString(), Style = (r, s) => s.WithFg(Theme.FgDim), Sort = (a, b) => a.C.ProcessId.CompareTo(b.C.ProcessId) });
            _table.Columns.Add(new Column<Row> { Title = "Proto", Width = 6, Text = r => r.C.Protocol, Style = (r, s) => s.WithFg(Theme.FgDim), Sort = (a, b) => string.Compare(a.C.Protocol, b.C.Protocol, StringComparison.Ordinal) });
            _table.Columns.Add(new Column<Row> { Title = "Local", Width = 24, Priority = 2, Text = r => r.C.Local, Style = (r, s) => s.WithFg(Theme.FgDim), Sort = (a, b) => a.C.LocalPort.CompareTo(b.C.LocalPort) });
            _table.Columns.Add(new Column<Row>
            {
                Title = "Remote", Flex = true, Width = 30,
                Text = r => r.C.RemoteAddress == null ? "" : (r.C.RemoteHost != null ? $"{r.C.RemoteHost}:{r.C.RemotePort}  ({r.C.RemoteAddress})" : r.C.Remote),
                Style = (r, s) => s.WithFg(r.C.RemoteHost != null ? Theme.Cyan : Theme.Fg),
                Sort = (a, b) => string.Compare(a.C.RemoteHost ?? a.C.Remote, b.C.RemoteHost ?? b.C.Remote, StringComparison.OrdinalIgnoreCase),
            });
            _table.Columns.Add(new Column<Row>
            {
                Title = "State", Width = 12, Text = r => r.C.State,
                Style = (r, s) => s.WithFg(r.C.State == "Established" ? Theme.Green : r.C.State == "Listen" ? Theme.Accent : r.C.State == "" ? Theme.FgDim : Theme.Yellow),
                Sort = (a, b) => string.Compare(a.C.State, b.C.State, StringComparison.Ordinal),
            });
            _table.SortColumn = 0;
            _table.SortDescending = false;
            _table.RowStyle = (r, i, s) => r.Gone ? new Style(Theme.FgDim, Theme.GoneRow) : r.New ? s.WithBg(Theme.NewRow) : s;
        }

        public override string Title => "Network";
        public override string Hints => "/ filter  Enter process  l hide listeners/UDP  <> sort  o reverse";

        public override void OnRefresh()
        {
            var now = new HashSet<string>(App.Connections.Select(c => c.Key));
            foreach (var k in _ghosts.Keys.ToList())
            {
                var g = _ghosts[k];
                if (g.ttl <= 1 || now.Contains(k)) _ghosts.Remove(k); else _ghosts[k] = (g.c, g.ttl - 1);
            }
            foreach (var k in _fresh.Keys.ToList()) if (--_fresh[k] <= 0) _fresh.Remove(k);
            if (_known != null)
            {
                foreach (var c in App.Connections) if (!_known.Contains(c.Key)) _fresh[c.Key] = 2;
                foreach (var c in _previous) if (!now.Contains(c.Key) && c.State != "") _ghosts[c.Key] = (c, 2);
            }
            _known = now;
            _previous = App.Connections;
            Rebuild();
        }

        private List<ConnectionInfo> _previous = new List<ConnectionInfo>();

        private void Rebuild()
        {
            _selected = _table.SelectedItem?.C.Key ?? _selected;
            var rows = new List<Row>();
            foreach (var c in App.Connections) rows.Add(new Row { C = c, New = _fresh.ContainsKey(c.Key) });
            foreach (var g in _ghosts.Values) rows.Add(new Row { C = g.c, Gone = true });
            if (_hideListen) rows = rows.Where(r => r.C.State != "Listen" && r.C.State != "").ToList();
            if (_filter.Length > 0)
                rows = rows.Where(r => (r.C.ProcessName?.Contains(_filter, StringComparison.OrdinalIgnoreCase) ?? false)
                                       || r.C.Local.Contains(_filter) || r.C.Remote.Contains(_filter)
                                       || (r.C.RemoteHost?.Contains(_filter, StringComparison.OrdinalIgnoreCase) ?? false)
                                       || r.C.ProcessId.ToString() == _filter
                                       || r.C.State.Contains(_filter, StringComparison.OrdinalIgnoreCase)).ToList();
            var cmp = _table.CurrentComparison;
            if (cmp != null) rows.Sort(cmp);
            _table.Rows = rows;
            if (_selected != null)
            {
                int i = rows.FindIndex(r => r.C.Key == _selected);
                if (i >= 0) _table.Selected = i;
            }
        }

        public override bool HandleKey(ConsoleKeyInfo k)
        {
            if (_table.HandleKey(k, PageSize)) { _selected = _table.SelectedItem?.C.Key; return true; }
            switch (k.Key)
            {
                case ConsoleKey.Enter:
                {
                    var p = _table.SelectedItem != null ? App.Procs.Get(_table.SelectedItem.C.ProcessId) : null;
                    if (p != null) App.OpenDetails(p);
                    return true;
                }
                case ConsoleKey.Escape:
                    if (_filter.Length > 0) { _filter = ""; Rebuild(); return true; }
                    return false;
            }
            switch (k.KeyChar)
            {
                case '/': App.BeginInput("Filter:", _filter, f => { _filter = f; Rebuild(); }); return true;
                case 'l': _hideListen = !_hideListen; Rebuild(); return true;
                case '<': case ',': _table.CycleSort(-1); Rebuild(); return true;
                case '>': case '.': _table.CycleSort(1); Rebuild(); return true;
                case 'o': _table.SortDescending = !_table.SortDescending; Rebuild(); return true;
            }
            return false;
        }

        public override void Draw(Canvas c, Rect r)
        {
            int est = App.Connections.Count(x => x.State == "Established");
            int listen = App.Connections.Count(x => x.State == "Listen");
            string line = $" {App.Connections.Count} endpoints · {est} established · {listen} listening{(_hideListen ? " · hiding listeners/UDP" : "")}";
            int x = c.Text(0, r.Y, line, Theme.Dim);
            if (_filter.Length > 0) c.Text(x + 2, r.Y, $"filter: \"{_filter}\"", new Style(Theme.Yellow, Theme.Bg));
            var tr = new Rect(r.X, r.Y + 1, r.W, r.H - 1);
            SetPage(tr);
            _table.Draw(c, tr);
        }
    }

    internal sealed class SystemView : View
    {
        public SystemView(PowerProcApp app) : base(app) { }
        public override string Title => "System";
        public override string Hints => "Space pause  [ ] refresh rate";

        public override void Draw(Canvas c, Rect r)
        {
            var s = App.Sys.Last;
            if (s == null) return;
            bool wide = r.W >= 110;
            int leftW = wide ? r.W * 64 / 100 : r.W;
            var left = new Rect(r.X, r.Y, leftW, r.H);
            int gh = Math.Max(4, left.H / 4);

            var cpuR = new Rect(left.X, left.Y, left.W, gh);
            var memR = new Rect(left.X, left.Y + gh, left.W, gh);
            var ioR = new Rect(left.X, left.Y + 2 * gh, left.W, gh);
            var netR = new Rect(left.X, left.Y + 3 * gh, left.W, left.H - 3 * gh);

            Panel(c, cpuR, $"CPU  {s.CpuPercent:0.0}%  (kernel {s.KernelCpuPercent:0.0}%)", Theme.Heat(s.CpuPercent));
            Graph.Braille(c, cpuR.Inset(1, 1), App.Sys.CpuHistory, 100, Theme.Heat, Theme.Bg, App.Sys.KernelHistory, Theme.Red);

            Panel(c, memR, $"Memory  {Fmt.Bytes(s.UsedMemory)} / {Fmt.Bytes(s.TotalMemory)}  ({s.MemoryPercent:0.0}%)   commit {Fmt.Bytes(s.CommitTotal)} / {Fmt.Bytes(s.CommitLimit)}", Theme.Magenta);
            Graph.Braille(c, memR.Inset(1, 1), App.Sys.MemoryHistory, 100, p => Theme.Lerp(Theme.Accent, Theme.Magenta, p / 100), Theme.Bg, App.Sys.CommitHistory, Theme.FgFaint);

            double ioMax = Graph.NiceMax(Math.Max(1, App.Sys.IoHistory.Max(ioR.W * 2)));
            Panel(c, ioR, $"I/O  {Fmt.Bytes(s.IoTotalBytesPerSec)}/s   (read {Fmt.Bytes(s.IoReadBytesPerSec)}/s · write {Fmt.Bytes(s.IoWriteBytesPerSec)}/s)   scale {Fmt.Bytes(ioMax)}/s", Theme.Teal);
            Graph.Braille(c, ioR.Inset(1, 1), App.Sys.IoHistory, ioMax, _ => Theme.Teal, Theme.Bg);

            double netMax = Graph.NiceMax(Math.Max(1, Math.Max(App.Sys.NetRxHistory.Max(netR.W * 2), App.Sys.NetTxHistory.Max(netR.W * 2))));
            Panel(c, netR, $"Network  ↓ {Fmt.Bytes(s.NetReceiveBytesPerSec)}/s   ↑ {Fmt.Bytes(s.NetSendBytesPerSec)}/s   scale {Fmt.Bytes(netMax)}/s", Theme.Green);
            Graph.Braille(c, netR.Inset(1, 1), App.Sys.NetRxHistory, netMax, _ => Theme.Green, Theme.Bg, App.Sys.NetTxHistory, Theme.Orange);

            if (!wide) return;
            var right = new Rect(r.X + leftW, r.Y, r.W - leftW, r.H);
            int cores = s.CoreCpuPercent.Length;
            int cols = cores > 16 ? 2 : 1;
            int coreRows = (cores + cols - 1) / cols;
            var coreR = new Rect(right.X, right.Y, right.W, Math.Min(right.H / 2, coreRows + 2));
            Panel(c, coreR, $"{cores} logical processors", Theme.Accent);
            int colW = (coreR.W - 2) / cols;
            for (int i = 0; i < cores; i++)
            {
                int row = i % coreRows, col = i / coreRows;
                if (row >= coreR.H - 2) continue;
                int x = coreR.X + 1 + col * colW, y = coreR.Y + 1 + row;
                double v = s.CoreCpuPercent[i];
                c.Text(x, y, $"{i,3} ", Theme.Dim);
                int barW = Math.Max(4, colW - 12);
                Graph.Meter(c, x + 4, y, barW, v, Theme.Heat(v), Theme.Panel);
                c.Text(x + 5 + barW, y, $"{v,5:0}%", new Style(Theme.Heat(v), Theme.Bg));
            }

            var statR = new Rect(right.X, coreR.Bottom, right.W, right.H - coreR.H);
            Panel(c, statR, "System", Theme.Accent);
            var kv = new List<(string, string)>
            {
                ("Computer", s.ComputerName),
                ("CPU", s.CpuName ?? ""),
                ("OS", s.OSVersion),
                ("Uptime", Fmt.Duration(s.Uptime) + $"  (boot {s.BootTime:yyyy-MM-dd HH:mm})"),
                ("Processes", Fmt.Count(s.ProcessCount)),
                ("Threads", Fmt.Count(s.ThreadCount)),
                ("Handles", Fmt.Count(s.HandleCount)),
                ("Physical", $"{Fmt.Bytes(s.AvailableMemory)} free of {Fmt.Bytes(s.TotalMemory)}"),
                ("Commit", $"{Fmt.Bytes(s.CommitTotal)} / {Fmt.Bytes(s.CommitLimit)} (peak {Fmt.Bytes(s.CommitPeak)})"),
                ("Cache", Fmt.Bytes(s.SystemCache)),
                ("Paged pool", Fmt.Bytes(s.KernelPaged)),
                ("Nonpaged", Fmt.Bytes(s.KernelNonPaged)),
                ("Snapshot", $"{App.Procs.LastRefreshDuration.TotalMilliseconds:0} ms every {App.RefreshMs} ms"),
            };
            int yy = statR.Y + 1;
            foreach (var (k, v) in kv)
            {
                if (yy >= statR.Bottom - 1) break;
                c.Text(statR.X + 2, yy, k, Theme.Dim, 12);
                c.TextCell(statR.X + 14, yy, v, Theme.Normal, statR.W - 16);
                yy++;
            }
        }

        private static void Panel(Canvas c, Rect r, string title, int color)
        {
            c.Box(r, new Style(Theme.FgFaint, Theme.Bg), title, new Style(color, Theme.Bg, Attr.Bold));
        }
    }
}
