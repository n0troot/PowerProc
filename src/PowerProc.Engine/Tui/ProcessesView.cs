using System;
using System.Collections.Generic;
using System.Linq;

namespace PowerProc.Tui
{
    internal sealed class ProcessesView : View
    {
        private sealed class Row
        {
            public ProcessInfo P;
            public string Prefix = "";
            public bool HasChildren;
            public bool Collapsed;
            public bool Gone;
            public bool New;
        }

        private readonly Table<Row> _table = new Table<Row>();
        private readonly HashSet<int> _collapsed = new HashSet<int>();
        private readonly Dictionary<string, (ProcessInfo p, int ttl)> _ghosts = new Dictionary<string, (ProcessInfo, int)>();
        private readonly Dictionary<string, int> _fresh = new Dictionary<string, int>();
        private bool _tree;
        private bool _onlyMine;
        private string _filter = "";
        private string _selectedKey;
        private readonly string _mySid;

        public ProcessesView(PowerProcApp app) : base(app)
        {
            _tree = app.Options.Tree;
            try { _mySid = ProcessInspector.GetTokenUserSid(Environment.ProcessId); } catch { }

            _table.Columns.Add(new Column<Row>
            {
                Title = "Name", Flex = true, Width = 30,
                Text = r => r.Prefix + (r.HasChildren && r.Collapsed ? "▸ " : "") + r.P.Name + (r.P.IsSuspended ? "  ⏸" : ""),
                Style = (r, s) => s.WithFg(NameColor(r)),
                Sort = (a, b) => string.Compare(a.P.Name, b.P.Name, StringComparison.OrdinalIgnoreCase),
            });
            _table.Columns.Add(new Column<Row> { Title = "PID", Width = 7, AlignRight = true, Text = r => r.P.Id.ToString(), Style = (r, s) => s.WithFg(Theme.FgDim), Sort = (a, b) => a.P.Id.CompareTo(b.P.Id) });
            _table.Columns.Add(new Column<Row>
            {
                Title = "CPU", Width = 6, AlignRight = true,
                Text = r => r.Gone ? "" : Fmt.Pct(r.P.CpuPercent),
                Style = (r, s) => s.WithFg(r.P.CpuPercent >= 0.05 ? Theme.Heat(Math.Min(100, r.P.CpuPercent * 4)) : Theme.FgDim),
                Sort = (a, b) => a.P.CpuPercent.CompareTo(b.P.CpuPercent),
            });
            _table.Columns.Add(new Column<Row> { Title = "Private", Width = 10, AlignRight = true, Text = r => Fmt.Bytes(r.P.PrivateBytes), Sort = (a, b) => a.P.PrivateBytes.CompareTo(b.P.PrivateBytes) });
            _table.Columns.Add(new Column<Row> { Title = "Working set", Width = 11, AlignRight = true, Priority = 5, Text = r => Fmt.Bytes(r.P.WorkingSet), Style = (r, s) => s.WithFg(Theme.FgDim), Sort = (a, b) => a.P.WorkingSet.CompareTo(b.P.WorkingSet) });
            _table.Columns.Add(new Column<Row> { Title = "I/O", Width = 10, AlignRight = true, Priority = 6, Text = r => r.Gone ? "" : Fmt.Rate(r.P.IoBytesPerSec), Style = (r, s) => s.WithFg(Theme.Teal), Sort = (a, b) => a.P.IoBytesPerSec.CompareTo(b.P.IoBytesPerSec) });
            _table.Columns.Add(new Column<Row>
            {
                Title = "GPU", Width = 6, AlignRight = true, Priority = 2,
                Text = r => !r.Gone && App.Gpu.TryGetValue(r.P.Id, out var g) ? Fmt.Pct(g.Percent) : "",
                Style = (r, s) => s.WithFg(App.Gpu.TryGetValue(r.P.Id, out var g) && g.Percent >= 1 ? Theme.Heat(Math.Min(100, g.Percent * 2)) : Theme.FgDim),
                Sort = (a, b) => GpuOf(a).CompareTo(GpuOf(b)),
            });
            _table.Columns.Add(new Column<Row> { Title = "Thr", Width = 5, AlignRight = true, Priority = 2, Text = r => r.P.ThreadCount.ToString(), Style = (r, s) => s.WithFg(Theme.FgDim), Sort = (a, b) => a.P.ThreadCount.CompareTo(b.P.ThreadCount) });
            _table.Columns.Add(new Column<Row> { Title = "Handles", Width = 7, AlignRight = true, Priority = 3, Text = r => r.P.HandleCount.ToString("N0"), Style = (r, s) => s.WithFg(Theme.FgDim), Sort = (a, b) => a.P.HandleCount.CompareTo(b.P.HandleCount) });
            _table.Columns.Add(new Column<Row> { Title = "User", Width = 20, Priority = 4, Text = r => ShortUser(r.P.UserName), Style = (r, s) => s.WithFg(Theme.FgDim), Sort = (a, b) => string.Compare(a.P.UserName, b.P.UserName, StringComparison.OrdinalIgnoreCase) });
            _table.Columns.Add(new Column<Row> { Title = "Description", Width = 30, Priority = 1, Text = r => r.P.Description ?? (r.P.IsService ? string.Join(", ", r.P.Services) : ""), Style = (r, s) => s.WithFg(Theme.FgDim), Sort = (a, b) => string.Compare(a.P.Description, b.P.Description, StringComparison.OrdinalIgnoreCase) });

            _table.SortColumn = _tree ? -1 : 2;
            _table.RowStyle = (r, i, s) => r.Gone ? new Style(Theme.FgDim, Theme.GoneRow) : r.New ? s.WithBg(Theme.NewRow) : s;
        }

        public override string Title => "Processes";

        public override string Hints => "/ filter  Enter details  t tree  <> sort  k kill  s suspend  r resume  p priority  a activity";

        private double GpuOf(Row r) => App.Gpu.TryGetValue(r.P.Id, out var g) ? g.Percent : 0;

        private static string ShortUser(string u)
        {
            if (u == null) return "";
            int i = u.IndexOf('\\');
            return i >= 0 ? u.Substring(i + 1) : u;
        }

        private int NameColor(Row r)
        {
            var p = r.P;
            if (r.Gone) return Theme.FgDim;
            if (p.IsSuspended) return Theme.FgFaint;
            if (p.Id == Environment.ProcessId) return Theme.Cyan;
            if (p.IsService) return Theme.Pink;
            if (p.UserSid == null || p.UserSid == "S-1-5-18" || p.UserSid == "S-1-5-19" || p.UserSid == "S-1-5-20") return Theme.Accent;
            if (p.UserSid != _mySid) return Theme.Magenta;
            if (p.IsElevated == true) return Theme.Yellow;
            return Theme.Fg;
        }

        public void SetFilter(string f)
        {
            _filter = f ?? "";
            Rebuild();
        }

        public override void OnRefresh()
        {
            foreach (var k in _ghosts.Keys.ToList())
            {
                var g = _ghosts[k];
                if (g.ttl <= 1) _ghosts.Remove(k); else _ghosts[k] = (g.p, g.ttl - 1);
            }
            foreach (var k in _fresh.Keys.ToList())
            {
                if (_fresh[k] <= 1) _fresh.Remove(k); else _fresh[k]--;
            }
            foreach (var p in App.Procs.Removed) _ghosts[p.Key] = (p, 2);
            foreach (var p in App.Procs.Added) _fresh[p.Key] = 2;
            Rebuild();
        }

        private bool Matches(ProcessInfo p)
        {
            if (_onlyMine && p.UserSid != _mySid) return false;
            if (_filter.Length == 0) return true;
            string f = _filter;
            return p.Name.Contains(f, StringComparison.OrdinalIgnoreCase)
                   || p.Id.ToString() == f
                   || (p.UserName?.Contains(f, StringComparison.OrdinalIgnoreCase) ?? false)
                   || (p.Description?.Contains(f, StringComparison.OrdinalIgnoreCase) ?? false)
                   || (p.CommandLine?.Contains(f, StringComparison.OrdinalIgnoreCase) ?? false)
                   || p.Services.Any(s => s.Contains(f, StringComparison.OrdinalIgnoreCase));
        }

        private void Rebuild()
        {
            _selectedKey = _table.SelectedItem?.P.Key ?? _selectedKey;
            var all = new List<ProcessInfo>(App.Procs.Processes);
            var ghostKeys = new HashSet<string>(_ghosts.Keys);
            foreach (var g in _ghosts.Values) all.Add(g.p);

            var rows = new List<Row>(all.Count);
            var cmp = _table.CurrentComparison;
            bool filtering = _filter.Length > 0 || _onlyMine;
            if (_tree && !filtering)
            {
                Comparison<ProcessInfo> sib = null;
                if (cmp != null) sib = (a, b) => cmp(new Row { P = a }, new Row { P = b });
                foreach (var n in ProcessTree.Build(all, sib, _collapsed))
                {
                    rows.Add(new Row
                    {
                        P = n.Process, Prefix = n.Prefix, HasChildren = n.HasChildren,
                        Collapsed = _collapsed.Contains(n.Process.Id),
                        Gone = ghostKeys.Contains(n.Process.Key), New = _fresh.ContainsKey(n.Process.Key),
                    });
                }
            }
            else
            {
                foreach (var p in all)
                {
                    if (!Matches(p)) continue;
                    rows.Add(new Row { P = p, Gone = ghostKeys.Contains(p.Key), New = _fresh.ContainsKey(p.Key) });
                }
                rows.Sort(cmp ?? ((a, b) => b.P.CpuPercent.CompareTo(a.P.CpuPercent)));
            }
            _table.Rows = rows;
            if (_selectedKey != null)
            {
                int idx = rows.FindIndex(r => r.P.Key == _selectedKey);
                if (idx < 0) idx = rows.FindIndex(r => r.P.Id.ToString() == _selectedKey.Split(':')[0]);
                if (idx >= 0) _table.Selected = idx;
            }
        }

        public ProcessInfo Selected
        {
            get
            {
                var r = _table.SelectedItem;
                return r == null || r.Gone ? null : r.P;
            }
        }

        public override bool HandleKey(ConsoleKeyInfo k)
        {
            if (_table.HandleKey(k, PageSize))
            {
                _selectedKey = _table.SelectedItem?.P.Key;
                return true;
            }
            var sel = _table.SelectedItem;
            switch (k.Key)
            {
                case ConsoleKey.Enter:
                    if (Selected != null) App.OpenDetails(Selected);
                    return true;
                case ConsoleKey.Escape:
                    if (_filter.Length > 0 || _onlyMine) { _filter = ""; _onlyMine = false; Rebuild(); return true; }
                    return false;
                case ConsoleKey.LeftArrow:
                    if (_tree && sel != null)
                    {
                        if (sel.HasChildren && !_collapsed.Contains(sel.P.Id)) _collapsed.Add(sel.P.Id);
                        else
                        {
                            // jump to parent row
                            int idx = _table.Selected - 1;
                            while (idx >= 0 && _table.Rows[idx].P.Id != sel.P.ParentId) idx--;
                            if (idx >= 0) _table.Selected = idx;
                        }
                        _selectedKey = _table.SelectedItem?.P.Key;
                        Rebuild();
                    }
                    return true;
                case ConsoleKey.RightArrow:
                    if (_tree && sel != null && _collapsed.Remove(sel.P.Id)) Rebuild();
                    return true;
                case ConsoleKey.Delete:
                    App.KillProcess(Selected, false);
                    return true;
            }
            switch (k.KeyChar)
            {
                case '/':
                    App.BeginInput("Filter:", _filter, SetFilter);
                    return true;
                case 't':
                    _tree = !_tree;
                    if (!_tree && _table.SortColumn < 0) _table.SortColumn = 2;
                    App.SetStatus(_tree ? "Tree view" : "Flat view");
                    Rebuild();
                    return true;
                case '<':
                case ',':
                    _table.CycleSort(-1);
                    Rebuild();
                    return true;
                case '>':
                case '.':
                    _table.CycleSort(1);
                    Rebuild();
                    return true;
                case 'o':
                    _table.SortDescending = !_table.SortDescending;
                    Rebuild();
                    return true;
                case 'u':
                    _onlyMine = !_onlyMine;
                    App.SetStatus(_onlyMine ? "Showing only your processes" : "Showing all processes");
                    Rebuild();
                    return true;
                case 'k':
                    App.KillProcess(Selected, false);
                    return true;
                case 'K':
                    App.KillProcess(Selected, true);
                    return true;
                case 's':
                    App.SuspendProcess(Selected);
                    return true;
                case 'r':
                    App.ResumeProcess(Selected);
                    return true;
                case 'p':
                    App.ChoosePriority(Selected);
                    return true;
                case 'a':
                    if (Selected != null)
                    {
                        App.ActivityView.FollowProcess(Selected.Id, true);
                        App.SwitchTo(App.ActivityView);
                    }
                    return true;
                case '-':
                    if (_tree) { foreach (var r in _table.Rows) if (r.HasChildren) _collapsed.Add(r.P.Id); Rebuild(); }
                    return true;
                case '+':
                case '=':
                    _collapsed.Clear();
                    Rebuild();
                    return true;
            }
            return false;
        }

        public override void Draw(Canvas c, Rect r)
        {
            var info = new Style(Theme.FgDim, Theme.Bg);
            string mode = _tree && _filter.Length == 0 && !_onlyMine ? "tree" : "flat";
            string sortName = _table.SortColumn >= 0 ? _table.Columns[_table.SortColumn].Title : "start time";
            string line = $" {_table.Rows.Count} processes · {mode} · sorted by {sortName}{(_table.SortDescending ? " ▼" : " ▲")}";
            if (_onlyMine) line += " · only mine";
            int x = c.Text(0, r.Y, line, info);
            if (_filter.Length > 0) c.Text(x + 2, r.Y, $"filter: \"{_filter}\"  (Esc clears)", new Style(Theme.Yellow, Theme.Bg));
            var tr = new Rect(r.X, r.Y + 1, r.W, r.H - 1);
            SetPage(tr);
            _table.Draw(c, tr);
        }
    }
}
