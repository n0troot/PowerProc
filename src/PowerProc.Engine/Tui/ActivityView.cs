using System;
using System.Collections.Generic;
using System.Linq;
using PowerProc.Symbols;
using PowerProc.Tracing;

namespace PowerProc.Tui
{
    /// <summary>The live activity event view.</summary>
    internal sealed class ActivityView : View
    {
        private const int MaxEvents = 200_000;

        private readonly Table<ActivityEvent> _table = new Table<ActivityEvent>();
        private readonly object _lock = new object();
        private List<ActivityEvent> _incoming = new List<ActivityEvent>();
        private readonly List<ActivityEvent> _all = new List<ActivityEvent>();
        private readonly List<ActivityEvent> _visible = new List<ActivityEvent>();
        private ActivityMonitor _monitor;
        private ActivityKinds _kinds = ActivityKinds.Default;
        private CompiledFilter _display;
        private string _text = "";
        private bool _failuresOnly;
        private bool _capturing = true;
        private bool _follow = true;
        private int? _scopePid;
        private string _scopeName;
        private string _error;
        private long _lastMerge;
        private long _total;
        private readonly RingBuffer _rate = new RingBuffer(120);
        private long _rateCount, _rateTick;
        private ActivityStackMode _stacks;
        private string _saveFile;
        private string _replayFile;

        public ActivityView(PowerProcApp app) : base(app)
        {
            _stacks = app.Options.Stacks ? ActivityStackMode.Default : ActivityStackMode.Off;
            _replayFile = app.Options.TraceFile;
            if (_replayFile != null) _kinds = ActivityKinds.All;
            _table.Columns.Add(new Column<ActivityEvent> { Title = "Time", Width = 12, Text = e => e.TimeStamp.ToString("HH:mm:ss.fff"), Style = (e, s) => s.WithFg(Theme.FgDim) });
            _table.Columns.Add(new Column<ActivityEvent> { Title = "Process", Width = 18, Text = e => e.ProcessName, Style = (e, s) => s.WithFg(Theme.Fg) });
            _table.Columns.Add(new Column<ActivityEvent> { Title = "PID", Width = 6, AlignRight = true, Priority = 3, Text = e => e.ProcessId.ToString(), Style = (e, s) => s.WithFg(Theme.FgDim) });
            _table.Columns.Add(new Column<ActivityEvent> { Title = "Operation", Width = 24, Text = e => e.Operation, Style = (e, s) => s.WithFg(CategoryColor(e.Category)) });
            _table.Columns.Add(new Column<ActivityEvent> { Title = "Path", Flex = true, Width = 40, Text = e => e.Path });
            _table.Columns.Add(new Column<ActivityEvent> { Title = "Result", Width = 16, Priority = 4, Text = e => e.Result, Style = (e, s) => s.WithFg(e.IsFailure ? Theme.Red : Theme.FgDim) });
            _table.Columns.Add(new Column<ActivityEvent> { Title = "Detail", Width = 44, Priority = 1, Text = e => e.Detail, Style = (e, s) => s.WithFg(Theme.FgDim) });
            CompileDisplay();
        }

        public override string Title => "Activity";

        public override string Hints => _error != null
            ? ""
            : _replayFile != null
                ? "/ filter  f r n p i d kinds  x failures  a only this proc  A all  End tail  Enter details"
                : "Space capture  / filter  f r n p i d kinds  x failures  a follow proc  k stacks  S save  c clear  Enter details";

        internal static int CategoryColor(ActivityCategory c) => c switch
        {
            ActivityCategory.File => Theme.Cyan,
            ActivityCategory.Registry => Theme.Magenta,
            ActivityCategory.Network => Theme.Green,
            ActivityCategory.Process => Theme.Yellow,
            ActivityCategory.Image => Theme.Accent,
            ActivityCategory.Dns => Theme.Orange,
            _ => Theme.FgDim,
        };

        public override void OnShow() => EnsureStarted();

        public void FollowProcess(int pid, bool includeChildren)
        {
            _scopePid = pid;
            _scopeName = App.Procs.Get(pid)?.Name ?? pid.ToString();
            if (_replayFile != null)
            {
                // A recording can't be re-filtered at the source: narrow what's shown instead.
                _scopeName = _all.FirstOrDefault(e => e.ProcessId == pid)?.ProcessName ?? _scopeName;
                CompileDisplay();
                Refilter();
                App.SetStatus($"Showing only {_scopeName} ({pid})", Theme.Cyan);
                return;
            }
            if (_monitor != null) _monitor.Filter = MonitorFilter();
            lock (_lock) { _all.Clear(); _visible.Clear(); _incoming.Clear(); }
            App.SetStatus($"Following {_scopeName} ({pid}) and its children", Theme.Cyan);
        }

        private ActivityFilter MonitorFilter() => new ActivityFilter
        {
            Kinds = _kinds,
            ExcludeSelf = true,
            ProcessIds = _scopePid.HasValue ? new[] { _scopePid.Value } : null,
            IncludeChildren = _scopePid.HasValue,
        };

        private void EnsureStarted()
        {
            if (_monitor != null || _error != null) return;
            if (_replayFile != null) { StartMonitor(); return; }
            if (!App.IsElevated)
            {
                _error = "Live activity tracing uses ETW kernel providers and needs an elevated PowerShell (Run as Administrator).";
                return;
            }
            StartMonitor();
        }

        private void StartMonitor()
        {
            try
            {
                ActivityMonitor m;
                if (_replayFile != null)
                {
                    m = ActivityMonitor.OpenTrace(_replayFile, new ActivityFilter { Kinds = ActivityKinds.All, ExcludeSelf = false });
                    m.QueueEvents = false;
                }
                else
                {
                    m = new ActivityMonitor(MonitorFilter()) { QueueEvents = false, Stacks = _stacks, OutputFile = _saveFile };
                }
                m.EventEmitted += OnEvent;
                m.Start();
                _monitor = m;
            }
            catch (Exception ex)
            {
                _error = (_replayFile != null ? "Could not open the trace: " : "Could not start tracing: ") + ex.Message;
            }
        }

        private void RestartMonitor()
        {
            var old = _monitor;
            _monitor = null;
            if (old != null)
            {
                old.EventEmitted -= OnEvent;
                try { old.Dispose(); } catch { }
            }
            if (_error == null) StartMonitor();
        }

        private void OnEvent(ActivityEvent e)
        {
            if (!_capturing && _replayFile == null) return;
            lock (_lock) _incoming.Add(e);
        }

        public override void Dispose()
        {
            var m = _monitor;
            _monitor = null;
            if (m != null)
            {
                m.EventEmitted -= OnEvent;
                m.Dispose();
            }
        }

        private void CompileDisplay()
        {
            bool replay = _replayFile != null;
            _display = new ActivityFilter
            {
                Kinds = replay ? _kinds : ActivityKinds.All,
                ExcludeSelf = false,
                Text = _text,
                FailuresOnly = _failuresOnly,
                ProcessIds = replay && _scopePid.HasValue ? new[] { _scopePid.Value } : null,
            }.Compile();
        }

        private void Refilter()
        {
            lock (_lock)
            {
                _visible.Clear();
                foreach (var e in _all) if (_display.Matches(e, false)) _visible.Add(e);
            }
            _table.Rows = _visible;
            if (_follow) _table.End();
        }

        /// <summary>Moves newly arrived events into the buffer (at most ~12 times a second).</summary>
        private bool Merge()
        {
            long now = Environment.TickCount64;
            if (now - _lastMerge < 80) return false;
            _lastMerge = now;
            List<ActivityEvent> batch;
            lock (_lock)
            {
                if (_incoming.Count == 0) { TickRate(0); return false; }
                batch = _incoming;
                _incoming = new List<ActivityEvent>(Math.Min(65536, batch.Count * 2));
                _all.AddRange(batch);
                foreach (var e in batch) if (_display.Matches(e, false)) _visible.Add(e);
                if (_all.Count > MaxEvents)
                {
                    int drop = _all.Count - MaxEvents + MaxEvents / 10;
                    var cutoff = _all[drop - 1].Sequence;
                    _all.RemoveRange(0, drop);
                    int vdrop = _visible.FindIndex(e => e.Sequence > cutoff);
                    if (vdrop < 0) vdrop = _visible.Count;
                    _visible.RemoveRange(0, vdrop);
                    _table.Selected = Math.Max(0, _table.Selected - vdrop);
                }
            }
            _total += batch.Count;
            TickRate(batch.Count);
            _table.Rows = _visible;
            if (_follow) _table.End();
            return true;
        }

        private void TickRate(int n)
        {
            _rateCount += n;
            long now = Environment.TickCount64;
            if (_rateTick == 0) _rateTick = now;
            if (now - _rateTick >= 1000)
            {
                _rate.Add(_rateCount * 1000.0 / (now - _rateTick));
                _rateCount = 0;
                _rateTick = now;
            }
        }

        public override bool WantsRedraw => _monitor != null && Merge();

        private void ToggleKind(ActivityKinds k, string name)
        {
            _kinds ^= k;
            App.SetStatus($"{name} {((_kinds & k) != 0 ? "on" : "off")}", Theme.Cyan);
            if (_replayFile != null) { CompileDisplay(); Refilter(); }
            else RestartMonitor();
        }

        private void ToggleStacks()
        {
            if (_replayFile != null) { App.SetStatus("A recording has the stacks it was made with", Theme.Yellow); return; }
            _stacks = _stacks == ActivityStackMode.Off ? ActivityStackMode.Default : ActivityStackMode.Off;
            RestartMonitor();
            App.SetStatus(_stacks != ActivityStackMode.Off ? "Call stacks on: Enter on an event shows its stack" : "Call stacks off", Theme.Cyan, 6000);
        }

        private void ToggleSave()
        {
            if (_replayFile != null) { App.SetStatus("Already a saved trace: " + _replayFile, Theme.Yellow); return; }
            if (_saveFile == null)
            {
                string dir = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "PowerProc");
                _saveFile = System.IO.Path.Combine(dir, $"trace-{DateTime.Now:yyyyMMdd-HHmmss}.etl");
                RestartMonitor();
                App.SetStatus("Saving to " + _saveFile + " (S stops)", Theme.Red, 8000);
            }
            else
            {
                string saved = _saveFile;
                _saveFile = null;
                RestartMonitor(); // stopping the old session writes the .etl and its .ppmeta.json
                App.SetStatus("Saved " + saved + "  (reopen: pp -TraceFile <path>)", Theme.Green, 12000);
            }
        }

        public override bool HandleKey(ConsoleKeyInfo k)
        {
            if (_table.HandleKey(k, PageSize))
            {
                _follow = _table.Selected >= _visible.Count - 1;
                return true;
            }
            switch (k.Key)
            {
                case ConsoleKey.Spacebar:
                    _capturing = !_capturing;
                    App.SetStatus(_capturing ? "Capture on" : "Capture paused (events are discarded)", _capturing ? Theme.Green : Theme.Yellow);
                    return true;
                case ConsoleKey.Enter:
                    ShowEvent(_table.SelectedItem);
                    return true;
                case ConsoleKey.Escape:
                    if (_text.Length > 0 || _failuresOnly) { _text = ""; _failuresOnly = false; CompileDisplay(); Refilter(); return true; }
                    return false;
            }
            switch (k.KeyChar)
            {
                case '/':
                    App.BeginInput("Filter:", _text, t => { _text = t; CompileDisplay(); Refilter(); });
                    return true;
                case 'c':
                    lock (_lock) { _all.Clear(); _visible.Clear(); _incoming.Clear(); }
                    _table.Rows = _visible;
                    _table.Selected = 0;
                    return true;
                case 'x':
                    _failuresOnly = !_failuresOnly;
                    CompileDisplay();
                    Refilter();
                    App.SetStatus(_failuresOnly ? "Showing failures only" : "Showing all results", Theme.Cyan);
                    return true;
                case 'f': ToggleKind(ActivityKinds.File, "File"); return true;
                case 'r': ToggleKind(ActivityKinds.Registry, "Registry"); return true;
                case 'n': ToggleKind(ActivityKinds.Network, "Network"); return true;
                case 'p': ToggleKind(ActivityKinds.Process, "Process"); return true;
                case 'i': ToggleKind(ActivityKinds.Image, "Image"); return true;
                case 'd': ToggleKind(ActivityKinds.Dns, "DNS"); return true;
                case 'k': ToggleStacks(); return true;
                case 'S': ToggleSave(); return true;
                case 'a':
                {
                    var e = _table.SelectedItem;
                    if (e != null) FollowProcess(e.ProcessId, true);
                    return true;
                }
                case 'A':
                    _scopePid = null;
                    _scopeName = null;
                    if (_replayFile != null) { CompileDisplay(); Refilter(); }
                    else if (_monitor != null) _monitor.Filter = MonitorFilter();
                    App.SetStatus("Following all processes", Theme.Cyan);
                    return true;
                case 'g':
                    _follow = true;
                    _table.End();
                    return true;
            }
            if (k.Key == ConsoleKey.End) { _follow = true; return true; }
            return false;
        }

        private void ShowEvent(ActivityEvent e)
        {
            if (e == null) return;
            var s = new Style(Theme.Fg, Theme.Panel);
            var h = new Style(Theme.Accent, Theme.Panel, Attr.Bold);
            var lines = new List<(string, Style)>();
            void Kv(string k, string v)
            {
                if (string.IsNullOrEmpty(v)) return;
                const int width = 96;
                string prefix = $"{k,-13}";
                bool first = true;
                for (int i = 0; i < v.Length; i += width - 14)
                {
                    lines.Add(((first ? prefix : new string(' ', 13)) + " " + v.Substring(i, Math.Min(width - 14, v.Length - i)), s));
                    first = false;
                }
            }
            Kv("Time", e.TimeStamp.ToString("yyyy-MM-dd HH:mm:ss.fffffff"));
            Kv("Process", $"{e.ProcessName} ({e.ProcessId})");
            Kv("Image", e.ProcessPath);
            Kv("Thread", e.ThreadId.ToString());
            Kv("Category", e.Category.ToString());
            Kv("Operation", e.Operation);
            Kv("Path", e.Path);
            Kv("Result", e.Result);
            Kv("Detail", e.Detail);
            Kv("Duration", e.Duration.HasValue ? e.Duration.Value.TotalMilliseconds.ToString("0.0000") + " ms" : null);
            Kv("Command line", e.CommandLine);
            var head = new List<(string, Style)>(lines);
            lines.Clear();
            lines.Add(("", s));
            lines.Add(($"Raw event  {e.RawEventName}", h));
            foreach (var kv in e.RawProperties) Kv("  " + kv.Key, EventDecoder.FormatValue(kv.Value));
            var tail = new List<(string, Style)>(lines);

            var d = App.Message($"Event #{e.Sequence}", Compose(e, head, tail, out bool pending), 100);
            if (!pending) return;
            long next = 0;
            d.Tick = () =>
            {
                long now = Environment.TickCount64;
                if (now < next || !pending) return false;
                next = now + 250;
                var updated = Compose(e, head, tail, out pending);
                d.Lines.Clear();
                d.Lines.AddRange(updated);
                return true;
            };
        }

        /// <summary>The event dialog with its call stack. Never waits for symbols: unresolved frames show
        /// module+offset and <paramref name="pending"/> is set while their PDBs download.</summary>
        private static List<(string, Style)> Compose(ActivityEvent e, List<(string, Style)> head, List<(string, Style)> tail, out bool pending)
        {
            pending = false;
            var lines = new List<(string, Style)>(head);
            if (e.HasStack)
            {
                var frames = e.StackNoWait;
                var h = new Style(Theme.Accent, Theme.Panel, Attr.Bold);
                lines.Add(("", new Style(Theme.Fg, Theme.Panel)));
                int resolvedCount = 0;
                var rows = new List<(string, Style)>();
                foreach (var f in frames)
                {
                    if (f.Resolve(false)) resolvedCount++; else pending = true;
                    var style = new Style(f.IsKernel ? Theme.Magenta : f.Module == null ? Theme.FgDim : Theme.Fg, Theme.Panel);
                    rows.Add(($"  {f.Index,3}  {(f.IsKernel ? "K" : "U")}  {f.Text}", style));
                }
                string note = pending ? $"  (downloading symbols… {SymbolStore.PendingDownloads} PDB(s) left)" : "";
                lines.Add(($"Call stack  {frames.Length} frames, innermost first · K kernel, U user{note}", h));
                lines.AddRange(rows);
            }
            lines.AddRange(tail);
            return lines;
        }

        public override void Draw(Canvas c, Rect r)
        {
            if (_error != null)
            {
                c.Text(2, r.Y + 2, "Activity tracing unavailable", new Style(Theme.Yellow, Theme.Bg, Attr.Bold));
                c.Text(2, r.Y + 4, _error, Theme.Normal, r.W - 4);
                c.Text(2, r.Y + 6, "Everything else (processes, services, network, system) works without elevation.", Theme.Dim, r.W - 4);
                return;
            }
            Merge();

            // status line: capture state, scope, kinds, rate
            int x = 1;
            if (_replayFile != null)
            {
                bool done = _monitor?.IsCompleted ?? false;
                x += c.Text(x, r.Y, done ? "▶ REPLAY " : "▶ LOADING ", new Style(Theme.Green, Theme.Bg, Attr.Bold));
                x += c.Text(x, r.Y, System.IO.Path.GetFileName(_replayFile) + " ", new Style(Theme.FgDim, Theme.Bg));
                x += c.Text(x, r.Y, _scopePid.HasValue ? $"{_scopeName} ({_scopePid}) " : "", new Style(Theme.Cyan, Theme.Bg));
            }
            else
            {
                x += c.Text(x, r.Y, _capturing ? "● REC " : "❚❚ PAUSED ", new Style(_capturing ? Theme.Red : Theme.Yellow, Theme.Bg, Attr.Bold));
                if (_saveFile != null) x += c.Text(x, r.Y, "→ " + System.IO.Path.GetFileName(_saveFile) + " ", new Style(Theme.Red, Theme.Bg));
                x += c.Text(x, r.Y, _scopePid.HasValue ? $"{_scopeName} ({_scopePid}) +children " : "all processes ", new Style(Theme.Cyan, Theme.Bg));
            }
            if (_stacks != ActivityStackMode.Off) x += c.Text(x, r.Y, "stacks ", new Style(Theme.Magenta, Theme.Bg, Attr.Bold));
            foreach (var (kind, label) in new[] { (ActivityKinds.File, "File"), (ActivityKinds.Registry, "Reg"), (ActivityKinds.Network, "Net"), (ActivityKinds.Process, "Proc"), (ActivityKinds.Image, "Img"), (ActivityKinds.Dns, "DNS") })
            {
                bool on = (_kinds & kind) != 0;
                var cat = kind switch
                {
                    ActivityKinds.File => ActivityCategory.File, ActivityKinds.Registry => ActivityCategory.Registry,
                    ActivityKinds.Network => ActivityCategory.Network, ActivityKinds.Process => ActivityCategory.Process,
                    ActivityKinds.Image => ActivityCategory.Image, _ => ActivityCategory.Dns,
                };
                x += c.Text(x, r.Y, (on ? "■" : "□") + label + " ", new Style(on ? CategoryColor(cat) : Theme.FgFaint, Theme.Bg));
            }
            if (_failuresOnly) x += c.Text(x, r.Y, " failures only", new Style(Theme.Red, Theme.Bg));
            if (_text.Length > 0) x += c.Text(x, r.Y, $" filter \"{_text}\"", new Style(Theme.Yellow, Theme.Bg));

            var stats = _monitor?.GetStatistics();
            string right = $"{_visible.Count:N0}/{_all.Count:N0} shown · {_rate.Last:N0}/s";
            if (stats != null && (stats.Dropped > 0 || stats.KernelEventsLost > 0)) right += $" · lost {stats.Dropped + stats.KernelEventsLost:N0}";
            int sparkW = 12;
            int rx = r.W - Canvas.TextWidth(right) - sparkW - 2;
            if (rx > x + 2)
            {
                Graph.Sparkline(c, rx, r.Y, sparkW, _rate, Math.Max(10, _rate.Max(sparkW)), _ => Theme.Accent, Theme.Bg);
                c.Text(rx + sparkW + 1, r.Y, right, Theme.Dim);
            }

            var tr = new Rect(r.X, r.Y + 1, r.W, r.H - 1);
            SetPage(tr);
            _table.Draw(c, tr);
            if (_visible.Count == 0)
                c.Text(2, tr.Y + 2, _monitor == null ? "Starting trace…" : _replayFile != null ? (_monitor.IsCompleted ? "No events match." : "Reading the trace…") : "Waiting for events…", Theme.Dim);
        }
    }
}
