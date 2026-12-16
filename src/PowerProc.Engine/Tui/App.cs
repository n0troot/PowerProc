using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;

namespace PowerProc.Tui
{
    public sealed class PowerProcOptions
    {
        public int RefreshMilliseconds { get; set; } = 1000;
        /// <summary>Processes, Services, Network, Activity or System.</summary>
        public string StartView { get; set; } = "Processes";
        public string Filter { get; set; }
        public bool Tree { get; set; } = true;
        /// <summary>Open the details of this process on start.</summary>
        public int? ProcessId { get; set; }
        /// <summary>Activity view: only follow this process (and its children).</summary>
        public int? ActivityProcessId { get; set; }
        /// <summary>Activity view: replay this saved .etl instead of tracing live.</summary>
        public string TraceFile { get; set; }
        /// <summary>Activity view: capture call stacks from the start.</summary>
        public bool Stacks { get; set; }
    }

    internal abstract class View
    {
        protected readonly PowerProcApp App;
        protected View(PowerProcApp app) { App = app; }
        public abstract string Title { get; }
        public abstract void Draw(Canvas c, Rect r);
        public virtual bool HandleKey(ConsoleKeyInfo k) => false;
        public virtual string Hints => "";
        public virtual void OnRefresh() { }
        public virtual void OnShow() { }
        public virtual void OnHide() { }
        public virtual void Dispose() { }
        /// <summary>True when the view has new data worth a redraw between refreshes.</summary>
        public virtual bool WantsRedraw => false;
        protected int PageSize = 20;
        protected void SetPage(Rect r) => PageSize = Math.Max(1, r.H - 1);
    }

    internal sealed class Dialog
    {
        public string Title;
        public List<(string text, Style style)> Lines = new List<(string, Style)>();
        public Func<ConsoleKeyInfo, bool> OnKey; // return true to close
        /// <summary>Called every frame while the dialog is open; return true to redraw (e.g. symbols arrived).</summary>
        public Func<bool> Tick;
        public int Scroll;
        public int Width = 70;
        public string Footer;
    }

    /// <summary>The full-screen interactive task manager.</summary>
    public sealed class PowerProcApp
    {
        internal readonly ProcessProvider Procs = new ProcessProvider();
        internal readonly SystemMonitor Sys = new SystemMonitor();
        internal List<ConnectionInfo> Connections = new List<ConnectionInfo>();
        internal Dictionary<int, GpuUsage> Gpu = new Dictionary<int, GpuUsage>();
        private GpuMonitor _gpu;
        private bool _gpuFailed;
        internal List<ServiceInfo> Services = new List<ServiceInfo>();
        internal readonly PowerProcOptions Options;
        internal readonly bool IsElevated;
        internal int RefreshMs;
        internal bool Paused;

        private readonly List<View> _views = new List<View>();
        private int _active;
        private DetailsView _details;
        private Dialog _dialog;
        private Canvas _canvas;
        private Stream _out;
        private bool _quit;
        private bool _dirty = true;
        private string _status;
        private int _statusColor = Theme.Fg;
        private long _statusUntil;
        private long _nextRefresh;
        private DateTime _lastServices = DateTime.MinValue;

        // inline text input (filters)
        private string _inputPrompt;
        private StringBuilder _input;
        private Action<string> _inputChanged, _inputDone;

        internal ProcessesView ProcessesView { get; }
        internal ActivityView ActivityView { get; }

        private PowerProcApp(PowerProcOptions options)
        {
            Options = options ?? new PowerProcOptions();
            RefreshMs = Math.Clamp(Options.RefreshMilliseconds, 250, 10000);
            IsElevated = IsAdmin();
            ProcessesView = new ProcessesView(this) { };
            ActivityView = new ActivityView(this);
            _views.Add(ProcessesView);
            _views.Add(new ServicesView(this));
            _views.Add(new NetworkView(this));
            _views.Add(ActivityView);
            _views.Add(new SystemView(this));
        }

        private static bool IsAdmin()
        {
            try
            {
                using var id = System.Security.Principal.WindowsIdentity.GetCurrent();
                return new System.Security.Principal.WindowsPrincipal(id).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
            }
            catch { return false; }
        }

        public static void Run(PowerProcOptions options = null)
        {
            if (Console.IsOutputRedirected || Console.IsInputRedirected)
                throw new InvalidOperationException("Show-PowerProc needs an interactive console (input and output must not be redirected).");
            new PowerProcApp(options).Loop();
        }

        /// <summary>
        /// Renders the UI off-screen after replaying <paramref name="keys"/> and returns it as plain text.
        /// Keys are names like "Down", "Enter", "Tab", "Esc", "F1" or single characters. "wait:500" sleeps
        /// and refreshes. Used by tests and for screenshots of the layout.
        /// </summary>
        public static string RenderToText(PowerProcOptions options, int width, int height, params string[] keys) =>
            RenderToCanvas(options, width, height, keys).ToPlainText();

        /// <summary>Like <see cref="RenderToText"/>, but returns the styled canvas (for SVG screenshots).</summary>
        public static Canvas RenderToCanvas(PowerProcOptions options, int width, int height, params string[] keys)
        {
            var app = new PowerProcApp(options);
            app._canvas = new Canvas(width, height);
            app._out = Stream.Null;
            try
            {
                app.Refresh();
                Thread.Sleep(250);
                app.Refresh();
                app.ApplyStartOptions();
                foreach (var key in keys ?? Array.Empty<string>())
                {
                    if (key.StartsWith("wait:", StringComparison.OrdinalIgnoreCase))
                    {
                        Thread.Sleep(int.Parse(key.Substring(5)));
                        app.Refresh();
                        // What the main loop does every frame: views pull in new data, dialogs update.
                        _ = app.CurrentView.WantsRedraw;
                        app._dialog?.Tick?.Invoke();
                        continue;
                    }
                    app.HandleKey(ParseKey(key));
                }
                app.CurrentView.WantsRedraw.ToString();
                app.Render();
                return app._canvas;
            }
            finally
            {
                foreach (var v in app._views) { try { v.Dispose(); } catch { } }
                try { app._details?.Dispose(); } catch { }
            }
        }

        internal static ConsoleKeyInfo ParseKey(string k)
        {
            ConsoleKey Key(string n) => (ConsoleKey)Enum.Parse(typeof(ConsoleKey), n, true);
            switch (k.ToLowerInvariant())
            {
                case "up": return new ConsoleKeyInfo('\0', ConsoleKey.UpArrow, false, false, false);
                case "down": return new ConsoleKeyInfo('\0', ConsoleKey.DownArrow, false, false, false);
                case "left": return new ConsoleKeyInfo('\0', ConsoleKey.LeftArrow, false, false, false);
                case "right": return new ConsoleKeyInfo('\0', ConsoleKey.RightArrow, false, false, false);
                case "enter": return new ConsoleKeyInfo('\n', ConsoleKey.Enter, false, false, false);
                case "esc": return new ConsoleKeyInfo((char)27, ConsoleKey.Escape, false, false, false);
                case "tab": return new ConsoleKeyInfo('\t', ConsoleKey.Tab, false, false, false);
                case "space": return new ConsoleKeyInfo(' ', ConsoleKey.Spacebar, false, false, false);
                case "pgdn": return new ConsoleKeyInfo('\0', ConsoleKey.PageDown, false, false, false);
                case "pgup": return new ConsoleKeyInfo('\0', ConsoleKey.PageUp, false, false, false);
                case "end": return new ConsoleKeyInfo('\0', ConsoleKey.End, false, false, false);
                case "home": return new ConsoleKeyInfo('\0', ConsoleKey.Home, false, false, false);
                case "backspace": return new ConsoleKeyInfo('\b', ConsoleKey.Backspace, false, false, false);
            }
            if (k.Length > 1 && k[0] == 'F' && char.IsDigit(k[1])) return new ConsoleKeyInfo('\0', Key(k), false, false, false);
            char ch = k[0];
            ConsoleKey ck = char.IsLetter(ch) ? (ConsoleKey)char.ToUpperInvariant(ch) : char.IsDigit(ch) ? (ConsoleKey)ch : ConsoleKey.Oem2;
            return new ConsoleKeyInfo(ch, ck, char.IsUpper(ch), false, false);
        }

        // ------------------------------------------------------------------ main loop

        private void Loop()
        {
            var prevEncoding = Console.OutputEncoding;
            bool prevCtrlC = Console.TreatControlCAsInput;
            _out = Console.OpenStandardOutput();
            try
            {
                Console.OutputEncoding = new UTF8Encoding(false);
                Console.TreatControlCAsInput = true;
                Write("\x1b[?1049h\x1b[?25l\x1b[?7l"); // alt screen, hide cursor, no autowrap
                _canvas = new Canvas(Console.WindowWidth, Console.WindowHeight);
                DrawLoading();

                Refresh();
                Thread.Sleep(250);
                Refresh(); // second sample gives real CPU rates
                ApplyStartOptions();

                while (!_quit)
                {
                    bool input = false;
                    while (Console.KeyAvailable)
                    {
                        HandleKey(Console.ReadKey(true));
                        input = true;
                        if (_quit) break;
                    }
                    if (_quit) break;
                    if (input) _dirty = true;

                    long now = Environment.TickCount64;
                    if (!Paused && now >= _nextRefresh)
                    {
                        Refresh();
                        _dirty = true;
                    }
                    if (CurrentView.WantsRedraw) _dirty = true;
                    if (_dialog?.Tick != null && _dialog.Tick()) _dirty = true;
                    if (_status != null && now > _statusUntil) { _status = null; _dirty = true; }

                    int w = Console.WindowWidth, h = Console.WindowHeight;
                    if (w != _canvas.Width || h != _canvas.Height)
                    {
                        _canvas.Resize(w, h);
                        Write("\x1b[2J");
                        _dirty = true;
                    }
                    if (_dirty)
                    {
                        Render();
                        _dirty = false;
                    }
                    Thread.Sleep(16);
                }
            }
            finally
            {
                foreach (var v in _views) { try { v.Dispose(); } catch { } }
                try { _details?.Dispose(); } catch { }
                try { _gpu?.Dispose(); } catch { }
                Write("\x1b[0m\x1b[?7h\x1b[?25h\x1b[?1049l");
                Console.TreatControlCAsInput = prevCtrlC;
                Console.OutputEncoding = prevEncoding;
            }
        }

        private void ApplyStartOptions()
        {
            string sv = Options.StartView ?? "Processes";
            int idx = _views.FindIndex(v => v.Title.Equals(sv, StringComparison.OrdinalIgnoreCase));
            if (idx >= 0) SwitchTo(idx);
            if (!string.IsNullOrEmpty(Options.Filter)) ProcessesView.SetFilter(Options.Filter);
            if (Options.ActivityProcessId.HasValue) ActivityView.FollowProcess(Options.ActivityProcessId.Value, true);
            if (Options.ProcessId.HasValue)
            {
                var p = Procs.Get(Options.ProcessId.Value);
                if (p != null) OpenDetails(p);
                else SetStatus($"Process {Options.ProcessId} not found", Theme.Red);
            }
        }

        private void Write(string s)
        {
            var b = Encoding.UTF8.GetBytes(s);
            _out.Write(b, 0, b.Length);
            _out.Flush();
        }

        private void DrawLoading()
        {
            _canvas.Clear(Theme.Normal);
            string msg = "PowerProc — taking first snapshot…";
            _canvas.Text(Math.Max(0, (_canvas.Width - msg.Length) / 2), _canvas.Height / 2, msg, new Style(Theme.Accent, Theme.Bg, Attr.Bold));
            _canvas.Flush(_out);
        }

        internal void Refresh()
        {
            try { Procs.Refresh(true); } catch (Exception ex) { SetStatus("Snapshot failed: " + ex.Message, Theme.Red); }
            try { Sys.Sample(); } catch { }
            if (!_gpuFailed)
            {
                try
                {
                    _gpu ??= new GpuMonitor();
                    if (!_gpu.Available) _gpuFailed = true;
                    else Gpu = _gpu.Sample();
                }
                catch { _gpuFailed = true; }
            }
            try
            {
                var conns = NetworkQuery.GetConnections();
                foreach (var c in conns)
                {
                    c.ProcessName = Procs.Get(c.ProcessId)?.Name ?? (c.ProcessId == 0 ? "System Idle Process" : null);
                    c.RemoteHost = HostNames.Get(c.RemoteAddress, lookup: c.State == "Established");
                }
                Connections = conns;
            }
            catch { }
            if ((DateTime.Now - _lastServices).TotalSeconds >= 3 && (CurrentView is ServicesView || Services.Count == 0))
            {
                try
                {
                    var svcs = ServiceQuery.GetServices(true);
                    foreach (var s in svcs) s.ProcessName = s.ProcessId != 0 ? Procs.Get(s.ProcessId)?.Name : null;
                    Services = svcs;
                    _lastServices = DateTime.Now;
                }
                catch { }
            }
            foreach (var v in _views) v.OnRefresh();
            _details?.OnRefresh();
            _nextRefresh = Environment.TickCount64 + RefreshMs;
        }

        internal View CurrentView => (View)_details ?? _views[_active];

        internal void SwitchTo(int index)
        {
            if (index < 0 || index >= _views.Count) return;
            CloseDetails();
            if (index != _active) _views[_active].OnHide();
            _active = index;
            _views[_active].OnShow();
            if (_views[_active] is ServicesView) _lastServices = DateTime.MinValue;
        }

        internal void SwitchTo(View v) => SwitchTo(_views.IndexOf(v));

        internal void OpenDetails(ProcessInfo p)
        {
            if (p == null) return;
            _details?.Dispose();
            _details = new DetailsView(this, p);
            _details.OnShow();
        }

        internal void CloseDetails()
        {
            _details?.Dispose();
            _details = null;
        }

        internal void SetStatus(string text, int color = Theme.Fg, int ms = 4000)
        {
            _status = text;
            _statusColor = color;
            _statusUntil = Environment.TickCount64 + ms;
            _dirty = true;
        }

        internal void ShowDialog(Dialog d) { _dialog = d; _dirty = true; }

        internal void Confirm(string title, string question, Action onYes, int color = Theme.Yellow)
        {
            var d = new Dialog { Title = title, Footer = "y = yes · any other key = no", Width = Math.Max(50, question.Length + 6) };
            d.Lines.Add((question, new Style(color, Theme.Panel, Attr.Bold)));
            d.OnKey = k =>
            {
                if (k.Key == ConsoleKey.Y) onYes();
                return true;
            };
            ShowDialog(d);
        }

        internal Dialog Message(string title, IEnumerable<(string, Style)> lines, int width = 80)
        {
            var d = new Dialog { Title = title, Footer = "↑↓ scroll · Esc close", Width = width };
            d.Lines.AddRange(lines);
            d.OnKey = k =>
            {
                switch (k.Key)
                {
                    case ConsoleKey.UpArrow: d.Scroll = Math.Max(0, d.Scroll - 1); return false;
                    case ConsoleKey.DownArrow: d.Scroll++; return false;
                    case ConsoleKey.PageUp: d.Scroll = Math.Max(0, d.Scroll - 10); return false;
                    case ConsoleKey.PageDown: d.Scroll += 10; return false;
                }
                return true;
            };
            ShowDialog(d);
            return d;
        }

        internal void BeginInput(string prompt, string initial, Action<string> changed, Action<string> done = null)
        {
            _inputPrompt = prompt;
            _input = new StringBuilder(initial ?? "");
            _inputChanged = changed;
            _inputDone = done;
            _dirty = true;
        }

        // ------------------------------------------------------------------ process actions (shared by views)

        internal void KillProcess(ProcessInfo p, bool tree)
        {
            if (p == null) return;
            string reason = ProcessGuard.GetBlockReason(p.Id, GuardAction.Terminate, p);
            if (reason != null) { SetStatus("Blocked: " + reason, Theme.Red, 6000); return; }
            int kids = tree ? Procs.GetDescendants(p.Id).Count : 0;
            string q = tree ? $"Terminate {p.Name} ({p.Id}) and {kids} descendant process(es)?" : $"Terminate {p.Name} ({p.Id})?";
            Confirm(tree ? "Kill process tree" : "Kill process", q, () =>
            {
                if (tree)
                {
                    var results = ProcessActions.TerminateTree(p.Id, p.StartTime);
                    var failed = results.FirstOrDefault(r => !r.Success);
                    if (failed != null) SetStatus($"{failed.Name} ({failed.ProcessId}): {failed.Message}", Theme.Red, 6000);
                    else SetStatus($"Terminated {results.Count} process(es)", Theme.Green);
                }
                else
                {
                    var r = ProcessActions.Terminate(p.Id, p.StartTime);
                    SetStatus(r.Success ? $"Terminated {p.Name} ({p.Id})" : $"{p.Name}: {r.Message}", r.Success ? Theme.Green : Theme.Red, 6000);
                }
                _nextRefresh = 0;
            }, Theme.Red);
        }

        internal void SuspendProcess(ProcessInfo p)
        {
            if (p == null) return;
            string reason = ProcessGuard.GetBlockReason(p.Id, GuardAction.Suspend, p);
            if (reason != null) { SetStatus("Blocked: " + reason, Theme.Red, 6000); return; }
            Confirm("Suspend process", $"Suspend {p.Name} ({p.Id})? Resume it with 'r'.", () =>
            {
                var r = ProcessActions.Suspend(p.Id, p.StartTime);
                SetStatus(r.Success ? $"Suspended {p.Name} ({p.Id})" : $"{p.Name}: {r.Message}", r.Success ? Theme.Yellow : Theme.Red, 6000);
                _nextRefresh = 0;
            });
        }

        internal void ResumeProcess(ProcessInfo p)
        {
            if (p == null) return;
            var r = ProcessActions.Resume(p.Id, p.StartTime);
            SetStatus(r.Success ? $"Resumed {p.Name} ({p.Id})" : $"{p.Name}: {r.Message}", r.Success ? Theme.Green : Theme.Red, 6000);
            _nextRefresh = 0;
        }

        internal void ChoosePriority(ProcessInfo p)
        {
            if (p == null) return;
            var current = ProcessActions.GetPriority(p.Id);
            var names = Enum.GetNames(typeof(ProcessPriority));
            var d = new Dialog { Title = $"Priority — {p.Name} ({p.Id})", Footer = "1-6 choose · Esc cancel", Width = 46 };
            for (int i = 0; i < names.Length; i++)
            {
                bool cur = current.HasValue && (int)current.Value == i;
                string note = names[i] == "Realtime" ? "  (blocked: can freeze the machine)" : "";
                d.Lines.Add(($" {i + 1}  {names[i]}{(cur ? "  ← current" : "")}{note}", new Style(cur ? Theme.Accent : names[i] == "Realtime" ? Theme.FgDim : Theme.Fg, Theme.Panel)));
            }
            d.OnKey = k =>
            {
                int n = k.KeyChar - '1';
                if (n >= 0 && n < names.Length)
                {
                    var r = ProcessActions.SetPriority(p.Id, (ProcessPriority)n, false, p.StartTime);
                    SetStatus(r.Success ? $"{p.Name}: priority {r.Message}" : $"{p.Name}: {r.Message}", r.Success ? Theme.Green : Theme.Red, 6000);
                }
                return true;
            };
            ShowDialog(d);
        }

        // ------------------------------------------------------------------ input

        private void HandleKey(ConsoleKeyInfo k)
        {
            if (k.Key == ConsoleKey.C && (k.Modifiers & ConsoleModifiers.Control) != 0) { _quit = true; return; }

            if (_dialog != null)
            {
                var d = _dialog;
                if (k.Key == ConsoleKey.Escape || d.OnKey == null || d.OnKey(k))
                {
                    if (_dialog == d) _dialog = null;
                }
                return;
            }

            if (_input != null)
            {
                switch (k.Key)
                {
                    case ConsoleKey.Escape:
                        _input = null;
                        _inputChanged?.Invoke("");
                        _inputDone?.Invoke("");
                        return;
                    case ConsoleKey.Enter:
                    {
                        string v = _input.ToString();
                        _input = null;
                        _inputDone?.Invoke(v);
                        return;
                    }
                    case ConsoleKey.Backspace:
                        if (_input.Length > 0) _input.Length--;
                        _inputChanged?.Invoke(_input.ToString());
                        return;
                    case ConsoleKey.UpArrow:
                    case ConsoleKey.DownArrow:
                    case ConsoleKey.PageUp:
                    case ConsoleKey.PageDown:
                        _inputDone?.Invoke(_input.ToString());
                        _input = null;
                        CurrentView.HandleKey(k);
                        return;
                }
                if (!char.IsControl(k.KeyChar))
                {
                    _input.Append(k.KeyChar);
                    _inputChanged?.Invoke(_input.ToString());
                }
                return;
            }

            if (CurrentView.HandleKey(k)) return;

            switch (k.Key)
            {
                case ConsoleKey.Q:
                    _quit = true;
                    return;
                case ConsoleKey.Escape:
                    if (_details != null) CloseDetails();
                    return;
                case ConsoleKey.F1:
                    ShowHelp();
                    return;
                case ConsoleKey.Tab:
                    SwitchTo(((_active + ((k.Modifiers & ConsoleModifiers.Shift) != 0 ? -1 : 1)) % _views.Count + _views.Count) % _views.Count);
                    return;
                case ConsoleKey.Spacebar:
                    Paused = !Paused;
                    SetStatus(Paused ? "Refresh paused (Space to resume)" : "Refresh resumed", Theme.Yellow);
                    return;
                case ConsoleKey.F5:
                    Refresh();
                    return;
            }
            switch (k.KeyChar)
            {
                case '1': case '2': case '3': case '4': case '5':
                    SwitchTo(k.KeyChar - '1');
                    return;
                case '?':
                    ShowHelp();
                    return;
                case '[':
                    RefreshMs = Math.Min(10000, RefreshMs * 2);
                    SetStatus($"Refresh every {RefreshMs} ms");
                    return;
                case ']':
                    RefreshMs = Math.Max(250, RefreshMs / 2);
                    SetStatus($"Refresh every {RefreshMs} ms");
                    return;
            }
        }

        private void ShowHelp()
        {
            var s = new Style(Theme.Fg, Theme.Panel);
            var h = new Style(Theme.Accent, Theme.Panel, Attr.Bold);
            var lines = new List<(string, Style)>
            {
                ("Global", h),
                ("  1-5 / Tab        switch view (Processes, Services, Network, Activity, System)", s),
                ("  Enter            details of the selected process", s),
                ("  /                filter          Esc  clear filter / back", s),
                ("  Space            pause refresh   [ ]  slower / faster refresh   F5  refresh now", s),
                ("  q / Ctrl+C       quit", s),
                ("", s),
                ("Processes", h),
                ("  t                tree / flat     ← →  collapse / expand", s),
                ("  < >              sort column     o    reverse sort", s),
                ("  u                only my processes", s),
                ("  k / K            kill / kill tree (asks first)", s),
                ("  s / r            suspend / resume", s),
                ("  p                priority", s),
                ("  a                watch activity of this process (Activity view, needs admin)", s),
                ("", s),
                ("Details", h),
                ("  ← → / Tab        switch tab      R  reload modules / handles / memory", s),
                ("  Enter            Threads tab: the thread's call stack (with symbols)", s),
                ("  X                Handles tab: close the selected handle (asks first)", s),
                ("  D                write a mini dump of the process (asks first)", s),
                ("", s),
                ("Activity", h),
                ("  Space            pause/resume capture   c  clear   x  failures only", s),
                ("  f r n p i d      toggle File, Registry, Network, Process, Image, DNS", s),
                ("  a                follow selected event's process    A  stop following", s),
                ("  End              jump to newest and follow        Enter  event details", s),
                ("  k                capture call stacks (shown in event details)", s),
                ("  S                save the trace to an .etl file (S again to stop)", s),
                ("  pp -TraceFile x.etl   reopens a saved trace here", s),
                ("", s),
                ("Safety", h),
                ("  Critical Windows processes, security software and credential stores are", s),
                ("  never killed, suspended or inspected. Every kill/suspend asks first.", s),
            };
            Message("PowerProc help", lines, 86);
        }

        // ------------------------------------------------------------------ rendering

        private void Render()
        {
            var c = _canvas;
            c.Clear(Theme.Normal);
            int w = c.Width, h = c.Height;
            if (w < 40 || h < 10)
            {
                c.Text(0, 0, "Window too small", new Style(Theme.Red, Theme.Bg));
                c.Flush(_out);
                return;
            }
            DrawTitle(c, w);
            DrawMeters(c, w);
            var body = new Rect(0, 4, w, h - 5);
            try { CurrentView.Draw(c, body); }
            catch (Exception ex) { c.Text(1, body.Y + 1, "Render error: " + ex.Message, new Style(Theme.Red, Theme.Bg)); }
            DrawFooter(c, w, h);
            if (_dialog != null) DrawDialog(c, _dialog);
            c.Flush(_out);
        }

        private void DrawTitle(Canvas c, int w)
        {
            c.Fill(new Rect(0, 0, w, 1), Theme.BarStyle);
            int x = c.Text(0, 0, " ◆ PowerProc ", new Style(Theme.Bg, Theme.Accent, Attr.Bold));
            x += 1;
            for (int i = 0; i < _views.Count; i++)
            {
                bool on = i == _active && _details == null;
                string label = $" {i + 1} {_views[i].Title} ";
                var st = on ? new Style(Theme.Fg, Theme.BarHi, Attr.Bold) : new Style(Theme.FgDim, Theme.Bar);
                x += c.Text(x, 0, label, st);
                if (on) c.Text(x - label.Length + 1, 0, (i + 1).ToString(), new Style(Theme.Accent, Theme.BarHi, Attr.Bold));
            }
            if (_details != null)
            {
                x += c.Text(x, 0, $" ▸ {_details.Title} ", new Style(Theme.Cyan, Theme.BarHi, Attr.Bold));
            }
            string right = $"{Environment.MachineName}{(IsElevated ? " · admin" : "")}{(Paused ? " · PAUSED" : "")}  {DateTime.Now:HH:mm:ss} ";
            int rx = w - Canvas.TextWidth(right);
            if (rx > x + 1) c.Text(rx, 0, right, new Style(Paused ? Theme.Yellow : Theme.FgDim, Theme.Bar));
        }

        private void DrawMeters(Canvas c, int w)
        {
            var s = Sys.Last;
            var bg = Theme.Bg;
            c.Fill(new Rect(0, 1, w, 3), new Style(Theme.Fg, bg));
            if (s == null) return;
            var label = new Style(Theme.FgDim, bg, Attr.Bold);
            var val = new Style(Theme.Fg, bg, Attr.Bold);
            int half = w / 2;

            // CPU
            int x = 1;
            x += c.Text(x, 1, "CPU ", label);
            int meterW = Math.Max(8, Math.Min(24, half - 30));
            Graph.Meter(c, x, 1, meterW, s.CpuPercent, Theme.Heat(s.CpuPercent), Theme.Bar);
            x += meterW + 1;
            x += c.Text(x, 1, $"{s.CpuPercent,5:0.0}%", val.WithFg(Theme.Heat(s.CpuPercent)));
            int sparkW = Math.Max(0, half - x - 2);
            Graph.Sparkline(c, x + 1, 1, sparkW, Sys.CpuHistory, 100, Theme.Heat, bg);

            // Memory
            x = half + 1;
            x += c.Text(x, 1, "MEM ", label);
            Graph.Meter(c, x, 1, meterW, s.MemoryPercent, Theme.Lerp(Theme.Accent, Theme.Magenta, s.MemoryPercent / 100), Theme.Bar);
            x += meterW + 1;
            x += c.Text(x, 1, $"{s.MemoryPercent,5:0.0}% ", val.WithFg(Theme.Magenta));
            x += c.Text(x, 1, $"{Fmt.Bytes(s.UsedMemory)}/{Fmt.Bytes(s.TotalMemory)}", new Style(Theme.FgDim, bg));
            Graph.Sparkline(c, x + 1, 1, Math.Max(0, w - x - 2), Sys.MemoryHistory, 100, p => Theme.Lerp(Theme.Accent, Theme.Magenta, p / 100), bg);

            // second line: I/O, network, counts
            x = 1;
            x += c.Text(x, 2, "I/O ", label);
            x += c.Text(x, 2, $"{Fmt.Bytes(s.IoTotalBytesPerSec)}/s ", new Style(Theme.Teal, bg));
            Graph.Sparkline(c, x, 2, Math.Min(16, half - x - 30), Sys.IoHistory, Math.Max(1, Sys.IoHistory.Max(16)), _ => Theme.Teal, bg);
            x += Math.Min(16, half - x - 30) + 2;
            x += c.Text(x, 2, "NET ", label);
            x += c.Text(x, 2, $"↓{Fmt.Bytes(s.NetReceiveBytesPerSec)}/s ", new Style(Theme.Green, bg));
            c.Text(x, 2, $"↑{Fmt.Bytes(s.NetSendBytesPerSec)}/s", new Style(Theme.Orange, bg));

            x = half + 1;
            void Stat(string name, string value)
            {
                x += c.Text(x, 2, name + " ", new Style(Theme.FgDim, bg));
                x += c.Text(x, 2, value + "  ", new Style(Theme.Fg, bg));
            }
            Stat("Procs", Fmt.Count(Procs.Processes.Count));
            Stat("Threads", Fmt.Count(s.ThreadCount));
            Stat("Handles", Fmt.Count(s.HandleCount));
            if (x < w - 16) Stat("Up", Fmt.Duration(s.Uptime));

            // separator line with view hints
            c.Fill(new Rect(0, 3, w, 1), new Style(Theme.FgFaint, bg));
        }

        private void DrawFooter(Canvas c, int w, int h)
        {
            int y = h - 1;
            c.Fill(new Rect(0, y, w, 1), Theme.BarStyle);
            if (_input != null)
            {
                int x = c.Text(1, y, _inputPrompt + " ", new Style(Theme.Accent, Theme.Bar, Attr.Bold));
                x += c.Text(1 + x, y, _input.ToString(), new Style(Theme.Fg, Theme.Bar));
                c.Text(1 + x, y, "▏", new Style(Theme.Accent, Theme.Bar));
                c.Text(w - 32, y, "Enter keep · Esc clear", new Style(Theme.FgDim, Theme.Bar));
                return;
            }
            string hints = CurrentView.Hints;
            int hx = 1;
            foreach (var part in (hints + "  F1 help  q quit").Split("  ", StringSplitOptions.RemoveEmptyEntries))
            {
                var bits = part.Trim().Split(' ', 2);
                if (hx + part.Length + 2 >= w) break;
                hx += c.Text(hx, y, bits[0], new Style(Theme.Accent, Theme.Bar, Attr.Bold));
                if (bits.Length > 1) hx += c.Text(hx, y, " " + bits[1], new Style(Theme.FgDim, Theme.Bar));
                hx += 2;
            }
            if (_status != null)
            {
                string st = " " + _status + " ";
                int sw = Math.Min(Canvas.TextWidth(st), w - 2);
                c.TextCell(w - sw - 1, y, st, new Style(Theme.Bg, _statusColor, Attr.Bold), sw);
            }
        }

        private void DrawDialog(Canvas c, Dialog d)
        {
            int w = Math.Min(d.Width, c.Width - 4);
            int maxBody = c.Height - 8;
            int bodyH = Math.Min(d.Lines.Count, maxBody);
            int h = bodyH + 4;
            int x = (c.Width - w) / 2, y = Math.Max(1, (c.Height - h) / 2);
            var panel = new Style(Theme.Fg, Theme.Panel);
            c.Fill(new Rect(x, y, w, h), panel);
            c.Box(new Rect(x, y, w, h), new Style(Theme.Accent, Theme.Panel), d.Title, new Style(Theme.Accent, Theme.Panel, Attr.Bold));
            d.Scroll = Math.Clamp(d.Scroll, 0, Math.Max(0, d.Lines.Count - bodyH));
            for (int i = 0; i < bodyH; i++)
            {
                var (text, style) = d.Lines[d.Scroll + i];
                c.TextCell(x + 2, y + 2 + i, text, style.WithBg(Theme.Panel), w - 4);
            }
            if (d.Footer != null) c.Text(x + 2, y + h - 1, " " + d.Footer + " ", new Style(Theme.FgDim, Theme.Panel), w - 4);
        }
    }
}
