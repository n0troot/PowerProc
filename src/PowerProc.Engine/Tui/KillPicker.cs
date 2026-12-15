using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace PowerProc.Tui
{
    /// <summary>
    /// A process matched by Stop-PpProcessMatch. Matches that descend from another match are folded into
    /// it, since killing the ancestor's tree takes them too.
    /// </summary>
    public sealed class KillCandidate
    {
        public ProcessInfo Process { get; internal set; }
        public IReadOnlyList<ProcessInfo> Descendants { get; internal set; } = Array.Empty<ProcessInfo>();
        /// <summary>Why the tree can't be killed (protected member, or it hosts this session); null when it can.</summary>
        public string BlockReason { get; internal set; }
        public bool CanKill => BlockReason == null;
        public int Id => Process.Id;
        public string Name => Process.Name;
        public DateTime StartTime => Process.StartTime;
        public int ChildCount => Descendants.Count;
        public long TreePrivateBytes => Process.PrivateBytes + Descendants.Sum(d => d.PrivateBytes);
        public double TreeCpuPercent => Process.CpuPercent + Descendants.Sum(d => d.CpuPercent);
        public string CommandLine => Process.CommandLine;
        public override string ToString() => $"{Name} ({Id})" + (ChildCount > 0 ? $" +{ChildCount}" : "");
    }

    /// <summary>What the user chose in the picker.</summary>
    public sealed class KillSelection
    {
        public IReadOnlyList<KillCandidate> Targets { get; internal set; }
        public bool Tree { get; internal set; }
    }

    /// <summary>
    /// The small inline window behind <c>pk</c>: finds processes by regex and lets the user pick what to
    /// kill with the arrow keys, drawn in place below the prompt (no alternate screen).
    /// </summary>
    public sealed class KillPicker
    {
        private const int MaxVisibleRows = 12;
        private const int MaxWidth = 132;

        private readonly IReadOnlyList<KillCandidate> _items;
        private readonly string _pattern;
        private readonly bool[] _marked;
        private readonly int _maxRows;
        private int _cursor, _scroll;
        private bool _tree = true;
        private bool _done;
        private KillSelection _result;

        private KillPicker(IReadOnlyList<KillCandidate> items, string pattern)
        {
            _items = items;
            _pattern = pattern;
            _marked = new bool[items.Count];
            _maxRows = Math.Max(3, Math.Min(MaxVisibleRows, SafeWindowHeight() - 4));
            _cursor = NextSelectable(-1, +1);
            if (_cursor < 0) _cursor = 0;
        }

        // ------------------------------------------------------------------ matching

        /// <summary>
        /// Processes whose name (and, with <paramref name="matchCommandLine"/>, command line) matches
        /// <paramref name="regex"/>, folded so each tree appears once, sorted by name then tree memory.
        /// </summary>
        public static List<KillCandidate> FindCandidates(ProcessProvider provider, Regex regex, bool matchCommandLine = false)
        {
            var byId = provider.ById;
            bool IsMatch(ProcessInfo p) =>
                p.Id != 0 && p.Id != 4 &&
                (regex.IsMatch(p.Name ?? "") || (matchCommandLine && p.CommandLine != null && regex.IsMatch(p.CommandLine)));

            var matched = provider.Processes.Where(IsMatch).ToList();
            var matchedIds = new HashSet<int>(matched.Select(p => p.Id));
            var self = SelfAndAncestors(provider);

            var result = new List<KillCandidate>();
            foreach (var p in matched)
            {
                if (HasMatchedAncestor(p, byId, matchedIds)) continue;
                var kids = provider.GetDescendants(p.Id);
                result.Add(new KillCandidate { Process = p, Descendants = kids, BlockReason = BlockReason(p, kids, self) });
            }
            return result
                .OrderBy(c => c.Name, StringComparer.OrdinalIgnoreCase)
                .ThenByDescending(c => c.TreePrivateBytes)
                .ToList();
        }

        private static bool HasMatchedAncestor(ProcessInfo p, IReadOnlyDictionary<int, ProcessInfo> byId, HashSet<int> matchedIds)
        {
            var seen = new HashSet<int> { p.Id };
            var cur = p;
            while (byId.TryGetValue(cur.ParentId, out var parent) && parent.CreateTimeRaw <= cur.CreateTimeRaw && seen.Add(parent.Id))
            {
                if (matchedIds.Contains(parent.Id)) return true;
                cur = parent;
            }
            return false;
        }

        /// <summary>This PowerShell process and everything above it (terminal, explorer, ...).</summary>
        private static HashSet<int> SelfAndAncestors(ProcessProvider provider)
        {
            var set = new HashSet<int>();
            var byId = provider.ById;
            if (!byId.TryGetValue(Environment.ProcessId, out var cur)) { set.Add(Environment.ProcessId); return set; }
            set.Add(cur.Id);
            while (byId.TryGetValue(cur.ParentId, out var parent) && parent.CreateTimeRaw <= cur.CreateTimeRaw && set.Add(parent.Id))
                cur = parent;
            return set;
        }

        private static string BlockReason(ProcessInfo root, List<ProcessInfo> kids, HashSet<int> self)
        {
            if (root.Id == Environment.ProcessId) return "this is the current PowerShell session";
            if (self.Contains(root.Id)) return "it hosts the current PowerShell session";
            foreach (var m in kids.Prepend(root))
            {
                string reason = ProcessGuard.GetBlockReason(m.Id, GuardAction.Terminate, m);
                if (reason != null) return m == root ? reason : $"its tree contains {m.Name} ({m.Id}): {reason}";
            }
            return null;
        }

        // ------------------------------------------------------------------ interactive entry points

        /// <summary>Shows the picker inline and returns the choice, or null when cancelled.</summary>
        public static KillSelection Pick(IReadOnlyList<KillCandidate> items, string pattern)
        {
            RequireConsole();
            var picker = new KillPicker(items, pattern);
            using var screen = new InlineScreen(picker.Height);
            while (!picker._done)
            {
                screen.Draw(picker.Render(screen.Width));
                picker.HandleKey(Console.ReadKey(true));
            }
            return picker._result;
        }

        /// <summary>Asks a y/N question on one line; only y/Y answers yes.</summary>
        public static bool Confirm(KillCandidate c, bool tree)
        {
            RequireConsole();
            var sb = new StringBuilder();
            sb.Append(Ansi(Theme.Red, bold: true)).Append("kill ").Append("\x1b[0m")
              .Append(Ansi(Theme.Fg, bold: true)).Append(c.Name).Append("\x1b[0m")
              .Append(Ansi(Theme.FgDim)).Append(" (").Append(c.Id).Append(')').Append("\x1b[0m");
            if (tree && c.ChildCount > 0)
                sb.Append(Ansi(Theme.Yellow)).Append(" and its ").Append(c.ChildCount).Append(c.ChildCount == 1 ? " child process" : " child processes").Append("\x1b[0m");
            sb.Append(Ansi(Theme.FgDim)).Append("  ").Append(Fmt.Bytes(c.TreePrivateBytes)).Append("\x1b[0m");
            if (!string.IsNullOrEmpty(c.CommandLine))
            {
                int room = Math.Max(20, SafeWindowWidth() - 4);
                sb.Append("\n  ").Append(Ansi(Theme.FgFaint)).Append(Canvas.Truncate(c.CommandLine, room)).Append("\x1b[0m");
            }
            sb.Append('\n').Append(Ansi(Theme.Accent, bold: true)).Append("? ").Append("\x1b[0m")
              .Append("Kill it? ").Append(Ansi(Theme.FgDim)).Append("[y/N] ").Append("\x1b[0m");
            bool prevCtrlC = Console.TreatControlCAsInput;
            var prevEncoding = Console.OutputEncoding;
            try
            {
                Console.OutputEncoding = new UTF8Encoding(false);
                Console.TreatControlCAsInput = true;
                Write(sb.ToString());
                var key = Console.ReadKey(true);
                bool yes = key.KeyChar == 'y' || key.KeyChar == 'Y';
                Write((yes ? Ansi(Theme.Green, bold: true) + "yes" : Ansi(Theme.FgDim) + "no") + "\x1b[0m\n");
                return yes;
            }
            finally
            {
                Console.TreatControlCAsInput = prevCtrlC;
                Console.OutputEncoding = prevEncoding;
            }
        }

        /// <summary>Renders the picker off-screen after replaying keys (see PowerProcApp.RenderToText); for tests.</summary>
        public static string RenderToText(IReadOnlyList<KillCandidate> items, string pattern, int width, params string[] keys) =>
            RenderToCanvas(items, pattern, width, keys).ToPlainText();

        /// <summary>Like <see cref="RenderToText"/>, but returns the styled canvas (for screenshots).</summary>
        public static Canvas RenderToCanvas(IReadOnlyList<KillCandidate> items, string pattern, int width, params string[] keys)
        {
            var picker = new KillPicker(items, pattern);
            foreach (var k in keys)
            {
                if (picker._done) break;
                picker.HandleKey(PowerProcApp.ParseKey(k));
            }
            return picker.Render(width);
        }

        /// <summary>Replays keys and returns the resulting selection (null when cancelled or still open); for tests.</summary>
        public static KillSelection Simulate(IReadOnlyList<KillCandidate> items, string pattern, params string[] keys)
        {
            var picker = new KillPicker(items, pattern);
            foreach (var k in keys)
            {
                if (picker._done) break;
                picker.HandleKey(PowerProcApp.ParseKey(k));
            }
            return picker._result;
        }

        private static void RequireConsole()
        {
            if (Console.IsInputRedirected || Console.IsOutputRedirected)
                throw new InvalidOperationException("Choosing interactively needs a console; use -All (with -Force) or a more specific pattern.");
        }

        // ------------------------------------------------------------------ input

        private int VisibleRows => Math.Max(1, Math.Min(_maxRows, _items.Count));
        private int Height => VisibleRows + 2;

        private int NextSelectable(int from, int dir)
        {
            for (int i = from + dir; i >= 0 && i < _items.Count; i += dir)
                if (_items[i].CanKill) return i;
            return -1;
        }

        private void Move(int dir, int steps = 1)
        {
            int target = _cursor;
            for (int s = 0; s < steps; s++)
            {
                int n = NextSelectable(target, dir);
                if (n < 0) break;
                target = n;
            }
            _cursor = target;
        }

        private void HandleKey(ConsoleKeyInfo k)
        {
            bool ctrlC = k.Key == ConsoleKey.C && (k.Modifiers & ConsoleModifiers.Control) != 0;
            switch (k.Key)
            {
                case ConsoleKey.UpArrow: Move(-1); break;
                case ConsoleKey.DownArrow: Move(+1); break;
                case ConsoleKey.PageUp: Move(-1, VisibleRows - 1); break;
                case ConsoleKey.PageDown: Move(+1, VisibleRows - 1); break;
                case ConsoleKey.Home: { int n = NextSelectable(-1, +1); if (n >= 0) _cursor = n; break; }
                case ConsoleKey.End: { int n = NextSelectable(_items.Count, -1); if (n >= 0) _cursor = n; break; }
                case ConsoleKey.Spacebar:
                    if (_items.Count > 0 && _items[_cursor].CanKill) _marked[_cursor] = !_marked[_cursor];
                    Move(+1);
                    break;
                case ConsoleKey.Enter:
                    var chosen = Enumerable.Range(0, _items.Count).Where(i => _marked[i] && _items[i].CanKill).Select(i => _items[i]).ToList();
                    if (chosen.Count == 0 && _items.Count > 0 && _items[_cursor].CanKill) chosen.Add(_items[_cursor]);
                    if (chosen.Count == 0) break;
                    _result = new KillSelection { Targets = chosen, Tree = _tree };
                    _done = true;
                    break;
                case ConsoleKey.Escape:
                    _done = true;
                    break;
                default:
                    if (ctrlC || k.KeyChar == 'q') { _done = true; break; }
                    if (k.KeyChar == 'k') Move(-1);
                    else if (k.KeyChar == 'j') Move(+1);
                    else if (k.KeyChar == 't') _tree = !_tree;
                    else if (k.KeyChar == 'a')
                    {
                        bool all = Enumerable.Range(0, _items.Count).Where(i => _items[i].CanKill).All(i => _marked[i]);
                        for (int i = 0; i < _items.Count; i++) _marked[i] = !all && _items[i].CanKill;
                    }
                    break;
            }
            if (_cursor < _scroll) _scroll = _cursor;
            if (_cursor >= _scroll + VisibleRows) _scroll = _cursor - VisibleRows + 1;
        }

        // ------------------------------------------------------------------ drawing

        private Canvas Render(int screenWidth)
        {
            int w = Math.Max(40, Math.Min(MaxWidth, screenWidth - 1));
            var c = new Canvas(w, Height);
            var bg = new Style(Theme.Fg, Theme.Panel);
            c.Fill(new Rect(0, 0, w, Height), bg);
            var border = new Style(Theme.FgFaint, Theme.Panel);
            c.Box(new Rect(0, 0, w, Height), border);

            // Title: " pk /edge/ · 3 matches · tree "
            int x = 2;
            x += c.Text(x, 0, " pk ", new Style(Theme.Panel, Theme.Red, Attr.Bold));
            x += c.Text(x, 0, " /" + _pattern + "/ ", new Style(Theme.Yellow, Theme.Panel, Attr.Bold), w - x - 2);
            int killable = _items.Count(i => i.CanKill);
            string count = killable == _items.Count ? $"{_items.Count} match{(_items.Count == 1 ? "" : "es")}" : $"{killable} of {_items.Count} killable";
            x += c.Text(x, 0, "· " + count + " ", new Style(Theme.FgDim, Theme.Panel), w - x - 2);
            int marked = _marked.Count(m => m);
            if (marked > 0) x += c.Text(x, 0, $"· {marked} marked ", new Style(Theme.Magenta, Theme.Panel, Attr.Bold), w - x - 2);
            string mode = _tree ? " tree " : " single ";
            c.Text(w - 2 - mode.Length, 0, mode, new Style(Theme.Panel, _tree ? Theme.Teal : Theme.Orange, Attr.Bold));

            // Rows.
            int inner = w - 2;
            int nameW = Math.Min(26, Math.Max(12, _items.Count == 0 ? 12 : _items.Max(i => Canvas.TextWidth(i.Name)) + 1));
            for (int r = 0; r < VisibleRows; r++)
            {
                int i = _scroll + r, y = 1 + r;
                if (i >= _items.Count) break;
                var it = _items[i];
                bool sel = i == _cursor && it.CanKill;
                int rowBg = sel ? Theme.Selection : Theme.Panel;
                c.Fill(new Rect(1, y, inner, 1), new Style(Theme.Fg, rowBg));
                int cx = 1;
                c.Text(cx, y, sel ? "▶" : " ", new Style(Theme.Accent, rowBg, Attr.Bold)); cx += 2;
                string mark = !it.CanKill ? "⊘" : _marked[i] ? "●" : "○";
                c.Text(cx, y, mark, new Style(!it.CanKill ? Theme.FgFaint : _marked[i] ? Theme.Magenta : Theme.FgFaint, rowBg, Attr.Bold)); cx += 2;

                if (!it.CanKill)
                {
                    var dim = new Style(Theme.FgFaint, rowBg);
                    c.TextCell(cx, y, it.Name, dim, nameW); cx += nameW;
                    c.TextCell(cx, y, it.Id.ToString(CultureInfo.InvariantCulture), dim, 7, alignRight: true); cx += 8;
                    c.Text(cx, y, "protected: " + it.BlockReason, new Style(Theme.FgFaint, rowBg, Attr.Italic), inner - cx);
                    continue;
                }
                c.TextCell(cx, y, it.Name, new Style(sel ? Theme.Fg : Theme.Cyan, rowBg, sel ? Attr.Bold : Attr.None), nameW); cx += nameW;
                c.TextCell(cx, y, it.Id.ToString(CultureInfo.InvariantCulture), new Style(Theme.FgDim, rowBg), 7, alignRight: true); cx += 8;
                string kids = it.ChildCount > 0 ? "+" + it.ChildCount.ToString(CultureInfo.InvariantCulture) : "";
                c.TextCell(cx, y, kids, new Style(_tree ? Theme.Yellow : Theme.FgFaint, rowBg), 5); cx += 5;
                c.TextCell(cx, y, Fmt.Bytes(it.TreePrivateBytes), new Style(Theme.Magenta, rowBg), 9, alignRight: true); cx += 10;
                string cpu = Fmt.Pct(it.TreeCpuPercent);
                c.TextCell(cx, y, cpu.Length > 0 ? cpu + "%" : "", new Style(Theme.Heat(it.TreeCpuPercent), rowBg), 6, alignRight: true); cx += 8;
                string detail = it.CommandLine ?? it.Process.Path ?? "";
                if (cx < inner) c.Text(cx, y, Canvas.Truncate(detail, inner - cx), new Style(sel ? Theme.FgDim : Theme.FgFaint, rowBg));
            }
            if (_items.Count > VisibleRows)
            {
                string pos = $" {_cursor + 1}/{_items.Count} ";
                c.Text(w - 2 - pos.Length, Height - 1, pos, new Style(Theme.FgDim, Theme.Panel));
            }

            // Footer keys.
            int fx = 2;
            void Key(string key, string what)
            {
                if (fx >= w - 12) return;
                fx += c.Text(fx, Height - 1, " " + key, new Style(Theme.Accent, Theme.Panel, Attr.Bold), w - fx - 12);
                fx += c.Text(fx, Height - 1, " " + what, new Style(Theme.FgDim, Theme.Panel), w - fx - 12);
            }
            Key("↑↓", "move");
            Key("Enter", _tree ? "kill tree" : "kill");
            Key("Space", "mark");
            Key("a", "all");
            Key("t", _tree ? "single" : "tree");
            Key("Esc", "cancel ");
            return c;
        }

        // ------------------------------------------------------------------ output helpers

        private static string Ansi(int fg, bool bold = false) =>
            $"\x1b[{(bold ? "1;" : "")}38;2;{(fg >> 16) & 0xFF};{(fg >> 8) & 0xFF};{fg & 0xFF}m";

        private static int SafeWindowHeight()
        {
            try { return Console.IsOutputRedirected ? 40 : Console.WindowHeight; } catch { return 40; }
        }

        private static int SafeWindowWidth()
        {
            try { return Console.WindowWidth; } catch { return 120; }
        }

        private static void Write(string s)
        {
            var bytes = Encoding.UTF8.GetBytes(s);
            using var stdout = Console.OpenStandardOutput();
            stdout.Write(bytes, 0, bytes.Length);
            stdout.Flush();
        }

        /// <summary>
        /// Reserves <c>height</c> lines below the cursor and redraws them in place with relative cursor
        /// moves, so the picker scrolls with the shell like normal output; erased again on dispose.
        /// </summary>
        private sealed class InlineScreen : IDisposable
        {
            private readonly int _height;
            private readonly Stream _out;
            private readonly Encoding _prevEncoding;
            private readonly bool _prevCtrlC;
            private bool _drawn;

            public int Width => Math.Max(40, SafeWindowWidth());

            public InlineScreen(int height)
            {
                _height = height;
                _prevEncoding = Console.OutputEncoding;
                _prevCtrlC = Console.TreatControlCAsInput;
                Console.OutputEncoding = new UTF8Encoding(false);
                Console.TreatControlCAsInput = true;
                _out = Console.OpenStandardOutput();
                // Start on a fresh line, make room (scrolling if at the bottom), and return to its top.
                var sb = new StringBuilder("\x1b[?25l");
                if (Console.CursorLeft > 0) sb.Append("\r\n");
                sb.Append('\n', _height - 1);
                if (_height > 1) sb.Append("\x1b[").Append(_height - 1).Append('A');
                sb.Append('\r');
                Emit(sb.ToString());
            }

            public void Draw(Canvas c)
            {
                var sb = new StringBuilder("\x1b[?2026h");
                if (_drawn && _height > 1) sb.Append("\x1b[").Append(_height - 1).Append('A');
                for (int y = 0; y < c.Height; y++)
                {
                    sb.Append('\r');
                    c.AppendRowAnsi(sb, y);
                    sb.Append("\x1b[K");
                    if (y < c.Height - 1) sb.Append('\n');
                }
                sb.Append("\x1b[?2026l");
                Emit(sb.ToString());
                _drawn = true;
            }

            public void Dispose()
            {
                var sb = new StringBuilder();
                if (_drawn && _height > 1) sb.Append("\x1b[").Append(_height - 1).Append('A');
                sb.Append("\r\x1b[0J\x1b[0m\x1b[?25h");
                Emit(sb.ToString());
                _out.Dispose();
                Console.TreatControlCAsInput = _prevCtrlC;
                Console.OutputEncoding = _prevEncoding;
            }

            private void Emit(string s)
            {
                var bytes = Encoding.UTF8.GetBytes(s);
                _out.Write(bytes, 0, bytes.Length);
                _out.Flush();
            }
        }
    }
}
