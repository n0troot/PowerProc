using System;
using System.Collections.Generic;
using System.Globalization;

namespace PowerProc.Tui
{
    /// <summary>Color palette (dark, Tokyo-Night-ish). The whole screen is painted, so it looks the same in any terminal theme.</summary>
    public static class Theme
    {
        public const int Bg = 0x16161e;
        public const int Panel = 0x1a1b26;
        public const int Bar = 0x24283b;
        public const int BarHi = 0x2f354f;
        public const int Selection = 0x2e3c64;
        public const int SelectionDim = 0x232a42;
        public const int Fg = 0xc0caf5;
        public const int FgDim = 0x737aa2;
        public const int FgFaint = 0x464c6a;
        public const int Accent = 0x7aa2f7;
        public const int Cyan = 0x7dcfff;
        public const int Teal = 0x73daca;
        public const int Green = 0x9ece6a;
        public const int Yellow = 0xe0af68;
        public const int Orange = 0xff9e64;
        public const int Red = 0xf7768e;
        public const int Magenta = 0xbb9af7;
        public const int Pink = 0xf5a9d0;
        public const int NewRow = 0x1e3a2b;
        public const int GoneRow = 0x45202a;

        public static Style Normal => new Style(Fg, Bg);
        public static Style Dim => new Style(FgDim, Bg);
        public static Style Faint => new Style(FgFaint, Bg);
        public static Style Header => new Style(FgDim, Panel, Attr.Bold);
        public static Style BarStyle => new Style(Fg, Bar);

        /// <summary>Green → yellow → red for a 0..100 load value.</summary>
        public static int Heat(double pct)
        {
            if (pct < 0) pct = 0;
            if (pct > 100) pct = 100;
            if (pct < 50) return Lerp(Green, Yellow, pct / 50);
            return Lerp(Yellow, Red, (pct - 50) / 50);
        }

        public static int Lerp(int a, int b, double t)
        {
            int r = (int)(((a >> 16) & 0xFF) + (((b >> 16) & 0xFF) - ((a >> 16) & 0xFF)) * t);
            int g = (int)(((a >> 8) & 0xFF) + (((b >> 8) & 0xFF) - ((a >> 8) & 0xFF)) * t);
            int bl = (int)((a & 0xFF) + ((b & 0xFF) - (a & 0xFF)) * t);
            return (r << 16) | (g << 8) | bl;
        }
    }

    public static class Fmt
    {
        public static string Bytes(double b)
        {
            if (b <= 0) return "0";
            if (b >= 1L << 40) return (b / (1L << 40)).ToString("0.00", CultureInfo.InvariantCulture) + " TB";
            if (b >= 1L << 30) return (b / (1L << 30)).ToString("0.00", CultureInfo.InvariantCulture) + " GB";
            if (b >= 1L << 20) return (b / (1L << 20)).ToString("0.0", CultureInfo.InvariantCulture) + " MB";
            if (b >= 1L << 10) return (b / 1024).ToString("0.0", CultureInfo.InvariantCulture) + " KB";
            return ((long)b).ToString(CultureInfo.InvariantCulture) + " B";
        }

        public static string Rate(double bytesPerSec) => bytesPerSec < 1 ? "" : Bytes(bytesPerSec) + "/s";

        public static string Pct(double p) => p < 0.005 ? "" : p.ToString(p < 10 ? "0.00" : "0.0", CultureInfo.InvariantCulture);

        public static string Count(long n) => n.ToString("N0", CultureInfo.InvariantCulture);

        public static string Duration(TimeSpan t)
        {
            if (t.TotalDays >= 1) return $"{(int)t.TotalDays}d {t.Hours:00}:{t.Minutes:00}";
            return $"{(int)t.TotalHours:00}:{t.Minutes:00}:{t.Seconds:00}";
        }
    }

    public static class Graph
    {
        private static readonly char[] Spark = { ' ', '▁', '▂', '▃', '▄', '▅', '▆', '▇', '█' };
        private static readonly string[] Partial = { "", "▏", "▎", "▍", "▌", "▋", "▊", "▉" };

        /// <summary>A one-line sparkline of the last <paramref name="width"/> samples, scaled to <paramref name="max"/>.</summary>
        public static void Sparkline(Canvas c, int x, int y, int width, RingBuffer data, double max, Func<double, int> color, int bg)
        {
            int n = data.Count;
            for (int i = 0; i < width; i++)
            {
                int idx = n - width + i;
                double v = idx >= 0 ? data[idx] : 0;
                int level = max <= 0 ? 0 : (int)Math.Round(Math.Clamp(v / max, 0, 1) * 8);
                if (idx >= 0 && v > 0 && level == 0) level = 1;
                double pct = max <= 0 ? 0 : v / max * 100;
                c.Text(x + i, y, Spark[level].ToString(), new Style(color(pct), bg));
            }
        }

        /// <summary>A horizontal meter with eighth-block precision.</summary>
        public static void Meter(Canvas c, int x, int y, int width, double pct, int fg, int track)
        {
            pct = Math.Clamp(pct, 0, 100);
            double cells = width * pct / 100.0;
            int full = (int)cells;
            int part = (int)((cells - full) * 8);
            for (int i = 0; i < width; i++)
            {
                string ch = i < full ? "█" : i == full ? (part > 0 ? Partial[part] : " ") : " ";
                c.Text(x + i, y, ch, new Style(fg, track));
            }
        }

        /// <summary>
        /// An area chart in braille dots (2×4 per cell), newest sample at the right edge.
        /// <paramref name="max"/> ≤ 0 autoscale to the visible maximum.
        /// </summary>
        public static double Braille(Canvas c, Rect r, RingBuffer data, double max, Func<double, int> color, int bg, RingBuffer overlay = null, int overlayColor = 0)
        {
            if (r.W <= 0 || r.H <= 0) return max;
            int samples = r.W * 2;
            int n = data.Count;
            if (max <= 0)
            {
                max = 0;
                for (int i = Math.Max(0, n - samples); i < n; i++) max = Math.Max(max, data[i]);
                if (overlay != null)
                    for (int i = Math.Max(0, overlay.Count - samples); i < overlay.Count; i++) max = Math.Max(max, overlay[i]);
                max = NiceMax(max);
            }
            int levels = r.H * 4;
            for (int col = 0; col < r.W; col++)
            {
                int i0 = n - samples + col * 2, i1 = i0 + 1;
                int l0 = Level(data, i0, max, levels), l1 = Level(data, i1, max, levels);
                int o0 = overlay != null ? Level(overlay, overlay.Count - samples + col * 2, max, levels) : 0;
                int o1 = overlay != null ? Level(overlay, overlay.Count - samples + col * 2 + 1, max, levels) : 0;
                for (int row = 0; row < r.H; row++)
                {
                    int baseLevel = (r.H - 1 - row) * 4;
                    int bits = Column(l0 - baseLevel, false) | Column(l1 - baseLevel, true);
                    int obits = overlay != null ? Column(o0 - baseLevel, false) | Column(o1 - baseLevel, true) : 0;
                    double rowPct = (baseLevel + 2) * 100.0 / levels;
                    if (bits == 0 && obits == 0)
                    {
                        c.Text(r.X + col, r.Y + row, " ", new Style(Theme.Fg, bg));
                        continue;
                    }
                    bool useOverlay = overlay != null && (obits & ~bits) != 0 && bits == 0;
                    int fg = useOverlay ? overlayColor : color(rowPct);
                    char ch = (char)(0x2800 | bits | obits);
                    c.Text(r.X + col, r.Y + row, ch.ToString(), new Style(fg, bg));
                }
            }
            return max;
        }

        private static int Level(RingBuffer d, int i, double max, int levels)
        {
            if (i < 0 || i >= d.Count || max <= 0) return 0;
            double v = d[i];
            int l = (int)Math.Round(Math.Clamp(v / max, 0, 1) * levels);
            if (v > 0 && l == 0) l = 1;
            return l;
        }

        // Fill k (0..4) dots from the bottom of one braille column.
        private static int Column(int k, bool right)
        {
            if (k <= 0) return 0;
            if (k > 4) k = 4;
            int[] left = { 0x40, 0x04, 0x02, 0x01 };
            int[] rightBits = { 0x80, 0x20, 0x10, 0x08 };
            var bits = right ? rightBits : left;
            int v = 0;
            for (int i = 0; i < k; i++) v |= bits[i];
            return v;
        }

        public static double NiceMax(double v)
        {
            if (v <= 0) return 1;
            double exp = Math.Pow(10, Math.Floor(Math.Log10(v)));
            double f = v / exp;
            double nice = f <= 1 ? 1 : f <= 2 ? 2 : f <= 5 ? 5 : 10;
            return nice * exp;
        }
    }

    public sealed class Column<T>
    {
        public string Title;
        public int Width;          // preferred width; the flex column takes what's left
        public bool Flex;
        public bool AlignRight;
        public int Priority;       // lower = dropped first when the screen is narrow (0 = never dropped)
        public Func<T, string> Text;
        public Func<T, Style, Style> Style; // optional per-cell style tweak
        public Comparison<T> Sort;
        internal int Actual;
    }

    /// <summary>A scrolling table with a selection cursor, sortable columns, and responsive column dropping.</summary>
    public sealed class Table<T>
    {
        public List<Column<T>> Columns = new List<Column<T>>();
        public IReadOnlyList<T> Rows = Array.Empty<T>();
        public int Selected;
        public int Scroll;
        public int SortColumn = -1;
        public bool SortDescending = true;
        public Func<T, int, Style, Style> RowStyle; // (row, index, base) → style
        public bool Focused = true;

        public T SelectedItem => Selected >= 0 && Selected < Rows.Count ? Rows[Selected] : default;

        public void Move(int delta, int pageSize)
        {
            if (Rows.Count == 0) { Selected = 0; return; }
            Selected = Math.Clamp(Selected + delta, 0, Rows.Count - 1);
        }

        public void Home() => Selected = 0;
        public void End() => Selected = Math.Max(0, Rows.Count - 1);

        public bool HandleKey(ConsoleKeyInfo k, int pageSize)
        {
            switch (k.Key)
            {
                case ConsoleKey.UpArrow: Move(-1, pageSize); return true;
                case ConsoleKey.DownArrow: Move(1, pageSize); return true;
                case ConsoleKey.PageUp: Move(-Math.Max(1, pageSize - 1), pageSize); return true;
                case ConsoleKey.PageDown: Move(Math.Max(1, pageSize - 1), pageSize); return true;
                case ConsoleKey.Home: Home(); return true;
                case ConsoleKey.End: End(); return true;
            }
            return false;
        }

        public void CycleSort(int dir)
        {
            int n = Columns.Count;
            for (int i = 0; i < n; i++)
            {
                SortColumn = ((SortColumn + dir) % n + n) % n;
                if (Columns[SortColumn].Sort != null) return;
            }
        }

        public Comparison<T> CurrentComparison
        {
            get
            {
                if (SortColumn < 0 || SortColumn >= Columns.Count || Columns[SortColumn].Sort == null) return null;
                var cmp = Columns[SortColumn].Sort;
                return SortDescending ? (a, b) => cmp(b, a) : cmp;
            }
        }

        private void Layout(int width)
        {
            var visible = new List<Column<T>>(Columns);
            foreach (var c in Columns) c.Actual = -1;
            int Need() { int s = 0; foreach (var c in visible) s += (c.Flex ? Math.Max(12, c.Width) : c.Width) + 1; return s; }
            while (Need() > width && visible.Count > 1)
            {
                Column<T> drop = null;
                foreach (var c in visible) if (c.Priority > 0 && (drop == null || c.Priority < drop.Priority)) drop = c;
                if (drop == null) break;
                visible.Remove(drop);
            }
            int fixedSum = 0;
            Column<T> flex = null;
            foreach (var c in visible)
            {
                if (c.Flex && flex == null) flex = c;
                else fixedSum += c.Width + 1;
            }
            foreach (var c in visible) c.Actual = c.Width;
            if (flex != null) flex.Actual = Math.Max(4, width - fixedSum - 1);
        }

        public void Draw(Canvas cv, Rect r)
        {
            if (r.H < 2) return;
            Layout(r.W);
            int bodyH = r.H - 1;
            if (Rows.Count == 0) Selected = 0;
            Selected = Math.Clamp(Selected, 0, Math.Max(0, Rows.Count - 1));
            if (Selected < Scroll) Scroll = Selected;
            if (Selected >= Scroll + bodyH) Scroll = Selected - bodyH + 1;
            Scroll = Math.Clamp(Scroll, 0, Math.Max(0, Rows.Count - bodyH));

            // header
            cv.Fill(new Rect(r.X, r.Y, r.W, 1), Theme.Header);
            int x = r.X;
            for (int ci = 0; ci < Columns.Count; ci++)
            {
                var c = Columns[ci];
                if (c.Actual < 0) continue;
                string title = c.Title;
                if (ci == SortColumn) title = c.AlignRight ? (SortDescending ? "▼" : "▲") + title : title + (SortDescending ? "▼" : "▲");
                var hs = ci == SortColumn ? new Style(Theme.Accent, Theme.Panel, Attr.Bold) : Theme.Header;
                cv.TextCell(x, r.Y, title, hs, c.Actual, c.AlignRight);
                x += c.Actual + 1;
            }

            // rows
            for (int i = 0; i < bodyH; i++)
            {
                int idx = Scroll + i;
                int y = r.Y + 1 + i;
                var baseStyle = Theme.Normal;
                if (idx >= Rows.Count)
                {
                    cv.Fill(new Rect(r.X, y, r.W, 1), baseStyle);
                    continue;
                }
                var row = Rows[idx];
                var rs = RowStyle != null ? RowStyle(row, idx, baseStyle) : baseStyle;
                if (idx == Selected) rs = rs.WithBg(Focused ? Theme.Selection : Theme.SelectionDim);
                cv.Fill(new Rect(r.X, y, r.W, 1), rs);
                x = r.X;
                foreach (var c in Columns)
                {
                    if (c.Actual < 0) continue;
                    var cs = c.Style != null ? c.Style(row, rs) : rs;
                    string text;
                    try { text = c.Text(row) ?? ""; } catch { text = "?"; }
                    cv.TextCell(x, y, text, cs, c.Actual, c.AlignRight);
                    x += c.Actual + 1;
                }
            }

            // scrollbar
            if (Rows.Count > bodyH && bodyH > 2)
            {
                int thumbH = Math.Max(1, bodyH * bodyH / Rows.Count);
                int thumbY = (int)((long)(bodyH - thumbH) * Scroll / Math.Max(1, Rows.Count - bodyH));
                for (int i = 0; i < bodyH; i++)
                    cv.Text(r.Right - 1, r.Y + 1 + i, i >= thumbY && i < thumbY + thumbH ? "▐" : " ",
                        new Style(i >= thumbY && i < thumbY + thumbH ? Theme.FgDim : Theme.FgFaint, Theme.Bg));
            }
        }
    }
}
