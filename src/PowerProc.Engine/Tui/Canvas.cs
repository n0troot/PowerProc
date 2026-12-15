using System;
using System.IO;
using System.Text;

namespace PowerProc.Tui
{
    [Flags]
    public enum Attr : byte { None = 0, Bold = 1, Dim = 2, Underline = 4, Italic = 8 }

    public readonly struct Style : IEquatable<Style>
    {
        public readonly int Fg;  // 0xRRGGBB, or -1 for terminal default
        public readonly int Bg;
        public readonly Attr Attr;
        public Style(int fg, int bg, Attr attr = Attr.None) { Fg = fg; Bg = bg; Attr = attr; }
        public Style WithFg(int fg) => new Style(fg, Bg, Attr);
        public Style WithBg(int bg) => new Style(Fg, bg, Attr);
        public Style With(Attr a) => new Style(Fg, Bg, Attr | a);
        public bool Equals(Style o) => Fg == o.Fg && Bg == o.Bg && Attr == o.Attr;
        public override bool Equals(object obj) => obj is Style s && Equals(s);
        public override int GetHashCode() => HashCode.Combine(Fg, Bg, Attr);
    }

    internal struct Cell : IEquatable<Cell>
    {
        public char Ch;   // '\0' = continuation of a wide character to the left
        public Style Style;
        public bool Equals(Cell o) => Ch == o.Ch && Style.Equals(o.Style);
    }

    public readonly struct Rect
    {
        public readonly int X, Y, W, H;
        public Rect(int x, int y, int w, int h) { X = x; Y = y; W = Math.Max(0, w); H = Math.Max(0, h); }
        public int Right => X + W;
        public int Bottom => Y + H;
        public Rect Inset(int dx, int dy) => new Rect(X + dx, Y + dy, W - 2 * dx, H - 2 * dy);
    }

    /// <summary>An off-screen grid of styled cells, flushed to the terminal as a diff.</summary>
    public sealed partial class Canvas
    {
        private Cell[] _cells;
        private Cell[] _front;
        public int Width { get; private set; }
        public int Height { get; private set; }

        public Canvas(int w, int h) { Resize(w, h); }

        public void Resize(int w, int h)
        {
            Width = Math.Max(1, w);
            Height = Math.Max(1, h);
            _cells = new Cell[Width * Height];
            _front = null;
        }

        public void Clear(Style s)
        {
            var c = new Cell { Ch = ' ', Style = s };
            Array.Fill(_cells, c);
        }

        public void Fill(Rect r, Style s, char ch = ' ')
        {
            for (int y = Math.Max(0, r.Y); y < Math.Min(Height, r.Bottom); y++)
                for (int x = Math.Max(0, r.X); x < Math.Min(Width, r.Right); x++)
                    _cells[y * Width + x] = new Cell { Ch = ch, Style = s };
        }

        public void SetBg(Rect r, int bg)
        {
            for (int y = Math.Max(0, r.Y); y < Math.Min(Height, r.Bottom); y++)
                for (int x = Math.Max(0, r.X); x < Math.Min(Width, r.Right); x++)
                {
                    ref var c = ref _cells[y * Width + x];
                    c.Style = c.Style.WithBg(bg);
                }
        }

        public static int CharWidth(char c)
        {
            if (c < 0x1100) return 1;
            if ((c >= 0x1100 && c <= 0x115F) || (c >= 0x2E80 && c <= 0xA4CF) || (c >= 0xAC00 && c <= 0xD7A3) ||
                (c >= 0xF900 && c <= 0xFAFF) || (c >= 0xFE30 && c <= 0xFE4F) || (c >= 0xFF00 && c <= 0xFF60) ||
                (c >= 0xFFE0 && c <= 0xFFE6)) return 2;
            return 1;
        }

        public static int TextWidth(string s)
        {
            if (s == null) return 0;
            int w = 0;
            foreach (char c in s) w += char.IsSurrogate(c) ? 0 : CharWidth(c);
            return w;
        }

        /// <summary>Writes text clipped to <paramref name="maxWidth"/> cells; returns the cells used.</summary>
        public int Text(int x, int y, string s, Style style, int maxWidth = int.MaxValue)
        {
            if (s == null || y < 0 || y >= Height) return 0;
            int used = 0;
            for (int i = 0; i < s.Length && used < maxWidth; i++)
            {
                char c = s[i];
                if (char.IsHighSurrogate(c)) { c = '?'; i++; }
                else if (char.IsLowSurrogate(c)) continue;
                else if (c < 0x20 || c == 0x7F) c = ' ';
                int w = CharWidth(c);
                if (used + w > maxWidth) break;
                int cx = x + used;
                if (cx >= 0 && cx < Width)
                {
                    _cells[y * Width + cx] = new Cell { Ch = c, Style = style };
                    if (w == 2 && cx + 1 < Width) _cells[y * Width + cx + 1] = new Cell { Ch = '\0', Style = style };
                }
                used += w;
            }
            return used;
        }

        /// <summary>Text truncated with an ellipsis and padded/aligned within <paramref name="width"/> cells.</summary>
        public void TextCell(int x, int y, string s, Style style, int width, bool alignRight = false)
        {
            if (width <= 0) return;
            s ??= "";
            int tw = TextWidth(s);
            if (tw > width)
            {
                s = Truncate(s, width);
                tw = TextWidth(s);
            }
            Fill(new Rect(x, y, width, 1), style);
            Text(alignRight ? x + width - tw : x, y, s, style, width);
        }

        public static string Truncate(string s, int width)
        {
            if (width <= 0) return "";
            if (TextWidth(s) <= width) return s;
            if (width == 1) return "…";
            var sb = new StringBuilder();
            int w = 0;
            foreach (char c in s)
            {
                int cw = CharWidth(c);
                if (w + cw > width - 1) break;
                sb.Append(c);
                w += cw;
            }
            return sb.Append('…').ToString();
        }

        /// <summary>Keeps the end of a string (for paths): "…\folder\file.txt".</summary>
        public static string TruncateLeft(string s, int width)
        {
            if (s == null || TextWidth(s) <= width) return s;
            if (width <= 1) return "…";
            return "…" + s.Substring(s.Length - (width - 1));
        }

        public void Box(Rect r, Style border, string title = null, Style? titleStyle = null)
        {
            if (r.W < 2 || r.H < 2) return;
            for (int x = r.X + 1; x < r.Right - 1; x++)
            {
                Text(x, r.Y, "─", border);
                Text(x, r.Bottom - 1, "─", border);
            }
            for (int y = r.Y + 1; y < r.Bottom - 1; y++)
            {
                Text(r.X, y, "│", border);
                Text(r.Right - 1, y, "│", border);
            }
            Text(r.X, r.Y, "╭", border);
            Text(r.Right - 1, r.Y, "╮", border);
            Text(r.X, r.Bottom - 1, "╰", border);
            Text(r.Right - 1, r.Bottom - 1, "╯", border);
            if (!string.IsNullOrEmpty(title)) Text(r.X + 2, r.Y, " " + title + " ", titleStyle ?? border, r.W - 4);
        }

        /// <summary>The grid as plain text (no colors), one line per row.</summary>
        public string ToPlainText()
        {
            var sb = new StringBuilder(Width * Height + Height * 2);
            for (int y = 0; y < Height; y++)
            {
                for (int x = 0; x < Width; x++)
                {
                    char ch = _cells[y * Width + x].Ch;
                    if (ch != '\0') sb.Append(ch);
                }
                sb.Append('\n');
            }
            return sb.ToString();
        }

        // ------------------------------------------------------------------ output

        public void Invalidate() => _front = null;

        public void Flush(Stream output)
        {
            var sb = new StringBuilder(Width * Height * 4);
            sb.Append("\x1b[?2026h"); // synchronized update: no tearing
            bool full = _front == null || _front.Length != _cells.Length;
            Style? current = null;
            for (int y = 0; y < Height; y++)
            {
                int row = y * Width;
                if (!full)
                {
                    bool changed = false;
                    for (int x = 0; x < Width; x++)
                    {
                        if (!_cells[row + x].Equals(_front[row + x])) { changed = true; break; }
                    }
                    if (!changed) continue;
                }
                sb.Append("\x1b[").Append(y + 1).Append(";1H");
                for (int x = 0; x < Width; x++)
                {
                    var c = _cells[row + x];
                    if (c.Ch == '\0') continue;
                    if (current == null || !current.Value.Equals(c.Style))
                    {
                        AppendStyle(sb, c.Style);
                        current = c.Style;
                    }
                    sb.Append(c.Ch);
                }
            }
            sb.Append("\x1b[0m\x1b[?2026l");
            _front = (Cell[])_cells.Clone();
            var bytes = Encoding.UTF8.GetBytes(sb.ToString());
            output.Write(bytes, 0, bytes.Length);
            output.Flush();
        }

        /// <summary>Appends one row as styled text without cursor positioning, for drawing inline on the normal screen.</summary>
        internal void AppendRowAnsi(StringBuilder sb, int y)
        {
            Style? current = null;
            for (int x = 0; x < Width; x++)
            {
                var c = _cells[y * Width + x];
                if (c.Ch == '\0') continue;
                if (current == null || !current.Value.Equals(c.Style))
                {
                    AppendStyle(sb, c.Style);
                    current = c.Style;
                }
                sb.Append(c.Ch);
            }
            sb.Append("\x1b[0m");
        }

        private static void AppendStyle(StringBuilder sb, Style s)
        {
            sb.Append("\x1b[0");
            if ((s.Attr & Attr.Bold) != 0) sb.Append(";1");
            if ((s.Attr & Attr.Dim) != 0) sb.Append(";2");
            if ((s.Attr & Attr.Italic) != 0) sb.Append(";3");
            if ((s.Attr & Attr.Underline) != 0) sb.Append(";4");
            if (s.Fg >= 0) sb.Append(";38;2;").Append((s.Fg >> 16) & 0xFF).Append(';').Append((s.Fg >> 8) & 0xFF).Append(';').Append(s.Fg & 0xFF);
            if (s.Bg >= 0) sb.Append(";48;2;").Append((s.Bg >> 16) & 0xFF).Append(';').Append((s.Bg >> 8) & 0xFF).Append(';').Append(s.Bg & 0xFF);
            sb.Append('m');
        }
    }
}
