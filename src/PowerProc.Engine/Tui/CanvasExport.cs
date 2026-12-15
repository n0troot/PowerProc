using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace PowerProc.Tui
{
    /// <summary>Screenshot support: ANSI text in, redaction, and SVG out.</summary>
    public sealed partial class Canvas
    {
        internal char CharAt(int x, int y) => _cells[y * Width + x].Ch;

        /// <summary>
        /// Replaces sensitive strings (case-insensitive) in every row. When a replacement is shorter or
        /// longer, the difference is absorbed at the next column gap (two spaces) so columns stay aligned.
        /// </summary>
        public void Redact(IDictionary<string, string> replacements)
        {
            if (replacements == null || replacements.Count == 0) return;
            for (int y = 0; y < Height; y++)
            {
                var row = new List<Cell>(Width);
                for (int x = 0; x < Width; x++) row.Add(_cells[y * Width + x]);
                bool changed = false;
                foreach (var kv in replacements)
                {
                    if (string.IsNullOrEmpty(kv.Key)) continue;
                    string value = kv.Value ?? "";
                    int from = 0;
                    while (true)
                    {
                        string text = RowText(row);
                        int i = text.IndexOf(kv.Key, from, StringComparison.OrdinalIgnoreCase);
                        if (i < 0) break;
                        var style = row[i].Style;
                        row.RemoveRange(i, kv.Key.Length);
                        for (int j = 0; j < value.Length; j++) row.Insert(i + j, new Cell { Ch = value[j], Style = style });
                        int delta = kv.Key.Length - value.Length;
                        int gap = FindGap(row, i + value.Length);
                        if (delta > 0)
                        {
                            var gs = gap < row.Count ? row[gap].Style : style;
                            for (int j = 0; j < delta; j++) row.Insert(Math.Min(gap, row.Count), new Cell { Ch = ' ', Style = gs });
                        }
                        else if (delta < 0)
                        {
                            for (int j = 0; j < -delta && gap < row.Count && row[gap].Ch == ' '; j++) row.RemoveAt(gap);
                        }
                        from = i + value.Length;
                        changed = true;
                    }
                }
                if (!changed) continue;
                for (int x = 0; x < Width; x++)
                    _cells[y * Width + x] = x < row.Count ? row[x] : new Cell { Ch = ' ', Style = row[row.Count - 1].Style };
            }
            _front = null;
        }

        private static string RowText(List<Cell> row)
        {
            var sb = new StringBuilder(row.Count);
            foreach (var c in row) sb.Append(c.Ch == '\0' ? '\u0001' : c.Ch);
            return sb.ToString();
        }

        private static int FindGap(List<Cell> row, int start)
        {
            for (int i = Math.Max(0, start); i < row.Count - 1; i++)
                if (row[i].Ch == ' ' && row[i + 1].Ch == ' ') return i;
            return row.Count;
        }

        private static readonly int[] Ansi16 =
        {
            0x414868, 0xf7768e, 0x9ece6a, 0xe0af68, 0x7aa2f7, 0xbb9af7, 0x7dcfff, 0xc0caf5,
            0x737aa2, 0xff899d, 0xb9f27c, 0xffc777, 0x8db0ff, 0xc7a9ff, 0xa4daff, 0xe5e9f0,
        };

        /// <summary>Paints text containing ANSI SGR color codes (e.g. PowerShell formatted output) onto a new canvas.</summary>
        public static Canvas FromAnsi(string text, int width, int padTop = 0)
        {
            var lines = (text ?? "").Replace("\r", "").TrimEnd('\n').Split('\n');
            var c = new Canvas(width, lines.Length + padTop);
            var defaultStyle = new Style(Theme.Fg, Theme.Bg);
            c.Clear(defaultStyle);
            var style = defaultStyle;
            for (int y = 0; y < lines.Length; y++)
            {
                string line = lines[y];
                int x = 0;
                for (int i = 0; i < line.Length; i++)
                {
                    char ch = line[i];
                    if (ch == '\x1b' && i + 1 < line.Length && line[i + 1] == '[')
                    {
                        int end = i + 2;
                        while (end < line.Length && !(line[end] >= '@' && line[end] <= '~')) end++;
                        if (end < line.Length && line[end] == 'm') style = ApplySgr(style, line.Substring(i + 2, end - i - 2), defaultStyle);
                        i = end;
                        continue;
                    }
                    if (ch == '\x1b') continue;
                    x += c.Text(x, y + padTop, ch.ToString(), style);
                }
            }
            return c;
        }

        private static Style ApplySgr(Style s, string p, Style def)
        {
            var parts = p.Length == 0 ? new[] { "0" } : p.Split(';');
            int fg = s.Fg, bg = s.Bg;
            var attr = s.Attr;
            for (int i = 0; i < parts.Length; i++)
            {
                int.TryParse(parts[i], out int n);
                switch (n)
                {
                    case 0: fg = def.Fg; bg = def.Bg; attr = Attr.None; break;
                    case 1: attr |= Attr.Bold; break;
                    case 2: attr |= Attr.Dim; break;
                    case 3: attr |= Attr.Italic; break;
                    case 4: attr |= Attr.Underline; break;
                    case 22: attr &= ~(Attr.Bold | Attr.Dim); break;
                    case 23: attr &= ~Attr.Italic; break;
                    case 24: attr &= ~Attr.Underline; break;
                    case 39: fg = def.Fg; break;
                    case 49: bg = def.Bg; break;
                    case 38:
                    case 48:
                    {
                        int color = -1;
                        if (i + 1 < parts.Length && parts[i + 1] == "2" && i + 4 < parts.Length)
                        {
                            color = (int.Parse(parts[i + 2]) << 16) | (int.Parse(parts[i + 3]) << 8) | int.Parse(parts[i + 4]);
                            i += 4;
                        }
                        else if (i + 1 < parts.Length && parts[i + 1] == "5" && i + 2 < parts.Length)
                        {
                            int idx = int.Parse(parts[i + 2]);
                            color = idx < 16 ? Ansi16[idx] : Theme.Fg;
                            i += 2;
                        }
                        if (color >= 0) { if (n == 38) fg = color; else bg = color; }
                        break;
                    }
                    default:
                        if (n >= 30 && n <= 37) fg = Ansi16[n - 30];
                        else if (n >= 90 && n <= 97) fg = Ansi16[n - 90 + 8];
                        else if (n >= 40 && n <= 47) bg = Ansi16[n - 40];
                        else if (n >= 100 && n <= 107) bg = Ansi16[n - 100 + 8];
                        break;
                }
            }
            return new Style(fg, bg, attr);
        }

        /// <summary>The grid as text with ANSI colors, one line per row (the inverse of <see cref="FromAnsi"/>).</summary>
        public string ToAnsi()
        {
            var sb = new StringBuilder();
            for (int y = 0; y < Height; y++)
            {
                AppendRowAnsi(sb, y);
                sb.Append('\n');
            }
            return sb.ToString();
        }

        /// <summary>Renders the canvas as an SVG "terminal window". Text is pinned to the cell grid.</summary>
        public string ToSvg(string title = null, double fontSize = 15)
        {
            double cw = fontSize * 0.6, lh = Math.Round(fontSize * 1.25);
            const double pad = 14, bar = 34;
            double w = Width * cw + pad * 2, h = Height * lh + pad * 2 + bar;
            string F(double v) => v.ToString("0.##", CultureInfo.InvariantCulture);
            string Hex(int rgb) => "#" + (rgb & 0xFFFFFF).ToString("x6");

            var sb = new StringBuilder();
            sb.Append($"<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{F(w)}\" height=\"{F(h)}\" viewBox=\"0 0 {F(w)} {F(h)}\">\n");
            sb.Append($"<rect width=\"{F(w)}\" height=\"{F(h)}\" rx=\"10\" fill=\"{Hex(Theme.Bg)}\" stroke=\"#2f354f\"/>\n");
            sb.Append($"<path d=\"M10 0H{F(w - 10)}A10 10 0 0 1 {F(w)} 10V{F(bar)}H0V10A10 10 0 0 1 10 0Z\" fill=\"#1f2335\"/>\n");
            sb.Append("<circle cx=\"22\" cy=\"17\" r=\"6\" fill=\"#f7768e\"/><circle cx=\"42\" cy=\"17\" r=\"6\" fill=\"#e0af68\"/><circle cx=\"62\" cy=\"17\" r=\"6\" fill=\"#9ece6a\"/>\n");
            if (!string.IsNullOrEmpty(title))
                sb.Append($"<text x=\"{F(w / 2)}\" y=\"22\" text-anchor=\"middle\" font-family=\"Segoe UI, Helvetica, Arial, sans-serif\" font-size=\"13\" fill=\"#737aa2\">{Esc(title)}</text>\n");
            sb.Append($"<g font-family=\"Cascadia Mono, Cascadia Code, Consolas, DejaVu Sans Mono, Menlo, monospace\" font-size=\"{F(fontSize)}\" xml:space=\"preserve\">\n");

            for (int y = 0; y < Height; y++)
            {
                double top = bar + pad + y * lh;
                // backgrounds
                int x = 0;
                while (x < Width)
                {
                    int bg = _cells[y * Width + x].Style.Bg;
                    int start = x;
                    while (x < Width && _cells[y * Width + x].Style.Bg == bg) x++;
                    if (bg >= 0 && bg != Theme.Bg)
                        sb.Append($"<rect x=\"{F(pad + start * cw)}\" y=\"{F(top)}\" width=\"{F((x - start) * cw + 0.5)}\" height=\"{F(lh + 0.5)}\" fill=\"{Hex(bg)}\"/>\n");
                }
                // text runs
                x = 0;
                double baseline = top + lh * 0.78;
                while (x < Width)
                {
                    var st = _cells[y * Width + x].Style;
                    int start = x;
                    var run = new StringBuilder();
                    int cells = 0;
                    while (x < Width && _cells[y * Width + x].Style.Equals(st))
                    {
                        char ch = _cells[y * Width + x].Ch;
                        if (ch != '\0') run.Append(ch);
                        x++;
                        cells++;
                    }
                    int fg = st.Fg < 0 ? Theme.Fg : st.Fg;
                    string extra = "";
                    if ((st.Attr & Attr.Bold) != 0) extra += " font-weight=\"bold\"";
                    if ((st.Attr & Attr.Dim) != 0) extra += " opacity=\"0.6\"";
                    if ((st.Attr & Attr.Italic) != 0) extra += " font-style=\"italic\"";
                    if ((st.Attr & Attr.Underline) != 0) extra += " text-decoration=\"underline\"";
                    // Browsers collapse whitespace in SVG text, so every space-free word is placed at its own cell.
                    string s = run.ToString();
                    int col = start, i = 0;
                    while (i < s.Length)
                    {
                        if (s[i] == ' ') { col++; i++; continue; }
                        int j = i;
                        var word = new StringBuilder();
                        while (j < s.Length && s[j] != ' ') word.Append(s[j++]);
                        string wtext = word.ToString();
                        int wcells = Canvas.TextWidth(wtext);
                        sb.Append($"<text x=\"{F(pad + col * cw)}\" y=\"{F(baseline)}\" fill=\"{Hex(fg)}\" textLength=\"{F(wcells * cw)}\" lengthAdjust=\"spacingAndGlyphs\"{extra}>{Esc(wtext)}</text>\n");
                        col += wcells;
                        i = j;
                    }
                }
            }
            sb.Append("</g>\n</svg>\n");
            return sb.ToString();
        }

        private static string Esc(string s) => s.Replace("&", "&amp;").Replace("<", "&lt;").Replace(">", "&gt;");
    }
}
