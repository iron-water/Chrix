// SPDX-License-Identifier: GPL-2.0-or-later
using System.Globalization;
using System.Text;

namespace Chrix.Ui;

// A bounded, plain-text VT screen for the built-in shell. Unimplemented escapes
// are consumed, not rendered as commands, and no OSC/DCS/APC/PM reaches host services.
internal sealed class TerminalScreen
{
    enum Parse { Text, Escape, Csi, String, StringEscape, Intermediate }
    Parse state;
    readonly StringBuilder parameters = new(64);
    char[][] cells;
    int x, y, saveX, saveY;
    bool wrapping;
    public int Cols { get; private set; } = 80;
    public int Rows { get; private set; } = 24;

    public TerminalScreen() => cells = NewCells();
    char[][] NewCells() => Enumerable.Range(0, Rows).Select(_ => new char[Cols]).ToArray();

    public void Clear()
    {
        state = Parse.Text;
        parameters.Clear();
        cells = NewCells();
        x = y = saveX = saveY = 0;
        wrapping = false;
    }

    public void Resize(int cols, int rows)
    {
        var old = cells;
        Cols = Math.Clamp(cols, 24, 200);
        Rows = Math.Clamp(rows, 6, 80);
        cells = NewCells();
        for (int i = 0; i < Math.Min(old.Length, Rows); i++)
            Array.Copy(old[i], cells[i], Math.Min(old[i].Length, Cols));
        Move(x, y);
    }

    public void Append(ReadOnlySpan<char> text)
    {
        foreach (char c in text)
        {
            switch (state)
            {
                case Parse.String:
                    if (c is '\a' or '\u009c') state = Parse.Text;
                    else if (c == '\u001b') state = Parse.StringEscape;
                    continue;
                case Parse.StringEscape:
                    state = c is '\\' or '\a' ? Parse.Text : c == '\u001b' ? Parse.StringEscape : Parse.String;
                    continue;
                case Parse.Intermediate:
                    state = c == '\u001b' ? Parse.Escape : c is >= ' ' and <= '/' ? Parse.Intermediate : Parse.Text;
                    continue;
                case Parse.Escape:
                    state = Parse.Text;
                    switch (c)
                    {
                        case '[': parameters.Clear(); state = Parse.Csi; break;
                        case ']' or 'P' or '_' or '^' or 'X': state = Parse.String; break;
                        case '7': saveX = x; saveY = y; break;
                        case '8': Move(saveX, saveY); break;
                        case 'D': LineFeed(); break;
                        case 'E': x = 0; LineFeed(); break;
                        case 'c': Clear(); break;
                        case '\u001b': state = Parse.Escape; break;
                        case >= ' ' and <= '/': state = Parse.Intermediate; break;
                    }
                    continue;
                case Parse.Csi:
                    if (c is >= '@' and <= '~') { Apply(c); state = Parse.Text; }
                    else if (c == '\u001b') { parameters.Clear(); state = Parse.Escape; }
                    else if (parameters.Length < 65) parameters.Append(c);
                    continue;
            }
            switch (c)
            {
                case '\u001b': state = Parse.Escape; break;
                case '\u009b': parameters.Clear(); state = Parse.Csi; break;
                case '\u009d' or '\u0090' or '\u0098' or '\u009e' or '\u009f': state = Parse.String; break;
                case '\r': Move(0, y); break;
                case '\n': LineFeed(); break;
                case '\b': Move(x - 1, y); break;
                case '\t': Move((x / 8 + 1) * 8, y); break;
                default:
                    if (char.IsControl(c) || char.GetUnicodeCategory(c) is UnicodeCategory.Format or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator) break;
                    if (wrapping) { x = 0; LineFeed(); }
                    cells[y][x] = c;
                    if (x == Cols - 1) wrapping = true; else x++;
                    break;
            }
        }
    }

    void Move(int col, int row)
    {
        x = Math.Clamp(col, 0, Cols - 1);
        y = Math.Clamp(row, 0, Rows - 1);
        wrapping = false;
    }

    void LineFeed()
    {
        wrapping = false;
        if (++y < Rows) return;
        Array.Copy(cells, 1, cells, 0, Rows - 1);
        cells[--y] = new char[Cols];
    }

    void Apply(char op)
    {
        // Consume SGR color/attribute styling and private mode sequences silently without rendering commands.
        if (op == 'm' || parameters.Length > 64) return;
        string raw = parameters.ToString();
        for (int i = 0; i < raw.Length; i++)
        {
            char ch = raw[i];
            if (ch is not (>= '0' and <= '9' or ';')) return;
        }
        string[] fields = raw.Split(';');
        int Value(int index, int fallback) => index < fields.Length && int.TryParse(fields[index], NumberStyles.None,
            CultureInfo.InvariantCulture, out var n) ? Math.Clamp(n, 0, 10000) : fallback;
        int count = Math.Max(1, Value(0, 1));
        switch (op)
        {
            case 'A': Move(x, y - count); break;
            case 'B': Move(x, y + count); break;
            case 'C': Move(x + count, y); break;
            case 'D': Move(x - count, y); break;
            case 'E': Move(0, y + count); break;
            case 'F': Move(0, y - count); break;
            case 'G': Move(count - 1, y); break;
            case 'H' or 'f': Move(Math.Max(1, Value(1, 1)) - 1, count - 1); break;
            case 'd': Move(x, count - 1); break;
            case 'X': EraseChars(count); break;
            case 'K': EraseLine(Value(0, 0)); break;
            case 'J':
                switch (Value(0, 0))
                {
                    case 0: EraseLine(0); for (int i = y + 1; i < Rows; i++) Array.Clear(cells[i]); break;
                    case 1: EraseLine(1); for (int i = 0; i < y; i++) Array.Clear(cells[i]); break;
                    case 2: foreach (var line in cells) Array.Clear(line); break;
                }
                wrapping = false;
                break;
            case 's': saveX = x; saveY = y; break;
            case 'u': Move(saveX, saveY); break;
        }
    }

    void EraseChars(int count)
    {
        int len = Math.Min(count, Cols - x);
        if (len > 0) Array.Clear(cells[y], x, len);
        wrapping = false;
    }

    void EraseLine(int part)
    {
        if (part == 0) Array.Clear(cells[y], x, Cols - x);
        else if (part == 1) Array.Clear(cells[y], 0, x + 1);
        else if (part == 2) Array.Clear(cells[y]);
        wrapping = false;
    }

    public string Render()
    {
        var sb = new StringBuilder(Rows * (Cols + 1));
        int last = Math.Max(y, Array.FindLastIndex(cells, line => Array.Exists(line, c => c != '\0')));
        for (int row = 0; row <= last; row++)
        {
            if (row != 0) sb.Append('\n');
            int end = Array.FindLastIndex(cells[row], c => c != '\0');
            for (int col = 0; col <= end; col++) sb.Append(cells[row][col] == '\0' ? ' ' : cells[row][col]);
        }
        return sb.ToString();
    }
}
