// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text;

namespace Chrix.Tasks.Inputs;

/// <summary>
/// Deterministic unified diffs for text changes inside a patch artifact. Binary content
/// and oversized inputs are never diffed; callers record that fact on the change instead.
/// </summary>
internal static class UnifiedDiff
{
    internal const int ContextLines = 3;
    const long MaxLcsCells = 4_000_000;

    readonly record struct Edit(char Kind, int A, int B);

    internal static bool TryDecodeText(ReadOnlySpan<byte> bytes, int maxBytes, out string text)
    {
        text = "";
        if (bytes.Length > maxBytes) return false;
        if (bytes.IndexOf((byte)0) >= 0) return false;
        try
        {
            text = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true).GetString(bytes);
            return true;
        }
        catch (DecoderFallbackException)
        {
            return false;
        }
    }

    internal static string Create(string oldText, string newText, string oldLabel, string newLabel)
    {
        string[] a = SplitLines(Normalize(oldText));
        string[] b = SplitLines(Normalize(newText));
        List<Edit> edits = ComputeEdits(a, b);
        var changes = new List<int>();
        for (int i = 0; i < edits.Count; i++)
            if (edits[i].Kind != ' ') changes.Add(i);
        if (changes.Count == 0) return "";

        var text = new StringBuilder();
        text.Append("--- ").Append(oldLabel).Append('\n');
        text.Append("+++ ").Append(newLabel).Append('\n');

        int aBefore = 0, bBefore = 0, index = 0, nextChange = 0;
        while (nextChange < changes.Count)
        {
            int first = changes[nextChange];
            int start = Math.Max(0, first - ContextLines);
            while (index < start)
            {
                Consume(edits[index], ref aBefore, ref bBefore);
                index++;
            }
            int end = Math.Min(edits.Count, first + ContextLines + 1);
            nextChange++;
            while (nextChange < changes.Count && changes[nextChange] - ContextLines <= end)
            {
                end = Math.Min(edits.Count, changes[nextChange] + ContextLines + 1);
                nextChange++;
            }

            int aLength = 0, bLength = 0;
            for (int i = start; i < end; i++)
            {
                if (edits[i].Kind is ' ' or '-') aLength++;
                if (edits[i].Kind is ' ' or '+') bLength++;
            }
            int aStart = aLength == 0 ? aBefore : aBefore + 1;
            int bStart = bLength == 0 ? bBefore : bBefore + 1;
            text.Append("@@ -").Append(aStart).Append(',').Append(aLength)
                .Append(" +").Append(bStart).Append(',').Append(bLength).Append(" @@\n");

            for (int i = start; i < end; i++)
            {
                Edit edit = edits[i];
                string line = edit.Kind == '+' ? b[edit.B] : a[edit.A];
                text.Append(edit.Kind);
                bool hasNewline = line.EndsWith('\n');
                text.Append(hasNewline ? line.AsSpan(0, line.Length - 1) : line.AsSpan());
                text.Append('\n');
                if (!hasNewline) text.Append("\\ No newline at end of file\n");
                Consume(edit, ref aBefore, ref bBefore);
                index = i + 1;
            }
        }
        return text.ToString();
    }

    static void Consume(Edit edit, ref int a, ref int b)
    {
        if (edit.Kind is ' ' or '-') a++;
        if (edit.Kind is ' ' or '+') b++;
    }

    static string Normalize(string text) => text.Replace("\r\n", "\n").Replace('\r', '\n');

    static string[] SplitLines(string text)
    {
        if (text.Length == 0) return [];
        var lines = new List<string>();
        int start = 0;
        for (int i = 0; i < text.Length; i++)
        {
            if (text[i] != '\n') continue;
            lines.Add(text[start..(i + 1)]);
            start = i + 1;
        }
        if (start < text.Length) lines.Add(text[start..]);
        return [.. lines];
    }

    static List<Edit> ComputeEdits(string[] a, string[] b)
    {
        var edits = new List<Edit>(a.Length + b.Length);
        int n = a.Length, m = b.Length;
        if (n == 0)
        {
            for (int j = 0; j < m; j++) edits.Add(new Edit('+', -1, j));
            return edits;
        }
        if (m == 0)
        {
            for (int i = 0; i < n; i++) edits.Add(new Edit('-', i, -1));
            return edits;
        }
        if ((long)n * m > MaxLcsCells)
        {
            for (int i = 0; i < n; i++) edits.Add(new Edit('-', i, -1));
            for (int j = 0; j < m; j++) edits.Add(new Edit('+', -1, j));
            return edits;
        }

        int width = m + 1;
        var lcs = new int[(n + 1) * width];
        for (int i = n - 1; i >= 0; i--)
        {
            for (int j = m - 1; j >= 0; j--)
            {
                lcs[i * width + j] = a[i] == b[j]
                    ? lcs[(i + 1) * width + j + 1] + 1
                    : Math.Max(lcs[(i + 1) * width + j], lcs[i * width + j + 1]);
            }
        }
        int x = 0, y = 0;
        while (x < n && y < m)
        {
            if (a[x] == b[y])
            {
                edits.Add(new Edit(' ', x, y));
                x++;
                y++;
            }
            else if (lcs[(x + 1) * width + y] >= lcs[x * width + y + 1])
            {
                edits.Add(new Edit('-', x, -1));
                x++;
            }
            else
            {
                edits.Add(new Edit('+', -1, y));
                y++;
            }
        }
        while (x < n)
        {
            edits.Add(new Edit('-', x, -1));
            x++;
        }
        while (y < m)
        {
            edits.Add(new Edit('+', -1, y));
            y++;
        }
        return edits;
    }
}
