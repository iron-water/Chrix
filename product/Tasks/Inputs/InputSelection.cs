// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text;
using System.Text.RegularExpressions;

namespace Chrix.Tasks.Inputs;

/// <summary>
/// The authorized view of an input tree. Entries outside the selection are never read
/// from the content source and never appear in a snapshot, so unselected files stay
/// invisible to the guest and to downstream artifacts. Excludes always win over includes.
/// <para>
/// Pattern semantics: '*' matches inside one path segment, '**' crosses segments ('**/'
/// also matches zero directories), '?' matches one non-separator character. A literal
/// pattern (no wildcard) selects the path and everything below it. A wildcard pattern
/// that matches an ancestor directory also selects everything below that directory.
/// </para>
/// </summary>
public sealed class InputSelection
{
    readonly bool all;
    readonly bool none;
    readonly string[] includes;
    readonly string[] excludes;
    readonly Regex?[] includeRegex;
    readonly Regex?[] excludeRegex;

    InputSelection(bool all, bool none, string[] includes, string[] excludes)
    {
        this.all = all;
        this.none = none;
        this.includes = includes;
        this.excludes = excludes;
        includeRegex = CompilePatterns(includes);
        excludeRegex = CompilePatterns(excludes);
    }

    public static InputSelection All { get; } = new(true, false, [], []);
    public static InputSelection None { get; } = new(false, true, [], []);

    /// <summary>Selects only matching paths (and their descendants); optional excludes override includes.</summary>
    public static InputSelection Only(IEnumerable<string> include, IEnumerable<string>? exclude = null)
    {
        ArgumentNullException.ThrowIfNull(include);
        return new InputSelection(false, false, NormalizePatterns(include), exclude is null ? [] : NormalizePatterns(exclude));
    }

    /// <summary>Builds the selection from the paths a host grant authorizes; nothing else is visible.</summary>
    public static InputSelection Authorized(IEnumerable<string> paths) => Only(paths);

    public bool IsAll => all;
    public bool IsNone => none;
    public IReadOnlyList<string> Includes => includes;
    public IReadOnlyList<string> Excludes => excludes;

    /// <summary>True when a file (or change) at this canonical path is inside the authorized view.</summary>
    public bool AllowsFile(string path)
    {
        string canonical = InputPath.Normalize(path);
        return AllowsCanonical(canonical);
    }

    /// <summary>True when an explicit directory entry is itself part of the authorized view.</summary>
    public bool AllowsDirectory(string path)
    {
        string canonical = InputPath.Normalize(path);
        if (none) return false;
        if (MatchAny(excludes, excludeRegex, canonical) || MatchAny(excludes, excludeRegex, canonical + "/")) return false;
        if (all) return true;
        return MatchAny(includes, includeRegex, canonical) || MatchAny(includes, includeRegex, canonical + "/");
    }

    /// <summary>True when an exclude pattern hides this path or one of its ancestors.</summary>
    public bool IsExcluded(string path)
    {
        string canonical = InputPath.Normalize(path);
        return MatchAny(excludes, excludeRegex, canonical);
    }

    bool AllowsCanonical(string canonical)
    {
        if (none) return false;
        if (MatchAny(excludes, excludeRegex, canonical)) return false;
        if (all) return true;
        return MatchAny(includes, includeRegex, canonical);
    }

    /// <summary>Deterministic audit label stored with patch artifacts.</summary>
    public string Describe()
    {
        if (all) return "all";
        if (none) return "none";
        var builder = new StringBuilder("include=[");
        builder.Append(string.Join(",", includes));
        builder.Append("];exclude=[");
        builder.Append(string.Join(",", excludes));
        builder.Append(']');
        return builder.ToString();
    }

    static bool MatchAny(string[] patterns, Regex?[] regexes, string path)
    {
        for (int i = 0; i < patterns.Length; i++)
        {
            if (regexes[i] is { } regex)
            {
                if (regex.IsMatch(path)) return true;
                int slash = path.IndexOf('/');
                while (slash >= 0)
                {
                    if (regex.IsMatch(path[..slash])) return true;
                    slash = path.IndexOf('/', slash + 1);
                }
            }
            else
            {
                string pattern = patterns[i];
                if (path.Equals(pattern, StringComparison.Ordinal) || InputPath.IsDescendant(path, pattern)) return true;
            }
        }
        return false;
    }

    static string[] NormalizePatterns(IEnumerable<string> patterns)
    {
        var list = new List<string>();
        foreach (string? raw in patterns)
        {
            if (string.IsNullOrWhiteSpace(raw))
                throw new InputPathException(InputErrorCodes.SelectionInvalidPattern, raw ?? "", "selection pattern is empty");
            foreach (char c in raw)
                if (c < 0x20 || c == 0x7F)
                    throw new InputPathException(InputErrorCodes.SelectionInvalidPattern, raw, "selection pattern contains a control character");
            string unified = raw.Replace('\\', '/');
            while (unified.EndsWith('/')) unified = unified[..^1] + "/**";
            if (unified.StartsWith('/')) throw new InputPathException(InputErrorCodes.SelectionInvalidPattern, raw, "selection pattern must be relative");
            if (unified.Length >= 2 && unified[1] == ':')
                throw new InputPathException(InputErrorCodes.SelectionInvalidPattern, raw, "selection pattern must not name a drive");
            if (unified.Length > InputPath.MaxLength)
                throw new InputPathException(InputErrorCodes.SelectionInvalidPattern, raw, "selection pattern is too long");
            var canonical = new StringBuilder(unified.Length);
            foreach (string segment in unified.Split('/'))
            {
                if (segment.Length == 0)
                    throw new InputPathException(InputErrorCodes.SelectionInvalidPattern, raw, "selection pattern contains an empty segment");
                if (segment is "." or "..")
                    throw new InputPathException(InputErrorCodes.SelectionInvalidPattern, raw, "selection pattern must not contain '.' or '..' segments");
                if (segment.IndexOfAny(['<', '>', ':', '"', '|']) >= 0)
                    throw new InputPathException(InputErrorCodes.SelectionInvalidPattern, raw, "selection pattern contains an invalid character");
                if (segment.EndsWith('.') || segment.EndsWith(' '))
                    throw new InputPathException(InputErrorCodes.SelectionInvalidPattern, raw, "selection pattern segment must not end with a dot or space");
                if (canonical.Length > 0) canonical.Append('/');
                canonical.Append(segment);
            }
            list.Add(canonical.ToString());
        }
        list.Sort(StringComparer.Ordinal);
        return [.. list];
    }

    static Regex?[] CompilePatterns(string[] patterns)
    {
        var result = new Regex?[patterns.Length];
        for (int i = 0; i < patterns.Length; i++)
        {
            string pattern = patterns[i];
            if (pattern.IndexOf('*') < 0 && pattern.IndexOf('?') < 0) continue;
            var expression = new StringBuilder("^");
            for (int p = 0; p < pattern.Length; p++)
            {
                char c = pattern[p];
                if (c == '*')
                {
                    if (p + 1 < pattern.Length && pattern[p + 1] == '*')
                    {
                        if (p + 2 < pattern.Length && pattern[p + 2] == '/')
                        {
                            expression.Append("(?:.*/)?");
                            p += 2;
                        }
                        else
                        {
                            expression.Append(".*");
                            p += 1;
                        }
                    }
                    else
                    {
                        expression.Append("[^/]*");
                    }
                }
                else if (c == '?')
                {
                    expression.Append("[^/]");
                }
                else
                {
                    expression.Append(Regex.Escape(c.ToString()));
                }
            }
            expression.Append('$');
            result[i] = new Regex(expression.ToString(), RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
        }
        return result;
    }
}
