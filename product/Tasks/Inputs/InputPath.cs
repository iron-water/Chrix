// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text;

namespace Chrix.Tasks.Inputs;

/// <summary>
/// Canonical relative path rules shared by manifests, selections, patches and recipes.
/// Input paths are always host-portable relative paths with '/' separators; anything a
/// Windows host cannot address unambiguously (drive letters, reserved device names,
/// trailing dots or spaces, case collisions) is rejected before content is read.
/// </summary>
public static class InputPath
{
    public const int MaxLength = 1024;
    public const int MaxSegmentLength = 255;

    static readonly char[] InvalidCharacters = ['<', '>', ':', '"', '|', '?', '*'];
    static readonly HashSet<string> ReservedNames = BuildReserved();

    static HashSet<string> BuildReserved()
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "CON", "PRN", "AUX", "NUL" };
        for (int i = 1; i <= 9; i++)
        {
            names.Add("COM" + i);
            names.Add("LPT" + i);
        }
        return names;
    }

    /// <summary>Normalizes a relative input path to its canonical 'a/b/c' form or throws <see cref="InputPathException"/>.</summary>
    public static string Normalize(string? path)
    {
        if (string.IsNullOrEmpty(path)) throw new InputPathException(InputErrorCodes.PathEmpty, path ?? "", "input path is empty");
        if (path.Length > MaxLength) throw new InputPathException(InputErrorCodes.PathTooLong, path, $"input path exceeds {MaxLength} characters");
        foreach (char c in path)
            if (c < 0x20 || c == 0x7F)
                throw new InputPathException(InputErrorCodes.PathInvalidCharacter, path, "input path contains a control character");

        string unified = path.Replace('\\', '/');
        if (unified.StartsWith('/')) throw new InputPathException(InputErrorCodes.PathAbsolute, path, "input path must be relative");
        if (unified.Length >= 2 && unified[1] == ':')
            throw new InputPathException(InputErrorCodes.PathAbsolute, path, "input path must not name a drive");

        string[] segments = unified.Split('/');
        var canonical = new StringBuilder(unified.Length);
        foreach (string segment in segments)
        {
            if (segment.Length == 0)
                throw new InputPathException(InputErrorCodes.PathEmptySegment, path, "input path contains an empty segment");
            if (segment is "." or "..")
                throw new InputPathException(InputErrorCodes.PathTraversal, path, "input path must not contain '.' or '..' segments");
            if (segment.Length > MaxSegmentLength)
                throw new InputPathException(InputErrorCodes.PathTooLong, path, $"path segment exceeds {MaxSegmentLength} characters");
            if (segment.IndexOfAny(InvalidCharacters) >= 0)
                throw new InputPathException(InputErrorCodes.PathInvalidCharacter, path, "input path contains a character invalid on Windows hosts");
            if (segment.EndsWith('.') || segment.EndsWith(' '))
                throw new InputPathException(InputErrorCodes.PathTrailingDotSpace, path, "path segment must not end with a dot or space");
            int dot = segment.IndexOf('.');
            string stem = dot >= 0 ? segment[..dot] : segment;
            if (ReservedNames.Contains(stem.TrimEnd(' ')))
                throw new InputPathException(InputErrorCodes.PathReservedName, path, $"path segment '{segment}' is a reserved Windows device name");
            if (canonical.Length > 0) canonical.Append('/');
            canonical.Append(segment);
        }
        string result = canonical.ToString();
        if (result.Length > MaxLength) throw new InputPathException(InputErrorCodes.PathTooLong, path, $"input path exceeds {MaxLength} characters");
        return result;
    }

    /// <summary>True when <paramref name="value"/> is a lowercase 64-character SHA-256 hex digest.</summary>
    public static bool IsDigest(string? value)
    {
        if (value is null || value.Length != 64) return false;
        foreach (char c in value)
            if (c is not (>= '0' and <= '9') and not (>= 'a' and <= 'f')) return false;
        return true;
    }

    /// <summary>True when <paramref name="path"/> is strictly below <paramref name="directory"/>.</summary>
    public static bool IsDescendant(string path, string directory) =>
        path.Length > directory.Length && path.StartsWith(directory, StringComparison.Ordinal) && path[directory.Length] == '/';

    /// <summary>True when <paramref name="path"/> equals <paramref name="directory"/> or lies below it.</summary>
    public static bool IsSameOrDescendant(string path, string directory) =>
        path.Equals(directory, StringComparison.Ordinal) || IsDescendant(path, directory);

    /// <summary>Proper ancestors of a canonical path, root first: "a/b/c" yields "a", "a/b".</summary>
    public static IEnumerable<string> Ancestors(string path)
    {
        int slash = path.IndexOf('/');
        while (slash >= 0)
        {
            yield return path[..slash];
            slash = path.IndexOf('/', slash + 1);
        }
    }

    /// <summary>Parent of a canonical path or null for a top-level entry.</summary>
    public static string? Parent(string path)
    {
        int slash = path.LastIndexOf('/');
        return slash < 0 ? null : path[..slash];
    }
}

/// <summary>
/// Guest path rules for environment recipes. Configurations inside a Linux machine may be
/// absolute ("/etc/orders/app.conf"), home-relative ("~/.config/app.conf") or relative.
/// Structural problems (control characters, empty segments, '.' or '..') are still rejected.
/// </summary>
public static class EnvironmentPath
{
    public static string Normalize(string? path)
    {
        if (string.IsNullOrEmpty(path)) throw new InputPathException(InputErrorCodes.PathEmpty, path ?? "", "environment path is empty");
        if (path.Length > InputPath.MaxLength) throw new InputPathException(InputErrorCodes.PathTooLong, path, $"environment path exceeds {InputPath.MaxLength} characters");
        foreach (char c in path)
            if (c < 0x20 || c == 0x7F)
                throw new InputPathException(InputErrorCodes.PathInvalidCharacter, path, "environment path contains a control character");

        string unified = path.Replace('\\', '/');
        bool absolute = unified.StartsWith('/');
        bool home = unified.StartsWith("~/", StringComparison.Ordinal);
        string body = absolute ? unified[1..] : unified;
        if (body.Length == 0) throw new InputPathException(InputErrorCodes.PathEmpty, path, "environment path has no segments");
        if (body.EndsWith('/')) throw new InputPathException(InputErrorCodes.PathEmptySegment, path, "environment path must not end with a slash");

        var canonical = new StringBuilder(unified.Length);
        if (absolute) canonical.Append('/');
        else if (home) canonical.Append("~/");
        string[] segments = body.Split('/');
        for (int i = 0; i < segments.Length; i++)
        {
            string segment = segments[i];
            if (segment.Length == 0)
                throw new InputPathException(InputErrorCodes.PathEmptySegment, path, "environment path contains an empty segment");
            if (segment is "." or "..")
                throw new InputPathException(InputErrorCodes.PathTraversal, path, "environment path must not contain '.' or '..' segments");
            if (i > 0) canonical.Append('/');
            canonical.Append(segment);
        }
        string result = canonical.ToString();
        if (result.Length > InputPath.MaxLength) throw new InputPathException(InputErrorCodes.PathTooLong, path, $"environment path exceeds {InputPath.MaxLength} characters");
        return result;
    }

    /// <summary>True when <paramref name="path"/> equals <paramref name="prefix"/> or lies below it.</summary>
    public static bool IsUnder(string path, string prefix) =>
        path.Equals(prefix, StringComparison.Ordinal) || path.StartsWith(prefix.EndsWith('/') ? prefix : prefix + "/", StringComparison.Ordinal);

    /// <summary>Strips the root marker so classification rules can inspect relative segments.</summary>
    public static string StripRoot(string path)
    {
        if (path.StartsWith("~/", StringComparison.Ordinal)) return path[2..];
        if (path.StartsWith('/')) return path[1..];
        return path;
    }
}
