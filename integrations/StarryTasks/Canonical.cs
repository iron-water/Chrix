// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace StarryTasks;

/// <summary>Deterministic, length-prefixed hashing used by every binding, fingerprint and receipt digest.</summary>
internal static class Canonical
{
    public static string Hash(params string?[] parts) => HashDomain("starry-tasks", parts);

    public static string HashDomain(string domain, params string?[] parts)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        Append(hash, domain);
        Append(hash, parts.Length.ToString(CultureInfo.InvariantCulture));
        foreach (string? part in parts) Append(hash, part ?? "<null>");
        return Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant();
    }

    public static void Append(IncrementalHash hash, string value)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(value);
        Span<byte> length = stackalloc byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(length, bytes.Length);
        hash.AppendData(length);
        hash.AppendData(bytes);
    }

    public static string Sha256Hex(ReadOnlySpan<byte> data) =>
        Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();

    public static string Sha256Hex(Stream stream)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buffer = new byte[64 * 1024];
        int read;
        while ((read = stream.Read(buffer, 0, buffer.Length)) > 0) hash.AppendData(buffer, 0, read);
        return Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant();
    }

    public static bool IsHex64(string? value) =>
        value is { Length: 64 } && value.All(static c => c is >= '0' and <= '9' or >= 'a' and <= 'f');

    public static bool IsSafeToken(string? value, int max = 128) =>
        !string.IsNullOrWhiteSpace(value) && value.Length <= max &&
        value.All(static c => !char.IsControl(c) && !char.IsWhiteSpace(c));

    public static bool IsSafeText(string? value, int max = 4096) =>
        !string.IsNullOrWhiteSpace(value) && value.Length <= max && !value.Any(char.IsControl);

    /// <summary>Normalizes a store-relative path to forward slashes and rejects traversal, roots and empty segments.</summary>
    public static string NormalizeRelativePath(string path)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        if (path.Any(char.IsControl)) throw new ArgumentException("Control character in path.", nameof(path));
        string normalized = path.Replace('\\', '/');
        if (normalized.StartsWith('/') || normalized.Contains(':'))
            throw new ArgumentException("Absolute or drive-qualified path is not allowed: " + path, nameof(path));
        while (normalized.StartsWith("./", StringComparison.Ordinal)) normalized = normalized[2..];
        if (normalized.Length == 0 || normalized is "." or "..")
            throw new ArgumentException("Empty relative path.", nameof(path));
        string[] segments = normalized.Split('/');
        foreach (string segment in segments)
        {
            if (segment is "" or "." or "..")
                throw new ArgumentException("Non-canonical relative path: " + path, nameof(path));
        }
        return normalized;
    }

    /// <summary>Full path under <paramref name="root"/>; fails when the result escapes the root.</summary>
    public static string UnderRoot(string root, string relativePath)
    {
        string normalized = NormalizeRelativePath(relativePath);
        string fullRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root));
        string combined = Path.GetFullPath(Path.Combine(fullRoot, normalized.Replace('/', Path.DirectorySeparatorChar)));
        string prefix = fullRoot + Path.DirectorySeparatorChar;
        StringComparison comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (!combined.StartsWith(prefix, comparison))
            throw new IOException("Path escapes its root: " + relativePath);
        return combined;
    }
}
