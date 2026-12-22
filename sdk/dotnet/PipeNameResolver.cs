// SPDX-License-Identifier: GPL-2.0-or-later
using System.Security.Cryptography;
using System.Text;

namespace Chrix.Sdk;

/// <summary>
/// Resolves the control pipe name. The CLI and the SDK must compute the same name
/// (.work/product-v1/board.md, product/Daemon/Client.cs DefaultPipeName):
///   * an explicit pipe name (SDK <c>pipeName</c> / daemon <c>--pipe</c>) is used verbatim;
///   * otherwise a non-blank <c>CHRIX_PIPE</c> is used verbatim (explicit isolation, no suffix);
///   * otherwise <c>chrix-&lt;current user SID&gt;</c>, plus <c>-</c> and the first 16 lowercase hex
///     characters of SHA-256 over the UTF-8 bytes of the absolute canonical CHRIX_HOME with
///     trailing slashes removed and the path uppercased when <c>CHRIX_HOME</c> is non-blank.
/// </summary>
internal static class PipeNameResolver
{
    public const int MaxPipeNameLength = 256;

    public static string Resolve(string? pipeName)
    {
        if (!string.IsNullOrEmpty(pipeName))
        {
            return ValidateBare(pipeName, nameof(pipeName));
        }

        var configured = Environment.GetEnvironmentVariable("CHRIX_PIPE");
        if (!string.IsNullOrWhiteSpace(configured))
        {
            return ValidateBare(configured, "CHRIX_PIPE");
        }

        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException(
                "The default Chrix control pipe name is chrix-<Windows user SID>; pass pipeName or set CHRIX_PIPE on this platform.");
        }

        var name = "chrix-" + CurrentUserSid();
        var home = Environment.GetEnvironmentVariable("CHRIX_HOME");
        if (!string.IsNullOrWhiteSpace(home))
        {
            name = name + "-" + HomeSuffix(home);
        }

        return ValidateBare(name, "pipe");
    }

    /// <summary>
    /// First 16 lowercase hex characters of SHA-256 over UTF-8 bytes of the absolute canonical
    /// root with trailing slashes trimmed and the path uppercased (Windows paths are
    /// case-insensitive).
    /// </summary>
    public static string HomeSuffix(string home)
    {
        var canonical = Path.GetFullPath(home).TrimEnd('\\', '/').ToUpperInvariant();
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(canonical));
        return Convert.ToHexStringLower(hash)[..16];
    }

    public static string CurrentUserSid()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("Windows user SIDs are only available on Windows.");
        }

        using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
        var sid = identity.User?.Value;
        if (string.IsNullOrEmpty(sid))
        {
            throw new InvalidOperationException("cannot resolve the current Windows user SID");
        }

        return sid;
    }

    public static bool IsBarePipeName(string name)
    {
        if (name.Length is < 1 or > MaxPipeNameLength)
        {
            return false;
        }

        foreach (var ch in name)
        {
            if (ch is '/' or '\\' || ch < '\u0020' || ch == '\u007f')
            {
                return false;
            }
        }

        return true;
    }

    public static string ValidateBare(string name, string paramName)
    {
        if (!IsBarePipeName(name))
        {
            throw new ArgumentException(
                $"'{name}' is not a bare local pipe name (1..{MaxPipeNameLength} characters, no '/', '\\' or control characters)",
                paramName);
        }

        return name;
    }
}
