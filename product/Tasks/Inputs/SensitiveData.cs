// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text;
using System.Text.RegularExpressions;

namespace Chrix.Tasks.Inputs;

public enum SensitivityKind
{
    None = 0,
    Credential = 1,
    PrivateKey = 2,
    Token = 3,
    History = 4,
    BusinessData = 5,
    TemporaryData = 6,
}

/// <summary>A detected rule and category. The matched value is deliberately never retained.</summary>
public sealed record SensitiveFinding(string Rule, SensitivityKind Kind);

/// <summary>
/// Conservative classifiers for content that must never enter a template, patch or
/// recipe: credentials, keys, tokens, shell history, business data and temporary files.
/// Findings carry only a rule id and category, never the matched text.
/// </summary>
public static class SensitiveData
{
    public const int DefaultScanBytes = 1024 * 1024;

    static readonly RegexOptions Options =
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking;

    static readonly RegexOptions IgnoreCaseOptions = Options | RegexOptions.IgnoreCase;

    static readonly (string Rule, SensitivityKind Kind, Regex Pattern)[] ContentRules =
    [
        ("private-key", SensitivityKind.PrivateKey, new Regex(@"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", Options)),
        ("github-token", SensitivityKind.Token, new Regex(@"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b", Options)),
        ("api-key", SensitivityKind.Token, new Regex(@"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b", Options)),
        ("aws-access-key", SensitivityKind.Credential, new Regex(@"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", Options)),
        ("slack-token", SensitivityKind.Token, new Regex(@"\bxox[abprs]-[A-Za-z0-9-]{10,}\b", Options)),
        ("jwt", SensitivityKind.Token, new Regex(@"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b", Options)),
        ("authorization-header", SensitivityKind.Token, new Regex(@"\bAuthorization\s*:\s*(?:Basic|Bearer)\s+[A-Za-z0-9._~+/=-]{8,}", IgnoreCaseOptions)),
        ("credential-url", SensitivityKind.Credential, new Regex(@"://[^/\s:@]+:[^/\s@]+@", Options)),
        ("secret-assignment", SensitivityKind.Credential, new Regex(
            @"\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key)\b\s*[:=]\s*[""']?[^\s""'#,;]{6,}",
            IgnoreCaseOptions)),
    ];

    static readonly HashSet<string> CredentialDirectories = new(StringComparer.OrdinalIgnoreCase)
    {
        ".ssh", ".aws", ".gnupg", ".kube", ".docker", ".azure", ".password-store",
    };

    static readonly HashSet<string> CredentialNames = new(StringComparer.OrdinalIgnoreCase)
    {
        ".git-credentials", ".netrc", ".npmrc", ".pypirc", ".pgpass", ".boto",
        "credentials", "credentials.json", "auth.json", "kubeconfig",
        "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_ecdsa_sk", "id_ed25519_sk",
        "secrets.json", "secret.json", "token", "token.json", "access_token",
        "service-account.json",
    };

    static readonly HashSet<string> CredentialExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".ppk", ".kdbx",
    };

    static readonly HashSet<string> HistoryNames = new(StringComparer.OrdinalIgnoreCase)
    {
        ".bash_history", ".zsh_history", ".sh_history", ".python_history", ".node_repl_history",
        ".lesshst", ".viminfo", ".sqlite_history", ".mysql_history", ".psql_history", ".irb_history",
    };

    static readonly HashSet<string> BusinessDataExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".sqlite", ".sqlite3", ".sqlite-wal", ".sqlite-shm", ".db", ".db3", ".mdb", ".accdb",
        ".dump", ".rdb", ".aof", ".mdf", ".ldf",
    };

    static readonly HashSet<string> BusinessDataNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "dump.rdb", "appendonly.aof",
    };

    static readonly string[] BusinessDataPrefixes =
    [
        "var/lib/postgresql", "var/lib/mysql", "var/lib/mongodb", "var/lib/redis",
    ];

    static readonly HashSet<string> TemporaryExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".log", ".tmp", ".swp", ".swo",
    };

    static readonly HashSet<string> TemporarySegments = new(StringComparer.OrdinalIgnoreCase)
    {
        "tmp", "temp", "cache", ".cache", "__pycache__", ".pytest_cache", ".mypy_cache",
    };

    static readonly string[] TemporaryAbsolutePrefixes =
    [
        "tmp", "var/tmp", "var/cache", "var/log", "run", "proc", "sys", "dev",
    ];

    /// <summary>Classifies a path (input-relative or guest-absolute) by name and location only.</summary>
    public static SensitiveFinding? ClassifyPath(string path)
    {
        if (string.IsNullOrEmpty(path)) return null;
        string unified = path.Replace('\\', '/');
        bool absolute = unified.StartsWith('/');
        bool home = unified.StartsWith("~/", StringComparison.Ordinal);
        string body = absolute ? unified[1..] : home ? unified[2..] : unified;
        string[] segments = body.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length == 0) return null;

        string joined = string.Join('/', segments);
        string joinedLower = joined.ToLowerInvariant();
        string name = segments[^1];

        foreach (string segment in segments)
            if (CredentialDirectories.Contains(segment))
                return new SensitiveFinding("credential-directory", SensitivityKind.Credential);

        if (name.Equals(".env", StringComparison.OrdinalIgnoreCase) || name.StartsWith(".env.", StringComparison.OrdinalIgnoreCase))
            return new SensitiveFinding("env-file", SensitivityKind.Credential);
        if (CredentialNames.Contains(name))
            return new SensitiveFinding("credential-name", SensitivityKind.Credential);
        if (CredentialExtensions.Contains(Path.GetExtension(name)))
            return new SensitiveFinding("credential-extension", SensitivityKind.Credential);

        foreach (string segment in segments)
            if (segment.Equals(".git", StringComparison.OrdinalIgnoreCase))
                return new SensitiveFinding("vcs-history", SensitivityKind.History);
        if (HistoryNames.Contains(name))
            return new SensitiveFinding("shell-history", SensitivityKind.History);

        if (BusinessDataNames.Contains(name))
            return new SensitiveFinding("business-data", SensitivityKind.BusinessData);
        if (BusinessDataExtensions.Contains(Path.GetExtension(name)))
            return new SensitiveFinding("business-data-extension", SensitivityKind.BusinessData);
        foreach (string prefix in BusinessDataPrefixes)
            if (joinedLower.Equals(prefix, StringComparison.Ordinal) || joinedLower.StartsWith(prefix + "/", StringComparison.Ordinal))
                return new SensitiveFinding("business-data-directory", SensitivityKind.BusinessData);
        foreach (string segment in segments)
            if (segment.Equals("pgdata", StringComparison.OrdinalIgnoreCase) || segment.Equals("pg_wal", StringComparison.OrdinalIgnoreCase))
                return new SensitiveFinding("business-data-directory", SensitivityKind.BusinessData);

        if (TemporaryExtensions.Contains(Path.GetExtension(name)))
            return new SensitiveFinding("temporary-extension", SensitivityKind.TemporaryData);
        if (absolute)
        {
            foreach (string prefix in TemporaryAbsolutePrefixes)
                if (joinedLower.Equals(prefix, StringComparison.Ordinal) || joinedLower.StartsWith(prefix + "/", StringComparison.Ordinal))
                    return new SensitiveFinding("temporary-directory", SensitivityKind.TemporaryData);
        }
        else if (home)
        {
            if (joinedLower.Equals(".cache", StringComparison.Ordinal) || joinedLower.StartsWith(".cache/", StringComparison.Ordinal))
                return new SensitiveFinding("temporary-directory", SensitivityKind.TemporaryData);
        }
        else if (TemporarySegments.Contains(segments[0]))
        {
            return new SensitiveFinding("temporary-directory", SensitivityKind.TemporaryData);
        }

        return null;
    }

    /// <summary>Scans content bytes for credential-shaped material; returns only rule and category.</summary>
    public static SensitiveFinding? ScanContent(string path, ReadOnlySpan<byte> content)
    {
        if (content.Length == 0) return null;
        int length = Math.Min(content.Length, DefaultScanBytes);
        string text = Encoding.UTF8.GetString(content[..length]);
        return ScanText(path, text);
    }

    /// <summary>Scans text for credential-shaped material; returns only rule and category.</summary>
    public static SensitiveFinding? ScanText(string path, string? text)
    {
        _ = path;
        if (string.IsNullOrEmpty(text)) return null;
        ReadOnlySpan<char> slice = text.Length > DefaultScanBytes ? text.AsSpan(0, DefaultScanBytes) : text.AsSpan();
        foreach (var (rule, kind, pattern) in ContentRules)
            if (pattern.IsMatch(slice)) return new SensitiveFinding(rule, kind);
        return null;
    }

    /// <summary>True for environment variable names that conventionally carry secrets.</summary>
    public static bool IsSecretVariableName(string? name)
    {
        if (string.IsNullOrEmpty(name)) return false;
        string upper = name.ToUpperInvariant();
        if (upper.Contains("PUBLIC", StringComparison.Ordinal)) return false;
        return upper.Contains("SECRET", StringComparison.Ordinal)
            || upper.Contains("PASSWORD", StringComparison.Ordinal)
            || upper.Contains("PASSWD", StringComparison.Ordinal)
            || upper.Contains("TOKEN", StringComparison.Ordinal)
            || upper.Contains("CREDENTIAL", StringComparison.Ordinal)
            || upper.Contains("API_KEY", StringComparison.Ordinal)
            || upper.Contains("APIKEY", StringComparison.Ordinal)
            || upper.Contains("PRIVATE_KEY", StringComparison.Ordinal)
            || upper.Contains("ACCESS_KEY", StringComparison.Ordinal)
            || upper.Equals("AUTH", StringComparison.Ordinal)
            || upper.StartsWith("AUTH_", StringComparison.Ordinal)
            || upper.EndsWith("_KEY", StringComparison.Ordinal)
            || upper.Equals("KEY", StringComparison.Ordinal);
    }
}
