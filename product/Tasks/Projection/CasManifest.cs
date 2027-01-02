// SPDX-License-Identifier: GPL-2.0-or-later
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Chrix.Tasks.Projection;

public enum CasEntryKind
{
    File,
    Directory,
    Symlink,
}

public enum CasManifestError
{
    InvalidJson,
    UnsupportedVersion,
    MissingField,
    UnknownField,
    InvalidPath,
    DuplicatePath,
    ParentNotDirectory,
    InvalidKind,
    InvalidDigest,
    InvalidSize,
    InvalidMode,
    InvalidMtime,
    InvalidLinkTarget,
    InvalidEntry,
}

public sealed class CasManifestException : Exception
{
    public CasManifestError Code { get; }
    public string? Path { get; }

    public CasManifestException(CasManifestError code, string? path, string message, Exception? inner = null)
        : base(message, inner)
    {
        Code = code;
        Path = path;
    }
}

public static class CasDigest
{
    public const int HexLength = 64;
    public const string Prefix = "sha256:";

    public static readonly string Empty = ComputeHex(ReadOnlySpan<byte>.Empty);

    public static string ComputeHex(ReadOnlySpan<byte> data) => Convert.ToHexStringLower(SHA256.HashData(data));

    public static byte[] Compute(ReadOnlySpan<byte> data) => SHA256.HashData(data);

    // Accepts bare 64-char hex or "sha256:<64 hex>"; canonical form is lowercase bare hex.
    public static bool TryNormalize(string? value, out string normalized)
    {
        normalized = "";
        if (string.IsNullOrEmpty(value)) return false;
        string candidate = value.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase) ? value[Prefix.Length..] : value;
        if (candidate.Length != HexLength) return false;
        Span<byte> scratch = stackalloc byte[HexLength];
        for (int i = 0; i < HexLength; i++)
        {
            char c = candidate[i];
            int v = c switch
            {
                >= '0' and <= '9' => c - '0',
                >= 'a' and <= 'f' => c - 'a' + 10,
                >= 'A' and <= 'F' => c - 'A' + 10,
                _ => -1,
            };
            if (v < 0) return false;
            scratch[i] = (byte)v;
        }
        normalized = candidate.ToLowerInvariant();
        return true;
    }
}

// Manifest paths use Linux separators, are relative to the projection root, and are
// already normalized. Anything ambiguous is rejected instead of being repaired.
public static class ProjectionPath
{
    public static bool IsValidEntryPath(string? path)
    {
        if (string.IsNullOrEmpty(path)) return false;
        if (path[0] == '/' || path[^1] == '/') return false;
        if (!IsStrictUtf8(path)) return false;
        if (Encoding.UTF8.GetByteCount(path) > FuseWire.MaxPathLength) return false;

        int start = 0;
        for (int i = 0; i <= path.Length; i++)
        {
            if (i != path.Length && path[i] != '/') continue;
            if (!IsValidNameSpan(path.AsSpan(start, i - start))) return false;
            start = i + 1;
        }
        return true;
    }

    public static bool IsValidName(string? name) => !string.IsNullOrEmpty(name) && IsValidNameSpan(name.AsSpan());

    static bool IsValidNameSpan(ReadOnlySpan<char> segment)
    {
        if (segment.Length is 0 or > FuseWire.MaxNameLength) return false;
        if (segment.Length == 1 && segment[0] == '.') return false;
        if (segment.Length == 2 && segment[0] == '.' && segment[1] == '.') return false;
        foreach (char c in segment)
        {
            if (c < 0x20 || c == 0x7F || c == '/' || c == '\\') return false;
        }
        if (!IsStrictUtf8(segment.ToString())) return false;
        return Encoding.UTF8.GetByteCount(segment) <= FuseWire.MaxNameLength;
    }

    static bool IsStrictUtf8(string value)
    {
        try
        {
            _ = new UTF8Encoding(false, true).GetByteCount(value);
            return true;
        }
        catch (EncoderFallbackException)
        {
            return false;
        }
    }

    public static string ParentOf(string path)
    {
        int slash = path.LastIndexOf('/');
        return slash < 0 ? "" : path[..slash];
    }

    public static string NameOf(string path)
    {
        int slash = path.LastIndexOf('/');
        return slash < 0 ? path : path[(slash + 1)..];
    }

    public static string Combine(string parent, string name) => parent.Length == 0 ? name : parent + "/" + name;

    public static int Depth(string path)
    {
        if (path.Length == 0) return 0;
        int depth = 1;
        foreach (char c in path)
        {
            if (c == '/') depth++;
        }
        return depth;
    }
}

public sealed record CasManifestEntry
{
    public required string Path { get; init; }
    public required CasEntryKind Kind { get; init; }
    // Canonical lowercase SHA-256 hex for files; null for directories and symlinks.
    public string? Digest { get; init; }
    public long Size { get; init; }
    // Permission bits. -1 means the per-kind default (file 0444, dir 0555, symlink 0777).
    public int Mode { get; init; } = -1;
    public long MtimeNs { get; init; }
    public uint Uid { get; init; }
    public uint Gid { get; init; }
    public string? LinkTarget { get; init; }
}

// Immutable, validated view of a CAS tree. Construction is all-or-nothing:
// any malformed path, duplicate, or type conflict rejects the whole manifest.
public sealed class CasManifest
{
    public const int CurrentVersion = 1;

    readonly Dictionary<string, CasManifestEntry> _all;
    readonly Dictionary<string, SortedDictionary<string, CasEntryKind>> _children;
    readonly CasManifestEntry[] _entries;
    string? _digest;

    CasManifest(CasManifestEntry[] entries, Dictionary<string, CasManifestEntry> all,
        Dictionary<string, SortedDictionary<string, CasEntryKind>> children)
    {
        _entries = entries;
        _all = all;
        _children = children;
        Entries = Array.AsReadOnly(entries);
    }

    // Explicit entries, sorted by path ordinal. Implicit parent directories are
    // present in the built tree but are not listed here.
    public IReadOnlyList<CasManifestEntry> Entries { get; }

    // Canonical lowercase SHA-256 hex of the canonical (unindented) JSON form.
    public string Digest => _digest ??= CasDigest.ComputeHex(Encoding.UTF8.GetBytes(ToJson(false)));

    internal IReadOnlyDictionary<string, CasManifestEntry> AllEntries => _all;

    internal IReadOnlyDictionary<string, SortedDictionary<string, CasEntryKind>> Children => _children;

    internal bool TryGetEntry(string path, out CasManifestEntry entry) => _all.TryGetValue(path, out entry!);

    public static CasManifest Create(IEnumerable<CasManifestEntry> entries)
    {
        ArgumentNullException.ThrowIfNull(entries);
        var map = new Dictionary<string, CasManifestEntry>(StringComparer.Ordinal);
        foreach (var raw in entries)
        {
            if (raw is null) throw new CasManifestException(CasManifestError.InvalidEntry, null, "manifest entry is null");
            var entry = Canonicalize(raw);
            if (!map.TryAdd(entry.Path, entry))
                throw new CasManifestException(CasManifestError.DuplicatePath, entry.Path, $"duplicate manifest path '{entry.Path}'");
        }

        var all = new Dictionary<string, CasManifestEntry>(map, StringComparer.Ordinal);
        foreach (string path in map.Keys.ToArray())
        {
            for (int slash = path.IndexOf('/'); slash >= 0; slash = path.IndexOf('/', slash + 1))
            {
                string ancestor = path[..slash];
                if (all.TryGetValue(ancestor, out var existing))
                {
                    if (existing.Kind != CasEntryKind.Directory)
                        throw new CasManifestException(CasManifestError.ParentNotDirectory, path,
                            $"'{ancestor}' is not a directory but is an ancestor of '{path}'");
                }
                else
                {
                    all[ancestor] = new CasManifestEntry
                    {
                        Path = ancestor,
                        Kind = CasEntryKind.Directory,
                        Mode = -1,
                        MtimeNs = 0,
                    };
                }
            }
        }

        var children = new Dictionary<string, SortedDictionary<string, CasEntryKind>>(StringComparer.Ordinal)
        {
            [""] = new(StringComparer.Ordinal),
        };
        foreach (var entry in all.Values)
        {
            if (entry.Kind == CasEntryKind.Directory)
                children.TryAdd(entry.Path, new(StringComparer.Ordinal));
        }
        foreach (var entry in all.Values)
        {
            if (entry.Path.Length == 0) continue;
            string parent = ProjectionPath.ParentOf(entry.Path);
            string name = ProjectionPath.NameOf(entry.Path);
            children[parent][name] = entry.Kind;
        }

        var sorted = map.Values.OrderBy(e => e.Path, StringComparer.Ordinal).ToArray();
        return new CasManifest(sorted, all, children);
    }

    static CasManifestEntry Canonicalize(CasManifestEntry raw)
    {
        if (!ProjectionPath.IsValidEntryPath(raw.Path))
            throw new CasManifestException(CasManifestError.InvalidPath, raw.Path,
                $"invalid manifest path '{raw.Path ?? "<null>"}'");
        if (!Enum.IsDefined(raw.Kind))
            throw new CasManifestException(CasManifestError.InvalidKind, raw.Path, $"invalid entry kind {raw.Kind}");
        if (raw.Mode != -1 && (raw.Mode < 0 || raw.Mode > 0x0FFF))
            throw new CasManifestException(CasManifestError.InvalidMode, raw.Path, $"invalid mode {raw.Mode}");
        if (raw.MtimeNs < 0)
            throw new CasManifestException(CasManifestError.InvalidMtime, raw.Path, "mtimeNs must be non-negative");
        if (raw.Size < 0)
            throw new CasManifestException(CasManifestError.InvalidSize, raw.Path, "size must be non-negative");

        switch (raw.Kind)
        {
            case CasEntryKind.File:
                if (!CasDigest.TryNormalize(raw.Digest, out string digest))
                    throw new CasManifestException(CasManifestError.InvalidDigest, raw.Path,
                        $"file '{raw.Path}' requires a SHA-256 digest");
                if (raw.LinkTarget != null)
                    throw new CasManifestException(CasManifestError.InvalidLinkTarget, raw.Path,
                        $"file '{raw.Path}' must not have a link target");
                return raw with { Digest = digest };
            case CasEntryKind.Directory:
                if (raw.Digest != null)
                    throw new CasManifestException(CasManifestError.InvalidDigest, raw.Path,
                        $"directory '{raw.Path}' must not have a digest");
                if (raw.Size != 0)
                    throw new CasManifestException(CasManifestError.InvalidSize, raw.Path,
                        $"directory '{raw.Path}' must not declare a size");
                if (raw.LinkTarget != null)
                    throw new CasManifestException(CasManifestError.InvalidLinkTarget, raw.Path,
                        $"directory '{raw.Path}' must not have a link target");
                return raw;
            case CasEntryKind.Symlink:
                if (raw.Digest != null)
                    throw new CasManifestException(CasManifestError.InvalidDigest, raw.Path,
                        $"symlink '{raw.Path}' must not have a digest");
                if (raw.Size != 0)
                    throw new CasManifestException(CasManifestError.InvalidSize, raw.Path,
                        $"symlink '{raw.Path}' must not declare a size");
                ValidateLinkTarget(raw.Path, raw.LinkTarget);
                return raw;
            default:
                throw new CasManifestException(CasManifestError.InvalidKind, raw.Path, $"invalid entry kind {raw.Kind}");
        }
    }

    static void ValidateLinkTarget(string path, string? target)
    {
        if (string.IsNullOrEmpty(target))
            throw new CasManifestException(CasManifestError.InvalidLinkTarget, path, $"symlink '{path}' requires a link target");
        if (target.IndexOf('\0') >= 0)
            throw new CasManifestException(CasManifestError.InvalidLinkTarget, path, "link target contains NUL");
        foreach (char c in target)
        {
            if (c < 0x20 || c == 0x7F)
                throw new CasManifestException(CasManifestError.InvalidLinkTarget, path, "link target contains control characters");
        }
        try
        {
            if (Encoding.UTF8.GetByteCount(target) > FuseWire.MaxPathLength)
                throw new CasManifestException(CasManifestError.InvalidLinkTarget, path, "link target is too long");
        }
        catch (EncoderFallbackException e)
        {
            throw new CasManifestException(CasManifestError.InvalidLinkTarget, path, "link target is not valid UTF-8", e);
        }
    }

    public string ToJson(bool indented = false)
    {
        using var buffer = new MemoryStream();
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = indented }))
        {
            writer.WriteStartObject();
            writer.WriteNumber("version", CurrentVersion);
            writer.WriteStartArray("entries");
            foreach (var entry in _entries)
            {
                writer.WriteStartObject();
                writer.WriteString("path", entry.Path);
                writer.WriteString("kind", KindName(entry.Kind));
                if (entry.Kind == CasEntryKind.File)
                {
                    writer.WriteString("digest", entry.Digest);
                    writer.WriteNumber("size", entry.Size);
                }
                if (entry.Kind == CasEntryKind.Symlink)
                    writer.WriteString("target", entry.LinkTarget);
                if (entry.Mode >= 0)
                    writer.WriteNumber("mode", entry.Mode);
                if (entry.MtimeNs != 0)
                    writer.WriteNumber("mtimeNs", entry.MtimeNs);
                if (entry.Uid != 0)
                    writer.WriteNumber("uid", entry.Uid);
                if (entry.Gid != 0)
                    writer.WriteNumber("gid", entry.Gid);
                writer.WriteEndObject();
            }
            writer.WriteEndArray();
            writer.WriteEndObject();
        }
        return Encoding.UTF8.GetString(buffer.ToArray());
    }

    public static string KindName(CasEntryKind kind) => kind switch
    {
        CasEntryKind.File => "file",
        CasEntryKind.Directory => "dir",
        CasEntryKind.Symlink => "symlink",
        _ => throw new CasManifestException(CasManifestError.InvalidKind, null, $"invalid entry kind {kind}"),
    };

    public static bool TryParseKind(string? value, out CasEntryKind kind)
    {
        switch (value)
        {
            case "file": kind = CasEntryKind.File; return true;
            case "dir": kind = CasEntryKind.Directory; return true;
            case "symlink": kind = CasEntryKind.Symlink; return true;
            default: kind = default; return false;
        }
    }

    public static CasManifest ParseJson(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        return ParseJson(Encoding.UTF8.GetBytes(json));
    }

    public static CasManifest ParseJson(ReadOnlySpan<byte> utf8)
    {
        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(utf8.ToArray(), new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 64,
            });
        }
        catch (JsonException e)
        {
            throw new CasManifestException(CasManifestError.InvalidJson, null, "manifest is not valid JSON: " + e.Message, e);
        }

        using (document)
        {
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
                throw new CasManifestException(CasManifestError.InvalidJson, null, "manifest root must be an object");

            int? version = null;
            JsonElement? entriesElement = null;
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in root.EnumerateObject())
            {
                if (!seen.Add(property.Name))
                    throw new CasManifestException(CasManifestError.InvalidJson, null, $"duplicate JSON property '{property.Name}'");
                switch (property.Name)
                {
                    case "version":
                        if (!property.Value.TryGetInt32(out int v))
                            throw new CasManifestException(CasManifestError.InvalidJson, null, "'version' must be an integer");
                        version = v;
                        break;
                    case "entries":
                        if (property.Value.ValueKind != JsonValueKind.Array)
                            throw new CasManifestException(CasManifestError.InvalidJson, null, "'entries' must be an array");
                        entriesElement = property.Value;
                        break;
                    default:
                        throw new CasManifestException(CasManifestError.UnknownField, null, $"unknown manifest property '{property.Name}'");
                }
            }

            if (version == null)
                throw new CasManifestException(CasManifestError.MissingField, null, "manifest is missing 'version'");
            if (version != CurrentVersion)
                throw new CasManifestException(CasManifestError.UnsupportedVersion, null, $"unsupported manifest version {version}");
            if (entriesElement == null)
                throw new CasManifestException(CasManifestError.MissingField, null, "manifest is missing 'entries'");

            var entries = new List<CasManifestEntry>();
            int index = -1;
            foreach (var item in entriesElement.Value.EnumerateArray())
            {
                index++;
                entries.Add(ParseEntry(item, index));
            }
            return Create(entries);
        }
    }

    static CasManifestEntry ParseEntry(JsonElement item, int index)
    {
        if (item.ValueKind != JsonValueKind.Object)
            throw new CasManifestException(CasManifestError.InvalidEntry, null, $"entries[{index}] must be an object");

        string? path = null, digest = null, target = null, kindName = null;
        long size = 0, mtimeNs = 0;
        uint uid = 0, gid = 0;
        int mode = -1;
        bool hasPath = false, hasKind = false, hasSize = false;
        var seen = new HashSet<string>(StringComparer.Ordinal);

        foreach (var property in item.EnumerateObject())
        {
            if (!seen.Add(property.Name))
                throw new CasManifestException(CasManifestError.InvalidJson, path, $"duplicate JSON property '{property.Name}'");
            var value = property.Value;
            switch (property.Name)
            {
                case "path":
                    path = RequireString(value, "path", path);
                    hasPath = true;
                    break;
                case "kind":
                    kindName = RequireString(value, "kind", path);
                    hasKind = true;
                    break;
                case "digest":
                    if (value.ValueKind != JsonValueKind.Null)
                        digest = RequireString(value, "digest", path);
                    break;
                case "target":
                    if (value.ValueKind != JsonValueKind.Null)
                        target = RequireString(value, "target", path);
                    break;
                case "size":
                    if (!value.TryGetInt64(out size))
                        throw new CasManifestException(CasManifestError.InvalidSize, path, "entries[].size must be an integer");
                    hasSize = true;
                    break;
                case "mode":
                    if (!value.TryGetInt32(out mode))
                        throw new CasManifestException(CasManifestError.InvalidMode, path, "entries[].mode must be an integer");
                    break;
                case "mtimeNs":
                    if (!value.TryGetInt64(out mtimeNs))
                        throw new CasManifestException(CasManifestError.InvalidMtime, path, "entries[].mtimeNs must be an integer");
                    break;
                case "uid":
                    if (!value.TryGetUInt32(out uid))
                        throw new CasManifestException(CasManifestError.InvalidEntry, path, "entries[].uid must be an unsigned 32-bit integer");
                    break;
                case "gid":
                    if (!value.TryGetUInt32(out gid))
                        throw new CasManifestException(CasManifestError.InvalidEntry, path, "entries[].gid must be an unsigned 32-bit integer");
                    break;
                default:
                    throw new CasManifestException(CasManifestError.UnknownField, path, $"unknown entry property '{property.Name}'");
            }
        }

        if (!hasPath) throw new CasManifestException(CasManifestError.MissingField, null, $"entries[{index}] is missing 'path'");
        if (!hasKind) throw new CasManifestException(CasManifestError.MissingField, path, $"entries[{index}] is missing 'kind'");
        if (!TryParseKind(kindName, out var kind))
            throw new CasManifestException(CasManifestError.InvalidKind, path, $"invalid kind '{kindName}'");
        if (kind == CasEntryKind.File && !hasSize)
            throw new CasManifestException(CasManifestError.MissingField, path, $"file '{path}' is missing 'size'");

        return new CasManifestEntry
        {
            Path = path!,
            Kind = kind,
            Digest = digest,
            Size = size,
            Mode = mode,
            MtimeNs = mtimeNs,
            Uid = uid,
            Gid = gid,
            LinkTarget = target,
        };
    }

    static string RequireString(JsonElement value, string name, string? path)
    {
        if (value.ValueKind != JsonValueKind.String)
            throw new CasManifestException(CasManifestError.InvalidEntry, path, $"'{name}' must be a string");
        return value.GetString()!;
    }
}
