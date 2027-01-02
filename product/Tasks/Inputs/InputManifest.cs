// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Chrix.Tasks.Inputs;

public enum InputEntryKind
{
    File = 0,
    Directory = 1,
}

/// <summary>
/// One declared input entry. <see cref="Path"/> becomes canonical (relative, '/' separated)
/// when the entry is placed into an <see cref="InputManifest"/>.
/// </summary>
public sealed record InputEntry(string Path, InputEntryKind Kind, long Length = 0, string? Sha256 = null, bool Executable = false)
{
    public bool IsFile => Kind == InputEntryKind.File;
    public bool IsDirectory => Kind == InputEntryKind.Directory;
}

/// <summary>
/// An explicit, immutable tree manifest with a canonical JSON encoding and a content digest.
/// The digest covers every declared path, kind, length, SHA-256 and executable flag, so two
/// callers that describe the same tree produce the same identity regardless of entry order
/// or separator style.
/// </summary>
public sealed class InputManifest
{
    public const string Schema = "chrix.input-manifest/1";

    readonly InputEntry[] entries;
    readonly Dictionary<string, InputEntry> byPath;

    InputManifest(InputEntry[] entries, string digest)
    {
        this.entries = entries;
        byPath = new Dictionary<string, InputEntry>(entries.Length, StringComparer.Ordinal);
        long total = 0;
        long files = 0, directories = 0;
        foreach (var entry in entries)
        {
            byPath.Add(entry.Path, entry);
            if (entry.Kind == InputEntryKind.File)
            {
                files++;
                total += entry.Length;
            }
            else
            {
                directories++;
            }
        }
        Digest = digest;
        FileCount = files;
        DirectoryCount = directories;
        TotalBytes = total;
    }

    public static InputManifest Empty { get; } = Create([]);

    public IReadOnlyList<InputEntry> Entries => entries;
    public string Digest { get; }
    public long FileCount { get; }
    public long DirectoryCount { get; }
    public long TotalBytes { get; }
    public bool IsEmpty => entries.Length == 0;

    /// <summary>Validates, canonicalizes, sorts and hashes the supplied entries.</summary>
    public static InputManifest Create(IEnumerable<InputEntry> source)
    {
        ArgumentNullException.ThrowIfNull(source);
        var list = new List<InputEntry>();
        foreach (InputEntry? item in source)
        {
            if (item is null) throw new InputException(InputErrorCodes.ManifestInvalid, "manifest contains a null entry");
            string path = InputPath.Normalize(item.Path);
            switch (item.Kind)
            {
                case InputEntryKind.File:
                    if (item.Length < 0)
                        throw new InputException(InputErrorCodes.ManifestInvalid, $"file '{path}' has a negative length");
                    if (!InputPath.IsDigest(item.Sha256))
                        throw new InputException(InputErrorCodes.ManifestInvalidDigest, $"file '{path}' needs a lowercase 64-character SHA-256 digest");
                    list.Add(new InputEntry(path, InputEntryKind.File, item.Length, item.Sha256, item.Executable));
                    break;
                case InputEntryKind.Directory:
                    list.Add(new InputEntry(path, InputEntryKind.Directory));
                    break;
                default:
                    throw new InputException(InputErrorCodes.ManifestInvalid, $"entry '{path}' has an unknown kind");
            }
        }

        list.Sort(static (a, b) => string.CompareOrdinal(a.Path, b.Path));

        var exact = new Dictionary<string, InputEntry>(StringComparer.Ordinal);
        var folded = new Dictionary<string, InputEntry>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in list)
        {
            if (exact.TryGetValue(entry.Path, out var prior))
            {
                if (prior.Kind != entry.Kind)
                    throw new InputPathException(InputErrorCodes.PathKindConflict, entry.Path, $"'{entry.Path}' is declared as both file and directory");
                throw new InputPathException(InputErrorCodes.PathDuplicate, entry.Path, $"'{entry.Path}' is declared more than once");
            }
            if (folded.TryGetValue(entry.Path, out var other) && !string.Equals(other.Path, entry.Path, StringComparison.Ordinal))
                throw new InputPathException(InputErrorCodes.PathCaseCollision, entry.Path, $"'{entry.Path}' collides with '{other.Path}' on case-insensitive hosts");
            exact.Add(entry.Path, entry);
            folded.Add(entry.Path, entry);
        }

        foreach (var entry in list)
        {
            foreach (string ancestor in InputPath.Ancestors(entry.Path))
            {
                if (!folded.TryGetValue(ancestor, out var found)) continue;
                if (!string.Equals(found.Path, ancestor, StringComparison.Ordinal))
                    throw new InputPathException(InputErrorCodes.PathCaseCollision, entry.Path, $"'{entry.Path}' collides with '{found.Path}' on case-insensitive hosts");
                if (found.Kind == InputEntryKind.File)
                    throw new InputPathException(InputErrorCodes.PathKindConflict, entry.Path, $"'{entry.Path}' is placed below file '{ancestor}'");
            }
        }

        var array = list.ToArray();
        return new InputManifest(array, ComputeDigest(array));
    }

    /// <summary>Parses the explicit manifest JSON. A declared digest, when present, must match the entries.</summary>
    public static InputManifest Parse(string json)
    {
        if (string.IsNullOrWhiteSpace(json)) throw new InputException(InputErrorCodes.ManifestInvalid, "manifest JSON is empty");
        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(json, new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 16 });
        }
        catch (JsonException e)
        {
            throw new InputException(InputErrorCodes.ManifestInvalid, "manifest JSON is malformed", e);
        }
        using (document)
        {
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object) throw new InputException(InputErrorCodes.ManifestInvalid, "manifest root must be an object");
            if (!root.TryGetProperty("schema", out var schema) || schema.ValueKind != JsonValueKind.String || !schema.GetString()!.Equals(Schema, StringComparison.Ordinal))
                throw new InputException(InputErrorCodes.ManifestInvalid, $"manifest schema must be '{Schema}'");
            if (!root.TryGetProperty("entries", out var items) || items.ValueKind != JsonValueKind.Array)
                throw new InputException(InputErrorCodes.ManifestInvalid, "manifest entries must be an array");

            var entries = new List<InputEntry>();
            foreach (var item in items.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object) throw new InputException(InputErrorCodes.ManifestInvalid, "manifest entry must be an object");
                string path = RequireString(item, "path");
                string kind = RequireString(item, "kind");
                if (kind.Equals("file", StringComparison.Ordinal))
                {
                    long length = RequireLength(item, "length");
                    string sha = RequireString(item, "sha256");
                    bool executable = item.TryGetProperty("executable", out var flag) && flag.ValueKind switch
                    {
                        JsonValueKind.True => true,
                        JsonValueKind.False or JsonValueKind.Null or JsonValueKind.Undefined => false,
                        _ => throw new InputException(InputErrorCodes.ManifestInvalid, $"entry '{path}' has a non-boolean executable flag"),
                    };
                    entries.Add(new InputEntry(path, InputEntryKind.File, length, sha, executable));
                }
                else if (kind.Equals("directory", StringComparison.Ordinal))
                {
                    entries.Add(new InputEntry(path, InputEntryKind.Directory));
                }
                else
                {
                    throw new InputException(InputErrorCodes.ManifestInvalid, $"entry '{path}' has unknown kind '{kind}'");
                }
            }

            var manifest = Create(entries);
            if (root.TryGetProperty("digest", out var declaredElement))
            {
                string? declared = declaredElement.ValueKind == JsonValueKind.String ? declaredElement.GetString() : null;
                if (!string.Equals(declared, manifest.Digest, StringComparison.Ordinal))
                    throw new InputIntegrityException(InputErrorCodes.ManifestDigestMismatch, declared, "manifest digest does not match its entries");
            }
            return manifest;
        }
    }

    static string RequireString(JsonElement item, string name)
    {
        if (!item.TryGetProperty(name, out var value) || value.ValueKind != JsonValueKind.String)
            throw new InputException(InputErrorCodes.ManifestInvalid, $"manifest entry needs a string '{name}'");
        return value.GetString()!;
    }

    static long RequireLength(JsonElement item, string name)
    {
        if (!item.TryGetProperty(name, out var value) || value.ValueKind != JsonValueKind.Number || !value.TryGetInt64(out long length))
            throw new InputException(InputErrorCodes.ManifestInvalid, $"manifest entry needs an integer '{name}'");
        if (length < 0) throw new InputException(InputErrorCodes.ManifestInvalid, $"manifest entry has a negative '{name}'");
        return length;
    }

    /// <summary>Looks up a canonical or normalizable path; returns null when the entry is absent.</summary>
    public InputEntry? Find(string path)
    {
        string canonical = InputPath.Normalize(path);
        return byPath.GetValueOrDefault(canonical);
    }

    public bool Contains(string path) => Find(path) is not null;

    /// <summary>Canonical JSON used for the manifest digest: schema and sorted entries, no digest field.</summary>
    public string CanonicalJson()
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = false }))
            WriteEntries(writer, entries);
        return Encoding.UTF8.GetString(buffer.WrittenSpan);
    }

    /// <summary>Full manifest JSON, including the digest, suitable for explicit interchange with Starry.</summary>
    public string ToJson(bool indented = false)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = indented }))
        {
            writer.WriteStartObject();
            WriteEntriesBody(writer, entries);
            writer.WriteString("digest", Digest);
            writer.WriteEndObject();
        }
        return Encoding.UTF8.GetString(buffer.WrittenSpan);
    }

    internal static string ComputeDigest(InputEntry[] entries)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = false }))
            WriteEntries(writer, entries);
        byte[] hash = SHA256.HashData(buffer.WrittenSpan);
        return Convert.ToHexStringLower(hash);
    }

    static void WriteEntries(Utf8JsonWriter writer, InputEntry[] entries)
    {
        writer.WriteStartObject();
        WriteEntriesBody(writer, entries);
        writer.WriteEndObject();
    }

    static void WriteEntriesBody(Utf8JsonWriter writer, InputEntry[] entries)
    {
        writer.WriteString("schema", Schema);
        writer.WriteStartArray("entries");
        foreach (var entry in entries)
        {
            writer.WriteStartObject();
            writer.WriteString("path", entry.Path);
            writer.WriteString("kind", entry.Kind == InputEntryKind.File ? "file" : "directory");
            if (entry.Kind == InputEntryKind.File)
            {
                writer.WriteNumber("length", entry.Length);
                writer.WriteString("sha256", entry.Sha256);
                writer.WriteBoolean("executable", entry.Executable);
            }
            writer.WriteEndObject();
        }
        writer.WriteEndArray();
    }
}
