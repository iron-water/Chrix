// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Chrix.Tasks.Inputs;

public enum PatchChangeKind
{
    Added = 0,
    Modified = 1,
    Deleted = 2,
}

/// <summary>One change relative to the trusted baseline. Digests address content in the private store.</summary>
public sealed record PatchChange(
    string Path,
    PatchChangeKind Kind,
    string? OldSha256,
    long OldLength,
    bool OldExecutable,
    string? NewSha256,
    long NewLength,
    bool NewExecutable,
    bool Binary = false,
    bool DiffOmitted = false,
    string? UnifiedDiff = null);

/// <summary>
/// A content-addressed delta extracted from a candidate against a trusted baseline.
/// It records both identities, so applying it to any other baseline or after the baseline
/// changed is rejected instead of producing a silently different tree.
/// </summary>
public sealed class PatchArtifact
{
    public const string Schema = "chrix.patch/1";

    readonly PatchChange[] changes;

    PatchArtifact(string id, string baseDigest, string resultDigest, string selection, PatchChange[] changes)
    {
        Id = id;
        BaseDigest = baseDigest;
        ResultDigest = resultDigest;
        Selection = selection;
        this.changes = changes;
        foreach (var change in changes)
        {
            if (change.Kind == PatchChangeKind.Added) AddedCount++;
            else if (change.Kind == PatchChangeKind.Modified) ModifiedCount++;
            else DeletedCount++;
        }
    }

    public string Id { get; }
    public string BaseDigest { get; }
    public string ResultDigest { get; }
    public string Selection { get; }
    public IReadOnlyList<PatchChange> Changes => changes;
    public int AddedCount { get; }
    public int ModifiedCount { get; }
    public int DeletedCount { get; }
    public bool IsEmpty => changes.Length == 0;

    public static PatchArtifact Create(string baseDigest, string resultDigest, string selection, IEnumerable<PatchChange> changes)
    {
        if (!InputPath.IsDigest(baseDigest)) throw new InputException(InputErrorCodes.PatchInvalid, "patch base digest must be a lowercase SHA-256 hex digest");
        if (!InputPath.IsDigest(resultDigest)) throw new InputException(InputErrorCodes.PatchInvalid, "patch result digest must be a lowercase SHA-256 hex digest");
        if (string.IsNullOrEmpty(selection)) throw new InputException(InputErrorCodes.PatchInvalid, "patch selection label is required");

        var list = new List<PatchChange>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var folded = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (PatchChange? change in changes)
        {
            if (change is null) throw new InputException(InputErrorCodes.PatchInvalid, "patch contains a null change");
            string path = InputPath.Normalize(change.Path);
            if (!seen.Add(path) || !folded.Add(path))
                throw new InputPathException(InputErrorCodes.PathCaseCollision, path, $"patch declares '{path}' more than once or with a case collision");
            switch (change.Kind)
            {
                case PatchChangeKind.Added:
                    if (change.OldSha256 is not null || change.OldLength != 0 || change.OldExecutable)
                        throw new InputException(InputErrorCodes.PatchInvalid, $"added change '{path}' must not carry old content");
                    RequireNew(path, change.NewSha256, change.NewLength);
                    break;
                case PatchChangeKind.Modified:
                    RequireOld(path, change.OldSha256, change.OldLength);
                    RequireNew(path, change.NewSha256, change.NewLength);
                    break;
                case PatchChangeKind.Deleted:
                    RequireOld(path, change.OldSha256, change.OldLength);
                    if (change.NewSha256 is not null || change.NewLength != 0 || change.NewExecutable)
                        throw new InputException(InputErrorCodes.PatchInvalid, $"deleted change '{path}' must not carry new content");
                    break;
                default:
                    throw new InputException(InputErrorCodes.PatchInvalid, $"change '{path}' has an unknown kind");
            }
            list.Add(new PatchChange(path, change.Kind, change.OldSha256, change.OldLength, change.OldExecutable,
                change.NewSha256, change.NewLength, change.NewExecutable, change.Binary, change.DiffOmitted, change.UnifiedDiff));
        }
        list.Sort(static (a, b) => string.CompareOrdinal(a.Path, b.Path));
        var array = list.ToArray();
        string id = ComputeId(baseDigest, resultDigest, selection, array);
        return new PatchArtifact(id, baseDigest, resultDigest, selection, array);
    }

    static void RequireOld(string path, string? sha, long length)
    {
        if (!InputPath.IsDigest(sha) || length < 0)
            throw new InputException(InputErrorCodes.PatchInvalid, $"change '{path}' needs a valid old SHA-256 and length");
    }

    static void RequireNew(string path, string? sha, long length)
    {
        if (!InputPath.IsDigest(sha) || length < 0)
            throw new InputException(InputErrorCodes.PatchInvalid, $"change '{path}' needs a valid new SHA-256 and length");
    }

    public string ToJson(bool indented = false)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = indented }))
            Write(writer, includeId: true);
        return Encoding.UTF8.GetString(buffer.WrittenSpan);
    }

    public static PatchArtifact Parse(string json)
    {
        if (string.IsNullOrWhiteSpace(json)) throw new InputException(InputErrorCodes.PatchInvalid, "patch JSON is empty");
        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(json, new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 16 });
        }
        catch (JsonException e)
        {
            throw new InputException(InputErrorCodes.PatchInvalid, "patch JSON is malformed", e);
        }
        using (document)
        {
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object) throw new InputException(InputErrorCodes.PatchInvalid, "patch root must be an object");
            if (GetString(root, "schema") != Schema) throw new InputException(InputErrorCodes.PatchInvalid, $"patch schema must be '{Schema}'");
            string baseDigest = GetString(root, "baseDigest");
            string resultDigest = GetString(root, "resultDigest");
            string selection = GetString(root, "selection");
            if (!root.TryGetProperty("changes", out var items) || items.ValueKind != JsonValueKind.Array)
                throw new InputException(InputErrorCodes.PatchInvalid, "patch changes must be an array");

            var changes = new List<PatchChange>();
            foreach (var item in items.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object) throw new InputException(InputErrorCodes.PatchInvalid, "patch change must be an object");
                string path = GetString(item, "path");
                string kind = GetString(item, "kind");
                PatchChangeKind parsedKind = kind switch
                {
                    "added" => PatchChangeKind.Added,
                    "modified" => PatchChangeKind.Modified,
                    "deleted" => PatchChangeKind.Deleted,
                    _ => throw new InputException(InputErrorCodes.PatchInvalid, $"change '{path}' has unknown kind '{kind}'"),
                };
                string? oldSha = GetNullableString(item, "oldSha256");
                long oldLength = GetInt64(item, "oldLength");
                bool oldExecutable = GetBool(item, "oldExecutable");
                string? newSha = GetNullableString(item, "newSha256");
                long newLength = GetInt64(item, "newLength");
                bool newExecutable = GetBool(item, "newExecutable");
                bool binary = GetOptionalBool(item, "binary");
                bool diffOmitted = GetOptionalBool(item, "diffOmitted");
                string? unifiedDiff = GetNullableString(item, "unifiedDiff");
                changes.Add(new PatchChange(path, parsedKind, oldSha, oldLength, oldExecutable, newSha, newLength, newExecutable, binary, diffOmitted, unifiedDiff));
            }

            var artifact = Create(baseDigest, resultDigest, selection, changes);
            if (root.TryGetProperty("id", out var idElement))
            {
                string? declared = idElement.ValueKind == JsonValueKind.String ? idElement.GetString() : null;
                if (!string.Equals(declared, artifact.Id, StringComparison.Ordinal))
                    throw new InputException(InputErrorCodes.PatchInvalid, "patch id does not match its contents");
            }
            return artifact;
        }
    }

    void Write(Utf8JsonWriter writer, bool includeId)
    {
        writer.WriteStartObject();
        writer.WriteString("schema", Schema);
        writer.WriteString("baseDigest", BaseDigest);
        writer.WriteString("resultDigest", ResultDigest);
        writer.WriteString("selection", Selection);
        writer.WriteStartArray("changes");
        foreach (var change in changes)
        {
            writer.WriteStartObject();
            writer.WriteString("path", change.Path);
            writer.WriteString("kind", change.Kind switch
            {
                PatchChangeKind.Added => "added",
                PatchChangeKind.Modified => "modified",
                _ => "deleted",
            });
            WriteNullableString(writer, "oldSha256", change.OldSha256);
            writer.WriteNumber("oldLength", change.OldLength);
            writer.WriteBoolean("oldExecutable", change.OldExecutable);
            WriteNullableString(writer, "newSha256", change.NewSha256);
            writer.WriteNumber("newLength", change.NewLength);
            writer.WriteBoolean("newExecutable", change.NewExecutable);
            writer.WriteBoolean("binary", change.Binary);
            writer.WriteBoolean("diffOmitted", change.DiffOmitted);
            WriteNullableString(writer, "unifiedDiff", change.UnifiedDiff);
            writer.WriteEndObject();
        }
        writer.WriteEndArray();
        if (includeId) writer.WriteString("id", Id);
        writer.WriteEndObject();
    }

    static string ComputeId(string baseDigest, string resultDigest, string selection, PatchChange[] changes)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = false }))
        {
            writer.WriteStartObject();
            writer.WriteString("schema", Schema);
            writer.WriteString("baseDigest", baseDigest);
            writer.WriteString("resultDigest", resultDigest);
            writer.WriteString("selection", selection);
            writer.WriteStartArray("changes");
            foreach (var change in changes)
            {
                writer.WriteStartObject();
                writer.WriteString("path", change.Path);
                writer.WriteString("kind", change.Kind switch
                {
                    PatchChangeKind.Added => "added",
                    PatchChangeKind.Modified => "modified",
                    _ => "deleted",
                });
                WriteNullableString(writer, "oldSha256", change.OldSha256);
                writer.WriteNumber("oldLength", change.OldLength);
                writer.WriteBoolean("oldExecutable", change.OldExecutable);
                WriteNullableString(writer, "newSha256", change.NewSha256);
                writer.WriteNumber("newLength", change.NewLength);
                writer.WriteBoolean("newExecutable", change.NewExecutable);
                writer.WriteBoolean("binary", change.Binary);
                writer.WriteBoolean("diffOmitted", change.DiffOmitted);
                WriteNullableString(writer, "unifiedDiff", change.UnifiedDiff);
                writer.WriteEndObject();
            }
            writer.WriteEndArray();
            writer.WriteEndObject();
        }
        return Convert.ToHexStringLower(SHA256.HashData(buffer.WrittenSpan));
    }

    static void WriteNullableString(Utf8JsonWriter writer, string name, string? value)
    {
        if (value is null) writer.WriteNull(name);
        else writer.WriteString(name, value);
    }

    static string GetString(JsonElement item, string name)
    {
        if (!item.TryGetProperty(name, out var value) || value.ValueKind != JsonValueKind.String)
            throw new InputException(InputErrorCodes.PatchInvalid, $"patch needs a string '{name}'");
        return value.GetString()!;
    }

    static string? GetNullableString(JsonElement item, string name)
    {
        if (!item.TryGetProperty(name, out var value) || value.ValueKind == JsonValueKind.Null) return null;
        if (value.ValueKind != JsonValueKind.String)
            throw new InputException(InputErrorCodes.PatchInvalid, $"patch '{name}' must be a string or null");
        return value.GetString();
    }

    static long GetInt64(JsonElement item, string name)
    {
        if (!item.TryGetProperty(name, out var value) || value.ValueKind != JsonValueKind.Number || !value.TryGetInt64(out long result))
            throw new InputException(InputErrorCodes.PatchInvalid, $"patch needs an integer '{name}'");
        return result;
    }

    static bool GetBool(JsonElement item, string name)
    {
        if (!item.TryGetProperty(name, out var value) || value.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
            throw new InputException(InputErrorCodes.PatchInvalid, $"patch needs a boolean '{name}'");
        return value.GetBoolean();
    }

    static bool GetOptionalBool(JsonElement item, string name) =>
        item.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.True;
}
