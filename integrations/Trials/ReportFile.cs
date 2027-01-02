// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Chrix.Trials;

/// <summary>Reads/writes the persisted team report (JSON on disk) plus small node helpers.</summary>
public static class ReportFile
{
    static readonly JsonSerializerOptions Indented = new() { WriteIndented = true };

    public static void Save(string path, JsonObject report)
    {
        string temp = path + "." + Guid.NewGuid().ToString("N")[..8] + ".tmp";
        File.WriteAllText(temp, report.ToJsonString(Indented), new UTF8Encoding(false));
        File.Move(temp, path, overwrite: true);
    }

    public static JsonObject Load(string path)
    {
        if (!File.Exists(path)) throw new TeamCliException("report-missing", "team report not found: " + path);
        try
        {
            return JsonNode.Parse(File.ReadAllText(path)) as JsonObject
                ?? throw new TeamCliException("report-invalid", "team report root must be an object");
        }
        catch (JsonException e)
        {
            throw new TeamCliException("report-invalid", "team report is not valid JSON: " + e.Message);
        }
    }

    public static string Str(JsonNode? node) =>
        node is JsonValue value && value.TryGetValue(out string? text) ? text ?? "" : "";

    public static string? StrOrNull(JsonNode? node) =>
        node is JsonValue value && value.TryGetValue(out string? text) ? text : null;

    public static bool Bool(JsonNode? node, bool fallback = false) =>
        node is JsonValue value && value.TryGetValue(out bool flag) ? flag : fallback;

    public static int Int(JsonNode? node, int fallback = 0)
    {
        if (node is not JsonValue value) return fallback;
        if (value.TryGetValue(out int number)) return number;
        if (value.TryGetValue(out long wide)) return (int)wide;
        return fallback;
    }

    public static long Long(JsonNode? node, long fallback = 0)
    {
        if (node is not JsonValue value) return fallback;
        if (value.TryGetValue(out long wide)) return wide;
        if (value.TryGetValue(out int number)) return number;
        return fallback;
    }

    public static JsonArray StringArray(IEnumerable<string> values)
    {
        var array = new JsonArray();
        foreach (string value in values) array.Add(value);
        return array;
    }

    public static string[] ReadStringArray(JsonNode? node)
    {
        if (node is not JsonArray array) return [];
        var list = new List<string>(array.Count);
        foreach (JsonNode? item in array)
            if (item is JsonValue value && value.TryGetValue(out string? text) && text is not null) list.Add(text);
        return [.. list];
    }
}
