// SPDX-License-Identifier: GPL-2.0-or-later
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Chrix.Product;

// Minimal stand-ins for the TaskService helpers / TaskEndpoint surface that
// TaskUpload.cs uses. They mirror the real implementations in
// product/Tasks/TaskService.cs and product/Tasks/TaskEndpoint.cs exactly so the
// upload unit tests exercise the same guard/advance/stamp semantics without
// pulling in the whole CLI product.
internal static class TaskEndpoint
{
    internal static string Home => Environment.GetEnvironmentVariable("CHRIX_HOME") is { Length: > 0 } home
        ? Path.GetFullPath(home)
        : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Chrix");

    internal static string Hash(string value) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(value)));

    internal static JsonObject Object(object value) => JsonSerializer.SerializeToNode(value)!.AsObject();
}

internal sealed class TaskFault(string code) : Exception(code)
{
    internal string Code => Message;
}

internal static partial class TaskService
{
    static string Root => Path.Combine(TaskEndpoint.Home, ".tasks-v1");

    static long Now => DateTimeOffset.UtcNow.ToUnixTimeSeconds();

    static string Id() => Guid.NewGuid().ToString("N");

    static void Require(bool test, string code = "invalidRequest")
    {
        if (!test) throw new TaskFault(code);
    }

    static string Text(JsonObject o, string key) => o[key]?.GetValue<string>() ?? throw new TaskFault("invalidRequest");

    static int Number(JsonObject o, string key, int min, int max, int? fallback = null)
    {
        int n = o[key]?.GetValue<int>() ?? fallback ?? throw new TaskFault("invalidRequest");
        Require(n >= min && n <= max);
        return n;
    }

    static string Key(JsonObject o, string key)
    {
        string id = Text(o, key);
        TaskJournal.ValidateId(id);
        return id;
    }

    static void Only(JsonObject o, params string[] names) => Require(o.All(k => k.Value != null && names.Contains(k.Key)));

    static void Advance(JsonObject s, string kind, string execution)
    {
        int rev = s["revision"]!.GetValue<int>() + 1;
        s["revision"] = rev;
        var events = s["events"]!.AsArray();
        events.Add(TaskEndpoint.Object(new { revision = rev, kind, executionId = execution }));
        if (events.Count > 32) events.RemoveAt(0);
    }

    static JsonObject Stamp(JsonObject state, JsonObject result)
    {
        foreach (string name in new[] { "taskId", "revision", "leaseEpoch", "remainingChecks", "runtime", "expires" })
            result[name] = state[name]!.DeepClone();
        return result;
    }
}
