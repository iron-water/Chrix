// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Chrix.Product;

namespace Chrix.TaskUpload.Tests;

internal static class Kit
{
    public static void Need(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException("assertion failed: " + message);
    }

    public static void Eq<T>(T expected, T actual, string message)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
            throw new InvalidOperationException($"{message}: expected '{expected}', got '{actual}'");
    }

    public static string Str(JsonNode? node, string what) =>
        node is JsonValue value && value.TryGetValue(out string? text) && text != null
            ? text : throw new InvalidOperationException(what + " is not a string: " + (node?.ToJsonString() ?? "null"));

    public static long Long(JsonNode? node, string what)
    {
        if (node is JsonValue value)
        {
            if (value.TryGetValue(out long number)) return number;
            if (value.TryGetValue(out int small)) return small;
        }
        throw new InvalidOperationException(what + " is not an integer: " + (node?.ToJsonString() ?? "null"));
    }

    public static bool Bool(JsonNode? node, string what) =>
        node is JsonValue value && value.TryGetValue(out bool flag)
            ? flag : throw new InvalidOperationException(what + " is not a boolean");

    public static JsonObject Object(JsonObject? o, string what) =>
        o ?? throw new InvalidOperationException(what + " is missing");
}

internal sealed class UploadHarness : IDisposable
{
    public const string DefaultContent = "SELECT subtotal - COALESCE(discount, 0) FROM orders ORDER BY id";

    public string Home { get; }
    readonly bool ownsHome;
    public string TaskId { get; }
    public string AgentToken { get; } = "agent-" + Guid.NewGuid().ToString("N") + Guid.NewGuid().ToString("N");
    public string ApproverToken { get; } = "approver-" + Guid.NewGuid().ToString("N") + Guid.NewGuid().ToString("N");
    public string Subject { get; }
    public string ApproverSubject => TaskEndpoint.Hash(ApproverToken);
    public string ArtifactId { get; }
    public string ArtifactContent { get; } = DefaultContent;
    public TaskJournal Journal { get; }
    public JsonObject State { get; }
    public string? ApproverHash { get; set; }
    public string? ApproverHashFile { get; set; }

    int requestSeq;
    public string? LastRequestId { get; private set; }
    public string? LastDigest { get; private set; }
    public string? LastSubject { get; private set; }

    public UploadHarness(string? sharedHome = null)
    {
        ownsHome = sharedHome == null;
        Home = sharedHome ?? Path.Combine(Path.GetTempPath(), "chrix-task-upload", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Home);
        TaskId = "orders-" + Guid.NewGuid().ToString("N")[..12];
        Subject = TaskEndpoint.Hash(AgentToken);
        ApproverHash = TaskEndpoint.Hash(ApproverToken);
        Journal = TaskJournal.Open(Path.Combine(Home, ".tasks-v1"), TaskId);
        State = Journal.State;
        State["taskId"] = TaskId;
        State["owner"] = Subject;
        State["leaseEpoch"] = 1;
        State["revision"] = 1;
        State["expires"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 3600;
        State["remainingChecks"] = 1;
        State["runtime"] = "host-fixture";
        State["environment"] = "host-fixture/windows-sqlite/v1";
        State["checkRef"] = "prices-v1";
        State["goal"] = "Upload a verified artifact";
        State["status"] = "completed";
        State["dataBaseline"] = "D0";
        State["events"] = new JsonArray();
        State["artifacts"] = new JsonObject();
        State["trials"] = new JsonObject();
        ArtifactId = "patch-" + Guid.NewGuid().ToString("N");
        State["artifacts"]![ArtifactId] = TaskEndpoint.Object(new
        {
            kind = "source-replacement",
            path = "pricing.sql",
            content = ArtifactContent,
            sha256 = TaskEndpoint.Hash(ArtifactContent),
            baseSha256 = TaskEndpoint.Hash("SELECT subtotal - discount FROM orders ORDER BY id"),
            checkRef = "prices-v1",
            source = "S1",
            executionId = "exec-" + Guid.NewGuid().ToString("N"),
            environmentDigest = "env-digest",
            scope = "host-fixture",
        });
        Journal.Save();
    }

    public string LeaseId => "lease:" + TaskId + ":" + State["leaseEpoch"]!.GetValue<int>();

    void ApplyEnvironment()
    {
        Environment.SetEnvironmentVariable("CHRIX_HOME", Home);
        Environment.SetEnvironmentVariable(TaskService.EffectApproverHashEnv,
            ApproverHashFile == null ? ApproverHash : null);
        Environment.SetEnvironmentVariable(TaskService.EffectApproverHashFileEnv, ApproverHashFile);
    }

    public JsonObject Call(string method, params (string Key, object? Value)[] fields) =>
        CallAs(Subject, method, fields);

    // Mirrors TaskService.Execute: EffectAuthorizationSubject feeds Authorize(s, ...),
    // while the original caller hash is still passed to Upload as `subject`.
    public JsonObject CallAs(string caller, string method, params (string Key, object? Value)[] fields)
    {
        ApplyEnvironment();
        string authorization = TaskService.EffectAuthorizationSubject(method, caller, State);
        if (!string.Equals(authorization, Subject, StringComparison.Ordinal)) throw new TaskFault("accessDenied");
        if (State["expires"]!.GetValue<long>() <= DateTimeOffset.UtcNow.ToUnixTimeSeconds()) throw new TaskFault("leaseExpired");
        string requestId = "req-" + (++requestSeq);
        var p = new JsonObject
        {
            ["taskId"] = TaskId,
            ["requestId"] = requestId,
            ["leaseEpoch"] = State["leaseEpoch"]!.GetValue<int>(),
            ["expectedRevision"] = State["revision"]!.GetValue<int>(),
        };
        foreach (var (key, value) in fields) p[key] = UploadValue(value);
        return Invoke(method, p, caller);
    }

    public JsonObject Invoke(string method, JsonObject p, string? caller = null)
    {
        ApplyEnvironment();
        string subject = caller ?? Subject;
        var envelope = new JsonObject { ["method"] = method, ["params"] = p.DeepClone() };
        using var document = JsonDocument.Parse(envelope.ToJsonString());
        JsonElement element = document.RootElement.Clone();
        string digest = TaskJournal.Digest(element);
        string key = p["requestId"]!.GetValue<string>();
        LastSubject = subject;
        LastRequestId = key;
        LastDigest = digest;
        return TaskService.Upload(Journal, State, p, method, subject, key, digest, Guid.NewGuid().ToString("N"));
    }

    public void Expect(string method, string code, params (string Key, object? Value)[] fields) =>
        ExpectAs(Subject, method, code, fields);

    public void ExpectAs(string caller, string method, string code, params (string Key, object? Value)[] fields)
    {
        try { CallAs(caller, method, fields); }
        catch (TaskFault fault) { Kit.Eq(code, fault.Code, method + " error"); return; }
        catch (ArgumentException) when (code == "invalidRequest") { return; }
        catch (Exception e) { throw new InvalidOperationException($"{method}: expected TaskFault {code}, got {e.GetType().Name}: {e.Message}"); }
        throw new InvalidOperationException($"{method}: expected TaskFault {code}, but the call succeeded");
    }

    public void ExpectInvoke(string method, JsonObject p, string code, string? caller = null)
    {
        try { Invoke(method, p, caller); }
        catch (TaskFault fault) { Kit.Eq(code, fault.Code, method + " error"); return; }
        catch (ArgumentException) when (code == "invalidRequest") { return; }
        catch (Exception e) { throw new InvalidOperationException($"{method}: expected TaskFault {code}, got {e.GetType().Name}: {e.Message}"); }
        throw new InvalidOperationException($"{method}: expected TaskFault {code}, but the call succeeded");
    }

    public JsonObject? Replay()
    {
        if (LastRequestId == null || LastDigest == null) return null;
        return Journal.Replay(LastSubject ?? Subject, LastRequestId, LastDigest);
    }

    public JsonObject Request(string artifactId, JsonObject target, int ttlSeconds = 120) =>
        Call("effect.request", ("artifactId", artifactId), ("target", target), ("ttlSeconds", ttlSeconds));

    public JsonObject Decide(string effectId, string decision = "approve", string? reason = null)
    {
        var fields = new List<(string Key, object? Value)>
        {
            ("effectId", effectId), ("decision", decision),
        };
        if (reason != null) fields.Add(("reason", reason));
        return CallAs(ApproverSubject, "effect.decide", [.. fields]);
    }

    public string JournalText()
    {
        string dir = Path.Combine(Home, ".tasks-v1", TaskId);
        var text = new StringBuilder();
        foreach (string file in Directory.GetFiles(dir, "*", SearchOption.AllDirectories).OrderBy(x => x, StringComparer.Ordinal))
        {
            try { text.Append(File.ReadAllText(file)); } catch (IOException) { }
        }
        return text.ToString();
    }

    public void Dispose()
    {
        Journal.Dispose();
        Environment.SetEnvironmentVariable("CHRIX_EFFECT_APPROVER_HASH", null);
        Environment.SetEnvironmentVariable("CHRIX_EFFECT_APPROVER_HASH_FILE", null);
        Environment.SetEnvironmentVariable("CHRIX_HOME", null);
        if (ownsHome)
        {
            for (int attempt = 0; attempt < 4; attempt++)
            {
                try { Directory.Delete(Home, recursive: true); break; }
                catch (IOException) { Thread.Sleep(50); }
                catch (UnauthorizedAccessException) { Thread.Sleep(50); }
            }
        }
    }

    static JsonNode? UploadValue(object? value) => value switch
    {
        null => null,
        JsonNode node => node.DeepClone(),
        string text => text,
        bool flag => flag,
        int number => number,
        long number => number,
        _ => JsonValue.Create(value),
    };
}
