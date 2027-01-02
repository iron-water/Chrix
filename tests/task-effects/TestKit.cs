// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text;
using System.Text.Json.Nodes;
using Chrix.Product.Tasks.Effects;

namespace Chrix.TaskEffects.Tests;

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

    public static T Value<T>(JsonNode? node, string what)
    {
        if (node is null) throw new InvalidOperationException($"{what} is missing");
        try { return node.GetValue<T>(); }
        catch (Exception) { throw new InvalidOperationException($"{what} is not {typeof(T).Name}: {node.ToJsonString()}"); }
    }

    public static string Str(JsonNode? node, string what) => Value<string>(node, what);

    public static JsonObject Ok(JsonObject result, string what = "call")
    {
        if (!Value<bool>(result["ok"], what + ".ok"))
            throw new InvalidOperationException($"{what} failed: {result.ToJsonString()}");
        return result;
    }

    public static JsonObject Err(JsonObject result, string expected, string what = "call")
    {
        if (Value<bool>(result["ok"], what + ".ok"))
            throw new InvalidOperationException($"{what} unexpectedly succeeded: {result.ToJsonString()}");
        string code = Str(result["error"], what + ".error");
        if (code != expected)
            throw new InvalidOperationException($"{what} expected error '{expected}', got '{code}': {result.ToJsonString()}");
        return result;
    }

    public static string State(JsonObject result) => Str(result["effect"]!["state"], "effect.state");

    public static long NowMs() => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

    public static JsonObject Approval(string id, string taskId, string leaseId, long epoch, string permissionId,
        JsonObject target, string digest, long length, long deadline)
    {
        return new JsonObject
        {
            ["op"] = "approve", ["id"] = id, ["taskId"] = taskId, ["leaseId"] = leaseId, ["leaseEpoch"] = epoch,
            ["permissionId"] = permissionId, ["target"] = target.DeepClone(), ["digest"] = digest,
            ["length"] = length, ["deadline"] = deadline,
        };
    }

    public static JsonObject Upload(string id, string leaseId, long epoch, string permissionId, byte[] content,
        JsonObject? target = null)
    {
        var request = new JsonObject
        {
            ["op"] = "upload", ["id"] = id, ["leaseId"] = leaseId, ["leaseEpoch"] = epoch,
            ["permissionId"] = permissionId, ["contentBase64"] = Convert.ToBase64String(content),
        };
        if (target != null) request["target"] = target.DeepClone();
        return request;
    }

    public static JsonObject Get(string id) => new() { ["op"] = "get", ["id"] = id };

    public static JsonObject Target(string name = "loopback", string host = "127.0.0.1", int port = 9, string path = "/upload") =>
        new() { ["name"] = name, ["host"] = host, ["port"] = port, ["path"] = path };

    public static JsonObject Op(string op, params (string Key, object? Value)[] fields)
    {
        var request = new JsonObject { ["op"] = op };
        foreach (var (key, value) in fields)
            request[key] = value switch
            {
                null => null,
                JsonNode node => node.DeepClone(),
                string s => s,
                bool b => b,
                int i => i,
                long l => l,
                _ => JsonValue.Create(value),
            };
        return request;
    }

    public static string ReadShared(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }

    public static void CopyShared(string source, string destination)
    {
        using var input = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var output = new FileStream(destination, FileMode.Create, FileAccess.Write, FileShare.None);
        input.CopyTo(output);
        output.Flush(true);
    }

    public static string LastJournalRecord(string directory, string effectId)
    {
        string path = Path.Combine(directory, "effects.log");
        string? match = null;
        foreach (string line in ReadShared(path).Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            int second = line.IndexOf(':', line.IndexOf(':') + 1);
            if (second < 0) continue;
            string body = line[(second + 1)..];
            if (body.Contains($"\"id\":\"{effectId}\"", StringComparison.Ordinal)) match = body;
        }
        return match ?? throw new InvalidOperationException($"no journal record for '{effectId}'");
    }

    public static async Task Until(Func<bool> condition, int timeoutMs, string message)
    {
        var watch = System.Diagnostics.Stopwatch.StartNew();
        while (!condition())
        {
            if (watch.ElapsedMilliseconds > timeoutMs) throw new TimeoutException(message);
            await Task.Delay(5).ConfigureAwait(false);
        }
    }

    public static byte[] Bytes(string text) => Encoding.UTF8.GetBytes(text);
}

internal sealed class TestRoot : IDisposable
{
    public string Root { get; }

    public TestRoot(string name)
    {
        Root = Path.Combine(Path.GetTempPath(), "chrix-task-effects", $"{name}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(Root);
    }

    public string Dir(string name) => Path.Combine(Root, name);

    public void Dispose()
    {
        for (int attempt = 0; attempt < 4; attempt++)
        {
            try { Directory.Delete(Root, recursive: true); return; }
            catch (IOException) { Thread.Sleep(50); }
            catch (UnauthorizedAccessException) { Thread.Sleep(50); }
        }
    }
}

internal sealed class ManualTime : TimeProvider
{
    long nowMs;

    public ManualTime(long startMs = 1_800_000_000_000) => nowMs = startMs;

    public override DateTimeOffset GetUtcNow() => DateTimeOffset.FromUnixTimeMilliseconds(Interlocked.Read(ref nowMs));

    public void Advance(long milliseconds) => Interlocked.Add(ref nowMs, milliseconds);

    public long NowMs => Interlocked.Read(ref nowMs);
}

// Transport whose send blocks until released or cancelled. Used to hold an
// effect in "sending" while tests inspect the durable journal and race other
// operations against it.
internal sealed class GatedTransport : IEffectTransport
{
    readonly TaskCompletionSource entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
    readonly TaskCompletionSource<EffectSendResult> release = new(TaskCreationOptions.RunContinuationsAsynchronously);
    int calls;

    public EffectSendResult CancelResult { get; set; } = EffectSendResult.NotDelivered("cancelled by token");
    public int Calls => Volatile.Read(ref calls);
    public EffectSendRequest? Last { get; private set; }
    public Task Entered => entered.Task;
    public bool Cancelled { get; private set; }

    public async Task<EffectSendResult> SendAsync(EffectSendRequest request, CancellationToken cancel)
    {
        Interlocked.Increment(ref calls);
        Last = request;
        entered.TrySetResult();
        try
        {
            return await release.Task.WaitAsync(cancel).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            Cancelled = true;
            return CancelResult;
        }
    }

    public void Release(EffectSendResult result) => release.TrySetResult(result);

    public void ReleaseDelivered(string receipt) => Release(EffectSendResult.Delivered(receipt, Last?.Length ?? 0));

    public void ReleaseUnknown(string reason = "not sure") => Release(EffectSendResult.Unknown(reason, Last?.Length ?? 0));
}

internal sealed class DelegateTransport(Func<EffectSendRequest, CancellationToken, Task<EffectSendResult>> send) : IEffectTransport
{
    int calls;

    public int Calls => Volatile.Read(ref calls);
    public EffectSendRequest? Last { get; private set; }

    public Task<EffectSendResult> SendAsync(EffectSendRequest request, CancellationToken cancel)
    {
        Interlocked.Increment(ref calls);
        Last = request;
        return send(request, cancel);
    }
}

internal sealed class FakeAuthority : IEffectAuthority
{
    public bool LeaseOk { get; set; } = true;
    public bool PermissionOk { get; set; } = true;
    public int LeaseChecks, PermissionChecks;

    public bool LeaseActive(string taskId, string leaseId, long leaseEpoch)
    {
        Interlocked.Increment(ref LeaseChecks);
        return LeaseOk;
    }

    public bool PermissionActive(string taskId, string permissionId)
    {
        Interlocked.Increment(ref PermissionChecks);
        return PermissionOk;
    }
}
