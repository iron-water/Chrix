// SPDX-License-Identifier: GPL-2.0-or-later
// Test helpers for tests/whp/pause/effects (P2-04 / P3-01 freeze contract).
using System.Text;
using System.Text.Json.Nodes;
using Chrix.Product.Tasks.Effects;

namespace Chrix.PauseEffects.Tests;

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

    public static int Count(JsonObject result) => Value<int>(result["count"], "count");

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

    public static byte[] Bytes(string text) => Encoding.UTF8.GetBytes(text);
}

internal sealed class TestRoot : IDisposable
{
    public string Root { get; }

    public TestRoot(string name)
    {
        Root = Path.Combine(Path.GetTempPath(), "chrix-pause-effects", $"{name}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(Root);
    }

    public string Dir(string name)
    {
        string path = Path.Combine(Root, name);
        return path;
    }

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

// Host clock that only moves when a test says so (60 s pause is simulated instantly).
internal sealed class ManualTime : TimeProvider
{
    long nowMs;

    public ManualTime(long startMs = 1_800_000_000_000) => nowMs = startMs;

    public override DateTimeOffset GetUtcNow() => DateTimeOffset.FromUnixTimeMilliseconds(Interlocked.Read(ref nowMs));

    public void Advance(long milliseconds) => Interlocked.Add(ref nowMs, milliseconds);

    public long NowMs => Interlocked.Read(ref nowMs);
}

// Transport that holds every send until the test releases or cancels it.
internal sealed class GatedTransport : IEffectTransport
{
    readonly object sync = new();
    readonly Queue<TaskCompletionSource<EffectSendResult>> pending = new();
    int calls;

    public int Calls => Volatile.Read(ref calls);
    public EffectSendRequest? Last { get; private set; }
    public EffectSendResult CancelResult { get; set; } = EffectSendResult.NotDelivered("cancelled by token");

    public async Task<EffectSendResult> SendAsync(EffectSendRequest request, CancellationToken cancel)
    {
        var waiter = new TaskCompletionSource<EffectSendResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        lock (sync)
        {
            Last = request;
            pending.Enqueue(waiter);
        }
        Interlocked.Increment(ref calls);
        try { return await waiter.Task.WaitAsync(cancel).ConfigureAwait(false); }
        catch (OperationCanceledException) { return CancelResult; }
    }

    public async Task WaitForCalls(int count, int timeoutMs = 5000)
    {
        var watch = System.Diagnostics.Stopwatch.StartNew();
        while (Volatile.Read(ref calls) < count)
        {
            if (watch.ElapsedMilliseconds > timeoutMs) throw new TimeoutException($"expected {count} transport calls, saw {Calls}");
            await Task.Delay(5).ConfigureAwait(false);
        }
    }

    public void ReleaseNext(EffectSendResult result)
    {
        TaskCompletionSource<EffectSendResult> waiter;
        lock (sync)
        {
            if (pending.Count == 0) throw new InvalidOperationException("no gated send is waiting");
            waiter = pending.Dequeue();
        }
        waiter.TrySetResult(result);
    }

    public void ReleaseDelivered(string receipt) => ReleaseNext(EffectSendResult.Delivered(receipt, Last?.Length ?? 0));

    public void ReleaseUnknown(string reason) => ReleaseNext(EffectSendResult.Unknown(reason, Last?.Length ?? 0));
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

// Local-only model of a remote endpoint whose idle timer keeps running while the task's
// partition time is suspended. Nothing here opens a socket or leaves the machine.
internal sealed class SimulatedRemoteLink
{
    readonly ManualTime clock;

    public SimulatedRemoteLink(string name, ManualTime clock, long idleTimeoutMs)
    {
        Name = name;
        this.clock = clock;
        IdleTimeoutMs = idleTimeoutMs;
        OpenedAt = LastActivityAt = clock.NowMs;
    }

    public string Name { get; }
    public long IdleTimeoutMs { get; }
    public long OpenedAt { get; private set; }
    public long LastActivityAt { get; private set; }
    public bool RemoteReset { get; private set; }
    public int Reconnects { get; private set; }

    public long AgeMs => clock.NowMs - LastActivityAt;
    public bool Aged => RemoteReset || AgeMs > IdleTimeoutMs;
    public bool Alive => !Aged;

    public void Touch(long atMs)
    {
        if (RemoteReset) throw new InvalidOperationException("remote link was reset");
        LastActivityAt = atMs;
    }

    // The remote side does not freeze with the guest: once idle past its own timeout it
    // resets the connection instead of answering the in-flight request.
    public void SimulateRemoteReset() => RemoteReset = true;

    public string DescribeReset() => $"remote-reset: link aged {AgeMs}ms > {IdleTimeoutMs}ms";

    public void Reconnect()
    {
        OpenedAt = LastActivityAt = clock.NowMs;
        RemoteReset = false;
        Reconnects++;
    }
}
