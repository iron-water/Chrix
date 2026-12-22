// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.IO.Pipes;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Chrix.Product;

internal sealed class RpcFault(int code, string message) : Exception(message)
{
    internal int Code => code;
}

internal sealed class RpcCall(RpcConnection connection, string method, JsonElement parameters) : IDisposable
{
    readonly Dictionary<string,Stream> streams = new(StringComparer.Ordinal);
    Action? after;
    internal string Method => method;
    internal JsonElement Params => parameters;
    internal string Name => Str("name");
    internal Instance Instance { get; set; } = null!;
    internal CancellationToken Cancellation => connection.Cancellation;
    internal IReadOnlySet<string> Capabilities => connection.Capabilities;
    internal string ConnectionId => connection.Id;
    internal LiveGrants.HandlerProcess? ClientProcess => connection.ClientProcess;
    internal bool Has(string key) => Params.TryGetProperty(key, out _);
    internal string Str(string key, string fallback = "") => Params.TryGetProperty(key, out var value) ? value.GetString() ?? fallback : fallback;
    internal int Int(string key, int fallback = 0) => Params.TryGetProperty(key, out var value) ? value.GetInt32() : fallback;
    internal bool Bool(string key, bool fallback = false) => Params.TryGetProperty(key, out var value) ? value.GetBoolean() : fallback;
    internal Stream Stream(string key) => streams.GetValueOrDefault(key, System.IO.Stream.Null);
    internal void Attach(string key, Stream stream) => streams.Add(key, stream);
    internal Stream TakeStream(string key) => streams.Remove(key, out var stream) ? stream : System.IO.Stream.Null;
    internal void OnDisconnect(Action cleanup) => Cancellation.Register(cleanup);
    internal void AfterReply(Action action) => after += action;
    internal void Replied() => after?.Invoke();
    internal void Phase(string phase) => connection.Trace(Method, phase, started);
    readonly long started = Environment.TickCount64;
    internal Task NotifyAsync(string method, object parameters) => connection.Send(new { jsonrpc = "2.0", method, @params = parameters }, notification: true);
    public void Dispose()
    {
        foreach (var stream in streams.Values) stream.Dispose();
        streams.Clear();
    }
}

internal sealed class RpcConnection
{
    const int MaxFrame = 262144;
    static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };
    static readonly JsonElement NullId = JsonSerializer.SerializeToElement<object?>(null);
    static readonly JsonElement Empty = JsonSerializer.SerializeToElement(new { });
    readonly NamedPipeServerStream pipe;
    static readonly JsonSerializerOptions ReadOptions = new() { AllowDuplicateProperties = false };
    sealed record Frame(byte[] Payload, TaskCompletionSource Receipt);
    readonly Queue<Frame> replies = new(), events = new();
    bool writing;
    readonly CancellationTokenSource stop;
    readonly StreamTickets tickets = new();
    bool initialized;
    internal CancellationToken Cancellation { get; }
    internal string Id { get; } = Guid.NewGuid().ToString("N");
    internal LiveGrants.HandlerProcess? ClientProcess { get; }
    readonly IReadOnlySet<string> installed;
    internal IReadOnlySet<string> Capabilities => Features.Current(installed);

    RpcConnection(NamedPipeServerStream pipe, IReadOnlySet<string> caps, CancellationToken token)
    {
        this.pipe = pipe;
        ClientProcess = caps.Contains("hostCommands") ? HostCallbacks.Identify(pipe) : null;
        installed = caps;
        stop = CancellationTokenSource.CreateLinkedTokenSource(token);
        Cancellation = stop.Token;
    }

    internal static Task Serve(NamedPipeServerStream pipe, IReadOnlySet<string> caps, CancellationToken token) =>
        new RpcConnection(pipe, caps, token).Loop();

    async Task Loop()
    {
        List<Task> inFlight = [];
        var header = new byte[4];
        try
        {
            while (!Cancellation.IsCancellationRequested)
            {
                await pipe.ReadExactlyAsync(header, Cancellation);
                int size = BinaryPrimitives.ReadInt32LittleEndian(header);
                if (size is < 1 or > MaxFrame) break;
                var bytes = new byte[size];
                await pipe.ReadExactlyAsync(bytes, Cancellation);
                JsonElement root;
                try { root = JsonSerializer.Deserialize<JsonElement>(bytes, ReadOptions); }
                catch (JsonException) { await Error(NullId, -32700, "parse error"); continue; }
                if (root.ValueKind != JsonValueKind.Object ||
                    !root.TryGetProperty("jsonrpc", out var version) || version.ValueKind != JsonValueKind.String || !version.ValueEquals("2.0") ||
                    !root.TryGetProperty("method", out var method) || method.ValueKind != JsonValueKind.String || method.ValueEquals("") ||
                    (root.TryGetProperty("id", out var candidate) && candidate.ValueKind is not (JsonValueKind.Number or JsonValueKind.Null or JsonValueKind.String)))
                {
                    await Error(NullId, -32600, "invalid request");
                    continue;
                }
                // No client notifications are part of v1. Never run a fire-and-forget mutation.
                if (!root.TryGetProperty("id", out var id)) continue;
                var name = method.GetString()!;
                var args = root.TryGetProperty("params", out var value) ? value : Empty;
                inFlight.RemoveAll(t => t.IsCompleted);
                if (inFlight.Count >= 32) { await Error(id, -32005, "too many pending calls"); continue; }
                if (name == "initialize" || !initialized) await Dispatch(id, name, args);
                else inFlight.Add(Task.Run(() => Dispatch(id, name, args)));
            }
        }
        catch (Exception e) when (e is IOException or OperationCanceledException or ObjectDisposedException or InvalidOperationException) { }
        finally
        {
            pipe.Dispose();
            try { await stop.CancelAsync(); } catch (AggregateException) { }
            tickets.Dispose();
            try { await Task.WhenAll(inFlight); } catch (Exception) { /* peer went away */ }
            stop.Dispose();
        }
    }

    // Diagnostic mode records only method and elapsed time, never JSON, names,
    // data bytes, IDs, host locations or exception text.
    static readonly bool Timing = Environment.GetEnvironmentVariable("CHRIX_RPC_TIMING") == "1";
    internal void Trace(string method, string phase, long start)
    {
        if (Timing && Contract.Known(method)) Console.Error.WriteLine($"[machine-api] {method} {phase} {Environment.TickCount64-start}ms");
    }

    async Task Dispatch(JsonElement id, string method, JsonElement args)
    {
        long start = Environment.TickCount64;
        Trace(method, "received", start);
        try
        {
            if (!Contract.Known(method)) throw new RpcFault(-32601, "method not found");
            if (!initialized && method != "initialize") throw new RpcFault(-32001, "initialize first");
            Contract.Check(method, args, Capabilities);
            using var call = new RpcCall(this, method, args);
            object result;
            if (method == "initialize")
            {
                initialized = true;
                result = new { major = Contract.ProtocolMajor, capabilities = Capabilities.Order(StringComparer.Ordinal).ToArray() };
            }
            else if (method == "stream.open") result = tickets.Open(call.Str("direction"));
            else if (method == "stream.close") result = tickets.Close(call.Str("streamId"));
            else result = await Router.Dispatch(call, tickets);
            Trace(method, "handled", start);
            call.Dispose(); // data EOF precedes the control reply
            await Send(new { jsonrpc = "2.0", id, result });
            try { call.Replied(); } catch (Exception) { Abort(); }
        }
        catch (Exception e)
        {
            (int code, string message) = e switch
            {
                RpcFault fault => (fault.Code, fault.Message),
                FileNotFoundException or DirectoryNotFoundException or KeyNotFoundException => (-32004, "not found"),
                ArgumentException or FormatException or OverflowException or JsonException => (-32602, "invalid parameters"),
                NotSupportedException => (-32003, "not supported"),
                UnauthorizedAccessException => (-32005, "access denied"),
                OperationCanceledException => (-32005, "cancelled"),
                IOException or TimeoutException or InvalidOperationException => (-32005, "operation conflict"),
                _ => (-32603, "internal error")
            };
            if (!Cancellation.IsCancellationRequested)
            {
                Trace(method, $"error:{code}", start);
                try { await Error(id, code, message); } catch (Exception) { Abort(); }
            }
        }
        finally { Trace(method, "returned", start); }
    }

    Task Error(JsonElement id, int code, string message) => Send(new { jsonrpc = "2.0", id, error = new { code, message } });
    void Abort() { pipe.Dispose(); try { _ = stop.CancelAsync(); } catch (ObjectDisposedException) { } }

    // Notifications cannot delay a queued control reply (notably cancel and
    // unsubscribe). Each caller is released only after its own frame is written.
    internal Task Send(object value, bool notification = false)
    {
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(value, Json);
        if (payload.Length > MaxFrame) throw new RpcFault(-32005, "response exceeds control frame limit");
        var frame = new Frame(payload, new(TaskCreationOptions.RunContinuationsAsynchronously));
        bool start;
        lock (replies)
        {
            Cancellation.ThrowIfCancellationRequested();
            (notification ? events : replies).Enqueue(frame);
            start = !writing;
            writing = true;
        }
        if (start) _ = WriteFrames();
        return frame.Receipt.Task;
    }

    async Task WriteFrames()
    {
        byte[] header = new byte[4];
        while (true)
        {
            Frame? frame;
            lock (replies)
            {
                if (!replies.TryDequeue(out frame) && !events.TryDequeue(out frame))
                {
                    writing = false;
                    return;
                }
            }
            try
            {
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(Cancellation);
                deadline.CancelAfter(TimeSpan.FromSeconds(5));
                BinaryPrimitives.WriteInt32LittleEndian(header, frame.Payload.Length);
                await pipe.WriteAsync(header, deadline.Token);
                await pipe.WriteAsync(frame.Payload, deadline.Token);
                frame.Receipt.TrySetResult();
            }
            catch (Exception e)
            {
                Abort();
                frame.Receipt.TrySetException(e);
                lock (replies)
                {
                    while (replies.TryDequeue(out var pending)) pending.Receipt.TrySetCanceled();
                    while (events.TryDequeue(out var notice)) notice.Receipt.TrySetCanceled();
                    writing = false;
                }
                return;
            }
        }
    }
}
