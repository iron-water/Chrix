// SPDX-License-Identifier: GPL-2.0-or-later
using System.Collections.Frozen;
using System.IO.Pipes;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.Channels;

namespace Chrix.Sdk;

/// <summary>
/// Zero-dependency client for the Chrix Machine API v1 control pipe.
/// <para>
/// Transport: a local byte-mode named pipe (default <c>chrix-&lt;SID&gt;</c>, see
/// <see cref="ResolvePipeName"/>), each frame a 4-byte unsigned little-endian length followed by
/// exactly that many UTF-8 JSON-RPC 2.0 bytes (1..262144 bytes, no batch). The connection is
/// handed off with <c>initialize {major:1}</c> and the returned capabilities are fixed for the
/// lifetime of the connection. <see cref="ConnectAsync"/> only connects; it never starts
/// <c>chrix.exe</c>.
/// </para>
/// <para>
/// One background loop reads frames and matches responses to pending calls by id (responses may
/// arrive in any order and interleave with notifications); one writer lock keeps request frames
/// whole; notifications are dispatched in order on a separate loop through
/// <see cref="Notification"/>. Cancelling a call abandons its id locally without disturbing the
/// connection: a late response for the abandoned id is dropped.
/// </para>
/// </summary>
public sealed class MachineClient : IAsyncDisposable
{
    private const int ConnectTimeoutMs = 10_000;
    private const int StreamConnectTimeoutMs = 30_000;
    private const int AbandonedCapacity = 4096;

    private static readonly JsonSerializerOptions ParameterJsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    private static readonly JsonElement EmptyObject = JsonDocument.Parse("{}").RootElement.Clone();

    private readonly NamedPipeClientStream _pipe;
    private readonly string _pipeName;
    private readonly CancellationTokenSource _lifetimeCts = new();
    private readonly CancellationTokenSource _notifyCts = new();
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private readonly object _gate = new();
    private readonly Dictionary<long, TaskCompletionSource<JsonElement>> _pending = new();
    private readonly HashSet<long> _abandoned = new();
    private readonly Queue<long> _abandonedOrder = new();
    private readonly Channel<NotificationMessage> _notifications;
    private readonly Task _readLoop;
    private readonly Task _notifyLoop;
    private FrozenSet<string> _capabilities = FrozenSet<string>.Empty;
    private long _nextId;
    private Exception? _terminal;
    private int _disposed;

    private MachineClient(NamedPipeClientStream pipe, string pipeName)
    {
        _pipe = pipe;
        _pipeName = pipeName;
        _notifications = Channel.CreateUnbounded<NotificationMessage>(new UnboundedChannelOptions
        {
            SingleReader = true,
            SingleWriter = true,
            AllowSynchronousContinuations = false,
        });
        _readLoop = Task.Run(ReadLoopAsync);
        _notifyLoop = Task.Run(NotifyLoopAsync);
    }

    /// <summary>The resolved control pipe name this client is connected to.</summary>
    public string PipeName => _pipeName;

    /// <summary>Capabilities declared by the server in the handshake; fixed for this connection.</summary>
    public IReadOnlySet<string> Capabilities => _capabilities;

    /// <summary>
    /// Server notifications (frames without an <c>id</c>), delivered in arrival order with the
    /// method name and the <c>params</c> object. Handler exceptions are swallowed so a subscriber
    /// cannot break the read loop.
    /// </summary>
    public event Action<string, JsonElement>? Notification;

    /// <summary>
    /// Resolve the control pipe name using the same rule as the Chrix CLI: an explicit
    /// <paramref name="pipeName"/> wins verbatim; otherwise <c>CHRIX_PIPE</c> when non-empty, else
    /// <c>chrix-&lt;current user SID&gt;</c>; when <c>CHRIX_HOME</c> is non-empty a
    /// <c>-&lt;16 hex&gt;</c> suffix derived from the canonical home root is appended.
    /// </summary>
    public static string ResolvePipeName(string? pipeName = null) => PipeNameResolver.Resolve(pipeName);

    /// <summary>True when the handshake capability set contains <paramref name="capability"/>.</summary>
    public bool Supports(string capability)
    {
        ArgumentException.ThrowIfNullOrEmpty(capability);
        return _capabilities.Contains(capability);
    }

    /// <summary>Throw <see cref="ChrixRpcException"/> (-32003) when the capability was not declared.</summary>
    public void RequireCapability(string capability)
    {
        ArgumentException.ThrowIfNullOrEmpty(capability);
        if (!_capabilities.Contains(capability))
        {
            throw Unsupported([capability]);
        }
    }

    /// <summary>
    /// True when the declared capabilities allow subscribing to / querying an event kind of this
    /// family. Unknown kinds return true; the server remains the authority on unknown kinds.
    /// </summary>
    public bool SupportsEventKind(string kind)
    {
        ArgumentException.ThrowIfNullOrEmpty(kind);
        return CapabilityGates.SupportsEventKind(_capabilities, kind);
    }

    /// <summary>
    /// Connect to the control pipe and perform the <c>initialize {major:1}</c> handshake.
    /// Honours <paramref name="cancellationToken"/> while connecting and while waiting for the
    /// handshake response.
    /// </summary>
    public static async Task<MachineClient> ConnectAsync(string? pipeName = null, CancellationToken cancellationToken = default)
    {
        var resolved = PipeNameResolver.Resolve(pipeName);
        cancellationToken.ThrowIfCancellationRequested();

        var pipe = new NamedPipeClientStream(
            ".",
            resolved,
            PipeDirection.InOut,
            LocalPipePeer.Options,
            TokenImpersonationLevel.Identification);
        try
        {
            await pipe.ConnectAsync(ConnectTimeoutMs, cancellationToken).ConfigureAwait(false);
            LocalPipePeer.Verify(pipe);
        }
        catch (TimeoutException ex)
        {
            pipe.Dispose();
            throw new TimeoutException($"Timed out connecting to the Chrix control pipe '{resolved}'", ex);
        }
        catch
        {
            pipe.Dispose();
            throw;
        }

        var client = new MachineClient(pipe, resolved);
        try
        {
            await client.HandshakeAsync(cancellationToken).ConfigureAwait(false);
            return client;
        }
        catch
        {
            await client.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>
    /// Call a Machine API method with by-name <paramref name="parameters"/>.
    /// <para>
    /// <paramref name="parameters"/> may be <c>null</c> (the <c>params</c> member is omitted),
    /// a <see cref="JsonElement"/> object, a dictionary, or any object serialized with camelCase
    /// property names and null-valued members omitted. Methods whose required capability is not
    /// declared by the handshake fail locally with <see cref="ChrixRpcException"/> -32003.
    /// </para>
    /// <para>
    /// Cancelling <paramref name="cancellationToken"/> abandons this call only: the connection
    /// stays usable and a late response for the abandoned id is dropped. If cancellation lands
    /// while the request frame is being written the connection is closed (a partial frame cannot
    /// be resynchronised).
    /// </para>
    /// </summary>
    public async Task<JsonElement> CallAsync(string method, object? parameters = null, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrEmpty(method))
        {
            throw new ArgumentException("method must be a non-empty string", nameof(method));
        }

        var parametersElement = SerializeParameters(parameters);
        cancellationToken.ThrowIfCancellationRequested();
        ThrowIfUnusable();
        if (CapabilityGates.TryGetMissing(method, parametersElement, _capabilities, out var missing))
        {
            throw Unsupported(missing);
        }

        return await CallCoreAsync(method, parametersElement, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Reserve a single-use raw data stream and connect to its pipe before returning.
    /// <paramref name="direction"/> is <c>"upload"</c> (the client writes, EOF by client close)
    /// or <c>"download"</c> (the client reads until server EOF). Pass the returned
    /// <c>StreamId</c> in the operation's stream parameter (for example <c>stdin</c>,
    /// <c>stdout</c>, <c>stderr</c> or <c>streamId</c>) and pump the returned stream concurrently
    /// with the call. Dispose the stream to release the data handle.
    /// </summary>
    public async Task<(string StreamId, Stream Stream)> OpenStreamAsync(string direction, CancellationToken cancellationToken = default)
    {
        if (direction is not ("upload" or "download"))
        {
            throw new ArgumentException("direction must be \"upload\" or \"download\"", nameof(direction));
        }

        var opened = await CallAsync("stream.open", new Dictionary<string, object?> { ["direction"] = direction }, cancellationToken).ConfigureAwait(false);
        string streamId;
        string pipeName;
        if (!opened.TryGetProperty("streamId", out var streamIdElement)
            || streamIdElement.ValueKind != JsonValueKind.String
            || streamIdElement.GetString() is not { Length: > 0 and <= 128 } id)
        {
            throw new ChrixProtocolException("stream.open result must carry a streamId of 1..128 characters");
        }
        else
        {
            streamId = id;
        }

        if (!opened.TryGetProperty("pipeName", out var pipeNameElement)
            || pipeNameElement.ValueKind != JsonValueKind.String
            || pipeNameElement.GetString() is not { } name
            || !PipeNameResolver.IsBarePipeName(name))
        {
            await BestEffortCloseStreamAsync(streamId).ConfigureAwait(false);
            throw new ChrixProtocolException("stream.open result must carry a bare pipeName");
        }
        else
        {
            pipeName = name;
        }

        NamedPipeClientStream pipe;
        try
        {
            pipe = await ConnectDataPipeAsync(pipeName, upload: direction == "upload", cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            await BestEffortCloseStreamAsync(streamId).ConfigureAwait(false);
            throw;
        }

        return (streamId, new MachineDataStream(pipe, canRead: direction == "download"));
    }

    /// <summary>
    /// Close the control connection: pending calls fail with
    /// <see cref="ChrixConnectionClosedException"/>, the pipe is closed and later calls fail.
    /// Idempotent.
    /// </summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        FailAll(new ChrixConnectionClosedException("chrix client disposed"));
        try
        {
            _notifyCts.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }

        _notifications.Writer.TryComplete();
        try
        {
            _lifetimeCts.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }

        try
        {
            _pipe.Dispose();
        }
        catch (Exception)
        {
        }

        try
        {
            await _readLoop.ConfigureAwait(false);
        }
        catch (Exception)
        {
        }

        try
        {
            await _notifyLoop.ConfigureAwait(false);
        }
        catch (Exception)
        {
        }
    }

    // ---------------------------------------------------------------- internals

    private async Task<JsonElement> CallCoreAsync(string method, JsonElement? parameters, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var completion = new TaskCompletionSource<JsonElement>(TaskCreationOptions.RunContinuationsAsynchronously);
        long id;
        lock (_gate)
        {
            if (_terminal is not null)
            {
                throw _terminal;
            }

            id = ++_nextId;
            _pending.Add(id, completion);
        }

        byte[] frame;
        try
        {
            frame = BuildRequestFrame(id, method, parameters);
        }
        catch
        {
            RemovePending(id);
            throw;
        }

        using var registration = cancellationToken.Register(
            static state =>
            {
                var (client, callId, token) = ((MachineClient, long, CancellationToken))state!;
                client.AbandonPending(callId, token);
            },
            (this, id, cancellationToken));

        try
        {
            await WriteFrameAsync(frame, cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            RemovePending(id);
            throw;
        }

        return await completion.Task.ConfigureAwait(false);
    }

    private void AbandonPending(long id, CancellationToken token)
    {
        TaskCompletionSource<JsonElement>? completion = null;
        lock (_gate)
        {
            if (_pending.Remove(id, out var pending))
            {
                completion = pending;
                _abandoned.Add(id);
                _abandonedOrder.Enqueue(id);
                while (_abandonedOrder.Count > AbandonedCapacity)
                {
                    _abandoned.Remove(_abandonedOrder.Dequeue());
                }
            }
        }

        completion?.TrySetCanceled(token);
    }

    private void RemovePending(long id)
    {
        lock (_gate)
        {
            _pending.Remove(id);
        }
    }

    private void ThrowIfUnusable()
    {
        lock (_gate)
        {
            if (_terminal is not null)
            {
                throw _terminal;
            }
        }
    }

    private void FailAll(Exception error)
    {
        TaskCompletionSource<JsonElement>[] pending;
        lock (_gate)
        {
            _terminal ??= error;
            pending = new TaskCompletionSource<JsonElement>[_pending.Count];
            _pending.Values.CopyTo(pending, 0);
            _pending.Clear();
            _abandoned.Clear();
            _abandonedOrder.Clear();
        }

        foreach (var completion in pending)
        {
            completion.TrySetException(error);
        }
    }

    private void AbortConnection(Exception error)
    {
        FailAll(error);
        try
        {
            _lifetimeCts.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }

        try
        {
            _pipe.Dispose();
        }
        catch (Exception)
        {
        }
    }

    private async Task WriteFrameAsync(byte[] frame, CancellationToken cancellationToken)
    {
        await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            try
            {
                await _pipe.WriteAsync(frame.AsMemory(), cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Cancellation mid-frame may have left a partial frame on the wire; the stream
                // cannot be resynchronised, so the connection is closed.
                AbortConnection(new ChrixConnectionClosedException(
                    "a request write was cancelled mid-frame; the control connection is closed"));
                throw;
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException)
            {
                var closed = new ChrixConnectionClosedException("chrix connection lost while sending a request", ex);
                AbortConnection(closed);
                throw closed;
            }
        }
        finally
        {
            _writeLock.Release();
        }
    }

    private async Task HandshakeAsync(CancellationToken cancellationToken)
    {
        var parameters = JsonSerializer.SerializeToElement(new Dictionary<string, object?> { ["major"] = MachineWire.ProtocolMajor });
        var result = await CallCoreAsync("initialize", parameters, cancellationToken).ConfigureAwait(false);

        if (!result.TryGetProperty("major", out var majorElement)
            || majorElement.ValueKind != JsonValueKind.Number
            || !majorElement.TryGetInt32(out int major)
            || major != MachineWire.ProtocolMajor)
        {
            throw new ChrixProtocolException($"initialize result must report protocol major {MachineWire.ProtocolMajor}");
        }

        if (!result.TryGetProperty("capabilities", out var capabilitiesElement)
            || capabilitiesElement.ValueKind != JsonValueKind.Array)
        {
            throw new ChrixProtocolException("initialize result must carry a capabilities array");
        }

        var set = new HashSet<string>(StringComparer.Ordinal);
        foreach (var capability in capabilitiesElement.EnumerateArray())
        {
            if (capability.ValueKind != JsonValueKind.String)
            {
                throw new ChrixProtocolException("initialize capabilities must be strings");
            }

            var name = capability.GetString()!;
            if (name.Length is < 1 or > 128)
            {
                throw new ChrixProtocolException($"initialize capability name '{name}' is outside 1..128 characters");
            }

            if (!set.Add(name))
            {
                throw new ChrixProtocolException($"initialize capabilities repeat '{name}'");
            }
        }

        _capabilities = set.ToFrozenSet(StringComparer.Ordinal);
    }

    private async Task ReadLoopAsync()
    {
        var header = new byte[MachineWire.HeaderBytes];
        try
        {
            while (true)
            {
                var token = _lifetimeCts.Token;
                int headerRead = await ReadExactAsync(_pipe, header, token).ConfigureAwait(false);
                if (headerRead == 0)
                {
                    AbortConnection(new ChrixConnectionClosedException("chrix connection closed by peer"));
                    return;
                }

                if (headerRead < header.Length)
                {
                    throw new ChrixProtocolException($"truncated frame header ({headerRead} of {header.Length} bytes)");
                }

                uint length = MachineWire.ReadLength(header);
                if (length < MachineWire.MinFrameBytes)
                {
                    throw new ChrixProtocolException($"frame length {length} is below minFrameBytes {MachineWire.MinFrameBytes}");
                }

                if (length > MachineWire.MaxFrameBytes)
                {
                    throw new ChrixProtocolException($"frame length {length} exceeds maxFrameBytes {MachineWire.MaxFrameBytes}");
                }

                var payload = new byte[length];
                int payloadRead = await ReadExactAsync(_pipe, payload, token).ConfigureAwait(false);
                if (payloadRead < payload.Length)
                {
                    throw new ChrixProtocolException($"truncated frame payload ({payloadRead} of {payload.Length} bytes)");
                }

                HandleFrame(payload);
            }
        }
        catch (OperationCanceledException) when (_lifetimeCts.IsCancellationRequested)
        {
            // Dispose/abort path: pending calls were already failed.
        }
        catch (ChrixProtocolException ex)
        {
            AbortConnection(ex);
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException)
        {
            AbortConnection(new ChrixConnectionClosedException("chrix connection lost", ex));
        }
        catch (Exception ex)
        {
            AbortConnection(new ChrixProtocolException("unexpected control loop failure: " + ex.Message, ex));
        }
    }

    private void HandleFrame(byte[] payload)
    {
        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(payload);
        }
        catch (JsonException ex)
        {
            throw new ChrixProtocolException("frame payload is not valid UTF-8 JSON: " + ex.Message, ex);
        }

        using (document)
        {
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                throw new ChrixProtocolException("frame payload must be a JSON object; JSON-RPC batches are not accepted");
            }

            if (!root.TryGetProperty("jsonrpc", out var version)
                || version.ValueKind != JsonValueKind.String
                || version.GetString() != "2.0")
            {
                throw new ChrixProtocolException("frame is missing \"jsonrpc\":\"2.0\"");
            }

            bool hasId = root.TryGetProperty("id", out var idElement);
            bool hasMethod = root.TryGetProperty("method", out var methodElement);
            bool hasResult = root.TryGetProperty("result", out var resultElement);
            bool hasError = root.TryGetProperty("error", out var errorElement);

            if (!hasId)
            {
                if (!hasMethod || hasResult || hasError)
                {
                    throw new ChrixProtocolException("frame is neither a response nor a notification");
                }

                if (methodElement.ValueKind != JsonValueKind.String || methodElement.GetString() is not { Length: > 0 } methodName)
                {
                    throw new ChrixProtocolException("notification method must be a non-empty string");
                }

                JsonElement parameters;
                if (root.TryGetProperty("params", out var paramsElement))
                {
                    if (paramsElement.ValueKind != JsonValueKind.Object)
                    {
                        throw new ChrixProtocolException("notification params must be a JSON object");
                    }

                    parameters = paramsElement.Clone();
                }
                else
                {
                    parameters = EmptyObject;
                }

                _notifications.Writer.TryWrite(new NotificationMessage(methodName, parameters));
                return;
            }

            if (hasMethod)
            {
                throw new ChrixProtocolException("a JSON-RPC response must not carry a method");
            }

            if (hasResult == hasError)
            {
                throw new ChrixProtocolException("a JSON-RPC response must carry exactly one of result or error");
            }

            if (idElement.ValueKind != JsonValueKind.Number || !idElement.TryGetInt64(out long id))
            {
                throw new ChrixProtocolException("response id must be a JSON integer matching a pending request");
            }

            if (hasError)
            {
                if (errorElement.ValueKind != JsonValueKind.Object)
                {
                    throw new ChrixProtocolException("response error must be an object");
                }

                if (!errorElement.TryGetProperty("code", out var codeElement)
                    || codeElement.ValueKind != JsonValueKind.Number
                    || !codeElement.TryGetInt32(out int code))
                {
                    throw new ChrixProtocolException("error.code must be a 32-bit integer");
                }

                if (!errorElement.TryGetProperty("message", out var messageElement)
                    || messageElement.ValueKind != JsonValueKind.String)
                {
                    throw new ChrixProtocolException("error.message must be a string");
                }

                var message = messageElement.GetString()!;
                if (message.Length == 0)
                {
                    throw new ChrixProtocolException("error.message must be non-empty");
                }

                JsonElement? data = errorElement.TryGetProperty("data", out var dataElement) ? dataElement.Clone() : null;
                CompleteResponse(id, default, new ChrixRpcException(code, message, data));
                return;
            }

            if (resultElement.ValueKind != JsonValueKind.Object)
            {
                throw new ChrixProtocolException("response result must be a JSON object");
            }

            CompleteResponse(id, resultElement.Clone(), null);
        }
    }

    private void CompleteResponse(long id, JsonElement result, ChrixRpcException? error)
    {
        TaskCompletionSource<JsonElement>? completion;
        lock (_gate)
        {
            if (_pending.Remove(id, out var pending))
            {
                completion = pending;
            }
            else if (_abandoned.Remove(id))
            {
                // Late response for a cancelled call: drop it, the connection stays healthy.
                return;
            }
            else
            {
                throw new ChrixProtocolException($"response id {id} does not match any pending request");
            }
        }

        if (error is not null)
        {
            completion.TrySetException(error);
        }
        else
        {
            completion.TrySetResult(result);
        }
    }

    private async Task NotifyLoopAsync()
    {
        try
        {
            var reader = _notifications.Reader;
            while (await reader.WaitToReadAsync(_notifyCts.Token).ConfigureAwait(false))
            {
                while (reader.TryRead(out var message))
                {
                    var handlers = Notification;
                    if (handlers is null)
                    {
                        continue;
                    }

                    foreach (var handler in handlers.GetInvocationList())
                    {
                        try
                        {
                            ((Action<string, JsonElement>)handler)(message.Method, message.Parameters);
                        }
                        catch (Exception)
                        {
                            // A subscriber must not break notification delivery or the client.
                        }
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    private async Task<NamedPipeClientStream> ConnectDataPipeAsync(string pipeName, bool upload, CancellationToken cancellationToken)
    {
        var pipe = new NamedPipeClientStream(
            ".",
            pipeName,
            upload ? PipeDirection.Out : PipeDirection.In,
            LocalPipePeer.Options,
            TokenImpersonationLevel.Identification);
        try
        {
            await pipe.ConnectAsync(StreamConnectTimeoutMs, cancellationToken).ConfigureAwait(false);
            LocalPipePeer.Verify(pipe);
            return pipe;
        }
        catch (TimeoutException ex)
        {
            pipe.Dispose();
            throw new TimeoutException($"Timed out connecting to the raw data pipe '{pipeName}'", ex);
        }
        catch
        {
            pipe.Dispose();
            throw;
        }
    }

    private async Task BestEffortCloseStreamAsync(string streamId)
    {
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            await CallAsync("stream.close", new Dictionary<string, object?> { ["streamId"] = streamId }, cts.Token).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // The reservation may already be connected/expired or the connection may be gone.
        }
    }

    private static async ValueTask<int> ReadExactAsync(Stream stream, Memory<byte> buffer, CancellationToken cancellationToken)
    {
        int total = 0;
        while (total < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer[total..], cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            total += read;
        }

        return total;
    }

    private static JsonElement? SerializeParameters(object? parameters)
    {
        switch (parameters)
        {
            case null:
                return null;
            case JsonElement element:
                if (element.ValueKind is JsonValueKind.Undefined or JsonValueKind.Null)
                {
                    return null;
                }

                if (element.ValueKind != JsonValueKind.Object)
                {
                    throw new ArgumentException("parameters must be a JSON object (by-name params)", nameof(parameters));
                }

                return element;
            default:
                JsonElement serialized;
                try
                {
                    serialized = JsonSerializer.SerializeToElement(parameters, parameters.GetType(), ParameterJsonOptions);
                }
                catch (Exception ex) when (ex is JsonException or NotSupportedException or InvalidOperationException)
                {
                    throw new ArgumentException("parameters could not be serialized as a JSON object: " + ex.Message, nameof(parameters), ex);
                }

                if (serialized.ValueKind != JsonValueKind.Object)
                {
                    throw new ArgumentException("parameters must serialize to a JSON object (by-name params)", nameof(parameters));
                }

                return serialized;
        }
    }

    private static byte[] BuildRequestFrame(long id, string method, JsonElement? parameters)
    {
        using var buffer = new MemoryStream();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteString("jsonrpc", "2.0");
            writer.WriteNumber("id", id);
            writer.WriteString("method", method);
            if (parameters is { } p)
            {
                writer.WritePropertyName("params");
                p.WriteTo(writer);
            }

            writer.WriteEndObject();
        }

        var payload = buffer.GetBuffer().AsSpan(0, (int)buffer.Length);
        if (payload.Length < MachineWire.MinFrameBytes || payload.Length > MachineWire.MaxFrameBytes)
        {
            throw new ArgumentException(
                $"request frame is {payload.Length} bytes; the frame limit is {MachineWire.MaxFrameBytes} bytes. Use a raw stream for bulk data.");
        }

        return MachineWire.EncodeFrame(payload);
    }

    private static ChrixRpcException Unsupported(string[] missing)
    {
        var data = JsonSerializer.SerializeToElement(new Dictionary<string, object?> { ["missing"] = missing });
        return new ChrixRpcException(
            CapabilityGates.UnsupportedCode,
            "Unsupported capability: " + string.Join(", ", missing),
            data);
    }

    private readonly record struct NotificationMessage(string Method, JsonElement Parameters);
}
