// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.IO.Pipes;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Chrix.Sdk.Tests;

internal sealed record ScriptedRequest(long Id, string Method, JsonElement Parameters, string RawJson);

/// <summary>
/// One server-side connection of a <see cref="ScriptedServer"/>: reads client frames and writes
/// arbitrary raw bytes / frames, including deliberately malformed ones for framing tests.
/// </summary>
internal sealed class ScriptedConnection
{
    private readonly Stream _stream;
    private readonly CancellationToken _ct;

    public ScriptedConnection(Stream stream, CancellationToken ct)
    {
        _stream = stream;
        _ct = ct;
    }

    public bool ClientClosed { get; private set; }

    public bool ServerClosed { get; private set; }

    public static byte[] Frame(ReadOnlySpan<byte> payload)
    {
        var frame = new byte[4 + payload.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(0, 4), (uint)payload.Length);
        payload.CopyTo(frame.AsSpan(4));
        return frame;
    }

    public static byte[] Frame(string json) => Frame(Encoding.UTF8.GetBytes(json));

    public async Task<byte[]?> ReadFrameAsync()
    {
        var header = new byte[4];
        int read = await ReadExactAsync(header).ConfigureAwait(false);
        if (read == 0)
        {
            ClientClosed = true;
            return null;
        }

        if (read < 4)
        {
            throw new TestFailure("client sent a truncated frame header");
        }

        uint length = BinaryPrimitives.ReadUInt32LittleEndian(header);
        if (length is < 1 or > 262144)
        {
            throw new TestFailure($"client frame length {length} is outside 1..262144");
        }

        var payload = new byte[length];
        int got = await ReadExactAsync(payload).ConfigureAwait(false);
        if (got < length)
        {
            throw new TestFailure("client sent a truncated frame payload");
        }

        return payload;
    }

    private async Task<int> ReadExactAsync(Memory<byte> buffer)
    {
        int total = 0;
        while (total < buffer.Length)
        {
            int read;
            try
            {
                read = await _stream.ReadAsync(buffer[total..], _ct).ConfigureAwait(false);
            }
            catch (IOException)
            {
                return total;
            }
            catch (ObjectDisposedException)
            {
                return total;
            }

            if (read == 0)
            {
                break;
            }

            total += read;
        }

        return total;
    }

    public async Task<ScriptedRequest?> ReadRequestAsync()
    {
        var payload = await ReadFrameAsync().ConfigureAwait(false);
        if (payload is null)
        {
            return null;
        }

        var raw = Encoding.UTF8.GetString(payload);
        using var document = JsonDocument.Parse(payload);
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
        {
            throw new TestFailure("client frame is not a JSON object");
        }

        if (!root.TryGetProperty("jsonrpc", out var version) || version.ValueKind != JsonValueKind.String || version.GetString() != "2.0")
        {
            throw new TestFailure("client frame is missing jsonrpc 2.0");
        }

        if (!root.TryGetProperty("id", out var idElement) || idElement.ValueKind != JsonValueKind.Number || !idElement.TryGetInt64(out long id))
        {
            throw new TestFailure("client request must carry a numeric id");
        }

        if (!root.TryGetProperty("method", out var methodElement) || methodElement.ValueKind != JsonValueKind.String)
        {
            throw new TestFailure("client request must carry a method");
        }

        var parameters = root.TryGetProperty("params", out var paramsElement)
            ? paramsElement.Clone()
            : JsonDocument.Parse("{}").RootElement.Clone();
        return new ScriptedRequest(id, methodElement.GetString()!, parameters, raw);
    }

    public async Task<long> HandshakeAsync(params string[] capabilities)
    {
        var request = await ReadRequestAsync().ConfigureAwait(false) ?? throw new TestFailure("client closed before initialize");
        if (request.Method != "initialize")
        {
            throw new TestFailure($"first request must be initialize, got {request.Method}");
        }

        if (!request.Parameters.TryGetProperty("major", out var major) || major.ValueKind != JsonValueKind.Number || major.GetInt32() != 1)
        {
            throw new TestFailure("initialize params.major must be 1");
        }

        var caps = string.Join(",", capabilities.Select(c => JsonSerializer.Serialize(c)));
        await SendResultAsync(request.Id, $"{{\"major\":1,\"capabilities\":[{caps}]}}").ConfigureAwait(false);
        return request.Id;
    }

    public async Task WriteRawAsync(ReadOnlyMemory<byte> bytes)
    {
        try
        {
            await _stream.WriteAsync(bytes, _ct).ConfigureAwait(false);
        }
        catch (IOException)
        {
            ServerClosed = true;
            throw;
        }
        catch (ObjectDisposedException)
        {
            ServerClosed = true;
            throw;
        }
    }

    public Task WriteRawAsync(byte[] bytes) => WriteRawAsync(bytes.AsMemory());

    public Task SendFrameAsync(string json) => WriteRawAsync(Frame(json));

    public Task SendResultAsync(long id, string resultJson)
        => SendFrameAsync($"{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{resultJson}}}");

    public Task SendErrorAsync(long id, int code, string message, string? dataJson = null)
    {
        var encoded = JsonSerializer.Serialize(message);
        var error = dataJson is null
            ? $"{{\"code\":{code},\"message\":{encoded}}}"
            : $"{{\"code\":{code},\"message\":{encoded},\"data\":{dataJson}}}";
        return SendFrameAsync($"{{\"jsonrpc\":\"2.0\",\"id\":{id},\"error\":{error}}}");
    }

    public Task SendNotificationAsync(string method, string paramsJson)
        => SendFrameAsync($"{{\"jsonrpc\":\"2.0\",\"method\":{JsonSerializer.Serialize(method)},\"params\":{paramsJson}}}");

    public void CloseServerSide()
    {
        ServerClosed = true;
        try
        {
            _stream.Dispose();
        }
        catch (Exception)
        {
        }
    }

    /// <summary>Drain whatever the client still sends until it closes the pipe (true) or the timeout elapses (false).</summary>
    public async Task<bool> WaitForClientCloseAsync(int timeoutMs = 3000)
    {
        if (ServerClosed)
        {
            return false;
        }

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(_ct);
        cts.CancelAfter(timeoutMs);
        var buffer = new byte[4096];
        try
        {
            while (true)
            {
                int read = await _stream.ReadAsync(buffer.AsMemory(), cts.Token).ConfigureAwait(false);
                if (read == 0)
                {
                    ClientClosed = true;
                    return true;
                }
            }
        }
        catch (OperationCanceledException)
        {
            return false;
        }
        catch (IOException)
        {
            ClientClosed = true;
            return true;
        }
        catch (ObjectDisposedException)
        {
            ClientClosed = true;
            return true;
        }
    }
}

/// <summary>
/// In-process raw control-pipe server for deterministic framing tests. It speaks only what each
/// test scripts, so the client can be driven against split frames, coalesced frames, out-of-order
/// responses and deliberately malformed frames.
/// </summary>
internal sealed class ScriptedServer : IAsyncDisposable
{
    private readonly NamedPipeServerStream _server;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _task;
    private readonly Func<ScriptedConnection, Task> _handler;

    public ScriptedServer(Func<ScriptedConnection, Task> handler)
    {
        _handler = handler;
        Pipe = $"chrix-script-{Environment.ProcessId}-{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(5))}";
        _server = new NamedPipeServerStream(
            Pipe,
            PipeDirection.InOut,
            1,
            PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        _task = Task.Run(RunAsync);
    }

    public string Pipe { get; }

    public Exception? HandlerError { get; private set; }

    public bool ClientClosed { get; private set; }

    public Task Completion => _task;

    private async Task RunAsync()
    {
        try
        {
            await _server.WaitForConnectionAsync(_cts.Token).ConfigureAwait(false);
            var connection = new ScriptedConnection(_server, _cts.Token);
            try
            {
                await _handler(connection).ConfigureAwait(false);
                ClientClosed = connection.ClientClosed;
            }
            catch (Exception ex)
            {
                HandlerError = ex;
                try
                {
                    _server.Dispose();
                }
                catch (Exception)
                {
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (ObjectDisposedException)
        {
        }
        catch (IOException)
        {
        }
        catch (Exception ex)
        {
            HandlerError = ex;
        }
    }

    public async ValueTask DisposeAsync()
    {
        _cts.Cancel();
        try
        {
            await _task.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
        }
        catch (Exception)
        {
        }

        try
        {
            _server.Dispose();
        }
        catch (Exception)
        {
        }

        _cts.Dispose();
    }
}
