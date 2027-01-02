// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Chrix.Product.Tasks.Effects;

// Loopback-only mock receiver used by tests and local task-layer integration.
// Nothing in this file can reach a non-loopback address.
public sealed class LoopbackUploadReceiver : IAsyncDisposable
{
    public sealed record ReceivedUpload(string Id, string Digest, long Length, string Target, string Path, long ReceivedAt);

    readonly TcpListener listener;
    readonly CancellationTokenSource stop = new();
    readonly Task accept;
    readonly object gate = new();
    readonly List<ReceivedUpload> received = [];
    readonly List<string> rejects = [];
    readonly List<Task> handlers = [];
    string behavior = "accept";

    public string Name { get; }
    public string Path { get; }
    public int Port { get; }
    public string Host => "127.0.0.1";
    public int DelayMs { get; set; }
    public string Behavior
    {
        get => behavior;
        set => behavior = value is "accept" or "reject" or "dropAfterStore" or "dropBeforeStore"
            ? value : throw new ArgumentException($"unknown receiver behavior '{value}'", nameof(value));
    }

    public LoopbackUploadReceiver(string name = "loopback", string path = "/upload")
    {
        if (string.IsNullOrWhiteSpace(name) || name.Any(c => char.IsControl(c) || char.IsWhiteSpace(c)))
            throw new ArgumentException("receiver name must be a visible token", nameof(name));
        if (string.IsNullOrEmpty(path) || path[0] != '/')
            throw new ArgumentException("receiver path must start with '/'", nameof(path));
        Name = name;
        Path = path;
        listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        Port = ((IPEndPoint)listener.LocalEndpoint).Port;
        accept = Task.Run(AcceptAsync);
    }

    public JsonObject Target() => new() { ["name"] = Name, ["host"] = Host, ["port"] = Port, ["path"] = Path };

    public IReadOnlyList<ReceivedUpload> Received { get { lock (gate) return received.ToArray(); } }
    public IReadOnlyList<string> Rejects { get { lock (gate) return rejects.ToArray(); } }
    public int Deliveries(string id) { lock (gate) return received.Count(r => r.Id == id); }

    async Task AcceptAsync()
    {
        while (!stop.IsCancellationRequested)
        {
            TcpClient client;
            try { client = await listener.AcceptTcpClientAsync(stop.Token).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch (SocketException) { if (stop.IsCancellationRequested) break; continue; }
            var handler = Task.Run(() => HandleAsync(client));
            lock (gate) handlers.Add(handler);
        }
    }

    async Task HandleAsync(TcpClient client)
    {
        using (client)
        {
            try
            {
                NetworkStream stream = client.GetStream();
                byte[]? headLength = await ReadExactAsync(stream, 4, stop.Token).ConfigureAwait(false);
                if (headLength == null) return;
                int headerSize = BinaryPrimitives.ReadInt32LittleEndian(headLength);
                if (headerSize is <= 0 or > 65536) return;
                byte[]? headerBytes = await ReadExactAsync(stream, headerSize, stop.Token).ConfigureAwait(false);
                if (headerBytes == null) return;
                JsonObject? header = JsonNode.Parse(headerBytes) as JsonObject;
                byte[]? bodyLength = await ReadExactAsync(stream, 4, stop.Token).ConfigureAwait(false);
                if (bodyLength == null) return;
                int bodySize = BinaryPrimitives.ReadInt32LittleEndian(bodyLength);
                if (bodySize is < 0 or > 256 * 1024 * 1024) return;
                byte[]? body = await ReadExactAsync(stream, bodySize, stop.Token).ConfigureAwait(false);
                if (body == null) return;
                if (behavior == "dropBeforeStore") return;
                string id = header?["id"] is JsonValue idValue && idValue.TryGetValue(out string? parsedId) ? parsedId ?? "" : "";
                bool valid = header != null && id.Length > 0 &&
                    string.Equals(header["digest"]?.GetValue<string>(), EffectDigest.Of(body), StringComparison.Ordinal) &&
                    header["length"]?.GetValue<long>() == body.LongLength &&
                    string.Equals(header["path"]?.GetValue<string>(), Path, StringComparison.Ordinal) &&
                    string.Equals(header["target"]?.GetValue<string>(), Name, StringComparison.Ordinal) &&
                    string.Equals(header["kind"]?.GetValue<string>(), "upload", StringComparison.Ordinal);
                if (!valid)
                {
                    lock (gate) rejects.Add(id.Length > 0 ? id : "invalid");
                    await RespondAsync(stream, new JsonObject { ["status"] = "rejected", ["reason"] = "digest-or-target-mismatch" }).ConfigureAwait(false);
                    return;
                }
                if (behavior == "reject")
                {
                    lock (gate) rejects.Add(id);
                    await RespondAsync(stream, new JsonObject { ["status"] = "rejected", ["reason"] = "receiver-policy" }).ConfigureAwait(false);
                    return;
                }
                if (DelayMs > 0) await Task.Delay(DelayMs, stop.Token).ConfigureAwait(false);
                lock (gate)
                    received.Add(new ReceivedUpload(id, EffectDigest.Of(body), body.LongLength, Name, Path, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()));
                if (behavior == "dropAfterStore") return;
                await RespondAsync(stream, new JsonObject
                {
                    ["status"] = "delivered", ["id"] = id, ["receipt"] = "rcpt_" + Guid.NewGuid().ToString("N")[..16], ["bytes"] = body.LongLength,
                }).ConfigureAwait(false);
            }
            catch (Exception e) when (e is IOException or SocketException or OperationCanceledException or ObjectDisposedException or JsonException or InvalidOperationException)
            {
                // A client that vanished before completing the frame leaves nothing behind.
            }
        }
    }

    static async Task RespondAsync(NetworkStream stream, JsonObject response)
    {
        byte[] json = Encoding.UTF8.GetBytes(response.ToJsonString());
        byte[] frame = new byte[4 + json.Length];
        BinaryPrimitives.WriteInt32LittleEndian(frame, json.Length);
        json.CopyTo(frame, 4);
        await stream.WriteAsync(frame).ConfigureAwait(false);
        await stream.FlushAsync().ConfigureAwait(false);
    }

    static async Task<byte[]?> ReadExactAsync(NetworkStream stream, int count, CancellationToken cancel)
    {
        byte[] buffer = new byte[count];
        int got = 0;
        while (got < count)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(got, count - got), cancel).ConfigureAwait(false);
            if (read == 0) return null;
            got += read;
        }
        return buffer;
    }

    public async ValueTask DisposeAsync()
    {
        stop.Cancel();
        try { listener.Stop(); } catch (SocketException) { } catch (ObjectDisposedException) { }
        try { await accept.ConfigureAwait(false); } catch (OperationCanceledException) { }
        Task[] pending;
        lock (gate) pending = handlers.ToArray();
        try { await Task.WhenAll(pending).WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); }
        catch (TimeoutException) { }
        catch (OperationCanceledException) { }
        stop.Dispose();
    }
}

public sealed class LoopbackUploadTransport : IEffectTransport
{
    public async Task<EffectSendResult> SendAsync(EffectSendRequest request, CancellationToken cancel)
    {
        EffectTarget target = request.Target;
        if (!EffectTarget.IsLoopbackHost(target.Host)) return EffectSendResult.NotDelivered("non-loopback target refused");
        if (cancel.IsCancellationRequested) return EffectSendResult.NotDelivered("cancelled before connect");
        IPAddress address = string.Equals(target.Host, "localhost", StringComparison.OrdinalIgnoreCase)
            ? IPAddress.Loopback
            : IPAddress.TryParse(target.Host, out IPAddress? parsed) ? parsed : null!;
        if (address == null) return EffectSendResult.NotDelivered("invalid target address");
        using var client = new TcpClient();
        try { await client.ConnectAsync(address, target.Port, cancel).ConfigureAwait(false); }
        catch (OperationCanceledException) { return EffectSendResult.NotDelivered("cancelled before connect"); }
        catch (SocketException e) { return EffectSendResult.NotDelivered($"connect failed: {e.SocketErrorCode}"); }
        long contentWritten = 0;
        bool bodyStarted = false, contentComplete = false;
        try
        {
            NetworkStream stream = client.GetStream();
            byte[] header = Encoding.UTF8.GetBytes(new JsonObject
            {
                ["id"] = request.Id, ["kind"] = "upload", ["target"] = target.Name, ["path"] = target.Path,
                ["digest"] = request.Digest, ["length"] = request.Length,
            }.ToJsonString());
            byte[] headerLength = new byte[4];
            BinaryPrimitives.WriteInt32LittleEndian(headerLength, header.Length);
            await stream.WriteAsync(headerLength, cancel).ConfigureAwait(false);
            await stream.WriteAsync(header, cancel).ConfigureAwait(false);
            byte[] bodyLength = new byte[4];
            BinaryPrimitives.WriteInt32LittleEndian(bodyLength, checked((int)request.Content.Length));
            bodyStarted = true;
            await stream.WriteAsync(bodyLength, cancel).ConfigureAwait(false);
            ReadOnlyMemory<byte> content = request.Content;
            for (int offset = 0; offset < content.Length;)
            {
                int chunk = Math.Min(32 * 1024, content.Length - offset);
                await stream.WriteAsync(content.Slice(offset, chunk), cancel).ConfigureAwait(false);
                offset += chunk;
                contentWritten = offset;
            }
            contentComplete = true;
            byte[]? responseLength = await ReadExactAsync(stream, 4, cancel).ConfigureAwait(false)
                ?? throw new IOException("connection closed before response");
            int size = BinaryPrimitives.ReadInt32LittleEndian(responseLength);
            if (size is <= 0 or > 65536) throw new IOException("invalid response length");
            byte[]? responseBytes = await ReadExactAsync(stream, size, cancel).ConfigureAwait(false)
                ?? throw new IOException("truncated response");
            JsonObject? response = JsonNode.Parse(responseBytes) as JsonObject;
            string? status = response?["status"]?.GetValue<string>();
            if (status == "delivered") return EffectSendResult.Delivered(response?["receipt"]?.GetValue<string>(), contentWritten);
            if (status == "rejected") return EffectSendResult.NotDelivered(response?["reason"]?.GetValue<string>() ?? "rejected", contentWritten);
            return EffectSendResult.Unknown("unexpected receiver response", contentWritten);
        }
        catch (OperationCanceledException)
        {
            return bodyStarted || contentComplete
                ? EffectSendResult.Unknown("cancelled during send", contentWritten)
                : EffectSendResult.NotDelivered("cancelled before send", 0);
        }
        catch (IOException e)
        {
            return contentComplete
                ? EffectSendResult.Unknown("io: " + e.Message, contentWritten)
                : EffectSendResult.NotDelivered("io: " + e.Message, contentWritten);
        }
        catch (SocketException e)
        {
            return contentComplete
                ? EffectSendResult.Unknown("socket: " + e.SocketErrorCode, contentWritten)
                : EffectSendResult.NotDelivered("socket: " + e.SocketErrorCode, contentWritten);
        }
    }

    static async Task<byte[]?> ReadExactAsync(NetworkStream stream, int count, CancellationToken cancel)
    {
        byte[] buffer = new byte[count];
        int got = 0;
        while (got < count)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(got, count - got), cancel).ConfigureAwait(false);
            if (read == 0) return null;
            got += read;
        }
        return buffer;
    }
}
