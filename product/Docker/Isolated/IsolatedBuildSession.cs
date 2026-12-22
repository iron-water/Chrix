// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Text.Json;

namespace Chrix.Product;

internal sealed partial class IsolatedService
{
    // Guest bridge frames travel inside the private broker stream. Only Data is sent to Docker.
    const byte ArtifactData = 1, ArtifactStart = 2, BridgeExit = 3, Data = 5, End = 6, Commit = 7;

    async Task BuildSession(IsolatedWire wire, IsolatedRequest request, IsolatedRoute route, CancellationToken ct)
    {
        if (!request.IsUpgrade("h2c")) throw IsolatedFault.Bad("BuildKit requires an h2c upgrade");
        if (!BuildKitSessions) throw IsolatedFault.Unsupported("verified Docker BuildKit session driver unavailable");
        bool session = route.Id == "buildSession";
        string[] args = session ? [BuildSessionHeaders(request)] : [];
        var builder = status.BuildKitMachine ?? throw IsolatedFault.Unavailable("verified BuildKit placement unavailable");
        // Reuse the exact machine admitted by the startup probe, and complete
        // the HTTP handoff before initializing the guest stream. Both Buildx
        // and gRPC impose short dial deadlines. Buffered input survives this handoff.
        await wire.Headers(101, null, null, false, ct, upgrade: "h2c");
        wire.CloseAfterReply();
        IsolatedGuestChannel bridge;
        try
        {
            bridge = await IsolatedGuestChannel.Open(builder, session ? "buildkit-session" : "buildkit-control", args, ct);
        }
        catch (Exception e) when (e is IsolatedFault or IOException)
        {
            if (!ct.IsCancellationRequested) Console.Error.WriteLine($"[docker-isolated] BuildKit bridge setup failed: {e.Message}");
            throw;
        }
        await using var channel = bridge;
        using var abort = CancellationTokenSource.CreateLinkedTokenSource(ct);
        using var sendGate = new SemaphoreSlim(1, 1);
        async ValueTask Send(byte kind, ReadOnlyMemory<byte> payload, CancellationToken cancel)
        {
            byte[] frame = new byte[payload.Length + 5];
            frame[0] = kind;
            BinaryPrimitives.WriteInt32BigEndian(frame.AsSpan(1), payload.Length);
            payload.CopyTo(frame.AsMemory(5));
            await sendGate.WaitAsync(cancel);
            try { await channel.Write(frame, cancel); }
            finally { sendGate.Release(); }
        }
        var inbound = wire.PumpInput((bytes, cancel) => Send(Data, bytes, cancel),
            cancel => Send(End, ReadOnlyMemory<byte>.Empty, cancel), abort.Token);
        var outbound = RelayBuildOutput(wire, channel, session, Send, abort.Token);
        try
        {
            var first = await Task.WhenAny(inbound, outbound);
            await first;
            if (first == inbound) await outbound;
        }
        catch (Exception e) when (!ct.IsCancellationRequested && (e is IOException or OperationCanceledException))
        {
            Console.Error.WriteLine($"[docker-isolated] BuildKit {(session ? "session" : "control")} relay ended: {e.GetBaseException().Message}");
            throw;
        }
        finally
        {
            await abort.CancelAsync();
            try { await Task.WhenAll(inbound, outbound); }
            catch (Exception e) when (e is IOException or OperationCanceledException) { }
        }
    }

    internal static string BuildSessionHeaders(IsolatedRequest request)
    {
        // The guest forwards these fields as HTTP/2 metadata, whose names are lowercase.
        const string prefix = "x-docker-expose-session-";
        string id = request.Header(prefix + "uuid");
        string[] methods = request.SessionMethods ?? [];
        if (id.Length is < 1 or > 128 || !id.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_') ||
            methods.Length == 0 || methods.Any(method => method.Length is < 3 or > 256 || method[0] != '/' ||
                method.Count(c => c == '/') != 2 || method.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('.' or '_' or '/'))))
            throw IsolatedFault.Bad("invalid BuildKit session metadata");
        var headers = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase)
        {
            [prefix + "uuid"] = [id],
            [IsolatedRequest.SessionMethod] = methods,
        };
        foreach (string key in new[] { prefix + "name", prefix + "sharedkey", prefix + "sharedkey-encoded" })
            if (request.Headers.TryGetValue(key, out string? value)) headers[key] = [value];
        return JsonSerializer.Serialize(headers);
    }

    async Task RelayBuildOutput(IsolatedWire wire, IsolatedGuestChannel channel, bool session,
        Func<byte, ReadOnlyMemory<byte>, CancellationToken, ValueTask> send, CancellationToken ct)
    {
        string? path = null;
        FileStream? archive = null;
        string[] tags = [];
        long length = 0;
        try
        {
            while (true)
            {
                var (kind, bytes) = await channel.Frame(ct);
                switch (kind)
                {
                    case Data:
                        await wire.Write(bytes, ct);
                        break;
                    case ArtifactStart when !session && archive == null:
                        tags = JsonSerializer.Deserialize<string[]>(bytes) ?? throw new IOException("invalid BuildKit artifact metadata");
                        path = images.Temporary();
                        archive = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 32768, FileOptions.Asynchronous);
                        length = 0;
                        break;
                    case ArtifactData when archive != null:
                        if ((length += bytes.Length) > IsolatedBody.Limit) throw new IOException("BuildKit image exceeds store limit");
                        await archive.WriteAsync(bytes, ct);
                        break;
                    case End when archive != null && bytes.Length == 0:
                        await archive.DisposeAsync();
                        archive = null;
                        byte[] reply = [];
                        try
                        {
                            if (length == 0) throw IsolatedFault.Bad("empty BuildKit image");
                            var image = await PublishBuildImage(path!, Arch, tags, ct);
                            reply = JsonSerializer.SerializeToUtf8Bytes(new { manifest = image.Digest, config = image.ConfigDigest });
                        }
                        catch (Exception e) when (e is IOException or InvalidDataException or IsolatedFault or JsonException)
                        { Console.Error.WriteLine("[docker-isolated] BuildKit artifact rejected: " + e.GetType().Name); }
                        File.Delete(path!);
                        path = null;
                        await send(Commit, reply, ct);
                        break;
                    case BridgeExit when archive == null:
                        int code = BinaryPrimitives.ReadInt32BigEndian(bytes);
                        if (code == 0) return;
                        Console.Error.WriteLine($"[docker-isolated] BuildKit {(session ? "session" : "control")} ended with status {code}");
                        throw new IOException("private BuildKit bridge failed");
                    default:
                        throw new IOException("invalid or failed private BuildKit stream");
                }
            }
        }
        finally
        {
            if (archive != null) await archive.DisposeAsync();
            if (path != null) File.Delete(path);
        }
    }

    async Task<IsolatedImage> PublishBuildImage(string path, string arch, string[] names, CancellationToken ct)
    {
        if (names.Length > 64 || names.Any(string.IsNullOrEmpty)) throw IsolatedFault.Bad("invalid BuildKit image references");
        var tags = names.Select(n => IsolatedReference.Parse(n)).ToArray();
        if (tags.Any(n => n.ByDigest)) throw IsolatedFault.Bad("invalid BuildKit image tag");
        var result = await images.Load(path, arch, ct);
        if (result.Length != 1) throw IsolatedFault.Bad("unexpected BuildKit artifact platform count");
        var image = result[0].Image;
        return await Locked(ct, () =>
        {
            CatalogImage(image, tags.Select(n => n.Name));
            Emit("image", "build", image.ConfigDigest, new());
            return image;
        });
    }
}
