// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.IO.Pipes;

namespace Chrix.Wayland;

/// <summary>Private current-user transport between one broker run and one trusted presenter.</summary>
public static class WaylandPresentationChannel
{
    const uint Magic = 0x37585043; // CPX7
    const int Header = 20;
    internal const int MaxMessage = Wire.MaxFrame + Header;
    public const uint Park = 5, Resume = 6, Status = 7;

    public static string Name(string instanceId, string runId, Guid lease)
    {
        if (!IsIdentity(instanceId) || !IsIdentity(runId) || lease == Guid.Empty)
            throw new ArgumentException("Invalid Wayland presentation identity.");
        return $"chrix-wayland-{instanceId}-{runId}-{lease:N}";
    }

    public static bool IsIdentity(string? value) => value is { Length: 32 } && value.Any(c => c != '0') &&
        value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');

    static bool Valid(ulong stream, uint command, int length) => command switch
    {
        (uint)WaylandResourceCommand.Frame => stream != 0 && length <= Wire.MaxFrame,
        >= (uint)WaylandResourceCommand.Open and <= (uint)WaylandResourceCommand.IsOpen => stream != 0 && length == 0,
        >= Park and <= Status => stream == 0 && length == 0,
        _ => false
    };

    internal static byte[] Encode(ulong stream, uint command, ReadOnlySpan<byte> body)
    {
        if (!Valid(stream, command, body.Length)) throw new InvalidDataException("Invalid presentation request.");
        byte[] frame = new byte[Header + body.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(frame, Magic);
        BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(4), 1);
        BinaryPrimitives.WriteUInt64LittleEndian(frame.AsSpan(8), stream);
        BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(16), command);
        body.CopyTo(frame.AsSpan(Header));
        return frame;
    }

    internal static (ulong Stream, uint Command, ReadOnlyMemory<byte> Body) Decode(byte[] frame)
    {
        if (frame.Length < Header || BinaryPrimitives.ReadUInt32LittleEndian(frame) != Magic ||
            BinaryPrimitives.ReadUInt32LittleEndian(frame.AsSpan(4)) != 1)
            throw new InvalidDataException("Invalid presentation header.");
        ulong stream = BinaryPrimitives.ReadUInt64LittleEndian(frame.AsSpan(8));
        uint command = BinaryPrimitives.ReadUInt32LittleEndian(frame.AsSpan(16));
        if (!Valid(stream, command, frame.Length - Header)) throw new InvalidDataException("Invalid presentation request.");
        return (stream, command, frame.AsMemory(Header));
    }

    internal static async Task<byte[]> ReadAsync(Stream pipe, int limit, CancellationToken cancellation)
    {
        byte[] prefix = new byte[4];
        await pipe.ReadExactlyAsync(prefix, cancellation).ConfigureAwait(false);
        uint length = BinaryPrimitives.ReadUInt32LittleEndian(prefix);
        if (length > limit) throw new InvalidDataException("Invalid presentation frame length.");
        byte[] data = new byte[(int)length];
        await pipe.ReadExactlyAsync(data, cancellation).ConfigureAwait(false);
        return data;
    }

    internal static async Task WriteAsync(Stream pipe, byte[] data, CancellationToken cancellation)
    {
        byte[] prefix = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(prefix, (uint)data.Length);
        await pipe.WriteAsync(prefix, cancellation).ConfigureAwait(false);
        if (data.Length != 0) await pipe.WriteAsync(data, cancellation).ConfigureAwait(false);
    }
}

/// <summary>One broker connection per lease. EOF retires the compositor and its windows.</summary>
public static class WaylandPresentationServer
{
    public static async Task ServeAsync(WaylandEndpoint endpoint, Guid session, string pipeName, CancellationToken cancellation)
    {
        try
        {
            using var pipe = new NamedPipeServerStream(pipeName, PipeDirection.InOut, 1,
                PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly | PipeOptions.FirstPipeInstance);
            await pipe.WaitForConnectionAsync(cancellation).ConfigureAwait(false);
            var port = new WaylandResourcePort(endpoint, session);
            while (endpoint.GetState().Attached)
            {
                byte[] frame = await WaylandPresentationChannel.ReadAsync(pipe, WaylandPresentationChannel.MaxMessage, cancellation).ConfigureAwait(false);
                var (stream, command, body) = WaylandPresentationChannel.Decode(frame);
                byte[] reply;
                if (stream != 0) reply = port.Dispatch(stream, command, body.Span);
                else if (command == WaylandPresentationChannel.Status)
                {
                    var state = endpoint.GetState();
                    reply = new byte[15];
                    reply[0] = state.Attached ? (byte)1 : (byte)0;
                    reply[1] = state.Parked ? (byte)1 : (byte)0;
                    reply[2] = state.Connected ? (byte)1 : (byte)0;
                    BinaryPrimitives.WriteUInt32LittleEndian(reply.AsSpan(3), state.FeatureBits);
                    BinaryPrimitives.WriteUInt64LittleEndian(reply.AsSpan(7), state.Epoch);
                }
                else
                {
                    endpoint.SetParked(command == WaylandPresentationChannel.Park);
                    reply = [1];
                }
                await WaylandPresentationChannel.WriteAsync(pipe, reply, cancellation).ConfigureAwait(false);
            }
        }
        catch (Exception e) when (e is IOException or InvalidDataException or OperationCanceledException or UnauthorizedAccessException) { }
        finally { endpoint.Revoke(); }
    }
}

/// <summary>Used only by the broker's presentation task, outside CHRX and vCPU dispatch.</summary>
public sealed class WaylandPresentationClient(string pipeName) : IDisposable
{
    readonly NamedPipeClientStream pipe = new(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);

    public Task ConnectAsync(CancellationToken cancellation) => pipe.ConnectAsync(3000, cancellation);

    public async Task<byte[]> ExchangeAsync(ulong stream, uint command, byte[] body, CancellationToken cancellation)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        deadline.CancelAfter(TimeSpan.FromSeconds(1));
        byte[] frame = WaylandPresentationChannel.Encode(stream, command, body);
        await WaylandPresentationChannel.WriteAsync(pipe, frame, deadline.Token).ConfigureAwait(false);
        return await WaylandPresentationChannel.ReadAsync(pipe, Wire.MaxFrame + 1, deadline.Token).ConfigureAwait(false);
    }

    public async Task<WaylandSessionStatus> ReadStatusAsync(CancellationToken cancellation)
    {
        byte[] reply = await ExchangeAsync(0, WaylandPresentationChannel.Status, [], cancellation).ConfigureAwait(false);
        if (reply.Length != 15 || reply[0] > 1 || reply[1] > 1 || reply[2] > 1)
            throw new InvalidDataException("Invalid presentation status.");
        return new(reply[0] != 0, reply[1] != 0, reply[2] != 0,
            BinaryPrimitives.ReadUInt32LittleEndian(reply.AsSpan(3)), BinaryPrimitives.ReadUInt64LittleEndian(reply.AsSpan(7)));
    }

    public void Dispose() => pipe.Dispose();
}
