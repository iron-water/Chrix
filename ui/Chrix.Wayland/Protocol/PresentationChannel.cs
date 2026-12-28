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
    internal const uint SectionPoll = 8, SectionPixels = 9;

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
        SectionPoll => stream != 0 && length == Wire.HeaderBytes,
        SectionPixels => stream != 0 && length == PixelSection.Prefix,
        _ => false
    };

    internal static bool Retired(uint command, byte[] reply) => command switch
    {
        (uint)WaylandResourceCommand.Close => true,
        (uint)WaylandResourceCommand.IsOpen => reply is [0],
        (uint)WaylandResourceCommand.Frame or SectionPixels or SectionPoll => reply is [1] or [2, ..],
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
    public static async Task ServeAsync(WaylandEndpoint endpoint, Guid session, string pipeName, CancellationToken cancellation,
        Guid pixelSection = default)
    {
        SectionReader? section = null;
        try
        {
            using var pipe = new NamedPipeServerStream(pipeName, PipeDirection.InOut, 1,
                PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly | PipeOptions.FirstPipeInstance);
            await pipe.WaitForConnectionAsync(cancellation).ConfigureAwait(false);
            if (PixelSection.Open(pixelSection, writer: false) is { } view)
            {
                section = new SectionReader(view);
                endpoint.SetSection(section);
            }
            var port = new WaylandResourcePort(endpoint, session);
            while (endpoint.GetState().Attached)
            {
                byte[] frame = await WaylandPresentationChannel.ReadAsync(pipe, WaylandPresentationChannel.MaxMessage, cancellation).ConfigureAwait(false);
                var (stream, command, body) = WaylandPresentationChannel.Decode(frame);
                byte[] reply;
                if (command == WaylandPresentationChannel.SectionPixels)
                {
                    if (section == null) throw new InvalidDataException("No pixel section.");
                    reply = section.Complete(port, stream, body.Span);
                }
                else if (command == WaylandPresentationChannel.SectionPoll)
                {
                    if (section == null || Wire.Decode(body.Span).Kind != RequestKind.Poll) throw new InvalidDataException("Invalid section poll.");
                    reply = port.Frame(stream, body.Span, null);
                    if (reply[0] == (byte)WaylandFlowAction.Keep)
                    {
                        // A poll sideband starts with a grant count, not a flow action.
                        reply = section.Poll(stream, reply);
                        await WaylandPresentationChannel.WriteAsync(pipe, reply, cancellation).ConfigureAwait(false);
                        continue;
                    }
                }
                else if (stream != 0) reply = port.Dispatch(stream, command, body.Span);
                else if (command == WaylandPresentationChannel.Status)
                {
                    var state = endpoint.GetState();
                    reply = new byte[section == null ? 15 : 31];
                    if (section != null) pixelSection.TryWriteBytes(reply.AsSpan(15));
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
                if (section != null && WaylandPresentationChannel.Retired(command, reply)) section.Retire(stream);
                await WaylandPresentationChannel.WriteAsync(pipe, reply, cancellation).ConfigureAwait(false);
            }
        }
        catch (Exception e) when (e is IOException or InvalidDataException or InvalidWire or OperationCanceledException or UnauthorizedAccessException) { }
        finally { endpoint.Revoke(); section?.Dispose(); }
    }
}

/// <summary>Used only by the broker's presentation task, outside CHRX and vCPU dispatch.</summary>
public sealed class WaylandPresentationClient(string pipeName, Guid pixelSection = default) : IDisposable
{
    SectionWriter? section = PixelSection.Open(pixelSection, writer: true) is { } view ? new SectionWriter(view) : null;
    bool negotiated;
    int exchanging;
    public long SectionBytes => section?.Bytes ?? 0;
    public bool SectionActive => negotiated && section != null;
    readonly NamedPipeClientStream pipe = new(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);

    public async Task ConnectAsync(CancellationToken cancellation)
    {
        await pipe.ConnectAsync(3000, cancellation).ConfigureAwait(false);
        if (section != null) await ReadStatusAsync(cancellation).ConfigureAwait(false);
    }

    public async Task<byte[]> ExchangeAsync(ulong stream, uint command, byte[] body, CancellationToken cancellation)
    {
        // A poll can release all previous destinations. Never permit another exchange
        // (including a pixel write) until its complete reply has been validated.
        if (Interlocked.CompareExchange(ref exchanging, 1, 0) != 0)
            throw new InvalidOperationException("Concurrent presentation exchange.");
        try
        {
            var reply = await SendAsync(stream, command, body, cancellation).ConfigureAwait(false);
            if (section != null && WaylandPresentationChannel.Retired(command, reply)) section.Retire(stream);
            return reply;
        }
        catch { Dispose(); throw; }
        finally { Volatile.Write(ref exchanging, 0); }
    }

    async Task<byte[]> SendAsync(ulong stream, uint command, byte[] body, CancellationToken cancellation)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        deadline.CancelAfter(TimeSpan.FromSeconds(1));
        if (command is WaylandPresentationChannel.SectionPoll or WaylandPresentationChannel.SectionPixels)
            throw new InvalidDataException("Section commands are reserved for the presentation transport.");
        Wire.Header header = default;
        int count = body.Length;
        if (SectionActive && stream != 0 && command == (uint)WaylandResourceCommand.Frame)
        {
            try { header = Wire.Decode(body); }
            catch (InvalidWire) { } // Forward unchanged to the normal flow reset path.
            if (header.Kind == RequestKind.Poll) command = WaylandPresentationChannel.SectionPoll;
            else if (header.Kind != 0 && section!.TryWrite(stream, header, body))
            {
                command = WaylandPresentationChannel.SectionPixels;
                count = PixelSection.Prefix;
            }
        }
        byte[] frame = WaylandPresentationChannel.Encode(stream, command, body.AsSpan(0, count));
        await WaylandPresentationChannel.WriteAsync(pipe, frame, deadline.Token).ConfigureAwait(false);
        bool poll = command == WaylandPresentationChannel.SectionPoll;
        byte[] packet = await WaylandPresentationChannel.ReadAsync(pipe, poll ? PixelSection.MaxPoll : Wire.MaxFrame + 1, deadline.Token).ConfigureAwait(false);
        if (!poll || packet is [(byte)WaylandFlowAction.Reset] || header.Seq == uint.MaxValue && packet is [(byte)WaylandFlowAction.ReplyThenReset, ..])
            return packet;
        try { return section!.Poll(stream, header, packet); }
        catch (InvalidWire) { throw new InvalidDataException("Invalid section grants."); }
    }

    public async Task<WaylandSessionStatus> ReadStatusAsync(CancellationToken cancellation)
    {
        byte[] reply = await ExchangeAsync(0, WaylandPresentationChannel.Status, [], cancellation).ConfigureAwait(false);
        if (reply.Length is not (15 or 31) || reply[0] > 1 || reply[1] > 1 || reply[2] > 1 ||
            reply.Length == 31 && (section == null || new Guid(reply.AsSpan(15)) != pixelSection) ||
            negotiated && SectionActive != (reply.Length == 31))
            throw new InvalidDataException("Invalid presentation status.");
        if (!negotiated)
        {
            if (reply.Length == 15) { section?.Dispose(); section = null; }
            else section!.CloseName();
            negotiated = true;
        }
        return new(reply[0] != 0, reply[1] != 0, reply[2] != 0,
            BinaryPrimitives.ReadUInt32LittleEndian(reply.AsSpan(3)), BinaryPrimitives.ReadUInt64LittleEndian(reply.AsSpan(7)));
    }

    public void Dispose() { pipe.Dispose(); section?.Dispose(); }
}
