// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.IO.Pipes;

namespace Chrix.Audio;

/// <summary>Private current-user transport between one broker run and one trusted audio host.</summary>
public static class AudioPresentationChannel
{
    const uint Magic = 0x41585043; // CPXA ("A"udio "P"resentation "X"?) — distinct from CPX7 (Wayland)
    const int Header = 20;
    internal const int MaxMessage = Wire.MaxFrame + Header;
    public const uint Status = 7;

    public static string Name(string instanceId, string runId, Guid lease)
    {
        if (!IsIdentity(instanceId) || !IsIdentity(runId) || lease == Guid.Empty)
            throw new ArgumentException("Invalid audio presentation identity.");
        return $"chrix-audio-{instanceId}-{runId}-{lease:N}";
    }

    public static bool IsIdentity(string? value) => value is { Length: 32 } && value.Any(c => c != '0') &&
        value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');

    static bool Valid(ulong stream, uint command, int length) => command switch
    {
        (uint)AudioResourceCommand.Frame => stream != 0 && length is >= Wire.HeaderBytes and <= Wire.MaxFrame,
        (uint)AudioResourceCommand.Open or (uint)AudioResourceCommand.Close or (uint)AudioResourceCommand.IsOpen =>
            stream != 0 && length == 0,
        Status => stream == 0 && length == 0,
        _ => false
    };

    internal static byte[] Encode(ulong stream, uint command, ReadOnlySpan<byte> body)
    {
        if (!Valid(stream, command, body.Length)) throw new InvalidDataException("Invalid audio presentation request.");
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
            throw new InvalidDataException("Invalid audio presentation header.");
        ulong stream = BinaryPrimitives.ReadUInt64LittleEndian(frame.AsSpan(8));
        uint command = BinaryPrimitives.ReadUInt32LittleEndian(frame.AsSpan(16));
        if (!Valid(stream, command, frame.Length - Header)) throw new InvalidDataException("Invalid audio presentation request.");
        return (stream, command, frame.AsMemory(Header));
    }

    internal static async Task<byte[]> ReadAsync(Stream pipe, int limit, CancellationToken cancellation)
    {
        byte[] prefix = new byte[4];
        await pipe.ReadExactlyAsync(prefix, cancellation).ConfigureAwait(false);
        uint length = BinaryPrimitives.ReadUInt32LittleEndian(prefix);
        if (length > limit) throw new InvalidDataException("Invalid audio presentation frame length.");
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
        await pipe.FlushAsync(cancellation).ConfigureAwait(false);
    }

    internal static byte[] StatusBytes(AudioSessionStatus state)
    {
        byte[] reply = new byte[17];
        reply[0] = state.Attached ? (byte)1 : (byte)0;
        reply[1] = state.Connected ? (byte)1 : (byte)0;
        BinaryPrimitives.WriteUInt32LittleEndian(reply.AsSpan(2), state.FeatureBits);
        BinaryPrimitives.WriteUInt32LittleEndian(reply.AsSpan(6), state.Rate);
        BinaryPrimitives.WriteUInt16LittleEndian(reply.AsSpan(10), (ushort)state.Channels);
        BinaryPrimitives.WriteInt32LittleEndian(reply.AsSpan(12), state.QueuedRenderFrames);
        reply[16] = (byte)state.Caps;
        return reply;
    }

    internal static AudioSessionStatus ParseStatus(byte[] reply)
    {
        if (reply.Length != 17 || reply[0] > 1 || reply[1] > 1 || reply[16] > 3)
            throw new InvalidDataException("Invalid audio presentation status.");
        return new(reply[0] != 0, reply[1] != 0,
            BinaryPrimitives.ReadUInt32LittleEndian(reply.AsSpan(2)),
            BinaryPrimitives.ReadUInt32LittleEndian(reply.AsSpan(6)),
            BinaryPrimitives.ReadUInt16LittleEndian(reply.AsSpan(10)),
            BinaryPrimitives.ReadInt32LittleEndian(reply.AsSpan(12)), 0, (AudioDeviceCaps)reply[16]);
    }
}

/// <summary>One broker connection per lease. EOF retires the audio endpoint and its flows.</summary>
public static class AudioPresentationServer
{
    public static async Task ServeAsync(AudioEndpoint endpoint, Guid session, string pipeName, CancellationToken cancellation)
    {
        try
        {
            using var pipe = new NamedPipeServerStream(pipeName, PipeDirection.InOut, 1,
                PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly | PipeOptions.FirstPipeInstance);
            await pipe.WaitForConnectionAsync(cancellation).ConfigureAwait(false);
            var port = new AudioResourcePort(endpoint, session);
            while (endpoint.GetState().Attached)
            {
                byte[] frame = await AudioPresentationChannel.ReadAsync(pipe, AudioPresentationChannel.MaxMessage, cancellation).ConfigureAwait(false);
                var (stream, command, body) = AudioPresentationChannel.Decode(frame);
                byte[] reply;
                if (stream != 0) reply = port.Dispatch(stream, command, body.Span);
                else if (command == AudioPresentationChannel.Status) reply = AudioPresentationChannel.StatusBytes(endpoint.GetState());
                else throw new InvalidDataException("Unknown audio presentation command.");
                await AudioPresentationChannel.WriteAsync(pipe, reply, cancellation).ConfigureAwait(false);
            }
        }
        catch (Exception e) when (e is IOException or InvalidDataException or OperationCanceledException or UnauthorizedAccessException) { }
        finally { endpoint.Revoke(); }
    }
}

/// <summary>Used only by the broker's audio presentation task, outside CHRX and vCPU dispatch.</summary>
public sealed class AudioPresentationClient(string pipeName) : IDisposable
{
    readonly NamedPipeClientStream pipe = new(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);

    public Task ConnectAsync(CancellationToken cancellation) => pipe.ConnectAsync(3000, cancellation);

    public async Task<byte[]> ExchangeAsync(ulong stream, uint command, byte[] body, CancellationToken cancellation)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        deadline.CancelAfter(TimeSpan.FromSeconds(1));
        byte[] frame = AudioPresentationChannel.Encode(stream, command, body);
        await AudioPresentationChannel.WriteAsync(pipe, frame, deadline.Token).ConfigureAwait(false);
        return await AudioPresentationChannel.ReadAsync(pipe, Wire.MaxFrame + 1, deadline.Token).ConfigureAwait(false);
    }

    public async Task<AudioSessionStatus> ReadStatusAsync(CancellationToken cancellation)
    {
        byte[] reply = await ExchangeAsync(0, AudioPresentationChannel.Status, [], cancellation).ConfigureAwait(false);
        return AudioPresentationChannel.ParseStatus(reply);
    }

    public void Dispose() => pipe.Dispose();
}
