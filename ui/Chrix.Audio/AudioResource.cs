// SPDX-License-Identifier: GPL-2.0-or-later
namespace Chrix.Audio;

// Private CHRX worker resource namespace: 18-24 live, 25 Wayland, 26 Docker, 27 telemetry, 28 audio.
// The opcode and availability byte are allocated by the shared worker owner; the worker-side
// twin of these constants lives in native/g3/managed/AudioResource.cs.
public enum AudioResourceCommand : uint { Open = 1, Frame = 2, Close = 3, IsOpen = 4 }

public static class AudioResource
{
    public const ushort Op = 28;
    public const int AvailabilityIndex = 25;
    public const uint Open = 1, Frame = 2, Close = 3, IsOpen = 4, ReadReply = 5;
    public const byte Keep = 0, Reset = 1, ReplyThenReset = 2, Deferred = 3;

    // The CHRX header supplies the verified resource session. Off and size are the
    // device's stream token and command. The payload only carries the AUD1 frame.
    public static bool Valid(ulong stream, uint command, int length) => stream != 0 && (command switch
    {
        Frame => length is >= Wire.HeaderBytes and <= Wire.MaxFrame,
        Open or Close or IsOpen or ReadReply => length == 0,
        _ => false
    });
}

public sealed class AudioResourcePort(AudioEndpoint endpoint, Guid resourceSession)
{
    public const int MaxFrameBytes = Wire.MaxFrame;

    // CHRX off=stream, size=command, body=unprefixed AUD1 frame for Frame only.
    // The broker supplies resourceSession from the owning ResourceSession, not the payload.
    public byte[] Dispatch(ulong stream, uint command, ReadOnlySpan<byte> body)
    {
        if (stream == 0 || body.Length > MaxFrameBytes || (command != (uint)AudioResourceCommand.Frame && !body.IsEmpty))
            throw new ArgumentException("Invalid private audio resource request.");
        switch ((AudioResourceCommand)command)
        {
            case AudioResourceCommand.Open: return [endpoint.Open(resourceSession, stream) ? (byte)1 : (byte)0];
            case AudioResourceCommand.IsOpen: return [endpoint.IsOpen(resourceSession, stream) ? (byte)1 : (byte)0];
            case AudioResourceCommand.Close: endpoint.Close(resourceSession, stream); return [];
            case AudioResourceCommand.Frame:
                var reply = endpoint.Exchange(resourceSession, stream, body);
                var result = new byte[1 + reply.Payload.Length];
                result[0] = (byte)reply.Action;
                reply.Payload.CopyTo(result, 1);
                return result;
            default: throw new ArgumentException("Unknown private audio resource command.", nameof(command));
        }
    }
}
