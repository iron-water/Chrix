// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;

namespace Chrix.Audio;

public enum AudioStatus : ushort
{
    Ok = 0, VersionMismatch = 1, Denied = 2, Busy = 3, Limit = 4, Unsupported = 5,
    BadState = 6, BadBuffer = 7, Revoked = 8, Closed = 9, Unavailable = 10, Stopped = 11
}

public enum AudioRequestKind : ushort { Hello = 1, Play = 2, Poll = 3, Bye = 4 }
public enum AudioEventKind : ushort { CaptureData = 1, Stopped = 2 }

[Flags]
public enum AudioFeatures : uint { None = 0, Playback = 1, Capture = 2 }

[Flags]
public enum AudioDeviceCaps : uint { None = 0, Playback = 1, Capture = 2 }

/// <summary>Device-side answer action returned with every private resource reply.</summary>
public enum AudioFlowAction : byte { Keep = 0, Reset = 1, ReplyThenReset = 2, Deferred = 3 }

public readonly record struct AudioFlowReply(AudioFlowAction Action, byte[] Payload)
{
    internal static AudioFlowReply Reset => new(AudioFlowAction.Reset, []);
}

internal sealed class InvalidAudioWire : Exception;

internal readonly ref struct DecodedRequest
{
    internal readonly AudioRequestKind Kind;
    internal readonly ushort Major;
    internal readonly uint Seq;
    internal readonly ulong Epoch;
    internal readonly uint Rate;
    internal readonly ushort Channels;
    internal readonly ushort Format;
    internal readonly uint Features;
    internal readonly uint ChunkFrames;
    internal readonly ReadOnlySpan<byte> Pcm;
    internal DecodedRequest(AudioRequestKind kind, ushort major, uint seq, ulong epoch,
        uint rate = 0, ushort channels = 0, ushort format = 0, uint features = 0, uint chunkFrames = 0,
        ReadOnlySpan<byte> pcm = default)
    {
        Kind = kind; Major = major; Seq = seq; Epoch = epoch;
        Rate = rate; Channels = channels; Format = format; Features = features; ChunkFrames = chunkFrames; Pcm = pcm;
    }
}

internal readonly record struct AudioEvent(AudioEventKind Kind, byte[] Payload);

// audio-v1 wire codec. Mirrors api/audio-v1/wire.json and vectors.json; the vsock length
// prefix is owned by the device exactly like CWLD, so frames here carry no prefix.
public static class Wire
{
    public const ushort Major = 1, Reply = 32768;
    public const uint Magic = 0x31445541; // "AUD1"
    public const int HeaderBytes = 24, MaxFrame = 262140, ReplyFixed = 8, HelloReplyBytes = 28, EventHeader = 8;
    public const ushort FormatS16Le = 1;
    public const uint RateMin = 8000, RateMax = 96000;
    public const int ChannelsMax = 2;
    public const uint ChunkFramesMin = 256, ChunkFramesMax = 8192;
    public const int PlayBytesMax = 65536, PlayFramesMax = 16384;
    public const int CaptureBytesMax = 32768, CaptureFramesMax = 8192;
    public const uint RenderFramesMin = 4096, RenderFramesMax = 96000;
    public const int CaptureQueueFramesMax = 48000;
    public const int EventsPerReply = 4, FlowsPerLease = 4;
    public const int HelloTimeoutMs = 5000;

    internal static void Need(bool condition) { if (!condition) throw new InvalidAudioWire(); }

    internal static DecodedRequest DecodeRequest(ReadOnlySpan<byte> frame)
    {
        Need(frame.Length is >= HeaderBytes and <= MaxFrame);
        Need(BinaryPrimitives.ReadUInt32LittleEndian(frame) == Magic);
        ushort major = BinaryPrimitives.ReadUInt16LittleEndian(frame[4..]);
        ushort kind = BinaryPrimitives.ReadUInt16LittleEndian(frame[6..]);
        uint seq = BinaryPrimitives.ReadUInt32LittleEndian(frame[8..]);
        uint reserved = BinaryPrimitives.ReadUInt32LittleEndian(frame[12..]);
        ulong epoch = BinaryPrimitives.ReadUInt64LittleEndian(frame[16..]);
        Need(reserved == 0 && seq != 0 && major >= 1 && kind != Reply);
        var body = frame[HeaderBytes..];
        switch ((AudioRequestKind)kind)
        {
            case AudioRequestKind.Hello:
                Need(body.Length == 16);
                uint rate = BinaryPrimitives.ReadUInt32LittleEndian(body);
                ushort channels = BinaryPrimitives.ReadUInt16LittleEndian(body[4..]);
                ushort format = BinaryPrimitives.ReadUInt16LittleEndian(body[6..]);
                uint features = BinaryPrimitives.ReadUInt32LittleEndian(body[8..]);
                uint chunk = BinaryPrimitives.ReadUInt32LittleEndian(body[12..]);
                Need(rate is >= RateMin and <= RateMax && channels is >= 1 and <= ChannelsMax && format == FormatS16Le);
                Need(features is >= 1 and <= 3 && chunk is >= ChunkFramesMin and <= ChunkFramesMax);
                Need(major == Major || major > 0);
                return new(AudioRequestKind.Hello, major, seq, epoch, rate, channels, format, features, chunk);
            case AudioRequestKind.Play:
                Need(major == Major);
                Need(body.Length is > 0 and <= PlayBytesMax && (body.Length & 1) == 0);
                return new(AudioRequestKind.Play, major, seq, epoch, pcm: body);
            case AudioRequestKind.Poll:
                Need(major == Major && body.Length == 0);
                return new(AudioRequestKind.Poll, major, seq, epoch);
            case AudioRequestKind.Bye:
                Need(major == Major && body.Length == 0);
                return new(AudioRequestKind.Bye, major, seq, epoch);
            default:
                throw new InvalidAudioWire();
        }
    }

    internal static byte[] Header(ushort kind, uint seq, ulong epoch, int capacity)
    {
        byte[] frame = new byte[HeaderBytes + capacity];
        BinaryPrimitives.WriteUInt32LittleEndian(frame, Magic);
        BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(4), Major);
        BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(6), kind);
        BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(8), seq);
        BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(12), 0);
        BinaryPrimitives.WriteUInt64LittleEndian(frame.AsSpan(16), epoch);
        return frame;
    }

    // Fixed 8-byte reply (status, eventCount, value) plus optional events.
    internal static byte[] ReplyFrame(uint seq, ulong epoch, AudioStatus status, uint value = 0, AudioEvent[]? events = null)
    {
        int count = events?.Length ?? 0;
        int size = ReplyFixed;
        if (events != null) foreach (var e in events) size += EventHeader + e.Payload.Length;
        byte[] frame = Header(Reply, seq, epoch, size);
        var body = frame.AsSpan(HeaderBytes);
        BinaryPrimitives.WriteUInt16LittleEndian(body, (ushort)status);
        BinaryPrimitives.WriteUInt16LittleEndian(body[2..], (ushort)count);
        BinaryPrimitives.WriteUInt32LittleEndian(body[4..], value);
        int at = ReplyFixed;
        if (events != null)
            foreach (var e in events)
            {
                BinaryPrimitives.WriteUInt16LittleEndian(body[at..], (ushort)e.Kind);
                BinaryPrimitives.WriteUInt16LittleEndian(body[(at + 2)..], 0);
                BinaryPrimitives.WriteUInt32LittleEndian(body[(at + 4)..], (uint)e.Payload.Length);
                e.Payload.CopyTo(body[(at + EventHeader)..]);
                at += EventHeader + e.Payload.Length;
            }
        return frame;
    }

    internal static byte[] HelloReplyFrame(uint seq, ulong epoch, uint features, uint rate, ushort channels,
        ushort format, uint chunkFrames, uint renderFrames, uint captureFrames)
    {
        byte[] frame = Header(Reply, seq, epoch, HelloReplyBytes);
        var body = frame.AsSpan(HeaderBytes);
        BinaryPrimitives.WriteUInt16LittleEndian(body, (ushort)AudioStatus.Ok);
        BinaryPrimitives.WriteUInt16LittleEndian(body[2..], 0);
        BinaryPrimitives.WriteUInt32LittleEndian(body[4..], features);
        BinaryPrimitives.WriteUInt32LittleEndian(body[8..], rate);
        BinaryPrimitives.WriteUInt16LittleEndian(body[12..], channels);
        BinaryPrimitives.WriteUInt16LittleEndian(body[14..], format);
        BinaryPrimitives.WriteUInt32LittleEndian(body[16..], chunkFrames);
        BinaryPrimitives.WriteUInt32LittleEndian(body[20..], renderFrames);
        BinaryPrimitives.WriteUInt32LittleEndian(body[24..], captureFrames);
        return frame;
    }
}

/// <summary>Parsed audio reply, used by the guest-side test harness and by the relay tests.</summary>
public readonly record struct AudioReplyView(AudioStatus Status, int EventCount, uint Value, ulong Epoch, uint Seq);

public static class WireReply
{
    public static bool TryParse(ReadOnlySpan<byte> frame, out AudioReplyView view)
    {
        view = default;
        if (frame.Length < Wire.HeaderBytes + Wire.ReplyFixed || frame.Length > Wire.MaxFrame) return false;
        if (BinaryPrimitives.ReadUInt32LittleEndian(frame) != Wire.Magic) return false;
        if (BinaryPrimitives.ReadUInt16LittleEndian(frame[4..]) != Wire.Major) return false;
        if (BinaryPrimitives.ReadUInt16LittleEndian(frame[6..]) != Wire.Reply) return false;
        uint seq = BinaryPrimitives.ReadUInt32LittleEndian(frame[8..]);
        uint reserved = BinaryPrimitives.ReadUInt32LittleEndian(frame[12..]);
        ulong epoch = BinaryPrimitives.ReadUInt64LittleEndian(frame[16..]);
        var body = frame[Wire.HeaderBytes..];
        ushort status = BinaryPrimitives.ReadUInt16LittleEndian(body);
        ushort count = BinaryPrimitives.ReadUInt16LittleEndian(body[2..]);
        uint value = BinaryPrimitives.ReadUInt32LittleEndian(body[4..]);
        if (reserved != 0 || seq == 0 || status > (ushort)AudioStatus.Stopped || count > Wire.EventsPerReply) return false;
        view = new((AudioStatus)status, count, value, epoch, seq);
        return true;
    }
}
