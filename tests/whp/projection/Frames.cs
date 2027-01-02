// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;

namespace Chrix.Tasks.Projection.WhpTests;

// Frame types on the guest <-> host COM1 link.  Keep in sync with
// guest/fuse-guest.c.
static class FrameType
{
    public const byte Hello = 0x01;
    public const byte FuseReq = 0x02;
    public const byte Log = 0x03;
    public const byte Result = 0x04;
    public const byte Ctrl = 0x05;
    public const byte Bye = 0x06;
    public const byte FuseReply = 0x81;
    public const byte CtrlResp = 0x82;
    public const byte HelloAck = 0x83;
}

readonly record struct WireFrame(byte Type, byte[] Payload);

// 12 byte header: magic(4) type(1) flags(1) reserved(2) length(4 LE), payload.
static class Frames
{
    public const int HeaderSize = 12;
    public const int MaxPayload = 1 << 20;
    public static ReadOnlySpan<byte> Magic => [0xC7, (byte)'F', (byte)'P', (byte)'1'];

    public static byte[] Encode(byte type, ReadOnlySpan<byte> payload)
    {
        byte[] frame = new byte[HeaderSize + payload.Length];
        Magic.CopyTo(frame);
        frame[4] = type;
        frame[5] = 0;
        frame[6] = 0;
        frame[7] = 0;
        BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(8), (uint)payload.Length);
        payload.CopyTo(frame.AsSpan(HeaderSize));
        return frame;
    }

    public static byte[] Encode(byte type, string text) =>
        Encode(type, System.Text.Encoding.UTF8.GetBytes(text));
}

// Incremental stream parser that resynchronises on the 4-byte magic.  Bytes
// outside frames (kernel boot log, task-init markers, "Power down") are
// collected into TextSink.
sealed class FrameParser
{
    readonly byte[] _buffer = new byte[256 * 1024];
    int _length;
    readonly Action<byte[], int> _onText;

    public FrameParser(Action<byte[], int> onText)
    {
        _onText = onText;
    }

    public void Append(byte[] data, int offset, int count)
    {
        EnsureCapacity(_length + count);
        Buffer.BlockCopy(data, offset, _buffer, _length, count);
        _length += count;
    }

    public bool TryRead(out WireFrame frame)
    {
        frame = default;
        int pos = 0;
        while (_length - pos >= Frames.HeaderSize)
        {
            if (!MatchesMagic(pos))
            {
                pos++;
                continue;
            }
            byte type = _buffer[pos + 4];
            uint length = BinaryPrimitives.ReadUInt32LittleEndian(_buffer.AsSpan(pos + 8));
            if (length > Frames.MaxPayload)
            {
                pos++;
                continue;
            }
            long total = (long)Frames.HeaderSize + length;
            if (_length - pos < total) break;
            byte[] payload = new byte[length];
            Buffer.BlockCopy(_buffer, pos + Frames.HeaderSize, payload, 0, (int)length);
            pos += (int)total;
            Consume(pos);
            frame = new WireFrame(type, payload);
            return true;
        }
        Consume(pos);
        return false;
    }

    bool MatchesMagic(int pos)
    {
        ReadOnlySpan<byte> magic = Frames.Magic;
        for (int i = 0; i < magic.Length; i++)
        {
            if (_buffer[pos + i] != magic[i]) return false;
        }
        return true;
    }

    void Consume(int count)
    {
        if (count <= 0) return;
        if (_onText != null && count > 0)
        {
            byte[] text = new byte[count];
            Buffer.BlockCopy(_buffer, 0, text, 0, count);
            _onText(text, count);
        }
        Buffer.BlockCopy(_buffer, count, _buffer, 0, _length - count);
        _length -= count;
    }

    void EnsureCapacity(int needed)
    {
        if (needed <= _buffer.Length) return;
        throw new InvalidOperationException($"serial parser buffer overflow ({needed} bytes)");
    }
}
