// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;

namespace Chrix.Sdk;

/// <summary>
/// Wire constants and framing helpers pinned by api/machine-v1/openrpc.json
/// (<c>x-chrix-transport.localPipe</c>): 4-byte unsigned little-endian length prefix followed by
/// exactly that many UTF-8 JSON bytes, 1..262144 bytes per frame.
/// </summary>
internal static class MachineWire
{
    public const int ProtocolMajor = 1;
    public const int HeaderBytes = 4;
    public const int MinFrameBytes = 1;
    public const int MaxFrameBytes = 262144;

    /// <summary>Prefix a payload with its uint32 LE length; rejects out-of-range payloads.</summary>
    public static byte[] EncodeFrame(ReadOnlySpan<byte> payload)
    {
        if (payload.Length < MinFrameBytes || payload.Length > MaxFrameBytes)
        {
            throw new ArgumentOutOfRangeException(
                nameof(payload),
                $"frame payload {payload.Length} is outside [{MinFrameBytes}, {MaxFrameBytes}] bytes");
        }

        var frame = new byte[HeaderBytes + payload.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(0, HeaderBytes), (uint)payload.Length);
        payload.CopyTo(frame.AsSpan(HeaderBytes));
        return frame;
    }

    public static uint ReadLength(ReadOnlySpan<byte> header) => BinaryPrimitives.ReadUInt32LittleEndian(header);
}
