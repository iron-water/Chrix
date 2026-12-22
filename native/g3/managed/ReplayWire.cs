// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;

namespace Chrix.Devices;

// Private resource frames. These operations are never available on the guest vsock or Machine RPC.
internal static class ReplayWire
{
    internal const byte Version = 1, LimitFlag = 4, Record = 1, Play = 2;
    internal const ushort Open = 71, Point = 72, Input = 73, Seal = 74;
    internal const ushort Entropy = 0x100;
    internal const uint NativeSlot = 0xffff_fffd;
    internal const int PositionBytes = 24, HashBytes = 32, KeyBytes = 16;
    internal const int PointBytes = PositionBytes + 8 + HashBytes;
    internal const int RamDigestOffset = PositionBytes, DeviceDigestOffset = RamDigestOffset + HashBytes;
    internal const int ConsoleDigestOffset = DeviceDigestOffset + HashBytes, SealBytes = ConsoleDigestOffset + HashBytes;
    internal const int InputHeader = PositionBytes + KeyBytes;
    internal const int MaxData = (2 << 20) - InputHeader - 1;
    internal const int MaxEntropy = 4096, MaxStacks = 4096;
    internal const ulong CheckEvery = 64;

    internal static ReplayPosition Position(ReadOnlySpan<byte> bytes) => new(
        BinaryPrimitives.ReadUInt64LittleEndian(bytes), BinaryPrimitives.ReadUInt64LittleEndian(bytes[8..]),
        BinaryPrimitives.ReadUInt64LittleEndian(bytes[16..]));

    internal static void WritePosition(Span<byte> bytes, ReplayPosition position)
    {
        BinaryPrimitives.WriteUInt64LittleEndian(bytes, position.Boundary);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes[8..], position.Retired);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes[16..], position.TimeNs);
    }

    internal static void WriteKey(Span<byte> bytes, ushort op, uint size, ulong offset)
    {
        BinaryPrimitives.WriteUInt16LittleEndian(bytes, op);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes[2..], 0);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes[4..], size);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes[8..], offset);
    }

    internal static bool Denied(byte[] response) => response is [1];
}

internal readonly record struct ReplayPosition(ulong Boundary, ulong Retired, ulong TimeNs);
