// SPDX-License-Identifier: GPL-2.0-or-later
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;

namespace Chrix.Devices;

// SafeBuffer walks spans element by element. Transfer complete unaligned 32-byte
// units, followed by the exact remainder. No rounding up into another ring/record.
internal static class RingBytes
{
    internal static void Read(SafeBuffer view, ulong offset, Span<byte> bytes)
    {
        int wide = bytes.Length & ~31;
        if (wide != 0) view.ReadSpan<Vector256<byte>>(offset, MemoryMarshal.Cast<byte, Vector256<byte>>(bytes[..wide]));
        if (wide < bytes.Length) view.ReadSpan<byte>(offset + (uint)wide, bytes[wide..]);
    }

    internal static void Write(SafeBuffer view, ulong offset, ReadOnlySpan<byte> bytes)
    {
        int wide = bytes.Length & ~31;
        if (wide != 0) view.WriteSpan<Vector256<byte>>(offset, MemoryMarshal.Cast<byte, Vector256<byte>>(bytes[..wide]));
        if (wide < bytes.Length) view.WriteSpan<byte>(offset + (uint)wide, bytes[wide..]);
    }
}
