// SPDX-License-Identifier: GPL-2.0-or-later
namespace Chrix.Devices;

// A stream is local to the resource session. There is no guest-selected host
// address, executable or file descriptor. The vtest protocol is a raw stream.
internal delegate byte[] VirglDispatch(ulong stream, uint command, byte[] body);

internal static class VirglResource
{
    internal const ushort Op = 29;
    internal const int AvailabilityIndex = 26, Window = 256 * 1024, ReadSize = 32 * 1024;
    internal const uint Open = 1, Write = 2, Close = 3, Poll = 4;
    // Successful polls return 1, u32 bytes consumed (mod 2^32), then optional vtest bytes.
    internal const int Header = 5;
    internal static bool Valid(ulong stream, uint command, int length) => stream != 0 && command switch
    {
        Write => length is > 0 and <= Window,
        Open or Poll or Close => length == 0,
        _ => false
    };
}
