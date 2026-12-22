// SPDX-License-Identifier: GPL-2.0-or-later
namespace Chrix.Devices;

// CHRX private resource namespace: 18-24 live, 25 Wayland, 26 Docker, 27 telemetry, 28 audio.
internal delegate byte[] AudioDispatch(ulong stream, uint command, byte[] body);

internal static class AudioResource
{
    internal const ushort Op = 28;
    internal const int AvailabilityIndex = 25, MaxFrame = 262140;
    internal const uint Open = 1, Frame = 2, Close = 3, IsOpen = 4, ReadReply = 5;
    internal const byte Keep = 0, Reset = 1, ReplyThenReset = 2, Deferred = 3;

    // The CHRX header supplies the verified resource session. Off and size are the
    // device's stream token and command. The payload only carries the AUD1 frame.
    internal static bool Valid(ulong stream, uint command, int length) => stream != 0 && (command switch
    {
        Frame => length is >= 24 and <= MaxFrame,
        Open or Close or IsOpen or ReadReply => length == 0,
        _ => false
    });
}
