// SPDX-License-Identifier: GPL-2.0-or-later
namespace Chrix.Wayland;

// Private CHRX worker resource operations, not CWLD kinds or Machine RPCs.
// The opcode and availability byte are allocated by the shared worker owner.
public enum WaylandResourceCommand : uint { Open = 1, Frame = 2, Close = 3, IsOpen = 4 }

public sealed class WaylandResourcePort(WaylandEndpoint endpoint, Guid resourceSession)
{
    public const int MaxFrameBytes = Wire.MaxFrame;

    // CHRX off=stream, size=command, body=unprefixed CWLD frame for Frame only.
    // The broker supplies resourceSession from the owning ResourceSession, not the payload.
    public byte[] Dispatch(ulong stream, uint command, ReadOnlySpan<byte> body)
    {
        if (stream == 0 || body.Length > MaxFrameBytes || (command != (uint)WaylandResourceCommand.Frame && !body.IsEmpty))
            throw new ArgumentException("Invalid private Wayland resource request.");
        switch ((WaylandResourceCommand)command)
        {
            case WaylandResourceCommand.Open: return [endpoint.Open(resourceSession, stream) ? (byte)1 : (byte)0];
            case WaylandResourceCommand.IsOpen: return [endpoint.IsOpen(resourceSession, stream) ? (byte)1 : (byte)0];
            case WaylandResourceCommand.Close: endpoint.Close(resourceSession, stream); return [];
            case WaylandResourceCommand.Frame: return Frame(stream, body, null);
            default: throw new ArgumentException("Unknown private Wayland resource command.", nameof(command));
        }
    }

    internal byte[] Frame(ulong stream, ReadOnlySpan<byte> body, SectionRead? section)
    {
        var reply = endpoint.Exchange(resourceSession, stream, body, section);
        var result = new byte[1 + reply.Payload.Length];
        result[0] = (byte)reply.Action;
        reply.Payload.CopyTo(result, 1);
        return result;
    }
}
