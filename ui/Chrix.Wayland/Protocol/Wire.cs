// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers;
using System.Buffers.Binary;
using System.Text;

namespace Chrix.Wayland;

internal enum Status : ushort { Ok, VersionMismatch, Denied, Busy, Limit, NoClient, Unsupported, BadState, BadBuffer, Revoked, Closed }
internal enum RequestKind : ushort { Hello = 1, Poll, OpenClient, CloseClient, Wayland, PixelData, ClipboardData }
internal enum EventKind : ushort { Wayland = 1, ReadPixels, ForgetPool, ClientClosed, ClipboardData }
internal enum FdKind : ushort { None, ShmPool, Keymap, ClipboardSink, ClipboardSource }
internal sealed class InvalidWire : Exception;
internal sealed class ClientError(Status status) : Exception { internal Status Status { get; } = status; }

internal static class Wire
{
    // No length prefix here: VsockDevice owns the single u32 LE prefix in either direction.
    internal const ushort Major = 1, Reply = 32768;
    internal const uint Magic = 0x444c5743, Software = 1, Clipboard = 2, TextInput = 4;
    internal const int HeaderBytes = 24, MaxFrame = 262140, ReplyBytes = 32, EventHeader = 12;
    internal const int Clients = 16, EventsPerReply = 32, QueueItems = 256, QueueBytes = 2097152;
    internal const int Objects = 4096, WaylandBytes = 65532, KeymapBytes = 65536;
    internal const int Pools = 32, PoolBytes = 134217728, PoolBudget = 268435456;
    internal const int Dimension = 8192, Stride = 65536, BufferBytes = 67108864, Staging = 134217728;
    internal const int Reads = 4, SessionReads = 16, PixelChunk = 245760;
    internal const int Transfers = 4, ClipboardBytes = 1048576, ClipboardChunk = 16384, Timeout = 5000;
    internal const int TextBytes = 4096, TextInputs = 4;
    internal static readonly UTF8Encoding Utf8 = new(false, true);
    internal static bool TextMime(string mime) => mime is "text/plain;charset=utf-8" or "text/plain";
    internal static void Need(bool condition) { if (!condition) throw new InvalidWire(); }
    internal static void Require(bool condition, Status status = Status.BadState) { if (!condition) throw new ClientError(status); }

    internal readonly record struct Header(ushort Major, RequestKind Kind, uint Seq, uint Client, ulong Epoch);
    internal static Header Decode(ReadOnlySpan<byte> frame, SectionRead? section = null)
    {
        Need(frame.Length is >= HeaderBytes and <= MaxFrame);
        var r = new Reader(frame);
        Need(r.U32() == Magic);
        var h = new Header(r.U16(), (RequestKind)r.U16(), r.U32(), r.U32(), r.U64());
        Need(section == null || (h.Kind == RequestKind.PixelData && h.Client == section.Slot.Id && h.Epoch == section.Epoch));
        Need(h.Seq != 0 && (h.Client == 0) == (h.Kind is RequestKind.Hello or RequestKind.Poll));
        Need(h.Kind == RequestKind.Hello || h.Major == Major);
        switch (h.Kind)
        {
            case RequestKind.Hello: r.U32(); break;
            case RequestKind.Poll or RequestKind.OpenClient or RequestKind.CloseClient: break;
            case RequestKind.Wayland: Wayland(ref r, out _, out _); break;
            case RequestKind.PixelData: Pixel(ref r, out _, out _, section); break;
            case RequestKind.ClipboardData: Clip(ref r, out _, out _, out _); break;
            default: throw new InvalidWire();
        }
        r.End();
        return h;
    }

    internal static ReadOnlySpan<byte> Wayland(ref Reader r, out FdKind kind, out uint reference)
    {
        uint count = r.U32(); ushort fds = r.U16();
        Need(count is >= 8 and <= WaylandBytes && (count & 3) == 0 && fds <= 1 && r.U16() == 0);
        var message = r.Take((int)count);
        var opcode = BinaryPrimitives.ReadUInt32LittleEndian(message[4..]);
        Need(BinaryPrimitives.ReadUInt32LittleEndian(message) != 0 && (opcode >> 16) == count);
        kind = FdKind.None; reference = 0;
        if (fds != 0)
        {
            kind = (FdKind)r.U16();
            Need((kind == FdKind.ShmPool && (ushort)opcode == 0) || (kind == FdKind.ClipboardSink && (ushort)opcode == 1));
            Need(r.U16() == 0); reference = r.U32(); Need(reference != 0 && r.U32() == 0);
        }
        return message;
    }

    internal static ReadOnlySpan<byte> Pixel(ref Reader r, out uint id, out Status status, SectionRead? section = null)
    {
        id = r.U32(); status = (Status)r.U16(); Need(id != 0 && r.U16() == 0);
        uint n = r.U32();
        Need((status == Status.Ok && n is > 0 and <= PixelChunk) || (status == Status.BadBuffer && n == 0));
        if (section == null) return r.Take((int)n);
        Need(status == Status.Ok && id == section.Id && n == section.Length);
        return [];
    }

    internal static ReadOnlySpan<byte> Clip(ref Reader r, out uint id, out int offset, out ushort flag)
    {
        id = r.U32(); uint at = r.U32(); flag = r.U16();
        Need(id != 0 && at <= ClipboardBytes && r.U16() == 0);
        uint n = r.U32();
        Need(n <= ClipboardBytes - at && ((flag == 0 && n is > 0 and <= ClipboardChunk) || (flag is 1 or 2 && n == 0)));
        offset = (int)at;
        return r.Take((int)n);
    }

    internal static byte[] ReplyTo(Header h, ulong epoch, Status status, uint features = 0, List<QueuedEvent>? events = null)
    {
        var w = new Writer(ReplyBytes + (events?.Sum(e => e.Size) ?? 0));
        w.U32(Magic); w.U16(Major); w.U16(Reply); w.U32(h.Seq); w.U32(h.Client); w.U64(epoch);
        w.U16((ushort)status); w.U16((ushort)(events?.Count ?? 0)); w.U32(features);
        if (events != null)
            foreach (var e in events)
            {
                w.U16((ushort)e.Kind); w.U16(0); w.U32(e.Slot.Id); w.U32((uint)e.Payload.Length); w.Bytes(e.Payload);
            }
        return w.Array();
    }

    internal static int BufferSpan(int pool, int offset, int width, int height, int stride, uint format)
    {
        Require(pool is > 0 and <= PoolBytes && offset >= 0 && (offset & 3) == 0 && offset <= pool &&
            width is > 0 and <= Dimension && height is > 0 and <= Dimension &&
            (stride & 3) == 0 && stride >= 4 * width && stride <= Stride && format <= 1, Status.BadBuffer);
        long n = (long)stride * height;
        Require(n <= BufferBytes && n <= pool - offset, Status.BadBuffer);
        return (int)n;
    }
}

internal ref struct Reader(ReadOnlySpan<byte> source)
{
    ReadOnlySpan<byte> left = source;
    internal ReadOnlySpan<byte> Take(int n)
    {
        Wire.Need((uint)n <= (uint)left.Length);
        var b = left[..n]; left = left[n..]; return b;
    }
    internal ushort U16() => BinaryPrimitives.ReadUInt16LittleEndian(Take(2));
    internal uint U32() => BinaryPrimitives.ReadUInt32LittleEndian(Take(4));
    internal int I32() => unchecked((int)U32());
    internal ulong U64() => BinaryPrimitives.ReadUInt64LittleEndian(Take(8));
    internal int Remaining => left.Length;
    internal void End() => Wire.Need(left.IsEmpty);
    internal string String(bool nullable = false)
    {
        uint length = U32();
        if (length == 0 && nullable) return "";
        Wire.Need(length is > 0 and <= Wire.WaylandBytes);
        var data = Take((int)((length + 3) & ~3))[..(int)length];
        Wire.Need(data[^1] == 0 && data[..^1].IndexOf((byte)0) < 0);
        try { return Wire.Utf8.GetString(data[..^1]); }
        catch (DecoderFallbackException) { throw new InvalidWire(); }
    }
    internal void EndWayland() => Wire.Require(left.IsEmpty);
}

internal sealed class Writer(int capacity = 64)
{
    readonly ArrayBufferWriter<byte> buffer = new(capacity);
    internal void U16(ushort n) { BinaryPrimitives.WriteUInt16LittleEndian(buffer.GetSpan(2), n); buffer.Advance(2); }
    internal void U32(uint n) { BinaryPrimitives.WriteUInt32LittleEndian(buffer.GetSpan(4), n); buffer.Advance(4); }
    internal void I32(int n) => U32(unchecked((uint)n));
    internal void U64(ulong n) { BinaryPrimitives.WriteUInt64LittleEndian(buffer.GetSpan(8), n); buffer.Advance(8); }
    internal void Bytes(ReadOnlySpan<byte> b) { b.CopyTo(buffer.GetSpan(b.Length)); buffer.Advance(b.Length); }
    internal void String(string s)
    {
        int n = Wire.Utf8.GetByteCount(s) + 1, aligned = (n + 3) & ~3;
        U32((uint)n); var dst = buffer.GetSpan(aligned)[..aligned]; dst.Clear(); Wire.Utf8.GetBytes(s, dst); buffer.Advance(aligned);
    }
    internal int Length => buffer.WrittenCount;
    internal ReadOnlySpan<byte> Span => buffer.WrittenSpan;
    internal byte[] Array() => Span.ToArray();
}

internal sealed class Delivery { internal long SentAt = -1; internal SectionRead? Section; }
internal sealed record QueuedEvent(RelaySlot Slot, EventKind Kind, byte[] Payload, long Enqueued, Delivery? Delivery)
{
    internal int Size => Wire.EventHeader + Payload.Length;
    internal long InputTicket { get; init; }
}
