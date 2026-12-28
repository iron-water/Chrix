// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.IO.MemoryMappedFiles;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;

namespace Chrix.Wayland;

// One pagefile-backed section per private CPX lease. The random name is exchanged only
// in the local display grant. No file, address, name or handle is supplied by CWLD.
internal sealed class PixelSection(MemoryMappedFile file, MemoryMappedViewAccessor view) : IDisposable
{
    internal MemoryMappedViewAccessor View { get; } = view;
    // After negotiation both views are live. Closing the last file handle removes
    // the name without invalidating those views.
    internal void CloseName() => file.Dispose();
    public void Dispose() { View.Dispose(); CloseName(); }

    // SectionPoll only: bit 31 of the grant length requests XRGB normalization.
    // CWLD PixelData and the completion prefix always carry an untagged byte count.
    internal const uint Xrgb = 1u << 31;
    internal const int Prefix = Wire.HeaderBytes + 12, Entry = 16;
    internal const int MaxPoll = Wire.MaxFrame + 1 + 4 + Wire.SessionReads * Entry;

    internal static PixelSection? Open(Guid token, bool writer)
    {
        if (token == Guid.Empty || !OperatingSystem.IsWindows()) return null;
        string name = $"Local\\chrix-wayland-{token:N}";
        MemoryMappedFile? file = null;
        try
        {
            file = writer
                ? MemoryMappedFile.CreateNew(name, Wire.Staging, MemoryMappedFileAccess.ReadWrite)
                : MemoryMappedFile.OpenExisting(name, MemoryMappedFileRights.Read);
            var view = file.CreateViewAccessor(0, Wire.Staging, writer ? MemoryMappedFileAccess.ReadWrite : MemoryMappedFileAccess.Read);
            if (view.Capacity == Wire.Staging && view.PointerOffset == 0 && view.CanWrite == writer)
            {
                var result = new PixelSection(file, view);
                file = null;
                if (!writer) result.CloseName();
                return result;
            }
            view.Dispose();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or NotSupportedException) { }
        finally { file?.Dispose(); }
        return null;
    }
}

// Offsets are allocated by the presenter, independently of the application's pool
// offsets. Only the pipe owner publishes and consumes grants. The actor, UI and Skia
// can each own references to the same range, including after the pipe has closed.
internal sealed class SectionReader(PixelSection mapping) : IDisposable
{
    readonly object gate = new();
    readonly SortedDictionary<int, int> allocated = [];
    readonly Dictionary<(ulong Stream, uint Client, uint Id), SectionRead> published = [];
    bool closed;

    internal SectionRange? Rent(int size)
    {
        lock (gate)
        {
            if (closed || size is <= 0 or > Wire.BufferBytes || (size & 3) != 0) return null;
            int at = 0;
            foreach (var (start, length) in allocated)
            {
                if (start - at >= size) break;
                at = checked(start + length);
            }
            if (size > Wire.Staging - at) return null; // fragmented, use the copy path
            allocated.Add(at, size);
            return new(this, mapping.View, at, size);
        }
    }

    internal void Return(int start)
    {
        lock (gate)
        {
            allocated.Remove(start);
            if (closed && allocated.Count == 0) mapping.Dispose();
        }
    }

    // Called only as a ReadPixels event leaves the queue. A pending grant pins the
    // allocation even if the actor times out or drops its client before the next poll.
    internal void Publish(SectionRead read)
    {
        read.Pixels.AddRef();
        if (published.TryAdd((read.Stream, read.Slot.Id, read.Id), read)) return;
        read.Pixels.Release();
        throw new InvalidDataException("Duplicate section grant.");
    }

    // Every successful Poll replaces the broker's complete write set in the same
    // serialized request/reply exchange. Retiring stale pins here is safe because the
    // broker cannot write again until it has consumed this reply or closed the pipe.
    internal byte[] Poll(ulong stream, byte[] reply)
    {
        foreach (var (key, read) in published.ToArray())
            if (!read.Slot.Alive) { published.Remove(key); read.Pixels.Release(); }
        if (published.Count > Wire.SessionReads) throw new InvalidDataException("Too many section reads.");
        var w = new Writer(4 + published.Count * PixelSection.Entry + reply.Length);
        w.U32((uint)published.Count);
        foreach (var read in published.Values)
        {
            if (read.Stream != stream) throw new InvalidDataException("Mismatched section stream.");
            w.U32(read.Slot.Id); w.U32(read.Id); w.I32(read.Offset);
            w.U32((uint)read.Length | (read.Pixels.Opaque ? PixelSection.Xrgb : 0u));
        }
        w.Bytes(reply);
        return w.Array();
    }

    internal void Retire(ulong stream)
    {
        foreach (var (key, read) in published.ToArray())
            if (key.Stream == stream) { published.Remove(key); read.Pixels.Release(); }
    }

    internal byte[] Complete(WaylandResourcePort port, ulong stream, ReadOnlySpan<byte> prefix)
    {
        uint client = BinaryPrimitives.ReadUInt32LittleEndian(prefix[12..]);
        uint id = BinaryPrimitives.ReadUInt32LittleEndian(prefix[Wire.HeaderBytes..]);
        if (!published.Remove((stream, client, id), out var read)) throw new InvalidDataException("Unknown section read.");
        try
        {
            if (BinaryPrimitives.ReadUInt64LittleEndian(prefix[16..]) != read.Epoch)
                throw new InvalidDataException("Stale section completion.");
            Thread.MemoryBarrier();
            return port.Frame(stream, prefix, read);
        }
        finally { read.Pixels.Release(); }
    }

    public void Dispose()
    {
        foreach (var read in published.Values) read.Pixels.Release();
        published.Clear();
        lock (gate)
        {
            closed = true;
            if (allocated.Count == 0) mapping.Dispose();
        }
    }
}

internal sealed class SectionRange(SectionReader owner, MemoryMappedViewAccessor view, int start, int length)
{
    int returned;
    internal int Offset(int at, int count)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref returned) != 0, this);
        if (at < 0 || count <= 0 || count > length - at) throw new ArgumentOutOfRangeException(nameof(at));
        return checked(start + at);
    }
    internal void Read(int at, Span<byte> row)
    {
        ulong offset = (ulong)Offset(at, row.Length);
        var source = view.SafeMemoryMappedViewHandle;
        // SafeBuffer iterates per element. Cast only the complete 32-byte prefix;
        // neither an unaligned start nor a short last row may touch the next range.
        var blocks = MemoryMarshal.Cast<byte, Vector256<byte>>(row);
        if (!blocks.IsEmpty) source.ReadSpan<Vector256<byte>>(offset, blocks);
        int tail = blocks.Length * Vector256<byte>.Count;
        if (tail < row.Length) source.ReadSpan<byte>(offset + (uint)tail, row[tail..]);
    }
    // Access is restricted to an owned CpuPixels reference. No view can close or
    // range can be reused until the final reference (including Skia's) is released.
    internal nint Address(int bytes) => IntPtr.Add(view.SafeMemoryMappedViewHandle.DangerousGetHandle(), Offset(0, bytes));
    internal void Return() { if (Interlocked.Exchange(ref returned, 1) == 0) owner.Return(start); }
}

internal sealed record SectionRead(ulong Stream, ulong Epoch, RelaySlot Slot, uint Id, CpuPixels Pixels, int Offset, int Length);

// Broker only. Input is the already-owned CHRX message. The destination comes only
// from the trusted poll sideband. A CWLD packet can neither set nor repeat an offset.
internal sealed class SectionWriter(PixelSection mapping) : IDisposable
{
    internal void CloseName() => mapping.CloseName();
    readonly Dictionary<(uint Client, uint Id), (int Offset, int Length, bool Opaque)> grants = [];
    ulong stream, epoch;
    uint lastSeq;
    long bytes;
    internal long Bytes => Interlocked.Read(ref bytes);

    internal byte[] Poll(ulong token, Wire.Header request, byte[] packet)
    {
        // Disarm the previous grant set before decoding. Even a partial/malformed
        // response must not leave a writable destination behind.
        grants.Clear();
        stream = epoch = 0;
        var r = new Reader(packet);
        uint count = r.U32();
        Wire.Need(token != 0 && request is { Kind: RequestKind.Poll, Epoch: > 0, Seq: > 0 } && count <= Wire.SessionReads);
        for (int i = 0; i < count; i++)
        {
            uint client = r.U32(), id = r.U32();
            int at = r.I32();
            uint tagged = r.U32();
            int n = (int)(tagged & ~PixelSection.Xrgb);
            Wire.Need(client != 0 && id != 0 && at >= 0 && (at & 3) == 0 && n is > 0 and <= Wire.PixelChunk &&
                (n & 3) == 0 && n <= Wire.Staging - at);
            foreach (var other in grants.Values) Wire.Need(at >= other.Offset + other.Length || at + n <= other.Offset);
            Wire.Need(grants.TryAdd((client, id), (at, n, (tagged & PixelSection.Xrgb) != 0)));
        }
        var reply = r.Take(r.Remaining);
        Wire.Need(reply.Length is >= Wire.ReplyBytes + 1 and <= Wire.MaxFrame + 1 && reply[0] == (byte)WaylandFlowAction.Keep &&
            BinaryPrimitives.ReadUInt32LittleEndian(reply[1..]) == Wire.Magic &&
            BinaryPrimitives.ReadUInt16LittleEndian(reply[5..]) == Wire.Major &&
            BinaryPrimitives.ReadUInt16LittleEndian(reply[7..]) == Wire.Reply &&
            BinaryPrimitives.ReadUInt32LittleEndian(reply[9..]) == request.Seq &&
            BinaryPrimitives.ReadUInt64LittleEndian(reply[17..]) == request.Epoch);
        stream = token; epoch = request.Epoch; lastSeq = request.Seq;
        return reply.ToArray();
    }

    internal void Retire(ulong token)
    {
        if (token != stream) return;
        grants.Clear();
        stream = epoch = 0;
        lastSeq = 0;
    }

    internal bool TryWrite(ulong token, Wire.Header request, ReadOnlySpan<byte> body)
    {
        if (stream == 0 || token != stream || request.Epoch != epoch || lastSeq == uint.MaxValue || request.Seq != lastSeq + 1) return false;
        lastSeq = request.Seq;
        if (request.Kind != RequestKind.PixelData) return false;
        var r = new Reader(body[Wire.HeaderBytes..]);
        var pixels = Wire.Pixel(ref r, out uint id, out var status);
        if (status != Status.Ok || !grants.Remove((request.Client, id), out var grant) || grant.Length != pixels.Length) return false;
        r.End();
        var destination = mapping.View.SafeMemoryMappedViewHandle;
        if (grant.Opaque) WriteXrgb(destination, (ulong)grant.Offset, pixels);
        else WriteArgb(destination, (ulong)grant.Offset, pixels);
        Thread.MemoryBarrier();
        Interlocked.Add(ref bytes, pixels.Length);
        return true;
    }

    static void WriteArgb(SafeBuffer destination, ulong offset, ReadOnlySpan<byte> pixels)
    {
        var blocks = MemoryMarshal.Cast<byte, Vector256<byte>>(pixels);
        if (!blocks.IsEmpty) destination.WriteSpan<Vector256<byte>>(offset, blocks);
        int tail = blocks.Length * Vector256<byte>.Count;
        if (tail < pixels.Length) destination.WriteSpan<byte>(offset + (uint)tail, pixels[tail..]);
    }

    // Only whole 4-byte words within a validated grant reach this method. A small
    // reusable tile fuses the RGB load and alpha fix without modifying the CHRX input
    // or reading back the mapped destination. Each section byte is written once.
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    static void WriteXrgb(SafeBuffer destination, ulong offset, ReadOnlySpan<byte> pixels)
    {
        ReadOnlySpan<uint> source = MemoryMarshal.Cast<byte, uint>(pixels);
        Span<uint> tile = stackalloc uint[1024];
        const uint alpha = 0xff000000u; // Windows BGRA, little-endian
        var mask = new Vector<uint>(alpha);
        while (!source.IsEmpty)
        {
            int n = Math.Min(source.Length, tile.Length);
            var input = MemoryMarshal.Cast<uint, Vector<uint>>(source[..n]);
            var output = MemoryMarshal.Cast<uint, Vector<uint>>(tile[..n]);
            for (int i = 0; i < input.Length; i++) output[i] = input[i] | mask;
            // SafeBuffer writes elements individually. Keep the checked writes wide,
            // handling the final partial vector separately without touching its suffix.
            if (!output.IsEmpty) destination.WriteSpan<Vector<uint>>(offset, output);
            int tail = input.Length * Vector<uint>.Count;
            if (tail < n)
            {
                for (int i = tail; i < n; i++) tile[i] = source[i] | alpha;
                destination.WriteSpan<uint>(offset + (uint)(tail * sizeof(uint)), tile[tail..n]);
            }
            offset += (uint)(n * sizeof(uint));
            source = source[n..];
        }
    }
    public void Dispose() => mapping.Dispose();
}
