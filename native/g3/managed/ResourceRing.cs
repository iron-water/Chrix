// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Chrix.Devices;

// Two SPSC byte rings. Only transport bytes live in this anonymous pagefile section:
// no guest RAM, handles, host pointers, dispatch state, or executable mappings. Local
// producers/consumers are serialized by ResourceClient and the single service loop.
internal sealed class ResourceRing : Stream
{
    internal const ushort Activate = 75;
    internal const int OfferAt = 27, OfferSize = 32;
    const int Capacity = 4 << 20, Prefix = 4096, Bytes = Prefix + 2 * Capacity;
    const uint MapRw = 6, PageRw = 4;
    const int WritePos = 0, ReadPos = 64, Waiting = 128, Closed = 192, Lane = 256;
    static ReadOnlySpan<byte> Magic => "CHRXDR01"u8;
    internal static bool Accepts(ushort op) => op is 2 or 3 or 4 or 5 or 6 or 8 or 9 or 14 or 15 or 16 or WaylandResource.Op;

    // All accesses use SafeBuffer's range-checked operations. A view is independent
    // of the section handle and remains pinned for each ReadSpan/WriteSpan call.
    sealed class View : SafeBuffer
    {
        public View() : base(true) { }
        protected override bool ReleaseHandle() => UnmapViewOfFile(handle);
    }
    sealed class Bell : WaitHandle
    {
        internal Bell(SafeWaitHandle handle) => SafeWaitHandle = handle;
        internal void Signal()
        {
            if (!SetEvent(SafeWaitHandle)) throw new IOException("data ring wake failed");
        }
    }
    [DllImport("kernel32.dll", ExactSpelling=true)] static extern SafeFileHandle CreateFileMappingW(nint file,nint security,uint protect,uint high,uint low,nint name);
    [DllImport("kernel32.dll", ExactSpelling=true)] static extern View MapViewOfFile(SafeFileHandle section,uint access,uint high,uint low,nuint count);
    [DllImport("kernel32.dll", ExactSpelling=true)] static extern bool UnmapViewOfFile(nint view);
    [DllImport("kernel32.dll", ExactSpelling=true)] static extern SafeWaitHandle CreateEventW(nint security,bool manual,bool initial,nint name);
    [DllImport("kernel32.dll", ExactSpelling=true)] static extern bool SetEvent(SafeWaitHandle handle);

    readonly SafeFileHandle section;
    readonly View view;
    readonly Bell incoming, outgoing;
    readonly bool server;
    readonly int rx, tx;
    uint read, written;
    int stopped;
    internal long Sent, Received, Sends;
    internal ulong[] Handles => [(ulong)section.DangerousGetHandle(),
        (ulong)incoming.SafeWaitHandle.DangerousGetHandle(), (ulong)outgoing.SafeWaitHandle.DangerousGetHandle()];

    ResourceRing(ulong[]? handles)
    {
        server = handles == null;
        rx = server ? 0 : Lane;
        tx = Lane - rx;
        section = server ? CreateFileMappingW(-1, 0, PageRw, 0, Bytes, 0) : new SafeFileHandle((nint)handles![0], true);
        incoming = new(server ? CreateEventW(0, false, false, 0) : new SafeWaitHandle((nint)handles![2], true));
        outgoing = new(server ? CreateEventW(0, false, false, 0) : new SafeWaitHandle((nint)handles![1], true));
        try
        {
            if (section.IsInvalid || incoming.SafeWaitHandle.IsInvalid || outgoing.SafeWaitHandle.IsInvalid)
                throw new IOException("data ring handles unavailable");
            view = MapViewOfFile(section, MapRw, 0, 0, Bytes);
            if (view.IsInvalid) { view.Dispose(); throw new IOException("data ring mapping unavailable"); }
            view.Initialize((ulong)Bytes);
        }
        catch { section.Dispose(); incoming.Dispose(); outgoing.Dispose(); throw; }
    }

    internal static ResourceRing? TryCreate()
    {
        if (!OperatingSystem.IsWindows() || Environment.GetEnvironmentVariable("CHRIX_NO_DATA_RING") == "1") return null;
        try { return new(null); } catch (IOException) { return null; }
    }
    internal static byte[] Offer(byte[] limits, ulong[] handles)
    {
        if (limits.Length > OfferAt || handles.Length != 3) throw new InvalidDataException("bad data ring offer");
        byte[] result = new byte[OfferAt + OfferSize];
        limits.CopyTo(result, 0);
        Magic.CopyTo(result.AsSpan(OfferAt));
        for (int i = 0; i < 3; ++i) BinaryPrimitives.WriteUInt64LittleEndian(result.AsSpan(OfferAt + 8 + i * 8), handles[i]);
        return result;
    }
    internal static ResourceRing? TryOpen(ReadOnlySpan<byte> limits)
    {
        if (!OperatingSystem.IsWindows() || limits.Length != OfferAt + OfferSize || !limits.Slice(OfferAt, 8).SequenceEqual(Magic)) return null;
        var handles = new ulong[3];
        for (int i = 0; i < 3; ++i)
        {
            ulong value = BinaryPrimitives.ReadUInt64LittleEndian(limits[(OfferAt + 8 + i * 8)..]);
            if (value is 0 or > uint.MaxValue || handles.AsSpan(0,i).Contains(value)) throw new InvalidDataException("invalid data ring handles");
            handles[i] = value;
        }
        try { return new(handles); } catch (IOException) { return null; }
    }

    uint Get(int at) => view.Read<uint>((ulong)at);
    void Put(int at, uint value) => view.Write((ulong)at, value);
    static ulong Address(int lane, uint pos) => (ulong)(Prefix + (lane == 0 ? 0 : Capacity)) + (pos & (Capacity - 1));
    static int First(uint pos, int n) => Math.Min(n, Capacity - (int)(pos & (Capacity - 1)));

    // Local cursors never come from the peer. Treat a published peer cursor as
    // untrusted even after waking, and never use its value to address the view.
    int Available(bool sending)
    {
        uint occupied = sending ? unchecked(written - Get(tx + ReadPos)) : unchecked(Get(rx + WritePos) - read);
        if (occupied > Capacity) throw new IOException("invalid data ring cursor");
        return sending ? Capacity - (int)occupied : (int)occupied;
    }
    int Await(bool sending, int need)
    {
        if (Volatile.Read(ref stopped) != 0) throw new EndOfStreamException("data ring stopped");
        int available = Available(sending);
        if (available >= need) { Thread.MemoryBarrier(); return available; }
        long deadline = Environment.TickCount64 + 120000;
        // Briefly spin for an already-running peer. Before sleeping, arm then
        // recheck under a full fence to make a racing SetEvent impossible to lose.
        for (int i = 0; i < (server ? 80 : 48); ++i)
        {
            Thread.SpinWait(8);
            if ((available = Available(sending)) >= need) { Thread.MemoryBarrier(); return available; }
        }
        // Only the reader waits on the auto-reset event. A writer under backpressure
        // must not steal a notification intended for a concurrent response reader.
        if (!sending) Put(tx + Waiting, 1);
        try
        {
            for (;;)
            {
                Thread.MemoryBarrier();
                if (Volatile.Read(ref stopped) != 0 || Get(rx + Closed) != 0) throw new EndOfStreamException("data ring closed");
                if ((available = Available(sending)) >= need) { Thread.MemoryBarrier(); return available; }
                if ((!server || sending) && Environment.TickCount64 >= deadline) throw new IOException("data ring timeout");
                if (sending) Thread.Sleep(1); else incoming.WaitOne(250);
            }
        }
        finally { if (!sending) Put(tx + Waiting, 0); }
    }
    void Publish(int at, uint value)
    {
        Thread.MemoryBarrier();
        Put(at, value);
        Thread.MemoryBarrier();
        if (Get(rx + Waiting) != 0) outgoing.Signal();
    }
    public override int Read(Span<byte> buffer)
    {
        if (buffer.IsEmpty) return 0;
        int n = Math.Min(buffer.Length, Await(false, 1)), first = First(read, n);
        RingBytes.Read(view, Address(rx, read), buffer[..first]);
        if (first < n) RingBytes.Read(view, Address(rx, 0), buffer[first..n]);
        read = unchecked(read + (uint)n);
        Thread.MemoryBarrier();
        Put(rx + ReadPos, read);
        Received += n;
        return n;
    }
    void CopyPart(ReadOnlySpan<byte> buffer)
    {
        if (buffer.IsEmpty) return;
        int first = First(written, buffer.Length);
        RingBytes.Write(view, Address(tx, written), buffer[..first]);
        if (first < buffer.Length) RingBytes.Write(view, Address(tx, 0), buffer[first..]);
        written = unchecked(written + (uint)buffer.Length);
    }
    public override void Write(ReadOnlySpan<byte> buffer) => WriteFrame(buffer, []);
    internal void WriteFrame(ReadOnlySpan<byte> header, ReadOnlySpan<byte> payload)
    {
        int total = checked(header.Length + payload.Length);
        if (total == 0) return;
        if (total > Capacity) throw new IOException("data ring frame too large");
        Await(true, total);
        CopyPart(header);
        CopyPart(payload);
        Publish(tx + WritePos, written);
        Sent += total;
        Sends++;
    }
    public override int Read(byte[] b, int off, int n) => Read(b.AsSpan(off,n));
    public override void Write(byte[] b, int off, int n) => Write(b.AsSpan(off,n));
    public override bool CanRead => true;
    public override bool CanWrite => true;
    public override bool CanSeek => false;
    public override void Flush() { }
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    internal void Stop()
    {
        if (Interlocked.Exchange(ref stopped, 1) != 0) return;
        Put(tx + Closed, 1);
        Thread.MemoryBarrier();
        outgoing.Signal();
        if (server) incoming.Signal();
    }
    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            try { Stop(); }
            finally { view.Dispose(); section.Dispose(); incoming.Dispose(); outgoing.Dispose(); }
        }
        base.Dispose(disposing);
    }
}
