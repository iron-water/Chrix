// SPDX-License-Identifier: GPL-2.0-or-later
using Microsoft.Win32.SafeHandles;
using System.Runtime.InteropServices;

namespace Chrix.Devices;

// Synchronous lifetime for the broker's pooled frames, asynchronous disk operations within a batch.
internal sealed class IoRingDisk : IDisposable
{
    internal readonly record struct Op(bool Write, long Offset, int Length, int BufferOffset);

    [StructLayout(LayoutKind.Sequential)]
    struct Request
    {
        internal nint File;
        internal long Offset;
        internal int Length, BufferOffset, Write;
    }

    sealed class RingHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public RingHandle() : base(true) { }
        protected override bool ReleaseHandle() { chrix_ring_close(handle); return true; }
    }

    const string Job = "chrix-job";
    [DllImport(Job, ExactSpelling = true)] static extern RingHandle chrix_ring_create();
    [DllImport(Job, ExactSpelling = true)] static extern void chrix_ring_stop(RingHandle ring);
    [DllImport(Job, ExactSpelling = true)] static extern void chrix_ring_close(nint ring);
    // Only host arrays cross this boundary. The stub pins them for this call, which
    // returns after the last completion even on cancellation, timeout, or a short I/O.
    [DllImport(Job, ExactSpelling = true)]
    static extern int chrix_ring_batch(RingHandle ring, [In] Request[] ops, int count,
        [In] byte[]? payload, int payloadSize, [In, Out] byte[] reply, int replySize, out int submitted);

    const int Limit = 64;
    readonly RingHandle ring;
    readonly object gate = new();
    readonly Request[] requests = new Request[Limit];
    readonly SafeFileHandle?[] held = new SafeFileHandle?[Limit];
    long submitted, batches;
    int maxBatch, closing;
    internal long Submitted => Volatile.Read(ref submitted);
    internal long Batches => Volatile.Read(ref batches);
    internal int MaxBatch => Volatile.Read(ref maxBatch);

    IoRingDisk(RingHandle ring) => this.ring = ring;
    internal static IoRingDisk? TryCreate()
    {
        if (!OperatingSystem.IsWindows()) return null;
        try {
            var ring = chrix_ring_create();
            if (!ring.IsInvalid) return new IoRingDisk(ring);
            ring.Dispose();
            return null;
        } catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException) {
            return null;
        }
    }

    internal bool TryBatch(FileBlock disk, ReadOnlySpan<Op> ops, byte[]? payload, byte[] reply)
        => TryBatch([disk], ops, payload, reply);

    // A single file for the entire batch or one file per operation. The RPC layer
    // splits at flushes and conflicting file ranges before offering a batch.
    internal bool TryBatch(ReadOnlySpan<FileBlock> disks, ReadOnlySpan<Op> ops, byte[]? payload, byte[] reply)
    {
        if (ops.Length is < 1 or > Limit || (disks.Length != 1 && disks.Length != ops.Length))
            throw new IOException("invalid I/O ring batch size");
        lock (gate) {
            if (Volatile.Read(ref closing) != 0) throw new IOException("I/O ring closed");
            int leases = 0;
            try {
                FileBlock? previous = null;
                nint file = 0;
                bool asyncHandle = false;
                for (int i = 0; i < ops.Length; ++i) {
                    FileBlock disk = disks[disks.Length == 1 ? 0 : i];
                    ref readonly Op op = ref ops[i];
                    var buffer = op.Write ? payload : reply;
                    if (disk == null || op.Length <= 0 || op.Offset < 0 || op.Offset > disk.Length - op.Length ||
                        buffer == null || op.BufferOffset < 0 || op.BufferOffset > buffer.Length - op.Length ||
                        (op.Write && disk.ReadOnly)) throw new IOException("invalid I/O ring file or buffer range");
                    if (disk != previous) {
                        SafeFileHandle handle = disk.FileHandle;
                        // .NET binds asynchronous FileStreams to an IOCP. Win11 rejects
                        // I/O ring operations on such files after submission (E_INVALIDARG).
                        asyncHandle |= handle.IsAsync;
                        bool added = false;
                        handle.DangerousAddRef(ref added);
                        held[leases++] = handle;
                        file = handle.DangerousGetHandle();
                        previous = disk;
                    }
                    requests[i] = new Request { File = file, Offset = op.Offset, Length = op.Length,
                        BufferOffset = op.BufferOffset, Write = op.Write ? 1 : 0 };
                }
                if (asyncHandle) return false;
                int hr = chrix_ring_batch(ring, requests, ops.Length, payload, payload?.Length ?? 0,
                    reply, reply.Length, out int sent);
                if (hr == 1 && sent == 0) return false; // S_FALSE is reserved for pre-submit fallback.
                if (sent != 0) {
                    // Even a failed batch can have modified the disk. Invalidate speculative
                    // clones before reporting the failure, and never signal fallback here.
                    for (int i = 0; i < sent; ++i)
                        if (requests[i].Write != 0) disks[disks.Length == 1 ? 0 : i].NoteWrite();
                    Interlocked.Add(ref submitted, sent);
                    Interlocked.Increment(ref batches);
                    if (sent > maxBatch) Volatile.Write(ref maxBatch, sent);
                }
                if (hr != 0 || sent != ops.Length) throw new IOException($"I/O ring batch failed (0x{hr:x8}, {sent}/{ops.Length} submitted)", hr);
                return true;
            } catch (ObjectDisposedException ex) {
                throw new IOException("I/O ring file closed", ex);
            } finally {
                while (leases > 0) {
                    SafeFileHandle handle = held[--leases]!;
                    held[leases] = null;
                    handle.DangerousRelease();
                }
            }
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref closing, 1) != 0) return;
        chrix_ring_stop(ring); // wake the consumer before waiting for its gate
        lock (gate) ring.Dispose();
    }
}
