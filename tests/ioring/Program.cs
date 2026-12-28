// SPDX-License-Identifier: GPL-2.0-or-later
using System.Runtime.InteropServices;
using Chrix.Devices;
using Op = Chrix.Devices.IoRingDisk.Op;

static void Check(bool ok, string reason)
{
    if (!ok) throw new Exception(reason);
}
static void Reject(Action action, string reason)
{
    try { action(); } catch (IOException) { return; }
    throw new Exception(reason);
}

const int Sector = 512, Count = 64;
bool missing = args.Contains("--missing");
if (missing) NativeLibrary.SetDllImportResolver(typeof(IoRingDisk).Assembly, (name, _, _) =>
    name == "chrix-job" ? throw new DllNotFoundException() : IntPtr.Zero);
using var ring = IoRingDisk.TryCreate();
var temp = Directory.CreateTempSubdirectory("chrix-ioring-");
try {
    string path = Path.Combine(temp.FullName, "upper"), lowerPath = Path.Combine(temp.FullName, "lower");
    byte[] original = new byte[Sector * Count], lower = new byte[Sector * Count];
    new Random(19).NextBytes(original);
    new Random(37).NextBytes(lower);
    File.WriteAllBytes(path, original);
    File.WriteAllBytes(lowerPath, lower);
    using var stream = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
    using var rw = new FileBlock(stream, false);
    using var ro = new FileBlock(new FileStream(lowerPath, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete), true);
    byte[] payload = new byte[original.Length + 11], reply = new byte[lower.Length + 101];
    new Random(73).NextBytes(payload);
    if (missing || ring == null) {
        Check(ring == null && (missing || !args.Contains("--require-native")), "expected native ring unavailable");
        rw.Write(0, payload.AsSpan(11, Sector));
        rw.Read(0, reply.AsSpan(0, Sector));
        Check(rw.WriteSeq == 1 && reply.AsSpan(0, Sector).SequenceEqual(payload.AsSpan(11, Sector)), "sync fallback");
        Console.WriteLine("PASS synchronous fallback");
        return;
    }

    Op write = new(true, 0, Sector, 11), read = new(false, 0, Sector, 52);
    Reject(() => ring.TryBatch(ro, [write], payload, reply), "write to read-only disk");
    Reject(() => ring.TryBatch(rw, [write], null, reply), "missing payload");
    Reject(() => ring.TryBatch(rw, [write, read with { Offset = long.MaxValue }], payload, reply), "offset overflow");
    Reject(() => ring.TryBatch(rw, [read with { BufferOffset = int.MaxValue }], null, reply), "buffer overflow");
    Reject(() => ring.TryBatch(rw, new Op[65], null, reply), "more than 64 operations");
    using (var iocp = new FileBlock(new FileStream(lowerPath, FileMode.Open, FileAccess.Read, FileShare.Read, 1, FileOptions.Asynchronous), true))
        Check(!ring.TryBatch([rw, iocp], [write, read], payload, reply), "IOCP-bound file must fall back before any write");
    rw.Read(0, reply.AsSpan(0, Sector));
    Check(ring.Submitted == 0 && rw.WriteSeq == 0 && reply.AsSpan(0, Sector).SequenceEqual(original.AsSpan(0, Sector)), "admission side effect");

    Span<Op> ops = stackalloc Op[Count];
    for (int i = 0; i < Count; ++i) ops[i] = new(true, (Count - 1 - i) * Sector, Sector, 11 + i * Sector);
    if (!ring.TryBatch(rw, ops, payload, reply)) {
        Check(!args.Contains("--require-native") && rw.WriteSeq == 0 && ring.Submitted == 0, "write ring unavailable");
        Check(ring.TryBatch(ro, [read], null, reply) && reply.AsSpan(52, Sector).SequenceEqual(lower.AsSpan(0, Sector)), "read-only ring");
        Console.WriteLine("PASS read-only ring, writes fall back");
        return;
    }
    rw.Flush();
    Check(rw.WriteSeq == Count && ring.Submitted == Count && ring.MaxBatch == Count && ring.Batches == 1, "write accounting");
    byte[] disk = new byte[original.Length];
    rw.Read(0, disk);
    for (int i = 0; i < Count; ++i)
        Check(disk.AsSpan((Count - 1 - i) * Sector, Sector).SequenceEqual(payload.AsSpan(11 + i * Sector, Sector)), "write offsets");

    FileBlock[] disks = new FileBlock[Count];
    Array.Fill(reply, (byte)0xa5);
    for (int i = 0; i < Count; ++i) {
        disks[i] = i % 2 == 0 ? rw : ro;
        ops[i] = new(false, i * Sector, Sector, 52 + (Count - 1 - i) * Sector);
    }
    Check(ring.TryBatch(disks, ops, null, reply), "multi-file batch");
    for (int i = 0; i < Count; ++i)
        Check(reply.AsSpan(ops[i].BufferOffset, Sector).SequenceEqual((i % 2 == 0 ? disk : lower).AsSpan(i * Sector, Sector)), "multi-file read offsets");
    Check(reply[51] == 0xa5 && reply[52 + lower.Length] == 0xa5 && ro.WriteSeq == 0, "frame bounds");

    // FileBlock caches the grant length, so shrinking after construction reaches an actual short CQE.
    stream.SetLength(2 * Sector + 13);
    Reject(() => ring.TryBatch(rw, [write, read with { Offset = 2 * Sector }], payload, reply), "short read after write must not fall back");
    Check(rw.WriteSeq == Count + 1 && ring.Submitted == 2 * Count + 2 && ring.Batches == 3, "failed batch accounting");
    Check(ring.TryBatch(rw, [read], null, reply) && reply.AsSpan(52, Sector).SequenceEqual(payload.AsSpan(11, Sector)), "reuse after draining error");
    ring.Dispose();
    Reject(() => ring.TryBatch(rw, [read], null, reply), "closed ring");
    Console.WriteLine($"PASS Windows I/O ring submitted={ring.Submitted} batches={ring.Batches} max={ring.MaxBatch} writes={rw.WriteSeq}");
} finally {
    temp.Delete(recursive: true);
}

// Models.cs also contains device declarations. No RPC client or NIC runs in this disk test.
namespace Chrix.Devices
{
    internal static class ResourceClient { internal sealed class Pending { } }
    internal abstract class EthernetDevice() : Virtio(1, 2, 0) { internal abstract bool HasPendingWake { get; } }
}
