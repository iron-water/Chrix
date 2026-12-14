// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using Chrix.Devices;

internal static partial class Program
{
    // P4.5: msize is negotiated up to NinePShare.MaxMsize (1 MiB); one Twrite/Tread moves almost a full msize,
    // anything above the negotiated size is EINVAL, and op 6 through the broker session stays fail-closed
    // after revoke now that share I/O runs outside the session's grants lock.
    static void LargeMsize(string run)
    {
        string root = Directory.CreateDirectory(Path.Join(run, "msize")).FullName, file = Path.Join(root, "big");
        File.WriteAllBytes(file, []);
        uint max = NinePShare.MaxMsize, chunk = max - 24;
        var payload = Enumerable.Range(0, (int)chunk).Select(i => (byte)(i * 7 + 3)).ToArray();
        var share = new NinePShare(root, true);
        var session = new ResourceSession(null, null, share, Guid.NewGuid(), b => b);
        using var c = new Client(share, b => session.Dispatch(6, 0, 0, b));
        c.Call(100, w => { w.Write(4u << 20); Str(w, "9P2000.L"); }, r => Check(r.ReadUInt32() == max && Str(r) == "9P2000.L", "msize clamp"));
        c.AttachFid(); c.Walk(1, 2, "big"); c.Open(2, 2);
        c.Call(118, w => WriteArgs(w, 2, 0, chunk, payload), r => Check(r.ReadUInt32() == chunk, "full-msize write"));
        Check(HostRead(file).SequenceEqual(payload), "host bytes after full-msize write");
        ReadExact(c, 2, payload);
        c.Call(116, w => { w.Write(2u); w.Write(0UL); w.Write(chunk + 1); }, error: 22);
        Check(Throws(() => session.Dispatch(6, 0, 0, new byte[max + 1])), "oversized 9P frame reached the share");
        session.Revoke("share");
        c.Call(116, w => { w.Write(2u); w.Write(0UL); w.Write(16u); }, error: 13);
        Check(session.Denied >= 1, "revoked 9P request not counted as denied");
        Console.WriteLine($"PASS msize negotiates to {max}; {chunk}-byte Twrite/Tread exact; oversize EINVAL; revoked op 6 EACCES");
    }
    static bool Throws(Action a) { try { a(); return false; } catch (UnauthorizedAccessException) { return true; } }
}
