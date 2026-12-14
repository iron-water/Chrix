// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Chrix.Devices;

internal static partial class Program
{
    [DllImport("kernel32", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool CreateHardLinkW(string lpFileName, string lpExistingFileName, nint lpSecurityAttributes);

    // P4.5: msize is negotiated up to NinePShare.MaxMsize (1 MiB); one Twrite/Tread moves almost a full msize,
    // anything above the negotiated size is EINVAL, and op 6 through the broker session stays fail-closed
    // after revoke now that share I/O runs outside the session's grants lock. Also covers handle-relative
    // anchor invariants: ancestor rename -> ESTALE, host hardlink on an open fid -> EACCES, and handle-based Tunlinkat.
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
        // Open-fid Tgetattr + host hardlink guard: adding a second link while fid is open must deny I/O and getattr.
        Check(c.Attr(2).Item1.Type == 0, "open-fid getattr");
        string hardlink = Path.Join(root, "big-hardlink");
        Check(CreateHardLinkW(hardlink, file, 0), "fixture CreateHardLinkW");
        try
        {
            c.Call(116, w => { w.Write(2u); w.Write(0UL); w.Write(16u); }, error: 13);
            c.Call(118, w => WriteArgs(w, 2, 0, 1, 99), error: 13);
            c.Attr(2, 13);
        }
        finally { File.Delete(hardlink); }
        c.Call(116, w => { w.Write(2u); w.Write(0UL); w.Write(16u); }, r => Check(r.ReadUInt32() == 16 && r.ReadBytes(16).SequenceEqual(payload[..16]), "read restored after removing hardlink"));
        // Handle-based Tunlinkat: non-empty dir ENOTEMPTY (39), file unlink + stale fid, empty dir rmdir.
        c.Mkdir(1, "u-dir"); c.Walk(1, 3, "u-dir");
        c.Call(14, w => CreateArgs(w, 3, "u-file"), r => { ReadQid(r); r.ReadUInt32(); });
        c.Clunk(3); c.Walk(1, 3, "u-dir"); c.Walk(3, 4, "u-file");
        c.Call(76, w => { w.Write(1u); Str(w, "u-dir"); w.Write(0x200u); }, error: 39);
        c.Call(76, w => { w.Write(3u); Str(w, "u-file"); w.Write(0u); });
        c.Attr(4, 116); c.Clunk(4); c.Clunk(3);
        c.Call(76, w => { w.Write(1u); Str(w, "u-dir"); w.Write(0x200u); });
        Check(!Directory.Exists(Path.Join(root, "u-dir")), "Tunlinkat removed dir");

        c.Call(116, w => { w.Write(2u); w.Write(0UL); w.Write(chunk + 1); }, error: 22);
        Check(Throws(() => session.Dispatch(6, 0, 0, new byte[max + 1])), "oversized 9P frame reached the share");
        session.Revoke("share");
        c.Call(116, w => { w.Write(2u); w.Write(0UL); w.Write(16u); }, error: 13);
        Check(session.Denied >= 1, "revoked 9P request not counted as denied");

        // Ancestor rename guard: Windows normally refuses renaming an ancestor of the live rootAnchor handle;
        // if the filesystem permits it, VerifyRootAnchor must still reject subsequent access with ESTALE.
        string ancWrap = Directory.CreateDirectory(Path.Join(run, "anc-wrap")).FullName;
        string anc = Directory.CreateDirectory(Path.Join(ancWrap, "anc")).FullName;
        string ancMoved = Path.Join(ancWrap, "anc-moved");
        string subRoot = Directory.CreateDirectory(Path.Join(anc, "share")).FullName;
        File.WriteAllText(Path.Join(subRoot, "w"), "orig");
        using (var ac = new Client(subRoot, true))
        {
            ac.Attach(); ac.Walk(1, 2, "w");
            bool moved = false;
            try { Directory.Move(anc, ancMoved); moved = true; } catch (IOException) { }
            if (moved)
            {
                Directory.CreateDirectory(subRoot);
                File.WriteAllText(Path.Join(subRoot, "w"), "new");
                ac.Attr(2, 116); ac.List(1, error: 116); ac.Walk(1, 3, "w", 116); ac.Attach(116);
            }
            else
            {
                string subMoved = Path.Join(anc, "share-moved");
                Directory.Move(subRoot, subMoved);
                Directory.CreateDirectory(subRoot);
                File.WriteAllText(Path.Join(subRoot, "w"), "new");
                ac.Attr(2, 116); ac.List(1, error: 116); ac.Walk(1, 3, "w", 116); ac.Attach(116);
            }
        }
        Console.WriteLine($"PASS msize negotiates to {max}; {chunk}-byte Twrite/Tread exact; open-fid hardlink EACCES; handle Tunlinkat; root/ancestor rename guard; revoked op 6 EACCES");
    }
    static bool Throws(Action a) { try { a(); return false; } catch (UnauthorizedAccessException) { return true; } }
}
