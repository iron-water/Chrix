// SPDX-License-Identifier: GPL-2.0-or-later
using System.Reflection;
using Chrix.Devices;

internal static partial class Program
{
    static void CreateArgs(BinaryWriter w, uint fid, string name, uint flags = 2, uint mode = 0x1a4)
    { w.Write(fid); Str(w, name); w.Write(flags); w.Write(mode); w.Write(0u); }
    static void WalkArgs(BinaryWriter w, uint fid, uint dest, params string[] names)
    { w.Write(fid); w.Write(dest); w.Write((ushort)names.Length); foreach (var name in names) Str(w, name); }
    static void WriteArgs(BinaryWriter w, uint fid, ulong offset, uint count, params byte[] bytes)
    { w.Write(fid); w.Write(offset); w.Write(count); w.Write(bytes); }
    static void ReadExact(Client c, uint fid, byte[] expected) => c.Call(116,
        w => { w.Write(fid); w.Write(0UL); w.Write((uint)expected.Length); },
        r => Check(r.ReadUInt32() == expected.Length && r.ReadBytes(expected.Length).SequenceEqual(expected), "fid contents"));
    static byte[] HostRead(string path)
    {
        using var f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        var bytes = new byte[f.Length]; f.ReadExactly(bytes); return bytes;
    }

    static void RequestEffects(string run)
    {
        string root = Directory.CreateDirectory(Path.Join(run, "effects")).FullName, file = Path.Join(root, "kept");
        byte[] before = Enumerable.Range(0, 384).Select(i => (byte)(i * 11)).ToArray();
        File.WriteAllBytes(file, before);
        using var c = new Client(root, true); c.Attach(); var rootQid = c.Attr(1).Item1;
        var fileQid = c.Walk(1, 2, "kept"); c.Open(2, 2);
        int checks = 0;
        void HostUnchanged(string what) => Check(Directory.GetFileSystemEntries(root).SequenceEqual(new[] { file }) &&
            HostRead(file).SequenceEqual(before), $"{what}: host entries/bytes changed");
        void Reject(string what, Action reject)
        {
            reject(); HostUnchanged(what);
            Check(c.Attr(1).Item1 == rootQid && c.Attr(2).Item1 == fileQid, $"{what}: fid rebound");
            ReadExact(c, 2, before); // also requires the pre-existing msize, not 256
            c.Call(118, w => WriteArgs(w, 2, 0, 1, before[0]), r => Check(r.ReadUInt32() == 1, $"{what}: lost write access"));
            checks++;
        }
        void Extra(byte op, Action<BinaryWriter> valid) => c.Call(op, w => { valid(w); w.Write((byte)0); }, error: 22);
        Reject("open", () => Extra(12, w => { w.Write(2u); w.Write(0x201u); })); // WRONLY | TRUNC
        Reject("open mode", () => c.Open(2, 3, 22));
        Reject("truncate on read handle", () => c.Open(2, 0x200, 22));
        Reject("unsupported open flag", () => c.Open(2, 0x80000202u, 95));
        Reject("not a directory", () => c.Open(2, 0x10000, 20));
        Reject("unopened fid", () => {
            c.Walk(1, 3, "kept"); Extra(12, w => { w.Write(3u); w.Write(2u); });
            c.Call(118, w => WriteArgs(w, 3, 0, 1, 123), error: 9); c.Clunk(3);
        });
        Reject("create", () => Extra(14, w => CreateArgs(w, 1, "new")));
        Reject("create truncated gid", () => c.Call(14, w => { w.Write(1u); Str(w, "new"); w.Write(2u); w.Write(0x1a4u); w.Write((ushort)0); }, error: 22));
        Reject("create collision", () => c.Call(14, w => CreateArgs(w, 1, "kept", 0x202), error: 17));
        Reject("create with incompatible flags", () => c.Call(14, w => CreateArgs(w, 1, "new", 0x200), error: 22));
        Reject("create with directory type", () => c.Call(14, w => CreateArgs(w, 1, "new", 2, 0x41ed), error: 22));
        Reject("create on regular fid", () => c.Call(14, w => CreateArgs(w, 2, "new"), error: 20));
        Reject("write", () => Extra(118, w => WriteArgs(w, 2, 0, 1, 123)));
        Reject("short write payload", () => c.Call(118, w => WriteArgs(w, 2, 0, 2, 123), error: 22));
        Reject("write offset", () => c.Call(118, w => WriteArgs(w, 2, ulong.MaxValue, 1, 123), error: 22));
        Reject("fsync", () => Extra(50, w => { w.Write(2u); w.Write(1u); }));
        Reject("fsync mode", () => c.Call(50, w => { w.Write(2u); w.Write(2u); }, error: 22));
        Reject("clunk", () => Extra(120, w => w.Write(2u)));
        Reject("attach", () => { Extra(104, w => { w.Write(3u); w.Write(uint.MaxValue); Str(w, "test"); Str(w, ""); w.Write(0u); }); c.Attr(3, 9); });
        Reject("duplicate fid", () => c.Call(110, w => WalkArgs(w, 1, 2), error: 16));
        Reject("walk new fid", () => { Extra(110, w => WalkArgs(w, 1, 3, "kept")); c.Attr(3, 9); });
        Reject("walk in place", () => Extra(110, w => WalkArgs(w, 1, 1, "kept")));
        Reject("mkdir", () => Extra(72, w => { w.Write(1u); Str(w, "new"); w.Write(0x1edu); w.Write(0u); }));
        Reject("version", () => Extra(100, w => { w.Write(256u); Str(w, "9P2000.L"); }));
        Console.WriteLine($"PASS {checks} rejected requests: host entries/bytes, fid targets and read/write access unchanged");

        // A *valid* reopen refused by the OS must preserve the old read handle as well.
        c.Open(2, 0);
        using (var denyWrite = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read)) {
            c.Open(2, 0x202, 13); HostUnchanged("sharing refusal"); ReadExact(c, 2, before);
            c.Call(118, w => WriteArgs(w, 2, 0, 1, 123), error: 9);
        }
        using (var ro = new Client(root, false)) {
            ro.Attach(); ro.Walk(1, 2, "kept"); ro.Open(2, 0);
            ro.Open(2, 0x202, 30); ro.Call(14, w => CreateArgs(w, 1, "denied"), error: 30);
            ro.Call(118, w => WriteArgs(w, 2, 0, 1, 123), error: 30); HostUnchanged("read-only"); ReadExact(ro, 2, before);
        }
        c.Open(2, 0x201); Check(HostRead(file).Length == 0, "valid truncate");
        c.Call(118, w => WriteArgs(w, 2, 0, 1, 42), r => Check(r.ReadUInt32() == 1, "valid write"));
        c.Call(50, w => { w.Write(2u); w.Write(1u); }); c.Clunk(2);
        using (var exclusive = File.Open(file, FileMode.Open, FileAccess.Read, FileShare.None))
            Check(exclusive.Length == 1 && exclusive.ReadByte() == 42, "fsync/clunk did not release every handle");
        c.Call(14, w => CreateArgs(w, 1, "read-open", 0), r => { ReadQid(r); r.ReadUInt32(); });
        c.Call(118, w => WriteArgs(w, 1, 0, 1, 1), error: 9); ReadExact(c, 1, []); c.Clunk(1);
        Check(HostRead(Path.Join(root, "read-open")).Length == 0, "read-open create leaked write access");
        Console.WriteLine("PASS Win32 sharing refusal preserves old open handle; RO refusals and valid truncate/create/fsync/clunk");
    }

    static void QidBudget(string run)
    {
        string root = Directory.CreateDirectory(Path.Join(run, "qid-budget")).FullName;
        string sub = Directory.CreateDirectory(Path.Join(root, "sub")).FullName; File.WriteAllText(Path.Join(sub, "file"), "kept");
        using var share = new NinePShare(root, true); using var c = new Client(share); c.Attach(); var rootQid = c.Attr(1).Item1;
        // Test-only seed: exercise the real quota and wire responses without 65,535 host files or a product override.
        var ids = (Dictionary<string, ulong>)typeof(NinePShare).GetField("ids", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(share)!;
        while (ids.Count < 65535) ids.Add("fixture:" + ids.Count, ulong.MaxValue - (ulong)ids.Count);
        c.Call(110, w => WalkArgs(w, 1, 3, "sub", "file"), error: 28); c.Attr(3, 9);
        Check(ids.Count == 65535, "failed reply consumed last QID"); c.Walk(1, 2, "sub");
        c.Call(110, w => WalkArgs(w, 1, 1, "sub", "file"), error: 28); Check(c.Attr(1).Item1 == rootQid, "in-place fid changed on ENOSPC");
        c.Call(14, w => CreateArgs(w, 1, "new"), error: 28); c.Mkdir(1, "new-dir", 28);
        Check(c.Attr(1).Item1 == rootQid && Directory.GetFileSystemEntries(root).SequenceEqual(new[] { sub }) &&
              File.ReadAllText(Path.Join(sub, "file")) == "kept", "creation or fid change on ENOSPC");
        Console.WriteLine("PASS QID budget refusal: no file/directory, new fid, retargeted fid or consumed QID");
    }

    static void ShortReplies(string run)
    {
        string root = Directory.CreateDirectory(Path.Join(run, "short-replies")).FullName, file = Path.Join(root, "kept");
        byte[] before = [42, 0, 255]; File.WriteAllBytes(file, before);
        using var share = new NinePShare(root, true); int capacity = 256, forwarded = 0;
        byte[] Transfer(byte[] req)
        {
            // One real virtqueue chain in fixture RAM: request descriptor -> writable reply descriptor.
            var mem = new byte[2048]; var dma = new Dma(mem); var dev = new NinePDevice(p => { forwarded++; return share.Serve(p); });
            void W(uint off, uint value) => dev.Register(dma, off, 4, true, value);
            W(112, 3); W(36, 1); W(32, 1); W(112, 11); W(56, 2); W(128, 128); W(144, 256); W(160, 384); W(68, 1); W(112, 15);
            dma.W32(128, 512); dma.W32(136, (uint)req.Length); dma.W16(140, 1); dma.W16(142, 1);
            dma.W32(144, 1024); dma.W32(152, (uint)capacity); dma.W16(156, 2); dma.W16(258, 1);
            req.CopyTo(mem, 512); var rl = new List<(ulong p, ulong size)>(); dev.AppendActiveRings(rl); dev.Pump(dma, rl.ToArray()); Check(dma.U16(386) == 1, "used ring");
            return mem.AsSpan(1024, (int)dma.U32(392)).ToArray();
        }
        using var c = new Client(share, Transfer); c.Attach(); c.Walk(1, 2, "kept"); c.Open(2, 2);
        int initial = forwarded; capacity = 11;
        c.Open(2, 0x201, 90); c.Call(14, w => CreateArgs(w, 1, "new"), error: 90); c.Mkdir(1, "new-dir", 90);
        c.Version(90); c.AttachFid(90); c.Walk(1, 3, "kept", 90);
        capacity = 7; // Neither Rwrite nor Rlerror fits: transport denial, not a 9P errno.
        try { c.Call(118, w => WriteArgs(w, 2, 0, 1, 123)); throw new Exception("short receive chain accepted"); }
        catch (InvalidDataException ex) when (ex.Message == "short 9P reply buffer") { }
        Check(forwarded == initial, "short receive chain reached broker"); capacity = 256;
        c.Attr(3, 9); ReadExact(c, 2, before); Check(Directory.GetFileSystemEntries(root).SequenceEqual(new[] { file }) && HostRead(file).SequenceEqual(before), "short reply changed host");
        Console.WriteLine("PASS short virtio receive buffers rejected before broker dispatch; host and fids unchanged");
    }
}
