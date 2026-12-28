// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Text;
using Chrix.Devices;

internal static partial class Program
{
    readonly record struct Qid(byte Type, uint Version, ulong Path);
    readonly record struct Entry(Qid Id, ulong Next, byte Type, string Name);
    static void Check(bool ok, string what) { if (!ok) throw new InvalidDataException(what); }
    static void Str(BinaryWriter w, string s) { var b = Encoding.UTF8.GetBytes(s); w.Write((ushort)b.Length); w.Write(b); }
    static string Str(BinaryReader r) { int n = r.ReadUInt16(); var b = r.ReadBytes(n); Check(b.Length == n, "string length"); return Encoding.UTF8.GetString(b); }
    static Qid ReadQid(BinaryReader r) => new(r.ReadByte(), r.ReadUInt32(), r.ReadUInt64());

    // Use the actual public wire entry point. Every request checks framing, echoed tag, opcode
    // and the complete reply body, including 9P2000.L's numeric Rlerror (not a string Rerror).
    sealed class Client(NinePShare share, Func<byte[],byte[]>? transport = null) : IDisposable
    {
        public Client(string root, bool writable) : this(new NinePShare(root, writable)) { }
        readonly Func<byte[],byte[]> send = transport ?? share.Serve;
        ushort tag = 0x5432;
        public void Dispose() => share.Dispose();
        public void Call(byte type, Action<BinaryWriter> arg, Action<BinaryReader>? result = null, uint error = 0)
        {
            using var ms = new MemoryStream(); using var w = new BinaryWriter(ms);
            ushort requestTag = type == 100 ? ushort.MaxValue : ++tag;
            w.Write(0u); w.Write(type); w.Write(requestTag); arg(w);
            var req = ms.ToArray(); BinaryPrimitives.WriteUInt32LittleEndian(req, (uint)req.Length);
            var bytes = send(req); using var r = new BinaryReader(new MemoryStream(bytes));
            Check(r.ReadUInt32() == bytes.Length, $"T{type}: reply size");
            var reply = r.ReadByte(); Check(r.ReadUInt16() == requestTag, $"T{type}: reply tag");
            if (reply == 7) { var errno = r.ReadUInt32(); Check(error != 0 && errno == error, $"T{type}: errno {errno}, expected {error}"); }
            else { Check(error == 0 && reply == type + 1, $"T{type}: R{reply}, expected {(error == 0 ? type + 1 : 7)}"); result?.Invoke(r); }
            Check(r.BaseStream.Position == r.BaseStream.Length, $"T{type}: trailing reply bytes");
        }
        public void Version(uint error = 0) => Call(100, w => { w.Write(8192u); Str(w, "9P2000.L"); },
            r => Check(r.ReadUInt32() == 8192 && Str(r) == "9P2000.L", "version"), error);
        public void AttachFid(uint error = 0) =>
            Call(104, w => { w.Write(1u); w.Write(uint.MaxValue); Str(w, "test"); Str(w, ""); w.Write(0u); },
                r => Check(ReadQid(r).Type == 128, "root qid"), error);
        public void Attach(uint error = 0) { Version(); AttachFid(error); }
        public Qid Mkdir(uint parent, string name, uint error = 0)
        {
            Qid q = default;
            Call(72, w => { w.Write(parent); Str(w, name); w.Write(0x41edu); w.Write(1234u); }, r => q = ReadQid(r), error);
            return q;
        }
        public Qid Walk(uint parent, uint fid, string name, uint error = 0)
        {
            Qid q = default;
            Call(110, w => { w.Write(parent); w.Write(fid); w.Write((ushort)1); Str(w, name); },
                r => { Check(r.ReadUInt16() == 1, "walk count"); q = ReadQid(r); }, error);
            return q;
        }
        public (Qid, uint) Attr(uint fid, uint error = 0)
        {
            Qid q = default; uint mode = 0;
            Call(24, w => { w.Write(fid); w.Write(0x7ffUL); }, r => { Check((r.ReadUInt64() & 1) != 0, "getattr mode valid");
                q = ReadQid(r); mode = r.ReadUInt32(); Check(r.ReadBytes(128).Length == 128, "getattr fields"); }, error);
            return (q, mode);
        }
        public List<Entry> List(uint fid, ulong offset = 0, uint limit = 4096, uint error = 0)
        {
            List<Entry> entries = [];
            Call(40, w => { w.Write(fid); w.Write(offset); w.Write(limit); }, r => {
                uint n = r.ReadUInt32(); Check(n <= limit && n == r.BaseStream.Length - r.BaseStream.Position, "readdir size");
                while (r.BaseStream.Position < r.BaseStream.Length) {
                    var e = new Entry(ReadQid(r), r.ReadUInt64(), r.ReadByte(), Str(r));
                    Check(e.Next > offset, "readdir offset"); offset = e.Next; entries.Add(e);
                }
            }, error);
            return entries;
        }
        public void Open(uint fid, uint flags, uint error = 0) => Call(12, w => { w.Write(fid); w.Write(flags); }, r => { ReadQid(r); r.ReadUInt32(); }, error);
        public void Clunk(uint fid, uint error = 0) => Call(120, w => w.Write(fid), error: error);
    }

    static void Directories(Client c, string root)
    {
        const string name = "MiXeD-目錄"; string lower = name.ToLowerInvariant();
        c.Open(1, 0); Check(c.List(1).All(e => e.Name != name), "fresh parent");
        var q = c.Mkdir(1, name);
        Check(q.Type == 128 && q.Path != 0 && Directory.Exists(Path.Join(root, name)), "Rmkdir and host directory");
        Check(c.Walk(1, 2, name) == q, "Rwalk qid");
        var (attr, mode) = c.Attr(2); Check(attr == q && (mode & 0xf000) == 0x4000, "Rgetattr directory");
        var e = c.List(1).Single(e => e.Name == name); Check(e.Id == q && e.Type == 4, "re-enumeration on original parent fid");
        var nested = c.Mkdir(2, "nested"); var child = c.List(2).Single();
        Check(c.Walk(2, 3, "nested") == nested && nested != q && child.Id == nested && c.List(2, child.Next).Count == 0, "new fid as parent and readdir cookie");
        c.Mkdir(1, name, 17); c.Mkdir(1, "regular", 17);
        if (Directory.Exists(Path.Join(root, lower))) { // Query the actual host directory's lookup semantics.
            c.Mkdir(1, lower, 17); Check(c.Walk(1, 4, lower) == q, "case alias qid");
            Check(c.List(4).Single().Id == nested && c.List(1).Count(e => e.Name.Equals(name, StringComparison.OrdinalIgnoreCase)) == 1, "case-preserving enumeration");
            Console.WriteLine("PASS case-insensitive lookup, preserved spelling, identical alias QIDs");
        } else {
            var other = c.Mkdir(1, lower); Check(other != q && c.Walk(1, 4, lower) == other && c.List(1).Single(e => e.Name == lower).Id == other, "case-sensitive siblings");
            Console.WriteLine("PASS case-sensitive host directory keeps distinct QIDs");
        }
        foreach (uint fid in new uint[] { 2, 3, 4 }) c.Clunk(fid);
        Console.WriteLine("PASS mkdir -> walk -> getattr -> readdir; nested mkdir and EEXIST");
    }

    static void Refusals(Client c, string root, string outside)
    {
        var before = Directory.GetFileSystemEntries(root).Order().ToArray();
        c.Walk(1, 5, "regular"); c.Mkdir(5, "child", 20); c.Clunk(5); c.Mkdir(5, "bad-fid", 9);
        foreach (string s in new[] { "", ".", "..", "../outside/x", @"..\outside\x", "sub/child", "sub:stream", "end.", "end ", "bad\0name", new string('x', 256) }) c.Mkdir(1, s, 22);
        foreach (string s in new[] { "NUL.log", "CON .txt", "LPT².txt" }) c.Mkdir(1, s, 13);
        c.Call(72, w => { w.Write(1u); Str(w, "truncated"); w.Write(0u); }, error: 22);
        c.Call(72, w => { w.Write(1u); Str(w, "trailing"); w.Write(0u); w.Write(0u); w.Write((byte)1); }, error: 22);
        c.Call(72, w => { w.Write(1u); w.Write((ushort)1); w.Write((byte)0xff); w.Write(0u); w.Write(0u); }, error: 22);
        c.Walk(1, 6, "junction", 13); c.Walk(1, 6, "alias", 13);
        c.Mkdir(1, "junction", 17); c.Mkdir(1, "alias", 17);
        Check(c.Walk(1, 6, "..") == c.Attr(1).Item1, "walk .. stays at share root"); c.Clunk(6);
        c.Mkdir(1, "ephemeral"); c.Walk(1, 6, "ephemeral"); Directory.Delete(Path.Join(root, "ephemeral"), recursive: false);
        c.Mkdir(6, "not-recreated", 2); c.Clunk(6); // The old fid must not recreate its missing parent.
        using (var linkedRoot = new Client(Path.Join(root, "junction"), true)) linkedRoot.Attach(13);
        using (var ro = new Client(root, false)) {
            ro.Attach(); ro.Walk(1, 2, "MiXeD-目錄"); ro.Mkdir(1, "denied", 30); ro.Mkdir(2, "denied", 30);
            ro.Walk(1, 3, "regular"); ro.Open(3, 1, 30);
        }
        Check(before.SequenceEqual(Directory.GetFileSystemEntries(root).Order()) && !Directory.Exists(Path.Join(root, "MiXeD-目錄", "denied")), "no changes from refused requests");
        Check(File.ReadAllText(Path.Join(root, "regular")) == "original", "ordinary file unchanged");
        Check(Directory.GetFileSystemEntries(outside).SequenceEqual(new[] { Path.Join(outside, "witness") }) && File.ReadAllText(Path.Join(outside, "witness")) == "unchanged", "outside directory unchanged");
        Console.WriteLine("PASS EROFS, ENOTDIR, EBADF, invalid names/frames, junction/hardlink guards, outside unchanged");
    }

    static void FileIO(Client c, string root)
    {
        c.Call(110, w => { w.Write(1u); w.Write(7u); w.Write((ushort)0); }, r => Check(r.ReadUInt16() == 0, "clone fid"));
        Qid q = default;
        c.Call(14, w => { w.Write(7u); Str(w, "bytes"); w.Write(2u); w.Write(0x1a4u); w.Write(0u); }, r => { q = ReadQid(r); r.ReadUInt32(); });
        byte[] data = [0x66, 0, 0xff, 0x0a];
        c.Call(118, w => { w.Write(7u); w.Write(0UL); w.Write((uint)data.Length); w.Write(data); }, r => Check(r.ReadUInt32() == data.Length, "write count"));
        c.Call(50, w => { w.Write(7u); w.Write(0u); }); c.Clunk(7);
        Check(q.Type == 0 && c.Walk(1, 7, "bytes") == q, "reopen file"); c.Open(7, 0);
        c.Call(116, w => { w.Write(7u); w.Write(0UL); w.Write(32u); }, r => Check(r.ReadUInt32() == data.Length && r.ReadBytes(data.Length).SequenceEqual(data), "read bytes"));
        c.Clunk(7); c.Clunk(7, 9); Check(File.ReadAllBytes(Path.Join(root, "bytes")).SequenceEqual(data), "host bytes");
        Console.WriteLine("PASS lcreate, write, fsync, clunk, walk/lopen/read and host byte comparison");
    }

    static void RootIdentity(string run)
    {
        var owned = Directory.CreateDirectory(Path.Join(Path.GetFullPath(run), "identity"));
        string root = owned.CreateSubdirectory("granted").FullName, retired = Path.GetFullPath("original", owned.FullName);
        File.WriteAllText(Path.Join(root, "witness"), "original");
        using var active = new Client(root, true); using var ro = new Client(root, false);
        using var notAttached = new Client(root, true); // Binding precedes Tversion/Tattach.
        active.Attach(); ro.Attach();
        Check(active.List(1).Single().Name == "witness", "authorized root listing");
        active.Walk(1, 2, "witness"); active.Mkdir(1, "before"); ro.Mkdir(1, "readonly", 30);

        // An ordinary host rename of our own directory between requests. Both paths are direct
        // children of this run's fresh fixture; never replace/delete an existing destination.
        Check(Path.GetDirectoryName(root) == owned.FullName && Path.GetDirectoryName(retired) == owned.FullName, "fixture bounds");
        Directory.Move(root, retired); Directory.CreateDirectory(root);
        string newFile = Path.Join(root, "witness"); File.WriteAllText(newFile, "replacement");
        active.Attr(2, 116); active.List(1, error: 116); active.Walk(1, 3, "witness", 116); active.Mkdir(1, "denied", 116);
        Resize(active, 2, 0, 116);
        Rename(active, 1, "witness", 1, "new-name", 116);
        ro.List(1, error: 116); active.Attach(116); notAttached.Attach(116);
        Check(Directory.Exists(Path.Join(retired, "before")) && File.ReadAllText(Path.Join(retired, "witness")) == "original", "original object intact");
        Console.WriteLine("PASS root replacement: original served, host rename succeeded, RW/RO and first/repeated attach return ESTALE");

        using var fresh = new Client(root, true); fresh.Attach(); fresh.Walk(1, 2, "witness"); fresh.Open(2, 2);
        fresh.Call(116, w => { w.Write(2u); w.Write(0UL); w.Write(32u); },
            r => Check(r.ReadUInt32() == 11 && r.ReadBytes(11).AsSpan().SequenceEqual("replacement"u8), "new grant reads new object"));
        fresh.Dispose(); // This is also the broker's share-disposal path on revoke.
        fresh.Call(116, w => { w.Write(2u); w.Write(0UL); w.Write(1u); }, error: 13);
        fresh.Call(118, w => { w.Write(2u); w.Write(0UL); w.Write(1u); w.Write((byte)0); }, error: 13);
        fresh.Mkdir(1, "revoked", 13); fresh.Version(13); fresh.AttachFid(13);
        Resize(fresh, 2, 0, 13);
        Check(Directory.GetFileSystemEntries(root).SequenceEqual(new[] { newFile }) && File.ReadAllText(newFile) == "replacement", "replacement unchanged");
        using var exclusive = File.Open(newFile, FileMode.Open, FileAccess.Read, FileShare.None); // old open fid released
        string missing = Path.Join(owned.FullName, "missing"); using var unbound = new Client(missing, true);
        Directory.CreateDirectory(missing); unbound.Attach(2); // A failed initial bind never becomes a grant.
        Console.WriteLine("PASS explicit new grant required; disposal denies open-fid I/O, mkdir and reattach; failed bind stays denied");
    }

    static void Main(string[] args)
    {
        var root = Path.Join(args.Single(), "share"); var outside = Path.Join(args[0], "outside");
        using var c = new Client(root, true); c.Attach(); FileIO(c, root); Directories(c, root); Refusals(c, root, outside); c.Clunk(1);
        RootIdentity(args[0]);
        RequestEffects(args[0]); QidBudget(args[0]); ShortReplies(args[0]);
        LargeMsize(args[0]); LengthEdits(args[0]); EditorSave(args[0]); Stage6(args[0]);
        LiveShareRoundTrip(args[0]); LiveShareIdentity(args[0]);
        DataRing(args[0]);
    }
}
