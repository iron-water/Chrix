// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using Chrix.Devices;

internal static partial class Program
{
    static byte[] ReadRaw(Client c, uint fid, ulong offset, uint count, uint error = 0)
    {
        byte[] got = [];
        c.Call(116, w => { w.Write(fid); w.Write(offset); w.Write(count); },
            r => { uint n = r.ReadUInt32(); Check(n <= count, "read length"); got = r.ReadBytes((int)n); }, error);
        return got;
    }

    static (Qid Id, uint Mode, ulong Size) AttrFull(Client c, uint fid, uint error = 0)
    {
        Qid q = default; uint mode = 0; ulong size = 0;
        c.Call(24, w => { w.Write(fid); w.Write(0x7ffUL); }, r => {
            Check((r.ReadUInt64() & 1) != 0, "getattr mode valid");
            q = ReadQid(r); mode = r.ReadUInt32();
            var block = r.ReadBytes(128); Check(block.Length == 128, "getattr block");
            size = BinaryPrimitives.ReadUInt64LittleEndian(block.AsSpan(24));
        }, error);
        return (q, mode, size);
    }

    static void MakeJunction(string link, string target)
    {
        var psi = new System.Diagnostics.ProcessStartInfo("cmd.exe", $"/c mklink /J \"{link}\" \"{target}\"")
        { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        using var p = System.Diagnostics.Process.Start(psi) ?? throw new InvalidDataException("mklink start");
        p.WaitForExit();
        if (p.ExitCode != 0 || !Directory.Exists(link)) throw new InvalidDataException("junction fixture failed");
    }

    // Stage 6: read-only grant keeps handle-relative validation on the metadata/read fast path.
    // FileAllInformation checks the live handle (root anchor + open file) once per request; no
    // identity is cached across requests, so host renames, replacements, hardlinks, reparse
    // points, revokes and sharing locks keep their exact prior semantics.
    static void ReadOnlyFastPath(string run)
    {
        string baseDir = Directory.CreateDirectory(Path.Join(run, "ro-fast")).FullName;
        string root = Directory.CreateDirectory(Path.Join(baseDir, "share")).FullName;
        string outside = Directory.CreateDirectory(Path.Join(baseDir, "outside")).FullName;
        File.WriteAllText(Path.Join(outside, "witness"), "unchanged");
        string sub = Directory.CreateDirectory(Path.Join(root, "sub")).FullName;
        byte[] content = Enumerable.Range(0, 300).Select(i => (byte)(i * 13 + 5)).ToArray();
        string dataPath = Path.Join(sub, "data");
        File.WriteAllBytes(dataPath, content);
        File.WriteAllText(Path.Join(root, "regular"), "original");
        File.WriteAllText(Path.Join(root, "linked"), "two names");
        Check(CreateHardLinkW(Path.Join(root, "alias"), Path.Join(root, "linked"), 0), "fixture hardlink");
        MakeJunction(Path.Join(root, "junction"), outside);
        string victim = Path.Join(root, "victim"); File.WriteAllText(victim, "old");

        using var share = new NinePShare(root, false, true);
        Check(share.StatsEnabled, "stats enabled for RO share");
        using var c = new Client(share);
        c.Attach();
        for (int op = 0; op < 6; op++) Check(share.StatCount(op) == 0, "no metric before op");
        Check(share.StatsLine() == null, "no stats line before requests");

        c.Walk(1, 2, "sub"); var dataQid = c.Walk(2, 3, "data");
        for (int op = 0; op < 6; op++) Check(share.StatCount(op) == 0, "walk is not a tracked op");
        var rootStat = AttrFull(c, 1);
        Check((rootStat.Mode & 0x1ff) == 0x16d && rootStat.Id.Type == 128, "RO root mode 0555");
        Check(share.StatCount(1) == 1 && share.StatBytes(1) == 12, "RO unopened stat metric");
        var dataStat = AttrFull(c, 3);
        Check(dataStat.Id == dataQid && (dataStat.Mode & 0xf000) == 0x8000 && (dataStat.Mode & 0x1ff) == 0x124, "RO file mode 0444");
        Check(dataStat.Size == (ulong)content.Length, "unopened getattr size");
        Check(share.StatCount(1) == 2 && share.StatBytes(1) == 24, "RO stat metric");

        c.Open(3, 0);
        Check(share.StatCount(0) == 1 && share.StatBytes(0) == 8, "RO open metric");
        long q0 = share.IdentityQueries;
        var openStat = AttrFull(c, 3);
        Check(openStat.Id == dataQid && openStat.Mode == dataStat.Mode && openStat.Size == (ulong)content.Length, "RO open-fid stat");
        Check(share.StatCount(1) == 3 && share.StatBytes(1) == 36, "RO open stat metric");
        Check(share.IdentityQueries - q0 == 2, "open-fid stat uses one live query per root/file handle");

        q0 = share.IdentityQueries;
        ReadExact(c, 3, content);
        Check(share.StatCount(2) == 1 && share.StatBytes(2) == content.Length, "RO read metric");
        Check(share.IdentityQueries - q0 == 2, "Tread uses one live query per root/file handle");
        Check(ReadRaw(c, 3, 10, 20).SequenceEqual(content[10..30]), "RO read range");
        Check(ReadRaw(c, 3, (ulong)content.Length, 5).Length == 0, "RO read past EOF");
        long rc0 = share.StatCount(2), rb0 = share.StatBytes(2);
        ReadRaw(c, 3, ulong.MaxValue, 1, 22);
        Check(share.StatCount(2) == rc0 + 1 && share.StatBytes(2) == rb0, "invalid read offset counted without payload");
        long fs0 = share.StatCount(5);
        c.Call(50, w => { w.Write(3u); w.Write(0u); });
        Check(share.StatCount(5) == fs0 + 1 && share.StatBytes(5) == 8, "RO fsync metric");

        // Writes and mutations stay EROFS on a read-only grant.
        long wc0 = share.StatCount(3), wb0 = share.StatBytes(3);
        c.Call(118, w => WriteArgs(w, 3, 0, 1, 1), error: 30);
        Check(share.StatCount(3) == wc0 + 1 && share.StatBytes(3) == wb0, "RO write denied without payload");
        long oc0 = share.StatCount(0);
        c.Open(3, 1, 30);
        Check(share.StatCount(0) == oc0 + 1, "RO write-open counted");
        oc0 = share.StatCount(0);
        c.Call(14, w => CreateArgs(w, 1, "denied"), error: 30);
        Check(share.StatCount(0) == oc0 + 1, "RO create counted");
        long rn0 = share.StatCount(4), rnb0 = share.StatBytes(4);
        Rename(c, 1, "regular", 1, "moved", 30);
        Check(share.StatCount(4) == rn0 + 1 && share.StatBytes(4) > rnb0, "RO rename counted");
        c.Mkdir(1, "denied", 30);
        c.Call(76, w => { w.Write(1u); Str(w, "regular"); w.Write(0u); }, error: 30);
        Resize(c, 3, 0, 30);
        Check(File.ReadAllText(Path.Join(root, "regular")) == "original" && !Directory.Exists(Path.Join(root, "denied"))
            && !File.Exists(Path.Join(root, "moved")), "RO denials leave host unchanged");

        // Live handle query still sees a host hardlink added while the fid is open (EACCES),
        // and recovers after the link is removed. No stale cached identity.
        string linkPath = Path.Join(sub, "data-link");
        Check(CreateHardLinkW(linkPath, dataPath, 0), "fixture hardlink on open file");
        try { ReadRaw(c, 3, 0, 4, 13); AttrFull(c, 3, 13); }
        finally { File.Delete(linkPath); }
        ReadExact(c, 3, content);

        // Host rewrites the same object in place: reads and open-fid stat see the new bytes/size.
        byte[] updated = Enumerable.Range(0, 123).Select(i => (byte)(i * 3 + 1)).ToArray();
        using (var fs = new FileStream(dataPath, FileMode.Open, FileAccess.Write, FileShare.ReadWrite)) { fs.Write(updated); fs.SetLength(updated.Length); }
        Check(AttrFull(c, 3).Size == (ulong)updated.Length, "open-fid stat reflects live size");
        ReadExact(c, 3, updated);

        // The open fid still holds its Win32 sharing lock; clunk releases it.
        bool blocked = false;
        try { using var ex = File.Open(dataPath, FileMode.Open, FileAccess.Read, FileShare.None); }
        catch (IOException) { blocked = true; }
        Check(blocked, "RO open handle retains host sharing lock");
        c.Clunk(3);
        using (var ex = File.Open(dataPath, FileMode.Open, FileAccess.Read, FileShare.None)) Check(ex.Length == updated.Length, "lock released on clunk");
        c.Walk(2, 3, "data"); c.Open(3, 0); ReadExact(c, 3, updated); c.Clunk(3);

        // Reparse points/hardlinks remain denied and hidden from readdir on the RO grant.
        c.Walk(1, 4, "junction", 13);
        c.Walk(1, 4, "alias", 13);
        var entries = c.List(1);
        Check(entries.Any(e => e.Name == "sub") && entries.Any(e => e.Name == "regular") && entries.All(e => e.Name != "junction"), "RO readdir skips junction");

        // Replacing an unopened target makes the old fid ESTALE; a fresh walk gets the new object.
        var vq = c.Walk(1, 5, "victim"); Check(vq.Path != 0, "victim qid");
        File.Delete(victim); File.WriteAllText(victim, "new");
        c.Attr(5, 116); c.Clunk(5);
        c.Walk(1, 5, "victim"); c.Open(5, 0);
        Check(ReadRaw(c, 5, 0, 3).SequenceEqual("new"u8.ToArray()), "replacement object read");
        c.Clunk(5);
        Check(File.ReadAllText(Path.Join(outside, "witness")) == "unchanged", "outside unchanged");

        // Root swap on a fresh RO grant: every access must still return ESTALE.
        string swapBase = Directory.CreateDirectory(Path.Join(baseDir, "swap")).FullName;
        string swapRoot = Directory.CreateDirectory(Path.Join(swapBase, "granted")).FullName;
        File.WriteAllText(Path.Join(swapRoot, "witness"), "original");
        using (var rs = new NinePShare(swapRoot, false, false))
        using (var rc = new Client(rs))
        {
            rc.Attach(); var wq = rc.Walk(1, 2, "witness"); Check(rc.Attr(2).Item1 == wq, "swap baseline");
            string retired = Path.Join(swapBase, "retired");
            Directory.Move(swapRoot, retired); Directory.CreateDirectory(swapRoot); File.WriteAllText(Path.Join(swapRoot, "witness"), "replacement");
            rc.Attr(2, 116); rc.List(1, error: 116); rc.Walk(1, 3, "witness", 116); ReadRaw(rc, 2, 0, 1, 116); rc.Attach(116);
            Check(File.ReadAllText(Path.Join(retired, "witness")) == "original", "swap original intact");
        }

        // Revocation still fails closed for open-fid I/O, stat, attach and mutation.
        string revRoot = Directory.CreateDirectory(Path.Join(baseDir, "revoked")).FullName;
        File.WriteAllText(Path.Join(revRoot, "f"), "kept");
        var rshare = new NinePShare(revRoot, false, false);
        var rclient = new Client(rshare);
        rclient.Attach(); rclient.Walk(1, 2, "f"); rclient.Open(2, 0);
        Check(ReadRaw(rclient, 2, 0, 4).SequenceEqual("kept"u8.ToArray()), "pre-revoke read");
        rshare.Dispose();
        ReadRaw(rclient, 2, 0, 1, 13); rclient.Attr(2, 13); rclient.Version(13); rclient.AttachFid(13);
        Check(File.ReadAllText(Path.Join(revRoot, "f")) == "kept", "revoke leaves file");
        rclient.Dispose();

        Console.WriteLine("PASS RO grant handle-relative fast path: live one-query validation, stale/hardlink/root-swap/reparse/range/lock/revoke and EROFS semantics preserved");
    }

    static void NinePMetrics(string run)
    {
        string root = Directory.CreateDirectory(Path.Join(run, "metrics")).FullName;
        string file = Path.Join(root, "t"); File.WriteAllBytes(file, [1, 2, 3, 4]);
        using var share = new NinePShare(root, true, true);
        Check(share.StatsEnabled && share.StatsLine() == null, "stats enabled but empty before requests");
        using var c = new Client(share);
        c.Attach(); c.Walk(1, 2, "t"); c.Open(2, 2);
        c.Attr(2);
        Check(ReadRaw(c, 2, 0, 4).SequenceEqual(new byte[] { 1, 2, 3, 4 }), "metrics read bytes");
        c.Call(118, w => WriteArgs(w, 2, 0, 2, 9, 8), r => Check(r.ReadUInt32() == 2, "metrics write bytes"));
        c.Call(50, w => { w.Write(2u); w.Write(1u); });
        c.Clunk(2);
        Rename(c, 1, "t", 1, "u");
        Check(share.StatCount(0) == 1 && share.StatBytes(0) == 8, "open metric count/bytes");
        Check(share.StatCount(1) == 1 && share.StatBytes(1) == 12, "stat metric count/bytes");
        Check(share.StatCount(2) == 1 && share.StatBytes(2) == 4, "read metric count/bytes");
        Check(share.StatCount(3) == 1 && share.StatBytes(3) == 2, "write metric count/bytes");
        Check(share.StatCount(4) == 1 && share.StatBytes(4) == 14, "rename metric count/bytes");
        Check(share.StatCount(5) == 1 && share.StatBytes(5) == 8, "fsync metric count/bytes");
        var line = share.StatsLine();
        Check(line != null && line.StartsWith("[9p-stats] ", StringComparison.Ordinal), "stats line prefix");
        foreach (var name in new[] { "open", "stat", "read", "write", "rename", "fsync" })
            Check(line!.Contains(name + "=req:", StringComparison.Ordinal), "stats line op " + name);
        Check(line!.Contains("read=req:1,bytes:4,ms:", StringComparison.Ordinal) && line.Contains(",avgUs:", StringComparison.Ordinal), "stats line fields");
        Check(share.StatTicks(2) >= 0 && share.StatTicks(3) >= 0, "elapsed ticks recorded");

        string? savedStats = Environment.GetEnvironmentVariable("CHRIX_9P_STATS");
        try
        {
            Environment.SetEnvironmentVariable("CHRIX_9P_STATS", null);
            using var plain = new NinePShare(root, false);
            Check(!plain.StatsEnabled && plain.StatsLine() == null, "stats off by default");
            using (var oc = new Client(plain)) { oc.Attach(); oc.Walk(1, 2, "u"); oc.Attr(2); }
            Check(plain.StatsLine() == null, "disabled share emits no stats");
        }
        finally { Environment.SetEnvironmentVariable("CHRIX_9P_STATS", savedStats); }
        Console.WriteLine("PASS 9P metrics: open/stat/read/write/rename/fsync counts, payload bytes and elapsed ticks; opt-in only");
    }

    static void NinePMetricsOutput(string run)
    {
        string root = Directory.CreateDirectory(Path.Join(run, "metrics-output")).FullName;
        File.WriteAllBytes(Path.Join(root, "o"), [1, 2, 3, 4]);
        string? old = Environment.GetEnvironmentVariable("CHRIX_9P_STATS");
        var original = Console.Error; var sw = new StringWriter();
        try
        {
            Environment.SetEnvironmentVariable("CHRIX_9P_STATS", "1");
            Console.SetError(sw);
            using (var c = new Client(root, false))
            {
                c.Attach(); c.Walk(1, 2, "o"); c.Open(2, 0); c.Attr(2);
                Check(ReadRaw(c, 2, 0, 4).SequenceEqual(new byte[] { 1, 2, 3, 4 }), "output read bytes");
                c.Call(50, w => { w.Write(2u); w.Write(0u); });
            }
            string output = sw.ToString();
            Check(output.Contains("[9p-stats]", StringComparison.Ordinal) && output.Contains("open=req:1,bytes:8", StringComparison.Ordinal)
                && output.Contains("stat=req:1,bytes:12", StringComparison.Ordinal)
                && output.Contains("read=req:1,bytes:4", StringComparison.Ordinal)
                && output.Contains("fsync=req:1,bytes:8", StringComparison.Ordinal), "9p stats wired to stderr output");
        }
        finally
        {
            Console.SetError(original);
            Environment.SetEnvironmentVariable("CHRIX_9P_STATS", old);
        }
        Console.WriteLine("PASS CHRIX_9P_STATS=1 emits [9p-stats] line on share disposal");
    }

    static void Stage6(string run)
    {
        ReadOnlyFastPath(run);
        NinePMetrics(run);
        NinePMetricsOutput(run);
    }
}
