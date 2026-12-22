// SPDX-License-Identifier: GPL-2.0-or-later
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Chrix.Devices;

internal static partial class Program
{
    const string LiveGrant = "30000000000000000000000000000001", LiveMount = "/mnt/work", LiveTag = "host";
    const uint LiveSlot = 4;

    static JsonElement SaveShare(NinePShare share) => share.CaptureLive(LiveGrant, LiveSlot, LiveTag, LiveMount);
    static JsonElement SavedFid(JsonElement state, uint fid) => state.GetProperty("fids").EnumerateArray()
        .Single(f => f.GetProperty("fid").GetUInt32() == fid);
    static void LiveRefused(Action action, string diagnostic)
    {
        try { action(); }
        catch (Exception ex) when ((ex is IOException or InvalidDataException) && ex.Message.Contains(diagnostic, StringComparison.Ordinal)) { return; }
        throw new InvalidDataException("expected 9P checkpoint refusal: " + diagnostic);
    }

    static void LiveShareRoundTrip(string run)
    {
        const string directory = "MiXeD-目錄", dataFile = "Active.TXT";
        var root = Directory.CreateDirectory(Path.Join(run, "live-share")).FullName;
        var nested = Directory.CreateDirectory(Path.Join(root, directory)).FullName;
        string path = Path.Join(nested, dataFile);
        File.WriteAllText(path, "old");
        File.WriteAllText(Path.Join(root, "readme"), "read");
        File.WriteAllText(Path.Join(root, "writeonly"), "write");
        File.WriteAllText(Path.Join(root, "retired"), "retired");

        using var source = new NinePShare(root, true);
        using var a = new Client(source);
        const uint negotiated = 131072;
        a.Call(100, w => { w.Write(negotiated); Str(w, "9P2000.L"); }, r =>
            Check(r.ReadUInt32() == negotiated && Str(r) == "9P2000.L", "original msize"));
        a.AttachFid();
        Qid rootQid = a.Attr(1).Item1, dirQid = a.Walk(1, 2, directory), fileQid = a.Walk(2, 3, dataFile);
        a.Open(2, 0); a.Open(3, 0x202); // Open with TRUNC, then refill. Restore must never replay TRUNC.
        byte[] body = Enumerable.Range(0, 70000).Select(i => (byte)(i * 29)).ToArray();
        a.Call(118, w => WriteArgs(w, 3, 0, (uint)body.Length, body), r => Check(r.ReadUInt32() == body.Length, "fixture write"));
        a.Walk(1, 4, "readme"); a.Open(4, 0);
        a.Walk(1, 5, "writeonly"); a.Open(5, 1);
        ulong retired = a.Walk(1, 6, "retired").Path;
        a.Call(76, w => { w.Write(1u); Str(w, "retired"); w.Write(0u); });
        a.Attr(6, 116);

        using var json = JsonDocument.Parse(SaveShare(source).GetRawText());
        var state = json.RootElement;
        var rootId = state.GetProperty("rootIdentity");
        Check(state.GetProperty("grantRef").GetString() == LiveGrant && state.GetProperty("slot").GetUInt32() == LiveSlot
            && state.GetProperty("mountTag").GetString() == LiveTag && state.GetProperty("guestPath").GetString() == LiveMount
            && state.GetProperty("msize").GetUInt32() == negotiated && state.GetProperty("mode").GetString() == "rw", "capture mount binding and msize");
        static bool Hex(string value, int length) => value.Length == length && value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');
        var anchor = source.GetAnchorIdentity();
        Check(Hex(anchor.VolumeSerial, 16) && Hex(anchor.FileId, 32) &&
            anchor == (rootId.GetProperty("volumeSerial").GetString(), rootId.GetProperty("fileId").GetString()), "anchor identity matches checkpoint encoding");
        var dataFid = SavedFid(state, 3);
        Check(dataFid.GetProperty("access").GetString() == "readWrite" && dataFid.GetProperty("relativePath").EnumerateArray()
            .Select(s => s.GetString()).SequenceEqual(new[] { directory, dataFile })
            && SavedFid(state, 6).EnumerateObject().Select(p => p.Name).SequenceEqual(new[] { "fid", "state" }), "canonical fid capture and stale marker");
        ulong nextQid = ulong.Parse(state.GetProperty("nextQid").GetString()!, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
        Check(nextQid == retired + 1 && !state.GetRawText().Contains("retired", StringComparison.Ordinal), "high water includes discarded QID");
        File.WriteAllText(Path.Join(run, "fixture-share-live-v1.json"), state.GetRawText());

        using (var share = new NinePShare(root, true))
        {
            Check(share.GetAnchorIdentity() == anchor, "same directory gives same anchor identity before restore");
            share.ValidateGrantRoot(anchor.VolumeSerial, anchor.FileId);
            share.RestoreLive(state, LiveGrant, LiveSlot, LiveTag, LiveMount);
            using var b = new Client(share); // No Tversion/Tattach/Twalk/Tlopen on the restored fids.
            Check(b.Attr(1).Item1 == rootQid && b.Attr(2).Item1 == dirQid && b.List(2).Single().Id == fileQid, "restored directory/QIDs");
            ReadExact(b, 3, body); ReadExact(b, 4, "read"u8.ToArray()); b.Attr(6, 116); b.Clunk(6); b.Attr(6, 9);
            b.Call(116, w => { w.Write(5u); w.Write(0UL); w.Write(1u); }, error: 9);
            b.Call(118, w => WriteArgs(w, 4, 0, 1, 114), error: 9);
            b.Call(118, w => WriteArgs(w, 5, 0, 1, 87), r => Check(r.ReadUInt32() == 1, "write-only handle"));
            b.Call(118, w => WriteArgs(w, 3, 0, 1, 42), r => Check(r.ReadUInt32() == 1, "restored RW write"));
            b.Clunk(3); body[0] = 42;
            ReadExact(a, 3, body); // Same host file; different handles, no host filesystem CoW.
            File.WriteAllText(Path.Join(root, "new-entry"), "new");
            Check(b.Walk(1, 6, "new-entry").Path == nextQid, "did not reuse retired QID");
            LiveRefused(() => share.RestoreLive(state), "fresh unpublished share");
        }
        Check(HostRead(path).SequenceEqual(body), "restore never truncated or replayed file data");

        using var narrowed = new NinePShare(root, false);
        // Make the current broker's RO grant intersect the saved RW upper bound.
        narrowed.RestoreLive(state);
        var session = new ResourceSession(null, null, narrowed, Guid.NewGuid(), req => req);
        using var ro = new Client(narrowed, req => session.Dispatch(6, 0, 0, req));
        ReadExact(ro, 4, "read"u8.ToArray()); ro.Attr(2); ro.Attr(3, 116); ro.Attr(5, 116); ro.Attr(6, 116);
        ro.Mkdir(1, "denied", 30); ro.Call(118, w => WriteArgs(w, 4, 0, 1, 82), error: 30);
        var roState = SaveShare(narrowed);
        Check(roState.GetProperty("mode").GetString() == "ro" && SavedFid(roState, 3).GetProperty("state").GetString() == "stale",
            "lost write rights were not rebound as readable handles");
        using (var newWritableGrant = new NinePShare(root, true))
        {
            newWritableGrant.RestoreLive(roState);
            using var c = new Client(newWritableGrant);
            ReadExact(c, 4, "read"u8.ToArray()); c.Mkdir(1, "denied", 30); c.Open(4, 2, 30);
        }

        session.Revoke("share");
        ro.Call(116, w => { w.Write(4u); w.Write(0UL); w.Write(1u); }, error: 13);
        Check(session.Denied >= 1 && Throws(() => SaveShare(narrowed)) && Throws(() => narrowed.RestoreLive(state))
            && Throws(() => narrowed.GetAnchorIdentity()), "revoke denies I/O, capture, rebind and anchor identity lookup");
        ReadExact(a, 3, body);
        Console.WriteLine("PASS live 9P: wire I/O without renegotiation, FID kinds/access, QIDs/high water, RO intersection, same host data and per-share revoke");
    }

    static void LiveShareIdentity(string run)
    {
        var world = Directory.CreateDirectory(Path.Join(run, "live-identity")).FullName;
        string root = Directory.CreateDirectory(Path.Join(world, "share")).FullName;
        string keep = Path.Join(root, "first"), replaced = Path.Join(root, "second");
        File.WriteAllText(keep, "first"); File.WriteAllText(replaced, "second");
        JsonElement state;
        using (var source = new NinePShare(root, true))
        using (var a = new Client(source))
        {
            a.Attach(); a.Walk(1, 2, "first"); a.Open(2, 0); a.Walk(1, 3, "second");
            state = SaveShare(source);
            File.Move(replaced, Path.Join(world, "previous-file")); // Preserve old file identity.
            File.WriteAllText(replaced, "replacement");
            LiveRefused(() => SaveShare(source), "capture binding refused");
        }
        using (var share = new NinePShare(root, true))
        {
            LiveRefused(() => share.RestoreLive(state), "fid identity, kind or name changed");
            using var exclusive = File.Open(keep, FileMode.Open, FileAccess.Read, FileShare.None);
            using var b = new Client(share);
            b.Attr(1, 9); b.Attr(2, 9); // No partial FID table installed or leaked handle.
            Check(File.ReadAllText(replaced) == "replacement", "replacement file touched");
        }
        (string VolumeSerial, string FileId) originalAnchor;
        using (var share = new NinePShare(root, false))
        {
            originalAnchor = share.GetAnchorIdentity();
            Directory.Move(root, Path.Join(world, "previous-directory")); // Preserve old directory identity.
            Directory.CreateDirectory(root); File.WriteAllText(Path.Join(root, "first"), "new-root");
            LiveRefused(() => share.GetAnchorIdentity(), "grant binding refused");
        }
        using (var share = new NinePShare(root, false))
        {
            Check(share.GetAnchorIdentity() != originalAnchor, "replacement has a different anchor identity");
            LiveRefused(() => share.ValidateGrantRoot(originalAnchor.VolumeSerial, originalAnchor.FileId), "root identity does not match grant");
            LiveRefused(() => share.RestoreLive(state), "root identity does not match checkpoint");
            LiveRefused(() => share.RestoreLive(state, "40000000000000000000000000000001", LiveSlot, LiveTag, LiveMount), "mount binding differs");
        }

        Directory.Move(root, Path.Join(world, "replacement-directory"));
        Directory.Move(Path.Join(world, "previous-directory"), root);
        File.Delete(replaced); File.Move(Path.Join(world, "previous-file"), replaced);
        using var changed = new NinePShare(root, true);
        var metadata = JsonNode.Parse(state.GetRawText())!.AsObject();
        var identity = metadata["rootIdentity"]!.AsObject();
        var bound = metadata["fids"]!.AsArray().Select(f => f!["identity"]!.AsObject()).ToArray();
        static string ChangeLastHex(string s) => s[..^1] + (s[^1] == '0' ? "1" : "0");
        // Keep the checkpoint internally consistent, so it fails comparison to the real handle.
        string full = identity["fileId"]!.GetValue<string>();
        identity["fileId"] = ChangeLastHex(full); bound[0]["fileId"] = ChangeLastHex(full);
        LiveRefused(() => changed.RestoreLive(JsonSerializer.SerializeToElement(metadata)), "root identity does not match checkpoint");
        identity["fileId"] = full; bound[0]["fileId"] = full;
        string serial = identity["volumeSerial"]!.GetValue<string>();
        identity["volumeSerial"] = ChangeLastHex(serial);
        foreach (var fidIdentity in bound) fidIdentity["volumeSerial"] = ChangeLastHex(serial);
        LiveRefused(() => changed.RestoreLive(JsonSerializer.SerializeToElement(metadata)), "root identity does not match checkpoint");
        identity["volumeSerial"] = serial;
        foreach (var fidIdentity in bound) fidIdentity["volumeSerial"] = serial;
        metadata["nextQid"] = "0000000000000001";
        LiveRefused(() => changed.RestoreLive(JsonSerializer.SerializeToElement(metadata)), "high-water mark");
        metadata["nextQid"] = "ffffffffffffffff";
        changed.RestoreLive(JsonSerializer.SerializeToElement(metadata));
        using var restored = new Client(changed);
        ReadExact(restored, 2, "first"u8.ToArray());
        File.WriteAllText(Path.Join(root, "unseen"), "new");
        restored.Walk(1, 4, "unseen", 28); restored.Attr(4, 9);
        Console.WriteLine("PASS live 9P: capture/restore reject replacement file/root and high-half ID changes, rollback FIDs, QIDs never wrap");
    }
}
