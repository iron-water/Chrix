// SPDX-License-Identifier: GPL-2.0-or-later
using Chrix.Tasks.Projection;

namespace Chrix.Tasks.Projection.Tests;

static class ReadSetTests
{
    static (MemoryCasObjectSource Objects, CasManifest Manifest, ProjectionStore Store, ProjectionGeneration Generation) Fixture()
    {
        var objects = new MemoryCasObjectSource();
        string alpha = objects.Put("alpha"u8);
        string bravo = objects.Put("bravo!"u8);
        var manifest = CasManifest.Create([
            Fixtures.Dir("src", mtimeNs: 100),
            Fixtures.File("src/a.txt", alpha, 5, mtimeNs: 100),
            Fixtures.File("b.txt", bravo, 6, mtimeNs: 100),
            Fixtures.Link("link", "src/a.txt", mtimeNs: 100),
        ]);
        var store = new ProjectionStore(objects);
        var generation = store.Publish(manifest);
        return (objects, manifest, store, generation);
    }

    public static void Run()
    {
        TestRunner.Run("readset.empty.cold.complete", () =>
        {
            var (_, _, store, generation) = Fixture();
            var session = store.OpenSession();
            var client = new FuseClient(session);
            client.Init();
            var snapshot = session.TakeReadSet();
            Check.True(snapshot.ColdWindow, "window is cold");
            Check.True(snapshot.Complete, "empty cold window is complete");
            Check.Equal(0, snapshot.Entries.Count, "no entries yet");
            Check.Equal(0, snapshot.Gaps.Count, "no gaps yet");
            Check.Equal(1L, snapshot.WindowId, "first window id");
            Check.Equal(generation.GenerationId, snapshot.GenerationId, "window generation");
            Check.Equal(generation.BaselineId, snapshot.BaselineId, "window baseline");
        });

        TestRunner.Run("readset.four.kinds", () =>
        {
            var (_, _, store, generation) = Fixture();
            var session = store.OpenSession();
            var client = new FuseClient(session);
            client.Init();

            var src = client.Lookup(1, "src");
            var file = client.Lookup(src.NodeId, "a.txt");
            var open = client.Open(file.NodeId);
            client.Read(file.NodeId, open.Fh, 0, 5);
            client.LookupErrno(src.NodeId, "nope", FuseErrno.ENOENT);
            var dir = client.Opendir(src.NodeId);
            client.ReaddirAll(src.NodeId, dir.Fh, 64);
            var link = client.Lookup(1, "link");
            client.Call(FuseOpcode.Readlink, link.NodeId, []).ExpectOk("readlink");

            var snapshot = session.TakeReadSet();
            Check.True(snapshot.ColdWindow, "cold window");
            Check.True(snapshot.Complete, "all observed operations are tracked");
            Check.Equal(0, snapshot.Gaps.Count, "no gaps");
            Check.Equal(7, snapshot.Entries.Count, "exact entry count");

            string alphaDigest = CasDigest.ComputeHex("alpha"u8);
            string linkDigest = CasDigest.ComputeHex("src/a.txt"u8);
            Check.Equal(alphaDigest, snapshot.Find(ReadEntryKind.ContentRead, "src/a.txt")!.Digest, "ContentRead file");
            Check.Equal(linkDigest, snapshot.Find(ReadEntryKind.ContentRead, "link")!.Digest, "ContentRead symlink target");
            Check.Equal(generation.Find("src")!.StatDigest, snapshot.Find(ReadEntryKind.StatOnly, "src")!.Digest, "StatOnly dir");
            Check.Equal(generation.Find("src/a.txt")!.StatDigest, snapshot.Find(ReadEntryKind.StatOnly, "src/a.txt")!.Digest, "StatOnly file");
            Check.Equal(generation.Find("link")!.StatDigest, snapshot.Find(ReadEntryKind.StatOnly, "link")!.Digest, "StatOnly symlink");
            Check.Equal(generation.Find("src")!.ListingDigest, snapshot.Find(ReadEntryKind.DirListing, "src")!.Digest, "DirListing");
            Check.Equal(null, snapshot.Find(ReadEntryKind.LookupMiss, "src/nope")!.Digest, "LookupMiss has no digest");

            // Deterministic ordering: kind then path ordinal.
            Check.Equal("ContentRead:link,ContentRead:src/a.txt,StatOnly:link,StatOnly:src,StatOnly:src/a.txt,DirListing:src,LookupMiss:src/nope",
                string.Join(",", snapshot.Entries.Select(e => $"{e.Kind}:{e.Path}")), "canonical entry order");
            Check.Equal(2, snapshot.EntriesOfKind(ReadEntryKind.ContentRead).Count, "ContentRead filter");
            Check.Equal(3, snapshot.EntriesOfKind(ReadEntryKind.StatOnly).Count, "StatOnly filter");
        });

        TestRunner.Run("readset.dedupe", () =>
        {
            var (_, _, store, _) = Fixture();
            var session = store.OpenSession();
            var client = new FuseClient(session);
            client.Init();
            var b = client.Lookup(1, "b.txt");
            var b2 = client.Lookup(1, "b.txt");
            Check.Equal(b.NodeId, b2.NodeId, "same nodeid");
            var open = client.Open(b.NodeId);
            client.Read(b.NodeId, open.Fh, 0, 2);
            client.Read(b.NodeId, open.Fh, 0, 6);
            client.Getattr(b.NodeId);
            var snapshot = session.TakeReadSet();
            Check.Equal(2, snapshot.Entries.Count, "one StatOnly and one ContentRead");
            Check.Equal(1, snapshot.EntriesOfKind(ReadEntryKind.StatOnly).Count, "StatOnly deduped");
            Check.Equal(1, snapshot.EntriesOfKind(ReadEntryKind.ContentRead).Count, "ContentRead deduped");
            Check.True(snapshot.Complete, "complete after repeated observations");
        });

        TestRunner.Run("readset.reset.makes.hot", () =>
        {
            var (_, _, store, _) = Fixture();
            var session = store.OpenSession();
            var client = new FuseClient(session);
            client.Init();

            // Reset before any request was served keeps the window cold.
            var first = session.TakeReadSet(reset: true);
            Check.True(first.Complete, "first snapshot complete");
            var stillCold = session.TakeReadSet();
            Check.True(stillCold.ColdWindow, "reset before serving requests stays cold");
            Check.True(stillCold.Complete, "still complete");
            Check.Equal(2L, stillCold.WindowId, "window id advanced");

            client.Lookup(1, "b.txt");
            var before = session.TakeReadSet();
            Check.True(before.Complete, "cold window with entries complete");
            var afterReset = session.TakeReadSet(reset: true);
            Check.True(afterReset.Complete, "returned snapshot is the pre-reset one");
            Check.Equal(1, afterReset.Entries.Count, "pre-reset snapshot retains entries");
            var hot = session.TakeReadSet();
            Check.False(hot.ColdWindow, "new window is hot");
            Check.False(hot.Complete, "hot window is incomplete");
            Check.True(hot.Gaps.Any(g => g.Kind == CoverageGapKind.HotWindow), "HotWindow gap present");
            client.Lookup(1, "src");
            Check.False(session.TakeReadSet().Complete, "hot window remains incomplete with entries");
        });

        TestRunner.Run("readset.cold.false.session", () =>
        {
            var (_, _, store, _) = Fixture();
            var session = store.OpenSession(coldWindow: false);
            var client = new FuseClient(session);
            client.Init();
            var snapshot = session.TakeReadSet();
            Check.False(snapshot.ColdWindow, "configured hot from start");
            Check.False(snapshot.Complete, "incomplete from start");
            Check.True(snapshot.Gaps.Any(g => g.Kind == CoverageGapKind.HotWindow), "HotWindow gap");
            client.Lookup(1, "b.txt");
            Check.False(session.TakeReadSet().Complete, "still incomplete after lookup");
        });

        TestRunner.Run("readset.gap.statfs", () =>
        {
            var (_, _, store, _) = Fixture();
            var session = store.OpenSession();
            var client = new FuseClient(session);
            client.Init();
            client.Lookup(1, "b.txt");
            Check.True(session.TakeReadSet().Complete, "baseline complete");
            client.Call(FuseOpcode.Statfs, 1, []).ExpectOk("STATFS");
            var snapshot = session.TakeReadSet();
            Check.False(snapshot.Complete, "STATFS is an untracked observation");
            var gap = snapshot.Gaps.Single(g => g.Kind == CoverageGapKind.UntrackedOperation);
            Check.Equal("STATFS", gap.Detail, "gap detail names the opcode");
            Check.Equal(null, gap.Path, "STATFS has no path");
            Check.Equal(1, snapshot.Entries.Count, "statfs adds no read entry");
        });

        TestRunner.Run("readset.gap.stale.generation", () =>
        {
            var objects = new MemoryCasObjectSource();
            string alpha = objects.Put("alpha"u8);
            string alpha2 = objects.Put("ALPHA2"u8);
            var a = CasManifest.Create([Fixtures.File("a.txt", alpha, 5)]);
            var b = CasManifest.Create([Fixtures.File("a.txt", alpha2, 6)]);
            var store = new ProjectionStore(objects);
            store.Publish(a);
            var session = store.OpenSession();
            var client = new FuseClient(session);
            client.Init();
            var entryA = client.Lookup(1, "a.txt");
            var openA = client.Open(entryA.NodeId);
            Check.Text("alpha", client.Read(entryA.NodeId, openA.Fh, 0, 5), "gen A read");
            Check.True(session.TakeReadSet().Complete, "pre-switch complete");

            session.SwitchGeneration(b);
            var beforeStale = session.TakeReadSet();
            Check.True(beforeStale.Gaps.Any(g => g.Kind == CoverageGapKind.GenerationChanged), "switch gap");
            session.TakeReadSet(reset: true);
            Check.Text("alpha", client.Read(entryA.NodeId, openA.Fh, 0, 5), "stale handle read after reset");
            var snapshot = session.TakeReadSet();
            Check.False(snapshot.Complete, "stale read makes hot window incomplete");
            Check.True(snapshot.Gaps.Any(g => g.Kind == CoverageGapKind.StaleGeneration && g.Path == "a.txt"), "StaleGeneration gap");
            Check.Equal(alpha, snapshot.Find(ReadEntryKind.ContentRead, "a.txt")!.Digest, "stale read still records what it observed");
        });

        TestRunner.Run("readset.gap.unreadable.object", () =>
        {
            string digest = CasDigest.ComputeHex("ghost"u8);
            var objects = new MemoryCasObjectSource();
            var manifest = CasManifest.Create([Fixtures.File("ghost.txt", digest, 5)]);
            var store = new ProjectionStore(objects);
            store.Publish(manifest);
            var session = store.OpenSession();
            var client = new FuseClient(session);
            client.Init();
            var entry = client.Lookup(1, "ghost.txt");
            var open = client.Open(entry.NodeId);
            client.Call(FuseOpcode.Read, entry.NodeId, FuseClient.ReadBody(open.Fh, 0, 5)).ExpectErrno(FuseErrno.EIO, "read");
            var snapshot = session.TakeReadSet();
            Check.False(snapshot.Complete, "unreadable object incomplete");
            Check.True(snapshot.Gaps.Any(g => g.Kind == CoverageGapKind.UnreadableObject && g.Path == "ghost.txt"), "UnreadableObject gap");
            Check.Equal(null, snapshot.Find(ReadEntryKind.ContentRead, "ghost.txt"), "no content entry");
        });

        TestRunner.Run("readset.sessions.isolated", () =>
        {
            var (_, _, store, _) = Fixture();
            var session1 = store.OpenSession();
            var session2 = store.OpenSession();
            var c1 = new FuseClient(session1);
            var c2 = new FuseClient(session2);
            c1.Init();
            c2.Init();
            var b = c1.Lookup(1, "b.txt");
            var open = c1.Open(b.NodeId);
            c1.Read(b.NodeId, open.Fh, 0, 6);
            c2.Lookup(1, "src");
            var s1 = session1.TakeReadSet();
            var s2 = session2.TakeReadSet();
            Check.True(s1.Complete && s2.Complete, "both isolated windows complete");
            Check.True(s1.Find(ReadEntryKind.ContentRead, "b.txt") != null, "session 1 content");
            Check.Equal(null, s1.Find(ReadEntryKind.StatOnly, "src"), "session 1 did not observe src");
            Check.True(s2.Find(ReadEntryKind.StatOnly, "src") != null, "session 2 stat");
            Check.Equal(null, s2.Find(ReadEntryKind.ContentRead, "b.txt"), "session 2 did not observe b.txt");
            Check.NotEqual(session1.SessionId, session2.SessionId, "session ids distinct");
        });

        TestRunner.Run("readset.partial.readdir.records.whole.listing", () =>
        {
            var (_, _, store, generation) = Fixture();
            var session = store.OpenSession();
            var client = new FuseClient(session);
            client.Init();
            var dir = client.Opendir(1);
            var page = client.Readdir(1, dir.Fh, size: 32, offset: 0);
            Check.Equal(1, page.Count, "one entry fits in 32 bytes");
            Check.Equal(".", page[0].Name, "only dot returned");
            var snapshot = session.TakeReadSet();
            Check.True(snapshot.Complete, "partial readdir is tracked");
            Check.Equal(generation.Root.ListingDigest, snapshot.Find(ReadEntryKind.DirListing, "")!.Digest,
                "DirListing digest covers the full directory");
        });

        TestRunner.Run("readset.entries.survive.forget.release", () =>
        {
            var (_, _, store, _) = Fixture();
            var session = store.OpenSession();
            var client = new FuseClient(session);
            client.Init();
            var b = client.Lookup(1, "b.txt");
            var open = client.Open(b.NodeId);
            client.Read(b.NodeId, open.Fh, 0, 6);
            client.Release(b.NodeId, open.Fh);
            client.Forget(b.NodeId, 1);
            var snapshot = session.TakeReadSet();
            Check.Equal(1, snapshot.EntriesOfKind(ReadEntryKind.StatOnly).Count, "StatOnly survives forget");
            Check.Equal(1, snapshot.EntriesOfKind(ReadEntryKind.ContentRead).Count, "ContentRead survives reference drops");
            Check.True(snapshot.Complete, "still complete");
        });
    }
}
