// SPDX-License-Identifier: GPL-2.0-or-later
using Chrix.Tasks.Projection;

namespace Chrix.Tasks.Projection.Tests;

static class GenerationTests
{
    static (MemoryCasObjectSource Objects, CasManifest A, CasManifest B) FixturesAB()
    {
        var objects = new MemoryCasObjectSource();
        string alpha = objects.Put("alpha"u8);
        string alpha2 = objects.Put("ALPHA2"u8);
        string bravo = objects.Put("bravo!"u8);
        string one = objects.Put("one"u8);
        string two = objects.Put("two"u8);
        string charlie = objects.Put("charlie"u8);
        string bye = objects.Put("bye"u8);
        var a = CasManifest.Create([
            Fixtures.Dir("src", mtimeNs: 100),
            Fixtures.File("src/a.txt", alpha, 5, mtimeNs: 100),
            Fixtures.File("b.txt", bravo, 6, mtimeNs: 100),
            Fixtures.Dir("tests", mtimeNs: 100),
            Fixtures.File("tests/t1.js", one, 3, mtimeNs: 100),
            Fixtures.File("gone.txt", bye, 3, mtimeNs: 100),
        ]);
        var b = CasManifest.Create([
            Fixtures.Dir("src", mtimeNs: 100),
            Fixtures.File("src/a.txt", alpha2, 6, mtimeNs: 50),
            Fixtures.File("b.txt", bravo, 6, mtimeNs: 100),
            Fixtures.Dir("tests", mtimeNs: 100),
            Fixtures.File("tests/t1.js", one, 3, mtimeNs: 100),
            Fixtures.File("tests/t2.js", two, 3, mtimeNs: 100),
            Fixtures.File("c.txt", charlie, 7, mtimeNs: 100),
        ]);
        return (objects, a, b);
    }

    static List<string> Names(IEnumerable<DirentOut> entries) => entries.Select(e => e.Name).ToList();

    public static void Run()
    {
        TestRunner.Run("generation.publish.ids.mtimes", () =>
        {
            var (objects, a, b) = FixturesAB();
            var store = new ProjectionStore(objects);
            var g1 = store.Publish(a);
            var g2 = store.Publish(b);
            Check.Equal(1L, g1.GenerationId, "first generation id");
            Check.Equal(2L, g2.GenerationId, "second generation id");
            Check.Equal("cas:" + a.Digest, g1.BaselineId, "default baseline id");
            Check.Equal(1ul, g1.Root.Id, "first root id is 1");
            Check.NotEqual(1ul, g2.Root.Id, "later root id is distinct");
            Check.True(store.Active == g2, "active generation tracks latest publish");
            Check.Equal(2, store.Generations.Count, "two generations kept");
            Check.Equal(4, g1.FileCount, "A file count");
            Check.Equal(3, g1.DirectoryCount, "A directory count includes root");
            Check.Equal(3, g2.DirectoryCount, "B directory count includes root");
            Check.Equal(5, g2.FileCount, "B file count");
            Check.Equal(0, g1.SymlinkCount + g2.SymlinkCount, "no symlinks");

            var ids1 = g1.Nodes.Values.Select(n => n.Id).ToHashSet();
            var ids2 = g2.Nodes.Values.Select(n => n.Id).ToHashSet();
            Check.Equal(g1.Nodes.Count, ids1.Count, "gen1 node ids unique");
            Check.Equal(g2.Nodes.Count, ids2.Count, "gen2 node ids unique");
            Check.False(ids1.Overlaps(ids2), "node ids are globally unique across generations");

            Check.Equal(101L, g2.Find("src/a.txt")!.MtimeNs, "changed content bumps mtime past previous");
            Check.Equal(50L, b.Entries.Single(e => e.Path == "src/a.txt").MtimeNs, "declared mtime kept in manifest");
            Check.Equal(100L, g2.Find("b.txt")!.MtimeNs, "unchanged file keeps mtime");
            Check.Equal(100L, g2.Find("src")!.MtimeNs, "dir with same children keeps mtime");
            Check.Equal(101L, g2.Find("tests")!.MtimeNs, "dir whose child names changed bumps mtime");
            Check.Equal(100L, g2.Find("tests/t2.js")!.MtimeNs, "new file keeps declared mtime");
            Check.Equal(100L, g2.Find("c.txt")!.MtimeNs, "new file keeps declared mtime");
            Check.True(g2.Find("gone.txt") == null, "removed path is absent from new generation");
            Check.True(g1.Find("gone.txt") != null, "removed path still exists in old generation");
            Check.Equal(0ul, g2.Find("src/a.txt")!.MtimeSeconds, "mtime seconds part");
            Check.Equal(101u, g2.Find("src/a.txt")!.MtimeNanos, "mtime nanoseconds part");

            // A later declared mtime larger than previous+1 is preserved.
            string digest = objects.Put("future"u8);
            var c = CasManifest.Create([
                Fixtures.File("src/a.txt", digest, 6, mtimeNs: 1000),
                Fixtures.File("b.txt", CasDigest.ComputeHex("bravo!"u8), 6, mtimeNs: 500),
            ]);
            var g3 = store.Publish(c, "custom-baseline");
            Check.Equal("custom-baseline", g3.BaselineId, "explicit baseline id");
            Check.Equal(1000L, g3.Find("src/a.txt")!.MtimeNs, "declared future mtime wins over bump");
            Check.Equal(500L, g3.Find("b.txt")!.MtimeNs, "declared metadata mtime applies to unchanged content");
            Check.Throws<ArgumentException>(() => store.Publish(c, ""), "empty baseline rejected");
            Check.Throws<ArgumentException>(() => store.Publish(c, "bad\nid"), "control char baseline rejected");
            Check.Throws<ArgumentException>(() => store.Publish(c, new string('x', 257)), "oversized baseline rejected");
        });

        TestRunner.Run("generation.switch.keeps.old.handles", () =>
        {
            var (objects, a, b) = FixturesAB();
            var store = new ProjectionStore(objects);
            var g1 = store.Publish(a);
            var sessionA = store.OpenSession();
            var clientA = new FuseClient(sessionA);
            clientA.Init();

            var srcA = clientA.Lookup(1, "src");
            var fileA = clientA.Lookup(srcA.NodeId, "a.txt");
            var openA = clientA.Open(fileA.NodeId);
            Check.Text("alpha", clientA.Read(fileA.NodeId, openA.Fh, 0, 5), "gen A read");
            var testsA = clientA.Lookup(1, "tests");
            var dirHandleA = clientA.Opendir(testsA.NodeId);
            Check.Equal(".|..|t1.js", string.Join("|", Names(clientA.ReaddirAll(testsA.NodeId, dirHandleA.Fh))), "gen A tests listing");
            var rootHandleA = clientA.Opendir(1);
            Check.Equal(".|..|b.txt|gone.txt|src|tests",
                string.Join("|", Names(clientA.ReaddirAll(1, rootHandleA.Fh))), "gen A root listing");
            var snapshotA = sessionA.TakeReadSet();
            Check.True(snapshotA.Complete, "cold gen A window complete");
            Check.Equal(1L, snapshotA.GenerationId, "window bound to gen 1");

            var g2 = store.Publish(b);
            var clientB = new FuseClient(store.OpenSession());
            clientB.Init();
            var srcB = clientB.Lookup(1, "src");
            var fileB = clientB.Lookup(srcB.NodeId, "a.txt");
            Check.NotEqual(fileA.NodeId, fileB.NodeId, "same path in new generation has a fresh nodeid");
            var openB = clientB.Open(fileB.NodeId);
            Check.Text("ALPHA2", clientB.Read(fileB.NodeId, openB.Fh, 0, 6), "gen B read");
            var testsB = clientB.Lookup(1, "tests");
            var dirHandleB = clientB.Opendir(testsB.NodeId);
            Check.Equal(".|..|t1.js|t2.js", string.Join("|", Names(clientB.ReaddirAll(testsB.NodeId, dirHandleB.Fh))), "gen B tests listing");
            clientB.LookupErrno(1, "gone.txt", FuseErrno.ENOENT);
            var cB = clientB.Lookup(1, "c.txt");
            Check.Equal(7ul, cB.Attr.Size, "new file visible in gen B");

            // The old session keeps its old generation: handles, node ids, and lookups.
            Check.Text("alpha", clientA.Read(fileA.NodeId, openA.Fh, 0, 5), "old file handle still reads A");
            var oldAttr = clientA.Getattr(fileA.NodeId);
            Check.Equal(5ul, oldAttr.Size, "old nodeid getattr still sees A attr");
            Check.Equal(100u, oldAttr.MtimeNsec, "old nodeid keeps A mtime");
            Check.Equal(".|..|t1.js", string.Join("|", Names(clientA.ReaddirAll(testsA.NodeId, dirHandleA.Fh))), "old dir handle still lists A");
            Check.Equal(".|..|b.txt|gone.txt|src|tests",
                string.Join("|", Names(clientA.ReaddirAll(1, rootHandleA.Fh))), "old root handle still lists A");
            clientA.LookupErrno(1, "c.txt", FuseErrno.ENOENT);
            Check.Equal(3ul, clientA.Lookup(1, "gone.txt").Attr.Size, "old session still sees removed file");
            Check.True(sessionA.TakeReadSet().Complete, "old session window stays complete for its own generation");
            Check.Equal(1L, sessionA.GenerationId, "session A remains bound to gen 1");
            Check.Equal(2L, store.Active!.GenerationId, "store active is gen 2");

            // Switch back to A as a third generation.
            var g3 = store.Publish(a);
            Check.Equal(3L, g3.GenerationId, "third generation id");
            var clientC = new FuseClient(store.OpenSession());
            clientC.Init();
            var aC = clientC.Lookup(1, "src");
            var fileC = clientC.Lookup(aC.NodeId, "a.txt");
            Check.NotEqual(fileB.NodeId, fileC.NodeId, "A->B->A allocates fresh node ids");
            Check.NotEqual(fileA.NodeId, fileC.NodeId, "third generation never reuses first ids");
            var openC = clientC.Open(fileC.NodeId);
            Check.Text("alpha", clientC.Read(fileC.NodeId, openC.Fh, 0, 5), "gen A again reads alpha");
            Check.Equal(102L, g3.Find("src/a.txt")!.MtimeNs, "content rollback bumps mtime past B");
            Check.Equal(102L, g3.Find("tests")!.MtimeNs, "dir listing rollback bumps mtime past B");
            Check.Equal(100L, g3.Find("b.txt")!.MtimeNs, "untouched path keeps mtime on rollback");
            Check.Equal(100L, g3.Find("src")!.MtimeNs, "dir with unchanged child names keeps mtime");
            Check.True(g3.Find("c.txt") == null, "file added in B is gone in gen 3");
            Check.True(g3.Find("gone.txt") != null, "file removed in B is back in gen 3");

            // Both older sessions are untouched by the third publish.
            Check.Text("alpha", clientA.Read(fileA.NodeId, openA.Fh, 0, 5), "session A still reads alpha");
            Check.Text("ALPHA2", clientB.Read(fileB.NodeId, openB.Fh, 0, 6), "session B still reads ALPHA2");
            Check.Equal(".|..|t1.js|t2.js", string.Join("|", Names(clientB.ReaddirAll(testsB.NodeId, dirHandleB.Fh))), "session B listing intact");
            clientA.Release(fileA.NodeId, openA.Fh);
            clientA.Release(testsA.NodeId, dirHandleA.Fh, directory: true);
            clientA.Release(1, rootHandleA.Fh, directory: true);
            clientB.Release(fileB.NodeId, openB.Fh);
            clientB.Release(testsB.NodeId, dirHandleB.Fh, directory: true);
        });

        TestRunner.Run("generation.inplace.rebind.handles.gaps", () =>
        {
            var (objects, a, b) = FixturesAB();
            var store = new ProjectionStore(objects);
            store.Publish(a);
            var session = store.OpenSession();
            var client = new FuseClient(session);
            client.Init();
            var src = client.Lookup(1, "src");
            var fileA = client.Lookup(src.NodeId, "a.txt");
            var openA = client.Open(fileA.NodeId);
            Check.Text("alpha", client.Read(fileA.NodeId, openA.Fh, 0, 5), "pre-switch read");
            var tests = client.Lookup(1, "tests");
            var dirA = client.Opendir(tests.NodeId);
            Check.Equal(".|..|t1.js", string.Join("|", Names(client.ReaddirAll(tests.NodeId, dirA.Fh))), "pre-switch listing");
            Check.True(session.TakeReadSet().Complete, "pre-switch window complete");

            var next = session.SwitchGeneration(b);
            Check.Equal(2L, next.GenerationId, "switch publishes next generation");
            Check.Equal(2L, session.GenerationId, "session root now gen 2");
            var srcB = client.Lookup(1, "src");
            var fileB = client.Lookup(srcB.NodeId, "a.txt");
            Check.NotEqual(fileA.NodeId, fileB.NodeId, "root lookup after switch resolves new generation");
            var openB = client.Open(fileB.NodeId);
            Check.Text("ALPHA2", client.Read(fileB.NodeId, openB.Fh, 0, 6), "new handle reads B");

            // Old handles still serve old content and old listings.
            var mixed = client.Read(fileA.NodeId, openA.Fh, 0, 5);
            Check.Text("alpha", mixed, "old handle still reads A after in-place switch");
            Check.Equal(".|..|t1.js", string.Join("|", Names(client.ReaddirAll(tests.NodeId, dirA.Fh))), "old dir handle still lists A");
            var attr = client.Getattr(fileA.NodeId);
            Check.Equal(5ul, attr.Size, "old nodeid attr still gen 1");

            var snapshot = session.TakeReadSet();
            Check.False(snapshot.Complete, "window spanning a switch is incomplete");
            Check.True(snapshot.Gaps.Any(g => g.Kind == CoverageGapKind.GenerationChanged), "GenerationChanged gap");
            Check.True(snapshot.Gaps.Any(g => g.Kind == CoverageGapKind.StaleGeneration && g.Path == "src/a.txt"),
                "stale read through old handle recorded");
            Check.True(snapshot.Gaps.Any(g => g.Kind == CoverageGapKind.StaleGeneration && g.Path == "tests"),
                "stale listing through old dir handle recorded");

            var fresh = session.TakeReadSet(reset: true);
            Check.True(fresh.Gaps.Any(g => g.Kind == CoverageGapKind.GenerationChanged), "reset snapshot is the mixed window");
            Check.False(fresh.Complete, "mixed window incomplete");
            Check.True(session.TakeReadSet().Gaps.Any(g => g.Kind == CoverageGapKind.HotWindow), "new window is hot");
            Check.Text("ALPHA2", client.Read(fileB.NodeId, openB.Fh, 0, 6), "read new handle after reset");
            Check.Text("alpha", client.Read(fileA.NodeId, openA.Fh, 0, 5), "stale read after reset");
            var after = session.TakeReadSet();
            Check.False(after.Complete, "hot window with stale read incomplete");
            Check.True(after.Gaps.Any(g => g.Kind == CoverageGapKind.StaleGeneration && g.Path == "src/a.txt"), "stale gap after reset");

            // Rebinding to the same generation is a no-op; a foreign generation is rejected.
            session.Rebind(next);
            var foreignStore = new ProjectionStore(objects);
            var foreign = foreignStore.Publish(a);
            Check.Throws<ArgumentException>(() => session.Rebind(foreign), "foreign generation rejected");
            Check.Equal(2L, session.GenerationId, "foreign rebind left session unchanged");
            client.Release(fileB.NodeId, openB.Fh);
            client.Release(fileA.NodeId, openA.Fh);
            client.Release(tests.NodeId, dirA.Fh, directory: true);
        });

        TestRunner.Run("generation.switch.before.observations.stays.cold", () =>
        {
            var (objects, a, b) = FixturesAB();
            var store = new ProjectionStore(objects);
            store.Publish(a);
            var session = store.OpenSession();
            var client = new FuseClient(session);
            client.Init();
            session.SwitchGeneration(b);
            Check.Equal(2L, session.GenerationId, "session rebound to gen 2");
            var src = client.Lookup(1, "src");
            var file = client.Lookup(src.NodeId, "a.txt");
            var open = client.Open(file.NodeId);
            Check.Text("ALPHA2", client.Read(file.NodeId, open.Fh, 0, 6), "reads new generation");
            var snapshot = session.TakeReadSet();
            Check.Equal(2L, snapshot.GenerationId, "cold window re-anchored to gen 2");
            Check.Equal(store.Active!.BaselineId, snapshot.BaselineId, "window baseline follows new generation");
            Check.True(snapshot.ColdWindow, "still cold");
            Check.True(snapshot.Complete, "no gap when nothing was observed before the switch");
        });

        TestRunner.Run("generation.switch.rejects.and.atomic", () =>
        {
            var (objects, a, _) = FixturesAB();
            var store = new ProjectionStore(objects);
            store.Publish(a);
            var session = store.OpenSession();
            var client = new FuseClient(session);
            client.Init();

            Check.Throws<CasManifestException>(() => CasManifest.ParseJson("{\"version\":1,\"entries\":[{}]}"),
                "invalid manifest rejected before switch");
            Check.Equal(1L, session.GenerationId, "session unchanged after invalid manifest");
            Check.Equal(1, store.Generations.Count, "store unchanged after invalid manifest");
            var file = client.Lookup(1, "b.txt");
            var open = client.Open(file.NodeId);
            Check.Text("bravo!", client.Read(file.NodeId, open.Fh, 0, 6), "session still serves gen 1");

            // Switching to a generation whose CAS object is absent still publishes
            // lazily; the read fails closed while old handles stay valid.
            string missingDigest = CasDigest.ComputeHex("not-in-cas"u8);
            var b = CasManifest.Create([Fixtures.File("b.txt", missingDigest, 9)]);
            var next = session.SwitchGeneration(b);
            Check.Equal(2L, next.GenerationId, "switch published generation 2");
            var newB = client.Lookup(1, "b.txt");
            var newOpen = client.Open(newB.NodeId);
            client.Call(FuseOpcode.Read, newB.NodeId, FuseClient.ReadBody(newOpen.Fh, 0, 9))
                .ExpectErrno(FuseErrno.EIO, "missing object in new generation fails closed");
            Check.Text("bravo!", client.Read(file.NodeId, open.Fh, 0, 6), "old handle still reads old generation");
        });

        TestRunner.Run("generation.preview.matches.published", () =>
        {
            var (objects, a, b) = FixturesAB();
            var store = new ProjectionStore(objects);
            var g1 = store.Publish(a);
            var client = new FuseClient(store.OpenSession());
            client.Init();
            var entry = client.Lookup(1, "src");
            var file = client.Lookup(entry.NodeId, "a.txt");
            var open = client.Open(file.NodeId);
            client.Read(file.NodeId, open.Fh, 0, 5);
            client.LookupErrno(1, "missing.txt", FuseErrno.ENOENT);
            var tests = client.Lookup(1, "tests");
            var dir = client.Opendir(tests.NodeId);
            client.ReaddirAll(tests.NodeId, dir.Fh, 64);
            var prior = client.Session.TakeReadSet();
            Check.True(prior.Complete, "prior window complete");

            var preview = store.Predict(prior, b);
            var g2 = store.Publish(b);
            var published = ReadSetPredictor.Predict(prior, g2);
            Check.Equal(preview.Hit, published.Hit, "preview hit matches published");
            Check.Equal(preview.Mismatches.Count, published.Mismatches.Count, "preview mismatch count matches");
            Check.False(published.Hit, "B differs from prior A window");
            Check.Equal(g1.GenerationId, published.PriorGenerationId, "prior generation id");
            Check.Equal(g2.GenerationId, published.CandidateGenerationId, "candidate generation id");
            Check.Equal(g2.BaselineId, published.CandidateBaselineId, "candidate baseline id");
        });
    }
}
