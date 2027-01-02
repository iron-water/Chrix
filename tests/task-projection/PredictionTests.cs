// SPDX-License-Identifier: GPL-2.0-or-later
using Chrix.Tasks.Projection;

namespace Chrix.Tasks.Projection.Tests;

static class PredictionTests
{
    sealed record Scenario(MemoryCasObjectSource Objects, CasManifest A, CasManifest B, CasManifest Metadata,
        ProjectionStore Store, ProjectionGeneration GenA, ReadSetSnapshot Prior);

    static Scenario Build()
    {
        var objects = new MemoryCasObjectSource();
        string alpha = objects.Put("alpha"u8);
        string alpha2 = objects.Put("ALPHA2"u8);
        string bravo = objects.Put("bravo!"u8);
        string one = objects.Put("one"u8);
        string two = objects.Put("two"u8);

        var a = CasManifest.Create([
            Fixtures.Dir("src", mtimeNs: 100),
            Fixtures.File("src/a.txt", alpha, 5, mtimeNs: 100),
            Fixtures.File("b.txt", bravo, 6, mtimeNs: 100),
            Fixtures.Dir("tests", mtimeNs: 100),
            Fixtures.File("tests/t1.js", one, 3, mtimeNs: 100),
            Fixtures.Link("l", "src/a.txt", mtimeNs: 100),
        ]);
        var manifestB = CasManifest.Create([
            Fixtures.Dir("src", mtimeNs: 100),
            Fixtures.File("src/a.txt", alpha2, 6, mtimeNs: 100),
            Fixtures.File("b.txt", bravo, 6, mtimeNs: 100),
            Fixtures.Dir("tests", mtimeNs: 100),
            Fixtures.File("tests/t1.js", one, 3, mtimeNs: 100),
            Fixtures.File("tests/t2.js", two, 3, mtimeNs: 100),
            Fixtures.Link("l", "b.txt", mtimeNs: 100),
        ]);
        var metadata = CasManifest.Create([
            Fixtures.Dir("src", mtimeNs: 100),
            Fixtures.File("src/a.txt", alpha, 5, mtimeNs: 100),
            Fixtures.File("b.txt", bravo, 6, mtimeNs: 500),
            Fixtures.Dir("tests", mtimeNs: 100),
            Fixtures.File("tests/t1.js", one, 3, mtimeNs: 100),
            Fixtures.Link("l", "src/a.txt", mtimeNs: 100),
        ]);

        var store = new ProjectionStore(objects);
        var genA = store.Publish(a);
        var session = store.OpenSession();
        var client = new FuseClient(session);
        client.Init();

        var src = client.Lookup(1, "src");
        var file = client.Lookup(src.NodeId, "a.txt");
        var open = client.Open(file.NodeId);
        client.Read(file.NodeId, open.Fh, 0, 5);
        client.Release(file.NodeId, open.Fh);
        client.LookupErrno(src.NodeId, "missing", FuseErrno.ENOENT);
        client.LookupErrno(1, "newtop", FuseErrno.ENOENT);
        var tests = client.Lookup(1, "tests");
        var dir = client.Opendir(tests.NodeId);
        client.ReaddirAll(tests.NodeId, dir.Fh, 64);
        client.Release(tests.NodeId, dir.Fh, directory: true);
        var link = client.Lookup(1, "l");
        client.Call(FuseOpcode.Readlink, link.NodeId, []).ExpectOk("readlink");
        var bEntry = client.Lookup(1, "b.txt");
        var bOpen = client.Open(bEntry.NodeId);
        client.Read(bEntry.NodeId, bOpen.Fh, 0, 6);
        client.Release(bEntry.NodeId, bOpen.Fh);

        var prior = session.TakeReadSet();
        Check.True(prior.Complete, "scenario prior window is complete");
        return new Scenario(objects, a, manifestB, metadata, store, genA, prior);
    }

    static string Key(PredictionMismatch m) => $"{m.Kind}:{m.Path}:{m.Mismatch}";

    public static void Run()
    {
        TestRunner.Run("predict.unchanged.hit", () =>
        {
            var s = Build();
            var same = ReadSetPredictor.Predict(s.Prior, s.GenA);
            Check.True(same.Hit, "identical generation hits");
            Check.True(same.PriorComplete, "prior complete");
            Check.Equal(0, same.Mismatches.Count, "no mismatches");
            Check.Equal(s.Prior.Entries.Count, same.Checked, "all entries checked");
            Check.Equal(s.GenA.GenerationId, same.CandidateGenerationId, "candidate generation");
            Check.Equal(s.GenA.BaselineId, same.CandidateBaselineId, "candidate baseline");

            var preview = s.Store.Predict(s.Prior, s.A);
            Check.True(preview.Hit, "preview against the same manifest hits");
            Check.Equal(0, preview.Mismatches.Count, "preview has no mismatches");
        });

        TestRunner.Run("predict.content.change.misses", () =>
        {
            var s = Build();
            var genB = s.Store.Publish(s.B);
            var result = ReadSetPredictor.Predict(s.Prior, genB);
            Check.False(result.Hit, "changed content misses");
            Check.True(result.PriorComplete, "prior itself was complete");
            Check.Equal(s.Prior.Entries.Count, result.Checked, "all entries checked");
            string[] expected =
            {
                "ContentRead:l:ContentChanged",
                "ContentRead:src/a.txt:ContentChanged",
                "StatOnly:l:StatChanged",
                "StatOnly:src/a.txt:StatChanged",
                "StatOnly:tests:StatChanged",
                "DirListing:tests:DirListingChanged",
            };
            var actual = result.Mismatches.Select(Key).OrderBy(x => x, StringComparer.Ordinal).ToArray();
            Check.Equal(string.Join(",", expected.OrderBy(x => x, StringComparer.Ordinal)), string.Join(",", actual),
                "exact mismatch set for content change");
            Check.Equal(null, result.Mismatches.FirstOrDefault(m => m.Path == "src"), "untouched dir metadata still hits");
            Check.Equal(null, result.Mismatches.FirstOrDefault(m => m.Path == "b.txt"), "untouched file still hits");
            Check.Equal(null, result.Mismatches.FirstOrDefault(m => m.Path == "src/missing"), "still-missing path hits");
            Check.Equal(null, result.Mismatches.FirstOrDefault(m => m.Path == "newtop"), "still-missing top-level path hits");
        });

        TestRunner.Run("predict.lookup.miss.changes", () =>
        {
            var s = Build();
            // A previously missing path now exists.
            string ghost = s.Objects.Put("ghost"u8);
            var withFile = CasManifest.Create([
                .. s.A.Entries.Where(e => e.Path != "tests/t1.js" && e.Path != "tests"),
                Fixtures.File("src/missing", ghost, 5, mtimeNs: 100),
                Fixtures.File("newtop", ghost, 5, mtimeNs: 100),
            ]);
            var gen = s.Store.Publish(withFile);
            var result = ReadSetPredictor.Predict(s.Prior, gen);
            Check.True(result.Mismatches.Any(m => m.Kind == ReadEntryKind.LookupMiss && m.Path == "src/missing"
                && m.Mismatch == PredictionMismatchKind.LookupNowPresent), "LookupMiss now present");
            Check.True(result.Mismatches.Any(m => m.Kind == ReadEntryKind.LookupMiss && m.Path == "newtop"
                && m.Mismatch == PredictionMismatchKind.LookupNowPresent), "top-level lookup miss now present");
            Check.False(result.Hit, "hit is false");

            // A parent that was a directory becoming a file changes the error class.
            var parentFile = CasManifest.Create([
                Fixtures.File("src", CasDigest.ComputeHex("alpha"u8), 5, mtimeNs: 100),
                Fixtures.File("b.txt", CasDigest.ComputeHex("bravo!"u8), 6, mtimeNs: 100),
            ]);
            var genParent = s.Store.Publish(parentFile);
            var parentResult = ReadSetPredictor.Predict(s.Prior, genParent);
            Check.True(parentResult.Mismatches.Any(m => m.Kind == ReadEntryKind.LookupMiss && m.Path == "src/missing"
                && m.Mismatch == PredictionMismatchKind.LookupParentNotDirectory), "parent no longer a directory");
            Check.True(parentResult.Mismatches.Any(m => m.Path == "tests" && m.Mismatch == PredictionMismatchKind.DirListingMissing),
                "removed directory reported missing");
            Check.True(parentResult.Mismatches.Any(m => m.Kind == ReadEntryKind.StatOnly && m.Path == "tests"
                && m.Mismatch == PredictionMismatchKind.StatMissing), "removed directory stat missing");
        });

        TestRunner.Run("predict.metadata.only.change", () =>
        {
            var s = Build();
            var gen = s.Store.Publish(s.Metadata);
            var result = ReadSetPredictor.Predict(s.Prior, gen);
            Check.False(result.Hit, "metadata-only change invalidates stat observations");
            var mismatch = result.Mismatches.Single(m => m.Path == "b.txt");
            Check.Equal(ReadEntryKind.StatOnly, mismatch.Kind, "only StatOnly entry mismatches for b.txt");
            Check.Equal(PredictionMismatchKind.StatChanged, mismatch.Mismatch, "stat changed");
            Check.True(s.Prior.Find(ReadEntryKind.ContentRead, "b.txt") != null, "b.txt content was observed");
            Check.False(result.Mismatches.Any(m => m.Path == "b.txt" && m.Kind == ReadEntryKind.ContentRead),
                "unchanged content still matches");

            var preview = s.Store.Predict(s.Prior, s.Metadata);
            Check.Equal(result.Hit, preview.Hit, "preview hit matches published hit");
            Check.Equal(result.Mismatches.Count, preview.Mismatches.Count, "preview mismatch count matches published");
        });

        TestRunner.Run("predict.incomplete.never.hits", () =>
        {
            var s = Build();
            // Same entries, but the window is hot.
            var hotSession = new ReadOnlyFuseProjectionProbe(s);
            var hot = hotSession.HotWindowSnapshot();
            Check.False(hot.Complete, "hot window incomplete");
            var hotResult = ReadSetPredictor.Predict(hot, s.GenA);
            Check.False(hotResult.Hit, "incomplete prior can never hit");
            Check.False(hotResult.PriorComplete, "PriorComplete is false");
            Check.Equal(0, hotResult.Mismatches.Count, "entries themselves match");

            // A complete set of entries tainted by an untracked observation also misses.
            var objects = new MemoryCasObjectSource();
            var store = new ProjectionStore(objects);
            var gen = store.Publish(CasManifest.Create([Fixtures.Dir("d")]));
            var session = store.OpenSession();
            var client = new FuseClient(session);
            client.Init();
            client.Lookup(1, "d");
            client.Call(FuseOpcode.Statfs, 1, []).ExpectOk("statfs");
            var gapped = session.TakeReadSet();
            Check.False(gapped.Complete, "gap makes window incomplete");
            var gappedResult = ReadSetPredictor.Predict(gapped, gen);
            Check.False(gappedResult.Hit, "gapped prior cannot hit");
            Check.Equal(0, gappedResult.Mismatches.Count, "all recorded entries still match");
        });

        TestRunner.Run("predict.empty.prior.hits", () =>
        {
            var s = Build();
            var session = s.Store.OpenSession();
            new FuseClient(session).Init();
            var empty = session.TakeReadSet();
            Check.True(empty.Complete, "empty cold window complete");
            var result = ReadSetPredictor.Predict(empty, s.GenA);
            Check.True(result.Hit, "nothing observed, nothing can miss");
            Check.Equal(0, result.Checked, "zero entries checked");
        });

        TestRunner.Run("predict.content.read.missing.path", () =>
        {
            var s = Build();
            var withoutFile = CasManifest.Create([
                Fixtures.Dir("src", mtimeNs: 100),
                Fixtures.File("b.txt", CasDigest.ComputeHex("bravo!"u8), 6, mtimeNs: 100),
            ]);
            var gen = s.Store.Publish(withoutFile);
            var result = ReadSetPredictor.Predict(s.Prior, gen);
            Check.True(result.Mismatches.Any(m => m.Kind == ReadEntryKind.ContentRead && m.Path == "src/a.txt"
                && m.Mismatch == PredictionMismatchKind.ContentMissing), "content path missing");
            Check.True(result.Mismatches.Any(m => m.Kind == ReadEntryKind.ContentRead && m.Path == "l"
                && m.Mismatch == PredictionMismatchKind.ContentMissing), "symlink path missing");
            Check.True(result.Mismatches.Any(m => m.Kind == ReadEntryKind.DirListing && m.Path == "tests"
                && m.Mismatch == PredictionMismatchKind.DirListingMissing), "dir listing missing");
        });
    }

    // Builds a hot-window read set with the same entries as the scenario by re-running
    // the same observations on a session created without a cold window.
    sealed class ReadOnlyFuseProjectionProbe
    {
        readonly Scenario _scenario;

        public ReadOnlyFuseProjectionProbe(Scenario scenario)
        {
            _scenario = scenario;
        }

        public ReadSetSnapshot HotWindowSnapshot()
        {
            var session = _scenario.Store.OpenSession(coldWindow: false);
            var client = new FuseClient(session);
            client.Init();
            var src = client.Lookup(1, "src");
            var file = client.Lookup(src.NodeId, "a.txt");
            var open = client.Open(file.NodeId);
            client.Read(file.NodeId, open.Fh, 0, 5);
            client.Release(file.NodeId, open.Fh);
            client.LookupErrno(src.NodeId, "missing", FuseErrno.ENOENT);
            client.LookupErrno(1, "newtop", FuseErrno.ENOENT);
            var tests = client.Lookup(1, "tests");
            var dir = client.Opendir(tests.NodeId);
            client.ReaddirAll(tests.NodeId, dir.Fh, 64);
            client.Release(tests.NodeId, dir.Fh, directory: true);
            var link = client.Lookup(1, "l");
            client.Call(FuseOpcode.Readlink, link.NodeId, []).ExpectOk("readlink");
            var b = client.Lookup(1, "b.txt");
            var bOpen = client.Open(b.NodeId);
            client.Read(b.NodeId, bOpen.Fh, 0, 6);
            client.Release(b.NodeId, bOpen.Fh);
            return session.TakeReadSet();
        }
    }
}
