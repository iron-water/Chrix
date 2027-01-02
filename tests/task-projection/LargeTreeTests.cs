// SPDX-License-Identifier: GPL-2.0-or-later
using System.Diagnostics;
using System.Text;
using Chrix.Tasks.Projection;

namespace Chrix.Tasks.Projection.Tests;

// 10,000-file A -> B -> A fill-and-switch test against the real FUSE wire layer.
static class LargeTreeTests
{
    const int DirCount = 100;
    const int FilesPerDir = 100;

    static string DirName(int d) => $"d{d:D3}";
    static string FileName(int f) => $"f{f:D3}";
    static string PathOf(int d, int f) => $"{DirName(d)}/{FileName(f)}";
    static string ContentOf(int d, int f) => PathOf(d, f);

    public static void Run()
    {
        TestRunner.Run("large.10k.aba", () =>
        {
            var total = Stopwatch.StartNew();
            var objects = new MemoryCasObjectSource();
            var digestA = new Dictionary<string, string>(StringComparer.Ordinal);
            var sizeA = new Dictionary<string, long>(StringComparer.Ordinal);

            var entriesA = new List<CasManifestEntry>(DirCount + DirCount * FilesPerDir);
            for (int d = 0; d < DirCount; d++) entriesA.Add(Fixtures.Dir(DirName(d), mtimeNs: 1000));
            for (int d = 0; d < DirCount; d++)
            {
                for (int f = 0; f < FilesPerDir; f++)
                {
                    byte[] data = Encoding.UTF8.GetBytes(ContentOf(d, f));
                    string path = PathOf(d, f);
                    digestA[path] = objects.Put(data);
                    sizeA[path] = data.Length;
                    entriesA.Add(Fixtures.File(path, digestA[path], data.Length, mtimeNs: 1000));
                }
            }
            var manifestA = CasManifest.Create(entriesA);

            var entriesB = new List<CasManifestEntry>(DirCount + DirCount * FilesPerDir);
            for (int d = 0; d < DirCount; d++) entriesB.Add(Fixtures.Dir(DirName(d), mtimeNs: 1000));
            for (int d = 0; d < DirCount; d++)
            {
                for (int f = 0; f < FilesPerDir; f++)
                {
                    string path = PathOf(d, f);
                    if (d < 50 && f == 0)
                    {
                        byte[] changed = Encoding.UTF8.GetBytes(ContentOf(d, f) + "-B");
                        string digest = objects.Put(changed);
                        entriesB.Add(Fixtures.File(path, digest, changed.Length, mtimeNs: 500));
                    }
                    else if (d is >= 10 and <= 19 && f == FilesPerDir - 1)
                    {
                        // removed in B
                    }
                    else
                    {
                        entriesB.Add(Fixtures.File(path, digestA[path], sizeA[path], mtimeNs: 1000));
                    }
                }
            }
            for (int d = 0; d < 10; d++)
            {
                byte[] added = Encoding.UTF8.GetBytes($"new-{DirName(d)}");
                entriesB.Add(Fixtures.File($"{DirName(d)}/new.txt", objects.Put(added), added.Length, mtimeNs: 1000));
            }
            var manifestB = CasManifest.Create(entriesB);

            Check.Equal(DirCount * FilesPerDir + DirCount, manifestA.Entries.Count, "manifest A entry count");
            Check.Equal(DirCount * FilesPerDir + DirCount, manifestB.Entries.Count, "manifest B entry count");

            var store = new ProjectionStore(objects);
            var gen1 = store.Publish(manifestA);
            Check.Equal(DirCount * FilesPerDir, gen1.FileCount, "gen1 file count");
            Check.Equal(DirCount + 1, gen1.DirectoryCount, "gen1 directory count");

            // --- Session A: cold window on generation A ---
            var sessionA = store.OpenSession();
            var clientA = new FuseClient(sessionA);
            clientA.Init();
            var rootDirA = clientA.Opendir(1);
            var rootNames = clientA.ReaddirAll(1, rootDirA.Fh, 4096).Select(e => e.Name).ToList();
            Check.Equal(2 + DirCount, rootNames.Count, "root lists . .. and 100 dirs");
            Check.Equal(".", rootNames[0], "root dot");
            Check.Equal(DirName(0), rootNames[2], "first dir sorted");
            Check.Equal(DirName(99), rootNames[^1], "last dir sorted");

            var d000A = clientA.Lookup(1, DirName(0));
            var d050A = clientA.Lookup(1, DirName(50));
            var d000DirA = clientA.Opendir(d000A.NodeId);
            var d000NamesA = clientA.ReaddirAll(d000A.NodeId, d000DirA.Fh, 4096).Select(e => e.Name).ToList();
            Check.Equal(2 + FilesPerDir, d000NamesA.Count, "d000 lists 100 files");
            var d050DirA = clientA.Opendir(d050A.NodeId);
            Check.Equal(2 + FilesPerDir, clientA.ReaddirAll(d050A.NodeId, d050DirA.Fh, 4096).Count, "d050 lists 100 files");

            var f000A = clientA.Lookup(d000A.NodeId, FileName(0));
            var f050A = clientA.Lookup(d050A.NodeId, FileName(50));
            var open000A = clientA.Open(f000A.NodeId);
            Check.Text(ContentOf(0, 0), clientA.Read(f000A.NodeId, open000A.Fh, 0, 64), "gen A d000/f000");
            var open050A = clientA.Open(f050A.NodeId);
            Check.Text(ContentOf(50, 50), clientA.Read(f050A.NodeId, open050A.Fh, 0, 64), "gen A d050/f050");
            Check.Text(ContentOf(50, 50)[3..6], clientA.Read(f050A.NodeId, open050A.Fh, 3, 3), "gen A partial read");
            clientA.Release(f050A.NodeId, open050A.Fh);
            clientA.LookupErrno(d000A.NodeId, "new.txt", FuseErrno.ENOENT);

            var snapshotA = sessionA.TakeReadSet();
            Check.True(snapshotA.Complete, "10k window A complete");
            Check.Equal(0, snapshotA.Gaps.Count, "10k window A has no gaps");
            Check.Equal(CasDigest.ComputeHex(Encoding.UTF8.GetBytes(ContentOf(0, 0))),
                snapshotA.Find(ReadEntryKind.ContentRead, PathOf(0, 0))!.Digest, "content entry for d000/f000");
            Check.Equal(gen1.Find(DirName(0))!.ListingDigest,
                snapshotA.Find(ReadEntryKind.DirListing, DirName(0))!.Digest, "d000 listing digest");
            Check.True(snapshotA.Find(ReadEntryKind.LookupMiss, "d000/new.txt") != null, "lookup miss for d000/new.txt");

            // Prediction preview before publishing B.
            var preview = store.Predict(snapshotA, manifestB);
            Check.False(preview.Hit, "B invalidates the A window");
            var previewKeys = preview.Mismatches.Select(m => $"{m.Kind}:{m.Path}:{m.Mismatch}").ToHashSet();
            foreach (string expected in new[]
            {
                "ContentRead:d000/f000:ContentChanged",
                "StatOnly:d000/f000:StatChanged",
                "StatOnly:d000:StatChanged",
                "DirListing:d000:DirListingChanged",
                "LookupMiss:d000/new.txt:LookupNowPresent",
            })
            {
                Check.True(previewKeys.Contains(expected), $"preview mismatch contains {expected}");
            }
            Check.Equal(5, preview.Mismatches.Count, "preview mismatch count");

            // --- Publish B, open a fresh session on generation B ---
            var gen2 = store.Publish(manifestB);
            Check.Equal(2L, gen2.GenerationId, "generation 2 id");
            Check.Equal(DirCount * FilesPerDir, gen2.FileCount, "gen2 file count");
            Check.Equal(DirCount + 1, gen2.DirectoryCount, "gen2 directory count");
            Check.Equal(1001L, gen2.Find("d000/f000")!.MtimeNs, "changed file mtime bumps from 1000 to 1001");
            Check.Equal(1001L, gen2.Find(DirName(0))!.MtimeNs, "d000 mtime bumps from 1000 to 1001");
            Check.Equal(1001L, gen2.Find(DirName(10))!.MtimeNs, "d010 mtime bumps because a child was removed");
            Check.Equal(1000L, gen2.Find("d050/f050")!.MtimeNs, "untouched file keeps mtime");
            Check.Equal(1000L, gen2.Find(DirName(50))!.MtimeNs, "untouched dir keeps mtime");
            Check.True(gen2.Find("d000/new.txt") != null, "added file present in B");
            Check.True(gen2.Find("d010/f099") == null, "removed file absent in B");
            Check.True(gen2.Find("d010/f098") != null, "neighbor of removed file remains");

            var sessionB = store.OpenSession();
            var clientB = new FuseClient(sessionB);
            clientB.Init();
            var d000B = clientB.Lookup(1, DirName(0));
            Check.NotEqual(d000A.NodeId, d000B.NodeId, "d000 has a fresh nodeid in gen B");
            var d000DirB = clientB.Opendir(d000B.NodeId);
            var d000NamesB = clientB.ReaddirAll(d000B.NodeId, d000DirB.Fh, 4096).Select(e => e.Name).ToList();
            Check.Equal(2 + FilesPerDir + 1, d000NamesB.Count, "d000 lists 101 children in B");
            Check.True(d000NamesB.Contains("new.txt"), "B listing includes new.txt");
            var d010B = clientB.Lookup(1, DirName(10));
            var d010DirB = clientB.Opendir(d010B.NodeId);
            Check.Equal(2 + FilesPerDir - 1, clientB.ReaddirAll(d010B.NodeId, d010DirB.Fh, 4096).Count, "d010 lists 99 children in B");

            var f000B = clientB.Lookup(d000B.NodeId, FileName(0));
            var open000B = clientB.Open(f000B.NodeId);
            Check.Text(ContentOf(0, 0) + "-B", clientB.Read(f000B.NodeId, open000B.Fh, 0, 64), "gen B d000/f000 changed");
            var f050B = clientB.Lookup(1, "d050");
            var f050BFile = clientB.Lookup(f050B.NodeId, FileName(50));
            var open050B = clientB.Open(f050BFile.NodeId);
            Check.Text(ContentOf(50, 50), clientB.Read(f050BFile.NodeId, open050B.Fh, 0, 64), "gen B d050/f050 unchanged");
            clientB.Release(f050BFile.NodeId, open050B.Fh);
            var newB = clientB.Lookup(d000B.NodeId, "new.txt");
            var newOpenB = clientB.Open(newB.NodeId);
            Check.Text($"new-{DirName(0)}", clientB.Read(newB.NodeId, newOpenB.Fh, 0, 32), "gen B new file content");
            clientB.Release(newB.NodeId, newOpenB.Fh);
            clientB.LookupErrno(d010B.NodeId, FileName(FilesPerDir - 1), FuseErrno.ENOENT);

            // Old handles/nodes from session A survive the B publish.
            Check.Text(ContentOf(0, 0), clientA.Read(f000A.NodeId, open000A.Fh, 0, 64), "old fh reads A after B publish");
            var oldAttr = clientA.Getattr(f000A.NodeId);
            Check.Equal((ulong)Encoding.UTF8.GetByteCount(ContentOf(0, 0)), oldAttr.Size, "old attr size A");
            Check.Equal(1000u, oldAttr.MtimeNsec, "old attr mtime A");
            var oldListing = clientA.ReaddirAll(d000A.NodeId, d000DirA.Fh, 4096).Select(e => e.Name).ToList();
            Check.Equal(2 + FilesPerDir, oldListing.Count, "old d000 dir handle still lists A");
            Check.False(oldListing.Contains("new.txt"), "old dir handle does not see new.txt");
            Check.Equal(2 + DirCount, clientA.ReaddirAll(1, rootDirA.Fh, 4096).Count, "old root dir handle still lists A");
            Check.True(sessionA.TakeReadSet().Complete, "session A still complete for generation 1");

            // --- Publish A again (third generation) ---
            var gen3 = store.Publish(manifestA);
            Check.Equal(3L, gen3.GenerationId, "generation 3 id");
            Check.Equal(1002L, gen3.Find("d000/f000")!.MtimeNs, "A rollback bumps changed file mtime past B");
            Check.Equal(1002L, gen3.Find(DirName(0))!.MtimeNs, "d000 rollback bumps dir mtime past B");
            Check.Equal(1002L, gen3.Find(DirName(10))!.MtimeNs, "d010 rollback bumps dir mtime past B");
            Check.Equal(1000L, gen3.Find("d050/f050")!.MtimeNs, "untouched file mtime stays 1000 across A-B-A");
            Check.Equal(1000L, gen3.Find(DirName(50))!.MtimeNs, "untouched dir mtime stays 1000 across A-B-A");
            Check.True(gen3.Find("d000/new.txt") == null, "new.txt absent again in gen3");
            Check.True(gen3.Find("d010/f099") != null, "removed file restored in gen3");

            var gen1Ids = gen1.Nodes.Values.Select(n => n.Id).ToHashSet();
            var gen2Ids = gen2.Nodes.Values.Select(n => n.Id).ToHashSet();
            var gen3Ids = gen3.Nodes.Values.Select(n => n.Id).ToHashSet();
            Check.False(gen1Ids.Overlaps(gen2Ids), "gen1/gen2 ids disjoint");
            Check.False(gen1Ids.Overlaps(gen3Ids), "gen1/gen3 ids disjoint");
            Check.False(gen2Ids.Overlaps(gen3Ids), "gen2/gen3 ids disjoint");

            var sessionC = store.OpenSession();
            var clientC = new FuseClient(sessionC);
            clientC.Init();
            var d000C = clientC.Lookup(1, DirName(0));
            var d000DirC = clientC.Opendir(d000C.NodeId);
            var d000NamesC = clientC.ReaddirAll(d000C.NodeId, d000DirC.Fh, 4096).Select(e => e.Name).ToList();
            Check.Equal(2 + FilesPerDir, d000NamesC.Count, "d000 listing back to 100 files");
            Check.False(d000NamesC.Contains("new.txt"), "new.txt gone in gen3 listing");
            var f000C = clientC.Lookup(d000C.NodeId, FileName(0));
            var open000C = clientC.Open(f000C.NodeId);
            Check.Text(ContentOf(0, 0), clientC.Read(f000C.NodeId, open000C.Fh, 0, 64), "gen3 d000/f000 back to A content");
            clientC.Release(f000C.NodeId, open000C.Fh);
            var d010C = clientC.Lookup(1, DirName(10));
            var f099C = clientC.Lookup(d010C.NodeId, FileName(FilesPerDir - 1));
            Check.Equal(9ul, f099C.Attr.Size, "restored file has A size");
            clientC.LookupErrno(d000C.NodeId, "new.txt", FuseErrno.ENOENT);

            // Old sessions from A and B remain fully independent after A -> B -> A.
            Check.Text(ContentOf(0, 0), clientA.Read(f000A.NodeId, open000A.Fh, 0, 64), "session A old fh after A-B-A");
            Check.Text(ContentOf(0, 0) + "-B", clientB.Read(f000B.NodeId, open000B.Fh, 0, 64), "session B old fh after A-B-A");
            Check.Equal(2 + FilesPerDir + 1, clientB.ReaddirAll(d000B.NodeId, d000DirB.Fh, 4096).Count, "session B listing after A-B-A");
            Check.Equal(2 + FilesPerDir - 1, clientB.ReaddirAll(d010B.NodeId, d010DirB.Fh, 4096).Count, "session B d010 listing after A-B-A");

            // Prediction of the old A window against gen3: content/listing/lookup
            // match, but metadata moved forward for the paths B touched.
            var rolled = ReadSetPredictor.Predict(snapshotA, gen3);
            Check.False(rolled.Hit, "rollback bumps stat fingerprints of changed paths");
            var rolledKeys = rolled.Mismatches.Select(m => $"{m.Kind}:{m.Path}:{m.Mismatch}").OrderBy(x => x, StringComparer.Ordinal).ToArray();
            Check.Equal("StatOnly:d000/f000:StatChanged,StatOnly:d000:StatChanged", string.Join(",", rolledKeys),
                "only stat entries moved on rollback");
            Check.Equal(null, rolled.Mismatches.FirstOrDefault(m => m.Kind == ReadEntryKind.ContentRead), "content is identical again");
            Check.Equal(null, rolled.Mismatches.FirstOrDefault(m => m.Kind == ReadEntryKind.DirListing), "listing is identical again");
            Check.Equal(null, rolled.Mismatches.FirstOrDefault(m => m.Kind == ReadEntryKind.LookupMiss), "lookup miss identical again");

            // A fresh cold window on gen3 predicts a clean hit against itself.
            var sessionD = store.OpenSession();
            var clientD = new FuseClient(sessionD);
            clientD.Init();
            var d000D = clientD.Lookup(1, DirName(0));
            var f000D = clientD.Lookup(d000D.NodeId, FileName(0));
            var openD = clientD.Open(f000D.NodeId);
            clientD.Read(f000D.NodeId, openD.Fh, 0, 64);
            clientD.Release(f000D.NodeId, openD.Fh);
            var d000DirD = clientD.Opendir(d000D.NodeId);
            clientD.ReaddirAll(d000D.NodeId, d000DirD.Fh, 4096);
            clientD.Release(d000D.NodeId, d000DirD.Fh, directory: true);
            clientD.LookupErrno(d000D.NodeId, "new.txt", FuseErrno.ENOENT);
            var snapshotD = sessionD.TakeReadSet();
            Check.True(snapshotD.Complete, "fresh gen3 window complete");
            var hit = ReadSetPredictor.Predict(snapshotD, gen3);
            Check.True(hit.Hit, "fresh gen3 read set predicts hit");
            Check.Equal(0, hit.Mismatches.Count, "no mismatches for identical generation");
            var previewHit = store.Predict(snapshotD, manifestA);
            Check.True(previewHit.Hit, "preview against the same A manifest after active=gen3 hits? " +
                "gen3 is active and identical, so declared mtimes are stable");
            Check.Equal(5, snapshotD.Entries.Count, "fresh window entry count");

            // Release the long-lived handles.
            clientA.Release(f000A.NodeId, open000A.Fh);
            clientA.Release(d000A.NodeId, d000DirA.Fh, directory: true);
            clientA.Release(d050A.NodeId, d050DirA.Fh, directory: true);
            clientA.Release(1, rootDirA.Fh, directory: true);
            clientB.Release(f000B.NodeId, open000B.Fh);
            clientB.Release(d000B.NodeId, d000DirB.Fh, directory: true);
            clientB.Release(d010B.NodeId, d010DirB.Fh, directory: true);
            clientC.Release(d000C.NodeId, d000DirC.Fh, directory: true);

            total.Stop();
            Console.WriteLine($"     10k A-B-A finished in {total.ElapsedMilliseconds} ms");
            Check.True(total.Elapsed < TimeSpan.FromSeconds(30), "10k A-B-A completes well inside 30 seconds");
        });
    }
}
