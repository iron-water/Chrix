// SPDX-License-Identifier: GPL-2.0-or-later
using System.Security.Cryptography;
using System.Text;
using Chrix.Tasks.Projection;

namespace Chrix.Tasks.Projection.Tests;

static class ManifestTests
{
    static string Hex(string text) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)));

    static CasManifestException Reject(Func<CasManifest> action, string message)
        => Check.Throws<CasManifestException>(() => action(), message);

    public static void Run()
    {
        TestRunner.Run("manifest.digest.helpers", () =>
        {
            string lower = Hex("alpha");
            Check.True(CasDigest.TryNormalize(lower, out string normalized), "bare hex accepted");
            Check.Equal(lower, normalized, "bare hex unchanged");
            Check.True(CasDigest.TryNormalize(lower.ToUpperInvariant(), out normalized), "uppercase hex accepted");
            Check.Equal(lower, normalized, "uppercase canonicalized");
            Check.True(CasDigest.TryNormalize("sha256:" + lower, out normalized), "prefixed hex accepted");
            Check.Equal(lower, normalized, "prefix stripped");
            Check.False(CasDigest.TryNormalize(null, out _), "null digest rejected");
            Check.False(CasDigest.TryNormalize("abc", out _), "short digest rejected");
            Check.False(CasDigest.TryNormalize(new string('g', 64), out _), "non-hex digest rejected");
            Check.False(CasDigest.TryNormalize(lower + "0", out _), "long digest rejected");
            Check.Equal(Hex(""), CasDigest.Empty, "empty digest constant");
        });

        TestRunner.Run("manifest.path.rules", () =>
        {
            Check.True(ProjectionPath.IsValidEntryPath("a"), "single segment");
            Check.True(ProjectionPath.IsValidEntryPath("src/main.c"), "two segments");
            Check.True(ProjectionPath.IsValidEntryPath("目录/文件.txt"), "unicode segments");
            Check.True(ProjectionPath.IsValidName("a.txt"), "simple name");
            foreach (string bad in new[]
            {
                "", "/abs", "a/", "a//b", "a/./b", "a/../b", "a\\b", "a\u0001b", "a\u007fb",
                new string('x', 256), "a/" + new string('y', 256),
            })
            {
                Check.False(ProjectionPath.IsValidEntryPath(bad), $"entry path rejected: {bad.Length} chars");
            }
            Check.False(ProjectionPath.IsValidName("."), "dot name rejected");
            Check.False(ProjectionPath.IsValidName(".."), "dotdot name rejected");
            Check.False(ProjectionPath.IsValidName("a/b"), "slash name rejected");
            Check.False(ProjectionPath.IsValidName(""), "empty name rejected");
            Check.Equal("src/a", ProjectionPath.Combine("src", "a"), "combine child");
            Check.Equal("a", ProjectionPath.Combine("", "a"), "combine root");
            Check.Equal("src", ProjectionPath.ParentOf("src/a.txt"), "parent of child");
            Check.Equal("", ProjectionPath.ParentOf("a.txt"), "parent of top-level");
            Check.Equal("a.txt", ProjectionPath.NameOf("src/a.txt"), "name of child");
            Check.Equal("a.txt", ProjectionPath.NameOf("a.txt"), "name of top-level");
            Check.Equal(0, ProjectionPath.Depth(""), "depth root");
            Check.Equal(2, ProjectionPath.Depth("a/b"), "depth child");
        });

        TestRunner.Run("manifest.json.roundtrip", () =>
        {
            string digest = Hex("alpha");
            string json = $$"""
            {
              "version": 1,
              "entries": [
                {"path":"src","kind":"dir","mode":493,"mtimeNs":100,"uid":1000,"gid":2000},
                {"path":"src/a.txt","kind":"file","digest":"{{digest}}","size":5,"mode":420,"mtimeNs":100},
                {"path":"link","kind":"symlink","target":"src/a.txt","mtimeNs":200}
              ]
            }
            """;
            var manifest = CasManifest.ParseJson(json);
            Check.Equal(3, manifest.Entries.Count, "explicit entry count");
            Check.Equal("link", manifest.Entries[0].Path, "entries sorted by path (0)");
            Check.Equal("src", manifest.Entries[1].Path, "entries sorted by path (1)");
            Check.Equal("src/a.txt", manifest.Entries[2].Path, "entries sorted by path (2)");
            Check.Equal(CasEntryKind.Symlink, manifest.Entries[0].Kind, "symlink kind");
            Check.Equal("src/a.txt", manifest.Entries[0].LinkTarget, "symlink target");
            Check.Equal(digest, manifest.Entries[2].Digest, "file digest");
            Check.Equal(5L, manifest.Entries[2].Size, "file size");
            Check.Equal(1000u, manifest.Entries[1].Uid, "dir uid");
            Check.Equal(2000u, manifest.Entries[1].Gid, "dir gid");

            string canonical = manifest.ToJson();
            var reparsed = CasManifest.ParseJson(canonical);
            Check.Equal(canonical, reparsed.ToJson(), "canonical JSON roundtrip");
            Check.Equal(manifest.Digest, reparsed.Digest, "manifest digest stable");
            Check.Equal(Hex(canonical), manifest.Digest, "digest is SHA-256 of canonical JSON");
            Check.True(canonical.Contains("\"version\":1", StringComparison.Ordinal), "canonical version field");

            // Prefixed and uppercase digests are canonicalized.
            var prefixed = CasManifest.ParseJson($$"""
            {"version":1,"entries":[{"path":"a","kind":"file","digest":"sha256:{{digest.ToUpperInvariant()}}","size":5}]}
            """);
            Check.Equal(digest, prefixed.Entries[0].Digest, "prefixed digest normalized");
        });

        TestRunner.Run("manifest.json.rejects", () =>
        {
            string digest = Hex("alpha");
            var cases = new (string Json, CasManifestError Code, string Name)[]
            {
                ("{", CasManifestError.InvalidJson, "invalid json"),
                ("[]", CasManifestError.InvalidJson, "root array"),
                ("{}", CasManifestError.MissingField, "missing version and entries"),
                ("""{"entries":[]}""", CasManifestError.MissingField, "missing version"),
                ("""{"version":2,"entries":[]}""", CasManifestError.UnsupportedVersion, "bad version"),
                ("""{"version":1}""", CasManifestError.MissingField, "missing entries"),
                ("""{"version":1,"entries":[],"x":1}""", CasManifestError.UnknownField, "unknown root field"),
                ("""{"version":1,"version":1,"entries":[]}""", CasManifestError.InvalidJson, "duplicate root key"),
                ("""{"version":1,"entries":[1]}""", CasManifestError.InvalidEntry, "entry not object"),
                ("""{"version":1,"entries":[{"path":"a"}]}""", CasManifestError.MissingField, "entry missing kind"),
                ("""{"version":1,"entries":[{"kind":"file"}]}""", CasManifestError.MissingField, "entry missing path"),
                ("""{"version":1,"entries":[{"path":"a","kind":"blob"}]}""", CasManifestError.InvalidKind, "bad kind"),
                ("""{"version":1,"entries":[{"path":"a","kind":"file","digest":"abc","size":1}]}""", CasManifestError.InvalidDigest, "short digest"),
                ($$"""{"version":1,"entries":[{"path":"a","kind":"file","digest":"{{digest}}"}]}""", CasManifestError.MissingField, "file missing size"),
                ($$"""{"version":1,"entries":[{"path":"a","kind":"file","size":5}]}""", CasManifestError.InvalidDigest, "file missing digest"),
                ($$"""{"version":1,"entries":[{"path":"a","kind":"file","digest":"{{digest}}","size":-1}]}""", CasManifestError.InvalidSize, "negative size"),
                ($$"""{"version":1,"entries":[{"path":"a","kind":"dir","digest":"{{digest}}"}]}""", CasManifestError.InvalidDigest, "dir with digest"),
                ("""{"version":1,"entries":[{"path":"a","kind":"dir","size":5}]}""", CasManifestError.InvalidSize, "dir with size"),
                ("""{"version":1,"entries":[{"path":"a","kind":"symlink"}]}""", CasManifestError.InvalidLinkTarget, "symlink missing target"),
                ($$"""{"version":1,"entries":[{"path":"a","kind":"symlink","target":"b","digest":"{{digest}}"}]}""", CasManifestError.InvalidDigest, "symlink with digest"),
                ("""{"version":1,"entries":[{"path":"a","kind":"dir","bogus":1}]}""", CasManifestError.UnknownField, "unknown entry field"),
                ("""{"version":1,"entries":[{"path":"a","path":"b","kind":"dir"}]}""", CasManifestError.InvalidJson, "duplicate entry key"),
                ("""{"version":1,"entries":[{"path":"/abs","kind":"dir"}]}""", CasManifestError.InvalidPath, "absolute path"),
                ("""{"version":1,"entries":[{"path":"a/../b","kind":"dir"}]}""", CasManifestError.InvalidPath, "dotdot path"),
                ("""{"version":1,"entries":[{"path":"a\\b","kind":"dir"}]}""", CasManifestError.InvalidPath, "backslash path"),
                ("""{"version":1,"entries":[{"path":"a","kind":"dir"},{"path":"a","kind":"dir"}]}""", CasManifestError.DuplicatePath, "duplicate path"),
                ($$"""{"version":1,"entries":[{"path":"a","kind":"file","digest":"{{digest}}","size":5},{"path":"a/b","kind":"dir"}]}""", CasManifestError.ParentNotDirectory, "file as parent"),
                ("""{"version":1,"entries":[{"path":"a","kind":"dir","mode":4096}]}""", CasManifestError.InvalidMode, "mode > 07777"),
                ("""{"version":1,"entries":[{"path":"a","kind":"dir","mode":-2}]}""", CasManifestError.InvalidMode, "mode -2"),
                ("""{"version":1,"entries":[{"path":"a","kind":"dir","mtimeNs":-1}]}""", CasManifestError.InvalidMtime, "negative mtime"),
                ("""{"version":1,"entries":[{"path":"a","kind":"dir","mtimeNs":1.5}]}""", CasManifestError.InvalidMtime, "fractional mtime"),
                ("""{"version":1,"entries":[{"path":"a","kind":"symlink","target":"x\u0000y"}]}""", CasManifestError.InvalidLinkTarget, "NUL link target"),
            };
            foreach (var (json, code, name) in cases)
            {
                var error = Reject(() => CasManifest.ParseJson(json), name);
                Check.Equal(code, error.Code, $"{name} error code");
            }
        });

        TestRunner.Run("manifest.create.validation", () =>
        {
            string digest = Hex("alpha");
            var e1 = Reject(() => CasManifest.Create([Fixtures.Dir("a"), Fixtures.Dir("a")]), "duplicate create");
            Check.Equal(CasManifestError.DuplicatePath, e1.Code, "duplicate error code");
            var e2 = Reject(() => CasManifest.Create([Fixtures.File("a", digest, 5), Fixtures.Dir("a/b")]), "parent conflict");
            Check.Equal(CasManifestError.ParentNotDirectory, e2.Code, "parent conflict code");
            Check.Equal("a/b", e2.Path, "parent conflict path");
            var e3 = Reject(() => CasManifest.Create([Fixtures.File("a", "xyz", 5)]), "bad digest");
            Check.Equal(CasManifestError.InvalidDigest, e3.Code, "bad digest code");
            var e4 = Reject(() => CasManifest.Create([Fixtures.Dir("a", mode: 4096)]), "bad mode");
            Check.Equal(CasManifestError.InvalidMode, e4.Code, "bad mode code");

            var manifest = CasManifest.Create([Fixtures.File("a", digest.ToUpperInvariant(), 5), Fixtures.Dir("b/..x")]);
            Check.Equal(digest, manifest.Entries[0].Digest, "programmatic digest normalized");
            Check.Equal(-1, manifest.Entries[1].Mode, "mode -1 preserved as default marker");
        });

        TestRunner.Run("manifest.conflict.path.rules", () =>
        {
            // An explicit file and a symlink conflict with descendants.
            Check.Throws<CasManifestException>(() => CasManifest.Create(
                [Fixtures.Link("d", "x"), Fixtures.Dir("d")]), "symlink plus dir same path is duplicate");
            var linkParent = Check.Throws<CasManifestException>(() => CasManifest.Create(
                [Fixtures.Link("d", "x"), Fixtures.Dir("d/sub")]), "symlink as parent");
            Check.Equal(CasManifestError.ParentNotDirectory, linkParent.Code, "symlink parent code");

            // Two entries whose paths differ only by case are distinct on Linux.
            var caseDistinct = CasManifest.Create([Fixtures.Dir("A"), Fixtures.Dir("a")]);
            Check.Equal(2, caseDistinct.Entries.Count, "case-sensitive paths accepted");
        });

        TestRunner.Run("manifest.implicit.directories", () =>
        {
            string digest = Hex("leaf");
            var manifest = CasManifest.Create([Fixtures.File("a/b/c.txt", digest, 4, mtimeNs: 77)]);
            var objects = new MemoryCasObjectSource();
            objects.Put(digest, "leaf"u8);
            var store = new ProjectionStore(objects);
            var generation = store.Publish(manifest);

            Check.True(generation.TryGetNode("a", out var a), "implicit dir a exists");
            Check.True(generation.TryGetNode("a/b", out var ab), "implicit dir a/b exists");
            Check.Equal(CasEntryKind.Directory, a.Kind, "a is a directory");
            Check.Equal(CasEntryKind.Directory, ab.Kind, "a/b is a directory");
            Check.Equal(ProjectionRules.TypeMode(CasEntryKind.Directory) | 0x16Du, (uint)a.Mode, "implicit dir is 0555");
            Check.Equal(0L, a.MtimeNs, "implicit dir declared mtime 0");
            Check.Equal(1, a.Children.Count, "a has one child");
            Check.Equal(4, generation.DirectoryCount + generation.FileCount, "all nodes counted (root + a + a/b + file)");

            var client = new FuseClient(store.OpenSession());
            client.Init();
            var aEntry = client.Lookup(1, "a");
            var bEntry = client.Lookup(aEntry.NodeId, "b");
            var fileEntry = client.Lookup(bEntry.NodeId, "c.txt");
            Check.Equal(4ul, fileEntry.Attr.Size, "leaf size");
            Check.Equal(0ul, fileEntry.Attr.Mtime, "leaf mtime seconds");
            Check.Equal(77u, fileEntry.Attr.MtimeNsec, "leaf mtime nanoseconds");
            var dirHandle = client.Opendir(aEntry.NodeId);
            var names = client.ReaddirAll(aEntry.NodeId, dirHandle.Fh).Select(d => d.Name).ToList();
            Check.Equal(".|..|b", string.Join("|", names), "implicit dir listing");
        });

        TestRunner.Run("manifest.empty.tree", () =>
        {
            var manifest = CasManifest.ParseJson("""{"version":1,"entries":[]}""");
            Check.Equal(0, manifest.Entries.Count, "no explicit entries");
            var store = new ProjectionStore(new MemoryCasObjectSource());
            var generation = store.Publish(manifest);
            Check.Equal(0, generation.FileCount, "no files");
            Check.Equal(1, generation.DirectoryCount, "only the root directory");
            Check.Equal("", generation.Root.Path, "root path is empty string");
            var client = new FuseClient(store.OpenSession());
            client.Init();
            var dir = client.Opendir(1);
            var names = client.ReaddirAll(1, dir.Fh, 64).Select(d => d.Name).ToList();
            Check.Equal(".|..", string.Join("|", names), "empty root lists only dots");
            client.LookupErrno(1, "anything", FuseErrno.ENOENT);
            var snapshot = client.Session.TakeReadSet();
            Check.True(snapshot.Complete, "empty tree observation is complete");
            Check.True(snapshot.Find(ReadEntryKind.LookupMiss, "anything") != null, "miss recorded in empty root");
        });

        TestRunner.Run("manifest.mode.normalization", () =>
        {
            string digest = Hex("x");
            var objects = new MemoryCasObjectSource();
            objects.Put(digest, "x"u8);
            var manifest = CasManifest.Create([
                Fixtures.File("default.txt", digest, 1),
                Fixtures.File("wide.txt", digest, 1, mode: 0x1B6), // 0666
                Fixtures.File("owner.txt", digest, 1, mode: 0x180), // 0600
                Fixtures.Dir("default-dir"),
                Fixtures.Dir("wide-dir", mode: 0x1ED), // 0755
                Fixtures.Link("link", "default.txt"),
            ]);
            var store = new ProjectionStore(objects);
            store.Publish(manifest);
            var client = new FuseClient(store.OpenSession());
            client.Init();
            Check.Equal(FuseMode.Regular | 0x124u, client.Lookup(1, "default.txt").Attr.Mode, "default file 0444");
            Check.Equal(FuseMode.Regular | 0x124u, client.Lookup(1, "wide.txt").Attr.Mode, "0666 stripped to 0444");
            Check.Equal(FuseMode.Regular | 0x100u, client.Lookup(1, "owner.txt").Attr.Mode, "0600 stripped to 0400");
            Check.Equal(FuseMode.Directory | 0x16Du, client.Lookup(1, "default-dir").Attr.Mode, "default dir 0555");
            Check.Equal(FuseMode.Directory | 0x16Du, client.Lookup(1, "wide-dir").Attr.Mode, "0755 stripped to 0555");
            Check.Equal(FuseMode.Symlink | 0x1FFu, client.Lookup(1, "link").Attr.Mode, "symlink 0777");
        });

        TestRunner.Run("manifest.stats.digests.independent", () =>
        {
            string digest = Hex("alpha");
            var manifest = CasManifest.Create([
                Fixtures.Dir("dir", mtimeNs: 500, mode: 0x1ED),
                Fixtures.File("a.txt", digest, 5, mtimeNs: 123, mode: 0x1A4),
                Fixtures.Link("l", "a.txt", mtimeNs: 456),
            ]);
            var objects = new MemoryCasObjectSource();
            objects.Put(digest, "alpha"u8);
            var generation = new ProjectionStore(objects).Publish(manifest);

            var node = generation.Find("a.txt")!;
            // Independent reconstruction of the stat and listing fingerprints.
            string statText = "chrix-stat-v1\nf\n292\n5\n123\n0\n0\n1\n";
            Check.Equal(Hex(statText), node.StatDigest, "file stat digest formula");
            Check.Equal(0x124, node.Permissions, "normalized permissions");

            var dirNode = generation.Find("dir")!;
            string listingText = "chrix-listing-v1\n";
            Check.Equal(Hex(listingText), dirNode.ListingDigest, "empty directory listing digest");

            var root = generation.Root;
            string rootListing = "chrix-listing-v1\n" + "a.txt" + "\0" + "f" + "dir" + "\0" + "d" + "l" + "\0" + "l";
            Check.Equal(Hex(rootListing), root.ListingDigest, "root listing digest");
            Check.Equal(3u, root.Nlink, "root nlink = 2 + 1 subdir");
            Check.Equal(2u, dirNode.Nlink, "empty dir nlink = 2");

            var linkNode = generation.Find("l")!;
            Check.Equal(Hex("a.txt"), linkNode.ContentDigest, "symlink content digest is target hash");
            Check.Equal(5L, linkNode.Size, "symlink size is target byte length");
        });
    }
}
