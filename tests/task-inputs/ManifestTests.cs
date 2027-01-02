// SPDX-License-Identifier: GPL-2.0-or-later
using Chrix.Tasks.Inputs;

namespace Chrix.Tasks.Inputs.Tests;

internal static class ManifestTests
{
    static (string Name, Func<Task> Body) Case(string name, Action body) =>
        (name, () => { body(); return Task.CompletedTask; });

    public static IEnumerable<(string Name, Func<Task> Body)> Cases()
    {
        yield return Case("manifest.canonical-digest-and-roundtrip", CanonicalDigestAndRoundtrip);
        yield return Case("manifest.parses-explicit-json-without-digest", ParsesExplicitWithoutDigest);
        yield return Case("manifest.digest-mismatch-rejected", DigestMismatchRejected);
        yield return Case("manifest.path-conflicts-rejected", PathConflictsRejected);
        yield return Case("manifest.invalid-paths-rejected", InvalidPathsRejected);
        yield return Case("manifest.invalid-entry-details-rejected", InvalidEntryDetailsRejected);
    }

    static void CanonicalDigestAndRoundtrip()
    {
        var first = InputManifest.Create([
            Fixtures.Dir("src"),
            Fixtures.File("src\\b.cs", "beta"),
            Fixtures.File("a.txt", "alpha", executable: true),
        ]);
        var second = InputManifest.Create([
            Fixtures.File("a.txt", "alpha", executable: true),
            Fixtures.File("src/b.cs", "beta"),
            Fixtures.Dir("src"),
        ]);

        Check.Equal(second.Digest, first.Digest, "entry order and separators must not change the digest");
        Check.True(InputPath.IsDigest(first.Digest), "digest is lowercase SHA-256 hex");
        Check.Equal(3, first.Entries.Count, "entry count");
        Check.Equal("a.txt", first.Entries[0].Path, "entries are sorted ordinal");
        Check.Equal("src", first.Entries[1].Path, "directory entry sorted second");
        Check.Equal("src/b.cs", first.Entries[2].Path, "backslash normalized");
        Check.True(first.Find("src\\b.cs") is { Kind: InputEntryKind.File }, "lookup normalizes the query");
        Check.Equal(Fixtures.Sha("beta"), first.Find("src/b.cs")!.Sha256, "file digest preserved");
        Check.True(first.Entries[0].Executable, "executable flag preserved");
        Check.Equal(2L, first.FileCount, "file count");
        Check.Equal(1L, first.DirectoryCount, "directory count");
        Check.Equal(9L, first.TotalBytes, "total bytes: alpha + beta");

        string json = first.ToJson();
        var parsed = InputManifest.Parse(json);
        Check.Equal(first.Digest, parsed.Digest, "roundtrip digest");
        Check.Equal(first.ToJson(), parsed.ToJson(), "roundtrip canonical JSON");
        var indented = InputManifest.Parse(first.ToJson(indented: true));
        Check.Equal(first.Digest, indented.Digest, "indented JSON roundtrip");
        Check.Contains("\"schema\":\"" + InputManifest.Schema + "\"", json, "schema present");
        Check.Contains("\"digest\":\"" + first.Digest + "\"", json, "digest present");
    }

    static void ParsesExplicitWithoutDigest()
    {
        string sha = Fixtures.Sha("alpha");
        string json = $$"""
            {"schema":"{{InputManifest.Schema}}","entries":[
              {"path":"dir","kind":"directory"},
              {"path":"dir/a.txt","kind":"file","length":5,"sha256":"{{sha}}"}
            ]}
            """;
        var manifest = InputManifest.Parse(json);
        Check.Equal(1L, manifest.FileCount, "one file");
        Check.Equal(1L, manifest.DirectoryCount, "one directory");
        Check.Equal(5L, manifest.Find("dir/a.txt")!.Length, "declared length");
        Check.Equal(sha, manifest.Find("dir/a.txt")!.Sha256, "declared digest");
    }

    static void DigestMismatchRejected()
    {
        var manifest = InputManifest.Create([Fixtures.File("a.txt", "alpha")]);
        string tampered = manifest.ToJson().Replace(manifest.Digest, Fixtures.Sha("other"), StringComparison.Ordinal);
        Check.ThrowsCode<InputIntegrityException>(() => InputManifest.Parse(tampered), InputErrorCodes.ManifestDigestMismatch,
            "declared digest must match entries");
    }

    static void PathConflictsRejected()
    {
        Check.ThrowsManifestPath([Fixtures.File("a.txt", "one"), Fixtures.File("a.txt", "two")],
            InputErrorCodes.PathDuplicate, "duplicate path");
        Check.ThrowsManifestPath([Fixtures.File("Foo.txt", "one"), Fixtures.File("foo.txt", "two")],
            InputErrorCodes.PathCaseCollision, "case-insensitive collision");
        Check.ThrowsManifestPath([Fixtures.File("src", "file"), Fixtures.File("src/a.cs", "child")],
            InputErrorCodes.PathKindConflict, "file may not contain a child");
        Check.ThrowsManifestPath([Fixtures.Dir("src"), Fixtures.File("src", "file")],
            InputErrorCodes.PathKindConflict, "same path as file and directory");
        Check.ThrowsManifestPath([Fixtures.File("Src", "file"), Fixtures.File("src/a.cs", "child")],
            InputErrorCodes.PathCaseCollision, "case-folded ancestor collision");
        Check.ThrowsManifestPath([Fixtures.File("foo", "one"), Fixtures.File("foo/bar", "two")],
            InputErrorCodes.PathKindConflict, "file ancestor blocks nested entry");
    }

    static void InvalidPathsRejected()
    {
        (string Path, string Code)[] cases =
        [
            ("", InputErrorCodes.PathEmpty),
            ("../x", InputErrorCodes.PathTraversal),
            ("a/../b", InputErrorCodes.PathTraversal),
            ("./a", InputErrorCodes.PathTraversal),
            ("/etc/passwd", InputErrorCodes.PathAbsolute),
            ("C:\\Windows\\x", InputErrorCodes.PathAbsolute),
            ("a//b", InputErrorCodes.PathEmptySegment),
            ("a/", InputErrorCodes.PathEmptySegment),
            ("con", InputErrorCodes.PathReservedName),
            ("Aux.TXT", InputErrorCodes.PathReservedName),
            ("a:b", InputErrorCodes.PathAbsolute),
            ("a/b:c", InputErrorCodes.PathInvalidCharacter),
            ("a*b", InputErrorCodes.PathInvalidCharacter),
            ("a\u0001b", InputErrorCodes.PathInvalidCharacter),
            ("trail.", InputErrorCodes.PathTrailingDotSpace),
            ("trail ", InputErrorCodes.PathTrailingDotSpace),
            (new string('a', InputPath.MaxLength + 1), InputErrorCodes.PathTooLong),
            (new string('a', InputPath.MaxSegmentLength + 1), InputErrorCodes.PathTooLong),
        ];
        foreach (var (path, code) in cases)
        {
            var error = Check.Throws<InputPathException>(
                () => InputManifest.Create([new InputEntry(path, InputEntryKind.File, 1, Fixtures.Sha("x"))]),
                $"path '{path}' must be rejected");
            Check.Equal(code, error.Code, $"path '{path}' code");
        }
    }

    static void InvalidEntryDetailsRejected()
    {
        Check.ThrowsCode<InputException>(() => InputManifest.Create([new InputEntry("a.txt", InputEntryKind.File, 1, "abc")]),
            InputErrorCodes.ManifestInvalidDigest, "short digest");
        Check.ThrowsCode<InputException>(() => InputManifest.Create([new InputEntry("a.txt", InputEntryKind.File, 1, Fixtures.Sha("x").ToUpperInvariant())]),
            InputErrorCodes.ManifestInvalidDigest, "uppercase digest");
        Check.ThrowsCode<InputException>(() => InputManifest.Create([new InputEntry("a.txt", InputEntryKind.File, -1, Fixtures.Sha("x"))]),
            InputErrorCodes.ManifestInvalid, "negative length");
        Check.ThrowsCode<InputException>(() => InputManifest.Parse("{\"schema\":\"other\",\"entries\":[]}"),
            InputErrorCodes.ManifestInvalid, "unknown schema");
        Check.ThrowsCode<InputException>(() => InputManifest.Parse("not json"),
            InputErrorCodes.ManifestInvalid, "malformed JSON");
    }
}
