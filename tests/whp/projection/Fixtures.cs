// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text;
using Chrix.Tasks.Projection;

namespace Chrix.Tasks.Projection.WhpTests;

// Shared content constants.  The guest C program (guest/fuse-guest.c) carries
// the same literals; every RESULT frame reports what the guest kernel actually
// returned, and the host compares those details and its own FUSE session
// observations against this fixture.
static class FixtureContent
{
    public const string HelloA = "hello from cas\n";
    public const string HelloB = "hello from cas v2\n";
    public const string Readme = "readme-v1\n";
    public const string Notes = "notes-a\n";
    public const string Extra = "extra-b\n";
    public const string OnlyA = "A-only\n";
    public const string OnlyB = "B-only\n";
    public const string Shared = "same\n";
    public const string Hot = "hot cache body\n";
    public const string LinkTarget = "spec/readme.md";
    public const string OverlayNew = "created in overlay\n";
    public const string OverlayHello = "overlay copy\n";
    public const string Inner = "inner file\n";

    public static string Data { get; } = string.Concat(Enumerable.Repeat("0123456789abcdef", 20));
}

sealed class FixtureSet
{
    public required MemoryCasObjectSource Objects { get; init; }
    public required CasManifest ManifestA { get; init; }
    public required CasManifest ManifestB { get; init; }

    public required string DigestHelloA { get; init; }
    public required string DigestHelloB { get; init; }
    public required string DigestReadme { get; init; }
    public required string DigestData { get; init; }
    public required string DigestHot { get; init; }
    public required string DigestShared { get; init; }
    public required string DigestOnlyA { get; init; }
    public required string DigestOnlyB { get; init; }
    public required string DigestExtra { get; init; }

    static CasManifestEntry File(MemoryCasObjectSource objects, string path, string content,
        long mtimeNs, out string digest)
    {
        byte[] data = Encoding.UTF8.GetBytes(content);
        digest = objects.Put(data);
        return new CasManifestEntry
        {
            Path = path,
            Kind = CasEntryKind.File,
            Digest = digest,
            Size = data.Length,
            MtimeNs = mtimeNs,
        };
    }

    static CasManifestEntry Dir(string path, long mtimeNs) => new()
    {
        Path = path,
        Kind = CasEntryKind.Directory,
        MtimeNs = mtimeNs,
    };

    static CasManifestEntry Link(string path, string target, long mtimeNs) => new()
    {
        Path = path,
        Kind = CasEntryKind.Symlink,
        LinkTarget = target,
        MtimeNs = mtimeNs,
    };

    public static FixtureSet Create()
    {
        var objects = new MemoryCasObjectSource();
        string helloA = "", helloB = "", readme = "", notes = "", extra = "", onlyA = "",
            onlyB = "", shared = "", hot = "", data = "";

        var a = new List<CasManifestEntry>
        {
            Dir("spec", 100),
            Dir("spec/nested", 100),
            File(objects, "spec/readme.md", FixtureContent.Readme, 110, out readme),
            File(objects, "spec/notes.txt", FixtureContent.Notes, 110, out notes),
            File(objects, "spec/nested/data.bin", FixtureContent.Data, 120, out data),
            File(objects, "hello.txt", FixtureContent.HelloA, 130, out helloA),
            File(objects, "hot.txt", FixtureContent.Hot, 140, out hot),
            Link("link", FixtureContent.LinkTarget, 150),
            File(objects, "only-in-A.txt", FixtureContent.OnlyA, 160, out onlyA),
            File(objects, "shared.txt", FixtureContent.Shared, 170, out shared),
        };

        var b = new List<CasManifestEntry>
        {
            Dir("spec", 100),
            Dir("spec/nested", 100),
            File(objects, "spec/readme.md", FixtureContent.Readme, 110, out readme),
            File(objects, "spec/notes.txt", FixtureContent.Notes, 110, out notes),
            File(objects, "spec/extra.txt", FixtureContent.Extra, 115, out extra),
            File(objects, "spec/nested/data.bin", FixtureContent.Data, 120, out data),
            File(objects, "hello.txt", FixtureContent.HelloB, 230, out helloB),
            File(objects, "hot.txt", FixtureContent.Hot, 140, out hot),
            Link("link", FixtureContent.LinkTarget, 150),
            File(objects, "only-in-B.txt", FixtureContent.OnlyB, 260, out onlyB),
            File(objects, "shared.txt", FixtureContent.Shared, 170, out shared),
        };

        var manifestA = CasManifest.Create(a);
        var manifestB = CasManifest.Create(b);
        return new FixtureSet
        {
            Objects = objects,
            ManifestA = manifestA,
            ManifestB = manifestB,
            DigestHelloA = helloA,
            DigestHelloB = helloB,
            DigestReadme = readme,
            DigestData = data,
            DigestHot = hot,
            DigestShared = shared,
            DigestOnlyA = onlyA,
            DigestOnlyB = onlyB,
            DigestExtra = extra,
        };
    }
}
