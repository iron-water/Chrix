// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text;
using Chrix.Tasks.Projection;

namespace Chrix.Tasks.Projection.Tests;

// Evidence that the projection resolves everything from the CAS manifest and
// object source, never from host directories (and never materializes one).
static class HostIsolationTests
{
    static readonly string[] ForbiddenTokens =
    [
        "System.IO.File",
        "System.IO.Directory",
        "new FileStream",
        "FileStream(",
        "FileInfo",
        "DirectoryInfo",
        "FileSystemWatcher",
        "Directory.CreateDirectory",
        "Directory.Delete",
        "Directory.Exists",
        "Directory.Enumerate",
        "Directory.GetFiles",
        "Directory.GetDirectories",
        "File.Open",
        "File.Read",
        "File.Write",
        "File.Create",
        "File.Delete",
        "File.Move",
        "File.Copy",
        "File.Exists",
        "Path.GetTempFileName",
        "Path.GetTempPath",
        "Path.GetFullPath",
        "Directory.SetCurrentDirectory",
        "File.SetAttributes",
        "File.AppendAll",
    ];

    public static void Run()
    {
        TestRunner.Run("host.source.guard.no.host.filesystem.apis", () =>
        {
            string sourceDir = Path.Combine(AppContext.BaseDirectory, "Source");
            Check.True(Directory.Exists(sourceDir), "linked projection sources copied next to tests");
            var files = Directory.GetFiles(sourceDir, "*.cs");
            Check.True(files.Length >= 7, $"expected the projection source files, found {files.Length}");
            foreach (string file in files)
            {
                string text = File.ReadAllText(file);
                foreach (string token in ForbiddenTokens)
                {
                    Check.False(text.Contains(token, StringComparison.Ordinal),
                        $"{Path.GetFileName(file)} must not reference host filesystem API '{token}'");
                }
            }
        });

        TestRunner.Run("host.no.files.created.during.projection", () =>
        {
            string baseDir = AppContext.BaseDirectory;
            string[] Snapshot() => Directory
                .EnumerateFileSystemEntries(baseDir, "*", SearchOption.AllDirectories)
                .OrderBy(p => p, StringComparer.Ordinal)
                .ToArray();
            string[] before = Snapshot();

            // Full projection lifecycle using only in-memory CAS objects and streams.
            var objects = new MemoryCasObjectSource();
            string alpha = objects.Put("alpha"u8);
            string alpha2 = objects.Put("ALPHA2"u8);
            var a = CasManifest.Create([
                Fixtures.Dir("src", mtimeNs: 100),
                Fixtures.File("src/a.txt", alpha, 5, mtimeNs: 100),
                Fixtures.Link("link", "src/a.txt", mtimeNs: 100),
            ]);
            var b = CasManifest.Create([
                Fixtures.Dir("src", mtimeNs: 100),
                Fixtures.File("src/a.txt", alpha2, 6, mtimeNs: 100),
                Fixtures.Link("link", "src/a.txt", mtimeNs: 100),
            ]);
            var bundle = new MemoryStream();
            CasObjectStream.Write(bundle, [
                new CasObjectRecord(alpha, "alpha"u8.ToArray()),
                new CasObjectRecord(alpha2, "ALPHA2"u8.ToArray()),
            ]);
            var stream = CasObjectStream.Read(new MemoryStream(bundle.ToArray()));
            var store = new ProjectionStore(stream);
            store.Publish(a);
            var session = store.OpenSession();
            var client = new FuseClient(session);
            client.Init();
            var src = client.Lookup(1, "src");
            var file = client.Lookup(src.NodeId, "a.txt");
            var open = client.Open(file.NodeId);
            client.Read(file.NodeId, open.Fh, 0, 5);
            var dir = client.Opendir(1);
            client.ReaddirAll(1, dir.Fh, 64);
            var prior = session.TakeReadSet();
            _ = store.Predict(prior, b);
            var next = session.SwitchGeneration(b);
            var fileB = client.Lookup(1, "src");
            var a2 = client.Lookup(fileB.NodeId, "a.txt");
            var open2 = client.Open(a2.NodeId);
            client.Read(a2.NodeId, open2.Fh, 0, 6);
            Check.Equal(2L, next.GenerationId, "switch happened in memory");
            Check.Text("alpha", client.Read(file.NodeId, open.Fh, 0, 5), "old handle still reads memory");

            string[] after = Snapshot();
            Check.Equal(before.Length, after.Length, "no filesystem entries created in the test directory");
            Check.Equal(string.Join("|", before), string.Join("|", after), "directory contents unchanged");
        });
    }
}
