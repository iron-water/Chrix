// SPDX-License-Identifier: GPL-2.0-or-later
using Chrix.Tasks.Inputs;

namespace Chrix.Tasks.Inputs.Tests;

internal static class ImportTests
{
    static (string Name, Func<Task> Body) Case(string name, Action body) =>
        (name, () => { body(); return Task.CompletedTask; });

    static (string Name, Func<Task> Body) CaseAsync(string name, Func<Task> body) => (name, body);

    public static IEnumerable<(string Name, Func<Task> Body)> Cases()
    {
        yield return CaseAsync("import.explicit-manifest-stream-source", ExplicitManifestStreamSource);
        yield return CaseAsync("import.content-addressed-dedup", ContentAddressedDedup);
        yield return CaseAsync("import.declared-content-mismatch-rejected", DeclaredContentMismatchRejected);
        yield return CaseAsync("import.selection-hides-unselected", SelectionHidesUnselected);
        yield return CaseAsync("import.selection-directories", SelectionDirectories);
        yield return CaseAsync("import.directory-scan-and-selection", DirectoryScanAndSelection);
        yield return CaseAsync("import.source-changed-after-scan-rejected", SourceChangedAfterScanRejected);
        yield return CaseAsync("import.tamper-detected", TamperDetected);
        yield return CaseAsync("import.reparse-point-rejected", ReparsePointRejected);
        yield return CaseAsync("import.host-source-missing-entry", HostSourceMissingEntry);
        yield return CaseAsync("import.reopen-from-another-client", ReopenFromAnotherClient);
    }

    static int CountBlobFiles(InputStore store) =>
        Directory.GetFiles(Path.Combine(store.Root, "blobs", "sha256"), "*", SearchOption.AllDirectories).Length;

    static async Task ExplicitManifestStreamSource()
    {
        using var temp = new TempDir();
        var inputs = new TaskInputs(temp.Combine("store"));
        byte[] binary = [0, 1, 2, 250, 251, 252];
        var files = new Dictionary<string, byte[]>
        {
            ["a.txt"] = Fixtures.Utf8("alpha"),
            ["src/b.bin"] = binary,
        };
        var manifest = Fixtures.ManifestFromBytes(files, directories: ["empty"]);
        var source = new Fixtures.MemorySource(files);

        var snapshot = await inputs.ImportAsync(manifest, source);

        Check.True(InputPath.IsDigest(snapshot.Digest), "snapshot digest is SHA-256 hex");
        Check.Equal(2, source.Opened.Count, "only file entries are opened");
        Check.Equal("a.txt", source.Opened[0], "open order follows canonical entry order");
        Check.Equal("src/b.bin", source.Opened[1], "second entry opened in order");
        Check.Equal("alpha", await ReadTextAsync(snapshot.OpenRead("a.txt")), "text content roundtrips");
        Check.SequenceEqual(binary, snapshot.ReadAllBytes("src/b.bin"), "binary content roundtrips");
        Check.True(snapshot.Contains("empty"), "empty directory kept");
        Check.True(snapshot.Contains("src"), "implied ancestor directory added");
        Check.True(await snapshot.VerifyAsync(), "snapshot verifies");
        Check.True(inputs.TryOpenSnapshot(snapshot.Digest) is { } reopened && reopened.Digest == snapshot.Digest,
            "snapshot reopens by digest");
        Check.True(inputs.TryOpenSnapshot(Fixtures.Sha("missing")) is null, "unknown digest returns null");

        string materialized = temp.Combine("out");
        await snapshot.WriteToDirectoryAsync(materialized);
        Check.Equal("alpha", File.ReadAllText(Path.Combine(materialized, "a.txt")), "materialized file content");
        Check.SequenceEqual(binary, File.ReadAllBytes(Path.Combine(materialized, "src", "b.bin")), "materialized binary");
        Check.True(Directory.Exists(Path.Combine(materialized, "empty")), "empty directory materialized");
    }

    static async Task ContentAddressedDedup()
    {
        using var temp = new TempDir();
        var inputs = new TaskInputs(temp.Combine("store"));
        var first = await Fixtures.ImportTextsAsync(inputs, new Dictionary<string, string> { ["a.txt"] = "same bytes" });
        var second = await Fixtures.ImportTextsAsync(inputs, new Dictionary<string, string> { ["b.txt"] = "same bytes" });
        string sha = Fixtures.Sha("same bytes");

        Check.Equal(sha, first.GetEntry("a.txt")!.Sha256, "blob addressed by content");
        Check.Equal(sha, second.GetEntry("b.txt")!.Sha256, "same content uses same address");
        Check.Equal(first.Store.BlobPath(sha), second.Store.BlobPath(sha), "single blob path");
        Check.Equal(1, CountBlobFiles(inputs.Store), "blob stored once");
        Check.NotEqual(first.Digest, second.Digest, "different trees keep different snapshot digests");
        Check.Equal("same bytes", await ReadTextAsync(second.OpenRead("b.txt")), "deduplicated read still works");

        var again = await Fixtures.ImportTextsAsync(inputs, new Dictionary<string, string> { ["a.txt"] = "same bytes" });
        Check.Equal(first.Digest, again.Digest, "re-import of the same tree gives the same digest");
        Check.Equal(1, CountBlobFiles(inputs.Store), "no duplicate blob on re-import");
    }

    static async Task DeclaredContentMismatchRejected()
    {
        using var temp = new TempDir();
        var inputs = new TaskInputs(temp.Combine("store"));
        var manifest = InputManifest.Create([Fixtures.File("a.txt", "expected")]);
        var source = new Fixtures.MemorySource([new KeyValuePair<string, string>("a.txt", "tampered")]);
        var error = await Check.ThrowsCodeAsync<InputIntegrityException>(
            async () => await inputs.ImportAsync(manifest, source), InputErrorCodes.IntegrityDigestMismatch,
            "content that differs from the declared digest is rejected");
        Check.Equal(manifest.Find("a.txt")!.Sha256, error.Target, "error names the declared digest");
        Check.True(inputs.TryOpenSnapshot(manifest.Digest) is null, "no snapshot is recorded for a rejected import");
        Check.Equal(0, CountBlobFiles(inputs.Store), "no blob is published for rejected content");
        Check.Equal(0, Directory.GetFiles(Path.Combine(inputs.Store.Root, "tmp")).Length, "temporary file cleaned up");

        var lengthManifest = InputManifest.Create([new InputEntry("len.txt", InputEntryKind.File, 10, Fixtures.Sha("12345"))]);
        var lengthSource = new Fixtures.MemorySource([new KeyValuePair<string, string>("len.txt", "12345")]);
        await Check.ThrowsCodeAsync<InputIntegrityException>(
            async () => await inputs.ImportAsync(lengthManifest, lengthSource), InputErrorCodes.IntegrityLengthMismatch,
            "declared length mismatch is rejected");
    }

    static async Task SelectionHidesUnselected()
    {
        using var temp = new TempDir();
        var inputs = new TaskInputs(temp.Combine("store"));
        var files = new Dictionary<string, string>
        {
            ["src/app.cs"] = "code",
            ["secret.txt"] = "topsecret-value",
            ["notes/todo.md"] = "todo",
        };
        var manifest = Fixtures.ManifestFromTexts(files);
        var source = new Fixtures.MemorySource(files);
        var selection = InputSelection.Authorized(["src/app.cs"]);

        var snapshot = await inputs.ImportAsync(manifest, source, selection);

        Check.Equal(1, source.Opened.Count, "only the authorized entry is read from the source");
        Check.Equal("src/app.cs", source.Opened[0], "authorized entry opened");
        Check.False(snapshot.Contains("secret.txt"), "unselected file is invisible");
        Check.False(snapshot.Contains("notes/todo.md"), "unselected nested file is invisible");
        Check.False(snapshot.Contains("notes"), "directory of unselected files is invisible");
        Check.True(snapshot.Contains("src"), "ancestor directory of the selected file is present");
        Check.Equal(2, snapshot.Entries.Count, "only src and src/app.cs exist in the snapshot");
        Check.Throws<FileNotFoundException>(() => snapshot.OpenRead("secret.txt"), "unselected file cannot be opened");
        Check.False(inputs.Store.HasBlob(Fixtures.Sha("topsecret-value")), "unselected content never enters the store");
        Check.NotContains("secret.txt", snapshot.Manifest.ToJson(), "manifest does not reveal unselected names");
        Check.True(await snapshot.VerifyAsync(), "selected snapshot verifies");
    }

    static async Task SelectionDirectories()
    {
        using var temp = new TempDir();
        var inputs = new TaskInputs(temp.Combine("store"));
        var files = new Dictionary<string, string>
        {
            ["src/a.cs"] = "a",
            ["docs/readme.md"] = "doc",
            ["lib/x.cs"] = "x",
        };
        var manifest = Fixtures.ManifestFromTexts(files, directories: ["src", "src/empty", "docs", "lib"]);
        var source = new Fixtures.MemorySource(files);

        var snapshot = await inputs.ImportAsync(manifest, source, InputSelection.Only(["src"]));
        string[] paths = snapshot.Entries.Select(e => e.Path).ToArray();
        Check.SequenceEqual(Utf8("src\nsrc/a.cs\nsrc/empty"), Utf8(string.Join('\n', paths)), "selected subtree and empty dir kept");
        Check.Equal(1, source.Opened.Count, "only src/a.cs read");
    }

    static async Task DirectoryScanAndSelection()
    {
        using var temp = new TempDir();
        var inputs = new TaskInputs(temp.Combine("store"));
        string work = temp.Combine("work");
        temp.Write("work/src/a.cs", "class A {}");
        temp.Write("work/docs/b.md", "# doc");
        Directory.CreateDirectory(Path.Combine(work, "empty"));

        var manifest = HostDirectoryContentSource.Scan(work);
        Check.Equal(2L, manifest.FileCount, "two files scanned");
        Check.Equal(3L, manifest.DirectoryCount, "three directories scanned");
        Check.Equal(Fixtures.Sha("class A {}"), manifest.Find("src/a.cs")!.Sha256, "scanned digest");
        Check.True(manifest.Contains("empty"), "empty directory in manifest");

        var selected = await inputs.ImportDirectoryAsync(work, InputSelection.Only(["src"]));
        string[] selectedPaths = selected.Entries.Select(e => e.Path).ToArray();
        Check.SequenceEqual(Utf8("src\nsrc/a.cs"), Utf8(string.Join('\n', selectedPaths)), "selection applies to directory import");
        Check.Equal("class A {}", await ReadTextAsync(selected.OpenRead("src/a.cs")), "selected content imported");

        var full = await inputs.ImportDirectoryAsync(work);
        Check.Equal(manifest.Digest, full.Digest, "full directory import matches the scanned manifest digest");
        Check.True(await full.VerifyAsync(), "full snapshot verifies");

        var secondScan = HostDirectoryContentSource.Scan(work);
        Check.Equal(manifest.Digest, secondScan.Digest, "scan is deterministic");
    }

    static async Task SourceChangedAfterScanRejected()
    {
        using var temp = new TempDir();
        temp.Write("src/a.txt", "hello");
        var inputs = new TaskInputs(temp.Combine("store"));
        var manifest = HostDirectoryContentSource.Scan(temp.Path);
        temp.Write("src/a.txt", "world");

        var source = new HostDirectoryContentSource(temp.Path);
        await Check.ThrowsCodeAsync<InputIntegrityException>(
            async () => await inputs.ImportAsync(manifest, source), InputErrorCodes.IntegrityDigestMismatch,
            "content changed after the manifest was declared is rejected");
        Check.Equal(0, CountBlobFiles(inputs.Store), "rejected content leaves no blob");
    }

    static async Task TamperDetected()
    {
        using var temp = new TempDir();
        var inputs = new TaskInputs(temp.Combine("store"));
        var files = new Dictionary<string, string> { ["victim.txt"] = "original" };
        var snapshot = await Fixtures.ImportTextsAsync(inputs, files);
        string sha = Fixtures.Sha("original");
        string blobPath = inputs.Store.BlobPath(sha);

        File.WriteAllText(blobPath, "modified content");
        Check.False(await snapshot.VerifyAsync(), "tampered blob fails verification");
        var manifest = Fixtures.ManifestFromTexts(files);
        await Check.ThrowsCodeAsync<InputIntegrityException>(
            async () => await inputs.ImportAsync(manifest, new Fixtures.MemorySource(files)),
            InputErrorCodes.IntegrityBlobTampered, "re-import refuses to reuse a tampered blob");

        File.WriteAllText(inputs.Store.SnapshotPath(snapshot.Digest), "{not a manifest");
        Check.ThrowsCode<InputIntegrityException>(() => inputs.TryOpenSnapshot(snapshot.Digest),
            InputErrorCodes.IntegritySnapshotTampered, "tampered snapshot manifest is rejected");
    }

    static Task ReparsePointRejected()
    {
        using var temp = new TempDir();
        string target = temp.Write("outside/real.txt", "outside");
        string root = temp.Combine("root");
        Directory.CreateDirectory(root);
        temp.Write("root/inner.txt", "inner");
        string link = Path.Combine(root, "link.txt");
        try
        {
            File.CreateSymbolicLink(link, target);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or PlatformNotSupportedException)
        {
            Console.WriteLine("  (skipped: host cannot create symlinks: " + e.GetType().Name + ")");
            return Task.CompletedTask;
        }
        Check.ThrowsPath(() => HostDirectoryContentSource.Scan(root), InputErrorCodes.PathLink,
            "a symlink inside the source tree must be rejected");
        return Task.CompletedTask;
    }

    static async Task ReopenFromAnotherClient()
    {
        using var temp = new TempDir();
        string root = temp.Combine("store");
        var producer = new TaskInputs(root);
        var snapshot = await Fixtures.ImportTextsAsync(producer, new Dictionary<string, string>
        {
            ["src/app.cs"] = "code",
            ["secret.txt"] = "private",
        }, InputSelection.Authorized(["src/app.cs"]));

        var consumer = new TaskInputs(root);
        var reopened = consumer.TryOpenSnapshot(snapshot.Digest);
        Check.True(reopened is not null, "a second client reopens the snapshot by digest");
        Check.Equal(snapshot.Digest, reopened!.Digest, "digest matches");
        Check.Equal("code", await ReadTextAsync(consumer.OpenRead(reopened, "src/app.cs")), "selected content readable");
        Check.Throws<FileNotFoundException>(() => consumer.OpenRead(reopened, "secret.txt"), "unselected path stays invisible to the second client");
        Check.True(await reopened.VerifyAsync(), "reopened snapshot verifies in the private store");
    }

    static async Task HostSourceMissingEntry()
    {
        using var temp = new TempDir();
        temp.Write("a.txt", "alpha");
        var inputs = new TaskInputs(temp.Combine("store"));
        var manifest = InputManifest.Create([Fixtures.File("a.txt", "alpha"), Fixtures.File("missing.txt", "x")]);
        var source = new HostDirectoryContentSource(temp.Path);
        await Check.ThrowsCodeAsync<InputException>(async () => await inputs.ImportAsync(manifest, source),
            InputErrorCodes.SourceMissing, "missing source entry is reported");
    }

    static async Task<string> ReadTextAsync(Stream stream)
    {
        await using (stream)
        {
            using var reader = new StreamReader(stream, System.Text.Encoding.UTF8);
            return await reader.ReadToEndAsync();
        }
    }

    static byte[] Utf8(string text) => System.Text.Encoding.UTF8.GetBytes(text);
}
