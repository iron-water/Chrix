// SPDX-License-Identifier: GPL-2.0-or-later
using Chrix.Tasks.Inputs;

namespace Chrix.Tasks.Inputs.Tests;

internal static class PatchTests
{
    static (string Name, Func<Task> Body) CaseAsync(string name, Func<Task> body) => (name, body);

    public static IEnumerable<(string Name, Func<Task> Body)> Cases()
    {
        yield return CaseAsync("patch.extract-and-apply-roundtrip", ExtractAndApplyRoundtrip);
        yield return CaseAsync("patch.selection-filters-changes", SelectionFiltersChanges);
        yield return CaseAsync("patch.unified-diff-for-text", UnifiedDiffForText);
        yield return CaseAsync("patch.apply-rejects-wrong-or-stale-baseline", ApplyRejectsWrongOrStaleBaseline);
        yield return CaseAsync("patch.apply-rejects-conflicting-preconditions", ApplyRejectsConflictingPreconditions);
        yield return CaseAsync("patch.missing-or-tampered-content-rejected", MissingOrTamperedContentRejected);
        yield return CaseAsync("patch.deletions-optional-and-empty-diff", DeletionsOptionalAndEmptyDiff);
        yield return CaseAsync("patch.parse-rejects-tampering", ParseRejectsTampering);
        yield return CaseAsync("patch.directory-file-replacement-rejected", DirectoryFileReplacementRejected);
    }

    static PatchChange Change(PatchArtifact patch, string path) =>
        patch.Changes.Single(c => c.Path == path);

    static byte[] Utf8(string text) => System.Text.Encoding.UTF8.GetBytes(text);

    static async Task ExtractAndApplyRoundtrip()
    {
        using var temp = new TempDir();
        var inputs = new TaskInputs(temp.Combine("store"));
        var baseline = await Fixtures.ImportTextsAsync(inputs, new Dictionary<string, string>
        {
            ["src/app.cs"] = "old version\n",
            ["spec/note.md"] = "keep\n",
            ["old.txt"] = "gone\n",
        });
        var candidate = await Fixtures.ImportTextsAsync(inputs, new Dictionary<string, string>
        {
            ["src/app.cs"] = "new version\nmore\n",
            ["spec/note.md"] = "keep\n",
            ["added/new.txt"] = "hi\n",
        });

        var patch = await inputs.ExtractPatchAsync(baseline, candidate);
        Check.Equal(baseline.Digest, patch.BaseDigest, "patch records the trusted baseline");
        Check.Equal(candidate.Digest, patch.ResultDigest, "patch result equals the candidate tree");
        Check.Equal(1, patch.AddedCount, "one added file");
        Check.Equal(1, patch.ModifiedCount, "one modified file");
        Check.Equal(1, patch.DeletedCount, "one deleted file");
        Check.SequenceEqual(Utf8("added/new.txt\nold.txt\nsrc/app.cs"), Utf8(string.Join('\n', patch.Changes.Select(c => c.Path))),
            "changes are sorted by path");
        Check.Equal(PatchChangeKind.Added, Change(patch, "added/new.txt").Kind, "added kind");
        Check.Equal(PatchChangeKind.Deleted, Change(patch, "old.txt").Kind, "deleted kind");
        Check.Equal(PatchChangeKind.Modified, Change(patch, "src/app.cs").Kind, "modified kind");

        var parsed = PatchArtifact.Parse(patch.ToJson());
        Check.Equal(patch.Id, parsed.Id, "patch JSON roundtrips its id");
        Check.Equal(patch.ToJson(), parsed.ToJson(), "patch JSON is canonical");
        Check.True(inputs.TryOpenPatch(patch.Id) is { } stored && stored.Id == patch.Id, "patch is retrievable from the store");

        var applied = await inputs.ApplyPatchAsync(baseline, parsed, expectedBaseDigest: baseline.Digest);
        Check.Equal(patch.ResultDigest, applied.Digest, "applied digest matches declared result");
        Check.Equal(candidate.Digest, applied.Digest, "applied tree matches the candidate in this case");
        Check.Equal("new version\nmore\n", await ReadTextAsync(applied.OpenRead("src/app.cs")), "modified content applied");
        Check.Equal("hi\n", await ReadTextAsync(applied.OpenRead("added/new.txt")), "added content applied");
        Check.False(applied.Contains("old.txt"), "deleted file removed");
        Check.Equal("keep\n", await ReadTextAsync(applied.OpenRead("spec/note.md")), "unchanged file preserved");
        Check.True(applied.Contains("added"), "directory for the added file exists");
        Check.True(await applied.VerifyAsync(), "applied snapshot verifies");
    }

    static async Task SelectionFiltersChanges()
    {
        using var temp = new TempDir();
        var inputs = new TaskInputs(temp.Combine("store"));
        var baseline = await Fixtures.ImportTextsAsync(inputs, new Dictionary<string, string>
        {
            ["a.txt"] = "a0",
            ["b.txt"] = "b0",
        });
        var candidate = await Fixtures.ImportTextsAsync(inputs, new Dictionary<string, string>
        {
            ["a.txt"] = "a1",
            ["b.txt"] = "b1",
        });

        var patch = await inputs.ExtractPatchAsync(baseline, candidate,
            new PatchOptions { Selection = InputSelection.Only(["a.txt"]) });
        Check.Equal(1, patch.Changes.Count, "only the selected change is extracted");
        Check.Equal("a.txt", patch.Changes[0].Path, "selected path present");
        Check.NotContains("b.txt", patch.ToJson(), "unselected path never appears in the artifact");

        var applied = await inputs.ApplyPatchAsync(baseline, patch);
        Check.Equal("a1", await ReadTextAsync(applied.OpenRead("a.txt")), "selected change applied");
        Check.Equal("b0", await ReadTextAsync(applied.OpenRead("b.txt")), "unselected file stays at baseline");

        await Check.ThrowsCodeAsync<PatchConflictException>(
            async () => await inputs.ExtractPatchAsync(baseline, candidate, expectedBaseDigest: Fixtures.Sha("someone-else")),
            InputErrorCodes.PatchStaleBaseline, "a stale base observation is rejected");
    }

    static async Task UnifiedDiffForText()
    {
        using var temp = new TempDir();
        var inputs = new TaskInputs(temp.Combine("store"));
        var baseline = await Fixtures.ImportBytesAsync(inputs, new Dictionary<string, byte[]>
        {
            ["app.cs"] = Utf8("line1\nline2\nline3\n"),
            ["del.txt"] = Utf8("bye\n"),
            ["nl.txt"] = Utf8("a\nb\n"),
            ["bin.dat"] = [0, 1, 2, 3],
        });
        var candidate = await Fixtures.ImportBytesAsync(inputs, new Dictionary<string, byte[]>
        {
            ["app.cs"] = Utf8("line1\nline2 changed\nline3\nline4\n"),
            ["added.txt"] = Utf8("hello\n"),
            ["nl.txt"] = Utf8("a\nb"),
            ["bin.dat"] = [0, 1, 2, 4],
        });

        var patch = await inputs.ExtractPatchAsync(baseline, candidate);
        var app = Change(patch, "app.cs");
        Check.True(app is { Kind: PatchChangeKind.Modified, Binary: false, DiffOmitted: false }, "text change is diffed");
        Check.Contains("--- a/app.cs", app.UnifiedDiff!, "old label");
        Check.Contains("+++ b/app.cs", app.UnifiedDiff!, "new label");
        Check.Contains("@@ ", app.UnifiedDiff!, "hunk header");
        Check.Contains("-line2", app.UnifiedDiff!, "removed line");
        Check.Contains("+line2 changed", app.UnifiedDiff!, "changed line");
        Check.Contains("+line4", app.UnifiedDiff!, "added line");

        var added = Change(patch, "added.txt");
        Check.Contains("--- /dev/null", added.UnifiedDiff!, "added file has no old label");
        Check.Contains("+++ b/added.txt", added.UnifiedDiff!, "added file new label");
        Check.Contains("+hello", added.UnifiedDiff!, "added text");

        var deleted = Change(patch, "del.txt");
        Check.Contains("--- a/del.txt", deleted.UnifiedDiff!, "deleted file old label");
        Check.Contains("+++ /dev/null", deleted.UnifiedDiff!, "deleted file has no new label");
        Check.Contains("-bye", deleted.UnifiedDiff!, "deleted text");

        var newline = Change(patch, "nl.txt");
        Check.Equal(PatchChangeKind.Modified, newline.Kind, "trailing newline difference is a change");
        Check.Contains("\\ No newline at end of file", newline.UnifiedDiff!, "newline marker emitted");

        var binary = Change(patch, "bin.dat");
        Check.True(binary.Binary, "NUL bytes mark the change binary");
        Check.True(binary.UnifiedDiff is null, "binary content is not diffed");
        Check.False(binary.DiffOmitted, "binary is not reported as omitted text");

        var noDiff = await inputs.ExtractPatchAsync(baseline, candidate, new PatchOptions { IncludeUnifiedDiff = false });
        Check.True(noDiff.Changes.All(c => c.UnifiedDiff is null && !c.Binary), "diff generation can be turned off");
    }

    static async Task ApplyRejectsWrongOrStaleBaseline()
    {
        using var temp = new TempDir();
        var inputs = new TaskInputs(temp.Combine("store"));
        var baseline = await Fixtures.ImportTextsAsync(inputs, new Dictionary<string, string> { ["a.txt"] = "one" });
        var other = await Fixtures.ImportTextsAsync(inputs, new Dictionary<string, string> { ["a.txt"] = "two" });
        var candidate = await Fixtures.ImportTextsAsync(inputs, new Dictionary<string, string> { ["a.txt"] = "three" });
        var patch = await inputs.ExtractPatchAsync(baseline, candidate);

        await Check.ThrowsCodeAsync<PatchConflictException>(
            async () => await inputs.ApplyPatchAsync(other, patch), InputErrorCodes.PatchBaselineMismatch,
            "a patch cannot be applied to a different baseline");
        await Check.ThrowsCodeAsync<PatchConflictException>(
            async () => await inputs.ApplyPatchAsync(baseline, patch, expectedBaseDigest: other.Digest),
            InputErrorCodes.PatchStaleBaseline, "stale expected digest blocks apply");
        await Check.ThrowsCodeAsync<PatchConflictException>(
            async () => await inputs.ExtractPatchAsync(baseline, candidate, expectedBaseDigest: other.Digest),
            InputErrorCodes.PatchStaleBaseline, "stale expected digest blocks extraction");
    }

    static async Task ApplyRejectsConflictingPreconditions()
    {
        using var temp = new TempDir();
        var inputs = new TaskInputs(temp.Combine("store"));
        var baseline = await Fixtures.ImportTextsAsync(inputs, new Dictionary<string, string>
        {
            ["src/a.txt"] = "alpha",
            ["spec/note.md"] = "doc",
        });
        string newSha = Fixtures.Sha("new");

        var staleOld = PatchArtifact.Create(baseline.Digest, baseline.Digest, "all",
            [new PatchChange("src/a.txt", PatchChangeKind.Modified, Fixtures.Sha("wrong"), 5, false, newSha, 3, false)]);
        await Check.ThrowsCodeAsync<PatchConflictException>(
            async () => await inputs.ApplyPatchAsync(baseline, staleOld), InputErrorCodes.PatchConflict,
            "modified precondition must match baseline content");

        var duplicateAdd = PatchArtifact.Create(baseline.Digest, baseline.Digest, "all",
            [new PatchChange("src/a.txt", PatchChangeKind.Added, null, 0, false, newSha, 3, false)]);
        await Check.ThrowsCodeAsync<PatchConflictException>(
            async () => await inputs.ApplyPatchAsync(baseline, duplicateAdd), InputErrorCodes.PatchConflict,
            "adding an existing path is a conflict");

        var directoryAdd = PatchArtifact.Create(baseline.Digest, baseline.Digest, "all",
            [new PatchChange("spec", PatchChangeKind.Added, null, 0, false, newSha, 3, false)]);
        await Check.ThrowsCodeAsync<PatchConflictException>(
            async () => await inputs.ApplyPatchAsync(baseline, directoryAdd), InputErrorCodes.PatchConflict,
            "adding over an existing directory is a conflict");

        var caseCollision = PatchArtifact.Create(baseline.Digest, baseline.Digest, "all",
            [new PatchChange("SRC/A.TXT", PatchChangeKind.Added, null, 0, false, newSha, 3, false)]);
        await Check.ThrowsCodeAsync<PatchConflictException>(
            async () => await inputs.ApplyPatchAsync(baseline, caseCollision), InputErrorCodes.PatchPathConflict,
            "case collision in the resulting tree is rejected as a path conflict");

        var wrongResult = PatchArtifact.Create(baseline.Digest, baseline.Digest, "all",
            [new PatchChange("src/a.txt", PatchChangeKind.Modified, Fixtures.Sha("alpha"), 5, false, newSha, 3, false)]);
        await Check.ThrowsCodeAsync<PatchConflictException>(
            async () => await inputs.ApplyPatchAsync(baseline, wrongResult), InputErrorCodes.PatchConflict,
            "result digest must match applying the changes");
    }

    static async Task MissingOrTamperedContentRejected()
    {
        using var temp = new TempDir();
        var inputs = new TaskInputs(temp.Combine("store"));
        var baseline = await Fixtures.ImportTextsAsync(inputs, new Dictionary<string, string> { ["a.txt"] = "alpha" });
        var candidateFiles = new Dictionary<string, string> { ["a.txt"] = "omega" };
        var candidate = await Fixtures.ImportTextsAsync(inputs, candidateFiles);
        var patch = await inputs.ExtractPatchAsync(baseline, candidate);
        string newSha = Fixtures.Sha("omega");

        File.Delete(inputs.Store.BlobPath(newSha));
        await Check.ThrowsCodeAsync<InputIntegrityException>(
            async () => await inputs.ApplyPatchAsync(baseline, patch), InputErrorCodes.IntegrityMissingBlob,
            "missing patch content is rejected");

        await Fixtures.ImportTextsAsync(inputs, candidateFiles);
        File.WriteAllText(inputs.Store.BlobPath(newSha), "xxxxx");
        await Check.ThrowsCodeAsync<InputIntegrityException>(
            async () => await inputs.ApplyPatchAsync(baseline, patch), InputErrorCodes.IntegrityBlobTampered,
            "modified patch content is rejected");
    }

    static async Task DeletionsOptionalAndEmptyDiff()
    {
        using var temp = new TempDir();
        var inputs = new TaskInputs(temp.Combine("store"));
        var baseline = await Fixtures.ImportTextsAsync(inputs, new Dictionary<string, string>
        {
            ["keep.txt"] = "k",
            ["old.txt"] = "o",
        });
        var candidate = await Fixtures.ImportTextsAsync(inputs, new Dictionary<string, string> { ["keep.txt"] = "k" });

        var empty = await inputs.ExtractPatchAsync(candidate, candidate);
        Check.True(empty.IsEmpty, "identical trees produce an empty patch");
        Check.Equal(empty.BaseDigest, empty.ResultDigest, "empty patch keeps the baseline digest");
        var unchanged = await inputs.ApplyPatchAsync(candidate, empty);
        Check.Equal(candidate.Digest, unchanged.Digest, "applying an empty patch returns the baseline");

        var withDeletion = await inputs.ExtractPatchAsync(baseline, candidate);
        Check.Equal(1, withDeletion.DeletedCount, "deletion extracted by default");
        var withoutDeletion = await inputs.ExtractPatchAsync(baseline, candidate, new PatchOptions { AllowDeletions = false });
        Check.True(withoutDeletion.IsEmpty, "deletions can be omitted");
        var stillHasOld = await inputs.ApplyPatchAsync(baseline, withoutDeletion);
        Check.True(stillHasOld.Contains("old.txt"), "omitted deletion leaves the file in place");
    }

    static async Task DirectoryFileReplacementRejected()
    {
        using var temp = new TempDir();
        var inputs = new TaskInputs(temp.Combine("store"));
        var baseline = await Fixtures.ImportTextsAsync(inputs, new Dictionary<string, string> { ["dir/x.txt"] = "x" });
        var candidate = await Fixtures.ImportTextsAsync(inputs, new Dictionary<string, string> { ["dir"] = "now a file" });

        await Check.ThrowsCodeAsync<PatchConflictException>(
            async () => await inputs.ExtractPatchAsync(baseline, candidate), InputErrorCodes.PatchConflict,
            "replacing a directory with a file cannot be represented and is rejected explicitly");
    }

    static async Task ParseRejectsTampering()
    {
        using var temp = new TempDir();
        var inputs = new TaskInputs(temp.Combine("store"));
        var baseline = await Fixtures.ImportTextsAsync(inputs, new Dictionary<string, string> { ["a.txt"] = "one" });
        var candidate = await Fixtures.ImportTextsAsync(inputs, new Dictionary<string, string> { ["a.txt"] = "two" });
        var patch = await inputs.ExtractPatchAsync(baseline, candidate);
        string json = patch.ToJson();

        Check.ThrowsCode<InputException>(
            () => PatchArtifact.Parse(json.Replace("\"selection\":\"all\"", "\"selection\":\"none\"", StringComparison.Ordinal)),
            InputErrorCodes.PatchInvalid, "tampered selection breaks the artifact id");
        Check.ThrowsCode<InputException>(
            () => PatchArtifact.Parse(json.Replace(PatchArtifact.Schema, "chrix.patch/2", StringComparison.Ordinal)),
            InputErrorCodes.PatchInvalid, "unknown schema rejected");
        Check.ThrowsCode<InputException>(() => PatchArtifact.Parse("not json"),
            InputErrorCodes.PatchInvalid, "malformed JSON rejected");
    }

    static async Task<string> ReadTextAsync(Stream stream)
    {
        await using (stream)
        {
            using var reader = new StreamReader(stream, System.Text.Encoding.UTF8);
            return await reader.ReadToEndAsync();
        }
    }
}
