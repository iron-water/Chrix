// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text;
using Starry;
using Starry.Store;

namespace StarryTasks.Tests;

internal static class StoreStreamTests
{
    public static void Register(List<TestCase> tests)
    {
        tests.Add(new TestCase("manifest-openread-and-pinned-input", ManifestOpenReadAndPinnedInput));
        tests.Add(new TestCase("manifest-import-selective-private-disk", ManifestImportSelective));
        tests.Add(new TestCase("private-ref-cas-and-isolation", PrivateRefCasAndIsolation));
    }

    private static async Task ManifestOpenReadAndPinnedInput(TestContext ctx)
    {
        CheckFixture fx = CheckFixture.Create(ctx.Subdirectory("fixture"));
        TreeManifest manifest = fx.Store.Manifest(fx.Base);
        TreeEntry? app = manifest.GetEntry("app.txt");
        Assert.True(app is { Kind: EntryKind.File, Length: 4 }, "manifest exposes app.txt as a file of 4 bytes");
        Assert.True(Canonical.IsHex64(app!.Sha256?.ToLowerInvariant()), "manifest carries the content digest");
        Assert.Equal("base", fx.ReadGeneration(fx.Base, "app.txt"), "OpenRead returns generation bytes");
        Assert.Equal(Encoding.UTF8.GetString(DefinitionCodec.ToUtf8(fx.Definition)),
            fx.ReadGeneration(fx.Base, fx.DefinitionPath), "definition file read through OpenRead matches the codec");

        GenerationId candidate = fx.CommitCandidate("A", fx.Base, ("a.txt", "1"));
        VerificationTicket ticket = fx.BindCandidate(candidate, "attempt-1");
        Assert.Equal(fx.Base, ticket.Target.TargetGeneration, "candidate ticket is pinned to the target generation it was bound to");

        GenerationId next = fx.CommitMain(fx.Base, ("app.txt", "v2"));
        Assert.Equal(next, fx.Store.GetRef(fx.TargetRef), "main ref advanced to the new generation");
        Assert.Equal("v2", fx.ReadGeneration(next, "app.txt"), "new head carries the new content");
        Assert.Equal("base", fx.ReadGeneration(fx.Base, "app.txt"), "pinned generation still carries its original content");
        Assert.NotEqual(fx.Store.GetStateId(fx.Base), fx.Store.GetStateId(next), "state changed when input changed");

        RegistrationResult result = await fx.Ledger.CheckAsync(ticket, fx.Verifier);
        Assert.True(result.CleanAccepted && result.Record is { Passed: true },
            "pinned execution still verifies against its bound target: " + result.Reason + " / " + result.Detail);
        Assert.Equal(fx.Base.Value, result.Record!.TargetGeneration, "record keeps the bound target generation, not the moved ref");
        Assert.Equal(next, fx.Store.GetRef(fx.TargetRef), "recording evidence did not move the target ref");

        TargetDefinition moved = fx.Ledger.LoadTarget(fx.TargetRef, fx.DefinitionPath, fx.Environment);
        Assert.Equal(next, moved.TargetGeneration, "a fresh binding sees the new head");
        Assert.Equal(fx.Store.GetStateId(next), moved.TargetState, "fresh binding binds the new state");
    }

    private static async Task ManifestImportSelective(TestContext ctx)
    {
        CheckFixture fx = CheckFixture.Create(ctx.Subdirectory("fixture"));
        string destination = ctx.SubPath("private-disk");
        ManifestImportResult result = await ManifestProjection.ImportAsync(fx.Store, fx.Base,
            ["a.txt", fx.DefinitionPath], destination);
        Assert.Equal(fx.Store.GetStateId(fx.Base), result.State, "import result reports the pinned state");
        Assert.SequenceEqual(["a.txt", fx.DefinitionPath], result.Files.Select(static f => f.RelativePath),
            "only selected entries are reported as imported");
        string[] materialized = Directory.GetFiles(destination, "*", SearchOption.AllDirectories)
            .Select(path => Path.GetRelativePath(destination, path).Replace('\\', '/'))
            .Order(StringComparer.Ordinal).ToArray();
        Assert.SequenceEqual(["a.txt", "checks/definition.json"], materialized,
            "only selected files exist on the private disk");
        Assert.Equal("0", File.ReadAllText(Path.Combine(destination, "a.txt")), "selected file content");
        Assert.True(!File.Exists(Path.Combine(destination, "secret", "hidden.txt")), "unselected file is invisible");
        Assert.True(!Directory.Exists(Path.Combine(destination, "secret")), "unselected directory was not materialized");
        Assert.True(!File.Exists(Path.Combine(destination, "tests", "expected.txt")), "other unselected manifest entries stay invisible");
        TreeEntry manifestEntry = fx.Store.Manifest(fx.Base).GetEntry("a.txt")!;
        ImportedFile imported = result.Files.First(static f => f.RelativePath == "a.txt");
        Assert.Equal(manifestEntry.Length, imported.Length, "imported length matches the manifest");
        Assert.Equal(manifestEntry.Sha256!.ToLowerInvariant(), imported.Sha256, "imported digest matches the manifest");

        GenerationId next = fx.CommitMain(fx.Base, ("a.txt", "9"));
        string pinnedDestination = ctx.SubPath("private-pinned");
        ManifestImportResult pinned = await ManifestProjection.ImportAsync(fx.Store, fx.Base, ["a.txt"], pinnedDestination);
        Assert.Equal("0", File.ReadAllText(Path.Combine(pinnedDestination, "a.txt")), "pinned import reads the bound generation");
        string movedDestination = ctx.SubPath("private-moved");
        ManifestImportResult moved = await ManifestProjection.ImportAsync(fx.Store, next, ["a.txt"], movedDestination);
        Assert.Equal("9", File.ReadAllText(Path.Combine(movedDestination, "a.txt")), "new head import reads new content");
        Assert.NotEqual(pinned.State, moved.State, "import state differs between generations");

        string invalidDestination = ctx.SubPath("never-created");
        TaskBindingException missing = Assert.Throws<TaskBindingException>(
            () => ManifestProjection.ImportAsync(fx.Store, fx.Base, ["missing.txt"], invalidDestination).GetAwaiter().GetResult(),
            "missing manifest entry");
        Assert.Equal("ManifestEntryMissing", missing.Code, "missing entry code");
        Assert.True(!Directory.Exists(invalidDestination), "validation failures do not create the destination");
        Assert.Throws<ArgumentException>(
            () => ManifestProjection.ImportAsync(fx.Store, fx.Base, ["../escape.txt"], ctx.SubPath("escape")).GetAwaiter().GetResult(),
            "traversal selection");
        TaskBindingException directoryEntry = Assert.Throws<TaskBindingException>(
            () => ManifestProjection.ImportAsync(fx.Store, fx.Base, ["checks"], ctx.SubPath("dir-entry")).GetAwaiter().GetResult(),
            "directory entry is not importable");
        Assert.Equal("UnsupportedEntryKind", directoryEntry.Code, "directory entry code");
        Assert.Throws<IOException>(
            () => ManifestProjection.ImportAsync(fx.Store, fx.Base, ["a.txt"], destination).GetAwaiter().GetResult(),
            "non-empty destination");
        Assert.Throws<ArgumentException>(
            () => ManifestProjection.ImportAsync(fx.Store, fx.Base, ["a.txt"], Path.Combine(fx.StoreRoot, "inside-store")).GetAwaiter().GetResult(),
            "destination inside the store root");
    }

    private static Task PrivateRefCasAndIsolation(TestContext ctx)
    {
        CheckFixture fx = CheckFixture.Create(ctx.Subdirectory("fixture"));
        GenerationId candidateA = fx.CommitCandidate("A", fx.Base, ("a.txt", "1"));
        RefName privateA = PrivateRefs.For(CheckFixture.TaskId, "candidates", "A");
        Assert.Equal(candidateA, fx.Store.GetRef(privateA), "private ref points at the candidate");
        Assert.True(PrivateRefs.IsPrivate(privateA), "private ref uses the private/tasks prefix");
        Assert.True(!PrivateRefs.IsPrivate(fx.TargetRef), "target ref is not private");
        Assert.Equal(fx.Base, fx.Store.GetRef(fx.TargetRef), "candidate creation did not move the target ref");

        Assert.True(!PrivateRefs.TryResolve(fx.Store, "task-2", "candidates", "A", out _), "another task cannot resolve the private ref");
        TaskBindingException missing = Assert.Throws<TaskBindingException>(
            () => PrivateRefs.Resolve(fx.Store, "task-2", "candidates", "A"), "missing private ref");
        Assert.Equal("PrivateRefMissing", missing.Code, "missing private ref code");
        Assert.Throws<ArgumentException>(() => PrivateRefs.Guard(CheckFixture.TaskId, fx.TargetRef), "guard rejects public refs");
        Assert.Throws<ArgumentException>(() => PrivateRefs.Guard("task-2", privateA), "guard rejects another task's ref");
        PrivateRefs.Guard(CheckFixture.TaskId, privateA);

        GenerationId candidateB = fx.CommitCandidate("B", fx.Base, ("a.txt", "2"));
        Assert.True(!PrivateRefs.CompareAndSwap(fx.Store, CheckFixture.TaskId, "candidates", "A", fx.Base, candidateB),
            "stale compare-and-swap is rejected");
        Assert.Equal(candidateA, fx.Store.GetRef(privateA), "ref is unchanged after a stale CAS");
        Assert.True(PrivateRefs.CompareAndSwap(fx.Store, CheckFixture.TaskId, "candidates", "A", candidateA, candidateB),
            "current compare-and-swap succeeds");
        Assert.Equal(candidateB, fx.Store.GetRef(privateA), "ref advanced to the new candidate");
        Assert.True(!PrivateRefs.TryCreate(fx.Store, CheckFixture.TaskId, "candidates", "A", fx.Base),
            "creating an existing private ref returns false");
        Assert.Throws<TaskBindingException>(
            () => PrivateRefs.Create(fx.Store, CheckFixture.TaskId, "candidates", "A", fx.Base),
            "creating an existing private ref throws");

        var reopened = SnapshotStore.Open(fx.StoreRoot);
        Assert.Equal(candidateB, reopened.GetRef(privateA), "private ref persists across store reopen");
        Assert.True(!PrivateRefs.Delete(reopened, CheckFixture.TaskId, "candidates", "A", candidateA),
            "delete requires the current head");
        Assert.Equal(candidateB, reopened.GetRef(privateA), "ref remains after a stale delete");
        Assert.True(PrivateRefs.Delete(reopened, CheckFixture.TaskId, "candidates", "A", candidateB),
            "delete with the current head succeeds");
        Assert.True(!reopened.TryGetRef(privateA, out _), "deleted private ref is absent");
        Assert.Equal(fx.Base, reopened.GetRef(fx.TargetRef), "private ref operations never moved the target ref");
        return Task.CompletedTask;
    }
}
