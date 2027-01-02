// SPDX-License-Identifier: GPL-2.0-or-later
namespace Chrix.Tasks.Inputs;

/// <summary>
/// Product entry point for task inputs, patch artifacts and environment recipes.
/// <para>
/// Typical Starry integration: pass an explicit <see cref="InputManifest"/> and a stream
/// delegate (<c>entry =&gt; starry.OpenRead(entry.Path)</c>) with the host-authorized
/// <see cref="InputSelection"/>; record the returned snapshot digest with the task. Later,
/// diff a trial snapshot against that trusted baseline with
/// <see cref="ExtractPatchAsync"/> and apply the artifact to a fresh copy of the baseline
/// with <see cref="ApplyPatchAsync"/>. Changes an agent made to the environment become a
/// rebuildable <see cref="EnvironmentRecipe"/> through <see cref="CaptureRecipe"/> and are
/// only accepted after <see cref="VerifyRecipeAsync"/> passes the recipe's own check on a
/// blank host. Nothing in this module performs external network I/O.
/// </para>
/// </summary>
public sealed class TaskInputs
{
    public TaskInputs(string privateRoot)
    {
        Store = new InputStore(privateRoot);
        Importer = new InputImporter(Store);
        Patches = new PatchExtractor(Store);
        Recipes = new EnvironmentRecipeCapture();
    }

    public InputStore Store { get; }
    public InputImporter Importer { get; }
    public PatchExtractor Patches { get; }
    public EnvironmentRecipeCapture Recipes { get; }

    // ----- Immutable inputs -----------------------------------------------------------------

    /// <summary>Imports the manifest from a content source; only authorized entries are read.</summary>
    public ValueTask<InputSnapshot> ImportAsync(InputManifest manifest, IInputContentSource source, InputSelection? selection = null,
        CancellationToken cancellationToken = default) =>
        Importer.ImportAsync(manifest, source, selection, cancellationToken);

    /// <summary>Imports the manifest from a file-stream delegate (async form, for Starry CAS).</summary>
    public ValueTask<InputSnapshot> ImportAsync(InputManifest manifest, Func<InputEntry, CancellationToken, ValueTask<Stream>> openRead,
        InputSelection? selection = null, CancellationToken cancellationToken = default) =>
        Importer.ImportAsync(manifest, openRead, selection, cancellationToken);

    /// <summary>Imports the manifest from a synchronous file-stream delegate (e.g. <c>entry =&gt; OpenRead(entry.Path)</c>).</summary>
    public ValueTask<InputSnapshot> ImportAsync(InputManifest manifest, Func<InputEntry, Stream> openRead,
        InputSelection? selection = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(openRead);
        return Importer.ImportAsync(manifest, (entry, _) => ValueTask.FromResult(openRead(entry)), selection, cancellationToken);
    }

    /// <summary>Scans and imports a host directory (reparse points and path conflicts are rejected).</summary>
    public ValueTask<InputSnapshot> ImportDirectoryAsync(string root, InputSelection? selection = null,
        CancellationToken cancellationToken = default) =>
        Importer.ImportDirectoryAsync(root, selection, cancellationToken);

    /// <summary>Opens a selected file as a read-only stream; unselected paths are absent.</summary>
    public Stream OpenRead(InputSnapshot snapshot, string path)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        return snapshot.OpenRead(path);
    }

    public InputSnapshot? TryOpenSnapshot(string digest) => Store.TryOpenSnapshot(digest);

    // ----- Patch artifacts against a trusted baseline -------------------------------------

    /// <summary>
    /// Extracts only the selected changes between the trusted baseline and a candidate.
    /// A stale <paramref name="expectedBaseDigest"/> (the caller's earlier observation of
    /// the baseline) is rejected with <c>patch-stale-baseline</c>.
    /// </summary>
    public ValueTask<PatchArtifact> ExtractPatchAsync(InputSnapshot trustedBaseline, InputSnapshot candidate,
        PatchOptions? options = null, string? expectedBaseDigest = null, CancellationToken cancellationToken = default) =>
        Patches.ExtractAsync(trustedBaseline, candidate, options, expectedBaseDigest, cancellationToken);

    /// <summary>Applies a patch artifact to the trusted baseline it was extracted against.</summary>
    public ValueTask<InputSnapshot> ApplyPatchAsync(InputSnapshot trustedBaseline, PatchArtifact patch,
        string? expectedBaseDigest = null, CancellationToken cancellationToken = default) =>
        Patches.ApplyAsync(trustedBaseline, patch, expectedBaseDigest, cancellationToken);

    public PatchArtifact? TryOpenPatch(string id) => Store.TryOpenPatch(id);

    // ----- Environment recipes and clean rebuild verification ------------------------------

    /// <summary>Extracts a rebuildable recipe from observed environment changes, excluding secrets and private data.</summary>
    public RecipeCaptureResult CaptureRecipe(EnvironmentObservation observation, RecipeCaptureOptions? options = null) =>
        Recipes.Capture(observation, options);

    /// <summary>Rebuilds the recipe in a blank environment through <paramref name="host"/> and reruns the recipe check.</summary>
    public ValueTask<RecipeVerification> VerifyRecipeAsync(EnvironmentRecipe recipe, IRebuildHost host,
        CancellationToken cancellationToken = default) =>
        new RecipeVerifier(host).VerifyAsync(recipe, cancellationToken);

    public ValueTask SaveRecipeAsync(EnvironmentRecipe recipe, CancellationToken cancellationToken = default) =>
        Store.SaveRecipeAsync(recipe, cancellationToken);

    public EnvironmentRecipe? TryOpenRecipe(string id) => Store.TryOpenRecipe(id);
}
