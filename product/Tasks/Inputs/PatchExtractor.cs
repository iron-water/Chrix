// SPDX-License-Identifier: GPL-2.0-or-later
namespace Chrix.Tasks.Inputs;

public sealed class PatchOptions
{
    /// <summary>Only changes inside this selection are extracted; everything else stays private.</summary>
    public InputSelection Selection { get; init; } = InputSelection.All;
    public bool IncludeUnifiedDiff { get; init; } = true;
    public bool AllowDeletions { get; init; } = true;
    /// <summary>Files larger than this are treated as binary for diff purposes.</summary>
    public int MaxTextBytes { get; init; } = 512 * 1024;
    public int MaxDiffChars { get; init; } = 256 * 1024;
}

/// <summary>
/// Extracts a content-addressed delta from a candidate snapshot against a trusted
/// baseline snapshot, and applies such a delta back onto the trusted baseline. Extraction
/// records the baseline identity; applying rejects any other baseline, stale preconditions
/// and path conflicts instead of producing a silently different tree.
/// </summary>
public sealed class PatchExtractor
{
    readonly InputStore store;

    public PatchExtractor(InputStore store)
    {
        this.store = store ?? throw new ArgumentNullException(nameof(store));
    }

    public InputStore Store => store;

    public async ValueTask<PatchArtifact> ExtractAsync(InputSnapshot trustedBaseline, InputSnapshot candidate,
        PatchOptions? options = null, string? expectedBaseDigest = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(trustedBaseline);
        ArgumentNullException.ThrowIfNull(candidate);
        options ??= new PatchOptions();
        if (expectedBaseDigest is not null &&
            (!InputPath.IsDigest(expectedBaseDigest) || !string.Equals(expectedBaseDigest, trustedBaseline.Digest, StringComparison.Ordinal)))
            throw new PatchConflictException(InputErrorCodes.PatchStaleBaseline, null,
                "the trusted baseline no longer matches the digest the observation was made against");

        InputSelection selection = options.Selection ?? InputSelection.All;
        var baselineFiles = FileEntries(trustedBaseline.Manifest);
        var candidateFiles = FileEntries(candidate.Manifest);
        var paths = new SortedSet<string>(StringComparer.Ordinal);
        foreach (string path in baselineFiles.Keys) paths.Add(path);
        foreach (string path in candidateFiles.Keys) paths.Add(path);

        var changes = new List<PatchChange>();
        foreach (string path in paths)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!selection.IsAll && !selection.AllowsFile(path)) continue;
            baselineFiles.TryGetValue(path, out var oldEntry);
            candidateFiles.TryGetValue(path, out var newEntry);
            if (oldEntry is not null && newEntry is not null)
            {
                if (string.Equals(oldEntry.Sha256, newEntry.Sha256, StringComparison.Ordinal) &&
                    oldEntry.Length == newEntry.Length && oldEntry.Executable == newEntry.Executable) continue;
                changes.Add(await BuildChangeAsync(PatchChangeKind.Modified, path, oldEntry, newEntry, trustedBaseline, candidate, options, cancellationToken).ConfigureAwait(false));
            }
            else if (oldEntry is null && newEntry is not null)
            {
                changes.Add(await BuildChangeAsync(PatchChangeKind.Added, path, null, newEntry, trustedBaseline, candidate, options, cancellationToken).ConfigureAwait(false));
            }
            else if (oldEntry is not null && newEntry is null)
            {
                if (!options.AllowDeletions) continue;
                changes.Add(await BuildChangeAsync(PatchChangeKind.Deleted, path, oldEntry, null, trustedBaseline, candidate, options, cancellationToken).ConfigureAwait(false));
            }
        }

        InputManifest resultManifest;
        try
        {
            resultManifest = ApplyManifest(trustedBaseline.Manifest, changes);
        }
        catch (InputPathException e)
        {
            throw new PatchConflictException(InputErrorCodes.PatchPathConflict, e.Path, "patch result has a path conflict: " + e.Message, e);
        }

        var patch = PatchArtifact.Create(trustedBaseline.Digest, resultManifest.Digest, selection.Describe(), changes);
        await store.SavePatchAsync(patch, cancellationToken).ConfigureAwait(false);
        return patch;
    }

    public async ValueTask<InputSnapshot> ApplyAsync(InputSnapshot trustedBaseline, PatchArtifact patch,
        string? expectedBaseDigest = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(trustedBaseline);
        ArgumentNullException.ThrowIfNull(patch);
        if (!string.Equals(patch.BaseDigest, trustedBaseline.Digest, StringComparison.Ordinal))
            throw new PatchConflictException(InputErrorCodes.PatchBaselineMismatch, null,
                "the patch was extracted against a different baseline");
        if (expectedBaseDigest is not null &&
            (!InputPath.IsDigest(expectedBaseDigest) || !string.Equals(expectedBaseDigest, trustedBaseline.Digest, StringComparison.Ordinal)))
            throw new PatchConflictException(InputErrorCodes.PatchStaleBaseline, null,
                "the trusted baseline no longer matches the expected digest");

        InputManifest result;
        try
        {
            result = ApplyManifest(trustedBaseline.Manifest, patch.Changes);
        }
        catch (InputPathException e)
        {
            throw new PatchConflictException(InputErrorCodes.PatchPathConflict, e.Path, "patch result has a path conflict: " + e.Message, e);
        }
        if (!string.Equals(result.Digest, patch.ResultDigest, StringComparison.Ordinal))
            throw new PatchConflictException(InputErrorCodes.PatchConflict, null, "patch result digest does not match its declared result");

        foreach (var change in patch.Changes)
        {
            if (change.NewSha256 is null) continue;
            if (!store.HasBlob(change.NewSha256))
                throw new InputIntegrityException(InputErrorCodes.IntegrityMissingBlob, change.NewSha256,
                    $"patch content {change.NewSha256} is missing from the input store");
            if (!await store.VerifyBlobAsync(change.NewSha256, cancellationToken).ConfigureAwait(false))
                throw new InputIntegrityException(InputErrorCodes.IntegrityBlobTampered, change.NewSha256,
                    $"patch content {change.NewSha256} failed integrity verification");
        }
        return await store.SaveSnapshotAsync(result, cancellationToken).ConfigureAwait(false);
    }

    public PatchArtifact? TryOpenPatch(string id) => store.TryOpenPatch(id);

    static Dictionary<string, InputEntry> FileEntries(InputManifest manifest)
    {
        var files = new Dictionary<string, InputEntry>(StringComparer.Ordinal);
        foreach (var entry in manifest.Entries)
            if (entry.Kind == InputEntryKind.File) files.Add(entry.Path, entry);
        return files;
    }

    async ValueTask<PatchChange> BuildChangeAsync(PatchChangeKind kind, string path, InputEntry? oldEntry,
        InputEntry? newEntry, InputSnapshot baseline, InputSnapshot candidate, PatchOptions options, CancellationToken cancellationToken)
    {
        if (newEntry is not null)
        {
            // Copy or verify the new content in this store so the artifact is self-contained.
            using var stream = candidate.OpenRead(path);
            await store.PutBlobAsync(stream, newEntry.Sha256, newEntry.Length, cancellationToken).ConfigureAwait(false);
        }

        bool binary = false, diffOmitted = false;
        string? diff = null;
        if (options.IncludeUnifiedDiff)
        {
            (bool oldText, string oldContent) = oldEntry is null ? (true, "") : await TryReadTextAsync(baseline, path, options.MaxTextBytes, cancellationToken).ConfigureAwait(false);
            (bool newText, string newContent) = newEntry is null ? (true, "") : await TryReadTextAsync(candidate, path, options.MaxTextBytes, cancellationToken).ConfigureAwait(false);
            binary = !oldText || !newText;
            if (!binary)
            {
                string oldLabel = oldEntry is null ? "/dev/null" : "a/" + path;
                string newLabel = newEntry is null ? "/dev/null" : "b/" + path;
                string computed = UnifiedDiff.Create(oldContent, newContent, oldLabel, newLabel);
                if (computed.Length > options.MaxDiffChars) diffOmitted = true;
                else if (computed.Length > 0) diff = computed;
            }
        }

        return new PatchChange(path, kind, oldEntry?.Sha256, oldEntry?.Length ?? 0, oldEntry?.Executable ?? false,
            newEntry?.Sha256, newEntry?.Length ?? 0, newEntry?.Executable ?? false, binary, diffOmitted, diff);
    }

    static async ValueTask<(bool IsText, string Text)> TryReadTextAsync(InputSnapshot snapshot, string path, int maxBytes,
        CancellationToken cancellationToken)
    {
        using var stream = snapshot.OpenRead(path);
        using var buffer = new MemoryStream();
        byte[] chunk = new byte[81920];
        while (buffer.Length <= maxBytes)
        {
            int want = (int)Math.Min(chunk.Length, maxBytes + 1 - buffer.Length);
            if (want <= 0) break;
            int read = await stream.ReadAsync(chunk.AsMemory(0, want), cancellationToken).ConfigureAwait(false);
            if (read == 0) break;
            buffer.Write(chunk, 0, read);
        }
        if (buffer.Length > maxBytes) return (false, "");
        return UnifiedDiff.TryDecodeText(buffer.ToArray(), maxBytes, out string text) ? (true, text) : (false, "");
    }

    static bool Matches(InputEntry entry, string? sha, long length, bool executable) =>
        string.Equals(entry.Sha256, sha, StringComparison.Ordinal) && entry.Length == length && entry.Executable == executable;

    static InputManifest ApplyManifest(InputManifest baseline, IReadOnlyList<PatchChange> changes)
    {
        var files = new Dictionary<string, InputEntry>(StringComparer.Ordinal);
        var directories = new HashSet<string>(StringComparer.Ordinal);
        foreach (var entry in baseline.Entries)
        {
            if (entry.Kind == InputEntryKind.File) files[entry.Path] = entry;
            else directories.Add(entry.Path);
        }

        foreach (var change in changes)
        {
            switch (change.Kind)
            {
                case PatchChangeKind.Added:
                    if (files.ContainsKey(change.Path) || directories.Contains(change.Path))
                        throw new PatchConflictException(InputErrorCodes.PatchConflict, change.Path,
                            $"cannot add '{change.Path}': the path already exists in the baseline");
                    files[change.Path] = new InputEntry(change.Path, InputEntryKind.File, change.NewLength, change.NewSha256, change.NewExecutable);
                    break;
                case PatchChangeKind.Modified:
                    if (!files.TryGetValue(change.Path, out var current) || !Matches(current, change.OldSha256, change.OldLength, change.OldExecutable))
                        throw new PatchConflictException(InputErrorCodes.PatchConflict, change.Path,
                            $"cannot modify '{change.Path}': baseline content does not match the patch precondition");
                    files[change.Path] = new InputEntry(change.Path, InputEntryKind.File, change.NewLength, change.NewSha256, change.NewExecutable);
                    break;
                case PatchChangeKind.Deleted:
                    if (!files.TryGetValue(change.Path, out current) || !Matches(current, change.OldSha256, change.OldLength, change.OldExecutable))
                        throw new PatchConflictException(InputErrorCodes.PatchConflict, change.Path,
                            $"cannot delete '{change.Path}': baseline content does not match the patch precondition");
                    files.Remove(change.Path);
                    break;
            }
        }

        foreach (string path in files.Keys)
            foreach (string ancestor in InputPath.Ancestors(path))
                directories.Add(ancestor);

        var entries = new List<InputEntry>(files.Count + directories.Count);
        foreach (string directory in directories)
            entries.Add(new InputEntry(directory, InputEntryKind.Directory));
        entries.AddRange(files.Values);
        return InputManifest.Create(entries);
    }
}
