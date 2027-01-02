// SPDX-License-Identifier: GPL-2.0-or-later
using System.Security.Cryptography;
using Starry;
using Starry.Store;

namespace StarryTasks;

public sealed record ImportedFile(string RelativePath, long Length, string Sha256);

public sealed record ManifestImportResult(
    GenerationId Generation,
    StateId State,
    IReadOnlyList<ImportedFile> Files,
    long TotalBytes);

/// <summary>
/// Manifest-based private-disk import: only explicitly selected tracked files from an immutable
/// SnapshotStore generation are streamed through <see cref="SnapshotStore.OpenRead"/> and verified
/// against manifest length/digest. Unselected files are never materialized.
/// </summary>
public static class ManifestProjection
{
    public static async Task<ManifestImportResult> ImportAsync(SnapshotStore store, GenerationId generation,
        IEnumerable<string> selectedPaths, string destination, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(selectedPaths);
        ArgumentException.ThrowIfNullOrWhiteSpace(destination);
        string destinationRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(destination));
        string storeRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(store.Root));
        StringComparison comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (string.Equals(destinationRoot, storeRoot, comparison) ||
            destinationRoot.StartsWith(storeRoot + Path.DirectorySeparatorChar, comparison))
            throw new ArgumentException("Import destination must be outside the snapshot store.", nameof(destination));

        TreeManifest manifest = store.Manifest(generation);
        var requested = new SortedSet<string>(StringComparer.Ordinal);
        foreach (string raw in selectedPaths)
            requested.Add(Canonical.NormalizeRelativePath(raw));
        if (requested.Count == 0) throw new ArgumentException("Select at least one manifest entry.", nameof(selectedPaths));

        var entries = new List<TreeEntry>();
        foreach (string relative in requested)
        {
            ct.ThrowIfCancellationRequested();
            TreeEntry? entry = manifest.GetEntry(relative);
            if (entry is null)
                throw new TaskBindingException("ManifestEntryMissing", "Manifest entry not found: " + relative);
            if (entry.Kind != EntryKind.File)
                throw new TaskBindingException("UnsupportedEntryKind", "Only regular files can be imported: " + relative);
            if (entry.SnapshotOnly)
                throw new TaskBindingException("SnapshotOnlyNotImportable", "Snapshot-only entry cannot enter a private disk: " + relative);
            entries.Add(entry);
        }

        if (File.Exists(destinationRoot))
            throw new IOException("Import destination must be a directory path: " + destinationRoot);
        if (Directory.Exists(destinationRoot))
        {
            if ((File.GetAttributes(destinationRoot) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("Import destination cannot be a link.");
            if (Directory.EnumerateFileSystemEntries(destinationRoot).Any())
                throw new IOException("Import destination must be an empty directory: " + destinationRoot);
        }
        else
        {
            Directory.CreateDirectory(destinationRoot);
        }

        var imported = new List<ImportedFile>(entries.Count);
        long total = 0;
        foreach (TreeEntry entry in entries)
        {
            ct.ThrowIfCancellationRequested();
            string relative = Canonical.NormalizeRelativePath(entry.RelativePath);
            string finalPath = Canonical.UnderRoot(destinationRoot, relative);
            string? parent = Path.GetDirectoryName(finalPath);
            if (parent is not null) Directory.CreateDirectory(parent);
            string temporary = finalPath + ".import-" + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                long length = 0;
                await using (Stream input = store.OpenRead(generation, relative))
                await using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    byte[] buffer = new byte[64 * 1024];
                    int read;
                    while ((read = await input.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
                    {
                        ct.ThrowIfCancellationRequested();
                        hash.AppendData(buffer, 0, read);
                        await output.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
                        length += read;
                    }
                    await output.FlushAsync(ct).ConfigureAwait(false);
                }
                string digest = Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant();
                if (length != entry.Length)
                    throw new TaskBindingException("ManifestDigestMismatch",
                        $"Length mismatch for {relative}: manifest {entry.Length}, streamed {length}.");
                if (!string.IsNullOrEmpty(entry.Sha256) &&
                    !string.Equals(digest, entry.Sha256, StringComparison.OrdinalIgnoreCase))
                    throw new TaskBindingException("ManifestDigestMismatch",
                        $"Digest mismatch for {relative}: manifest {entry.Sha256}, streamed {digest}.");
                ct.ThrowIfCancellationRequested();
                File.Move(temporary, finalPath, overwrite: false);
                imported.Add(new ImportedFile(relative, length, digest));
                total += length;
            }
            finally
            {
                try { if (File.Exists(temporary)) File.Delete(temporary); } catch (IOException) { }
            }
        }
        return new ManifestImportResult(generation, store.GetStateId(generation, ct), imported, total);
    }
}
