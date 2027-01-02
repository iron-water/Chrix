// SPDX-License-Identifier: GPL-2.0-or-later
namespace Chrix.Tasks.Inputs;

/// <summary>
/// An immutable, content-addressed view of the selected input tree. Only selected entries
/// exist here: anything excluded by the import selection is indistinguishable from a path
/// that never existed. Blobs live in the private store and are addressed by their SHA-256.
/// </summary>
public sealed class InputSnapshot
{
    readonly InputStore store;

    internal InputSnapshot(InputManifest manifest, InputStore store)
    {
        Manifest = manifest;
        this.store = store;
    }

    public InputManifest Manifest { get; }
    public InputStore Store => store;

    /// <summary>Content-addressed identity: the digest of the snapshot manifest.</summary>
    public string Digest => Manifest.Digest;
    public string Id => Manifest.Digest;
    public IReadOnlyList<InputEntry> Entries => Manifest.Entries;
    public bool IsEmpty => Manifest.IsEmpty;

    public InputEntry? GetEntry(string path) => Manifest.Find(path);
    public bool Contains(string path) => Manifest.Find(path) is not null;

    /// <summary>Opens the selected file content as a read-only stream. Unselected or absent paths throw <see cref="FileNotFoundException"/>.</summary>
    public Stream OpenRead(string path)
    {
        var entry = Manifest.Find(path);
        if (entry is null || entry.Kind != InputEntryKind.File)
            throw new FileNotFoundException($"input path is not present in the selected snapshot: {path}");
        return store.OpenBlob(entry.Sha256!);
    }

    public byte[] ReadAllBytes(string path)
    {
        using var stream = OpenRead(path);
        using var buffer = new MemoryStream();
        stream.CopyTo(buffer);
        return buffer.ToArray();
    }

    /// <summary>Re-hashes every file blob in the private store against this manifest.</summary>
    public ValueTask<bool> VerifyAsync(CancellationToken cancellationToken = default) =>
        store.VerifySnapshotAsync(this, cancellationToken);

    /// <summary>Materializes the selected tree into an empty host directory (for a native slot or a test).</summary>
    public async ValueTask WriteToDirectoryAsync(string targetDirectory, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(targetDirectory)) throw new ArgumentException("target directory is required", nameof(targetDirectory));
        string root = Path.GetFullPath(targetDirectory);
        string rootWithSeparator = root.EndsWith(Path.DirectorySeparatorChar) ? root : root + Path.DirectorySeparatorChar;
        if (Directory.Exists(root) && Directory.EnumerateFileSystemEntries(root).Any())
            throw new IOException("target directory must be empty");
        Directory.CreateDirectory(root);
        foreach (var entry in Entries)
        {
            string full = Path.GetFullPath(Path.Combine(root, entry.Path.Replace('/', Path.DirectorySeparatorChar)));
            if (!full.StartsWith(rootWithSeparator, StringComparison.OrdinalIgnoreCase))
                throw new InputPathException(InputErrorCodes.PathTraversal, entry.Path, "input path escapes the target directory");
            if (entry.Kind == InputEntryKind.Directory)
            {
                Directory.CreateDirectory(full);
                continue;
            }
            Directory.CreateDirectory(Path.GetDirectoryName(full)!);
            await using var source = store.OpenBlob(entry.Sha256!);
            await using var output = new FileStream(full, new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                Share = FileShare.None,
                BufferSize = 81920,
                Options = FileOptions.Asynchronous,
            });
            await source.CopyToAsync(output, cancellationToken).ConfigureAwait(false);
        }
    }
}
