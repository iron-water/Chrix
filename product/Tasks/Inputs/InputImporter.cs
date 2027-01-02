// SPDX-License-Identifier: GPL-2.0-or-later
namespace Chrix.Tasks.Inputs;

/// <summary>
/// Imports a declared manifest into the private content store. Every byte is verified
/// against the declared SHA-256 and length while streaming, so a source that changed
/// after the manifest was taken is rejected instead of silently imported.
/// </summary>
public sealed class InputImporter
{
    readonly InputStore store;

    public InputImporter(InputStore store)
    {
        this.store = store ?? throw new ArgumentNullException(nameof(store));
    }

    public InputStore Store => store;

    /// <summary>Imports entries from an <see cref="IInputContentSource"/>; only selected entries are read.</summary>
    public ValueTask<InputSnapshot> ImportAsync(InputManifest manifest, IInputContentSource source, InputSelection? selection = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(source);
        return ImportAsync(manifest, (entry, token) => source.OpenReadAsync(entry, token), selection, cancellationToken);
    }

    /// <summary>
    /// Imports entries from a file-stream delegate (for example Starry CAS OpenRead).
    /// The delegate is called only for selected files, in canonical path order.
    /// </summary>
    public async ValueTask<InputSnapshot> ImportAsync(InputManifest manifest,
        Func<InputEntry, CancellationToken, ValueTask<Stream>> openRead, InputSelection? selection = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(openRead);
        selection ??= InputSelection.All;

        var entries = Filter(manifest, selection);
        var imported = new List<InputEntry>(entries.Count);
        foreach (var entry in entries)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (entry.Kind == InputEntryKind.Directory)
            {
                imported.Add(new InputEntry(entry.Path, InputEntryKind.Directory));
                continue;
            }
            Stream stream;
            try
            {
                stream = await openRead(entry, cancellationToken).ConfigureAwait(false);
            }
            catch (InputException)
            {
                throw;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                throw new InputException(InputErrorCodes.SourceUnreadable, $"cannot read input '{entry.Path}'", e);
            }
            if (stream is null)
                throw new InputException(InputErrorCodes.SourceMissing, $"input source returned no stream for '{entry.Path}'");
            await using (stream)
                await store.PutBlobAsync(stream, entry.Sha256, entry.Length, cancellationToken).ConfigureAwait(false);
            imported.Add(new InputEntry(entry.Path, InputEntryKind.File, entry.Length, entry.Sha256, entry.Executable));
        }

        var snapshotManifest = InputManifest.Create(imported);
        return await store.SaveSnapshotAsync(snapshotManifest, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Scans a host directory and imports the selected subset into the private store.</summary>
    public async ValueTask<InputSnapshot> ImportDirectoryAsync(string root, InputSelection? selection = null,
        CancellationToken cancellationToken = default)
    {
        var manifest = HostDirectoryContentSource.Scan(root);
        var source = new HostDirectoryContentSource(root);
        return await ImportAsync(manifest, source, selection, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Applies the selection and closes the tree under implied ancestor directories.</summary>
    internal static List<InputEntry> Filter(InputManifest manifest, InputSelection selection)
    {
        var files = new List<InputEntry>();
        foreach (var entry in manifest.Entries)
        {
            if (entry.Kind != InputEntryKind.File) continue;
            if (selection.IsAll || selection.AllowsFile(entry.Path)) files.Add(entry);
        }

        var directories = new HashSet<string>(StringComparer.Ordinal);
        foreach (var entry in manifest.Entries)
        {
            if (entry.Kind != InputEntryKind.Directory) continue;
            if (selection.IsAll || selection.AllowsDirectory(entry.Path)) directories.Add(entry.Path);
        }
        foreach (var file in files)
            foreach (string ancestor in InputPath.Ancestors(file.Path))
                directories.Add(ancestor);

        var result = new List<InputEntry>(files.Count + directories.Count);
        foreach (string directory in directories)
            result.Add(new InputEntry(directory, InputEntryKind.Directory));
        result.AddRange(files);
        return result;
    }
}
