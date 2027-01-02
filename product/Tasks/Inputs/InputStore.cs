// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers;
using System.Security.Cryptography;
using System.Text;

namespace Chrix.Tasks.Inputs;

/// <summary>
/// Host-private, content-addressed storage for task inputs. Callers place the root
/// outside any directory projected into a guest; blobs are published atomically under
/// their SHA-256 name and are never rewritten, so an import is immutable and deduplicated.
/// Layout: blobs/sha256/&lt;aa&gt;/&lt;digest&gt;, snapshots/&lt;digest&gt;.json,
/// patches/&lt;id&gt;.json, recipes/&lt;id&gt;.json.
/// </summary>
public sealed class InputStore
{
    const int CopyBuffer = 81920;

    readonly string blobs;
    readonly string snapshots;
    readonly string patches;
    readonly string recipes;
    readonly string temp;

    public InputStore(string privateRoot)
    {
        if (string.IsNullOrWhiteSpace(privateRoot)) throw new ArgumentException("private root is required", nameof(privateRoot));
        Root = Path.GetFullPath(privateRoot);
        blobs = Path.Combine(Root, "blobs", "sha256");
        snapshots = Path.Combine(Root, "snapshots");
        patches = Path.Combine(Root, "patches");
        recipes = Path.Combine(Root, "recipes");
        temp = Path.Combine(Root, "tmp");
        foreach (string directory in new[] { blobs, snapshots, patches, recipes, temp })
            Directory.CreateDirectory(directory);
    }

    public string Root { get; }

    public string BlobPath(string sha256)
    {
        RequireDigest(sha256, nameof(sha256));
        return Path.Combine(blobs, sha256[..2], sha256);
    }

    public bool HasBlob(string sha256) => File.Exists(BlobPath(sha256));

    /// <summary>
    /// Streams content into the store while hashing it, verifies the declared digest and
    /// length, and publishes the blob under its content address. An existing blob with the
    /// same address is verified instead of being overwritten.
    /// </summary>
    public async ValueTask<string> PutBlobAsync(Stream content, string? expectedSha256 = null, long? expectedLength = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(content);
        if (expectedSha256 is not null) RequireDigest(expectedSha256, nameof(expectedSha256));
        if (expectedLength is < 0) throw new ArgumentOutOfRangeException(nameof(expectedLength));

        string tempPath = Path.Combine(temp, Guid.NewGuid().ToString("N") + ".blob");
        string hash;
        long length = 0;
        try
        {
            using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            byte[] buffer = ArrayPool<byte>.Shared.Rent(CopyBuffer);
            try
            {
                await using var output = new FileStream(tempPath, new FileStreamOptions
                {
                    Mode = FileMode.CreateNew,
                    Access = FileAccess.Write,
                    Share = FileShare.None,
                    BufferSize = CopyBuffer,
                    Options = FileOptions.Asynchronous,
                });
                int read;
                while ((read = await content.ReadAsync(buffer.AsMemory(0, CopyBuffer), cancellationToken).ConfigureAwait(false)) > 0)
                {
                    hasher.AppendData(buffer, 0, read);
                    await output.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                    length += read;
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer);
            }
            hash = Convert.ToHexStringLower(hasher.GetHashAndReset());
        }
        catch
        {
            TryDelete(tempPath);
            throw;
        }

        if (expectedLength is { } declaredLength && declaredLength != length)
        {
            TryDelete(tempPath);
            throw new InputIntegrityException(InputErrorCodes.IntegrityLengthMismatch, expectedSha256 ?? hash,
                $"content length {length} does not match declared length {declaredLength}");
        }
        if (expectedSha256 is not null && !string.Equals(expectedSha256, hash, StringComparison.Ordinal))
        {
            TryDelete(tempPath);
            throw new InputIntegrityException(InputErrorCodes.IntegrityDigestMismatch, expectedSha256,
                $"content digest {hash} does not match declared digest {expectedSha256}");
        }
        return await PublishBlobAsync(tempPath, hash, cancellationToken).ConfigureAwait(false);
    }

    public async ValueTask<string> PutBytesAsync(ReadOnlyMemory<byte> content, string? expectedSha256 = null,
        CancellationToken cancellationToken = default)
    {
        using var stream = new MemoryStream(content.ToArray(), writable: false);
        return await PutBlobAsync(stream, expectedSha256, content.Length, cancellationToken).ConfigureAwait(false);
    }

    public Stream OpenBlob(string sha256)
    {
        string path = BlobPath(sha256);
        if (!File.Exists(path))
            throw new InputIntegrityException(InputErrorCodes.IntegrityMissingBlob, sha256, $"blob {sha256} is missing from the input store");
        return new FileStream(path, new FileStreamOptions
        {
            Mode = FileMode.Open,
            Access = FileAccess.Read,
            Share = FileShare.Read,
            BufferSize = CopyBuffer,
            Options = FileOptions.Asynchronous | FileOptions.SequentialScan,
        });
    }

    /// <summary>Re-hashes one stored blob; false when missing or modified.</summary>
    public async ValueTask<bool> VerifyBlobAsync(string sha256, CancellationToken cancellationToken = default)
    {
        RequireDigest(sha256, nameof(sha256));
        string path = BlobPath(sha256);
        if (!File.Exists(path)) return false;
        await using var stream = new FileStream(path, new FileStreamOptions
        {
            Mode = FileMode.Open,
            Access = FileAccess.Read,
            Share = FileShare.Read,
            BufferSize = CopyBuffer,
            Options = FileOptions.Asynchronous | FileOptions.SequentialScan,
        });
        byte[] hash = await SHA256.HashDataAsync(stream, cancellationToken).ConfigureAwait(false);
        return string.Equals(Convert.ToHexStringLower(hash), sha256, StringComparison.Ordinal);
    }

    /// <summary>Re-hashes every file blob referenced by a snapshot manifest.</summary>
    public async ValueTask<bool> VerifySnapshotAsync(InputSnapshot snapshot, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        foreach (var entry in snapshot.Entries)
        {
            if (entry.Kind == InputEntryKind.File && !await VerifyBlobAsync(entry.Sha256!, cancellationToken).ConfigureAwait(false))
                return false;
        }
        return true;
    }

    public string SnapshotPath(string digest)
    {
        RequireDigest(digest, nameof(digest));
        return Path.Combine(snapshots, digest + ".json");
    }

    internal async ValueTask<InputSnapshot> SaveSnapshotAsync(InputManifest manifest, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        string path = SnapshotPath(manifest.Digest);
        if (!File.Exists(path))
            await WriteTextAsync(path, manifest.ToJson(), cancellationToken).ConfigureAwait(false);
        var stored = TryOpenSnapshot(manifest.Digest);
        if (stored is null || !string.Equals(stored.Manifest.ToJson(), manifest.ToJson(), StringComparison.Ordinal))
            throw new InputIntegrityException(InputErrorCodes.IntegritySnapshotTampered, manifest.Digest,
                "stored snapshot manifest does not match the imported manifest");
        return stored;
    }

    public InputSnapshot? TryOpenSnapshot(string digest)
    {
        RequireDigest(digest, nameof(digest));
        string path = SnapshotPath(digest);
        if (!File.Exists(path)) return null;
        string json = File.ReadAllText(path);
        InputManifest manifest;
        try
        {
            manifest = InputManifest.Parse(json);
        }
        catch (InputException e)
        {
            throw new InputIntegrityException(InputErrorCodes.IntegritySnapshotTampered, digest, "stored snapshot manifest cannot be read", e);
        }
        if (!string.Equals(manifest.Digest, digest, StringComparison.Ordinal))
            throw new InputIntegrityException(InputErrorCodes.IntegritySnapshotTampered, digest, "stored snapshot manifest does not match its digest");
        return new InputSnapshot(manifest, this);
    }

    public string PatchPath(string id)
    {
        RequireDigest(id, nameof(id));
        return Path.Combine(patches, id + ".json");
    }

    internal async ValueTask SavePatchAsync(PatchArtifact patch, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(patch);
        string path = PatchPath(patch.Id);
        if (!File.Exists(path))
            await WriteTextAsync(path, patch.ToJson(), cancellationToken).ConfigureAwait(false);
        var stored = TryOpenPatch(patch.Id);
        if (stored is null || !string.Equals(stored.ToJson(), patch.ToJson(), StringComparison.Ordinal))
            throw new InputIntegrityException(InputErrorCodes.IntegrityPatchTampered, patch.Id,
                "stored patch artifact does not match the extracted patch");
    }

    public PatchArtifact? TryOpenPatch(string id)
    {
        RequireDigest(id, nameof(id));
        string path = PatchPath(id);
        if (!File.Exists(path)) return null;
        try
        {
            var patch = PatchArtifact.Parse(File.ReadAllText(path));
            if (!string.Equals(patch.Id, id, StringComparison.Ordinal))
                throw new InputException(InputErrorCodes.PatchInvalid, "stored patch id does not match its file name");
            return patch;
        }
        catch (InputException e) when (e is not InputIntegrityException)
        {
            throw new InputIntegrityException(InputErrorCodes.IntegrityPatchTampered, id, "stored patch artifact cannot be read", e);
        }
    }

    public string RecipePath(string id)
    {
        RequireDigest(id, nameof(id));
        return Path.Combine(recipes, id + ".json");
    }

    public async ValueTask SaveRecipeAsync(EnvironmentRecipe recipe, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(recipe);
        string path = RecipePath(recipe.Id);
        if (!File.Exists(path))
            await WriteTextAsync(path, recipe.ToJson(), cancellationToken).ConfigureAwait(false);
        var stored = TryOpenRecipe(recipe.Id);
        if (stored is null || !string.Equals(stored.ToJson(), recipe.ToJson(), StringComparison.Ordinal))
            throw new InputIntegrityException(InputErrorCodes.IntegrityRecipeTampered, recipe.Id,
                "stored recipe does not match the captured recipe");
    }

    public EnvironmentRecipe? TryOpenRecipe(string id)
    {
        RequireDigest(id, nameof(id));
        string path = RecipePath(id);
        if (!File.Exists(path)) return null;
        try
        {
            var recipe = EnvironmentRecipe.Parse(File.ReadAllText(path));
            if (!string.Equals(recipe.Id, id, StringComparison.Ordinal))
                throw new RecipeException(InputErrorCodes.RecipeInvalid, id, "stored recipe id does not match its file name");
            return recipe;
        }
        catch (InputException e) when (e is not InputIntegrityException)
        {
            throw new InputIntegrityException(InputErrorCodes.IntegrityRecipeTampered, id, "stored recipe cannot be read", e);
        }
    }

    async ValueTask<string> PublishBlobAsync(string tempPath, string hash, CancellationToken cancellationToken)
    {
        string final = BlobPath(hash);
        Directory.CreateDirectory(Path.GetDirectoryName(final)!);
        if (File.Exists(final))
        {
            if (await VerifyBlobAsync(hash, cancellationToken).ConfigureAwait(false))
            {
                TryDelete(tempPath);
                return hash;
            }
            TryDelete(tempPath);
            throw new InputIntegrityException(InputErrorCodes.IntegrityBlobTampered, hash, $"existing blob {hash} failed integrity verification");
        }
        try
        {
            File.Move(tempPath, final);
        }
        catch (IOException)
        {
            if (!File.Exists(final))
            {
                TryDelete(tempPath);
                throw;
            }
            if (!await VerifyBlobAsync(hash, cancellationToken).ConfigureAwait(false))
            {
                TryDelete(tempPath);
                throw new InputIntegrityException(InputErrorCodes.IntegrityBlobTampered, hash, $"existing blob {hash} failed integrity verification");
            }
            TryDelete(tempPath);
        }
        return hash;
    }

    async ValueTask WriteTextAsync(string path, string text, CancellationToken cancellationToken)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        string tempPath = Path.Combine(temp, Guid.NewGuid().ToString("N") + ".json");
        try
        {
            await File.WriteAllTextAsync(tempPath, text, new UTF8Encoding(false), cancellationToken).ConfigureAwait(false);
            try
            {
                File.Move(tempPath, path, overwrite: false);
            }
            catch (IOException) when (File.Exists(path))
            {
                TryDelete(tempPath);
            }
        }
        catch
        {
            TryDelete(tempPath);
            throw;
        }
    }

    static void RequireDigest(string? value, string parameter)
    {
        if (!InputPath.IsDigest(value))
            throw new ArgumentException("expected a lowercase 64-character SHA-256 hex digest", parameter);
    }

    static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path)) File.Delete(path);
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }
}
