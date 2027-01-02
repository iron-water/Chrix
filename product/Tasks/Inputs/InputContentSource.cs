// SPDX-License-Identifier: GPL-2.0-or-later
using System.Security.Cryptography;

namespace Chrix.Tasks.Inputs;

/// <summary>
/// Supplies the bytes for one declared manifest entry. Implementations backed by Starry
/// CAS or another content service return a stream directly; no host directory needs to
/// exist for the import path.
/// </summary>
public interface IInputContentSource
{
    ValueTask<Stream> OpenReadAsync(InputEntry entry, CancellationToken cancellationToken = default);
}

/// <summary>Adapts a delegate or a path-based reader into an <see cref="IInputContentSource"/>.</summary>
public sealed class DelegateInputContentSource : IInputContentSource
{
    readonly Func<InputEntry, CancellationToken, ValueTask<Stream>> open;

    public DelegateInputContentSource(Func<InputEntry, CancellationToken, ValueTask<Stream>> open)
    {
        this.open = open ?? throw new ArgumentNullException(nameof(open));
    }

    public DelegateInputContentSource(Func<InputEntry, Stream> open)
        : this((entry, _) => ValueTask.FromResult((open ?? throw new ArgumentNullException(nameof(open)))(entry)))
    {
    }

    public ValueTask<Stream> OpenReadAsync(InputEntry entry, CancellationToken cancellationToken = default) =>
        open(entry, cancellationToken);
}

/// <summary>
/// Reads declared entries from a host directory tree. Reparse points are rejected both
/// while scanning and while opening so an input cannot alias content outside its root.
/// </summary>
public sealed class HostDirectoryContentSource : IInputContentSource
{
    readonly string rootWithSeparator;

    public HostDirectoryContentSource(string root)
    {
        if (string.IsNullOrWhiteSpace(root)) throw new ArgumentException("source root is required", nameof(root));
        Root = Path.GetFullPath(root);
        if (!Directory.Exists(Root)) throw new DirectoryNotFoundException($"source directory '{Root}' does not exist");
        if ((File.GetAttributes(Root) & FileAttributes.ReparsePoint) != 0)
            throw new InputPathException(InputErrorCodes.PathLink, Root, "input root must not be a symlink or reparse point");
        rootWithSeparator = Root.EndsWith(Path.DirectorySeparatorChar) ? Root : Root + Path.DirectorySeparatorChar;
    }

    public string Root { get; }

    /// <summary>Builds an explicit manifest by walking and hashing a host directory tree.</summary>
    public static InputManifest Scan(string root)
    {
        if (string.IsNullOrWhiteSpace(root)) throw new ArgumentException("source root is required", nameof(root));
        string full = Path.GetFullPath(root);
        if (!Directory.Exists(full)) throw new DirectoryNotFoundException($"source directory '{full}' does not exist");
        if ((File.GetAttributes(full) & FileAttributes.ReparsePoint) != 0)
            throw new InputPathException(InputErrorCodes.PathLink, full, "input root must not be a symlink or reparse point");
        var entries = new List<InputEntry>();
        try
        {
            Walk(full, "", entries);
        }
        catch (IOException e)
        {
            throw new InputException(InputErrorCodes.SourceUnreadable, "source tree could not be scanned", e);
        }
        catch (UnauthorizedAccessException e)
        {
            throw new InputException(InputErrorCodes.SourceUnreadable, "source tree could not be scanned", e);
        }
        return InputManifest.Create(entries);
    }

    public ValueTask<Stream> OpenReadAsync(InputEntry entry, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(entry);
        cancellationToken.ThrowIfCancellationRequested();
        string full = Resolve(entry.Path);
        var stream = new FileStream(full, new FileStreamOptions
        {
            Mode = FileMode.Open,
            Access = FileAccess.Read,
            Share = FileShare.Read,
            BufferSize = 81920,
            Options = FileOptions.Asynchronous | FileOptions.SequentialScan,
        });
        return ValueTask.FromResult<Stream>(stream);
    }

    string Resolve(string path)
    {
        string canonical = InputPath.Normalize(path);
        string current = Root;
        foreach (string segment in canonical.Split('/'))
        {
            current = Path.Combine(current, segment);
            FileAttributes attributes;
            try
            {
                attributes = File.GetAttributes(current);
            }
            catch (FileNotFoundException e)
            {
                throw new InputException(InputErrorCodes.SourceMissing, $"source entry '{canonical}' does not exist", e);
            }
            catch (DirectoryNotFoundException e)
            {
                throw new InputException(InputErrorCodes.SourceMissing, $"source entry '{canonical}' does not exist", e);
            }
            if ((attributes & FileAttributes.ReparsePoint) != 0)
                throw new InputPathException(InputErrorCodes.PathLink, canonical, "symlinks and reparse points are not allowed in task inputs");
        }
        string full = Path.GetFullPath(current);
        if (!full.StartsWith(rootWithSeparator, StringComparison.OrdinalIgnoreCase))
            throw new InputPathException(InputErrorCodes.PathTraversal, canonical, "input path escapes the source root");
        return full;
    }

    static void Walk(string root, string relative, List<InputEntry> entries)
    {
        string directory = relative.Length == 0 ? root : Path.Combine(root, relative.Replace('/', Path.DirectorySeparatorChar));
        foreach (FileSystemInfo info in new DirectoryInfo(directory).EnumerateFileSystemInfos())
        {
            string childRelative = relative.Length == 0 ? info.Name : relative + "/" + info.Name;
            if ((info.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new InputPathException(InputErrorCodes.PathLink, childRelative, "symlinks and reparse points are not allowed in task inputs");
            string canonical = InputPath.Normalize(childRelative);
            if (info is DirectoryInfo)
            {
                entries.Add(new InputEntry(canonical, InputEntryKind.Directory));
                Walk(root, canonical, entries);
            }
            else if (info is FileInfo file)
            {
                (string sha, long length) = HashFile(file.FullName);
                entries.Add(new InputEntry(canonical, InputEntryKind.File, length, sha, false));
            }
        }
    }

    static (string Sha256, long Length) HashFile(string path)
    {
        using var stream = new FileStream(path, new FileStreamOptions
        {
            Mode = FileMode.Open,
            Access = FileAccess.Read,
            Share = FileShare.Read,
            BufferSize = 81920,
            Options = FileOptions.SequentialScan,
        });
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buffer = new byte[81920];
        long length = 0;
        int read;
        while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
        {
            hash.AppendData(buffer, 0, read);
            length += read;
        }
        return (Convert.ToHexStringLower(hash.GetHashAndReset()), length);
    }
}
