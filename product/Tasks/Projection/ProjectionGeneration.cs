// SPDX-License-Identifier: GPL-2.0-or-later
using System.Collections.ObjectModel;
using System.Security.Cryptography;
using System.Text;

namespace Chrix.Tasks.Projection;

public static class ProjectionRules
{
    // Permission bits in decimal/hex (octal in comments).
    public const int DefaultFilePermissions = 0x124;      // 0444
    public const int DefaultDirectoryPermissions = 0x16D; // 0555
    public const int DefaultSymlinkPermissions = 0x1FF;   // 0777
    public const int WriteBits = 0x92;                    // 0222
    public const int ReadBits = 0x124;                    // 0444
    public const int ExecuteBits = 0x49;                  // 0111
    public const int PermissionMask = 0x1FF;              // 0777

    public const long DirectorySize = FuseWire.PageSize;

    // The projection is read-only: write bits are always stripped. Directories keep
    // an execute bit wherever a read bit exists so the tree stays traversable.
    public static int NormalizePermissions(CasEntryKind kind, int rawMode)
    {
        if (kind == CasEntryKind.Symlink) return DefaultSymlinkPermissions;
        int perm = rawMode < 0
            ? (kind == CasEntryKind.Directory ? DefaultDirectoryPermissions : DefaultFilePermissions)
            : rawMode & PermissionMask;
        perm &= ~WriteBits;
        if (kind == CasEntryKind.Directory)
        {
            if ((perm & ReadBits) == 0) perm = DefaultDirectoryPermissions;
            perm |= (perm & ReadBits) >> 2;
        }
        return perm;
    }

    public static uint TypeMode(CasEntryKind kind) => kind switch
    {
        CasEntryKind.File => FuseMode.Regular,
        CasEntryKind.Directory => FuseMode.Directory,
        CasEntryKind.Symlink => FuseMode.Symlink,
        _ => throw new ArgumentOutOfRangeException(nameof(kind)),
    };

    public static uint DirType(CasEntryKind kind) => kind switch
    {
        CasEntryKind.File => FuseDirType.Regular,
        CasEntryKind.Directory => FuseDirType.Directory,
        CasEntryKind.Symlink => FuseDirType.Symlink,
        _ => FuseDirType.Unknown,
    };

    public static char KindChar(CasEntryKind kind) => kind switch
    {
        CasEntryKind.File => 'f',
        CasEntryKind.Directory => 'd',
        CasEntryKind.Symlink => 'l',
        _ => '?',
    };

    // Metadata fingerprint used by StatOnly read-set entries and prediction.
    public static string ComputeStatDigest(CasEntryKind kind, int permissions, long size, long mtimeNs,
        uint uid, uint gid, uint nlink)
    {
        string text = "chrix-stat-v1\n" +
            $"{KindChar(kind)}\n{permissions}\n{size}\n{mtimeNs}\n{uid}\n{gid}\n{nlink}\n";
        return CasDigest.ComputeHex(Encoding.UTF8.GetBytes(text));
    }

    // Directory listing fingerprint: names and entry types only, so it is stable
    // across generations even though node ids differ, and it changes when a name is
    // added, removed, renamed, or changes type.
    public static string ComputeListingDigest(IEnumerable<KeyValuePair<string, ProjectionNode>> children)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData("chrix-listing-v1\n"u8);
        Span<byte> suffix = stackalloc byte[2];
        foreach (var pair in children.OrderBy(p => p.Key, StringComparer.Ordinal))
        {
            hash.AppendData(Encoding.UTF8.GetBytes(pair.Key));
            suffix[0] = 0;
            suffix[1] = (byte)KindChar(pair.Value.Kind);
            hash.AppendData(suffix);
        }
        return Convert.ToHexStringLower(hash.GetHashAndReset());
    }
}

public sealed class ProjectionNode
{
    static readonly IReadOnlyDictionary<string, ProjectionNode> NoChildren =
        new ReadOnlyDictionary<string, ProjectionNode>(new Dictionary<string, ProjectionNode>(StringComparer.Ordinal));

    internal ProjectionNode(ulong id, string path, string name, CasEntryKind kind)
    {
        Id = id;
        Path = path;
        Name = name;
        Kind = kind;
    }

    // Globally unique within a ProjectionStore; never reused across generations.
    public ulong Id { get; }
    public string Path { get; }
    public string Name { get; }
    public CasEntryKind Kind { get; }
    public ProjectionGeneration Generation { get; internal set; } = null!;
    public ProjectionNode? Parent { get; internal set; }
    public IReadOnlyDictionary<string, ProjectionNode> Children { get; internal set; } = NoChildren;

    // File content digest; null for directories and symlinks.
    public string? Digest { get; internal set; }
    // File content digest, symlink target digest, or null for directories.
    public string? ContentDigest { get; internal set; }
    public string? LinkTarget { get; internal set; }
    public long Size { get; internal set; }
    // st_mode: file type bits | read-only permission bits.
    public int Mode { get; internal set; }
    public int Permissions => Mode & ProjectionRules.PermissionMask;
    public long MtimeNs { get; internal set; }
    public ulong MtimeSeconds { get; internal set; }
    public uint MtimeNanos { get; internal set; }
    public uint Uid { get; internal set; }
    public uint Gid { get; internal set; }
    public uint Nlink { get; internal set; }
    public string? ListingDigest { get; internal set; }
    public string StatDigest { get; internal set; } = "";

    public bool IsDirectory => Kind == CasEntryKind.Directory;
    public bool IsFile => Kind == CasEntryKind.File;
    public bool IsSymlink => Kind == CasEntryKind.Symlink;

    public FuseAttr ToAttr(ulong ino) => new(
        Ino: ino,
        Size: (ulong)Size,
        Blocks: (ulong)((Size + 511) / 512),
        Atime: MtimeSeconds,
        Mtime: MtimeSeconds,
        Ctime: MtimeSeconds,
        AtimeNsec: MtimeNanos,
        MtimeNsec: MtimeNanos,
        CtimeNsec: MtimeNanos,
        Mode: (uint)Mode,
        Nlink: Nlink,
        Uid: Uid,
        Gid: Gid,
        Rdev: 0,
        Blksize: (uint)FuseWire.PageSize,
        Flags: 0);
}

// One immutable, fully computed projection of a CAS manifest. Node ids and
// effective mtimes are fixed at publication and never change afterwards.
public sealed class ProjectionGeneration
{
    readonly Dictionary<string, ProjectionNode> _nodes;
    readonly ReadOnlyDictionary<string, ProjectionNode> _view;

    internal ProjectionGeneration(long generationId, string baselineId, CasManifest manifest,
        ProjectionNode root, Dictionary<string, ProjectionNode> nodes)
    {
        GenerationId = generationId;
        BaselineId = baselineId;
        Manifest = manifest;
        Root = root;
        _nodes = nodes;
        _view = new ReadOnlyDictionary<string, ProjectionNode>(nodes);
        foreach (var node in nodes.Values)
        {
            switch (node.Kind)
            {
                case CasEntryKind.File:
                    FileCount++;
                    TotalFileBytes += node.Size;
                    break;
                case CasEntryKind.Directory:
                    DirectoryCount++;
                    break;
                case CasEntryKind.Symlink:
                    SymlinkCount++;
                    break;
            }
        }
    }

    public long GenerationId { get; }
    public string BaselineId { get; }
    public CasManifest Manifest { get; }
    public ProjectionNode Root { get; }
    public int FileCount { get; }
    public int DirectoryCount { get; }
    public int SymlinkCount { get; }
    public long TotalFileBytes { get; }
    public string ManifestDigest => Manifest.Digest;

    public IReadOnlyDictionary<string, ProjectionNode> Nodes => _view;

    public bool TryGetNode(string path, out ProjectionNode node)
    {
        if (path != null && _nodes.TryGetValue(path, out var found))
        {
            node = found;
            return true;
        }
        node = null!;
        return false;
    }

    public ProjectionNode? Find(string path) => path != null && _nodes.TryGetValue(path, out var node) ? node : null;
}

// Owns published generations, the global node-id sequence, and the verified
// object cache. No host filesystem paths are ever created or traversed.
public sealed class ProjectionStore
{
    readonly object _gate = new();
    readonly object _objectGate = new();
    readonly ICasObjectSource _objects;
    readonly Dictionary<string, ReadOnlyMemory<byte>> _objectCache = new(StringComparer.Ordinal);
    readonly List<ProjectionGeneration> _generations = new();
    ProjectionGeneration? _active;
    ulong _nextNodeId = 1;
    long _nextSessionId;

    public ProjectionStore(ICasObjectSource objects)
    {
        ArgumentNullException.ThrowIfNull(objects);
        _objects = objects;
    }

    public ICasObjectSource Objects => _objects;

    public ProjectionGeneration? Active
    {
        get { lock (_gate) return _active; }
    }

    public IReadOnlyList<ProjectionGeneration> Generations
    {
        get { lock (_gate) return _generations.ToArray(); }
    }

    // Publishes a new generation. The previous active generation remains readable
    // by any session or handle that already references it. Entries whose content
    // or metadata changed (and directories whose child names changed) receive an
    // mtime strictly greater than the previous generation's mtime for that path.
    public ProjectionGeneration Publish(CasManifest manifest, string? baselineId = null)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        if (baselineId != null && !IsValidBaselineId(baselineId))
            throw new ArgumentException("baselineId must be 1..256 printable characters", nameof(baselineId));
        lock (_gate)
        {
            long generationId = _generations.Count + 1;
            string baseline = baselineId ?? "cas:" + manifest.Digest;
            var generation = BuildGeneration(manifest, _active, generationId, baseline, allocateIds: true);
            _generations.Add(generation);
            _active = generation;
            return generation;
        }
    }

    // Predicts whether a prior read set still describes the state that publishing
    // `candidate` would produce, without publishing it.
    public PredictionResult Predict(ReadSetSnapshot prior, CasManifest candidate)
    {
        ArgumentNullException.ThrowIfNull(prior);
        ArgumentNullException.ThrowIfNull(candidate);
        lock (_gate)
        {
            var preview = BuildGeneration(candidate, _active, 0, "cas:" + candidate.Digest, allocateIds: false);
            return ReadSetPredictor.Predict(prior, preview);
        }
    }

    public ReadOnlyFuseProjection OpenSession(ProjectionGeneration? generation = null, bool coldWindow = true)
    {
        lock (_gate)
        {
            var selected = generation ?? _active ?? throw new InvalidOperationException("no projection generation has been published");
            if (!_generations.Contains(selected))
                throw new ArgumentException("generation does not belong to this store", nameof(generation));
            return new ReadOnlyFuseProjection(this, selected, ++_nextSessionId, coldWindow);
        }
    }

    internal bool Owns(ProjectionGeneration generation)
    {
        lock (_gate) return _generations.Contains(generation);
    }

    static bool IsValidBaselineId(string value)
    {
        if (value.Length is < 1 or > 256) return false;
        foreach (char c in value)
        {
            if (c < 0x20 || c == 0x7F) return false;
        }
        return true;
    }

    internal ReadOnlyMemory<byte> LoadObject(string digest)
    {
        lock (_objectGate)
        {
            if (_objectCache.TryGetValue(digest, out var cached)) return cached;
        }

        ReadOnlyMemory<byte> raw;
        try
        {
            raw = _objects.ReadObject(digest);
        }
        catch (CasObjectException)
        {
            throw;
        }
        catch (Exception e)
        {
            throw new CasObjectException(CasObjectError.SourceFailure, digest, $"object source failed: {e.Message}", e);
        }

        string actual = CasDigest.ComputeHex(raw.Span);
        if (!string.Equals(actual, digest, StringComparison.Ordinal))
            throw new CasObjectException(CasObjectError.DigestMismatch, digest,
                $"object payload hashes to {actual}, not {digest}");

        byte[] copy = raw.ToArray();
        lock (_objectGate)
        {
            if (_objectCache.TryGetValue(digest, out var cached)) return cached;
            _objectCache[digest] = copy;
            return copy;
        }
    }

    internal ReadOnlyMemory<byte> LoadContent(ProjectionNode node)
    {
        if (!node.IsFile || node.Digest == null)
            throw new InvalidOperationException("only file nodes carry CAS content");
        var data = LoadObject(node.Digest);
        if (data.Length != node.Size)
            throw new CasObjectException(CasObjectError.SizeMismatch, node.Digest,
                $"object {node.Digest} is {data.Length} bytes, manifest declares {node.Size}");
        return data;
    }

    ProjectionGeneration BuildGeneration(CasManifest manifest, ProjectionGeneration? previous,
        long generationId, string baselineId, bool allocateIds)
    {
        var nodes = new Dictionary<string, ProjectionNode>(StringComparer.Ordinal);
        var childMaps = new Dictionary<string, Dictionary<string, ProjectionNode>>(StringComparer.Ordinal);

        // Root.
        var root = new ProjectionNode(allocateIds ? _nextNodeId++ : 0UL, "", "", CasEntryKind.Directory)
        {
            Mode = (int)ProjectionRules.TypeMode(CasEntryKind.Directory) | ProjectionRules.NormalizePermissions(CasEntryKind.Directory, -1),
            Size = ProjectionRules.DirectorySize,
        };
        nodes[""] = root;
        childMaps[""] = new Dictionary<string, ProjectionNode>(StringComparer.Ordinal);

        foreach (var entry in manifest.AllEntries.Values.OrderBy(e => e.Path, StringComparer.Ordinal))
        {
            var node = new ProjectionNode(allocateIds ? _nextNodeId++ : 0UL, entry.Path,
                ProjectionPath.NameOf(entry.Path), entry.Kind);
            int permissions = ProjectionRules.NormalizePermissions(entry.Kind, entry.Mode);
            node.Mode = (int)ProjectionRules.TypeMode(entry.Kind) | permissions;
            node.Uid = entry.Uid;
            node.Gid = entry.Gid;
            node.MtimeNs = entry.MtimeNs;
            switch (entry.Kind)
            {
                case CasEntryKind.File:
                    node.Digest = entry.Digest;
                    node.ContentDigest = entry.Digest;
                    node.Size = entry.Size;
                    break;
                case CasEntryKind.Symlink:
                    node.LinkTarget = entry.LinkTarget;
                    byte[] targetBytes = Encoding.UTF8.GetBytes(entry.LinkTarget!);
                    node.ContentDigest = CasDigest.ComputeHex(targetBytes);
                    node.Size = targetBytes.Length;
                    break;
                default:
                    node.Size = ProjectionRules.DirectorySize;
                    childMaps[entry.Path] = new Dictionary<string, ProjectionNode>(StringComparer.Ordinal);
                    break;
            }
            nodes[entry.Path] = node;
        }

        // Link parents and build child maps.
        foreach (var node in nodes.Values)
        {
            if (node.Path.Length == 0) continue;
            string parentPath = ProjectionPath.ParentOf(node.Path);
            var parent = nodes[parentPath];
            node.Parent = parent;
            childMaps[parentPath][node.Name] = node;
        }

        // Freeze child maps before computing listing digests and child-shape diffs.
        var frozen = new Dictionary<string, IReadOnlyDictionary<string, ProjectionNode>>(StringComparer.Ordinal);
        foreach (var (path, map) in childMaps)
        {
            frozen[path] = map.Count == 0
                ? new ReadOnlyDictionary<string, ProjectionNode>(new Dictionary<string, ProjectionNode>(StringComparer.Ordinal))
                : new ReadOnlyDictionary<string, ProjectionNode>(map);
        }
        foreach (var (path, map) in frozen)
            nodes[path].Children = map;

        // Effective mtimes:
        //  - changed content / changed child names move strictly forward past the
        //    previous effective mtime so make/ninja cannot miss a rebuild;
        //  - an explicit declared mtime change is honoured as-is;
        //  - an unchanged path keeps the previous effective mtime, so publishing
        //    the same manifest again never moves mtimes backwards.
        foreach (var node in nodes.Values)
        {
            long declared = node.MtimeNs;
            long mtime = declared;
            if (previous != null && previous.TryGetNode(node.Path, out var prev))
            {
                bool identityChanged = !SameIdentity(node, prev);
                bool childShapeChanged = node.IsDirectory && prev.IsDirectory && !SameChildShape(node, prev);
                long prevDeclared = 0;
                if (node.Path.Length > 0 && previous.Manifest.TryGetEntry(node.Path, out var prevEntry))
                    prevDeclared = prevEntry.MtimeNs;
                if (identityChanged || childShapeChanged)
                    mtime = Bump(declared, prev.MtimeNs);
                else if (declared != prevDeclared)
                    mtime = declared;
                else
                    mtime = prev.MtimeNs;
            }
            node.MtimeNs = mtime;
            node.MtimeSeconds = (ulong)(mtime / 1_000_000_000L);
            node.MtimeNanos = (uint)(mtime % 1_000_000_000L);
        }

        // Link counts, listing digests, stat digests.
        foreach (var node in nodes.Values)
        {
            if (node.IsDirectory)
            {
                uint childDirs = 0;
                foreach (var child in node.Children.Values)
                {
                    if (child.IsDirectory) childDirs++;
                }
                node.Nlink = 2 + childDirs;
                node.ListingDigest = ProjectionRules.ComputeListingDigest(node.Children);
            }
            else
            {
                node.Nlink = 1;
            }
            node.StatDigest = ProjectionRules.ComputeStatDigest(node.Kind, node.Permissions, node.Size,
                node.MtimeNs, node.Uid, node.Gid, node.Nlink);
        }

        var generation = new ProjectionGeneration(generationId, baselineId, manifest, root, nodes);
        foreach (var node in nodes.Values)
            node.Generation = generation;
        return generation;
    }

    static bool SameIdentity(ProjectionNode current, ProjectionNode previous) =>
        current.Kind == previous.Kind &&
        current.ContentDigest == previous.ContentDigest &&
        current.Size == previous.Size &&
        current.Mode == previous.Mode &&
        current.Uid == previous.Uid &&
        current.Gid == previous.Gid;

    static bool SameChildShape(ProjectionNode current, ProjectionNode previous)
    {
        if (current.Children.Count != previous.Children.Count) return false;
        foreach (var child in current.Children.Values)
        {
            if (!previous.Children.TryGetValue(child.Name, out var prevChild)) return false;
            if (prevChild.Kind != child.Kind) return false;
        }
        return true;
    }

    static long Bump(long declared, long previous)
    {
        if (previous == long.MaxValue) return Math.Max(declared, previous);
        long bumped = previous + 1;
        return declared >= bumped ? declared : bumped;
    }
}
