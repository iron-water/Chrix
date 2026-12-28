// SPDX-License-Identifier: GPL-2.0-or-later
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;

namespace Chrix.Product;

internal static class Snapshots
{
    const int InvalidParams = -32602, Unsupported = -32003, NotFound = -32004, Conflict = -32005;
    const string Cold = "cold", Live = "live", PrivateLiveGroup = "chrix-g2-ephemeral";
    static readonly string[] ColdFiles = ["snapshot.json", "overlay.ext4"];
    static readonly string[] HotFiles = ["machine.json", "machine.seal", "state.bin", "kernel.bin", "ram.bin", "overlay.ext4"];

    sealed record Checkpoint(string Name, string Tag, string Arch, string Kind, DateTime CreatedAt);
    sealed record Node(string Name, string? Parent = null, string? Tag = null, string? Kind = null);
    sealed record Location(string Path, string Kind);
    sealed record ColdConfig(string InstanceId, uint Cpus, uint RamMiB, bool Lightweight, bool Live);
    // Preserve the Workspace.Snapshot fields for legacy readers. Registration configuration is
    // captured in the same staged metadata, never as a second copy of the current machine record.
    sealed record ColdMetadata(int Version, string Kind, string Architecture, string RootSha,
        string UpperSha, long Bytes, ColdConfig? Configuration = null);

    // The router binds the source registration and holds the owner mutex across each operation.
    // The old broker/branch methods also take their native overlay leases where required.
    internal static Task<object> Handle(RpcCall call) => Task.Run(() => Dispatch(call), call.Cancellation);

    static object Dispatch(RpcCall call)
    {
        try
        {
            return call.Method switch
            {
                "snapshot.checkpoint" => CreateCheckpoint(call),
                "snapshot.list" => List(call),
                "snapshot.fork" => Fork(call),
                "snapshot.restore" => Restore(call),
                "snapshot.drop" => Drop(call),
                "snapshot.tree" => Tree(call),
                _ => throw new RpcFault(Unsupported, "Unsupported snapshot method."),
            };
        }
        catch (Exception e) when (e is not RpcFault && (StorageFailure(e) || e is TimeoutException or InvalidOperationException or OperationCanceledException))
        {
            // Legacy exceptions can carry a host path or broker diagnostics. Neither is RPC data.
            Console.Error.WriteLine($"[snapshot] op={call.Method} failure={e.GetType().Name} site={e.TargetSite?.DeclaringType?.Name}.{e.TargetSite?.Name}");
            throw new RpcFault(Conflict, "Snapshot state is busy, inaccessible or incompatible.");
        }
    }

    static bool StorageFailure(Exception e) => e is IOException or UnauthorizedAccessException
        or InvalidDataException or JsonException or CryptographicException or System.ComponentModel.Win32Exception;

    static string SelectKind(RpcCall call, Instance source)
    {
        var requested = call.Str("kind");
        bool running = Catalog.Running(source);
        string kind = requested == "" ? (running && source.Live ? Live : Cold) : requested;
        if (kind == Live)
        {
            RequireLive(call, source);
            if (!source.Live) throw new RpcFault(Unsupported, "The source is not configured for live execution.");
            if (!running) throw new RpcFault(Conflict, "A live snapshot requires a running source.");
        }
        else if (running || !Workspace.IsIdle(source.Name))
            throw new RpcFault(Conflict, "A cold snapshot requires a stopped source.");
        return kind;
    }

    static void RequireLive(RpcCall call, Instance source)
    {
        if ((source.Architecture == "arm64" && !call.Capabilities.Contains("arch.arm64")) || !call.Capabilities.Contains("liveFork"))
            throw new RpcFault(Unsupported, "Live snapshots are not available for this source.");
    }

    static void RequireUnbound(Instance source)
    {
        // P1 reissues validated references, never legacy raw host paths or inline policy.
        if (source.Share != null || source.ShareWrite || source.Forwards.Length != 0 || source.EgressPolicy != null)
            throw new RpcFault(Unsupported, "Snapshot of host bindings is unavailable.");
    }

    static object CreateCheckpoint(RpcCall call)
    {
        var source = call.Instance;
        var tag = call.Str("tag");
        var kind = SelectKind(call, source);
        RequireUnbound(source);
        EnsureTagFree(source, tag);
        var image = Capture(source, tag, kind);
        Lifecycle.Emit("snapshot.created", source.Name, new { tag });
        return image;
    }

    static Checkpoint Capture(Instance source, string tag, string kind)
    {
        if (kind == Live)
        {
            _ = Branching.HotCheckpoint(source.Name, tag, source.Id);
            return ReadHot(source, tag);
        }

        using var lease = Workspace.AcquireLease(source.Name);
        source = Workspace.Get(source.Name, source.Id);
        RequireUnbound(source);
        var sourceDisk = Workspace.OverlayPath(source.Name);
        RequireFile(sourceDisk);
        Workspace.CheckExt4Superblock(sourceDisk);
        var final = SnapshotPath(source, tag, Cold);
        IsDirectory(Path.GetDirectoryName(final)!); // refuse an existing linked snapshot root
        var stage = Workspace.Stage(final);
        try
        {
            var disk = Path.Combine(stage, "overlay.ext4");
            _ = DiskCopy.Copy(sourceDisk, disk);
            long bytes = new FileInfo(disk).Length;
            if (bytes <= 0 || bytes > Workspace.MaxDiskBytes || bytes % 512 != 0)
                throw new InvalidDataException("Invalid cold overlay length.");
            var metadata = Path.Combine(stage, "snapshot.json");
            Workspace.Write(metadata, new ColdMetadata(1, "cold-disk", source.Architecture,
                source.RootSha, Program.Hash(disk), bytes, Config(source)));
            var created = File.GetLastWriteTimeUtc(metadata);
            Directory.Move(stage, final);
            return new Checkpoint(source.Name, tag, source.Architecture, Cold, created);
        }
        catch
        {
            Workspace.RemoveStage(stage);
            throw;
        }
    }

    static ColdConfig Config(Instance source) => new(source.Id,
        source.DefaultCpus is >= 1 and <= HostCapabilities.MaxKernelGuestCpus ? source.DefaultCpus : 1u,
        source.DefaultRam >= Admission.MinGuestRamMiB && source.DefaultRam <= Admission.MaxGuestRamMiBFor(source.Architecture)
            ? source.DefaultRam : (source.Lightweight ? 64u : 512u), source.Lightweight, source.Live);

    static object Fork(RpcCall call)
    {
        var source = call.Instance;
        var target = call.Str("target");
        var tag = call.Has("tag") ? call.Str("tag") : null;
        EnsureTargetFree(target);
        var kind = SelectKind(call, source);
        RequireUnbound(source);
        if (tag != null) EnsureTagFree(source, tag);

        var label = tag;
        string? marker = null;
        if (kind == Live && label == null)
        {
            label = "fork-" + Guid.NewGuid().ToString("N");
            EnsureTagFree(source, label);
            marker = PrivateMarker(source, label);
            Directory.CreateDirectory(Path.GetDirectoryName(marker)!);
            // Hide the backing image before the broker publishes it. Even if deletion of a
            // mapped image is deferred on this filesystem, it never becomes a named checkpoint.
            using var reservation = new FileStream(marker, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        }

        Instance child;
        bool captured = false;
        var location = label == null ? null : new Location(SnapshotPath(source, label, kind), kind);
        try
        {
            using var early = marker == null ? null : Branching.PrepareLiveFork(source, target);
            if (label != null)
            {
                _ = Capture(source, label, kind);
                captured = true;
            }
            child = kind == Live
                ? RestoreHot(call, source, target, label!, marker != null, fork: true, early: early)
                : CreateColdChild(source, target, label, Config(source), verify: false);
        }
        catch
        {
            // A failed tagged fork must not leave a newly-created public checkpoint unless
            // the broker actually retained a live dependent or storage prevents rollback.
            if (captured && marker == null) TryRetire(source, label!, location!);
            throw;
        }
        finally
        {
            if (marker != null)
            {
                // Same lifetime as Branching.HotFork's anonymous bank: once ready, the worker
                // owns its private section views. If an OS handle still prevents deletion,
                // retain the marker so list/restore/drop still cannot resolve this label.
                if (RetirePrivate(location!))
                    try { File.Delete(marker); }
                    catch (Exception e) when (StorageFailure(e)) { }
            }
        }
        if (tag != null) Lifecycle.Emit("snapshot.created", source.Name, new { tag });
        return PublishChild(source, child, kind, "snapshot.forked", tag);
    }

    static object Restore(RpcCall call)
    {
        var source = call.Instance;
        var tag = call.Str("tag");
        var location = Find(source, tag);
        if (location.Kind == Live) RequireLive(call, source);
        var target = call.Str("target");
        EnsureTargetFree(target);
        RequireUnbound(source);
        // With no saved port bindings both conflict policies are equivalent in P0.
        var child = location.Kind == Live
            ? RestoreHot(call, source, target, tag, false, fork: false)
            : CreateColdChild(source, target, tag, ReadCold(source, location.Path).Config, verify: true);
        return PublishChild(source, child, location.Kind, "snapshot.restored", tag);
    }

    static Instance CreateColdChild(Instance source, string target, string? tag, ColdConfig configuration, bool verify)
    {
        // Branching stages the clone and the parent link together. A cold child never
        // starts here, including when the saved configuration selects live for its next boot.
        _ = Branching.Create(source.Name, target, fromSnapshot: tag, offline: true, lightweight: configuration.Lightweight,
            ram: configuration.RamMiB, cpus: configuration.Cpus, verifyHash: verify, expectedParentId: source.Id);
        return CompleteChild(source, target, configuration.Live, false);
    }

    static Instance RestoreHot(RpcCall call, Instance source, string target, string tag, bool ephemeral, bool fork, LiveCli.EarlyLaunch? early = null)
    {
        _ = Branching.HotRestore(source.Name, tag, target, source.Id, fork: fork,
            allocateOnConflict: !fork && call.Str("onPortConflict") == "allocate", cancellation: call.Cancellation, early: early);
        return CompleteChild(source, target, true, ephemeral);
    }

    static Instance CompleteChild(Instance source, string target, bool live, bool ephemeral)
    {
        // Legacy Branching owns creation and real worker readiness. Persist the daemon's
        // mode bit on the new child before returning it; never rewrite source metadata.
        var child = Workspace.Get(target);
        var dir = Workspace.ExistingDir(target);
        try
        {
            if (ephemeral)
            {
                var branch = ReadBranch(child) ?? throw new InvalidDataException("Missing live branch binding.");
                ReplaceRecord(Path.Combine(dir, "branch.json"), branch with { Group = PrivateLiveGroup });
            }
            if (child.Live != live)
            {
                child = child with { Live = live };
                ReplaceRecord(Path.Combine(dir, "environment.json"), child);
            }
            return child;
        }
        catch
        {
            try { _ = Branching.Discard(target, forceStop: true, expectedParent: source.Name, expectedParentId: source.Id); }
            catch (Exception e) when (StorageFailure(e) || e is TimeoutException or OperationCanceledException) { }
            throw;
        }
    }

    static void ReplaceRecord(string path, object record)
    {
        RequireFile(path);
        var tmp = path + "." + Guid.NewGuid().ToString("N") + ".part";
        try { Workspace.Write(tmp, record); File.Move(tmp, path, true); }
        finally { File.Delete(tmp); }
    }

    static object PublishChild(Instance parent, Instance child, string kind, string operation, string? tag)
    {
        Telemetry.ImportRetention(child);
        Lifecycle.Emit("machine.created", child.Name, new { });
        if (tag == null) Lifecycle.Emit(operation, parent.Name, new { target = child.Name });
        else Lifecycle.Emit(operation, parent.Name, new { target = child.Name, tag });
        if (kind == Live) Catalog.PublishStarted(child, Lifecycle.RunId(child));
        return Catalog.Describe(child);
    }

    static object Drop(RpcCall call)
    {
        var source = call.Instance;
        var tag = call.Str("tag");
        var image = Find(source, tag);
        if (image.Kind == Live) EnsureNoLiveDependent(source, tag);
        Retire(image);
        Lifecycle.Emit("snapshot.dropped", source.Name, new { tag });
        return new { removed = true };
    }

    // Catalog.machine.delete must use the same guard before removing the source's hot directory.
    internal static void EnsureCanDelete(Instance source)
    {
        try { EnsureNoLiveDependent(source, null); }
        catch (Exception e) when (StorageFailure(e))
        {
            throw new RpcFault(Conflict, "Could not verify live checkpoint dependencies.");
        }
    }

    static void EnsureNoLiveDependent(Instance source, string? tag)
    {
        var hotRoot = SnapshotRoot(source, Live);
        if (!IsDirectory(hotRoot) || !Directory.EnumerateDirectories(hotRoot).Any(p => IsName(Path.GetFileName(p)))) return;
        foreach (var machine in Registered())
        {
            if (machine.Id == source.Id) continue;
            var branch = ReadBranch(machine);
            if (branch is not { BaseKind: Live } || branch.Parent != source.Name || branch.ParentId != source.Id
                || (tag != null && branch.BaseLabel != tag)) continue;
            // An anonymous fork can already have released its backing files. A historical
            // edge without a backing image is not a deletion dependency.
            if (tag == null && IsName(branch.BaseLabel) && !IsDirectory(Path.Combine(hotRoot, branch.BaseLabel!))) continue;
            // A native view may exist even if a broker isn't answering RPC. The lease,
            // rather than a successful status probe, is the conservative in-use test.
            if (!Workspace.IsIdle(machine.Name)) throw new RpcFault(Conflict, "A running branch uses this live checkpoint.");
        }
    }

    static void TryRetire(Instance source, string tag, Location image)
    {
        try
        {
            if (image.Kind == Live) EnsureNoLiveDependent(source, tag);
            Retire(image);
        }
        catch (Exception e) when (StorageFailure(e) || e is RpcFault) { }
    }

    static bool RetirePrivate(Location image)
    {
        try { if (IsDirectory(image.Path)) Retire(image); return true; }
        catch (Exception e) when (StorageFailure(e)) { return false; }
    }

    static void Retire(Location image)
    {
        if (!IsDirectory(Path.GetDirectoryName(image.Path)!) || !IsDirectory(image.Path))
            throw new DirectoryNotFoundException("Checkpoint disappeared during removal.");
        var names = image.Kind == Live ? HotFiles : ColdFiles;
        foreach (var entry in Directory.EnumerateFileSystemEntries(image.Path))
        {
            if (!names.Contains(Path.GetFileName(entry), StringComparer.Ordinal))
                throw new InvalidDataException("Unexpected checkpoint contents.");
            RequireFile(entry);
            // Preflight retained readers before changing visibility or deleting any file.
            using var exclusive = new FileStream(entry, FileMode.Open, FileAccess.Read, FileShare.None);
        }
        var tomb = Path.Combine(Path.GetDirectoryName(image.Path)!, ".deleting-" + Guid.NewGuid().ToString("N"));
        Directory.Move(image.Path, tomb);
        try
        {
            if (image.Kind == Live) HotMachineStore.RemoveOwned(tomb);
            else Workspace.RemoveStage(tomb);
        }
        catch (Exception e) when (StorageFailure(e))
        {
            // The name is already removed atomically. Leave only a hidden owned tombstone.
            Console.Error.WriteLine("[snapshot] Retired checkpoint cleanup deferred.");
        }
    }

    static object List(RpcCall call)
    {
        var source = call.Instance;
        var checkpoints = new Dictionary<string, Checkpoint>(StringComparer.Ordinal);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var kind in new[] { Cold, Live })
        {
            var root = SnapshotRoot(source, kind);
            if (!IsDirectory(root)) continue;
            foreach (var path in Directory.EnumerateDirectories(root))
            {
                var tag = Path.GetFileName(path);
                if (!IsName(tag) || (kind == Live && IsPrivate(source, tag))) continue;
                if (!seen.Add(tag)) { checkpoints.Remove(tag); continue; }
                try
                {
                    if (!IsDirectory(path)) continue;
                    checkpoints.Add(tag, kind == Live ? ReadHot(source, tag) : ReadCold(source, path).Image);
                }
                catch (Exception e) when (StorageFailure(e)) { /* Not a usable checkpoint. */ }
            }
        }
        var (items, cursor) = Page(call, "snapshots:" + source.Id, checkpoints.Values, x => x.Tag);
        return new { snapshots = items, cursor };
    }

    static (Checkpoint Image, ColdConfig Config) ReadCold(Instance source, string dir)
    {
        var meta = Path.Combine(dir, "snapshot.json");
        var disk = Path.Combine(dir, "overlay.ext4");
        RequireFile(meta);
        RequireFile(disk);
        var saved = Workspace.Read<ColdMetadata>(meta);
        var config = saved.Configuration ?? Config(source); // Legacy disk-only checkpoints did not store configuration.
        if (saved.Version != 1 || saved.Kind != "cold-disk" || saved.Architecture != source.Architecture
            || saved.RootSha != source.RootSha || saved.Bytes <= 0 || saved.Bytes > Workspace.MaxDiskBytes
            || saved.Bytes % 512 != 0 || new FileInfo(disk).Length != saved.Bytes
            || saved.UpperSha is not { Length: 64 } || saved.UpperSha.Any(c => c is not (>= '0' and <= '9' or >= 'a' and <= 'f'))
            || config.InstanceId != source.Id || config.Cpus is < 1 or > HostCapabilities.MaxKernelGuestCpus
            || config.RamMiB < Admission.MinGuestRamMiB || config.RamMiB > Admission.MaxGuestRamMiBFor(source.Architecture)
            || (config.Live && source.Architecture != "amd64"))
            throw new InvalidDataException("Incompatible cold snapshot metadata.");
        return (new Checkpoint(source.Name, Path.GetFileName(dir), saved.Architecture, Cold, File.GetLastWriteTimeUtc(meta)), config);
    }

    static Checkpoint ReadHot(Instance source, string tag)
    {
        var saved = HotMachineStore.Load(source, tag);
        if (!DateTime.TryParseExact(saved.CreatedUtc, "O", CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var time)
            || time.Kind != DateTimeKind.Utc)
            throw new InvalidDataException("Incompatible live snapshot timestamp.");
        return new Checkpoint(source.Name, tag, source.Architecture, Live, time);
    }

    static object Tree(RpcCall call)
    {
        var root = call.Has("name") ? call.Instance : null;
        var machines = Registered().ToDictionary(x => x.Name, StringComparer.Ordinal);
        if (root != null) machines[root.Name] = root;
        var nodes = new Dictionary<string, Node>(StringComparer.Ordinal);
        var children = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        foreach (var machine in machines.Values)
        {
            BranchRecord? branch;
            try { branch = ReadBranch(machine); }
            catch (Exception e) when (StorageFailure(e)) { branch = null; }
            if (branch == null || branch.Parent == machine.Name || !machines.TryGetValue(branch.Parent, out var parent)
                || parent.Id != branch.ParentId)
            {
                nodes.Add(machine.Name, new Node(machine.Name));
                continue;
            }
            string? tag = branch.BaseKind is "snapshot" or Live ? branch.BaseLabel : null;
            if (branch.Group == PrivateLiveGroup || tag == null || !IsName(tag)) tag = null;
            nodes.Add(machine.Name, new Node(machine.Name, parent.Name, tag, branch.BaseKind == Live ? Live : Cold));
            if (!children.TryGetValue(parent.Name, out var descendants)) children.Add(parent.Name, descendants = []);
            descendants.Add(machine.Name);
        }

        IEnumerable<Node> selection = nodes.Values;
        if (root != null)
        {
            var selected = new List<Node> { new(root.Name) };
            var visited = new HashSet<string>(StringComparer.Ordinal) { root.Name };
            for (int i = 0; i < selected.Count; i++)
                if (children.TryGetValue(selected[i].Name, out var next))
                    foreach (var name in next)
                        if (visited.Add(name)) selected.Add(nodes[name]);
            selection = selected;
        }
        var (items, cursor) = Page(call, "tree:" + (root?.Id ?? "all"), selection, x => x.Name == root?.Name ? "-" : x.Name);
        return new { nodes = items, cursor };
    }

    static (T[] Items, string? Cursor) Page<T>(RpcCall call, string scope, IEnumerable<T> rows, Func<T, string> key)
    {
        // Use a scope-bound keyset rather than an index: deleting/inserting an earlier row
        // between calls does not duplicate or skip an unchanged later row.
        string prefix = scope + ":";
        string after = "";
        if (call.Has("cursor"))
        {
            string cursor = call.Str("cursor");
            if (!cursor.StartsWith(prefix, StringComparison.Ordinal))
                throw new RpcFault(InvalidParams, "Cursor does not match this snapshot query.");
            after = cursor[prefix.Length..];
            if (!IsName(after) && !(after == "-" && scope.StartsWith("tree:", StringComparison.Ordinal) && scope != "tree:all"))
                throw new RpcFault(InvalidParams, "Invalid snapshot cursor.");
        }
        int limit = call.Int("limit", 100);
        var items = rows.Where(x => string.CompareOrdinal(key(x), after) > 0)
            .OrderBy(key, StringComparer.Ordinal).Take(limit + 1).ToArray();
        return items.Length <= limit ? (items, null) : (items[..limit], prefix + key(items[limit - 1]));
    }

    static IEnumerable<Instance> Registered()
    {
        if (!Directory.Exists(Workspace.Home)) yield break;
        foreach (var dir in Directory.EnumerateDirectories(Workspace.Home))
        {
            var name = Path.GetFileName(dir);
            if (!IsName(name)) continue;
            Instance? machine;
            try
            {
                machine = IsDirectory(dir) && IsFile(Path.Combine(dir, "environment.json")) ? Workspace.Get(name) : null;
            }
            catch (Exception e) when (StorageFailure(e)) { machine = null; }
            if (machine != null) yield return machine;
        }
    }

    static BranchRecord? ReadBranch(Instance machine)
    {
        var path = Path.Combine(Workspace.ExistingDir(machine.Name), "branch.json");
        if (!IsFile(path)) return null;
        var branch = Workspace.Read<BranchRecord>(path);
        if (branch.Version != 1 || branch.Name != machine.Name || !IsName(branch.Parent)
            || branch.BaseKind is not ("env" or "template" or "snapshot" or Live))
            throw new InvalidDataException("Invalid branch registration.");
        return branch;
    }

    static Location Find(Instance source, string tag)
    {
        var cold = SnapshotPath(source, tag, Cold);
        var live = SnapshotPath(source, tag, Live);
        bool hasCold = IsDirectory(Path.GetDirectoryName(cold)!) && IsDirectory(cold);
        bool hasLive = IsDirectory(Path.GetDirectoryName(live)!) && !IsPrivate(source, tag) && IsDirectory(live);
        if (hasCold && hasLive) throw new RpcFault(Conflict, "The tag identifies multiple legacy checkpoints.");
        if (hasCold) return new Location(cold, Cold);
        if (hasLive) return new Location(live, Live);
        throw new RpcFault(NotFound, "Snapshot tag not found.");
    }

    static void EnsureTagFree(Instance source, string tag)
    {
        _ = Workspace.Name(tag);
        foreach (var kind in new[] { Cold, Live })
        {
            var root = SnapshotRoot(source, kind);
            if (IsDirectory(root) && (Attributes(Path.Combine(root, tag)) != null || (kind == Live && IsPrivate(source, tag))))
                throw new RpcFault(Conflict, "Snapshot tag already exists.");
        }
    }

    static void EnsureTargetFree(string target)
    {
        if (Attributes(Workspace.Dir(target)) != null) throw new RpcFault(Conflict, "Target machine already exists.");
    }

    static string SnapshotRoot(Instance source, string kind) => kind == Live
        ? HotMachineStore.Dir(Workspace.ExistingDir(source.Name)) : Path.Combine(Workspace.ExistingDir(source.Name), "snapshots");
    static string SnapshotPath(Instance source, string tag, string kind) => Path.Combine(SnapshotRoot(source, kind), Workspace.Name(tag));
    static string PrivateMarker(Instance source, string tag) => Path.Combine(SnapshotRoot(source, Live), ".ephemeral-" + Workspace.Name(tag));
    static bool IsPrivate(Instance source, string tag) => Attributes(PrivateMarker(source, tag)) != null;

    static bool IsName(string? name)
    {
        if (string.IsNullOrEmpty(name) || name[^1] == '\n') return false;
        try { _ = Workspace.Name(name); return true; }
        catch (ArgumentException) { return false; }
    }

    static FileAttributes? Attributes(string path)
    {
        try { return File.GetAttributes(path); }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException) { return null; }
    }

    static bool IsDirectory(string path) => IsEntry(path, FileAttributes.Directory);
    static bool IsFile(string path) => IsEntry(path, 0);
    static bool IsEntry(string path, FileAttributes kind)
    {
        var attrs = Attributes(path);
        if (attrs == null) return false;
        if ((attrs.Value & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != kind)
            throw new IOException("Unexpected snapshot file type.");
        return true;
    }

    static void RequireFile(string path)
    {
        if (!IsFile(path)) throw new FileNotFoundException("Snapshot data is missing.");
    }
}
