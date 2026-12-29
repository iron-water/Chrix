// SPDX-License-Identifier: GPL-2.0-or-later
// F2.3: Agent command-level CoW branching (single & parallel fan-out), whole-disk cold snapshot
// time-travel rollback, atomic winning-branch promotion, and handle-safe discard/prune cleanup.
// Cold branches clone a stopped overlay. Live branches use an immutable image owned
// by the source broker, then start an isolated worker with private memory views.
// Fan-out parallelism is at the environment level: every branch is an independent guest carrying
// its own vCPU count (1..8, default 1) instead of splitting one guest across single-core stand-ins.
// See docs/adr/0016-smp-is-not-up-only.md.
using System.Buffers.Binary;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Chrix.Product;

internal sealed record BranchRecord(
    int Version,
    string Name,
    string Parent,
    string? ParentId,
    string BaseKind,
    string? BaseLabel,
    string Group,
    string Architecture,
    string RootSha,
    long BaseBytes,
    string? BaseUpperSha,
    string Backend,
    string CreatedUtc);

internal static class Branching
{
    const int RecordVersion = 1;
    const int MaxFanoutCount = 16;

    static double ElapsedMs(long t0) => Math.Round((Stopwatch.GetTimestamp() - t0) * 1000.0 / Stopwatch.Frequency, 2);

    static void RejectLink(string path)
    {
        if ((File.Exists(path) || Directory.Exists(path)) && File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint))
            throw new IOException("linked path refused: " + Path.GetFileName(path));
    }

    static string BranchFile(string envDir) => Path.Combine(envDir, "branch.json");

    static BranchRecord ReadBranchRecord(string branchName)
    {
        string dir = Workspace.ExistingDir(branchName);
        if (Workspace.PendingLive(dir) != null) throw new FileNotFoundException("branch is not published");
        string f = BranchFile(dir);
        if (!File.Exists(f))
            throw new InvalidOperationException($"'{branchName}' is not a trial branch (missing branch.json); refusing to modify/delete non-branch environment");
        RejectLink(f);
        var rec = Workspace.Read<BranchRecord>(f);
        if (rec.Version != RecordVersion || rec.Name != Workspace.Name(branchName)
            || rec.BaseKind is not ("env" or "snapshot" or "template" or "live")
            || rec.Architecture is not ("arm64" or "amd64")
            || string.IsNullOrWhiteSpace(rec.Parent)
            || string.IsNullOrWhiteSpace(rec.Group))
            throw new InvalidDataException("incompatible branch metadata");
        return rec;
    }

    static BranchRecord? TryReadBranchRecord(string envDir, string expectedName)
    {
        string f = BranchFile(envDir);
        if (!File.Exists(f)) return null;
        try
        {
            RejectLink(f);
            if (Workspace.PendingLive(envDir) != null) return null;
            var rec = Workspace.Read<BranchRecord>(f);
            if (rec.Version != RecordVersion || rec.Name != expectedName) return null;
            return rec;
        }
        catch (Exception e) when (e is IOException or ArgumentException or JsonException or InvalidDataException)
        {
            return null;
        }
    }

    static string ResolveGroup(string? group)
    {
        if (!string.IsNullOrWhiteSpace(group)) return Workspace.Name(group);
        return $"grp-{DateTime.UtcNow:yyyyMMddHHmmss}-{Guid.NewGuid().ToString("N")[..6]}";
    }

    static void SafeDeleteTree(string rootDir)
    {
        if (!Directory.Exists(rootDir)) return;
        RejectLink(rootDir);
        string fullRoot = Path.GetFullPath(rootDir);
        // Bottom-up walk without following any reparse points.
        var walk = new Stack<string>();
        var dirs = new Stack<string>();
        walk.Push(fullRoot);
        while (walk.Count > 0)
        {
            string cur = walk.Pop();
            RejectLink(cur);
            dirs.Push(cur);
            foreach (string file in Directory.EnumerateFiles(cur))
            {
                RejectLink(file);
                var attr = File.GetAttributes(file);
                if (attr.HasFlag(FileAttributes.ReadOnly))
                    File.SetAttributes(file, attr & ~FileAttributes.ReadOnly);
                File.Delete(file);
            }
            foreach (string sub in Directory.EnumerateDirectories(cur))
            {
                RejectLink(sub);
                walk.Push(sub);
            }
        }
        while (dirs.Count > 0)
        {
            string d = dirs.Pop();
            Directory.Delete(d, false);
        }
    }

    static bool TrySafeDeleteTree(string rootDir)
    {
        try
        {
            SafeDeleteTree(rootDir);
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    static void WriteSnapshotUnderLease(string envName, Instance inst, string label, out string backend, out string sha, out long bytes)
    {
        string srcDisk = Path.Combine(Workspace.ExistingDir(envName), "overlay.ext4");
        RejectLink(srcDisk);
        Workspace.CheckExt4Superblock(srcDisk);
        string final = Workspace.SnapDir(envName, label);
        string stage = Workspace.Stage(final);
        try
        {
            string upper = Path.Combine(stage, "overlay.ext4");
            backend = DiskCopy.Copy(srcDisk, upper);
            sha = Program.Hash(upper);
            bytes = new FileInfo(upper).Length;
            Workspace.Write(Path.Combine(stage, "snapshot.json"), new Snapshot(1, "cold-disk", inst.Architecture, inst.RootSha, sha, bytes));
            Directory.Move(stage, final);
        }
        catch
        {
            Workspace.RemoveStage(stage);
            throw;
        }
    }

    internal static List<object> Checkpoints(string envName, string? expectedId = null)
    {
        var inst = Workspace.Get(envName, expectedId);
        string snapsRoot = Path.Combine(Workspace.ExistingDir(envName), "snapshots");
        List<object> result = [];
        if (!Directory.Exists(snapsRoot)) return result;
        RejectLink(snapsRoot);
        foreach (string d in Directory.EnumerateDirectories(snapsRoot).OrderBy(s => s, StringComparer.Ordinal))
        {
            string label = Path.GetFileName(d);
            if (label.StartsWith('.')) continue;
            try
            {
                RejectLink(d);
                string metaFile = Path.Combine(d, "snapshot.json");
                string diskFile = Path.Combine(d, "overlay.ext4");
                if (!File.Exists(metaFile) || !File.Exists(diskFile)) continue;
                RejectLink(metaFile);
                RejectLink(diskFile);
                var s = Workspace.Read<Snapshot>(metaFile);
                long actualBytes = new FileInfo(diskFile).Length;
                bool valid = s.Version == 1 && s.Kind == "cold-disk"
                    && s.Architecture == inst.Architecture
                    && s.RootSha == inst.RootSha
                    && s.Bytes > 0 && s.Bytes <= Workspace.MaxDiskBytes && s.Bytes % 512 == 0
                    && actualBytes == s.Bytes
                    && s.UpperSha?.Length == 64 && Regex.IsMatch(s.UpperSha, "^[0-9a-f]{64}$");
                result.Add(new
                {
                    label,
                    kind = s.Kind,
                    architecture = s.Architecture,
                    rootSha = s.RootSha,
                    upperSha = s.UpperSha,
                    bytes = s.Bytes,
                    valid,
                    createdUtc = File.GetLastWriteTimeUtc(metaFile).ToString("O"),
                });
            }
            catch (Exception e) when (e is IOException or ArgumentException or JsonException or InvalidDataException) { }
        }
        return result;
    }

    internal static object Rollback(string envName, string label, bool keepBackup = false, string? expectedId = null)
    {
        long t0 = Stopwatch.GetTimestamp();
        using var lease = Workspace.AcquireLease(envName);
        var x = Workspace.Get(envName, expectedId);
        var a = Workspace.ReadAssets(x.Architecture);
        string envDir = Workspace.ExistingDir(envName);
        string snapDir = Workspace.SnapDir(envName, label);
        if (!Directory.Exists(snapDir))
            throw new DirectoryNotFoundException($"snapshot '{label}' not found in environment '{envName}'");
        RejectLink(Path.Combine(envDir, "snapshots"));
        RejectLink(snapDir);

        string metaFile = Path.Combine(snapDir, "snapshot.json");
        string snapDisk = Path.Combine(snapDir, "overlay.ext4");
        RejectLink(metaFile);
        RejectLink(snapDisk);
        var s = Workspace.Read<Snapshot>(metaFile);
        Workspace.Validate(s, x.RootSha, a);
        _ = DistroImages.Resolve(s.RootSha, a);

        var snapInfo = new FileInfo(snapDisk);
        if (!snapInfo.Exists || snapInfo.Length != s.Bytes)
            throw new InvalidDataException("snapshot disk length mismatch");
        Workspace.CheckExt4Superblock(snapDisk);
        if (!Program.Hash(snapDisk).Equals(s.UpperSha, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("snapshot disk digest mismatch");

        string upper = Path.Combine(envDir, "overlay.ext4");
        RejectLink(upper);
        string staged = Path.Combine(envDir, $".overlay-rollback-{Guid.NewGuid():N}.part");
        string? backupName = null;
        string? backupPath = null;
        string backend;
        try
        {
            backend = DiskCopy.Copy(snapDisk, staged);
            if (new FileInfo(staged).Length != s.Bytes)
                throw new InvalidDataException("staged rollback disk length mismatch");
            Workspace.CheckExt4Superblock(staged);
            if (!Program.Hash(staged).Equals(s.UpperSha, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("staged rollback disk digest mismatch");

            if (keepBackup && File.Exists(upper))
            {
                string stamp = DateTime.UtcNow.ToString("yyyyMMddHHmmss") + "-" + Guid.NewGuid().ToString("N")[..6];
                backupName = $"overlay-pre-rollback-{stamp}.ext4";
                backupPath = Path.Combine(envDir, backupName);
                File.Move(upper, backupPath, false);
                try
                {
                    File.Move(staged, upper, false);
                }
                catch
                {
                    if (!File.Exists(upper) && File.Exists(backupPath))
                        File.Move(backupPath, upper, false);
                    throw;
                }
            }
            else
            {
                File.Move(staged, upper, true);
            }
            Storage.ClearPending(envName);
        }
        finally
        {
            if (File.Exists(staged))
            {
                try { File.Delete(staged); } catch (IOException) { }
            }
        }

        return new
        {
            environment = envName,
            rolledBack = true,
            label = Workspace.Name(label),
            kind = s.Kind,
            architecture = x.Architecture,
            backend,
            bytes = s.Bytes,
            upperSha = s.UpperSha,
            backup = backupName,
            grantsPreserved = true,
            rollbackMs = ElapsedMs(t0),
        };
    }

    sealed record SourceSpec(
        string ParentName,
        string? ParentId,
        string BaseKind,
        string? BaseLabel,
        string Architecture,
        string RootSha,
        string SourceDisk,
        long BaseBytes,
        string? BaseUpperSha,
        bool Lightweight,
        uint DefaultRam,
        uint DefaultCpus);

    static SourceSpec ResolveSource(
        string source,
        string? fromSnapshot,
        string? fromTemplate,
        bool verifyHash,
        string? expectedParentId)
    {
        if (fromSnapshot != null && fromTemplate != null)
            throw new ArgumentException("specify either --from-snapshot or --from-template, not both");

        if (fromTemplate != null)
        {
            string tplName = Workspace.Name(fromTemplate);
            string tplDir = Workspace.TemplateDir(tplName);
            if (!Directory.Exists(tplDir))
                throw new DirectoryNotFoundException("template not found: " + tplName);
            RejectLink(tplDir);
            string metaFile = Path.Combine(tplDir, "template.json");
            string diskFile = Path.Combine(tplDir, "overlay.ext4");
            RejectLink(metaFile);
            RejectLink(diskFile);
            var t = Workspace.Read<TemplateRecord>(metaFile);
            if (t.Version != 1 || t.Name != tplName || t.Architecture is not ("arm64" or "amd64")
                || t.Bytes <= 0 || t.Bytes > Workspace.MaxDiskBytes || t.Bytes % 512 != 0
                || t.UpperSha?.Length != 64 || !Regex.IsMatch(t.UpperSha, "^[0-9a-f]{64}$"))
                throw new InvalidDataException("incompatible template");
            if (new FileInfo(diskFile).Length != t.Bytes)
                throw new InvalidDataException("template disk length mismatch");
            Workspace.CheckExt4Superblock(diskFile);
            if (verifyHash && !Program.Hash(diskFile).Equals(t.UpperSha, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("template disk digest mismatch");

            string parentName = string.IsNullOrWhiteSpace(source) ? tplName : Workspace.Name(source);
            string? parentId = null;
            if (!string.IsNullOrWhiteSpace(source) && Directory.Exists(Workspace.Dir(parentName)))
            {
                var pInst = Workspace.Get(parentName, expectedParentId);
                if (pInst.Architecture != t.Architecture || pInst.RootSha != t.RootSha)
                    throw new InvalidDataException("template architecture/root does not match target parent environment");
                parentId = pInst.Id;
            }
            else if (expectedParentId != null)
            {
                throw new UnauthorizedAccessException("granted environment instance not found");
            }
            return new(parentName, parentId, "template", tplName, t.Architecture, t.RootSha, diskFile, t.Bytes, t.UpperSha, t.Lightweight, t.DefaultRam, 1u);
        }

        string srcName = Workspace.Name(source);
        var inst = Workspace.Get(srcName, expectedParentId);
        uint defRam = inst.DefaultRam >= Admission.MinGuestRamMiB && inst.DefaultRam <= Admission.MaxGuestRamMiBFor(inst.Architecture)
            ? inst.DefaultRam
            : (inst.Lightweight ? 64u : 512u);
        uint defCpus = inst.DefaultCpus is >= 1 and <= HostCapabilities.MaxKernelGuestCpus ? inst.DefaultCpus : 1u;

        if (fromSnapshot != null)
        {
            string snapLabel = Workspace.Name(fromSnapshot);
            var a = Workspace.ReadAssets(inst.Architecture);
            string envDir = Workspace.ExistingDir(srcName);
            RejectLink(Path.Combine(envDir, "snapshots"));
            string snapDir = Workspace.SnapDir(srcName, snapLabel);
            if (!Directory.Exists(snapDir))
                throw new DirectoryNotFoundException($"snapshot '{snapLabel}' not found in environment '{srcName}'");
            RejectLink(snapDir);
            string metaFile = Path.Combine(snapDir, "snapshot.json");
            string snapDisk = Path.Combine(snapDir, "overlay.ext4");
            RejectLink(metaFile);
            RejectLink(snapDisk);
            var s = Workspace.Read<Snapshot>(metaFile);
            Workspace.Validate(s, inst.RootSha, a);
            _ = DistroImages.Resolve(s.RootSha, a);
            if (new FileInfo(snapDisk).Length != s.Bytes)
                throw new InvalidDataException("snapshot disk length mismatch");
            Workspace.CheckExt4Superblock(snapDisk);
            if (verifyHash && !Program.Hash(snapDisk).Equals(s.UpperSha, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("snapshot disk digest mismatch");
            return new(srcName, inst.Id, "snapshot", snapLabel, inst.Architecture, inst.RootSha, snapDisk, s.Bytes, s.UpperSha, inst.Lightweight, defRam, defCpus);
        }

        string srcDisk = Path.Combine(Workspace.ExistingDir(srcName), "overlay.ext4");
        RejectLink(srcDisk);
        var fi = new FileInfo(srcDisk);
        if (!fi.Exists || fi.Length <= 0 || fi.Length > Workspace.MaxDiskBytes || fi.Length % 512 != 0)
            throw new InvalidDataException("invalid source overlay disk");
        Workspace.CheckExt4Superblock(srcDisk);
        string? sha = verifyHash ? Program.Hash(srcDisk) : null;
        return new(srcName, inst.Id, "env", null, inst.Architecture, inst.RootSha, srcDisk, fi.Length, sha, inst.Lightweight, defRam, defCpus);
    }

    static string[] GenerateFanoutNames(string source, int count, string? prefix)
    {
        if (count is < 1 or > MaxFanoutCount)
            throw new ArgumentException($"fanout count must be 1..{MaxFanoutCount}");
        string rawPrefix = string.IsNullOrWhiteSpace(prefix) ? $"{Workspace.Name(source)}-b" : Workspace.Name(prefix);
        // Keep generated names strictly within the 40-char Workspace.Name limit.
        if (rawPrefix.Length > 34) rawPrefix = rawPrefix[..34].TrimEnd('-');
        var names = new string[count];
        for (int i = 0; i < count; i++)
            names[i] = Workspace.Name($"{rawPrefix}{i + 1}");
        return names;
    }

    internal static object Create(
        string source,
        string branchName,
        string? fromSnapshot = null,
        string? fromTemplate = null,
        string? group = null,
        string profile = "restricted",
        bool offline = true,
        bool? lightweight = null,
        uint ram = 0,
        uint cpus = 0,
        string? cacheDir = null,
        bool verifyHash = false,
        string? expectedParentId = null)
    {
        var fanout = FanoutCore(
            source,
            [Workspace.Name(branchName)],
            fromSnapshot,
            fromTemplate,
            group,
            profile,
            offline,
            lightweight,
            ram,
            cpus,
            cacheDir,
            verifyHash,
            expectedParentId);
        return fanout.Branches[0];
    }

    sealed record FanoutItem(
        string Name,
        string Parent,
        string? ParentId,
        string BaseKind,
        string? BaseLabel,
        string Group,
        string Architecture,
        string Profile,
        bool Lightweight,
        uint DefaultRam,
        uint DefaultCpus,
        bool Network,
        bool CacheShare,
        string Backend,
        long Bytes,
        string? BaseUpperSha,
        double ForkMs,
        bool GrantsRebound);

    sealed record FanoutBundle(
        string Parent,
        string? ParentId,
        string BaseKind,
        string? BaseLabel,
        string Group,
        int Count,
        FanoutItem[] Branches,
        string[] Backends,
        double MedianForkMs,
        double TotalMs);

    internal static object Fanout(
        string source,
        int count,
        string[]? explicitNames = null,
        string? prefix = null,
        string? fromSnapshot = null,
        string? fromTemplate = null,
        string? group = null,
        string profile = "restricted",
        bool offline = true,
        bool? lightweight = null,
        uint ram = 0,
        uint cpus = 0,
        string? cacheDir = null,
        bool verifyHash = false,
        string? expectedParentId = null)
    {
        string[] names = explicitNames is { Length: > 0 }
            ? explicitNames.Select(Workspace.Name).ToArray()
            : GenerateFanoutNames(source, count, prefix);
        if (names.Length is < 1 or > MaxFanoutCount)
            throw new ArgumentException($"fanout count must be 1..{MaxFanoutCount}");
        var res = FanoutCore(source, names, fromSnapshot, fromTemplate, group, profile, offline, lightweight, ram, cpus, cacheDir, verifyHash, expectedParentId);
        return new
        {
            parent = res.Parent,
            parentId = res.ParentId,
            baseKind = res.BaseKind,
            baseLabel = res.BaseLabel,
            group = res.Group,
            count = res.Count,
            backends = res.Backends,
            medianForkMs = res.MedianForkMs,
            totalMs = res.TotalMs,
            branches = res.Branches,
        };
    }

    static FanoutBundle FanoutCore(
        string source,
        string[] branchNames,
        string? fromSnapshot,
        string? fromTemplate,
        string? group,
        string profile,
        bool offline,
        bool? lightweight,
        uint ram,
        uint cpus,
        string? cacheDir,
        bool verifyHash,
        string? expectedParentId)
    {
        long totalT0 = Stopwatch.GetTimestamp();
        if (branchNames.Length is < 1 or > MaxFanoutCount)
            throw new ArgumentException($"branch count must be 1..{MaxFanoutCount}");
        if (profile == "lightweight")
        {
            profile = "restricted";
            offline = true;
            lightweight = true;
            if (ram == 0) ram = 64;
        }
        if (profile is not ("restricted" or "trusted"))
            throw new ArgumentException("unknown profile");
        if (profile == "restricted") offline = true;
        if (cpus != 0 && cpus is < 1 or > HostCapabilities.MaxKernelGuestCpus)
            throw new ArgumentException($"CPUs must be 1..{HostCapabilities.MaxKernelGuestCpus}");

        string? roShare = cacheDir == null ? null : Path.GetFullPath(cacheDir);
        if (roShare != null && !Directory.Exists(roShare))
            throw new ArgumentException("missing cache share root");

        string resolvedGroup = ResolveGroup(group);
        var unique = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string bn in branchNames)
        {
            string clean = Workspace.Name(bn);
            if (!unique.Add(clean))
                throw new ArgumentException("duplicate branch name in fanout: " + clean);
            if (!string.IsNullOrWhiteSpace(source) && fromTemplate == null && clean.Equals(Workspace.Name(source), StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException("branch name cannot equal source environment: " + clean);
            string dest = Workspace.Dir(clean);
            if (Directory.Exists(dest) || File.Exists(dest))
                throw new IOException("destination already exists: " + clean);
        }

        // Exclusive lease on source when cloning its live-owned overlay.ext4 (refuses running VM per F1.1).
        using var srcLease = (fromSnapshot == null && fromTemplate == null)
            ? Workspace.AcquireLease(Workspace.Name(source))
            : null;
        var spec = ResolveSource(source, fromSnapshot, fromTemplate, verifyHash, expectedParentId);
        // RAM ceiling follows the resolved source architecture.
        int maxRamMiB = Admission.MaxGuestRamMiBFor(spec.Architecture);
        if (ram != 0 && (ram < Admission.MinGuestRamMiB || ram > maxRamMiB))
            throw new ArgumentException($"RAM must be {Admission.MinGuestRamMiB}..{maxRamMiB} MiB");

        bool effLight = lightweight ?? spec.Lightweight;
        uint effRam = ram != 0 ? ram : (effLight ? Math.Min(spec.DefaultRam, 64u) : spec.DefaultRam);
        if (effRam < Admission.MinGuestRamMiB) effRam = effLight ? 64u : 512u;
        uint effCpus = cpus != 0 ? cpus : spec.DefaultCpus;

        var items = new List<FanoutItem>(branchNames.Length);
        var createdNames = new List<string>(branchNames.Length);
        try
        {
            foreach (string rawName in branchNames)
            {
                string bn = Workspace.Name(rawName);
                long bT0 = Stopwatch.GetTimestamp();
                string final = Workspace.Dir(bn);
                string stage = Workspace.Stage(final);
                string backend;
                long bytes;
                try
                {
                    string dstDisk = Path.Combine(stage, "overlay.ext4");
                    backend = DiskCopy.Copy(spec.SourceDisk, dstDisk);
                    bytes = new FileInfo(dstDisk).Length;
                    var meta = Workspace.Offline(Workspace.New(bn, spec.RootSha, profile, roShare, false, []), offline) with
                    {
                        Architecture = spec.Architecture,
                        Lightweight = effLight,
                        DefaultRam = effRam,
                        DefaultCpus = effCpus,
                    };
                    var rec = new BranchRecord(
                        RecordVersion,
                        bn,
                        spec.ParentName,
                        spec.ParentId,
                        spec.BaseKind,
                        spec.BaseLabel,
                        resolvedGroup,
                        spec.Architecture,
                        spec.RootSha,
                        bytes,
                        spec.BaseUpperSha,
                        backend,
                        DateTime.UtcNow.ToString("O"));
                    Workspace.Write(Path.Combine(stage, "environment.json"), meta);
                    Workspace.Write(Path.Combine(stage, "branch.json"), rec);
                    Directory.Move(stage, final);
                }
                catch
                {
                    Workspace.RemoveStage(stage);
                    throw;
                }

                createdNames.Add(bn);
                items.Add(new FanoutItem(
                    bn,
                    spec.ParentName,
                    spec.ParentId,
                    spec.BaseKind,
                    spec.BaseLabel,
                    resolvedGroup,
                    spec.Architecture,
                    profile,
                    effLight,
                    effRam,
                    effCpus,
                    !offline,
                    roShare != null,
                    backend,
                    bytes,
                    spec.BaseUpperSha,
                    ElapsedMs(bT0),
                    false));
            }
        }
        catch
        {
            // All-or-nothing fanout: roll back any branches created earlier in this call.
            foreach (string bn in createdNames)
            {
                try { Discard(bn, forceStop: false); } catch { }
            }
            throw;
        }

        double[] times = items.Select(i => i.ForkMs).OrderBy(x => x).ToArray();
        double median = times.Length == 0 ? 0.0 : (times.Length % 2 == 1 ? times[times.Length / 2] : Math.Round((times[times.Length / 2 - 1] + times[times.Length / 2]) / 2.0, 2));
        return new FanoutBundle(
            spec.ParentName,
            spec.ParentId,
            spec.BaseKind,
            spec.BaseLabel,
            resolvedGroup,
            items.Count,
            items.ToArray(),
            items.Select(i => i.Backend).Distinct(StringComparer.Ordinal).OrderBy(s => s).ToArray(),
            median,
            ElapsedMs(totalT0));
    }

    internal static List<object> List(string? parentFilter = null, string? groupFilter = null, string? expectedParentId = null)
    {
        if (parentFilter != null)
        {
            parentFilter = Workspace.Name(parentFilter);
            if (expectedParentId != null) _ = Workspace.Get(parentFilter, expectedParentId);
        }
        if (groupFilter != null) groupFilter = Workspace.Name(groupFilter);

        List<object> result = [];
        if (!Directory.Exists(Workspace.Home)) return result;

        foreach (string d in Directory.EnumerateDirectories(Workspace.Home).OrderBy(s => s, StringComparer.Ordinal))
        {
            string n = Path.GetFileName(d);
            if (n.StartsWith('.')) continue;
            try
            {
                RejectLink(d);
                var rec = TryReadBranchRecord(d, n);
                if (rec == null) continue;
                if (parentFilter != null && !rec.Parent.Equals(parentFilter, StringComparison.OrdinalIgnoreCase)) continue;
                if (expectedParentId != null && rec.ParentId != expectedParentId) continue;
                if (groupFilter != null && !rec.Group.Equals(groupFilter, StringComparison.OrdinalIgnoreCase)) continue;

                var inst = Workspace.Get(n);
                bool idle = Workspace.IsIdle(n);
                string upper = Path.Combine(d, "overlay.ext4");
                long diskBytes = File.Exists(upper) ? new FileInfo(upper).Length : 0;
                bool parentMatches = false;
                if (rec.ParentId != null)
                {
                    try { parentMatches = Workspace.Get(rec.Parent).Id == rec.ParentId; }
                    catch (Exception e) when (e is IOException or ArgumentException or JsonException or InvalidDataException) { }
                }

                result.Add(new
                {
                    name = n,
                    parent = rec.Parent,
                    parentId = rec.ParentId,
                    parentMatches,
                    baseKind = rec.BaseKind,
                    baseLabel = rec.BaseLabel,
                    group = rec.Group,
                    architecture = inst.Architecture,
                    profile = inst.Profile,
                    lightweight = inst.Lightweight,
                    defaultRam = inst.DefaultRam,
                    defaultCpus = inst.DefaultCpus,
                    backend = rec.Backend,
                    diskBytes,
                    baseUpperSha = rec.BaseUpperSha,
                    createdUtc = rec.CreatedUtc,
                    state = idle ? "stopped" : "running-or-locked",
                });
            }
            catch (Exception e) when (e is IOException or ArgumentException or JsonException or InvalidDataException) { }
        }
        return result;
    }

    internal static object Promote(
        string branchName,
        string? targetEnv = null,
        string? backupLabel = null,
        bool discardSiblings = false,
        bool keepBranch = false,
        string? expectedTargetId = null)
    {
        long t0 = Stopwatch.GetTimestamp();
        branchName = Workspace.Name(branchName);
        var preRec = ReadBranchRecord(branchName);
        string target = string.IsNullOrWhiteSpace(targetEnv) ? Workspace.Name(preRec.Parent) : Workspace.Name(targetEnv);
        if (branchName.Equals(target, StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("cannot promote a branch into itself");
        if (expectedTargetId != null && !target.Equals(preRec.Parent, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("branch does not belong to granted target environment");

        // Deadlock-free dual-lease acquisition in deterministic lexicographical order.
        bool branchFirst = string.Compare(branchName, target, StringComparison.OrdinalIgnoreCase) < 0;
        string first = branchFirst ? branchName : target;
        string second = branchFirst ? target : branchName;

        string branchSha;
        long branchBytes;
        string backend;
        string group;
        string? resolvedBackup = string.IsNullOrWhiteSpace(backupLabel) ? null : Workspace.Name(backupLabel);

        using (var lease1 = Workspace.AcquireLease(first))
        using (var lease2 = Workspace.AcquireLease(second))
        {
            var rec = ReadBranchRecord(branchName);
            group = rec.Group;
            var branchInst = Workspace.Get(branchName);
            var targetInst = Workspace.Get(target, expectedTargetId);

            if ((string.IsNullOrWhiteSpace(targetEnv) || target.Equals(rec.Parent, StringComparison.OrdinalIgnoreCase))
                && rec.ParentId != null && rec.ParentId != targetInst.Id)
                throw new UnauthorizedAccessException($"parent environment '{target}' instance has changed since branch '{branchName}' was created");
            if (expectedTargetId != null && rec.ParentId != null && rec.ParentId != expectedTargetId)
                throw new UnauthorizedAccessException("branch parent instance mismatch");

            if (branchInst.Architecture != targetInst.Architecture || branchInst.RootSha != targetInst.RootSha)
                throw new InvalidDataException($"branch '{branchName}' ({branchInst.Architecture}) is incompatible with target '{target}' ({targetInst.Architecture})");

            string branchDir = Workspace.ExistingDir(branchName);
            string targetDir = Workspace.ExistingDir(target);
            string branchDisk = Path.Combine(branchDir, "overlay.ext4");
            string targetDisk = Path.Combine(targetDir, "overlay.ext4");
            RejectLink(branchDisk);
            RejectLink(targetDisk);

            var fi = new FileInfo(branchDisk);
            if (!fi.Exists || fi.Length <= 0 || fi.Length > Workspace.MaxDiskBytes || fi.Length % 512 != 0)
                throw new InvalidDataException("invalid branch overlay disk");
            Workspace.CheckExt4Superblock(branchDisk);

            if (resolvedBackup != null)
            {
                WriteSnapshotUnderLease(target, targetInst, resolvedBackup, out _, out _, out _);
            }

            branchBytes = fi.Length;
            branchSha = Program.Hash(branchDisk);
            string staged = Path.Combine(targetDir, $".overlay-promote-{Guid.NewGuid():N}.part");
            try
            {
                backend = DiskCopy.Copy(branchDisk, staged);
                if (new FileInfo(staged).Length != branchBytes)
                    throw new InvalidDataException("staged promoted disk length mismatch");
                Workspace.CheckExt4Superblock(staged);
                if (!Program.Hash(staged).Equals(branchSha, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("staged promoted disk digest mismatch");
                File.Move(staged, targetDisk, true);
                Storage.ClearPending(target);
            }
            finally
            {
                if (File.Exists(staged))
                {
                    try { File.Delete(staged); } catch (IOException) { }
                }
            }
        }

        // Leases are now released: safely remove the promoted branch (unless --keep-branch) and optional siblings.
        bool branchDeleted = false;
        if (!keepBranch)
        {
            _ = Discard(branchName, forceStop: false, expectedParent: preRec.Parent, expectedParentId: preRec.ParentId);
            branchDeleted = true;
        }

        List<string> discardedSiblings = [];
        List<string> skippedBusySiblings = [];
        if (discardSiblings)
        {
            foreach (string d in Directory.EnumerateDirectories(Workspace.Home).OrderBy(s => s, StringComparer.Ordinal))
            {
                string sib = Path.GetFileName(d);
                if (sib.StartsWith('.') || sib.Equals(branchName, StringComparison.OrdinalIgnoreCase)) continue;
                var srec = TryReadBranchRecord(d, sib);
                if (srec == null) continue;
                if (!srec.Parent.Equals(preRec.Parent, StringComparison.OrdinalIgnoreCase)) continue;
                if (preRec.ParentId != null && srec.ParentId != preRec.ParentId) continue;
                if (!srec.Group.Equals(group, StringComparison.OrdinalIgnoreCase)) continue;
                try
                {
                    _ = Discard(sib, forceStop: false, expectedParent: preRec.Parent, expectedParentId: preRec.ParentId);
                    discardedSiblings.Add(sib);
                }
                catch (IOException)
                {
                    skippedBusySiblings.Add(sib);
                }
            }
        }

        return new
        {
            promoted = true,
            branch = branchName,
            target,
            group,
            backend,
            bytes = branchBytes,
            upperSha = branchSha,
            backupLabel = resolvedBackup,
            branchDeleted,
            discardedSiblings,
            skippedBusySiblings,
            grantsPreserved = true,
            promoteMs = ElapsedMs(t0),
        };
    }

    internal static object Discard(
        string branchName,
        bool forceStop = false,
        string? expectedParent = null,
        string? expectedParentId = null)
    {
        long t0 = Stopwatch.GetTimestamp();
        branchName = Workspace.Name(branchName);
        string dir = Workspace.ExistingDir(branchName);
        var bound = Workspace.Get(branchName);
        var rec = ReadBranchRecord(branchName);
        if (expectedParent != null && !rec.Parent.Equals(Workspace.Name(expectedParent), StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException($"branch '{branchName}' does not belong to parent '{expectedParent}'");
        if (expectedParentId != null && rec.ParentId != expectedParentId)
            throw new UnauthorizedAccessException($"branch '{branchName}' parent instance mismatch");

        if (forceStop && !Workspace.IsIdle(branchName))
        {
            int stopRc = Workspace.Stop(branchName,bound.Id);
            if (stopRc != 0)
                throw new IOException($"failed to stop branch '{branchName}' cleanly (exit {stopRc})");
        }

        string token = Guid.NewGuid().ToString("N");
        string tombMeta = Path.Combine(dir, $".deleting-{token}.json");
        string envMeta = Path.Combine(dir, "environment.json");

        using (var lease = Workspace.AcquireLease(branchName))
        {
            // Re-validate under exclusive lease, then tombstone environment.json so no new start/get can race in
            // after we close the lease handle (required on Windows before moving/deleting the directory).
            if (ReadBranchRecord(branchName)!=rec) throw new UnauthorizedAccessException("branch binding changed");
            _ = Workspace.Get(branchName,bound.Id);
            RejectLink(envMeta);
            File.Move(envMeta, tombMeta, false);
        }

        string trashDir = Path.Combine(Workspace.Home, $".deleting-{token}");
        Directory.Move(dir, trashDir);
        if (rec.BaseKind=="live") LiveGrants.Forget(bound);
        SafeDeleteTree(trashDir);

        return new
        {
            branch = branchName,
            parent = rec.Parent,
            group = rec.Group,
            discarded = true,
            discardMs = ElapsedMs(t0),
        };
    }

    static int CleanCreatingUnder(string parentDir, List<string> cleaned)
    {
        int count = 0;
        if (!Directory.Exists(parentDir)) return 0;
        try
        {
            RejectLink(parentDir);
            foreach (string d in Directory.EnumerateDirectories(parentDir))
            {
                string leaf = Path.GetFileName(d);
                if (!leaf.StartsWith(".creating-", StringComparison.Ordinal) && !leaf.StartsWith(".deleting-", StringComparison.Ordinal))
                    continue;
                if (TrySafeDeleteTree(d))
                {
                    cleaned.Add(leaf);
                    count++;
                }
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        return count;
    }

    internal static object Prune(
        string? parentEnv = null,
        string? group = null,
        bool forceStop = false,
        string? expectedParentId = null)
    {
        long t0 = Stopwatch.GetTimestamp();
        if (parentEnv != null)
        {
            parentEnv = Workspace.Name(parentEnv);
            if (expectedParentId != null) _ = Workspace.Get(parentEnv, expectedParentId);
        }
        if (group != null) group = Workspace.Name(group);

        List<string> pruned = [];
        List<string> skippedBusy = [];
        List<string> cleanedResidue = [];

        if (Directory.Exists(Workspace.Home))
        {
            foreach (string d in Directory.EnumerateDirectories(Workspace.Home).OrderBy(s => s, StringComparer.Ordinal))
            {
                string n = Path.GetFileName(d);
                if (n.StartsWith('.')) continue;
                try
                {
                    RejectLink(d);
                    var rec = TryReadBranchRecord(d, n);
                    if (rec == null) continue;
                    if (parentEnv != null && !rec.Parent.Equals(parentEnv, StringComparison.OrdinalIgnoreCase)) continue;
                    if (expectedParentId != null && rec.ParentId != expectedParentId) continue;
                    if (group != null && !rec.Group.Equals(group, StringComparison.OrdinalIgnoreCase)) continue;

                    // Handle tombstoned half-deleted branch left by an interrupted discard.
                    string envFile = Path.Combine(d, "environment.json");
                    if (!File.Exists(envFile) && Directory.EnumerateFiles(d, ".deleting-*.json").Any())
                    {
                        string trash = Path.Combine(Workspace.Home, $".deleting-{Guid.NewGuid():N}");
                        try
                        {
                            Directory.Move(d, trash);
                            if (TrySafeDeleteTree(trash)) cleanedResidue.Add(n);
                        }
                        catch (IOException) { skippedBusy.Add(n); }
                        continue;
                    }

                    try
                    {
                        _ = Discard(n, forceStop, parentEnv, expectedParentId);
                        pruned.Add(n);
                    }
                    catch (IOException)
                    {
                        skippedBusy.Add(n);
                    }
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException) { }
            }

            // Sweep orphaned staging/trash directories left behind by interrupted operations.
            CleanCreatingUnder(Workspace.Home, cleanedResidue);
            CleanCreatingUnder(Workspace.TemplatesRoot(), cleanedResidue);

            if (parentEnv != null && Directory.Exists(Workspace.Dir(parentEnv)))
            {
                try
                {
                    using var pLease = Workspace.AcquireLease(parentEnv);
                    string pDir = Workspace.ExistingDir(parentEnv);
                    CleanCreatingUnder(Path.Combine(pDir, "snapshots"), cleanedResidue);
                    string hotDir = Path.Combine(pDir, "hot");
                    if (Directory.Exists(hotDir))
                    {
                        try
                        {
                            RejectLink(hotDir);
                            foreach (string f in Directory.EnumerateFiles(hotDir, ".hot-*.tmp"))
                            {
                                try
                                {
                                    RejectLink(f);
                                    File.Delete(f);
                                    cleanedResidue.Add($"{parentEnv}/hot/{Path.GetFileName(f)}");
                                }
                                catch (IOException) { }
                            }
                        }
                        catch (IOException) { }
                    }
                    foreach (string f in Directory.EnumerateFiles(pDir))
                    {
                        string leaf = Path.GetFileName(f);
                        if (leaf.StartsWith(".overlay-promote-", StringComparison.Ordinal)
                            || leaf.StartsWith(".overlay-rollback-", StringComparison.Ordinal)
                            || leaf.StartsWith(".overlay-fresh-", StringComparison.Ordinal))
                        {
                            try
                            {
                                RejectLink(f);
                                File.Delete(f);
                                cleanedResidue.Add($"{parentEnv}/{leaf}");
                            }
                            catch (IOException) { }
                        }
                    }
                }
                catch (IOException) { /* Parent is busy; leave its temp files untouched. */ }
            }
        }

        return new
        {
            parent = parentEnv,
            group,
            prunedBranches = pruned,
            skippedBusy,
            cleanedResidue,
            pruneMs = ElapsedMs(t0),
        };
    }

    internal static object HotCheckpoint(string envName,string label,string? expectedId=null)
    {
        using var timing=LiveTiming.Start("hotCheckpoint");
        var source=Workspace.Get(envName,expectedId);
        timing?.Step("source");
        var result=LiveCli.Request(source,"live-checkpoint",Workspace.Name(label),120);
        timing?.Step("checkpointRpc");
        return result;
    }

    internal static LiveCli.EarlyLaunch? PrepareLiveFork(Instance parent,string target){
        if(parent.Architecture!="amd64"||parent.DockerIsolated!=null||
           Environment.GetEnvironmentVariable("CHRIX_NO_FORK_SECTIONS")=="1")return null;
        return LiveCli.StartEarly(Workspace.New(target,parent.RootSha,"restricted",null,false,[]) with{Architecture=parent.Architecture,Live=true});
    }

    internal static object HotFork(string source,string branchName,string? label=null,string? expectedId=null,CancellationToken cancellation=default)
    {
        using var batch=LiveTiming.Collect();
        using var timing=LiveTiming.Start("hotFork");
        var parent=Workspace.Get(source,expectedId);
        Workspace.Name(branchName);
        if(Directory.Exists(Workspace.Dir(branchName)))throw new IOException("branch already exists");
        timing?.Step("preflight");
        long start=Stopwatch.GetTimestamp();
        bool ephemeral=label==null;
        label=Workspace.Name(label??"fork-"+Guid.NewGuid().ToString("N"));
        string env=Workspace.ExistingDir(parent.Name),hot=HotMachineStore.Dir(env);
        string? marker=null;
        if(ephemeral){
            Directory.CreateDirectory(hot);HotMachineStore.RejectLink(hot);
            marker=HotMachineStore.PrivateMarker(env,label);
            using var reservation=new FileStream(marker,FileMode.CreateNew,FileAccess.Write,FileShare.None);
        }
        bool captured=false;
        object result;
        try{
            cancellation.ThrowIfCancellationRequested();
            timing?.Step("reserve");
            using var early=ephemeral?PrepareLiveFork(parent,branchName):null;
            timing?.Step(early==null?"earlySkipped":"earlyLaunch");
            _=HotCheckpoint(source,label,parent.Id);captured=true;
            timing?.Step("checkpoint");
            result=RestoreLive(parent,label,branchName,start,fork:true,allocateOnConflict:false,cancellation:cancellation,early:early);
            timing?.Step("restore");
        }finally{
            // A mapped bank may outlive the directory entry; never expose this backing tag.
            if(marker!=null){
                try{
                    _=Workspace.Get(source,parent.Id);
                    if(captured)HotMachineStore.RemoveOwned(HotMachineStore.PathFor(env,label));
                    if(!Directory.Exists(HotMachineStore.PathFor(env,label)))File.Delete(marker);
                }catch(Exception e)when(e is IOException or UnauthorizedAccessException){Console.Error.WriteLine("[live] retained private fork banks");}
            }
        }
        timing?.Step("cleanup");
        return result;
    }

    internal static object HotRestore(string source,string label,string target,string? expectedId=null,bool fork=false,
        bool allocateOnConflict=false,CancellationToken cancellation=default,IsolatedPlacement? isolated=null,LiveCli.EarlyLaunch? early=null)
        =>RestoreLive(Workspace.Get(source,expectedId),Workspace.Name(label),Workspace.Name(target),Stopwatch.GetTimestamp(),fork,allocateOnConflict,cancellation,isolated,early);

    static object RestoreLive(Instance parent,string label,string target,long start,bool fork,bool allocateOnConflict,CancellationToken cancellation,
        IsolatedPlacement? isolated=null,LiveCli.EarlyLaunch? early=null)
    {
        using var batch=LiveTiming.Collect();
        using var timing=LiveTiming.Start("restoreLive");
        cancellation.ThrowIfCancellationRequested();
        if(parent.DockerIsolated is {} original && (!fork||isolated==null||isolated.Scope!=original.Scope||
            isolated.Compatibility!=original.Compatibility||isolated.ManifestSha256!=original.ManifestSha256||isolated.CanBind))
            throw new UnauthorizedAccessException("The isolated Docker endpoint owns this checkpoint");
        if(parent.DockerIsolated==null&&isolated!=null)throw new InvalidDataException("Invalid isolated checkpoint source");
        if(fork&&allocateOnConflict)throw new ArgumentException("fork never inherits host listeners");
        if(!fork&&HotMachineStore.IsPrivate(Workspace.ExistingDir(parent.Name),label))throw new FileNotFoundException("live checkpoint not found");
        timing?.Step("preflight");
        var loaded=HotMachineStore.Load(parent,label);
        timing?.Step("load");
        var origin=new LiveOrigin(parent.Name,parent.Id,label,loaded.EnvelopeSha,fork,allocateOnConflict);
        var image=HotMachineStore.OpenRestore(parent,origin,loaded);
        timing?.Step("openRestore");
        var m=image.Record;
        var meta=Workspace.New(target,m.RootSha,"restricted",null,false,[]) with{
            Architecture=m.Architecture,DefaultRam=m.RamMiB,DefaultCpus=m.Cpus,Lightweight=parent.Lightweight,Live=true,Network=image.Network,
            DockerEngine=parent.DockerEngine?.Child(),DockerIsolated=isolated};
        if(image.Network&&!parent.Network)throw new UnauthorizedAccessException("source network authorization was retired");
        bool ephemeralFork=fork&&HotMachineStore.IsPrivate(Workspace.ExistingDir(parent.Name),label);
        bool sectionFork=Workspace.UsesForkSections(m);
        if(sectionFork&&!ephemeralFork)throw new InvalidDataException("anonymous sections require a private live fork");
        timing?.Step("metadata");
        if(early!=null){
            if(!ephemeralFork)throw new InvalidDataException("prelaunch requires an untagged live fork");
            meta=meta with{Id=early.InstanceId};
            timing?.Step("earlyBrokerWait");
        }
        string final=Workspace.Dir(target),stage=Workspace.Stage(final),backend;
        LiveTicket ticket;
        try{
            string srcOverlay=Path.Combine(image.Directory,"overlay.ext4"),dstOverlay=Path.Combine(stage,"overlay.ext4");
            if(ephemeralFork){
                HotMachineStore.RejectLink(srcOverlay);
                if(new FileInfo(srcOverlay).Length!=m.DiskBytes)throw new InvalidDataException("ephemeral live overlay length mismatch");
                if(!sectionFork)File.Move(srcOverlay,dstOverlay);
                backend=m.Backend;
            }else{
                using var src=HotMachineStore.OpenOwnedFile(srcOverlay);
                if(src.Length!=m.DiskBytes)throw new InvalidDataException("machine bank digest mismatch: overlay.ext4");
                using var dst=new FileStream(dstOverlay,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None);
                if(!DiskCopy.MaterializeTemplate(src,dst,m.DiskSha,out backend))throw new InvalidDataException("machine bank digest mismatch: overlay.ext4");
                dst.Flush(true);
                if(dst.Length!=m.DiskBytes)throw new IOException("short live overlay clone");
            }
            // The parent keeps the section fork disk open with FileShare.Delete. The child
            // broker validates the superblock on that same handle before serving the guest.
            if(!sectionFork)Workspace.CheckExt4Superblock(dstOverlay);
            var branch=new BranchRecord(RecordVersion,target,parent.Name,parent.Id,"live",label,"live-"+target,
                meta.Architecture,m.RootSha,m.DiskBytes,null,backend,DateTime.UtcNow.ToString("O"));
            Workspace.Write(Path.Combine(stage,"environment.json"),meta);
            Workspace.Write(Path.Combine(stage,"branch.json"),branch);
            ticket=new(meta.Id,origin,DateTime.UtcNow.AddSeconds(150));
            Workspace.Write(Path.Combine(stage,Workspace.PendingLiveFile),ticket);
            cancellation.ThrowIfCancellationRequested();
            Directory.Move(stage,final);
        }catch{Workspace.RemoveStage(stage);throw;}
        timing?.Step("stage");
        try{
            LiveGrants.LaunchGrants grants;
            using(Workspace.AcquireLease(target)){
                // .live-pending keeps the destination invisible. Rename only the
                // open disk, after the directory itself has reached its final path.
                if(sectionFork)File.Move(Path.Combine(image.Directory,"overlay.ext4"),Path.Combine(final,"overlay.ext4"));
                parent=Workspace.Get(parent.Name,parent.Id);
                if(image.Network&&!parent.Network)throw new UnauthorizedAccessException("source network authorization was retired");
                if(Workspace.Get(target,meta.Id).Id!=meta.Id||Workspace.PendingLive(final)!=ticket)
                    throw new InvalidDataException("staged child changed");
                timing?.Step("stageBinding");
                grants=LiveGrants.Reissue(parent,meta,m.Metadata?.Grants??[],
                    m.Metadata?.Shares.Select(LiveMetadata.ShareRef).ToArray()??[]);
                new LiveResources(meta,grants,image).Validate();
                timing?.Step("grantRebinding");
            }
            _=LiveCli.StartDetached(meta,origin,cancellation,()=>{
                _=Workspace.Get(target,meta.Id);
                if(Workspace.PendingLive(final)!=ticket||DateTime.UtcNow>=ticket.PublishByUtc)
                    throw new InvalidDataException("staged child changed or expired before publication");
                // Atomic visibility barrier, after the bound guest/9P/ports have all acknowledged readiness.
                File.Delete(Path.Combine(final,Workspace.PendingLiveFile));
            },sectionFork:sectionFork,early:early);
            timing?.Step("startDetached");
            return new{environment=target,branch=target,instanceId=meta.Id,parent=parent.Name,checkpoint=label,label,
                processState=true,root=HotMachineStore.GuestRoot,backend="native-section-cow",diskBackend=backend,cpus=m.Cpus,
                ramBytes=(long)m.RamMiB<<20,readyMs=ElapsedMs(start),grantsRebound=grants.Shares.Length!=0||grants.Permissions.Length!=0};
        }catch{
            try{RetireFailedLive(meta,ticket,final,sectionFork);}
            catch(Exception e)when(e is IOException or UnauthorizedAccessException or InvalidDataException or JsonException or CryptographicException or System.ComponentModel.Win32Exception){
                Console.Error.WriteLine("[live] unpublished child retained for local cleanup");
            }
            throw;
        }
    }

    static void RetireFailedLive(Instance child,LiveTicket ticket,string final,bool sectionFork)
    {
        string token=Guid.NewGuid().ToString("N");
        using(Workspace.AcquireLease(child.Name)){
            _=Workspace.Get(child.Name,child.Id);
            if(Workspace.PendingLive(final)!=ticket)throw new UnauthorizedAccessException("staged child changed during rollback");
            LiveGrants.Forget(child);
            if(sectionFork){
                // An unclaimed grant may still pin the file. Move it back to the
                // private image so the caller's retirement can unlink it.
                var pendingDisk=Path.Combine(final,"overlay.ext4");
                if(File.Exists(pendingDisk)){
                    var origin=ticket.Origin;
                    _=Workspace.Get(origin.Parent,origin.ParentId);
                    string env=Workspace.ExistingDir(origin.Parent);
                    if(!origin.Fork||!HotMachineStore.IsPrivate(env,origin.Label))throw new IOException("fork binding expired");
                    var source=HotMachineStore.PathFor(env,origin.Label);
                    HotMachineStore.RejectLink(source);HotMachineStore.RejectLink(pendingDisk);
                    File.Move(pendingDisk,Path.Combine(source,"overlay.ext4"));
                }
            }
            File.Move(Path.Combine(final,"environment.json"),Path.Combine(final,".deleting-"+token+".json"));
        }
        string dead=Path.Combine(Workspace.Home,".deleting-"+token);
        Directory.Move(final,dead);
        SafeDeleteTree(dead);
    }

    internal static List<object> HotSnapshots(string envName,string? expectedId=null)
        =>HotMachineStore.List(Workspace.Get(envName,expectedId));
}
