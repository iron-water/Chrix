// SPDX-License-Identifier: GPL-2.0-or-later
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics.X86;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using Chrix.Devices;

namespace Chrix.Product;

internal sealed record ReplayRuntime(string Root, string Initrd, string Kernel, string Shim, string Worker, string WorkerDll,
    string Framework, string Cpu);
internal sealed record ReplayBaseline(int Version, string Name, string InstanceId, string Tag, uint RamMiB, bool Lightweight,
    ulong EpochNs, long DiskBytes, string DiskSha256, ReplayRuntime Runtime);
internal sealed record ReplayReady(long Bytes, string Sha256, ulong Records, ReplayPosition Position);
internal sealed record ReplayResult(string State, string? Reason, ulong Records, ReplayPosition Position,
    ReplayMismatch? Divergence = null, string? RamSha256 = null, string? DeviceSha256 = null,
    string? ConsoleSha256 = null, uint? ExitCode = null);
internal sealed record ReplayLaunch(string Mode, string Name, string InstanceId, string Tag)
{
    internal bool Playing => Mode == "play";
    internal bool Valid => Mode is ("play" or "record") && LiveGrants.ValidId(InstanceId) &&
        Workspace.Name(Name) == Name && Workspace.Name(Tag) == Tag;
}

internal static class ReplayStore
{
    internal const string TraceFile = "inputs.bin", BaselineDisk = "base.ext4", PlaybackResultFile = "replay-result.json",
        TargetFile = "replay-source.json";
    const string BaselineFile = "recording.json", ReadyFile = "ready.json", LockFile = "active.lock", FailureFile = "failure.json";
    static readonly string[] Contents = [BaselineFile, BaselineDisk, TraceFile, ReadyFile, LockFile, FailureFile];
    internal const uint MaxRamMiB = 1536;

    internal static string Root(Instance instance) => Path.Combine(Workspace.ExistingDir(instance.Name), "replay");
    internal static string PathFor(Instance instance, string tag) => Path.Combine(Root(instance), Workspace.Name(tag));

    internal static string Kernel(string runtime) => Path.Combine(Path.GetDirectoryName(runtime)!, "x64", "chrix-kernel.dll");
    internal static bool Installed(string runtime)
    {
        if (!OperatingSystem.IsWindows() || RuntimeInformation.ProcessArchitecture != Architecture.X64 || !X86Base.IsSupported ||
            !File.Exists(Kernel(runtime)) || !File.Exists(Path.Combine(runtime,"Chrix.Worker.exe"))) return false;
        return WorkerSupportsReplay(runtime) && Telemetry.HasKernel(runtime) && Telemetry.HasExports(Path.Combine(runtime, "chrix-device-shim.dll"),
            ["g3_replay_version", "g3_replay_enable", "g3_replay_now", "g3_replay_slice", "g3_replay_advance",
             "g3_replay_supply_entropy", "g3_replay_stack_ranges", "g3_replay_console_digest", "g3_replay_leave"]);
    }

    static bool WorkerSupportsReplay(string runtime)
    {
        try
        {
            using var pe = new PEReader(File.OpenRead(Path.Combine(runtime, "Chrix.Worker.dll")));
            var metadata = pe.GetMetadataReader();
            return metadata.TypeDefinitions.Any(handle =>
            {
                var type = metadata.GetTypeDefinition(handle);
                return metadata.StringComparer.Equals(type.Namespace, "Chrix.Devices") &&
                    metadata.StringComparer.Equals(type.Name, "ReplayWorker");
            });
        }
        catch (Exception e) when (e is IOException or BadImageFormatException or InvalidOperationException or UnauthorizedAccessException)
        { return false; }
    }

    internal static bool Supports(Instance instance) => instance is
        { Architecture: "amd64", Live: true, DefaultCpus: 1, Network: false, Profile: "restricted", Share: null,
          ShareWrite: false, Forwards.Length: 0, EgressPolicy: null, DockerEngine: null, DockerIsolated: null } &&
        instance.DefaultRam >= Admission.MinGuestRamMiB && instance.DefaultRam <= MaxRamMiB;

    internal static void CheckMachine(Instance instance, LiveGrants.LaunchGrants grants)
    {
        string dir = Workspace.ExistingDir(instance.Name);
        if (!Supports(instance) || grants is not { Shares.Length: 0, Permissions.Length: 0 } ||
            AnyEntry(dir, "slots.json") || AnyEntry(dir, "storage.json") || AnyEntry(dir, Workspace.PendingLiveFile))
            throw new InvalidOperationException("incompatible replay machine configuration");
    }

    static bool AnyEntry(string dir, string leaf)
    {
        try { _ = File.GetAttributes(Path.Combine(dir, leaf)); return true; }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException) { return false; }
    }

    internal static ReplayRuntime Runtime(Instance instance, Assets assets)
    {
        if (!Installed(Program.Runtime) || !instance.RootSha.Equals(assets.RootSha, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("replay requires local default amd64 assets and a paired worker");
        string runtime = Program.Runtime;
        string worker = Path.Combine(runtime, "Chrix.Worker.exe");
        string dll = Path.Combine(runtime, "Chrix.Worker.dll");
        var cpu = X86Base.CpuId(1, 0);
        return new(instance.RootSha, assets.InitrdSha, Program.Hash(Kernel(runtime)),
            Program.Hash(Path.Combine(runtime, "chrix-device-shim.dll")), Program.Hash(worker), Program.Hash(dll),
            RuntimeInformation.FrameworkDescription, $"{cpu.Eax:x8}:{cpu.Ecx:x8}:{cpu.Edx:x8}");
    }

    static void CreateUserOnly(string path)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        using var identity = WindowsIdentity.GetCurrent();
        var sid = identity.User ?? throw new IOException("missing replay recording owner");
        var acl = new DirectorySecurity();
        acl.SetOwner(sid);
        acl.SetAccessRuleProtection(true, false);
        acl.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        new DirectoryInfo(path).Create(acl);
    }

    internal static ReplayBaseline Capture(Instance instance, string tag, CancellationToken cancel)
    {
        using var lease = Workspace.AcquireLease(instance.Name);
        instance = Workspace.Get(instance.Name, instance.Id);
        CheckMachine(instance, LiveGrants.OpenForLaunch(instance));
        var assets = Workspace.ReadAssets("amd64");
        var pins = Runtime(instance, assets);
        string final = PathFor(instance, tag);
        string root = Root(instance);
        if (!Directory.Exists(root)) CreateUserOnly(root);
        HotMachineStore.RejectLink(root);
        if (AnyEntry(root, tag)) throw new IOException("recording tag is occupied");
        string stage = Path.Combine(root, ".creating-" + Guid.NewGuid().ToString("N"));
        CreateUserOnly(stage);
        try
        {
            string source = Workspace.OverlayPath(instance.Name);
            Workspace.CheckExt4Superblock(source);
            using var disk = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read);
            CopyDisk(disk, Path.Combine(stage, BaselineDisk));
            disk.Position = 0;
            var saved = new ReplayBaseline(ReplayWire.Version, instance.Name, instance.Id, tag, instance.DefaultRam,
                instance.Lightweight, checked((ulong)(DateTime.UtcNow.Ticks - DateTime.UnixEpoch.Ticks) * 100),
                disk.Length, Convert.ToHexStringLower(SHA256.HashData(disk)), pins);
            Workspace.Write(Path.Combine(stage, BaselineFile), saved);
            Workspace.Write(Path.Combine(stage, LockFile), new { });
            cancel.ThrowIfCancellationRequested();
            Directory.Move(stage, final);
            return saved;
        }
        catch { Remove(stage); throw; }
    }

    internal static void CopyDisk(FileStream source, string destination)
    {
        using var target = new FileStream(destination, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
        DiskCopy.Copy(source, target);
        if (target.Length != source.Length) throw new IOException("short replay baseline copy");
        target.Flush(true);
    }

    internal static ReplayBaseline Baseline(Instance source, string tag)
    {
        string dir = PathFor(source, tag);
        HotMachineStore.RejectLink(Root(source));
        HotMachineStore.RejectLink(dir);
        var saved = Read<ReplayBaseline>(dir, BaselineFile);
        if (saved.Version != ReplayWire.Version || saved.Name != source.Name || saved.InstanceId != source.Id || saved.Tag != tag ||
            saved.RamMiB < Admission.MinGuestRamMiB || saved.RamMiB > MaxRamMiB || saved.DiskBytes <= 0 ||
            saved.DiskBytes > Workspace.MaxDiskBytes || saved.DiskBytes % 512 != 0 || !LiveMetadata.Digest(saved.DiskSha256) ||
            saved.EpochNs is 0 or > long.MaxValue || saved.Runtime == null || saved.Runtime.Root != source.RootSha)
            throw new InvalidDataException("invalid replay baseline binding");
        return saved;
    }

    internal static FileStream Lease(string dir)
    {
        string path = Path.Combine(dir, LockFile);
        HotMachineStore.RejectLink(dir);
        HotMachineStore.RejectLink(path);
        return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.None);
    }

    internal static bool Active(string dir)
    {
        try { using var lease = Lease(dir); return false; }
        catch (IOException e) when ((e.HResult & 0xffff) is 32 or 33) { return true; }
    }

    internal static bool CanBegin(string dir) => !AnyEntry(dir, ReadyFile) && !AnyEntry(dir, TraceFile) && !AnyEntry(dir, FailureFile);

    internal static string State(string dir)
    {
        if (!AnyEntry(dir, ReadyFile)) return Active(dir) ? "recording" : "failed";
        _ = Ready(dir);
        return "ready";
    }

    internal static ReplayLaunch? Target(Instance instance)
    {
        try
        {
            var launch = Read<ReplayLaunch>(Workspace.ExistingDir(instance.Name), TargetFile);
            return launch.Valid && launch.Playing ? launch : throw new InvalidDataException("invalid replay target binding");
        }
        catch (FileNotFoundException) { return null; }
    }

    internal static ReplayReady Ready(string dir)
    {
        var saved = Read<ReplayReady>(dir, ReadyFile);
        if (saved.Bytes <= 0 || saved.Bytes > ReplayTrace.MaxBytes || !LiveMetadata.Digest(saved.Sha256) ||
            saved.Records < 2 || saved.Position.Boundary == 0)
            throw new InvalidDataException("invalid replay trace seal");
        return saved;
    }

    internal static T Read<T>(string dir, string leaf)
    {
        string path = Path.Combine(dir, leaf);
        HotMachineStore.RejectLink(path);
        return Workspace.Read<T>(path);
    }

    internal static void Publish(string dir, string leaf, object data)
    {
        string file = Path.Combine(dir, leaf), temp = file + "." + Guid.NewGuid().ToString("N") + ".part";
        try { Workspace.Write(temp, data); File.Move(temp, file, false); }
        finally { File.Delete(temp); }
    }

    internal static void PublishReady(string dir, ReplayReady ready) => Publish(dir, ReadyFile, ready);
    internal static void PublishFailure(string dir, ReplayResult result) => Publish(dir, FailureFile, result);

    internal static ReplayResult? Result(Instance instance)
    {
        try { return Read<ReplayResult>(Workspace.ExistingDir(instance.Name), PlaybackResultFile); }
        catch (FileNotFoundException) { return null; }
    }

    internal static void Remove(string dir)
    {
        HotMachineStore.RejectLink(dir);
        foreach (var entry in Directory.EnumerateFileSystemEntries(dir))
        {
            string name = Path.GetFileName(entry);
            if (!Contents.Contains(name, StringComparer.Ordinal) && !name.EndsWith(".part", StringComparison.Ordinal))
                throw new InvalidDataException("unexpected recording file");
            HotMachineStore.RejectLink(entry);
            File.Delete(entry);
        }
        Directory.Delete(dir, false);
    }
}
