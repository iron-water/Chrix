// SPDX-License-Identifier: GPL-2.0-or-later
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Chrix.Product;

internal sealed record IsolatedPortPolicy(string Protocol, int HostPort);

internal sealed record IsolatedPlacement(string Scope, string Key, string Compatibility, string Manifest, string ManifestSha256,
    string Kernel, string KernelSha256, IsolatedPortPolicy[] Ports, bool CanBind, string Architecture = "amd64")
{
    internal IsolatedPlacement Child() => this with { Ports = [], CanBind = false };
    internal bool Permits(IsolatedPort plan, int resolved) => plan.HostIp == "127.0.0.1" &&
        plan.Protocol is "tcp" or "udp" && plan.ContainerPort is >= 1 and <= 65535 && plan.GuestPort is >= 1 and <= 65535 &&
        resolved is >= 1024 and <= 65535 && Ports.Any(p => p.Protocol == plan.Protocol &&
            (p.HostPort == 0 ? plan.HostPort == 0 : p.HostPort == plan.HostPort && resolved == plan.HostPort));

    internal Assets Assets()
    {
        using var document = EngineAssetIdentity.ReadPinned(Manifest, ManifestSha256);
        var assets = document.RootElement.Deserialize<Assets>() ?? throw new InvalidDataException("Invalid isolated fixture manifest.");
        if (assets.Version != 1 || Architecture is not ("amd64" or "arm64") || assets.Architecture != Architecture || assets.ForeignAbis ||
            new[] { assets.RootSha, assets.InitrdSha, assets.BlankSha }.Any(d => !LiveMetadata.Digest(d)))
            throw new InvalidDataException("Invalid isolated fixture identity.");
        foreach (string file in new[] { assets.Root, assets.Initrd, assets.Blank }) _ = FilePath(file);
        return assets;
    }

    internal string FilePath(string name)
    {
        if (!Path.IsPathFullyQualified(Manifest) || string.IsNullOrEmpty(name) || name != Path.GetFileName(name) ||
            name.Contains(':') || name is "." or "..") throw new InvalidDataException("Invalid isolated fixture filename.");
        string file = Path.Combine(Path.GetDirectoryName(Manifest)!, name);
        for (string? p = file; p != null; p = Path.GetDirectoryName(p)) HotMachineStore.RejectLink(p);
        return file;
    }

    internal void Validate(Instance machine)
    {
        if (!machine.Live || Architecture is not ("amd64" or "arm64") || machine.Architecture != Architecture ||
            machine.Profile != "restricted" || machine.Lightweight || !machine.Network ||
            machine.Share != null || machine.ShareWrite || machine.Forwards.Length != 0 || machine.EgressPolicy != null ||
            machine.DockerEngine != null || !Path.IsPathFullyQualified(Kernel) || !LiveMetadata.Digest(KernelSha256) ||
            !LiveMetadata.Digest(Scope) || !LiveMetadata.Digest(Compatibility) || !IsolatedBootstrap.ValidPorts(Ports))
            throw new InvalidDataException("Invalid isolated Docker placement.");
    }
}

internal static class IsolatedBootstrap
{
    sealed record Fixture(string Provenance, string ProvenanceSha256, string Manifest, string ManifestSha256, string Kernel,
        string KernelSha256, string BuildId, string? BuilderManifest = null, string? BuilderManifestSha256 = null,
        uint RamMiB = 512, uint Cpus = 2, string[]? Registries = null, string[]? RegistryRedirectHosts = null,
        string[]? TemplateImages = null, string[]? RyukImages = null, EngineApproval[]? Shares = null,
        IsolatedPortPolicy[]? Ports = null, string? PipeSuffix = null, string Architecture = "amd64");
    sealed record Verified(Fixture Fixture, IsolatedPlacement Runtime, IsolatedPlacement? Builder, IsolatedAssetPins Pins);
    internal static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };

    internal static bool TryRun(string[] args, out int exit)
    {
        exit = 0;
        if (args is not ["isolated", ..]) return false;
        if (args is not ["isolated", "verify", var file]) throw new ArgumentException("isolated verify CONFIG.json");
        var verified = Verify(file);
        Console.WriteLine(JsonSerializer.Serialize(new { arch = verified.Pins.Arch, verified.Fixture.BuildId,
            verified.Runtime.ManifestSha256, verified.Runtime.KernelSha256, verified.Runtime.Compatibility,
            builderAssets = verified.Builder?.ManifestSha256 }, Json));
        return true;
    }

    internal static IsolatedOptions Options(string configPath)
    {
        var verified = Verify(configPath);
        var f = verified.Fixture;
        var host = new IsolatedDaemonHost(verified.Runtime, verified.Builder, f.RamMiB, f.Cpus, f.Shares ?? []);
        return new(new IsolatedMachinePlatform(host.Bindings(), verified.Pins), Workspace.Home, f.Registries ?? [], f.RegistryRedirectHosts ?? [],
            (f.TemplateImages ?? []).ToHashSet(StringComparer.Ordinal), (f.RyukImages ?? []).ToHashSet(StringComparer.Ordinal), f.PipeSuffix)
        { StartupTimeout = TimeSpan.FromMinutes(f.Architecture == "arm64" ? 14 : 8) };
    }

    static Verified Verify(string path)
    {
        string full = Path.GetFullPath(path);
        for (string? p = full; p != null; p = Path.GetDirectoryName(p)) HotMachineStore.RejectLink(p);
        using var input = File.OpenRead(full);
        if (input.Length is < 2 or > 65536) throw new InvalidDataException("Invalid isolated configuration size.");
        byte[] raw = new byte[input.Length];
        input.ReadExactly(raw);
        var f = JsonSerializer.Deserialize<Fixture>(raw, Json) ?? throw new InvalidDataException("Missing isolated configuration.");
        static string Absolute(string path) => Path.IsPathFullyQualified(path) ? Path.GetFullPath(path) : throw new ArgumentException("Expected an absolute fixture path.");
        if (f.Architecture is not ("amd64" or "arm64") || f.Cpus is < 1 or > 8 || f.RamMiB < 512 ||
            f.RamMiB > Admission.MaxGuestRamMiBFor(f.Architecture) ||
            f.BuildId is not { Length: 12 } || !f.BuildId.All(c => char.IsAsciiHexDigitLower(c)) || !ValidPorts(f.Ports ?? []) ||
            f.Shares is { Length: > LiveGrants.MaxShares } || (f.BuilderManifest == null) != (f.BuilderManifestSha256 == null))
            throw new ArgumentException("Invalid isolated fixture configuration.");
        if (f.PipeSuffix != null && (f.PipeSuffix.Length is < 8 or > 32 || f.PipeSuffix.Any(c => !char.IsAsciiLetterOrDigit(c))))
            throw new ArgumentException("Invalid isolated test pipe suffix.");
        var templates = f.TemplateImages ?? [];
        var ryuk = f.RyukImages ?? [];
        if (templates.Concat(ryuk).Any(d => d == null || !IsolatedValues.Digest(d)) || templates.Intersect(ryuk, StringComparer.Ordinal).Any())
            throw new ArgumentException("Expected disjoint immutable template and Ryuk digests.");
        using var provenance = EngineAssetIdentity.ReadPinned(Absolute(f.Provenance), f.ProvenanceSha256);
        var receipt = provenance.RootElement;
        var entries = receipt.GetProperty("contents");
        var pins = receipt.GetProperty("pins");
        string Pin(JsonElement obj, string name)
        {
            string? value = obj.GetProperty(name).GetString();
            return LiveMetadata.Digest(value) ? value! : throw new InvalidDataException("Missing verified asset digest.");
        }
        if (receipt.GetProperty("arch").GetString() != f.Architecture)
            throw new InvalidDataException("Isolated fixture architecture mismatch.");
        if (f.Architecture == "arm64" && (Pin(receipt, "kernelSha256") != f.KernelSha256 || receipt.GetProperty("buildId").GetString() != f.BuildId))
            throw new InvalidDataException("ARM64 isolated kernel differs from the pinned runtime provenance.");
        string kernel = Absolute(f.Kernel);
        EngineAssetIdentity.VerifyKernel(kernel, f.KernelSha256, f.Architecture, f.Cpus);
        string scope = Sha(raw);
        string identity = f.BuildId + f.KernelSha256 + f.ManifestSha256 + f.ProvenanceSha256;
        // Keep existing amd64 template keys readable; ARM64 has its own compatibility domain.
        string compatibility = Sha(Encoding.ASCII.GetBytes(f.Architecture == "amd64" ? identity : f.Architecture + ":" + identity));
        IsolatedPlacement CheckPlacement(string kind, string manifest, string digest, IsolatedPortPolicy[] ports, bool bind)
        {
            var entry = entries.GetProperty(kind);
            if (Pin(entry, "manifestSha256") != digest) throw new InvalidDataException("Isolated manifest pin differs from the fixture provenance.");
            var placement = new IsolatedPlacement(scope, "", compatibility, Absolute(manifest), digest, kernel, f.KernelSha256, ports, bind, f.Architecture);
            var assets = placement.Assets();
            if (assets.BlankSha != Pin(entry, "diskSha256")) throw new InvalidDataException("Isolated overlay pin differs from the fixture provenance.");
            CheckFile(placement.FilePath(assets.Root), assets.RootSha);
            string initrd = placement.FilePath(assets.Initrd);
            CheckFile(initrd, assets.InitrdSha);
            EngineAssetIdentity.VerifyGuestInitrd(initrd, f.Architecture);
            CheckFile(placement.FilePath(assets.Blank), assets.BlankSha, Workspace.MaxDiskBytes);
            return placement;
        }
        var runtime = CheckPlacement("runtime", f.Manifest, f.ManifestSha256, f.Ports ?? [], (f.Shares?.Length ?? 0) != 0);
        var builder = f.BuilderManifest == null ? null : CheckPlacement("builder", f.BuilderManifest, f.BuilderManifestSha256!, [], false);
        string script = Pin(entries.GetProperty("runtime"), "runtimeScriptSha256");
        if (builder != null && Pin(entries.GetProperty("builder"), "runtimeScriptSha256") != script)
            throw new InvalidDataException("Runtime and builder script pins differ.");
        return new(f, runtime, builder, new(f.Architecture, compatibility, script, Pin(pins, "containerd"),
            Pin(pins, "runc"), Pin(pins, "nerdctl"), builder == null ? null : Pin(pins, "buildctl"), builder == null ? null : Pin(pins, "buildkitd"),
            builder != null && pins.TryGetProperty("chrix-buildkit-bridge", out _) ? Pin(pins, "chrix-buildkit-bridge") : null));
    }

    internal static bool ValidPorts(IsolatedPortPolicy[]? ports) => ports is { Length: <= 128 } &&
        ports.All(p => p != null && p.Protocol is "tcp" or "udp" && (p.HostPort == 0 || p.HostPort is >= 1024 and <= 65535)) &&
        ports.Distinct().Count() == ports.Length;
    internal static string Sha(ReadOnlySpan<byte> raw) => Convert.ToHexStringLower(SHA256.HashData(raw));

    static void CheckFile(string path, string pin, long max = long.MaxValue)
    {
        for (string? p = path; p != null; p = Path.GetDirectoryName(p)) HotMachineStore.RejectLink(p);
        using var s = File.OpenRead(path);
        if (!LiveMetadata.Digest(pin) || s.Length <= 0 || s.Length > max || Convert.ToHexStringLower(SHA256.HashData(s)) != pin)
            throw new InvalidDataException("Isolated fixture asset digest or size mismatch.");
    }
}

internal sealed partial class IsolatedDaemonHost(IsolatedPlacement runtime, IsolatedPlacement? builder,
    uint ramMiB, uint cpus, EngineApproval[] approvals)
{
    readonly SemaphoreSlim gate = new(1, 1);
    internal IsolatedHostBindings Bindings() => new(Acquire, Running, Retire, Reserve, ConfigureNetworks, Capture, Fork, Drop, Bind, CheckBinds, Unbind);

    string PlacementName(string key, string role) => "iso-" + role + "-" +
        IsolatedBootstrap.Sha(Encoding.UTF8.GetBytes(runtime.Scope + "\0" + key))[..24];

    async Task<IsolatedMachine> Acquire(string key, string arch, CancellationToken ct)
    {
        if (arch != runtime.Architecture) throw IsolatedFault.Unavailable("No isolated fixture for this architecture.");
        bool isBuilder = key.StartsWith("builder:", StringComparison.Ordinal);
        bool isProbe = key.StartsWith("probe:", StringComparison.Ordinal);
        var profile = (isBuilder ? builder ?? throw IsolatedFault.Unavailable("No pinned builder fixture.") : isProbe ? runtime.Child() : runtime) with { Key = key };
        string name = PlacementName(key, isBuilder ? "bld" : isProbe ? "prb" : "run");
        await gate.WaitAsync(ct);
        try
        {
            var existing = Directory.Exists(Workspace.Dir(name));
            var instance = await Task.Run(() => existing ? Workspace.Get(name) : Provision(name, profile, ct), ct);
            if (instance.DockerIsolated is not { } installed || installed.Key != key || installed.Scope != profile.Scope ||
                installed.ManifestSha256 != profile.ManifestSha256 || installed.Architecture != profile.Architecture ||
                installed.KernelSha256 != profile.KernelSha256 || installed.Compatibility != profile.Compatibility)
                throw IsolatedFault.Unavailable("Isolated placement ownership mismatch.");
            installed.Validate(instance);
            var binding = Connect(instance);
            try
            {
                if (!await Running(binding, ct)) await Start(instance, ct);
                await WaitRuntime(instance, isBuilder, ct);
                return binding;
            }
            catch
            {
                if (!existing)
                {
                    using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(35));
                    try { await RetireCore(binding, cleanup.Token); }
                    catch (Exception e) when (e is IsolatedFault or IOException or OperationCanceledException or UnauthorizedAccessException)
                    { Console.Error.WriteLine("[docker-isolated] retained failed placement for cleanup: " + e.GetType().Name); }
                }
                throw;
            }
        }
        finally { gate.Release(); }
    }

    static async Task Start(Instance instance, CancellationToken ct)
    {
        try { await Task.Run(() => LiveCli.StartDetached(instance, null, ct), ct); }
        catch (IOException) when (!ct.IsCancellationRequested && Workspace.IsIdle(instance.Name))
        {
            // A failed boot has already retired its exact worker job. Retry the same instance once.
            _ = Workspace.Get(instance.Name, instance.Id);
            await Task.Run(() => LiveCli.StartDetached(instance, null, ct), ct);
        }
    }

    async Task WaitRuntime(Instance instance, bool isBuilder, CancellationToken ct)
    {
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(ct);
        budget.CancelAfter(TimeSpan.FromSeconds(isBuilder ? 180 : 120));
        string service = isBuilder ? "isolated-buildkit.service" : "isolated-runtime.service";
        var command = GuestProgram.Pack("/usr/bin/systemctl", ["is-active", "--quiet", service], "/", [], 10);
        try
        {
            while (true)
            {
                try
                {
                    var result = await Request(instance, command, budget.Token);
                    if (result.Exit == 0) return;
                }
                catch (OperationCanceledException) when (!budget.IsCancellationRequested) { }
                catch (IOException) when (!budget.IsCancellationRequested) { }
                await Task.Delay(500, budget.Token);
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        { throw IsolatedFault.Unavailable("Pinned guest runtime service did not become active."); }
    }

    static IsolatedMachine Connect(Instance instance) => new(instance.Name, instance.Id, instance.Architecture, instance.DockerIsolated!.Compatibility);

    Instance Provision(string name, IsolatedPlacement profile, CancellationToken ct)
    {
        var assets = profile.Assets();
        var machine = Workspace.New(name, assets.RootSha, "restricted", null, false, []) with
        {
            Architecture = profile.Architecture, Network = true, Live = true, DefaultRam = ramMiB, DefaultCpus = cpus,
            DockerIsolated = profile,
        };
        profile.Validate(machine);
        string final = Workspace.Dir(name), stage = Workspace.Stage(final);
        bool published = false, grants = false;
        try
        {
            string disk = Path.Combine(stage, "overlay.ext4");
            using (var src = File.OpenRead(profile.FilePath(assets.Blank)))
            {
                if (src.Length is <= 0 or > Workspace.MaxDiskBytes || src.Length % 512 != 0 ||
                    Convert.ToHexStringLower(SHA256.HashData(src)) != assets.BlankSha)
                    throw new InvalidDataException("Invalid isolated placement overlay.");
                src.Position = 0;
                ct.ThrowIfCancellationRequested();
                using var dst = new FileStream(disk, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
                DiskCopy.Copy(src, dst);
                if (dst.Length != src.Length) throw new IOException("Short isolated placement disk copy.");
                dst.Flush(true);
            }
            Workspace.CheckExt4Superblock(disk);
            Workspace.Write(Path.Combine(stage, "environment.json"), machine);
            if (profile.CanBind) grants = LiveGrants.InstallIsolatedShares(machine, approvals).Length != 0;
            ct.ThrowIfCancellationRequested();
            Directory.Move(stage, final);
            published = true;
            return machine;
        }
        finally
        {
            if (!published)
            {
                try { if (grants) LiveGrants.Forget(machine); }
                finally { Workspace.RemoveStage(stage); }
            }
        }
    }

    Instance Bound(IsolatedMachine machine)
    {
        var instance = Workspace.Get(machine.Name, machine.InstanceId);
        var placement = instance.DockerIsolated;
        if (placement == null || placement.Scope != runtime.Scope || placement.Compatibility != machine.Compatibility ||
            instance.Architecture != machine.Arch || placement.Architecture != runtime.Architecture ||
            placement.KernelSha256 != runtime.KernelSha256 || placement.Compatibility != runtime.Compatibility ||
            (placement.ManifestSha256 != runtime.ManifestSha256 && placement.ManifestSha256 != builder?.ManifestSha256))
            throw IsolatedFault.Unavailable("Isolated placement ownership mismatch.");
        placement.Validate(instance);
        return instance;
    }

    async Task<bool> Running(IsolatedMachine machine, CancellationToken ct)
    {
        try
        {
            var instance = Bound(machine);
            if (Workspace.IsIdle(instance.Name)) return false;
            var result = await Request(instance, new("live-status", "status", Timeout: 2), ct);
            if (result.Exit != 0) return false;
            using var status = JsonDocument.Parse(Convert.FromBase64String(result.Base64));
            var value = status.RootElement;
            return value.GetProperty("instanceId").ValueEquals(instance.Id) && value.GetProperty("running").GetBoolean();
        }
        catch (Exception e) when (e is IOException or TimeoutException or JsonException or FormatException || e is OperationCanceledException && !ct.IsCancellationRequested)
        { return false; }
    }

    async Task Retire(IsolatedMachine machine, CancellationToken ct)
    {
        await gate.WaitAsync(ct);
        try { await RetireCore(machine, ct); }
        finally { gate.Release(); }
    }

    async Task RetireCore(IsolatedMachine machine, CancellationToken ct)
    {
        Instance instance;
        try { instance = Bound(machine); }
        catch (FileNotFoundException) { return; }
        catch (DirectoryNotFoundException) { return; }
        if (!Workspace.IsIdle(instance.Name))
        {
            bool arm64 = instance.Architecture == "arm64";
            using var grace = CancellationTokenSource.CreateLinkedTokenSource(ct);
            grace.CancelAfter(TimeSpan.FromSeconds(arm64 ? 105 : 30));
            try
            {
                // Shutdown can close the control stream before the acknowledgement.
                // Only the released instance lease proves the worker has retired.
                try { _ = await Request(instance, new("shutdown", "poweroff", Timeout: arm64 ? 35 : 10), grace.Token); }
                catch (Exception e) when (e is IOException or OperationCanceledException && !grace.IsCancellationRequested) { }
                while (!Workspace.IsIdle(instance.Name)) await Task.Delay(100, grace.Token);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            { throw IsolatedFault.Unavailable("Isolated guest did not retire before the shutdown deadline."); }
        }
        string dir = Workspace.ExistingDir(instance.Name);
        string tomb = Path.Combine(Workspace.Home, ".deleting-" + Guid.NewGuid().ToString("N"));
        string metadata = Path.Combine(dir, "environment.json"), retired = Path.Combine(dir, ".retired.json");
        using (Workspace.AcquireLease(instance.Name))
        {
            _ = Bound(machine);
            File.Move(metadata, retired);
        }
        try { Directory.Move(dir, tomb); }
        catch { File.Move(retired, metadata); throw; }
        LiveGrants.Forget(instance);
        DeleteOwned(tomb);
    }

    static void DeleteOwned(string directory)
    {
        HotMachineStore.RejectLink(directory);
        foreach (var path in Directory.EnumerateFileSystemEntries(directory))
        {
            HotMachineStore.RejectLink(path);
            if (Directory.Exists(path)) DeleteOwned(path);
            else File.Delete(path);
        }
        Directory.Delete(directory);
    }

    static async Task<Outcome> Request(Instance instance, Operation op, CancellationToken ct)
    {
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(ct);
        budget.CancelAfter(TimeSpan.FromSeconds(op.Timeout + 1));
        return await Control.Request(Workspace.Pipe(instance), op, budget.Token);
    }

    async Task<IIsolatedPublication> Reserve(IsolatedMachine machine, string containerId, IsolatedPort[] plan, CancellationToken ct)
    {
        if (!IsolatedValues.HexId(containerId)) throw IsolatedFault.Bad("Invalid publication owner.");
        var instance = Bound(machine);
        string lease = Guid.NewGuid().ToString("N");
        var payload = JsonSerializer.SerializeToUtf8Bytes(new LivePorts.IsolatedPlan(lease, plan), IsolatedBootstrap.Json);
        try
        {
            var reply = await Request(instance, new("iso-ports-reserve", lease, Convert.ToBase64String(payload), 6), ct);
            if (reply.Exit != 0) throw new IsolatedFault(reply.Exit == -32005 ? 409 : 403, "Could not reserve the isolated publication.");
            var resolved = Decode<LivePorts.IsolatedReservation>(reply);
            if (resolved.LeaseId != lease || resolved.Ports.Length != plan.Length || plan.Where((p, i) =>
                resolved.Ports[i] != p with { HostPort = resolved.Ports[i].HostPort } ||
                !instance.DockerIsolated!.Permits(p, resolved.Ports[i].HostPort)).Any())
                throw IsolatedFault.Unavailable("Publication receipt does not match the port policy.");
            return new Publication(instance, lease, resolved.Ports);
        }
        catch
        {
            await BestEffort(instance, "iso-ports-abort", lease);
            throw;
        }
    }

    Task ConfigureNetworks(IsolatedMachine machine, IsolatedNetwork[] networks, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var key = Bound(machine).DockerIsolated!.Key;
        // Container-level overrides have already been admitted against the Docker network's labels.
        if (networks.Select(n => n.Subnet).Distinct(StringComparer.Ordinal).Count() != networks.Length ||
            networks.Any(n => n.Placement is not ("private-default" or "explicit") && n.Placement != key &&
                !(key.StartsWith("container:", StringComparison.Ordinal) && n.PlacementSlots != null)))
            throw IsolatedFault.Unsupported("Network is outside this isolated placement.");
        return Task.CompletedTask;
    }

    async Task<string> Capture(IsolatedMachine machine, string label, CancellationToken ct)
    {
        var source = Bound(machine);
        string env = Workspace.ExistingDir(source.Name);
        Directory.CreateDirectory(HotMachineStore.Dir(env));
        HotMachineStore.RejectLink(HotMachineStore.Dir(env));
        string marker = HotMachineStore.PrivateMarker(env, label);
        using (File.Open(marker, FileMode.CreateNew)) { }
        try
        {
            var result = await Request(source, new("live-checkpoint", label, Timeout: 100), ct);
            if (result.Exit != 0) throw IsolatedFault.Unavailable("Live checkpoint did not complete.");
            _ = HotMachineStore.Load(source, label);
            return label;
        }
        catch
        {
            DropSource(source, label);
            throw;
        }
    }

    async Task<IsolatedMachine> Fork(IsolatedTemplate template, string key, string arch, CancellationToken ct)
    {
        if (arch != runtime.Architecture || !key.StartsWith("container:", StringComparison.Ordinal))
            throw IsolatedFault.Unsupported("Template restore requires a private container placement.");
        var source = Bound(template.Source);
        string name = PlacementName(key, "restored");
        var profile = (runtime.Child() with { Key = key, Ports = runtime.Ports });
        await gate.WaitAsync(ct);
        try
        {
            await Task.Run(() => Branching.HotRestore(source.Name, template.Token, name, source.Id, fork: true,
                cancellation: ct, isolated: profile), ct);
            var child = Workspace.Get(name);
            return Connect(Bound(Connect(child)));
        }
        finally { gate.Release(); }
    }

    Task Drop(IsolatedTemplate template, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        DropSource(Bound(template.Source), template.Token);
        return Task.CompletedTask;
    }

    static void DropSource(Instance source, string label)
    {
        string env = Workspace.ExistingDir(source.Name);
        HotMachineStore.RemoveOwned(HotMachineStore.PathFor(env, label));
        File.Delete(HotMachineStore.PrivateMarker(env, label));
    }

    static T Decode<T>(Outcome result) where T : class => JsonSerializer.Deserialize<T>(Convert.FromBase64String(result.Base64), IsolatedBootstrap.Json)
        ?? throw IsolatedFault.Unavailable("Empty broker receipt.");

    static async Task BestEffort(Instance instance, string operation, string lease, string? data = null)
    {
        try { _ = await Request(instance, new(operation, lease, data, 5), CancellationToken.None); }
        catch (Exception e) when (e is IOException or TimeoutException or OperationCanceledException) { }
    }

    sealed class Publication(Instance instance, string lease, IsolatedPort[] ports) : IIsolatedPublication
    {
        bool committed, disposed;
        public IsolatedPort[] Ports { get; } = ports;
        public bool Active => committed && !disposed;

        public async Task Commit(CancellationToken ct)
        {
            if (disposed || (await Request(instance, new("iso-ports-commit", lease, Timeout: 5), ct)).Exit != 0)
                throw IsolatedFault.Unavailable("Publication activation was not acknowledged.");
            committed = true;
        }

        public async Task<IIsolatedIngressFreeze?> TryFreezeIngress(CancellationToken ct)
        {
            if (!Active) return null;
            var result = await Request(instance, new("iso-ports-freeze", lease, Timeout: 1), ct);
            return result.Exit == 0 ? new Freeze(instance, lease, Decode<LivePorts.IsolatedFence>(result).Generation) : null;
        }

        public async ValueTask DisposeAsync()
        {
            if (disposed) return;
            disposed = true;
            await BestEffort(instance, "iso-ports-abort", lease);
        }
    }

    sealed class Freeze(Instance instance, string lease, ulong generation) : IIsolatedIngressFreeze
    {
        string Wire => generation.ToString(CultureInfo.InvariantCulture);
        public async Task<bool> StillFrozen(CancellationToken ct) => (await Request(instance, new("iso-ports-check", lease, Wire, 1), ct)).Exit == 0;
        public async ValueTask DisposeAsync() => await BestEffort(instance, "iso-ports-thaw", lease, Wire);
    }
}
