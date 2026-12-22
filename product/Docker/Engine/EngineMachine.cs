// SPDX-License-Identifier: GPL-2.0-or-later
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Chrix.Product;

// Explicitly provisioned host data, never derived from Docker HTTP or guest output.
internal sealed record EngineHostPort(string Protocol, int HostPort);
internal sealed record EngineApproval(string HostPath, string Mode);
internal sealed record EngineProfile(string Manifest, string ManifestSha256, string Kernel, string KernelSha256,
    string BuildId, EngineHostPort[] PortPolicy, bool Rebind = true, string Architecture = "amd64")
{
    internal EngineProfile Child() => this with { PortPolicy = [], Rebind = false };
    internal bool Permits(EnginePort p, LivePortCheckpoint actual) => p.Protocol == actual.Protocol && p.HostIp == "127.0.0.1" &&
        actual.HostAddress == p.HostIp && p.GuestPort == actual.GuestPort && p.GuestPort is >= 49152 and <= 65535 &&
        (p.HostPort == 0 ? actual.HostPort is >= 49152 and <= 65535 : actual.HostPort == p.HostPort) &&
        PortPolicy.Any(policy => policy.Protocol == actual.Protocol && (policy.HostPort == 0 ? p.HostPort == 0 : policy.HostPort == actual.HostPort));

    internal Assets Assets()
    {
        using var manifest = EngineAssetIdentity.ReadPinned(Manifest, ManifestSha256);
        var assets = manifest.RootElement.Deserialize<Assets>() ?? throw new IOException("invalid Docker fixture manifest");
        if (assets.Version != 1 || Architecture is not ("amd64" or "arm64") || assets.Architecture != Architecture || assets.ForeignAbis ||
            new[] { assets.RootSha, assets.InitrdSha, assets.BlankSha, KernelSha256 }.Any(d => !LiveMetadata.Digest(d)))
            throw new IOException("invalid Docker fixture identity");
        foreach (string file in new[] { assets.Root, assets.Initrd, assets.Blank }) _ = FilePath(file);
        return assets;
    }
    internal string FilePath(string name)
    {
        if (!Path.IsPathFullyQualified(Manifest) || string.IsNullOrEmpty(name) || name != Path.GetFileName(name) ||
            name.Contains(':') || name is "." or "..") throw new IOException("invalid Docker fixture filename");
        string file = Path.Combine(Path.GetDirectoryName(Manifest)!, name);
        for (string? p = file; p != null; p = Path.GetDirectoryName(p)) HotMachineStore.RejectLink(p);
        return file;
    }

    internal void Validate(Instance x)
    {
        if (!x.Live || Architecture is not ("amd64" or "arm64") || x.Architecture != Architecture || !x.Network || x.Profile != "restricted" || x.Lightweight ||
            x.Share != null || x.ShareWrite || x.Forwards.Length != 0 || x.EgressPolicy != null ||
            !Path.IsPathFullyQualified(Kernel) || BuildId is not { Length: 12 } || PortPolicy is not { Length: <= 128 } ||
            PortPolicy.Any(p => p == null || p.Protocol is not ("tcp" or "udp") || p.HostPort != 0 && p.HostPort is < 1024 or > 65535) ||
            PortPolicy.Distinct().Count() != PortPolicy.Length)
            throw new IOException("invalid or revoked Docker engine registration");
    }
}

internal static class EngineMachine
{
    internal static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };
    sealed record Config(string Name, string Manifest, string ManifestSha256, string Provenance, string ProvenanceSha256,
        string Kernel, uint RamMiB = 1024, uint Cpus = 2, EngineHostPort[]? Ports = null, EngineApproval[]? Shares = null,
        string Architecture = "amd64");

    internal static bool TryRun(string[] args, out int exit)
    {
        exit = 0;
        if (args is not ["engine", ..]) return false;
        if (!OperatingSystem.IsWindows() || HostCapabilities.QueryElevation().Elevated)
            throw new UnauthorizedAccessException("Docker Engine setup requires a non-elevated Windows owner");
        if (args is ["engine", "provision", var file, "--confirm"])
            Console.WriteLine(JsonSerializer.Serialize(Provision(file), Json));
        else if (args is ["engine", "revoke-share", var name, var reference, "--confirm"])
        {
            var machine = Workspace.Get(name);
            if (machine.DockerEngine == null || !LiveGrants.ValidId(reference)) throw new ArgumentException("invalid Engine share reference");
            if (Workspace.IsIdle(name))
            {
                using var lease = Workspace.AcquireLease(name);
                _ = Workspace.Get(name, machine.Id);
                if (!LiveGrants.RevokeEngineShare(machine, reference)) throw new IOException("Engine share approval not found");
            }
            else if (Workspace.Call(name, new("engine-share-revoke", machine.Id, reference), expectedId: machine.Id).Exit != 0)
                throw new IOException("Engine share revocation was not acknowledged");
        }
        else throw new ArgumentException("engine provision CONFIG.json --confirm | engine revoke-share NAME REF --confirm");
        return true;
    }

    static object Provision(string path)
    {
        // This entrypoint is intentionally local-only, not cli.invoke or Machine RPC. All
        // paths and grants are affirmatively selected once; no Docker client can add one.
        using var input = File.OpenRead(path);
        if (input.Length is < 2 or > 65536) throw new IOException("invalid Docker Engine configuration size");
        var cfg = JsonSerializer.Deserialize<Config>(input, Json) ?? throw new IOException("empty Docker Engine configuration");
        string name = Workspace.Name(cfg.Name);
        if (cfg.Architecture is not ("amd64" or "arm64")) throw new ArgumentException("unsupported Docker Engine guest architecture");
        if (cfg.Cpus is < 1 or > 8 || cfg.RamMiB < 512 || cfg.RamMiB > Admission.MaxGuestRamMiBFor(cfg.Architecture))
            throw new ArgumentException("Docker Engine CPU or memory is outside the supported range");
        if (cfg.Shares is { Length: > 16 }) throw new ArgumentException("too many Engine share approvals");
        string Absolute(string value) => Path.IsPathFullyQualified(value) ? Path.GetFullPath(value) : throw new ArgumentException("expected absolute fixture paths");
        string manifest = Absolute(cfg.Manifest), kernel = Absolute(cfg.Kernel);
        if (new[] { cfg.ManifestSha256, cfg.ProvenanceSha256 }.Any(p => !LiveMetadata.Digest(p)))
            throw new ArgumentException("independent lowercase manifest and provenance SHA-256 pins are required");
        var verified = EngineAssetIdentity.Verify(manifest, cfg.ManifestSha256, Absolute(cfg.Provenance), cfg.ProvenanceSha256,
            kernel, cfg.Architecture, cfg.Cpus);
        var profile = new EngineProfile(manifest, verified.ManifestSha256, kernel, verified.KernelSha256, verified.BuildId, cfg.Ports ?? [],
            Architecture: cfg.Architecture);
        var assets = profile.Assets();
        var machine = Workspace.New(name, assets.RootSha, "restricted", null, false, []) with
        { Architecture = profile.Architecture, Network = true, Live = true, DefaultRam = cfg.RamMiB, DefaultCpus = cfg.Cpus, DockerEngine = profile };
        profile.Validate(machine);
        string final = Workspace.Dir(name), stage = Workspace.Stage(final);
        string[] grants = [];
        bool published = false;
        try
        {
            string disk = Path.Combine(stage, "overlay.ext4");
            using (var src = File.OpenRead(profile.FilePath(assets.Blank)))
            {
                if (src.Length is <= 0 or > Workspace.MaxDiskBytes || src.Length % 512 != 0 ||
                    Convert.ToHexStringLower(SHA256.HashData(src)) != verified.OverlaySha256)
                    throw new IOException("Docker ext4 template is invalid or exceeds the 4 GiB live disk limit");
                src.Position = 0;
                using var dst = new FileStream(disk, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
                DiskCopy.Copy(src, dst);
                if (dst.Length != src.Length) throw new IOException("short Docker persistent disk copy");
                dst.Flush(true);
            }
            Workspace.CheckExt4Superblock(disk);
            Workspace.Write(Path.Combine(stage, "environment.json"), machine);
            // The owner-scoped approval store is updated atomically before making the new
            // registration visible. An occupied name cannot have its grants replaced.
            grants = LiveGrants.InstallEngineShares(machine, cfg.Shares ?? []);
            Directory.Move(stage, final);
            published = true;
            return new { name, instanceId = machine.Id, buildId = profile.BuildId, shareRefs = grants };
        }
        finally
        {
            if (!published)
            {
                try { if (grants.Length != 0) LiveGrants.Forget(machine); }
                finally { Workspace.RemoveStage(stage); }
            }
        }
    }
}
