// SPDX-License-Identifier: GPL-2.0-or-later
using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Chrix.Devices;
using Microsoft.Win32;

namespace Chrix.Product;

// These are the only fields emitted to the v1 disk envelope. LaunchGrants is
// deliberately not reachable from this graph (it contains host-only policy).
internal sealed record LiveMetadata(int Version, string Name, string InstanceId, string Tag, string Arch,
    uint Cpus, uint RamMiB, string CreatedUtc, LiveMetadata.RuntimeBinding Runtime, LiveMetadata.BankSet Banks,
    string DiskBackend, JsonElement[] Shares, LivePortCheckpoint[] Ports, LiveGrants.PermissionRef[] Grants)
{
    internal sealed record RuntimeBinding(string RootSha256, string InitrdSha256, string KernelSha256,
        string ShimSha256, uint StateFormatVersion);
    internal sealed record Bank(long Bytes, string Sha256);
    internal sealed record BankSet(Bank Disk, Bank Ram, Bank Native, Bank State);
    internal const int Current = 1, MaxBytes = 16 * 1024 * 1024;
    // Temporary banks are authenticated by a one-shot process-bound transfer.
    // A sentinel is allowed only in a private envelope, never as a content hash.
    internal static readonly string SectionSentinel = new('0', 64);
    internal const uint ShareSlot = 4, NetSlot = 5;
    internal const string MountTag = "host";
    internal static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = false, AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true, RespectNullableAnnotations = true,
        MaxDepth = 16,
    };

    static LiveMetadata() => Json.MakeReadOnly(populateMissingResolver: true);

    internal static bool Digest(string? text) => Hex(text, 64);
    static bool Hex(string? text, int digits) => text?.Length == digits && text.All(c => char.IsAsciiDigit(c) || c is >= 'a' and <= 'f');
    static InvalidDataException Invalid() => new("Invalid or unsupported live checkpoint metadata.");
    static bool NonzeroHex(string? s, int digits) => Hex(s, digits) && s!.Any(c => c != '0');

    // This initramfs exposes exactly one existing 9P tag and one /mnt mount per boot.
    // Fail closed on unrepresentable paths instead of recording a fictitious mount.
    internal static string MountArgument(LiveGrants.ShareRef share)
    {
        if (share.Slot != ShareSlot || share.MountTag != MountTag || share.Mode is not ("ro" or "rw")) throw Invalid();
        return LiveGrants.MountArgument(share);
    }

    static void Members(JsonElement obj, params string[] expected)
    {
        if (obj.ValueKind != JsonValueKind.Object || !obj.EnumerateObject().Select(p => p.Name)
            .Order(StringComparer.Ordinal).SequenceEqual(expected.Order(StringComparer.Ordinal))) throw Invalid();
    }

    internal static LiveGrants.ShareRef ShareRef(JsonElement share)
    {
        Members(share, "slot", "mountTag", "guestPath", "grantRef", "mode", "rootIdentity", "msize", "fids", "qids", "nextQid");
        var root = share.GetProperty("rootIdentity");
        Members(root, "volumeSerial", "fileId");
        string volume = root.GetProperty("volumeSerial").GetString() ?? throw Invalid();
        string id = root.GetProperty("fileId").GetString() ?? throw Invalid();
        string reference = share.GetProperty("grantRef").GetString() ?? throw Invalid();
        if (!NonzeroHex(volume, 16) || !LiveGrants.ValidId(id) || !LiveGrants.ValidId(reference) ||
            share.GetProperty("msize").GetUInt32() is < 256 or > 1048576 ||
            share.GetProperty("fids").GetArrayLength() > 1024 || share.GetProperty("qids").GetArrayLength() > 65536 ||
            !NonzeroHex(share.GetProperty("nextQid").GetString(), 16)) throw Invalid();
        var binding = new LiveGrants.ShareRef(share.GetProperty("slot").GetUInt32(),
            share.GetProperty("mountTag").GetString() ?? throw Invalid(), share.GetProperty("guestPath").GetString() ?? throw Invalid(),
            reference, share.GetProperty("mode").GetString() ?? throw Invalid(), new(volume, id));
        _ = MountArgument(binding);
        return binding;
    }

    static bool BankOk(Bank? bank, long min, long max, int alignment = 1) =>
        bank != null && bank.Bytes >= min && bank.Bytes <= max && bank.Bytes % alignment == 0 && Digest(bank.Sha256);

    internal void Validate()
    {
        if (Version != Current || Workspace.Name(Name) != Name || Workspace.Name(Tag) != Tag || !LiveGrants.ValidId(InstanceId) ||
            Arch is not ("amd64" or "arm64") || Cpus is < 1 or > 8 || RamMiB < Admission.MinGuestRamMiB ||
            RamMiB > Admission.MaxGuestRamMiBFor(Arch) || !CreatedUtc.EndsWith('Z') ||
            !DateTime.TryParseExact(CreatedUtc, ["yyyy-MM-dd'T'HH:mm:ss'Z'", "yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'"],
                CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out _) ||
            Runtime.StateFormatVersion != HotSnapshot.FormatVersion || !Digest(Runtime.RootSha256) || !Digest(Runtime.InitrdSha256) ||
            !Digest(Runtime.KernelSha256) || !Digest(Runtime.ShimSha256) || DiskBackend is not ("block-clone" or "copy" or "section-clone" or "section-copy") ||
            !BankOk(Banks.Disk, 512, Workspace.MaxDiskBytes, 512) || !BankOk(Banks.Ram, 4096, ((long)RamMiB << 20) - 4096, 4096) ||
            !BankOk(Banks.Native, LiveWire.KernelBytes, LiveWire.KernelBytes) || !BankOk(Banks.State, 1, LiveWire.MaxSnapshotBytes) ||
            Shares.Length > 1 || Ports.Length > 256 || Grants.Length > LiveGrants.MaxPermissions) throw Invalid();
        bool sections = DiskBackend is "section-clone" or "section-copy";
        if ((Banks.Disk.Sha256 == SectionSentinel) != sections || (Banks.Ram.Sha256 == SectionSentinel) != sections ||
            (Banks.Native.Sha256 == SectionSentinel) != sections || Banks.State.Sha256 == SectionSentinel) throw Invalid();
        foreach (var share in Shares) _ = ShareRef(share); // NinePShare.RestoreLive validates the full FID/QID graph before use.
        var keys = new HashSet<(string, string, int)>();
        foreach (var p in Ports)
        {
            if (p == null || p.Protocol is not ("tcp" or "udp") || p.HostPort is < 1 or > 65535 || p.GuestPort is < 1 or > 65535 ||
                !IPAddress.TryParse(p.HostAddress, out var ip) || ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork ||
                ip.ToString() != p.HostAddress || ip.GetAddressBytes()[0] is 0 or >= 224 || !keys.Add((p.Protocol, p.HostAddress, p.HostPort))) throw Invalid();
        }
        var refs = new HashSet<string>(Shares.Select(s => ShareRef(s).GrantRef), StringComparer.Ordinal);
        foreach (var g in Grants)
            if (g == null || g.Kind is not ("hostCommands" or "egress" or "sharedMemory" or "compute") ||
                !LiveGrants.ValidId(g.GrantRef) || !refs.Add(g.GrantRef)) throw Invalid();
    }

    internal static bool HasNetwork(HotSnapshotData data) => data.Devices.Any(x => x.Slot == NetSlot && x.DeviceId == 1);

    internal static void CheckDevices(HotSnapshotData data, int shares, int ports, bool dockerShareCarrier = false)
    {
        var p9 = data.Devices.Where(x => x.DeviceId == 9).ToArray();
        // A Docker placement keeps an empty 9P carrier without data grants. Active exports prevent capture.
        if (dockerShareCarrier && shares != 0 || p9.Length != shares + (dockerShareCarrier ? 1 : 0) || data.Devices.Any(d => (d.DeviceId == 9) != (d.Slot == ShareSlot) ||
              (d.DeviceId == 1) != (d.Slot == NetSlot)) || ports != 0 && !HasNetwork(data)) throw Invalid();
    }

    // Authenticate raw bytes before parsing. The scoped digest also binds the actual
    // host MachineGuid and current Windows owner, not a caller/metadata-claimed host ID.
    internal static byte[] SealDigest(byte[] raw)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Live machine identity requires Windows.");
        using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography", writable: false);
        if (!Guid.TryParse(key?.GetValue("MachineGuid") as string, out var host) || host == Guid.Empty) throw Invalid();
        using var identity = WindowsIdentity.GetCurrent();
        string sid = identity.User?.Value ?? throw Invalid();
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData(Encoding.ASCII.GetBytes($"chrix-live-checkpoint-v1\0{host:N}\0{sid}\0"));
        hash.AppendData(raw);
        return [1, .. hash.GetHashAndReset()]; // Distinct from the unscoped legacy 32-byte seal payload.
    }
}

// In-memory restore authority is constructed by Workspace/Branching from a sealed
// checkpoint plus freshly verified local policy. It is not serialized or passed to a worker.
internal sealed record LiveRestore(LiveOrigin Origin, HotMachineRecord Record, string Directory,
    byte[] StateBytes, bool Network);
internal sealed record LiveTicket(string InstanceId, LiveOrigin Origin, DateTime PublishByUtc);

internal sealed class LiveResources(Instance machine, LiveGrants.LaunchGrants grants, LiveRestore? restore)
{
    internal readonly Instance Machine = machine;
    internal readonly LiveGrants.LaunchGrants Grants = grants;
    internal readonly LiveRestore? Restore = restore;
    internal LiveTicket? Pending { get; init; }
    internal readonly SemaphoreSlim Gate = new(1, 1); // serializes host mutations with the paused capture
    internal LiveGrants.ShareBinding? Share => Grants.Shares.SingleOrDefault();
    internal NinePShare? ShareServer { get; set; }
    internal LivePorts? Ports { get; set; }
    internal EngineRun? Engine { get; set; }
    internal IsolatedShareRun? IsolatedShares { get; set; }
    internal bool NetworkRevoked { get; set; }
    internal bool CanCapture = true;
    bool mounted;
    internal bool SharesReady => Share == null || Volatile.Read(ref mounted);
    internal void MarkMounted() => Volatile.Write(ref mounted,true);

    // Called by the owning broker under Gate and its lifetime machine lease.
    // Retire persistent references as well as the service; old images cannot revive them.
    internal void RetireGrant(string kind)
    {
        if (kind == "share" && Share is { } share)
        {
            _ = LiveGrants.RemoveShare(Machine, share.Reference.GrantRef);
            return;
        }
        string? permission = kind switch
        {
            "hostcmd" => "hostCommands", "shm" => "sharedMemory", "egress" => "egress", "compute" => "compute", _ => null,
        };
        if (permission == null || !Grants.Permissions.Any(g => g.Kind == permission)) return;
        var refs = LiveGrants.ListPermissions(Machine);
        bool removeCompute = kind == "shm" && Grants.Compute is { EnableShm: true };
        _ = LiveGrants.BindPermissions(Machine, refs.Where(g => g.Kind != permission && (!removeCompute || g.Kind != "compute")).ToArray());
    }

    internal void Validate()
    {
        if (Grants.Shares.Length > 1) throw new InvalidDataException("This runtime exposes only one 9P device.");
        if (Share is { } share) _ = LiveMetadata.MountArgument(share.Reference);
        if (Restore is not { } saved) return;
        var from = saved.Record.Metadata;
        var shares = from?.Shares ?? [];
        if (shares.Length != Grants.Shares.Length || saved.Network != Machine.Network)
            throw new InvalidDataException("Live resource topology has changed.");
        if (Share is { } binding)
        {
            var old = LiveMetadata.ShareRef(shares[0]);
            var cur = binding.Reference;
            if (cur.GrantRef == old.GrantRef || cur.Slot != old.Slot || cur.MountTag != old.MountTag || cur.GuestPath != old.GuestPath ||
                cur.RootIdentity != old.RootIdentity || old.Mode == "ro" && cur.Mode != "ro")
                throw new InvalidDataException("Live share binding changed.");
        }
        // Revoked strict egress must never be restored as unrestricted Slirp.
        if ((from?.Grants.Any(g => g.Kind == "egress") ?? false) && Grants.Egress == null)
            throw new UnauthorizedAccessException("Captured egress constraints are no longer available.");
    }

    internal (JsonElement[] Shares, LivePortCheckpoint[] Ports, LiveGrants.PermissionRef[] Grants) Capture(HotSnapshotData data)
    {
        if (!CanCapture || !SharesReady || Machine.DockerEngine != null && (Engine == null || Engine.HasExports) ||
            Machine.DockerIsolated != null && (IsolatedShares == null || IsolatedShares.HasExports))
            throw new InvalidDataException("Host resources are not in a capturable state.");
        var current = LiveGrants.OpenForLaunch(Machine);
        if (Grants.Egress != null && !Grants.Permissions.Any(g => g.Kind == "egress" && current.Permissions.Contains(g)))
            throw new UnauthorizedAccessException("active strict egress policy is no longer authorized");
        JsonElement[] shares = [];
        if (Share is { } share)
        {
            var r = share.Reference;
            if (!current.Shares.Any(s => s.Reference == r) || ShareServer == null)
                throw new UnauthorizedAccessException("9P authorization was retired.");
            var value = ShareServer.CaptureLive(r.GrantRef, r.Slot, r.MountTag, r.GuestPath);
            if (LiveMetadata.ShareRef(value) != r) throw new InvalidDataException("Captured 9P identity does not match the active binding.");
            shares = [value];
        }
        bool network = LiveMetadata.HasNetwork(data);
        if (network != Machine.Network || network && (NetworkRevoked || Ports == null || !Ports.IsActive))
            throw new InvalidDataException("Cannot capture a retired or unmanaged network generation.");
        var ports = Ports?.Capture() ?? [];
        LiveMetadata.CheckDevices(data, shares.Length, ports.Length, Machine.DockerEngine != null || Machine.DockerIsolated != null);
        return (shares, ports, Grants.Permissions.Intersect(current.Permissions).ToArray());
    }
}
