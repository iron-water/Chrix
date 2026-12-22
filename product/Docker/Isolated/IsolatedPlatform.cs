// SPDX-License-Identifier: GPL-2.0-or-later
using System.Security.Principal;
using System.Text.Json;

namespace Chrix.Product;

// These callbacks belong to chrixd's owning Machine/P1 registry, not an HTTP or user-provided driver.
// In particular, Acquire must distinguish reserved Docker placements from ordinary Machine names,
// Start/Stop must not race replacement by name, and cleanup may only delete objects with matching IDs.
internal sealed record IsolatedHostBindings(
    Func<string, string, CancellationToken, Task<IsolatedMachine>> Acquire,
    Func<IsolatedMachine, CancellationToken, Task<bool>> Running,
    Func<IsolatedMachine, CancellationToken, Task> Retire,
    Func<IsolatedMachine, string, IsolatedPort[], CancellationToken, Task<IIsolatedPublication>> Reserve,
    Func<IsolatedMachine, IsolatedNetwork[], CancellationToken, Task> ConfigureNetworks,
    Func<IsolatedMachine, string, CancellationToken, Task<string>> Capture,
    Func<IsolatedTemplate, string, string, CancellationToken, Task<IsolatedMachine>> Fork,
    Func<IsolatedTemplate, CancellationToken, Task> Drop,
    Func<IsolatedMachine, string, IsolatedMount, CancellationToken, Task<IsolatedMount>>? Bind = null,
    Func<IsolatedMachine, string, IsolatedMount[], CancellationToken, Task>? CheckBinds = null,
    Func<IsolatedMachine, string, IsolatedMount, CancellationToken, Task>? Unbind = null);
internal sealed record IsolatedAssetPins(string Arch, string Compatibility, string RuntimeScriptSha256, string ContainerdSha256,
    string RuncSha256, string NerdctlSha256, string? BuildctlSha256, string? BuildkitdSha256, string? BuildKitBridgeSha256 = null);

internal sealed class IsolatedMachinePlatform(IsolatedHostBindings host, IsolatedAssetPins pins) : IIsolatedPlatform
{
    readonly IsolatedGuest guest = new();
    static bool Pin(string? value) => value is { Length: 64 } && IsolatedValues.HexId(value);
    public async Task<IsolatedPlatformStatus> Probe(CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        if (pins.Arch is not ("amd64" or "arm64") || string.IsNullOrWhiteSpace(pins.Compatibility) ||
            !Pin(pins.RuntimeScriptSha256) || !Pin(pins.ContainerdSha256) || !Pin(pins.RuncSha256) || !Pin(pins.NerdctlSha256) ||
            (pins.BuildctlSha256 != null || pins.BuildkitdSha256 != null || pins.BuildKitBridgeSha256 != null) &&
            (!Pin(pins.BuildctlSha256) || !Pin(pins.BuildkitdSha256) || pins.BuildKitBridgeSha256 != null && !Pin(pins.BuildKitBridgeSha256)))
            throw IsolatedFault.Unavailable("isolated asset pins are incomplete");
        var machine = await Provision("probe:" + pins.Arch, pins.Arch, ct);
        string[] basePins = [pins.RuntimeScriptSha256, pins.ContainerdSha256, pins.RuncSha256, pins.NerdctlSha256];
        string runtime;
        try
        {
            var json = await Ready(machine, "containerd/EROFS", [.. basePins, "", ""], ct);
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            runtime = IsolatedValues.Text(root, "containerd", max: 256);
            if (runtime == "" || IsolatedValues.Text(root, "arch") != pins.Arch || !IsolatedValues.Flag(root, "erofs"))
                throw IsolatedFault.Unavailable("Pinned containerd snapshotter is not ready.");
        }
        finally
        {
            // Retire the verification guest before booting the optional builder.
            using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(pins.Arch == "arm64" ? 120 : 60));
            try { await Retire(machine, cleanup.Token); }
            catch (OperationCanceledException) when (cleanup.IsCancellationRequested)
            { throw IsolatedFault.Unavailable("Isolated probe cleanup exceeded its deadline."); }
        }
        string? kit = null;
        bool sessions = false;
        IsolatedMachine? sessionMachine = null;
        if (pins.BuildctlSha256 != null)
        {
            IsolatedMachine? builder = null;
            try
            {
                builder = await Provision("builder:" + pins.Arch, pins.Arch, ct);
                if (builder == machine) throw IsolatedFault.Unavailable("BuildKit must have a separate private placement.");
                string[] buildPins = [.. basePins, pins.BuildctlSha256, pins.BuildkitdSha256!];
                if (pins.BuildKitBridgeSha256 is { } bridge) buildPins = [.. buildPins, bridge];
                var build = await Ready(builder, "BuildKit worker", buildPins, ct);
                using var doc = JsonDocument.Parse(build);
                string identity = IsolatedValues.Text(doc.RootElement, "buildkit", max: 256);
                if (identity == "" || IsolatedValues.Text(doc.RootElement, "arch") != pins.Arch)
                    throw IsolatedFault.Unavailable("Pinned BuildKit is not ready.");
                kit = identity;
                sessions = pins.BuildKitBridgeSha256 != null && IsolatedValues.Flag(doc.RootElement, "buildkitSessions");
                if (sessions) sessionMachine = builder;
            }
            catch (Exception e) when (e is IOException or IsolatedFault or InvalidDataException or JsonException or OperationCanceledException)
            {
                Console.Error.WriteLine("[docker-isolated] optional builder unavailable: " + (e is IsolatedFault fault ? fault.Message : e.GetType().Name));
                if (builder != null && builder != machine)
                {
                    using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(40));
                    try { await Retire(builder, cleanup.Token); }
                    catch (Exception cleanupError) when (cleanupError is IOException or OperationCanceledException or IsolatedFault)
                    { Console.Error.WriteLine("[docker-isolated] retained failed builder for cleanup: " + cleanupError.GetType().Name); }
                }
                ct.ThrowIfCancellationRequested();
            }
        }
        using var user = WindowsIdentity.GetCurrent();
        return new(pins.Arch, runtime, kit, user.User?.Value ?? throw IsolatedFault.Unavailable(), pins.Compatibility, sessions, sessionMachine);
    }
    async Task<string> Ready(IsolatedMachine machine, string component, string[] args, CancellationToken ct)
    {
        using var ready = CancellationTokenSource.CreateLinkedTokenSource(ct);
        ready.CancelAfter(TimeSpan.FromSeconds(machine.Arch == "arm64" ? 330 : 120));
        try
        {
            while (true)
            {
                try
                {
                    var probe = await guest.Run(machine, "probe", args, ready.Token);
                    if (probe.Exit == 0) return probe.Output;
                    if (probe.Exit != 1) throw new InvalidDataException("Pinned isolated guest rejected its runtime probe.");
                }
                catch (IOException) when (!ready.IsCancellationRequested) { }
                catch (IsolatedFault e) when (e.Status == 503 && !ready.IsCancellationRequested) { }
                await Task.Delay(500, ready.Token);
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        { throw IsolatedFault.Unavailable($"Pinned {component} did not become ready."); }
    }
    public async Task<IsolatedMachine> Provision(string placement, string arch, CancellationToken ct)
    {
        if (arch != pins.Arch) throw IsolatedFault.Unavailable("installed isolated fixture does not support the requested architecture");
        return Validate(await host.Acquire(placement, arch, ct), arch);
    }
    IsolatedMachine Validate(IsolatedMachine m, string arch)
    {
        if (m.Arch != arch || m.Compatibility != pins.Compatibility || !Guid.TryParseExact(m.InstanceId, "N", out var id) || id == Guid.Empty)
            throw IsolatedFault.Unavailable("placement is not bound to the pinned isolated fixture");
        return m;
    }
    public Task<bool> Running(IsolatedMachine m, CancellationToken ct) => host.Running(Validate(m, pins.Arch), ct);
    public Task Retire(IsolatedMachine m, CancellationToken ct) => host.Retire(Validate(m, pins.Arch), ct);
    public Task<IIsolatedPublication> Reserve(IsolatedMachine m, string id, IsolatedPort[] plan, CancellationToken ct) => host.Reserve(Validate(m, pins.Arch), id, plan, ct);
    public Task ConfigureNetworks(IsolatedMachine m, IsolatedNetwork[] plan, CancellationToken ct) => host.ConfigureNetworks(Validate(m, pins.Arch), plan, ct);
    public Task<IsolatedMount> Bind(IsolatedMachine m, string id, IsolatedMount mount, CancellationToken ct) =>
        host.Bind != null && host.CheckBinds != null && host.Unbind != null ? host.Bind(Validate(m, pins.Arch), id, mount, ct) :
        throw new IsolatedFault(403, "P1 host-share admission is unavailable");
    public Task CheckBinds(IsolatedMachine m, string id, IsolatedMount[] mounts, CancellationToken ct) => mounts.Length == 0 ? Task.CompletedTask :
        (host.CheckBinds ?? throw new IsolatedFault(403, "P1 host-share admission is unavailable"))(Validate(m, pins.Arch), id, mounts, ct);
    public Task Unbind(IsolatedMachine m, string id, IsolatedMount mount, CancellationToken ct) =>
        (host.Unbind ?? throw IsolatedFault.Unavailable("P1 host-share cleanup is unavailable"))(Validate(m, pins.Arch), id, mount, ct);
    public async Task PrepareImage(IsolatedMachine m, IsolatedImage image, string verifiedOciArchive, CancellationToken ct)
    {
        Validate(m, pins.Arch);
        if (image.Arch != m.Arch || !IsolatedValues.Digest(image.Digest)) throw IsolatedFault.Unavailable("image placement mismatch");
        string name = IsolatedImages.GuestTag(image.Digest);
        var first = await guest.Run(m, "image-check", [name, image.Digest], ct);
        if (first.Exit == 0) return;
        if (first.Exit != 44) throw IsolatedFault.Unavailable("guest image inventory is unavailable");
        // The real guest tools consume OCI content; containerd unpacks using its verified read-only EROFS snapshotter.
        // This transport makes a placement-local copy. A shared read-only layer mounter may replace this platform
        // operation; CAS never shares writable snapshots or bypasses descriptor verification.
        using var tar = File.OpenRead(verifiedOciArchive);
        // Keep the original amd64 guest wire compatible with already pinned runtime overlays.
        await using (var channel = await IsolatedGuestChannel.Open(m, "load", m.Arch == "arm64" ? [m.Arch] : [], ct))
        {
            await channel.SendFile(tar, ct);
            int exit = await channel.Drain((kind, bytes) =>
            {
                if (kind == 2 && bytes.Length != 0)
                    Console.Error.WriteLine("[docker-isolated] private image import: " + System.Text.Encoding.UTF8.GetString(bytes).Replace('\r', ' ').Replace('\n', ' ').Trim());
                return Task.CompletedTask;
            }, ct);
            if (exit != 0) throw IsolatedFault.Unavailable("containerd rejected verified image archive");
        }
        if ((await guest.Run(m, "image-check", [name, image.Digest], ct)).Exit != 0) throw IsolatedFault.Unavailable("guest image digest does not match verified archive");
    }
    public Task<string> Capture(IsolatedMachine m, string label, CancellationToken ct) => host.Capture(Validate(m, pins.Arch), label, ct);
    public async Task<IsolatedMachine> Fork(IsolatedTemplate template, string placement, string arch, CancellationToken ct) =>
        Validate(await host.Fork(template, placement, arch, ct), pins.Arch);
    public Task Drop(IsolatedTemplate t, CancellationToken ct) => host.Drop(t, ct);
}
