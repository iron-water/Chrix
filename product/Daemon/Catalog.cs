// SPDX-License-Identifier: GPL-2.0-or-later
using System.Collections.Concurrent;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

namespace Chrix.Product;

internal static class Catalog
{
    const int InvalidParams = -32602, Unsupported = -32003, NotFound = -32004, Conflict = -32005;
    const int BootMilliseconds = 110_000, StopMilliseconds = 90_000;
    static readonly Regex CatalogKey = new(@"\A[a-zA-Z0-9][a-zA-Z0-9_.-]{0,255}\z", RegexOptions.CultureInvariant);
    static readonly Regex Id128 = new(@"\A[0-9a-f]{32}\z", RegexOptions.CultureInvariant);
    static readonly Regex Sha256 = new(@"\A[0-9a-fA-F]{64}\z", RegexOptions.CultureInvariant);
    static readonly ConcurrentDictionary<string, Boot> Owned = new(StringComparer.Ordinal);
    static readonly string[] Archs = ["amd64", "arm64"];
    static readonly Operation ReadyCall = GuestProgram.Pack("/bin/true", [], "/", [], 2);

    sealed record Machine(string Name, string InstanceId, string Arch, uint Cpus, uint RamMiB, string Image, bool Live, string State, string Revision);
    sealed record Image(string ImageId, Assets Assets)
    {
        internal object Receipt() => new { image = ImageId, arch = Assets.Architecture, label = ImageId, @default = true };
    }

    internal static Task<object> Handle(RpcCall call) => Task.Run(() => Dispatch(call), call.Cancellation);

    static object Dispatch(RpcCall call)
    {
        try
        {
            return call.Method switch
            {
                "machine.create" => Create(call),
                "machine.get" => Describe(Bound(call)),
                "machine.list" => new { machines = List().Select(Describe).ToArray() },
                "machine.configure" => Configure(call),
                "machine.start" => Start(call),
                "machine.stop" => Stop(call),
                "machine.delete" => Delete(call),
                "image.list" => ListImages(call),
                "image.get" => FindImage(call.Str("arch", "amd64"), call.Str("image")).Receipt(),
                "wayland.status" => WaylandStatus(call),
                "wayland.configure" => ConfigureWayland(call),
                _ => throw new RpcFault(Unsupported, "Unsupported catalog method."),
            };
        }
        catch (Exception e) when (StateFailure(e) || e is Win32Exception or CryptographicException)
        {
            // Do not return local paths, handles, or broker diagnostics on the wire.
            throw new RpcFault(Conflict, "Machine state or installed assets are busy, invalid or inaccessible.");
        }
    }

    static bool StateFailure(Exception e) => e is IOException or UnauthorizedAccessException or InvalidDataException or JsonException;
    static bool IsId(string? id) => id is { Length: 32 } && Id128.IsMatch(id) && id.Any(c => c != '0');
    static bool IsDigest(string? digest) => digest is { Length: 64 } && Sha256.IsMatch(digest);

    static FileAttributes? Attributes(string path)
    {
        try { return File.GetAttributes(path); }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException) { return null; }
    }

    static void RequireType(FileAttributes attr, bool directory)
    {
        if ((attr & FileAttributes.ReparsePoint) != 0 || ((attr & FileAttributes.Directory) != 0) != directory)
            throw new RpcFault(Conflict, "Machine-owned storage may not be redirected.");
    }

    static void RequireDirectory(string path) => RequireType(File.GetAttributes(path), directory: true);
    static void RequireFile(string path) => RequireType(File.GetAttributes(path), directory: false);
    static void CheckOptionalFile(string path)
    {
        if (Attributes(path) is { } attr) RequireType(attr, directory: false);
    }

    internal static Instance Resolve(string name, string? expectedId = null)
    {
        Workspace.Name(name);
        try
        {
            string home = Workspace.Home, dir = Path.Combine(home, name);
            if (Attributes(home) is not { } homeAttrs) throw new RpcFault(NotFound, "Machine not found.");
            RequireType(homeAttrs, directory: true);
            if (Attributes(dir) is not { } attrs) throw new RpcFault(NotFound, "Machine not found.");
            RequireType(attrs, directory: true);
            var metadata = Path.Combine(dir, "environment.json");
            if (Attributes(metadata) is not { } meta) throw new RpcFault(NotFound, "Machine not found.");
            RequireType(meta, directory: false);
            CheckOptionalFile(Path.Combine(dir, "lease"));
            var instance = Workspace.Get(name);
            if (instance.DockerIsolated != null) throw new RpcFault(NotFound, "Machine not found.");
            if (!IsId(instance.Id) || !IsDigest(instance.RootSha) || instance.Forwards == null)
                throw new RpcFault(Conflict, "Invalid machine registration.");
            if (expectedId != null && instance.Id != expectedId)
                throw new RpcFault(Conflict, "Machine instance has changed.");
            return instance;
        }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException)
        {
            throw new RpcFault(NotFound, "Machine not found.");
        }
        catch (Exception e) when (StateFailure(e))
        {
            throw new RpcFault(Conflict, "Invalid or inaccessible machine registration.");
        }
    }

    static Instance Bound(RpcCall call) => Resolve(call.Name, call.Instance.Id);

    static IEnumerable<Instance> List()
    {
        var home = Workspace.Home;
        if (Attributes(home) is not { } attrs) yield break;
        RequireType(attrs, directory: true);
        foreach (var path in Directory.EnumerateDirectories(home).Order(StringComparer.Ordinal))
        {
            string name = Path.GetFileName(path);
            if (name.StartsWith('.')) continue;
            Instance instance;
            try { instance = Resolve(name); }
            catch (Exception e) when (e is ArgumentException or RpcFault) { continue; }
            yield return instance;
        }
    }

    static Image? Installed(string arch)
    {
        if (arch is not ("amd64" or "arm64")) return null;
        try
        {
            var assets = Workspace.ReadAssets(arch);
            string id = assets.CatalogId ?? "default";
            if (!CatalogKey.IsMatch(id) || !IsDigest(assets.InitrdSha) || !IsDigest(assets.RootSha) || !IsDigest(assets.BlankSha))
                return null;
            RequireFile(Workspace.Asset(assets, assets.Initrd));
            RequireFile(Workspace.Asset(assets, assets.Root));
            RequireFile(Workspace.Asset(assets, assets.Blank));
            return new(id, assets);
        }
        catch (Exception e) when (StateFailure(e) || e is ArgumentException or RpcFault) { return null; }
    }

    internal static bool HasImage(string arch) => Installed(arch) != null;

    static Image FindImage(string arch, string? id)
    {
        var image = Installed(arch);
        if (image == null || id != null && id != image.ImageId)
            throw new RpcFault(NotFound, "Image not found for the requested architecture.");
        return image;
    }

    static object ListImages(RpcCall call)
    {
        string arch = call.Str("arch");
        var images = Archs.Where(x => (arch.Length == 0 || x == arch) && (x != "arm64" || call.Capabilities.Contains("arch.arm64")))
            .Select(Installed).OfType<Image>().ToArray();
        int first = 0;
        string Cursor(Image item) => "image:" + arch + ":" + item.Assets.Architecture + ":" + item.ImageId;
        if (call.Has("cursor"))
        {
            int index = Array.FindIndex(images, entry => Cursor(entry) == call.Str("cursor"));
            if (index < 0) throw new RpcFault(InvalidParams, "Invalid image catalog cursor.");
            first = index + 1;
        }
        int count = Math.Min(call.Int("limit", 100), images.Length - first);
        return new { images = images.Skip(first).Take(count).Select(x => x.Receipt()).ToArray(),
            cursor = first + count < images.Length ? Cursor(images[first + count - 1]) : null };
    }

    static uint Cpus(Instance x) => x.DefaultCpus is >= 1 and <= HostCapabilities.MaxKernelGuestCpus ? x.DefaultCpus : 1u;
    static uint Ram(Instance x) => x.DefaultRam >= Admission.MinGuestRamMiB && x.DefaultRam <= Admission.MaxGuestRamMiBFor(x.Architecture)
        ? x.DefaultRam : x.Lightweight ? 64u : 512u;

    static void ValidateTopology(string arch, int cpus, int ram)
    {
        if (cpus is < 1 or > HostCapabilities.MaxKernelGuestCpus || ram < Admission.MinGuestRamMiB || ram > Admission.MaxGuestRamMiBFor(arch))
            throw new RpcFault(Conflict, "Requested CPU count or memory is outside runtime admission limits.");
    }

    static void ValidateMode(Instance instance, IReadOnlySet<string> capabilities)
    {
        if (instance.Architecture == "arm64" && !capabilities.Contains("arch.arm64"))
            throw new RpcFault(Unsupported, "ARM64 guest execution is unavailable.");
        if (instance.Live && (!capabilities.Contains("liveFork") ||
            instance.Share != null || instance.ShareWrite || instance.Forwards.Length != 0 || instance.EgressPolicy != null))
            throw new RpcFault(Unsupported, "Live execution is unavailable for this machine configuration.");
    }

    // Pre-v1 registrations have no version. Derive a stable initial token from
    // non-secret topology, then persist a fresh nonce on every configuration change.
    static string Revision(Instance x)
    {
        if (x.ConfigRevision is { } value)
        {
            if (value.Length != 64 || !value.All(char.IsAsciiHexDigitLower))
                throw new InvalidDataException("Invalid machine configuration version.");
            return value;
        }
        return Convert.ToHexStringLower(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(
            new { x.Id, x.Architecture, cpus = Cpus(x), ram = Ram(x), x.Live })));
    }

    static object Receipt(Instance x, string state)
    {
        var installed = Installed(x.Architecture);
        string image = installed != null && installed.Assets.RootSha.Equals(x.RootSha, StringComparison.OrdinalIgnoreCase)
            ? installed.ImageId : "sha256:" + x.RootSha.ToLowerInvariant();
        return new Machine(x.Name, x.Id, x.Architecture, Cpus(x), Ram(x), image, x.Live, state, Revision(x));
    }

    internal static object Describe(Instance instance) => Receipt(instance, State(instance));

    static object Create(RpcCall call)
    {
        string name = call.Name, arch = call.Str("arch", "amd64");
        string final = Workspace.Dir(name);
        if (Attributes(Workspace.Home) is { } home) RequireType(home, directory: true);
        if (Attributes(final) != null) throw new RpcFault(Conflict, "Machine name is already occupied.");
        int cpus = call.Int("cpus", 1), ram = call.Int("ramMiB", 512);
        ValidateTopology(arch, cpus, ram);
        var image = FindImage(arch, call.Has("image") ? call.Str("image") : null);
        var instance = Workspace.New(name, image.Assets.RootSha, "restricted", null, false, []) with
        {
            Architecture = arch, DefaultCpus = (uint)cpus, DefaultRam = (uint)ram, Live = call.Bool("live"),
        };
        ValidateMode(instance, call.Capabilities);
        string blank = Workspace.Asset(image.Assets, image.Assets.Blank);
        RequireFile(blank);
        using var src = new FileStream(blank, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (src.Length is <= 0 or > Workspace.MaxDiskBytes || src.Length % 512 != 0)
            throw new RpcFault(Conflict, "Installed overlay template does not match its manifest.");
        Directory.CreateDirectory(Workspace.Home);
        RequireDirectory(Workspace.Home);
        string stage = Workspace.Stage(final);
        try
        {
            string disk = Path.Combine(stage, "overlay.ext4");
            using (var dst = new FileStream(disk, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None))
            {
                if (!DiskCopy.MaterializeTemplate(src, dst, image.Assets.BlankSha))
                    throw new RpcFault(Conflict, "Installed overlay template does not match its manifest.");
                dst.Flush(true);
                if (dst.Length != src.Length) throw new IOException("short overlay copy");
            }
            Workspace.CheckExt4Superblock(disk);
            Workspace.Write(Path.Combine(stage, "environment.json"), instance);
            call.Cancellation.ThrowIfCancellationRequested();
            Directory.Move(stage, final);
        }
        catch
        {
            Workspace.RemoveStage(stage);
            throw;
        }
        Telemetry.ImportRetention(instance);
        Lifecycle.Emit("machine.created", name, new { });
        return new Machine(name, instance.Id, arch, (uint)cpus, (uint)ram, image.ImageId, instance.Live, "stopped", Revision(instance));
    }

    static object WaylandStatus(RpcCall call)
    {
        var instance = Bound(call);
        if (!call.Capabilities.Contains("wayland") || !Features.WaylandAvailable(instance.Architecture))
            throw new RpcFault(Unsupported, "Wayland software relay is not installed for this architecture.");
        return WaylandReceipt(instance);
    }

    static object ConfigureWayland(RpcCall call)
    {
        var instance = Bound(call);
        if (!call.Capabilities.Contains("wayland") || !Features.WaylandAvailable(instance.Architecture))
            throw new RpcFault(Unsupported, "Wayland software relay is not installed for this architecture.");
        bool enabled = call.Bool("enabled", instance.Wayland);
        bool clipboard = enabled && call.Bool("clipboardText", instance.WaylandClipboard);
        Instance next;
        if (IsIdle(instance))
        {
            using var lease = Workspace.AcquireLease(instance.Name);
            next = Workspace.SaveWayland(instance, enabled, clipboard);
        }
        else
        {
            string options = enabled ? (clipboard ? "1:1" : "1:0") : "0:0";
            var reply = Request(instance, new("wayland-configure", options, Timeout: 1), 1500, call.Cancellation);
            if (reply.Exit == 95) throw new RpcFault(Unsupported, "This worker did not start with the guest Wayland relay.");
            if (reply.Exit != 0) throw new RpcFault(Conflict, "The machine broker could not apply the display preferences.");
            next = Resolve(instance.Name, instance.Id);
        }
        Lifecycle.Emit("machine.configured", instance.Name, new { wayland = next.Wayland, clipboardText = next.WaylandClipboard });
        return WaylandReceipt(next);
    }

    // Report only what the current relay actually negotiated (wire bits 1/2). A stopped or
    // unattached machine has no relay, so features stays empty; enabling a preference never
    // implies a presenter lease, clipboard focus or any host resource right.
    static object WaylandReceipt(Instance instance)
    {
        bool enabled = instance.Wayland, clipboard = enabled && instance.WaylandClipboard;
        var (connected, bits) = enabled ? BrokerWayland(instance) : default;
        var features = new List<string>(2);
        if (connected)
        {
            if ((bits & 1) != 0) features.Add("softwareShm");
            if ((bits & 2) != 0) features.Add("clipboardText");
        }
        return new { name = instance.Name, enabled, clipboardText = clipboard,
            state = !enabled ? "disabled" : connected ? "connected" : "waiting", features = features.ToArray() };
    }

    // The broker control pipe of this exact instance owns the worker generation and its 4044
    // endpoint; a gateway or lease alone is never treated as an attached display.
    static (bool Connected, uint Features) BrokerWayland(Instance instance)
    {
        try
        {
            if (IsIdle(instance)) return default;
            var reply = Request(instance, new("wayland-status", "status", Timeout: 1), 1500);
            if (reply.Exit != 0 || reply.Base64 is not { Length: > 0 } encoded) return default;
            using var doc = JsonDocument.Parse(Convert.FromBase64String(encoded));
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("connected", out var connected) ||
                connected.ValueKind != JsonValueKind.True) return default;
            uint bits = root.TryGetProperty("features", out var bitsValue) && bitsValue.ValueKind == JsonValueKind.Number &&
                bitsValue.TryGetUInt32(out var value) ? value : 0;
            return (true, bits);
        }
        catch (Exception e) when (ProbeFailure(e)) { return default; }
    }

    static object Configure(RpcCall call)
    {
        var instance = Bound(call);
        if (Owned.ContainsKey(instance.Id) && State(instance) != "stopped")
            throw new RpcFault(Conflict, "Configuration requires a stopped machine.");
        using var lease = Workspace.AcquireLease(instance.Name);
        instance = Resolve(instance.Name, instance.Id);
        if (call.Has("expectedRevision"))
        {
            if (!call.Capabilities.Contains("machineRevision"))
                throw new RpcFault(Unsupported, "Atomic configuration is unavailable.");
            if (call.Str("expectedRevision") != Revision(instance))
                throw new RpcFault(Conflict, "Machine configuration changed; refresh before applying.");
        }
        int cpus = call.Int("cpus", (int)Cpus(instance)), ram = call.Int("ramMiB", (int)Ram(instance));
        bool live = call.Bool("live", instance.Live);
        ValidateTopology(instance.Architecture, cpus, ram);
        var next = instance with { DefaultCpus = (uint)cpus, DefaultRam = (uint)ram, Live = live };
        if (instance.DockerEngine != null && (!live || ram < 512))
            throw new RpcFault(Conflict, "Docker Engine needs live mode and at least 512 MiB");
        if (live) ValidateMode(next, call.Capabilities);
        if (Cpus(instance) != cpus || Ram(instance) != ram || instance.Live != live)
        {
            next = next with { ConfigRevision = Workspace.NewConfigRevision() };
            string metadata = Path.Combine(Workspace.ExistingDir(instance.Name), "environment.json");
            string temp = metadata + "." + Guid.NewGuid().ToString("N") + ".part";
            try { Workspace.Write(temp, next); File.Move(temp, metadata, overwrite: true); }
            finally { File.Delete(temp); }
            Telemetry.ImportRetention(next);
            Lifecycle.Emit("machine.configured", instance.Name, new { });
        }
        return Receipt(next, "stopped");
    }

    static bool IsIdle(Instance instance)
    {
        string path = Path.Combine(Workspace.ExistingDir(instance.Name), "lease");
        if (Attributes(path) is not { } attr) return true;
        RequireType(attr, directory: false);
        // The legacy lease is a file lock. A status read does not create a lease marker.
        try { using var probe = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None); return true; }
        catch (FileNotFoundException) { return true; }
        catch (IOException e) when ((e.HResult & 65535) is 32 or 33) { return false; }
    }

    static Outcome Request(Instance instance, Operation operation, int milliseconds, CancellationToken cancellation = default,
                           uint? owner = null)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        deadline.CancelAfter(milliseconds);
        if (owner == null) return Workspace.Call(instance.Name, operation, deadline.Token, instance.Id);
        var current = Workspace.Get(instance.Name, instance.Id);
        return Control.Request(Workspace.Pipe(current), operation, deadline.Token, owner).GetAwaiter().GetResult();
    }

    static bool ProbeFailure(Exception e) => StateFailure(e) || e is OperationCanceledException or TimeoutException or FormatException;

    static bool Ready(Instance instance, int milliseconds, CancellationToken cancellation = default, uint? owner = null, bool probeGuest = true)
    {
        try
        {
            if (instance.Live)
            {
                var status = Request(instance, new("live-status", "status", Timeout: 1), milliseconds, cancellation, owner);
                if (status.Exit != 0) return false;
                using var doc = JsonDocument.Parse(Convert.FromBase64String(status.Base64));
                if (!doc.RootElement.TryGetProperty("instanceId", out var id) || !id.ValueEquals(instance.Id) ||
                    !doc.RootElement.TryGetProperty("running", out var running) || running.ValueKind != JsonValueKind.True) return false;
            }
            return !probeGuest || Request(instance, ReadyCall, milliseconds, cancellation, owner).Exit == 0;
        }
        catch (Exception e) when (ProbeFailure(e) || e is InvalidOperationException) { return false; }
    }

    static string? ObservedRunId(Instance instance, CancellationToken cancellation, uint? owner = null, bool requireAgent = true)
    {
        try
        {
            var reply = Request(instance, new("daemon-run-id", requireAgent ? "agent-ready" : "broker", Timeout: 1),
                                owner == null ? 900 : 1500, cancellation, owner);
            Span<byte> bytes = stackalloc byte[32];
            if (reply.Exit == 0 && reply.Base64 is { Length: 44 } && Convert.TryFromBase64String(reply.Base64, bytes, out int n) && n == 32)
            {
                string id = Encoding.ASCII.GetString(bytes);
                if (IsId(id)) return id;
            }
        }
        catch (Exception e) when (ProbeFailure(e)) { }
        return null;
    }

    static string State(Instance instance)
    {
        if (Owned.TryGetValue(instance.Id, out var boot))
        {
            lock (boot)
            {
                if (boot.Alive)
                    return boot.State == "running" && boot.RunId is { } id && Telemetry.IsPaused(instance, id) ? "paused" : boot.State;
                if (boot.State is "starting" or "stopping") return boot.State;
                Finish(boot);
            }
        }
        bool playing = ReplayStore.Target(instance) != null;
        if (IsIdle(instance)) return playing && ReplayStore.Result(instance)?.State == "failed" ? "failed" : "stopped";
        if (playing) return ReplayReady(instance, default) ? "running" : "starting";
        // A lease alone does not imply readiness. This also adopts a ready restored or
        // pre-existing broker after a daemon restart, without ever taking a kill handle.
        string? runId = ObservedRunId(instance, default);
        if (runId == null) return "starting";
        var support = Telemetry.Probe(instance, runId, default);
        bool paused = support?.Paused == true || Telemetry.IsPaused(instance, runId);
        if (!Ready(instance, 1200, probeGuest: support == null && !paused)) return "starting";
        return paused ? "paused" : "running";
    }

    internal static bool Running(Instance instance) => State(instance) is "running" or "paused";

    internal static void AdoptTelemetry(CancellationToken cancel)
    {
        foreach (var instance in List())
        {
            cancel.ThrowIfCancellationRequested();
            if (instance.Architecture != "amd64") continue;
            if (IsIdle(instance)) { Telemetry.ImportRetention(instance); continue; }
            string? runId = ObservedRunId(instance, cancel);
            if (runId == null || !Ready(instance, 1200, cancel, probeGuest: false)) continue;
            var support = Telemetry.Probe(instance, runId, cancel);
            if (support is not ({ Capture: true } or { Budget: true })) continue;
            _ = Lifecycle.BeginRun(instance, runId);
            Telemetry.Attach(instance, runId, support.Paused);
        }
    }

    internal static void PublishStarted(Instance instance, string runId)
    {
        Telemetry.ImportRetention(instance);
        Lifecycle.Emit("machine.started", instance.Name, new { }, runId);
        if (Telemetry.Probe(instance, runId, default) is { Capture: true } or { Budget: true })
            Telemetry.Attach(instance, runId);
    }


    static object Start(RpcCall call) => StartInstance(call, Bound(call), null);
    internal static object StartReplay(RpcCall call, Instance instance, ReplayLaunch launch) => StartInstance(call, instance, launch);

    static bool ReplayReady(Instance instance, CancellationToken cancel, uint? owner = null)
    {
        try { return Request(instance, new("replay-status", "status", Timeout: 1), 1000, cancel, owner).Exit == 0; }
        catch (Exception e) when (ProbeFailure(e)) { return false; }
    }

    internal static Outcome ReplayControl(Instance source, Operation operation, CancellationToken cancel)
    {
        Owned.TryGetValue(source.Id, out var boot);
        return Request(source, operation, 24000, cancel, boot?.Pid);
    }

    static object StartInstance(RpcCall call, Instance instance, ReplayLaunch? replay)
    {
        var target = ReplayStore.Target(instance);
        bool playing = replay?.Playing == true;
        if (target != null && target != replay)
            throw new RpcFault(Conflict, "A replay target can only run its recorded activation.");
        var state = State(instance);
        if (replay == null && state is ("running" or "paused")) return Receipt(instance, state);
        if (state != "stopped") throw new RpcFault(Conflict, "A machine transition or other owner is active.");
        ValidateMode(instance, call.Capabilities);
        CheckBootInputs(instance);
        call.Cancellation.ThrowIfCancellationRequested();
        var boot = Launch(instance, replay);
        if (!Owned.TryAdd(instance.Id, boot))
        {
            try { boot.Abort(); }
            finally { boot.Process.Dispose(); }
            throw new RpcFault(Conflict, "A broker launch is already in progress.");
        }
        try
        {
            // Keep the daemon deadline outside the broker's 9P readiness window.
            long end = Environment.TickCount64 + (instance.Architecture == "arm64" ? 270_000 : BootMilliseconds);
            while (boot.Alive && Environment.TickCount64 < end)
            {
                call.Cancellation.ThrowIfCancellationRequested();
                // Authenticate both broker replies. A recording is ready after its
                // first vCPU checkpoint and ordinary guest-agent poll. Playback uses
                // its recorded control traffic, so readiness cannot enqueue guest work.
                if (replay != null && !ReplayReady(instance, call.Cancellation, boot.Pid))
                {
                    call.Cancellation.WaitHandle.WaitOne(100);
                    continue;
                }
                boot.RunId ??= ObservedRunId(instance, call.Cancellation, boot.Pid, requireAgent: !playing);
                if (boot.RunId != null && Ready(instance, 7500, call.Cancellation, boot.Pid, probeGuest: replay == null) && boot.Alive)
                {
                    if (Lifecycle.BeginRun(instance, boot.RunId) != boot.RunId)
                        throw new RpcFault(Conflict, "Broker run changed while the machine was starting.");
                    call.Cancellation.ThrowIfCancellationRequested();
                    lock (boot)
                    {
                        if (!boot.Alive) break;
                        // Publish readiness before admitting exec/PTY work for this run.
                        PublishStarted(instance, boot.RunId);
                        boot.State = "running";
                    }
                    _ = Watch(boot);
                    return Receipt(instance, "running");
                }
                call.Cancellation.WaitHandle.WaitOne(100);
            }
            if (playing && !boot.Alive && ReplayStore.Result(instance) is { } result)
            {
                lock (boot) Finish(boot);
                return Receipt(instance, result.State == "verified" ? "stopped" : "failed");
            }
            string phase = !boot.Alive ? "broker-exited" : boot.RunId == null ? "agent-handshake" : "guest-probe";
            Console.Error.WriteLine($"[start] phase={phase} arch={instance.Architecture} cpus={Cpus(instance)} ram={Ram(instance)}");
            throw new RpcFault(Conflict, "Guest did not become ready.");
        }
        catch
        {
            lock (boot)
            {
                boot.Failed = true;
                try { boot.Abort(); }
                finally
                {
                    boot.State = "failed";
                    if (boot.Alive) _ = Watch(boot);
                    else Finish(boot);
                }
            }
            throw;
        }
    }

    static object Stop(RpcCall call)
    {
        var instance = Bound(call);
        bool playing = ReplayStore.Target(instance) != null;
        string state = State(instance);
        if (state == "stopped" || playing && IsIdle(instance)) { Lifecycle.EndRun(instance); return Receipt(instance, "stopped"); }
        Owned.TryGetValue(instance.Id, out var boot);
        var runId = boot?.RunId ?? ObservedRunId(instance, call.Cancellation, requireAgent: !playing);
        if (runId == null) throw new RpcFault(Conflict, "The active broker could not be identified.");
        if (state == "paused" || Telemetry.Probe(instance, runId, call.Cancellation) is { Paused: true })
            throw new RpcFault(Conflict, "A budget-paused guest requires explicit resume before poweroff.");
        call.Cancellation.ThrowIfCancellationRequested();
        string? previous = null;
        if (boot != null)
        {
            lock (boot)
            {
                if (!boot.Finished && boot.Alive)
                {
                    previous = boot.State;
                    boot.State = "stopping";
                }
            }
        }
        // Once poweroff is sent, settle the generation independently of the caller's pipe.
        try
        {
            bool accepted = false;
            try
            {
                var request = playing ? new Operation("replay-cancel", "play", Timeout: 15) : new Operation("shutdown", "poweroff", Timeout: 15);
                int exit = Request(instance, request, 20_000, owner: boot?.Pid).Exit;
                if (exit == Conflict) throw new RpcFault(Conflict, "The broker refused shutdown while the guest was paused.");
                accepted = exit == 0;
            }
            catch (Exception e) when (ProbeFailure(e)) { /* The broker may exit before it sends the receipt. */ }
            long end = Environment.TickCount64 + (accepted ? StopMilliseconds : 5000);
            while (!IsIdle(instance) || boot is { Alive: true })
            {
                if (Environment.TickCount64 >= end) throw new RpcFault(Conflict, "Guest is still active after poweroff.");
                Thread.Sleep(100);
            }
            if (boot != null)
            {
                lock (boot) Finish(boot, stopping: true);
            }
            else Retire(instance, runId, failed: false);
            return Receipt(instance, "stopped");
        }
        finally
        {
            if (boot != null && previous != null)
                lock (boot)
                    if (!boot.Finished && boot.State == "stopping" && boot.Alive) boot.State = previous;
        }
    }

    static void CheckBootInputs(Instance instance)
    {
        string dir = Workspace.ExistingDir(instance.Name);
        RequireFile(Path.Combine(dir, "overlay.ext4"));
        CheckOptionalFile(Path.Combine(dir, "slots.json"));
        CheckOptionalFile(Path.Combine(dir, "storage.json"));
    }

    internal static int ServeBroker(string name, string id, ReplayLaunch? replay = null)
    {
        if (!IsId(id) || replay is { Valid: false }) throw new ArgumentException("Invalid broker activation binding.");
        var instance = Resolve(name, id);
        CheckBootInputs(instance);
        return Workspace.Start(instance.Name, "jit", 0, 86400, live: instance.Live, liveId: instance.Id, liveOutput: Stream.Null, replay: replay);
    }

    sealed class Boot(Instance instance, SafeProcessHandle process, uint pid)
    {
        internal readonly Instance Instance = instance;
        internal readonly SafeProcessHandle Process = process;
        internal readonly uint Pid = pid;
        internal string State = "starting";
        internal string? RunId;
        internal bool Finished, Failed;

        internal bool Alive
        {
            get { lock (this) return !Finished && WaitForSingleObject(Process, 0) != 0; }
        }

        internal void Abort()
        {
            lock (this)
            {
                if (!Alive) return;
                if ((!TerminateProcess(Process, 1) && Alive) || WaitForSingleObject(Process, 5000) != 0)
                    throw new IOException("Could not retire the failed broker launch.");
            }
        }
    }

    static void Retire(Instance instance, string runId, bool failed)
    {
        Extras.RetireRun(instance, runId);
        Telemetry.DrainAndDetach(instance, runId);
        Lifecycle.EndRun(instance, runId);
        Lifecycle.Emit(failed ? "machine.failed" : "machine.stopped", instance.Name, new { }, runId);
    }

    // Called with the boot monitor held; a stop and the process observer cannot both emit retirement.
    static void Finish(Boot boot, bool stopping = false)
    {
        if (boot.Finished || boot.Alive) return;
        bool failed = boot.Failed || (!stopping && boot.State != "stopping" &&
            (!GetExitCodeProcess(boot.Process, out var code) || code != 0));
        boot.Finished = true;
        boot.Process.Dispose();
        try
        {
            if (boot.RunId is { } runId) Retire(boot.Instance, runId, failed);
            else Lifecycle.EndRun(boot.Instance);
        }
        finally { Owned.TryRemove(boot.Instance.Id, out _); }
    }

    static async Task Watch(Boot boot)
    {
        while (boot.Alive) await Task.Delay(500).ConfigureAwait(false);
        lock (boot) Finish(boot);
    }

    static object Delete(RpcCall call)
    {
        var instance = Bound(call);
        if (State(instance) != "stopped" && !(ReplayStore.Target(instance) != null && IsIdle(instance)))
            throw new RpcFault(Conflict, "Machine must be stopped before deletion.");
        string dir = Workspace.ExistingDir(instance.Name), metadata = Path.Combine(dir, "environment.json");
        string nonce = Guid.NewGuid().ToString("N");
        string retiredName = ".deleting-" + nonce + ".json";
        string retiredMeta = Path.Combine(dir, retiredName);
        string tomb = Path.Combine(Workspace.Home, ".deleting-" + nonce);
        using (Workspace.AcquireLease(instance.Name))
        {
            instance = Resolve(instance.Name, instance.Id);
            Snapshots.EnsureCanDelete(instance);
            Replay.EnsureCanDelete(instance);
            // A host share is never part of this operation, even if a legacy CLI
            // happened to bind a directory inside its machine's registration tree.
            foreach (var registered in List())
                if (registered.Share is { } share && Within(dir, share))
                    throw new RpcFault(Conflict, "An authorized host share is inside the machine storage.");
            Preflight(dir, Path.Combine(dir, "lease"));
            call.Cancellation.ThrowIfCancellationRequested();
            // Windows requires the lease handle be closed before moving the directory.
            // Removing the registration under lease prevents another start in that gap.
            File.Move(metadata, retiredMeta, overwrite: false);
        }
        try { Directory.Move(dir, tomb); }
        catch
        {
            RequireDirectory(dir);
            RequireFile(retiredMeta);
            File.Move(retiredMeta, metadata, overwrite: false);
            throw;
        }
        LiveGrants.Forget(instance);
        try { RemoveTree(tomb); }
        catch (Exception e) when (StateFailure(e) || e is RpcFault)
        {
            // The old name is no longer registered. Defer cleanup of this owned
            // tombstone instead of letting a client retry against a replacement.
            Console.Error.WriteLine("[catalog] machine tombstone cleanup deferred");
        }
        Lifecycle.EndRun(instance);
        Lifecycle.Emit("machine.deleted", instance.Name, new { });
        Lifecycle.ForgetRetention(instance);
        return new { deleted = true };
    }

    static bool Within(string root, string path)
    {
        string a = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root));
        string b = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
        return b.Equals(a, StringComparison.OrdinalIgnoreCase) || b.StartsWith(a + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
    }

    static void Preflight(string root, string leasePath)
    {
        int remaining = 100_000;
        void Visit(string dir, int depth)
        {
            RequireDirectory(dir);
            if (depth > 32) throw new RpcFault(Conflict, "Machine storage exceeds the deletion depth limit.");
            foreach (var path in Directory.EnumerateFileSystemEntries(dir))
            {
                if (--remaining < 0) throw new RpcFault(Conflict, "Machine storage exceeds the deletion entry limit.");
                var attr = File.GetAttributes(path);
                bool subdir = (attr & FileAttributes.Directory) != 0;
                RequireType(attr, directory: subdir);
                if (subdir) Visit(path, depth + 1);
                else if (path != leasePath)
                {
                    if ((attr & FileAttributes.ReadOnly) != 0) throw new RpcFault(Conflict, "Machine storage includes a read-only file.");
                    using var test = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.None);
                }
            }
        }
        Visit(root, 0);
    }

    static void RemoveTree(string dir)
    {
        RequireDirectory(dir);
        foreach (var path in Directory.EnumerateFileSystemEntries(dir))
        {
            var attr = File.GetAttributes(path);
            bool subdir = (attr & FileAttributes.Directory) != 0;
            RequireType(attr, directory: subdir);
            if (subdir) RemoveTree(path);
            else File.Delete(path);
        }
        Directory.Delete(dir, recursive: false);
    }

    [StructLayout(LayoutKind.Sequential)]
    struct StartupInfo
    {
        internal uint Size;
        internal nint Reserved, Desktop, Title;
        internal uint X, Y, Width, Height, Columns, Rows, Fill, Flags;
        internal ushort Show, ReservedBytes;
        internal nint ReservedData, Input, Output, Error;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct ProcessInfo { internal nint Process, Thread; internal uint Pid, Tid; }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool CreateProcessW(string exe, StringBuilder command, nint processAttributes, nint threadAttributes,
        [MarshalAs(UnmanagedType.Bool)] bool inheritHandles, uint flags, nint environment, string directory,
        ref StartupInfo startup, out ProcessInfo info);

    [DllImport("kernel32.dll", ExactSpelling = true)] static extern bool CloseHandle(nint handle);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)] static extern uint WaitForSingleObject(SafeProcessHandle handle, uint milliseconds);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)] static extern bool TerminateProcess(SafeProcessHandle handle, uint code);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)] static extern bool GetExitCodeProcess(SafeProcessHandle handle, out uint code);

    static Boot Launch(Instance instance, ReplayLaunch? replay = null)
    {
        var self = Client.SelfStartInfo();
        // The only variable argv tokens are the validated lowercase name and hex ID.
        var command = new StringBuilder().Append('"').Append(self.FileName).Append('"');
        foreach (var arg in self.ArgumentList) command.Append(" \"").Append(arg).Append('"');
        command.Append(" --internal-app start --daemon-broker ").Append(instance.Name).Append(' ').Append(instance.Id);
        if (replay is { Valid: true }) command.Append(' ').Append(replay.Mode).Append(' ').Append(replay.Name)
            .Append(' ').Append(replay.InstanceId).Append(' ').Append(replay.Tag);
        var env = new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var key in new[] { "SystemRoot", "SystemDrive", "windir", "TEMP", "TMP", "USERPROFILE", "LOCALAPPDATA", "APPDATA",
            "ProgramData", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "USERNAME", "USERDOMAIN", "CHRIX_NO_LARGE_PAGES",
            "CHRIX_USER_MODE", "CHRIX_NO_WARM_POOL", "CHRIX_NO_WINTUN", "CHRIX_NO_FORK_SECTIONS",
            "CHRIX_NO_GSO", "CHRIX_NO_IORING", "CHRIX_NO_DATA_RING", "CHRIX_NO_WAYLAND_SECTION",
            "CHRIX_VERIFY_STRICT", "CHRIX_DEV_CMDLINE", "CHRIX_CACHE_PIPE", "CHRIX_COLD_SPACE_BUDGET_BYTES", "CHRIX_BLK_STATS", "CHRIX_9P_STATS" })
            if (Environment.GetEnvironmentVariable(key) is { Length: > 0 } value) env[key] = value;
        env["PATH"] = Environment.SystemDirectory;
        var gpuGrant = Environment.GetEnvironmentVariable(VirglRuntime.GrantName);
        if (replay == null && instance.Wayland && VirglRuntime.Matches(instance.Id, gpuGrant))
            env[VirglRuntime.GrantName] = gpuGrant!;
        env["CHRIX_HOME"] = Workspace.Home;
        env["CHRIX_RUNTIME"] = Program.Runtime;
        env["CHRIX_PIPE"] = DaemonServer.PipeName();
        // Deterministic replay always owns a fresh, cold-launch job.
        if (replay != null) env["CHRIX_NO_WARM_POOL"] = "1";
        foreach (var key in new[] { "CHRIX_ASSETS", "CHRIX_STAGE_ROOT", "CHRIX_SHARED_CACHE", "CHRIX_WINTUN_DLL" })
            if (Environment.GetEnvironmentVariable(key) is { Length: > 0 } path) env[key] = Path.GetFullPath(path);
        string? runtimeRoot = Directory.GetParent(RuntimeEnvironment.GetRuntimeDirectory().TrimEnd('\\', '/'))?.Parent?.Parent?.FullName;
        if (runtimeRoot != null && Directory.Exists(Path.Combine(runtimeRoot, "host", "fxr"))) env["DOTNET_ROOT_X64"] = runtimeRoot;
        nint block = Marshal.StringToHGlobalUni(string.Join('\0', env.Select(kv => kv.Key + "=" + kv.Value)) + '\0');
        try
        {
            StartupInfo startup = new() { Size = (uint)Marshal.SizeOf<StartupInfo>() };
            if (!CreateProcessW(self.FileName, command, 0, 0, false, 0x08000400 /* no window | Unicode environment */,
                block, self.WorkingDirectory, ref startup, out var info))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Could not start the machine broker.");
            CloseHandle(info.Thread);
            // Keep the actual returned process handle; never reopen a possibly reused PID.
            return new Boot(instance, new SafeProcessHandle(info.Process, ownsHandle: true), info.Pid);
        }
        finally { Marshal.FreeHGlobal(block); }
    }
}
