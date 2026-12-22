// SPDX-License-Identifier: GPL-2.0-or-later
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using System.Threading.Channels;
using static Chrix.Product.IsolatedValues;

namespace Chrix.Product;

internal sealed record IsolatedOptions(IIsolatedPlatform Platform, string Home,
    IReadOnlyCollection<string> Registries, IReadOnlyCollection<string> RegistryRedirectHosts,
    IReadOnlySet<string> TemplateImages, IReadOnlySet<string> RyukImages, string? PipeSuffix = null)
{
    internal TimeSpan StartupTimeout { get; init; } = TimeSpan.FromMinutes(8);
}

internal sealed partial class IsolatedService : IAsyncDisposable
{
    readonly IsolatedOptions options;
    readonly IsolatedPlatformStatus status;
    readonly IsolatedStore store;
    readonly IsolatedImages images;
    readonly IsolatedGuest guest = new();
    readonly SemaphoreSlim gate = new(1, 1);
    readonly CancellationTokenSource stop;
    readonly Dictionary<string, IIsolatedPublication> publications = new(StringComparer.Ordinal);
    readonly Dictionary<string, Dictionary<string, string>> addresses = new(StringComparer.Ordinal);
    readonly Dictionary<(string, IsolatedMachine), string> dnsRecords = new();
    readonly IsolatedNetworkSwitch networkSwitch;
    readonly Dictionary<string, DateTimeOffset> nextChecks = new(StringComparer.Ordinal);
    readonly Dictionary<string, (CancellationTokenSource Stop, Task Work)> ryuk = new(StringComparer.Ordinal);
    readonly ConcurrentDictionary<string, Task> execWork = new(StringComparer.Ordinal);
    readonly Dictionary<string, Channel<DockerEvent>> subscriptions = new(StringComparer.Ordinal);
    readonly Queue<DockerEvent> events = new();
    long lastEventNs;
    TaskCompletionSource changed = NewSignal();
    readonly Task monitor;
    bool windingDown;
    internal string Arch => status.Arch;
    internal bool Builder => status.BuildKitIdentity is { Length: > 0 };
    bool BuildKitSessions => Builder && status.BuildKitSessions;
    IsolatedState State => store.Data;
    IIsolatedPlatform Platform => options.Platform;
    internal IsolatedService(IsolatedOptions options, IsolatedPlatformStatus status, CancellationToken ct)
    {
        this.options = options; this.status = status;
        stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
        networkSwitch = new(stop.Token);
        store = new(options.Home);
        try { images = new(store.Root, options.Registries, options.RegistryRedirectHosts); }
        catch { store.Dispose(); stop.Dispose(); throw; }
        RefreshRunning();
        monitor = Monitor(stop.Token);
    }
    static TaskCompletionSource NewSignal() => new(TaskCreationOptions.RunContinuationsAsynchronously);
    void SignalChange() { var current = changed; changed = NewSignal(); current.TrySetResult(); }
    void Save() { store.Save(); RefreshRunning(); SignalChange(); }
    void RefreshRunning() => Volatile.Write(ref hasRunning, State.Containers.Values.Any(c => c.State == "running" || c.Intent != null) ? 1 : 0);
    internal sealed record RyukScope(string ContainerId, string Session);
    internal sealed record DockerActor(string ID, Dictionary<string, string> Attributes);
    internal sealed record DockerEvent(string Type, string Action, DockerActor Actor, string scope, long time, long timeNano);
    void Emit(string type, string action, string id, Dictionary<string, string> labels, params (string Key, string Value)[] context)
    {
        long ns = Math.Max(lastEventNs + 1, (DateTimeOffset.UtcNow.UtcTicks - DateTimeOffset.UnixEpoch.UtcTicks) * 100);
        lastEventNs = ns;
        var attrs = new Dictionary<string, string>(labels, StringComparer.Ordinal);
        foreach (var (key, value) in context) attrs[key] = value;
        var evt = new DockerEvent(type, action, new(id, attrs), "local", ns / 1_000_000_000, ns);
        events.Enqueue(evt); if (events.Count > 2048) events.Dequeue();
        foreach (var feed in subscriptions.Values) if (!feed.Writer.TryWrite(evt)) feed.Writer.TryComplete(new IOException("isolated event subscriber overrun"));
    }
    void Emit(IsolatedContainer c, string action, params (string Key, string Value)[] extra) =>
        Emit("container", action, c.Id, c.Labels, [("name", c.Name), ("image", c.ImageName), .. extra]);
    internal async Task<T> Locked<T>(CancellationToken ct, Func<Task<T>> action)
    {
        await gate.WaitAsync(ct);
        try { store.Check(); return await action(); }
        finally { gate.Release(); }
    }
    Task<T> Locked<T>(CancellationToken ct, Func<T> action) => Locked(ct, () => Task.FromResult(action()));
    async Task Locked(CancellationToken ct, Func<Task> action) => await Locked(ct, async () => { await action(); return true; });
    static bool Owns(Dictionary<string, string> labels, RyukScope? scope) => scope == null ||
        labels.GetValueOrDefault("org.testcontainers") == "true" && labels.GetValueOrDefault("org.testcontainers.sessionId") == scope.Session;
    static bool Owns(IsolatedContainer c, RyukScope? scope) => c.Id != scope?.ContainerId && Owns(c.Labels, scope);
    IsolatedContainer Container(string key, RyukScope? scope)
    {
        var matches = State.Containers.Values.Where(c => c.Intent != "create" && Owns(c, scope) &&
            (c.Id == key || c.Name == key || key.Length >= 4 && c.Id.StartsWith(key, StringComparison.Ordinal))).ToArray();
        if (matches.Length > 1) throw new IsolatedFault(409, "ambiguous container identifier");
        return matches.SingleOrDefault() ?? throw IsolatedFault.Missing("container");
    }
    IsolatedNetwork Network(string key, RyukScope? scope)
    {
        var matches = State.Networks.Values.Where(n => Owns(n.Labels, scope) && (n.Name == key || n.Id == key || key.Length >= 4 && n.Id.StartsWith(key, StringComparison.Ordinal))).ToArray();
        if (matches.Length > 1) throw new IsolatedFault(409, "ambiguous network identifier");
        return matches.SingleOrDefault() ?? throw IsolatedFault.Missing("network");
    }
    IsolatedVolume Volume(string name, RyukScope? scope) => State.Volumes.TryGetValue(name, out var v) && Owns(v.Labels, scope) ? v : throw IsolatedFault.Missing("volume");
    static IsolatedMachine Machine(IsolatedContainer c) => c.Machine ?? throw IsolatedFault.Unavailable("container placement not available");
    IsolatedContainer OwnedId(string id) => State.Containers.TryGetValue(id, out var c) ? c : throw IsolatedFault.Missing("container");
    static void AdmitRyuk(IsolatedRoute route, RyukScope? scope)
    {
        if (scope == null) return;
        if (route.Id is not ("pingGet" or "pingHead" or "version" or "containerList" or "containerInspect" or "containerDelete" or
            "networkList" or "networkInspect" or "networkDelete" or "volumeList" or "volumeInspect" or "volumeDelete"))
            throw new IsolatedFault(403, "Ryuk relay is restricted to its session's resources");
    }
    internal async Task Serve(IsolatedWire wire, RyukScope? scope, CancellationToken ct)
    {
        if (scope == null) Interlocked.Increment(ref openClients);
        try { await ServeRequests(wire, scope, ct); }
        finally { if (scope == null) Interlocked.Decrement(ref openClients); }
    }
    async Task ServeRequests(IsolatedWire wire, RyukScope? scope, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested && !wire.Closed)
        {
            wire.NewResponse();
            IsolatedRequest? request = null;
            string operation = "read";
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct, stop.Token);
            deadline.CancelAfter(TimeSpan.FromSeconds(60));
            try
            {
                request = await wire.Request(deadline.Token);
                if (request == null) return;
                var route = IsolatedRoute.Parse(request.Method, request.Target);
                operation = route.Id;
                AdmitRyuk(route, scope);
                bool body = route.Id is "containerCreate" or "execCreate" or "execStart" or "containerArchivePut" or
                    "imageLoad" or "networkCreate" or "networkConnect" or "networkDisconnect" or "volumeCreate" or "build";
                if (!body && !request.Body.Complete) throw IsolatedFault.Bad("unexpected request body");
                deadline.CancelAfter(route.Id is "events" or "containerWait" or "containerLogs" or "containerAttach" or "execStart" or "buildkitGrpc" or "buildSession"
                    ? Timeout.InfiniteTimeSpan : TimeSpan.FromMinutes(20));
                if (request.Expect && !request.Body.Complete) await wire.Continue(deadline.Token);
                await Dispatch(wire, request, route, scope, deadline.Token);
                if (!request.Body.Complete) return;
            }
            catch (Exception e) when (e is IOException or IsolatedFault or InvalidDataException or JsonException or HttpRequestException or OperationCanceledException
                or UnauthorizedAccessException or TimeoutException or FormatException or InvalidOperationException or ArgumentException or OverflowException
                or ChannelClosedException)
            {
                if (wire.Committed || ct.IsCancellationRequested || stop.IsCancellationRequested) return;
                if (e is not IsolatedFault && scope == null)
                {
                    // Never log user-supplied request targets, arguments, or exception messages.
                    var trace = new System.Diagnostics.StackTrace(e, false);
                    var frames = trace.GetFrames().Select(f => f.GetMethod())
                        .Where(m => m?.DeclaringType?.Namespace == typeof(IsolatedService).Namespace)
                        .Take(5).Select(m => $"{m!.DeclaringType!.Name}.{m.Name}");
                    Console.Error.WriteLine($"[docker-isolated] {operation} failed: {e.GetType().Name} (0x{e.HResult:x8}) {string.Join(" <- ", frames)}");
                }
                var failure = e as IsolatedFault ?? e switch
                {
                    OperationCanceledException or TimeoutException or HttpRequestException => IsolatedFault.Unavailable(),
                    _ => new IsolatedFault(500, "isolated Docker operation failed")
                };
                try
                {
                    using var answer = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    answer.CancelAfter(TimeSpan.FromSeconds(2));
                    // Framing faults and unread bodies cannot safely reuse the connection.
                    var last = request == null ? null : request with { Keep = request.Keep && failure.Status is not (400 or 500 or 503) };
                    await wire.Json(failure.Status, new { message = failure.Message }, last, answer.Token);
                    if (last is not { Keep: true, Body.Complete: true }) return;
                }
                catch (Exception err) when (err is IOException or OperationCanceledException or ObjectDisposedException) { return; }
            }
        }
    }
    async Task Dispatch(IsolatedWire wire, IsolatedRequest req, IsolatedRoute r, RyukScope? scope, CancellationToken ct)
    {
        switch (r.Id)
        {
            case "pingHead": case "pingGet":
                var headers = new Dictionary<string, string> { ["API-Version"] = "1.48", ["OSType"] = "linux", ["Docker-Experimental"] = "false" };
                if (BuildKitSessions) headers["Builder-Version"] = "2";
                await wire.Fixed(200, "OK"u8.ToArray(), "text/plain", req, ct, headers); return;
            case "version":
                await wire.Json(200, new { Version = "28.0.0-chrix", ApiVersion = "1.48", MinAPIVersion = "1.44", Os = "linux", Arch, Experimental = false,
                    Platform = new { Name = "Chrix isolated" },
                    Components = new[] { new { Name = "containerd", Version = status.RuntimeIdentity } } }, req, ct); return;
            case "info":
                var info = await Locked(ct, () => new { ID = Sha(System.Text.Encoding.UTF8.GetBytes(status.UserScope + "\0isolated"))[7..],
                    ServerVersion = "28.0.0-chrix", OSType = "linux", Architecture = Arch == "amd64" ? "x86_64" : "aarch64", OperatingSystem = "Chrix isolated Linux",
                    Name = "chrix", Driver = "erofs", NCPU = System.Environment.ProcessorCount, Containers = State.Containers.Values.Count(c => c.Intent != "create"),
                    ContainersRunning = State.Containers.Values.Count(c => c.State == "running"), Images = State.Images.Count,
                    Plugins = new { Volume = new[] { "local" }, Network = new[] { "bridge", "null" } }, DockerRootDir = "/var/lib/chrix-isolated" });
                await wire.Json(200, info, req, ct); return;
        }
        if (r.Id.StartsWith("container", StringComparison.Ordinal) || r.Id.StartsWith("exec", StringComparison.Ordinal))
        { await Containers(wire, req, r, scope, ct); return; }
        if (r.Id.StartsWith("image", StringComparison.Ordinal) || r.Id is "build" or "buildSession" or "buildkitGrpc")
        { await ImageRoutes(wire, req, r, ct); return; }
        if (r.Id == "events") { await StreamEvents(wire, req, r, ct); return; }
        await NetworkVolumeRoutes(wire, req, r, scope, ct);
    }
    async Task Poll(IsolatedContainer c, CancellationToken ct)
    {
        // Query containerd outside the catalog lock. Slow unrelated guests must
        // not block an inspect, the next exec frame, or a reaper connection.
        var sample = await Locked(ct, () => State.Containers.GetValueOrDefault(c.Id) is { } current &&
            ReferenceEquals(c, current) && c.State == "running" && c.Intent == null && !IsRecent(c));
        IsolatedGuest.Observation? observed = null;
        if (sample && await Platform.Running(Machine(c), ct))
            observed = await guest.Inspect(Machine(c), c.GuestId!, ct);
        await Locked(ct, async () =>
        {
            // A stop, replacement, or restart while the sample was in flight
            // invalidates this observation, even if it used the same name.
            if (!ReferenceEquals(State.Containers.GetValueOrDefault(c.Id), c)) return;
            if (sample && !IsRecent(c) && observed is { Status: "running" })
                c = await ObserveRunning(c, observed, ct);
            else if (sample && !IsRecent(c) && observed is { Status: "exited" })
                c = await Exit(c, observed.ExitCode, observed.Finished, ct, true);
            else if (!IsRecent(c)) c = await Reconcile(c, ct);
            if (c.State == "running" && c.Intent == null) await CheckHealth(c, ct);
        });
    }
    async Task Monitor(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(600, ct);
                var containers = await Locked(ct, () => State.Containers.Values.ToArray());
                foreach (var c in containers)
                {
                    using var probe = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    probe.CancelAfter(TimeSpan.FromSeconds(c.Health != null && c.Restored is false ? 120 : 105));
                    try { await Poll(c, probe.Token); }
                    catch (Exception e) when (e is IsolatedFault or IOException or InvalidDataException or OperationCanceledException && !ct.IsCancellationRequested) { }
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { return; }
            catch (IsolatedFault) { }
        }
    }
    public async ValueTask DisposeAsync()
    {
        if (windingDown) return;
        windingDown = true;
        await stop.CancelAsync();
        await monitor;
        await networkSwitch.DisposeAsync();
        Task[] running;
        await gate.WaitAsync();
        try
        {
            foreach (var pub in publications.Values) await pub.DisposeAsync();
            publications.Clear();
            foreach (var relay in ryuk.Values) relay.Stop.Cancel();
            running = ryuk.Values.Select(p => p.Work).Concat(execWork.Values).ToArray();
            foreach (var sub in subscriptions.Values) sub.Writer.TryComplete();
        }
        finally { gate.Release(); }
        try { await Task.WhenAll(running); }
        catch (Exception e) when (e is IOException or OperationCanceledException or IsolatedFault) { }
        foreach (var relay in ryuk.Values) relay.Stop.Dispose();
        stop.Dispose(); images.Dispose(); store.Dispose(); gate.Dispose();
    }
}
