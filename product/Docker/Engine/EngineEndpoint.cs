// SPDX-License-Identifier: GPL-2.0-or-later
using System.IO.Pipes;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Chrix.Product;

internal static class EngineEndpoint
{
    const int Limit = 32;
    const string ProbePipePrefix = "chrix-engine-probe-";
    const string ProbeControlPrefix = ProbePipePrefix + "rpc-";
    sealed record Listener(string Name, EngineBridge Bridge);
    static EngineHost? host;
    static Listener? ready;
    internal static string PipeName => "chrix-engine-" + EnginePipe.UserSid();
    internal static bool Listening => Volatile.Read(ref ready) != null;
    internal static bool Available => Volatile.Read(ref ready)?.Bridge.Available == true;
    internal static object? Describe() => Volatile.Read(ref ready) is { Bridge.Available: true } listener
        ? new { mode = "engine", contextName = "chrix-engine", endpoint = "npipe:////./pipe/" + listener.Name } : null;

    internal static bool IsProbeControlPipe(string name) => Regex.IsMatch(name, @"\Achrix-engine-probe-rpc-[a-f0-9]{32}\z");
    internal static string PipeForControl(string name) => IsProbeControlPipe(name)
        ? ProbePipePrefix + name[ProbeControlPrefix.Length..] : PipeName;

    internal static void Configure(EngineHost verifiedHost)
    {
        ArgumentNullException.ThrowIfNull(verifiedHost);
        if (Interlocked.CompareExchange(ref host, verifiedHost, null) != null)
            throw new InvalidOperationException("Docker Engine host already configured");
    }

    internal static Task RunAsync(CancellationToken stop) => RunAsync(null, stop);

    internal static Task RunAsync(string? controlPipe, CancellationToken stop) => !OperatingSystem.IsWindows() || Volatile.Read(ref host) is not EngineHost h
        ? Task.CompletedTask : RunPipe(controlPipe == null ? PipeName : PipeForControl(controlPipe), h, stop, true);


    internal static async Task RunPipe(string name, EngineHost engineHost, CancellationToken stop, bool discover = false)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        if (name != PipeName && !Regex.IsMatch(name, @"\Achrix-engine-probe-[a-f0-9]{32}\z"))
            throw new ArgumentException("invalid Engine pipe name");
        using var unique = new Mutex(false, @"Local\" + name + "-listener", out bool owner);
        if (!owner) throw new IOException("Another daemon owns the Docker Engine pipe");
        using var life = CancellationTokenSource.CreateLinkedTokenSource(stop);
        var ct = life.Token;
        var connections = new List<Task>();
        var bridge = new EngineBridge(engineHost);
        Task? monitor = null;
        bool first = true;
        try
        {
            while (!ct.IsCancellationRequested)
            {
                connections.RemoveAll(t => t.IsCompleted);
                if (connections.Count >= Limit) { await Task.WhenAny(connections).WaitAsync(ct); continue; }
                var pipe = EnginePipe.Create(name, Limit + 1, message: true, first);
                first = false;
                try
                {
                    // Message reads retain winio's zero-length write EOF. The
                    // HTTP reader treats nonempty message fragments as bytes.
                    if (monitor == null)
                    {
                        if (discover) Volatile.Write(ref ready, new(name, bridge));
                        monitor = bridge.Monitor(ct);
                    }
                    await pipe.WaitForConnectionAsync(ct);
                }
                catch { pipe.Dispose(); throw; }
                connections.Add(Serve(pipe, bridge, ct));
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        finally
        {
            if (discover) Volatile.Write(ref ready, null);
            life.Cancel();
            await Task.WhenAll(connections);
            if (monitor != null) await monitor;
        }
    }

    static async Task Serve(NamedPipeServerStream pipe, EngineBridge bridge, CancellationToken ct)
    {
        using (pipe)
        using (var life = CancellationTokenSource.CreateLinkedTokenSource(ct))
        using (EnginePipeWatch.Start(pipe, life))
            await bridge.Serve(pipe, life.Token);
    }

    internal static async Task<object> Handle(RpcCall call)
    {
        var listener = Volatile.Read(ref ready);
        var bridge = listener?.Bridge;
        if (call.Method == "docker.endpoints")
            return new { endpoints = Describe() is { } one ? new[] { one } : System.Array.Empty<object>() };
        if (call.Method != "docker.containers" || call.Str("mode") != "engine" || bridge?.Available != true)
            throw new RpcFault(-32003, "Docker Engine mode is not available");
        try { return await bridge.ContainerView(call.Bool("all"), call.Int("limit", 100), call.Has("cursor") ? call.Str("cursor") : null, call.Cancellation); }
        catch (EngineHttpFault e) when (e.Status == 400) { throw new RpcFault(-32602, e.Message); }
        catch (OperationCanceledException) when (!call.Cancellation.IsCancellationRequested) { throw new RpcFault(-32005, "Docker Engine did not respond in time"); }
        catch (Exception e) when (e is IOException or TimeoutException or JsonException or InvalidOperationException) { throw new RpcFault(-32005, "Docker Engine is disconnected"); }
    }
}

internal sealed class EngineBridge(EngineHost host)
{
    static readonly JsonSerializerOptions Metadata = new(JsonSerializerDefaults.Web) { AllowDuplicateProperties = false };
    readonly SemaphoreSlim mutations = new(1, 1), negotiator = new(1, 1);
    sealed record Observation(EngineBinding Binding, long Tick);
    Observation? reachable;
    static bool IsCurrent(EngineBinding a, EngineBinding b) => a.Scope == b.Scope && a.BrokerPid == b.BrokerPid && a.Architecture == b.Architecture;
    void ClearObservation(EngineBinding binding)
    {
        var current = Volatile.Read(ref reachable);
        if (current != null && IsCurrent(binding, current.Binding)) Interlocked.CompareExchange(ref reachable, null, current);
    }
    static bool Fresh(Observation observation) => Environment.TickCount64 - observation.Tick < 30000;
    internal bool Available => Volatile.Read(ref reachable) is { } observation && Fresh(observation);
    internal async Task<EngineBinding> Resolve(CancellationToken ct) => await host.Resolve(ct) ?? throw new EngineHttpFault(503, "the authorized engine machine is unavailable");
    async Task RequireCurrent(EngineBinding m, CancellationToken ct)
    {
        if (await host.Resolve(ct) is not EngineBinding current || !IsCurrent(m, current))
            throw new EngineHttpFault(503, "the engine machine run is no longer current");
    }
    static string PathFor(string id, string action) => "/containers/" + Uri.EscapeDataString(id) + "/" + action;
    static string Tail(EngineHttp.Request req) => req.Target.Contains('?') ? req.Target[req.Target.IndexOf('?')..] : "";
    static async Task<EngineHttp.Head> ReadFinal(EngineHttp.Reader reader, CancellationToken ct, Func<EngineHttp.Head, Task>? informational = null)
    {
        for (int i = 0; i < 8; i++)
        {
            var h = await reader.ReadHead(ct) ?? throw new EndOfStreamException();
            if (h.Status == 101 || h.Status >= 200) return h;
            if (informational != null) await informational(h);
        }
        throw new IOException("too many Docker informational responses");
    }
    sealed record GuestReply(EngineHttp.Head Head, byte[] Body)
    {
        internal int Status => Head.Status;
        internal bool Ok => Status is >= 200 and < 300;
        internal JsonNode Json => EnginePolicy.Decode(Body);
    }
    static EngineHttp.Head NewHead(string method, string path, int bytes = 0) => new(method + " " + path + " HTTP/1.1",
        [new("Host", "docker"), new("Connection", "close"), new("Content-Length", bytes.ToString(System.Globalization.CultureInfo.InvariantCulture))]);
    static EngineHttp.Head Upstream(EngineHttp.Request request, byte[]? payload, bool identityEncoding = false)
    {
        var head = new EngineHttp.Head(request.Head.Line, [..request.Head.Fields]);
        head.Remove("Expect", "Proxy-Connection", "Keep-Alive");
        if (!request.Upgrade) { head.Remove("Upgrade"); head.Set("Connection", "close"); }
        if (identityEncoding) head.Remove("Accept-Encoding");
        if (payload != null) EngineHttp.SetLength(head, payload.Length);
        return head;
    }
    async Task<GuestReply> Call(EngineBinding m, EngineHttp.Head request, byte[]? body, CancellationToken ct, int cap = EngineHttp.BodyLimit)
    {
        await RequireCurrent(m, ct);
        using var s = await host.Open(m, ct);
        await s.WriteAsync(request.Serialize(), ct);
        if (body is { Length: > 0 }) await s.WriteAsync(body, ct);
        var reader = new EngineHttp.Reader(s);
        var h = await ReadFinal(reader, ct);
        if (h.Status == 101) throw new IOException("unexpected Docker upgrade during a bridge operation");
        var data = await reader.Collect(EngineHttp.Framing(h, true, request.Line.Split(' ', 2)[0]), ct, cap);
        return new(h, data);
    }
    Task<GuestReply> Call(EngineBinding m, string method, string path, CancellationToken ct, int cap = EngineHttp.BodyLimit) => Call(m, NewHead(method, path), null, ct, cap);
    async Task<JsonObject?> Inspect(EngineBinding m, string id, CancellationToken ct)
    {
        var reply = await Call(m, "GET", PathFor(id, "json"), ct);
        if (reply.Status == 404) return null;
        if (!reply.Ok) throw new IOException("engine inspect failed");
        return EnginePolicy.Object(reply.Json);
    }

    static string Ledger(EngineBinding m)
    {
        // StateDirectory is chosen by the daemon, never a guest JSON field.
        string root = Path.GetFullPath(m.StateDirectory);
        for (string? p = root; p != null; p = Path.GetDirectoryName(p))
            if (Directory.Exists(p) && (File.GetAttributes(p) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("Docker bridge state directory is a reparse point");
        return Path.Combine(root, "engine-plans.json");
    }
    static Dictionary<string, EnginePlan> Load(EngineBinding m)
    {
        string file = Ledger(m);
        if (!File.Exists(file)) return new(StringComparer.Ordinal);
        if ((File.GetAttributes(file) & FileAttributes.ReparsePoint) != 0) throw new IOException("invalid Docker bridge state file");
        using var source = File.OpenRead(file);
        if (source.Length > EngineHttp.BodyLimit) throw new IOException("Docker bridge state exceeds the limit");
        var plans = JsonSerializer.Deserialize<EnginePlan[]>(source, Metadata) ?? throw new IOException("invalid Docker bridge state");
        if (plans.Any(p => !EnginePolicy.ContainerId(p.ContainerId) || p.Ports.Length > EnginePolicy.Slots || p.Shares.Length > EnginePolicy.Slots))
            throw new IOException("invalid Docker bridge plan");
        return plans.ToDictionary(p => p.ContainerId, StringComparer.Ordinal);
    }
    static void Save(EngineBinding m, Dictionary<string, EnginePlan> plans)
    {
        string final = Ledger(m), root = Path.GetDirectoryName(final)!;
        Directory.CreateDirectory(root);
        _ = Ledger(m);
        string pending = Path.Combine(root, $"engine-plans-{Guid.NewGuid():N}.tmp");
        try
        {
            byte[] items = JsonSerializer.SerializeToUtf8Bytes(plans.Values.OrderBy(p => p.ContainerId, StringComparer.Ordinal).ToArray(), Metadata);
            if (items.Length > EngineHttp.BodyLimit) throw new IOException("Docker bridge state exceeds the limit");
            using (var s = new FileStream(pending, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            { s.Write(items); s.Flush(true); }
            File.Move(pending, final, true);
        }
        finally { if (File.Exists(pending)) File.Delete(pending); }
    }

    internal static string SelectArm64ContainerTarget(string target)
    {
        int query = target.IndexOf('?');
        if (query < 0) return target + "?platform=linux%2Farm64";
        int platforms = 0;
        foreach (string field in target[(query + 1)..].Split('&'))
        {
            int separator = field.IndexOf('=');
            var name = Uri.UnescapeDataString(separator < 0 ? field : field[..separator]);
            if (name != "platform") continue;
            string platform = separator < 0 ? "" : Uri.UnescapeDataString(field[(separator + 1)..]);
            if (++platforms != 1 || platform is not ("linux/arm64" or "linux/arm64/v8"))
                throw new EngineHttpFault(400, "the ARM64 Docker Engine requires linux/arm64 or linux/arm64/v8");
        }
        return platforms != 0 ? target : target + "&platform=linux%2Farm64";
    }

    async Task<GuestReply> Create(EngineBinding m, EngineHttp.Request req, byte[] body, CancellationToken ct)
    {
        if (m.Architecture == "arm64")
        {
            // Supply the registered native platform when the client leaves it unspecified.
            string target = SelectArm64ContainerTarget(req.Target);
            if (target != req.Target)
                req = req with { Target = target, Head = new($"{req.Method} {target} HTTP/1.1", req.Head.Fields) };
        }
        var data = EnginePolicy.Object(EnginePolicy.Decode(body));
        bool all = EnginePolicy.WantsAll(data);
        JsonObject? exposed = null;
        if (all && data["Image"]?.GetValue<string>() is string image && image.Length > 0)
        {
            var r = await Call(m, "GET", "/images/" + Uri.EscapeDataString(image) + "/json", ct);
            if (r.Ok) exposed = r.Json["Config"]?["ExposedPorts"] as JsonObject;
            else if (r.Status != 404) throw new IOException("Docker image metadata unavailable");
        }
        var plans = Load(m);
        var allocated = plans.Values.SelectMany(p => p.Ports).Select(p => (p.Protocol, p.GuestPort)).ToHashSet();
        var ports = EnginePolicy.RewritePorts(m, data, exposed, allocated);
        var shares = await EnginePolicy.RewriteMounts(host, m, data, ct);
        string? created = null;
        bool committed = false;
        try
        {
            byte[] forward = ports.Length == 0 && shares.Length == 0 ? body : JsonSerializer.SerializeToUtf8Bytes(data);
            var res = await Call(m, Upstream(req, forward), forward, ct);
            if (!res.Ok || ports.Length == 0 && shares.Length == 0) return res;
            created = res.Json["Id"]?.GetValue<string>();
            if (created == null || !EnginePolicy.ContainerId(created)) throw new IOException("Docker create result has no container identity");
            plans.Add(created, new(created, shares, ports));
            Save(m, plans);
            committed = true;
            return res;
        }
        finally
        {
            if (!committed && (shares.Length != 0 || ports.Length != 0))
            {
                using var clean = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                try
                {
                    if (created != null && EnginePolicy.ContainerId(created))
                    {
                        var undone = await Call(m, "DELETE", "/containers/" + created + "?force=1", clean.Token);
                        if (!undone.Ok && undone.Status != 404) throw new IOException("guest Docker create rollback failed");
                    }
                }
                finally { if (shares.Length != 0) await host.ReleaseShares(m, shares, clean.Token); }
            }
        }
    }

    async Task Remove(EngineBinding m, Dictionary<string, EnginePlan> plans, EnginePlan p, CancellationToken ct)
    {
        if (p.Ports.Length > 0) await host.Unpublish(m, p.ContainerId, ct);
        if (p.Shares.Length > 0) await host.ReleaseShares(m, p.Shares, ct);
        plans.Remove(p.ContainerId);
        Save(m, plans);
    }
    static bool Owns(EnginePort expected, EnginePublication[] active) => active.Any(x => x.Port with { HostPort = expected.HostPort } == expected &&
        (expected.HostPort == 0 || x.Port.HostPort == expected.HostPort));
    async Task<EngineReservation?> Reserve(EngineBinding m, EnginePlan plan, CancellationToken ct)
    {
        foreach (var share in plan.Shares) await host.RequireShare(m, share, ct);
        if (plan.Ports.Length == 0) return null;
        var published = await host.Publications(m, plan.ContainerId, ct);
        var missing = plan.Ports.Where(p => !Owns(p, published)).ToArray();
        return missing.Length != 0 ? await host.Reserve(m, plan.ContainerId, missing, ct) : null;
    }
    async Task<GuestReply> Lifecycle(EngineBinding m, EngineHttp.Request req, string id, string action, CancellationToken ct)
    {
        var plans = Load(m);
        var current = plans.Count == 0 ? null : await Inspect(m, id, ct);
        var resolved = current?["Id"]?.GetValue<string>();
        if (resolved == null || !plans.TryGetValue(resolved, out var p)) return await Call(m, Upstream(req, []), [], ct);
        var cmd = new EngineHttp.Head($"{req.Method} {req.Prefix}/containers/{p.ContainerId}{(action == "remove" ? "" : "/" + action)}{Tail(req)} HTTP/1.1", [..req.Head.Fields]);
        cmd.Remove("Expect", "Proxy-Connection", "Upgrade");
        cmd.Set("Connection", "close");
        EngineHttp.SetLength(cmd, 0);
        if (action is "start" or "restart")
        {
            bool alreadyRunning = EnginePolicy.Running(current!);
            await using var pending = await Reserve(m, p, ct);
            bool started = false;
            try
            {
                var res = await Call(m, cmd, null, ct);
                if (!res.Ok && res.Status != 304) return res;
                started = res.Ok;
                var after = await Inspect(m, p.ContainerId, ct);
                // A normal short-lived container may exit before inspect.
                if (after == null || !EnginePolicy.Running(after))
                { if (p.Ports.Length > 0) await host.Unpublish(m, p.ContainerId, ct); return res; }
                if (!EnginePolicy.Reachable(after, p.Ports)) throw new EngineHttpFault(409, "the guest publication did not match its admitted plan");
                if (pending != null) await pending.Commit(ct);
                if (p.Ports.Length > 0)
                {
                    var active = await host.Publications(m, p.ContainerId, ct);
                    if (p.Ports.Any(port => !Owns(port, active))) throw new IOException("engine publication did not commit");
                }
                return res;
            }
            catch
            {
                if (started && !alreadyRunning)
                {
                    using var clean = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                    try
                    {
                        var undone = await Call(m, "POST", PathFor(p.ContainerId, "stop") + "?t=1", clean.Token);
                        if (!undone.Ok && undone.Status is not (304 or 404)) throw new IOException("guest Docker start rollback failed");
                    }
                    finally { if (p.Ports.Length > 0) await host.Unpublish(m, p.ContainerId, clean.Token); }
                }
                else if (started && p.Ports.Length > 0)
                {
                    // The workload preceded this operation: never stop it as a
                    // rollback, but do not advertise a now-unverified route.
                    using var clean = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                    await host.Unpublish(m, p.ContainerId, clean.Token);
                }
                throw;
            }
        }
        var response = await Call(m, cmd, null, ct);
        if (response.Ok || response.Status is 304 or 404)
        {
            if (action == "remove" || response.Status == 404) await Remove(m, plans, p, ct);
            else if (p.Ports.Length > 0)
            {
                var after = await Inspect(m, p.ContainerId, ct);
                if (after == null || !EnginePolicy.Running(after)) await host.Unpublish(m, p.ContainerId, ct);
            }
        }
        return response;
    }

    async Task<GuestReply> Projection(EngineBinding m, EngineHttp.Request req, bool inspect, CancellationToken ct)
    {
        var res = await Call(m, Upstream(req, null, identityEncoding: true), null, ct);
        if (!res.Ok) return res;
        var plans = Load(m);
        if (plans.Count == 0) return res;
        var content = res.Json;
        JsonObject[] rows = inspect ? [EnginePolicy.Object(content)] : (content as JsonArray ?? throw new IOException("invalid Docker list")).OfType<JsonObject>().ToArray();
        bool changed = false;
        foreach (var row in rows)
            if (row["Id"]?.GetValue<string>() is string id && plans.TryGetValue(id, out var p))
            {
                var actual = p.Ports.Length == 0 ? [] : await host.Publications(m, id, ct);
                EnginePolicy.Project(row, p, actual, inspect);
                changed = true;
            }
        return changed ? res with { Body = JsonSerializer.SerializeToUtf8Bytes(content) } : res;
    }

    static readonly Regex ContainerPath = new("^/containers/([^/]+)(?:/(start|restart|stop|kill|json))?/?$", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
    static readonly Regex LegacyHijackPath = new(@"^/(containers/[^/]+/attach|exec/[^/]+/start)/?$", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
    static readonly byte[] Continue = "HTTP/1.1 100 Continue\r\n\r\n"u8.ToArray();
    async Task<bool> Managed(Stream client, EngineHttp.Reader incoming, EngineBinding m, EngineHttp.Request req, EngineHttp.Frame frame,
        Action committing, CancellationToken ct)
    {
        var path = ContainerPath.Match(req.Route);
        string action = path.Success ? path.Groups[2].Value : "";
        bool create = req.Method == "POST" && req.Route.TrimEnd('/') == "/containers/create";
        bool projection = req.Method == "GET" && (action == "json" || req.Route.TrimEnd('/') == "/containers/json");
        bool life = path.Success && (req.Method == "POST" && action is "start" or "restart" or "stop" or "kill" || req.Method == "DELETE" && action.Length == 0);
        if (!create && !projection && !life) return false;
        if (req.Expect && frame.Kind != EngineHttp.BodyKind.None) await client.WriteAsync(Continue, ct);
        if (req.Head.Header("Content-Encoding") is { } encoding && !encoding.Equals("identity", StringComparison.OrdinalIgnoreCase))
            throw new EngineHttpFault(501, "encoded Docker bridge requests are not supported");
        var input = await incoming.Collect(frame, ct, create ? 1024 * 1024 : 0);
        await mutations.WaitAsync(ct);
        GuestReply answer;
        try
        {
            answer = create ? await Create(m, req, input, ct) : projection ? await Projection(m, req, action == "json", ct) :
                await Lifecycle(m, req, path.Groups[1].Value, req.Method == "DELETE" ? "remove" : action, ct);
        }
        finally { mutations.Release(); }
        answer.Head.Remove("Connection", "Keep-Alive");
        bool noBody = answer.Status is 204 or 304;
        if (noBody) answer.Head.Remove("Content-Length", "Transfer-Encoding", "Trailer");
        else EngineHttp.SetLength(answer.Head, answer.Body.Length);
        if (req.Close) answer.Head.Set("Connection", "close");
        committing();
        await client.WriteAsync(answer.Head.Serialize(), ct);
        if (!noBody) await client.WriteAsync(answer.Body, ct);
        return true;
    }

    async Task<bool> Pass(Stream client, EngineHttp.Reader incoming, EngineBinding m, EngineHttp.Request req, EngineHttp.Frame frame,
        Action committing, CancellationToken ct)
    {
        await RequireCurrent(m, ct);
        using var remote = await host.Open(m, ct);
        var response = new EngineHttp.Reader(remote);
        using var uploadCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        if (req.Expect && frame.Kind != EngineHttp.BodyKind.None) await client.WriteAsync(Continue, ct);
        await remote.WriteAsync(Upstream(req, null).Serialize(), ct);
        var upload = incoming.Body(frame, remote, true, uploadCts.Token);
        var reply = ReadFinal(response, ct, info => info.Status == 100 ? Task.CompletedTask : client.WriteAsync(info.Serialize(), ct).AsTask());
        bool keep = false;
        try
        {
            if (await Task.WhenAny(upload, reply) == upload) await upload;
            var h = await reply;
            var outbound = EngineHttp.Framing(h, true, req.Method);
            bool legacy = h.Status == 200 && outbound.Kind == EngineHttp.BodyKind.Close && req.Method == "POST" &&
                LegacyHijackPath.IsMatch(req.Route) && (h.Header("Content-Type")?.Split(';', 2)[0] is "application/vnd.docker.raw-stream" or "application/vnd.docker.multiplexed-stream");
            if (h.Status == 101 || legacy)
            {
                if (!legacy && (!req.Upgrade || !h.Token("Connection", "Upgrade") || !string.Equals(req.Head.Header("Upgrade"), h.Header("Upgrade"), StringComparison.OrdinalIgnoreCase)))
                    throw new IOException("unexpected guest Docker upgrade");
                await upload;
                committing();
                await client.WriteAsync(h.Serialize(), ct);
                using var tunnel = CancellationTokenSource.CreateLinkedTokenSource(ct);
                async Task Input() { await incoming.Raw(remote, tunnel.Token); await remote.FinishWriting(tunnel.Token); }
                var tx = Input(); var rx = response.Raw(client, tunnel.Token);
                var finished = await Task.WhenAny(tx, rx);
                if (!finished.IsCompletedSuccessfully || finished == rx) tunnel.Cancel();
                try { await Task.WhenAll(tx, rx); }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested && rx.IsCompletedSuccessfully) { }
                return false;
            }
            keep = !req.Close && upload.IsCompletedSuccessfully && outbound.Kind != EngineHttp.BodyKind.Close;
            h.Remove("Connection", "Keep-Alive", "Proxy-Connection");
            if (!keep) h.Set("Connection", "close");
            committing();
            await client.WriteAsync(h.Serialize(), ct);
            await response.Body(outbound, client, true, ct);
            return keep;
        }
        finally
        {
            if (!keep) uploadCts.Cancel();
            try { await upload; } catch (Exception e) when (e is IOException or OperationCanceledException) { }
            // On a failed upload the independent response read must also finish.
            if (!reply.IsCompleted) remote.Dispose();
            try { _ = await reply; } catch (Exception e) when (e is IOException or OperationCanceledException or ObjectDisposedException) { }
        }
    }

    internal async Task Serve(Stream client, CancellationToken ct)
    {
        var input = new EngineHttp.Reader(client);
        bool first = true;
        for (int request = 0; request < 2048 && !ct.IsCancellationRequested; request++)
        {
            bool committed = false;
            string method = "";
            try
            {
                using var idle = CancellationTokenSource.CreateLinkedTokenSource(ct);
                idle.CancelAfter(TimeSpan.FromSeconds(first ? 10 : 90));
                if (await input.ReadHead(idle.Token) is not EngineHttp.Head head) return;
                method = head.Line.StartsWith("HEAD ", StringComparison.Ordinal) ? "HEAD" : "";
                var req = EngineHttp.Parse(head);
                method = req.Method;
                first = false;
                var frame = EngineHttp.Framing(head, false, method);
                var m = await Resolve(ct);
                await Negotiate(m, ct);
                if (await Managed(client, input, m, req, frame, () => committed = true, ct)) { if (req.Close) return; continue; }
                if (!await Pass(client, input, m, req, frame, () => committed = true, ct)) return;
            }
            catch (OperationCanceledException) { return; }
            catch (Exception e) when (e is IOException or TimeoutException or JsonException or UnauthorizedAccessException or ArgumentException or InvalidOperationException)
            {
                if (!committed && !ct.IsCancellationRequested)
                {
                    int status = e is EngineHttpFault known ? known.Status : e is UnauthorizedAccessException ? 403 : 503;
                    string message = e is EngineHttpFault fault ? fault.Message : status == 403 ? "Docker host grant denied" : "Docker Engine bridge unavailable";
                    try { await EngineHttp.Error(client, status, message, method == "HEAD", ct); }
                    catch (Exception send) when (send is IOException or OperationCanceledException) { }
                }
                return;
            }
        }
    }

    internal static bool Baseline(JsonNode result, string architecture)
    {
        var api = new Version(1, 48);
        return architecture is ("amd64" or "arm64") &&
            result["Os"]?.GetValue<string>() == "linux" && result["Arch"]?.GetValue<string>() == architecture &&
            Version.TryParse(result["ApiVersion"]?.GetValue<string>(), out var max) && max >= api &&
            Version.TryParse(result["MinAPIVersion"]?.GetValue<string>(), out var min) && min <= api;
    }
    async Task Negotiate(EngineBinding m, CancellationToken ct, bool refresh = false)
    {
        bool Known() => Volatile.Read(ref reachable) is { } o && Fresh(o) && IsCurrent(m, o.Binding);
        if (!refresh && Known()) return;
        using var wait = CancellationTokenSource.CreateLinkedTokenSource(ct);
        wait.CancelAfter(TimeSpan.FromSeconds(5));
        try
        {
            await negotiator.WaitAsync(wait.Token);
            try
            {
                if (!refresh && Known()) return;
                var version = await Call(m, "GET", "/version", wait.Token, 65536);
                if (!version.Ok || !Baseline(version.Json, m.Architecture))
                {
                    ClearObservation(m);
                    throw new IOException($"{m.Architecture} Docker Engine API 1.48 is unavailable");
                }
                await RequireCurrent(m, wait.Token);
                Volatile.Write(ref reachable, new(m, Environment.TickCount64));
            }
            finally { negotiator.Release(); }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { throw new IOException("Docker Engine negotiation timed out"); }
    }
    async Task Reconcile(EngineBinding m, string? id, CancellationToken ct)
    {
        await mutations.WaitAsync(ct);
        try
        {
            var current = await Resolve(ct);
            if (!IsCurrent(m, current)) throw new EngineHttpFault(503, "the Docker event stream belongs to a retired run");
            m = current; // use current grant/rebind policy, not the subscription's earlier view
            var plans = Load(m);
            foreach (var p in plans.Values.Where(p => id == null || p.ContainerId == id).ToArray())
            {
                var state = await Inspect(m, p.ContainerId, ct);
                if (state == null) { await Remove(m, plans, p, ct); continue; }
                if (!EnginePolicy.Running(state) || !EnginePolicy.Reachable(state, p.Ports))
                {
                    if (p.Ports.Length > 0 && (await host.Publications(m, p.ContainerId, ct)).Length > 0)
                        await host.Unpublish(m, p.ContainerId, ct);
                    continue;
                }
                if (!m.AllowAutomaticRebind) continue; // a live fork never republishes inherited plans
                try { await using var lease = await Reserve(m, p, ct); if (lease != null) await lease.Commit(ct); }
                catch (Exception e) when (e is EngineHttpFault or UnauthorizedAccessException)
                { if (p.Ports.Length > 0) await host.Unpublish(m, p.ContainerId, ct); }
            }
        }
        finally { mutations.Release(); }
    }
    sealed class LineSink(Func<string, Task> line) : Stream
    {
        readonly MemoryStream spool = new();
        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default)
        {
            while (!buffer.IsEmpty)
            {
                int i = buffer.Span.IndexOf((byte)'\n');
                int n = i < 0 ? buffer.Length : i;
                if (spool.Length + n > EngineHttp.HeadLimit) throw new IOException("Docker event exceeds the limit");
                spool.Write(buffer.Span[..n]);
                if (i < 0) break;
                await line(System.Text.Encoding.UTF8.GetString(spool.ToArray()));
                spool.SetLength(0);
                buffer = buffer[(n + 1)..];
            }
        }
        protected override void Dispose(bool disposing) { if (disposing) spool.Dispose(); base.Dispose(disposing); }
        public override bool CanRead => false; public override bool CanWrite => true; public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() => throw new NotSupportedException();
        public override int Read(byte[] b, int o, int n) => throw new NotSupportedException();
        public override void Write(byte[] b, int o, int n) => throw new NotSupportedException();
        public override long Seek(long o, SeekOrigin from) => throw new NotSupportedException();
        public override void SetLength(long n) => throw new NotSupportedException();
    }
    async Task Events(EngineBinding m, CancellationToken ct)
    {
        using var s = await host.Open(m, ct);
        string filter = Uri.EscapeDataString("{\"type\":[\"container\"]}");
        await s.WriteAsync(NewHead("GET", "/events?filters=" + filter).Serialize(), ct);
        var reader = new EngineHttp.Reader(s);
        var h = await ReadFinal(reader, ct);
        if (h.Status != 200) throw new IOException("Docker events not available");
        using var sink = new LineSink(async line =>
        {
            if (string.IsNullOrWhiteSpace(line)) return;
            var row = JsonNode.Parse(line);
            if (row?["Action"]?.GetValue<string>() is "start" or "restart" or "die" or "stop" or "destroy" &&
                row["Actor"]?["ID"]?.GetValue<string>() is string id && EnginePolicy.ContainerId(id))
                await Reconcile(m, id, ct);
        });
        await reader.Body(EngineHttp.Framing(h, true, "GET"), sink, false, ct);
    }
    internal async Task Monitor(CancellationToken stop)
    {
        while (!stop.IsCancellationRequested)
        {
            try
            {
                using var period = CancellationTokenSource.CreateLinkedTokenSource(stop);
                // Re-probe regularly, also reconciling after any missed event.
                // Docker events may remain perfectly silent during this window.
                period.CancelAfter(TimeSpan.FromSeconds(18));
                var m = await Resolve(period.Token);
                await Negotiate(m, period.Token, refresh: true);
                // Open the subscription concurrently with the authoritative scan;
                // the periodic scan covers events in the pre-subscribe window.
                var events = Events(m, period.Token);
                try { await Reconcile(m, null, period.Token); await events; }
                finally { await period.CancelAsync(); try { await events; } catch (OperationCanceledException) { } }
            }
            catch (OperationCanceledException) when (!stop.IsCancellationRequested && Available) { }
            catch (Exception e) when (e is IOException or TimeoutException or UnauthorizedAccessException or JsonException or InvalidOperationException or ArgumentException or OperationCanceledException)
            { Volatile.Write(ref reachable, null); }
            try { await Task.Delay(TimeSpan.FromSeconds(1), stop); }
            catch (OperationCanceledException) { break; }
        }
    }

    internal async Task<object> ContainerView(bool all, int limit, string? cursor, CancellationToken ct)
    {
        var m = await Resolve(ct);
        if (limit is < 1 or > 100) throw new EngineHttpFault(400, "invalid Docker page size");
        string scope = m.InstanceId + m.RunId + (all ? "a" : "r") + ":";
        if (cursor != null && (!cursor.StartsWith(scope, StringComparison.Ordinal) || !EnginePolicy.ContainerId(cursor[scope.Length..])))
            throw new EngineHttpFault(400, "Docker cursor does not belong to this engine run and filter");
        string after = cursor == null ? "" : cursor[scope.Length..];
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(10));
        await Negotiate(m, deadline.Token);
        var result = await Call(m, "GET", "/containers/json?all=" + (all ? "1" : "0"), deadline.Token);
        if (!result.Ok || result.Json is not JsonArray rows) throw new IOException("Docker list unavailable");
        var page = rows.OfType<JsonObject>().Where(row => row["Id"]?.GetValue<string>() is string id && EnginePolicy.ContainerId(id) && string.CompareOrdinal(id, after) > 0)
            .OrderBy(row => row["Id"]!.GetValue<string>(), StringComparer.Ordinal).Take(limit + 1).ToArray();
        var resultRows = new List<ContainerRow>();
        int budget = 200000;
        foreach (var row in page.Take(limit))
        {
            var view = new ContainerRow(row["Id"]!.GetValue<string>(),
                (row["Names"] as JsonArray)?.Select(x => x?.GetValue<string>()).OfType<string>().Where(x => x is { Length: > 0 and <= 256 }).Take(16).ToArray() ?? [],
                Limit(row["Image"]?.GetValue<string>(), 512), Limit(row["State"]?.GetValue<string>(), 64), m.Name);
            budget -= JsonSerializer.SerializeToUtf8Bytes(view, Metadata).Length + 2;
            if (budget < 0) break;
            resultRows.Add(view);
        }
        return new { containers = resultRows, cursor = page.Length > resultRows.Count ? scope + resultRows[^1].ContainerId : null };
    }
    sealed record ContainerRow(string ContainerId, string[] Names, string Image, string State, string Name);
    static string Limit(string? s, int length) => string.IsNullOrEmpty(s) ? "unknown" : s.Length > length ? s[..length] : s;
}
