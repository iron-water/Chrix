// SPDX-License-Identifier: GPL-2.0-or-later
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using static Chrix.Product.IsolatedValues;

namespace Chrix.Product;

internal sealed partial class IsolatedService
{
    readonly Dictionary<string, (uint Generation, int Code)> exited = new(StringComparer.Ordinal);
    async Task Containers(IsolatedWire wire, IsolatedRequest req, IsolatedRoute r, RyukScope? scope, CancellationToken ct)
    {
        switch (r.Id)
        {
            case "containerCreate":
            {
                var body = await req.Json(ct);
                var created = await Locked(ct, () => Create(body, r, ct));
                await wire.Json(201, new { Id = created.Id, Warnings = System.Array.Empty<string>() }, req, ct); return;
            }
            case "containerList":
            {
                if (r.Flag("size")) throw IsolatedFault.Unsupported("container writable size is not available");
                var rows = await Locked(ct, () => List(r, scope));
                await wire.Json(200, rows, req, ct); return;
            }
            case "containerInspect":
            {
                if (r.Flag("size")) throw IsolatedFault.Unsupported("container writable size is not available");
                var value = await Locked(ct, async () => Inspect(await Current(Container(r.Resource, scope), ct)));
                await wire.Json(200, value, req, ct); return;
            }
            case "containerStart": case "containerRestart": case "containerStop": case "containerKill": case "containerDelete":
            {
                var code = await Locked(ct, async () =>
                {
                    var c = await Reconcile(Container(r.Resource, scope), ct, false);
                    switch (r.Id)
                    {
                        case "containerStart": return await Start(c, ct);
                        case "containerRestart":
                            _ = await Stop(c, r.Get("signal"), r.Int("t", 10, -1, 600), ct, autoRemove: false);
                            _ = await Start(OwnedId(c.Id), ct); return 204;
                        case "containerStop": return await Stop(c, r.Get("signal"), r.Int("t", 10, -1, 600), ct);
                        case "containerKill":
                            if (c.State != "running") throw new IsolatedFault(409, "container is not running");
                            await guest.Nerd(Machine(c), ["kill", "--signal", Signal(r.Get("signal"), "SIGKILL"), IsolatedGuest.ContainerName(c.GuestId!)], ct);
                            await Reconcile(c, ct); return 204;
                        default:
                            await Remove(c, r.Flag("force"), r.Flag("v"), ct); return 204;
                    }
                });
                await wire.Fixed(code, ReadOnlyMemory<byte>.Empty, null, req, ct); return;
            }
            case "containerWait":
                // Commit before waiting: Docker clients use the HTTP headers to confirm wait reached the daemon.
                await Wait(wire, req, r, ct); return;
            case "containerPrune":
            {
                var result = await Locked(ct, async () =>
                {
                    var filters = new IsolatedFilters(r.Get("filters"), "label", "label!", "until");
                    var ids = new List<string>();
                    foreach (var first in State.Containers.Values.Where(x => x.Intent != "create" && filters.Labels(x.Labels) &&
                                 filters.Any("until", u => x.Created <= Timestamp(u))).ToArray())
                    {
                        var c = await Reconcile(first, ct, false);
                        if (c.State == "running") continue;
                        await Remove(c, false, false, ct); ids.Add(c.Id);
                    }
                    return new { ContainersDeleted = ids.ToArray(), SpaceReclaimed = 0L };
                });
                await wire.Json(200, result, req, ct); return;
            }
            case "containerLogs": await Logs(wire, req, r, ct); return;
            case "containerAttach": await Attach(wire, req, r, ct); return;
            case "containerResize": await Resize(wire, req, r, false, ct); return;
            case "containerArchiveInfo": case "containerArchiveGet": case "containerArchivePut":
                await Archive(wire, req, r, ct); return;
            case "execCreate": case "execStart": case "execInspect": case "execResize":
                await ExecRoutes(wire, req, r, ct); return;
            default: throw IsolatedFault.Unsupported();
        }
    }
    object[] List(IsolatedRoute r, RyukScope? scope)
    {
        var f = new IsolatedFilters(r.Get("filters"), "id", "name", "label", "label!", "status", "ancestor", "network", "volume", "exited", "health", "publish", "expose");
        bool all = r.Flag("all");
        int limit = r.Int("limit", 2048, 0, 2048);
        return State.Containers.Values.Where(c => c.Intent != "create" && Owns(c, scope) && (all || c.State == "running" || r.Query.ContainsKey("limit")) &&
            f.Labels(c.Labels) && f.Any("id", v => c.Id.StartsWith(v, StringComparison.Ordinal)) && f.Any("name", v => c.Name.Contains(v.TrimStart('/'), StringComparison.Ordinal)) &&
            f.Equal("status", c.State) && f.Any("ancestor", v => c.ImageName == v || c.ImageId == v || c.ImageDigest == v) &&
            f.Any("network", v => c.Networks.Any(n => n.Id == v || State.Networks.GetValueOrDefault(n.Id)?.Name == v)) &&
            f.Any("volume", v => c.Mounts.Any(m => m.Source == v || m.Target == v)) &&
            f.Any("exited", v => c.State == "exited" && v == c.ExitCode.ToString(CultureInfo.InvariantCulture)) &&
            f.Equal("health", c.Health ?? "none") && f.Any("publish", v => c.Ports.Any(p => p.Key == v || p.ContainerPort.ToString(CultureInfo.InvariantCulture) == v)) &&
            f.Any("expose", v => c.Exposed.Contains(v) || c.Exposed.Any(p => p.Split('/')[0] == v)))
            .OrderByDescending(c => c.Created).Take(limit == 0 ? 2048 : limit).Select(Summary).ToArray();
    }
    object Summary(IsolatedContainer c) => new
    {
        Id = c.Id, Names = new[] { "/" + c.Name }, Image = c.ImageName, ImageID = c.ImageId, Command = string.Join(' ', c.Entrypoint.Concat(c.Cmd)),
        Created = c.Created.ToUnixTimeSeconds(), c.State, Status = StatusText(c), c.Labels,
        Ports = c.Exposed.SelectMany(key =>
        {
            var (port, protocol) = Port(key);
            var mapped = Effective(c).Where(p => p.Key == key).Select(p => (object)new { IP = p.HostIp, PrivatePort = port, PublicPort = p.HostPort, Type = protocol }).ToArray();
            return mapped.Length != 0 ? mapped : [(object)new { PrivatePort = port, Type = protocol }];
        }).ToArray(),
        HostConfig = new { NetworkMode = NetworkMode(c) }, NetworkSettings = new { Networks = EndpointView(c) }, Mounts = MountView(c)
    };
    static string StatusText(IsolatedContainer c) => c.State switch
    {
        "running" => c.Health is null ? "Up" : "Up (" + c.Health + ")", "exited" => $"Exited ({c.ExitCode})", _ => "Created"
    };
    string NetworkMode(IsolatedContainer c) => c.Networks.FirstOrDefault() is { } net ? State.Networks.GetValueOrDefault(net.Id)?.Name ?? "none" : "none";
    IsolatedPort[] Effective(IsolatedContainer c) => c.State == "running" && publications.TryGetValue(c.Id, out var lease) && lease.Active ? lease.Ports : [];
    object EndpointView(IsolatedContainer c) => c.Networks.Where(n => State.Networks.ContainsKey(n.Id)).ToDictionary(n => State.Networks[n.Id].Name, n =>
    {
        string address = addresses.GetValueOrDefault(c.Id)?.GetValueOrDefault(IsolatedGuest.NetworkName(n.Id)) ?? "";
        return new { NetworkID = n.Id, EndpointID = address == "" ? "" : c.Id, IPAddress = address, IPPrefixLen = address == "" ? 0 : State.Networks[n.Id].PrefixLength,
            Gateway = address == "" ? "" : State.Networks[n.Id].Gateway, n.Aliases, MacAddress = "", GlobalIPv6Address = "" };
    });
    object[] MountView(IsolatedContainer c) => c.Mounts.Select(x => (object)new
    {
        Type = x.Type is "anonymous" ? "volume" : x.Type is "ryuk" ? "bind" : x.Type, Destination = x.Target, RW = !x.ReadOnly,
        Source = x.Type == "ryuk" ? "/var/run/docker.sock" : x.Source, Name = x.Type is "volume" or "anonymous" ? x.Source : "",
        Mode = x.ReadOnly ? "ro" : "rw", Propagation = "", Driver = x.Type is "volume" or "anonymous" ? "local" : ""
    }).ToArray();
    object Inspect(IsolatedContainer c) => new
    {
        Id = c.Id, Created = c.Created.ToString("O"), Name = "/" + c.Name, Image = c.ImageId, Platform = "linux", RestartCount = Math.Max(0L, c.Generation - 1L),
        Path = c.Entrypoint.Concat(c.Cmd).FirstOrDefault() ?? "", Args = c.Entrypoint.Concat(c.Cmd).Skip(1).ToArray(),
        State = new { Status = c.State, Running = c.State == "running", Paused = false, Restarting = c.Intent == "start" && c.State == "exited", OOMKilled = false,
            Dead = false, c.ExitCode, Error = "", StartedAt = FormatTime(c.Started), FinishedAt = FormatTime(c.Finished),
            Health = c.Health == null ? null : new { Status = c.Health } },
        Config = new { Image = c.ImageName, c.Hostname, c.User, c.WorkingDir, c.Env, c.Entrypoint, c.Cmd, c.Tty, c.OpenStdin, c.Labels, c.StopSignal,
            Healthcheck = Some(c.Healthcheck) ? (JsonElement?)c.Healthcheck : null, ExposedPorts = c.Exposed.ToDictionary(x => x, _ => new { }) },
        HostConfig = new { c.AutoRemove, NetworkMode = NetworkMode(c), PortBindings = PortView(c, c.Ports), Privileged = false, PublishAllPorts = false },
        NetworkSettings = new { Ports = PortView(c, Effective(c)), Networks = EndpointView(c), IPAddress = addresses.GetValueOrDefault(c.Id)?.Values.FirstOrDefault() ?? "" },
        Mounts = MountView(c), Chrix = new { Placement = c.Placement.StartsWith("project:", StringComparison.Ordinal) ? "project" : "container", c.Restored, c.StartMilliseconds, MachineId = c.Machine?.InstanceId }
    };
    static string FormatTime(DateTimeOffset? time) => time?.ToString("O") ?? "0001-01-01T00:00:00Z";
    static object PortView(IsolatedContainer c, IsolatedPort[] plan) => c.Exposed.ToDictionary(x => x, x =>
    {
        var bindings = plan.Where(p => p.Key == x).Select(p => new { p.HostIp, HostPort = p.HostPort == 0 ? "" : p.HostPort.ToString(CultureInfo.InvariantCulture) }).ToArray();
        return bindings.Length == 0 ? null : bindings;
    });

    async Task<IsolatedContainer> Create(JsonElement body, IsolatedRoute route, CancellationToken ct)
    {
        Options(body, "Image", "Cmd", "Entrypoint", "Env", "User", "WorkingDir", "Hostname", "Domainname", "Labels", "Healthcheck", "Tty", "OpenStdin",
            "StdinOnce", "AttachStdin", "AttachStdout", "AttachStderr", "ExposedPorts", "Volumes", "StopSignal", "HostConfig", "NetworkingConfig", "StopTimeout");
        if (Flag(body, "StdinOnce") && !Flag(body, "OpenStdin") || Text(body, "Domainname") != "" || Number(body, "StopTimeout", 10) != 10)
            throw IsolatedFault.Unsupported("unsupported container configuration");
        string requestedImage = Text(body, "Image");
        var image = ResolveImage(requestedImage);
        string arch = PlatformArch(route.Get("platform"), image.Arch);
        if (arch != image.Arch) throw IsolatedFault.Missing("image for requested platform");
        if (arch != Arch) throw IsolatedFault.Unavailable("installed isolated fixture does not support the requested architecture");
        string id = Id(), name = Token(route.Get("name", "chrix-" + id[..12]), "container name");
        if (State.Containers.Values.Any(c => c.Name == name)) throw new IsolatedFault(409, "container name already in use");
        if (State.Containers.Count >= 2048) throw new IsolatedFault(409, "isolated container limit reached");
        var labels = Map(image.Config, "Labels"); foreach (var kv in Map(body, "Labels")) labels[kv.Key] = kv.Value;
        string placement = Scope(labels, id);
        var config = At(body, "HostConfig");
        Options(config, "NetworkMode", "PortBindings", "PublishAllPorts", "Binds", "Mounts", "Tmpfs", "AutoRemove", "RestartPolicy", "LogConfig",
            "ConsoleSize", "ShmSize", "IpcMode", "CgroupnsMode", "MemorySwappiness");
        var restart = At(config, "RestartPolicy"); var logging = At(config, "LogConfig");
        Options(restart, "Name", "MaximumRetryCount"); Options(logging, "Type", "Config");
        if (Text(restart, "Name") is not ("" or "no") || Number(restart, "MaximumRetryCount") != 0 || Text(logging, "Type") is not ("" or "json-file") ||
            Object(logging, "Config").Length != 0 || Text(config, "IpcMode") is not ("" or "private") || Text(config, "CgroupnsMode") is not ("" or "private") ||
            Number(config, "ShmSize") is not (0 or 67108864) || Number(config, "MemorySwappiness", -1, -1, 100) != -1)
            throw IsolatedFault.Unsupported("unsupported container runtime setting");
        if (Array(config, "ConsoleSize").Any(x => !Default(x))) throw IsolatedFault.Unsupported("initial console size is not supported");
        var joins = Joins(body, config, labels, placement, name);
        var ports = PortPlan(body, config, placement, out var exposed, image.Config);
        if (ports.Length != 0 && joins.Length == 0) throw IsolatedFault.Unsupported("port publishing requires an isolated bridge");
        var mounts = MountPlan(body, config, image.Config, labels, image.Digest, id, out var session);
        var imageEnv = Strings(image.Config, "Env"); var reqEnv = Strings(body, "Env");
        var env = Environment(imageEnv, reqEnv);
        if (imageEnv.Any(x => x.Contains('=') && !env.Any(e => e.StartsWith(x[..(x.IndexOf('=') + 1)], StringComparison.Ordinal))))
            throw IsolatedFault.Unsupported("guest runtime cannot remove an inherited image variable");
        var health = At(body, "Healthcheck"); if (!Some(health)) health = At(image.Config, "Healthcheck");
        if (!Some(health)) health = JsonSerializer.SerializeToElement<object?>(null);
        ValidateHealth(health);
        string hostname = Text(body, "Hostname", "chrix"); if (hostname == "") hostname = "chrix";
        _ = Token(hostname, "container hostname");
        var c = new IsolatedContainer(id, name, placement, arch, requestedImage, image.Digest, image.ConfigDigest,
            Strings(body, "Entrypoint", Strings(image.Config, "Entrypoint")).Where(x => x != "").ToArray(), Strings(body, "Cmd", Strings(image.Config, "Cmd")), env,
            Text(body, "User", Text(image.Config, "User")), Text(body, "WorkingDir", Text(image.Config, "WorkingDir")), hostname,
            Flag(body, "Tty"), Flag(body, "OpenStdin"), Flag(config, "AutoRemove"), labels, joins, mounts, ports, exposed, health,
            Signal(Text(body, "StopSignal", Text(image.Config, "StopSignal"))), session, DateTimeOffset.UtcNow, GuestId: id);
        if (CanDefer(c))
        {
            // Docker create must not run a saved task. Keep the resource in
            // 'created' state until start, with no temporary guest or cold import.
            foreach (var m in c.Mounts.Where(m => m.Type == "anonymous"))
                State.Volumes.Add(m.Source, new(m.Source, placement, new(c.Labels, StringComparer.Ordinal), true, c.Created));
            State.Containers.Add(id, c); Save(); Emit(c, "create"); return c;
        }
        return await Materialize(c, ct, creating: true);
    }

    async Task<IsolatedContainer> Materialize(IsolatedContainer c, CancellationToken ct, bool creating = false)
    {
        if (c.Machine != null) return c;
        if (c.State != "created" || c.Intent != null || c.Generation != 0 || c.GuestId != c.Id)
            throw IsolatedFault.Unavailable("invalid deferred container state");
        string id = c.Id, placement = c.Placement, arch = c.Arch;
        var image = ResolveImage(c.ImageDigest);
        var joins = c.Networks;
        c = c with { Intent = "create" };
        State.Containers[id] = c; Save();
        try
        {
            var machine = await Platform.Provision(placement, arch, ct);
            if (machine.Arch != arch || State.Containers.Values.Any(other => other.Machine == machine && other.Placement != placement))
                throw IsolatedFault.Unavailable("placement identity does not match image or scope");
            c = c with { Machine = machine }; State.Containers[id] = c; Save();
            for (int i = 0; i < c.Mounts.Length; i++)
            {
                var requested = c.Mounts[i];
                if (requested.Type != "bind") continue;
                var admitted = await Platform.Bind(machine, c.Id, requested, ct);
                if (admitted.Type != requested.Type || admitted.Source != requested.Source || admitted.Target != requested.Target ||
                    admitted.ReadOnly != requested.ReadOnly || admitted.Grant is not { Length: > 0 and <= 256 } || admitted.GuestSource == null ||
                    !admitted.GuestSource.StartsWith("/run/chrix-isolated/shares/", StringComparison.Ordinal))
                {
                    if (admitted.Grant != null) await Platform.Unbind(machine, c.Id, admitted, ct);
                    throw new IsolatedFault(403, "invalid admitted share mapping");
                }
                _ = Path(admitted.GuestSource);
                var mapped = c.Mounts.ToArray(); mapped[i] = admitted; c = c with { Mounts = mapped };
                State.Containers[id] = c; Save();
            }
            var networks = joins.Select(x => State.Networks[x.Id]).ToArray();
            await EnsureNetworks(machine, placement, networks, ct);
            await EnsureVolumes(c, ct);
            string tar = await images.Export([(image, [IsolatedImages.GuestTag(image.Digest)])], false, ct);
            try { await Platform.PrepareImage(machine, image, tar, ct); }
            finally { File.Delete(tar); }
            await guest.Create(c, networks, IsolatedImages.GuestTag(image.Digest), ct);
            var observed = await guest.Inspect(machine, id, ct);
            if (observed?.Status != "created") throw IsolatedFault.Unavailable("containerd did not confirm container creation");
            c = c with { Intent = null }; State.Containers[id] = c; Save();
            if (creating) Emit(c, "create");
            return c;
        }
        catch
        {
            using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(8));
            try { await Remove(c, true, true, cleanup.Token, silent: true); }
            catch (Exception e) when (e is IsolatedFault or IOException or OperationCanceledException) { /* durable intent retained for reconcile */ }
            throw;
        }
    }
    static string PlatformArch(string requested, string fallback) => IsolatedValues.Platform(requested, fallback);
    IsolatedPort[] PortPlan(JsonElement body, JsonElement config, string placement, out string[] exposed, JsonElement image)
    {
        var plan = new List<IsolatedPort>();
        var keys = Object(image, "ExposedPorts").Concat(Object(body, "ExposedPorts")).Select(p => p.Name).ToList();
        var used = State.Containers.Values.Where(x => x.Placement == placement).SelectMany(x => x.Ports).Select(x => x.GuestPort).ToHashSet();
        int TakeGuestPort()
        {
            for (int n = 24000; n < 32000; n++) if (used.Add(n)) return n;
            throw new IsolatedFault(409, "guest port quota reached");
        }
        foreach (var row in Object(config, "PortBindings"))
        {
            var (port, proto) = Port(row.Name); string key = $"{port}/{proto}";
            keys.Add(key);
            if (!Some(row.Value)) continue;
            if (row.Value.ValueKind != JsonValueKind.Array) throw IsolatedFault.Bad("invalid port binding array");
            foreach (var binding in row.Value.EnumerateArray())
            {
                Options(binding, "HostIp", "HostPort");
                string host = Text(binding, "HostIp"); if (host == "") host = "127.0.0.1";
                if (!IPAddress.TryParse(host, out var ip) || ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork || ip.ToString() != host ||
                    ip.GetAddressBytes()[0] is 0 or >= 224) throw new IsolatedFault(403, "port publication requires a concrete IPv4 address");
                string raw = Text(binding, "HostPort");
                if (raw != "" && (!int.TryParse(raw, NumberStyles.None, CultureInfo.InvariantCulture, out int n) || n is < 0 or > 65535))
                    throw IsolatedFault.Bad("invalid host port");
                int hp = raw == "" ? 0 : int.Parse(raw, CultureInfo.InvariantCulture);
                if (plan.Count >= 64) throw IsolatedFault.Bad("too many port publications");
                plan.Add(new(key, proto, port, host, hp, TakeGuestPort()));
            }
        }
        exposed = keys.Select(x => { var (p, t) = Port(x); return $"{p}/{t}"; }).Distinct(StringComparer.Ordinal).ToArray();
        if (Flag(config, "PublishAllPorts"))
            foreach (string key in exposed.Where(x => !plan.Any(p => p.Key == x)))
            {
                var (p, t) = Port(key); plan.Add(new(key, t, p, "127.0.0.1", 0, TakeGuestPort()));
            }
        if (plan.Count > 64 || exposed.Length > 128) throw IsolatedFault.Bad("too many container ports");
        return plan.ToArray();
    }
    IsolatedMount[] MountPlan(JsonElement body, JsonElement config, JsonElement image, Dictionary<string, string> labels,
        string digest, string id, out string? session)
    {
        var mounts = new Dictionary<string, IsolatedMount>(StringComparer.Ordinal);
        string? authorizedSession = null;
        void Add(string kind, string source, string target, string mode)
        {
            _ = Path(target);
            if (mode is not ("rw" or "ro")) throw IsolatedFault.Unsupported("unsupported mount mode");
            if (kind == "bind" && source == "/var/run/docker.sock" && target == "/var/run/docker.sock")
            {
                if (!options.RyukImages.Contains(digest) || labels.GetValueOrDefault("org.testcontainers") != "true" ||
                    labels.GetValueOrDefault("org.testcontainers.sessionId") is not { Length: > 0 } owner)
                    throw new IsolatedFault(403, "Docker socket is restricted to an approved Ryuk session");
                authorizedSession = Token(owner, "Ryuk session"); kind = "ryuk"; source = ""; mode = "ro";
            }
            else if (kind == "bind")
            {
                if (source.Length < 4 || !char.IsAsciiLetter(source[0]) || source[1] != ':' || source[2] is not ('\\' or '/') ||
                    source[3..].Split('\\', '/').Any(p => p is "" or "." or ".." || p.Any(ch => ch is ':' or '*' or '?' or '"' or '<' or '>' or '|' || char.IsControl(ch))))
                    throw IsolatedFault.Unsupported("isolated bind source must be an existing absolute Windows drive directory");
            }
            else if (kind == "volume")
            {
                if (source == "") { kind = "anonymous"; source = Sha(Encoding.UTF8.GetBytes(id + "\0" + target))[7..]; }
                else source = Token(source, "volume name");
            }
            else if (kind != "tmpfs" || source != "") throw IsolatedFault.Unsupported("unsupported isolated mount type");
            if (!mounts.TryAdd(target, new(kind, source, target, mode == "ro"))) throw IsolatedFault.Bad("duplicate mount target");
        }
        foreach (var m in Array(config, "Mounts"))
        {
            Options(m, "Type", "Source", "Target", "ReadOnly");
            Add(Text(m, "Type"), Text(m, "Source"), Text(m, "Target"), Flag(m, "ReadOnly") ? "ro" : "rw");
        }
        foreach (var bind in Strings(config, "Binds"))
        {
            int at = bind.IndexOf(':', bind.Length >= 3 && char.IsAsciiLetter(bind[0]) && bind[1] == ':' ? 2 : 0);
            if (at <= 0) throw IsolatedFault.Bad("invalid short mount syntax");
            string source = bind[..at]; var rest = bind[(at + 1)..].Split(':', 2);
            Add(source.Contains('/') || source.Contains('\\') || source.Contains(':') ? "bind" : "volume", source, rest[0], rest.Length == 1 ? "rw" : rest[1]);
        }
        foreach (var m in Object(config, "Tmpfs"))
        {
            if (m.Value.ValueKind != JsonValueKind.String) throw IsolatedFault.Bad("invalid tmpfs option");
            string value = m.Value.GetString()!;
            Add("tmpfs", "", m.Name, value == "" ? "rw" : value);
        }
        foreach (var explicitMount in Object(image, "Volumes").Concat(Object(body, "Volumes")))
            if (!mounts.ContainsKey(explicitMount.Name)) Add("volume", "", explicitMount.Name, "rw");
        if (authorizedSession != null && mounts.Keys.Any(x => x != "/var/run/docker.sock" && (x == "/run" || x == "/var/run")))
            throw IsolatedFault.Bad("mount overlaps the Ryuk socket directory");
        session = authorizedSession; return mounts.Values.ToArray();
    }
    async Task Release(string id)
    {
        if (publications.Remove(id, out var pub)) await pub.DisposeAsync();
    }
    async Task<IIsolatedPublication?> Reserve(IsolatedContainer c, CancellationToken ct)
    {
        if (c.Ports.Length == 0) return null;
        var lease = await Platform.Reserve(Machine(c), c.Id, c.Ports, ct);
        try
        {
            if (lease.Ports.Length != c.Ports.Length) throw IsolatedFault.Unavailable("P1 did not reserve all requested ports");
            foreach (var p in c.Ports)
            {
                var resolved = lease.Ports.SingleOrDefault(x => x.GuestPort == p.GuestPort);
                if (resolved == null || resolved.Key != p.Key || resolved.Protocol != p.Protocol || resolved.ContainerPort != p.ContainerPort ||
                    resolved.HostIp != p.HostIp || resolved.HostPort is < 1 or > 65535 || p.HostPort != 0 && p.HostPort != resolved.HostPort)
                    throw IsolatedFault.Unavailable("P1 binding does not match the publish plan");
            }
            return lease;
        }
        catch { await lease.DisposeAsync(); throw; }
    }
    async Task RoutePublication(IsolatedContainer c, Dictionary<string, string> observed, CancellationToken ct)
    {
        if (c.Ports.Length == 0) return;
        string ip = c.Networks.Select(n => observed.GetValueOrDefault(IsolatedGuest.NetworkName(n.Id))).FirstOrDefault(p => p != null)
            ?? throw IsolatedFault.Unavailable("publication target has no admitted IPv4 address");
        await guest.Require(Machine(c), "publication", ["install", c.GuestId!, ip,
            .. c.Ports.Select(p => $"{p.Protocol}:{p.GuestPort}:{p.ContainerPort}")], ct);
    }
    async Task RevokeGuestPublication(IsolatedContainer c, CancellationToken ct)
    {
        if (c.Ports.Length == 0 || c.Machine == null) return;
        try { await guest.Require(c.Machine, "publication", ["remove", c.GuestId!], ct); }
        catch (Exception e) when (e is IOException or IsolatedFault or OperationCanceledException) { }
    }
    async Task<int> Start(IsolatedContainer c, CancellationToken ct)
    {
        if (c.State == "running") return 304;
        if (c.Intent != null) throw IsolatedFault.Unavailable("container transaction requires reconciliation");
        long timer = Stopwatch.GetTimestamp();
        if (c.Machine != null)
            await Platform.CheckBinds(c.Machine, c.Id, c.Mounts.Where(x => x.Type == "bind").ToArray(), ct);
        var restored = c.State == "created" ? await TryTemplate(c, ct) : null;
        if (restored == null && c.Machine == null) c = await Materialize(c, ct);
        var original = c;
        if (restored != null) c = restored;
        IIsolatedPublication? lease = null;
        var launch = c with { Intent = "start", Generation = c.Generation + 1 };
        State.Containers[c.Id] = launch; Save();
        try
        {
            lease = await Reserve(c, ct);
            if (c.RyukSession != null) await StartRyuk(c, ct);
            if (restored == null)
            {
                await RefreshDns(c, ct, starting: true);
                var start = await guest.Run(Machine(c), "nerd", ["start", IsolatedGuest.ContainerName(c.GuestId!)], ct, reportFailure: true);
                // nerdctl start is a launch command, not a wait on the application. A failed CLI command
                // cannot publish or adopt a possibly pre-existing task.
                if (start.Exit != 0) throw IsolatedFault.Unavailable("containerd rejected workload start");
            }
            var observed = await guest.Inspect(Machine(c), c.GuestId!, ct);
            if (observed?.Status is not ("running" or "exited")) throw IsolatedFault.Unavailable("containerd did not confirm start");
            c = launch with { Intent = null, State = "running", Started = restored == null ? observed.Started : DateTimeOffset.UtcNow,
                Finished = null, ExitCode = 0, Restored = restored != null, StartMilliseconds = Stopwatch.GetElapsedTime(timer).TotalMilliseconds,
                Health = HealthCommand(c).Length == 0 ? null : restored != null ? "healthy" : "starting" };
            addresses[c.Id] = observed.Ips;
            if (lease != null && observed.Status == "running")
            {
                await RoutePublication(c, observed.Ips, ct);
                await lease.Commit(ct);
                if (!lease.Active) throw IsolatedFault.Unavailable("P1 did not activate reserved routes");
                publications.Add(c.Id, lease); lease = null;
            }
            State.Containers[c.Id] = c;
            if (observed.Status == "running") await RefreshDns(c, ct);
            if (restored != null) CommitRestoredVolumes(c);
            Save(); Emit(c, "start");
            if (observed.Status == "exited") await Exit(c, observed.ExitCode, observed.Finished, ct, false);
            else RecordObservation(c);
            if (restored != null)
            {
                // Commit first. Do not let cleanup of the superseded, known-private placement roll back the active child.
                try { await RetireReplaced(original, c, ct); }
                catch (Exception e) when (e is IOException or IsolatedFault or OperationCanceledException) { }
            }
            return 204;
        }
        catch
        {
            if (lease != null) await lease.DisposeAsync();
            await Release(c.Id); StopRyuk(c.Id);
            using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(8));
            try
            {
                await RevokeGuestPublication(c, cleanup.Token);
                if (restored != null)
                {
                    await Platform.Retire(Machine(c), cleanup.Token);
                    State.Containers[original.Id] = original; Save();
                    if (!ct.IsCancellationRequested) return await StartWithoutRestore(original, ct);
                }
                else
                {
                    var stopped = await StopGuest(c, "SIGKILL", 0, cleanup.Token);
                    if (stopped?.Status == "exited") await Exit(c, stopped.ExitCode, stopped.Finished, cleanup.Token, false);
                    else { State.Containers[c.Id] = original; Save(); await RefreshDns(original, cleanup.Token, bestEffort: true); }
                }
            }
            catch (Exception e) when (e is IOException or IsolatedFault or OperationCanceledException) { }
            throw;
        }
    }
    readonly HashSet<string> coldOnce = new(StringComparer.Ordinal);
    async Task<int> StartWithoutRestore(IsolatedContainer c, CancellationToken ct)
    {
        coldOnce.Add(c.Id);
        try { return await Start(c, ct); }
        finally { coldOnce.Remove(c.Id); }
    }
    async Task<int> Stop(IsolatedContainer c, string signal, int seconds, CancellationToken ct, bool autoRemove = true)
    {
        if (c.State != "running") return 304;
        var observed = await StopGuest(c, Signal(signal, c.StopSignal), seconds, ct);
        if (observed?.Status != "exited") throw IsolatedFault.Unavailable("containerd did not confirm workload exit");
        await Exit(c, observed.ExitCode, observed.Finished, ct, autoRemove);
        return 204;
    }
    async Task<IsolatedGuest.Observation?> StopGuest(IsolatedContainer c, string signal, int seconds, CancellationToken ct)
    {
        var machine = Machine(c); string id = c.GuestId!;
        var state = await guest.Inspect(machine, id, ct);
        if (state?.Status != "running") return state;
        var sent = await guest.Run(machine, "nerd", ["kill", "--signal", signal, IsolatedGuest.ContainerName(id)], ct);
        if (sent.Exit != 0)
        {
            state = await guest.Inspect(machine, id, ct);
            if (state?.Status != "running") return state;
            throw new IsolatedFault(500, "containerd rejected the stop signal");
        }
        long deadline = seconds < 0 ? long.MaxValue : System.Environment.TickCount64 + seconds * 1000L;
        var forced = signal is "SIGKILL" or "9";
        if (forced) deadline = System.Environment.TickCount64 + 10000;
        while (true)
        {
            state = await guest.Inspect(machine, id, ct);
            if (state?.Status != "running") return state;
            if (System.Environment.TickCount64 >= deadline)
            {
                if (forced) throw IsolatedFault.Unavailable("container did not exit after kill");
                await guest.Nerd(machine, ["kill", "--signal", "SIGKILL", IsolatedGuest.ContainerName(id)], ct);
                forced = true; deadline = System.Environment.TickCount64 + 10000;
            }
            await Task.Delay(100, ct);
        }
    }
    async Task<IsolatedContainer> Exit(IsolatedContainer c, int exitCode, DateTimeOffset? finish, CancellationToken ct, bool autoRemove)
    {
        await Release(c.Id); StopRyuk(c.Id); addresses.Remove(c.Id); nextChecks.Remove(c.Id); healthFailures.Remove(c.Id);
        await RevokeGuestPublication(c, ct);
        exited[c.Id] = (c.Generation, exitCode);
        if (exited.Count > 4096) exited.Remove(exited.Keys.First());
        c = c with { State = "exited", Intent = null, ExitCode = exitCode, Finished = finish ?? DateTimeOffset.UtcNow, Health = null };
        State.Containers[c.Id] = c; Save(); Emit(c, "die", ("exitCode", exitCode.ToString(CultureInfo.InvariantCulture)));
        await RefreshDns(c, ct, bestEffort: true);
        if (autoRemove && c.AutoRemove) await Remove(c, false, true, ct);
        return c;
    }
    async Task Remove(IsolatedContainer c, bool force, bool volumes, CancellationToken ct, bool silent = false)
    {
        if (c.State == "running" && !force) throw new IsolatedFault(409, "container is running");
        if (c.Machine != null)
        {
            bool running = await Platform.Running(c.Machine, ct);
            if (!running)
            {
                // A stopped disk still owns an OCI object and logs. Never drop the record and call that guest deletion.
                if (c.Intent != "create") throw IsolatedFault.Unavailable("start the placement before container removal");
            }
            else
            {
                var actual = await guest.Inspect(c.Machine, c.GuestId!, ct);
                if (actual?.Status == "running" && !force) throw new IsolatedFault(409, "container is running");
                if (c.Intent != "create") { c = c with { Intent = "delete" }; State.Containers[c.Id] = c; Save(); }
                if (actual?.Status == "running")
                {
                    var stopped = await StopGuest(c, "SIGKILL", 0, ct);
                    if (stopped?.Status != "exited") throw IsolatedFault.Unavailable("containerd did not confirm forced exit");
                    exited[c.Id] = (c.Generation, stopped.ExitCode);
                }
                await Release(c.Id); StopRyuk(c.Id);
                await RevokeGuestPublication(c, ct);
                if (actual != null) await guest.Nerd(c.Machine, ["rm", IsolatedGuest.ContainerName(c.GuestId!)], ct);
                if (await guest.Inspect(c.Machine, c.GuestId!, ct) != null) throw IsolatedFault.Unavailable("containerd did not confirm container deletion");
                if (volumes) foreach (var m in c.Mounts.Where(x => x.Type == "anonymous"))
                {
                    await guest.Require(c.Machine, "volume", ["remove", IsolatedGuest.MountRoot(m.GuestSource ?? m.Source)], ct);
                    State.Volumes.Remove(m.Source);
                }
            }
        }
        if (c.Machine == null && volumes)
            foreach (var m in c.Mounts.Where(m => m.Type == "anonymous"))
                if (State.Volumes.TryGetValue(m.Source, out var v) && v.Anonymous && v.Machine == null && v.Placement == c.Placement)
                    State.Volumes.Remove(m.Source);
        if (c.Machine != null)
            foreach (var m in c.Mounts.Where(x => x.Type == "bind" && x.Grant != null)) await Platform.Unbind(c.Machine, c.Id, m, ct);
        await Release(c.Id); StopRyuk(c.Id); addresses.Remove(c.Id); nextChecks.Remove(c.Id); healthFailures.Remove(c.Id);
        cleanFirstStart.Remove(c.Id); interactiveContainers.Remove(c.Id); captureTried.RemoveWhere(x => x.Item1 == c.Id);
        foreach (string e in State.Execs.Where(x => x.Value.ContainerId == c.Id).Select(x => x.Key).ToArray()) State.Execs.Remove(e);
        recent.Remove(c.Id);
        State.Containers.Remove(c.Id); Save(); if (!silent) Emit(c, "destroy");
        await RefreshDns(c, ct, bestEffort: true);
        if (c.Machine != null && !State.Containers.Values.Any(x => x.Machine == c.Machine) && !State.Volumes.Values.Any(x => x.Machine == c.Machine) &&
            !State.Templates.Values.Any(x => x.Source == c.Machine))
        {
            try { await Platform.Retire(c.Machine, ct); }
            catch (Exception e) when (e is IsolatedFault or IOException or OperationCanceledException) { }
        }
    }
    // State changes and publication revocation must always win over a recent probe.
    readonly Dictionary<string, (IsolatedContainer Container, long At)> recent = new(StringComparer.Ordinal);
    void RecordObservation(IsolatedContainer c) => recent[c.Id] = (c, Stopwatch.GetTimestamp());
    bool IsRecent(IsolatedContainer c) => c.State == "running" && c.Intent == null &&
        recent.TryGetValue(c.Id, out var last) && ReferenceEquals(last.Container, c) &&
        Stopwatch.GetElapsedTime(last.At) < TimeSpan.FromSeconds(2) &&
        (c.Ports.Length == 0 || publications.TryGetValue(c.Id, out var p) && p.Active) &&
        !c.Networks.Any(n => networkSwitch.HasFailed(n.Id));
    Task<IsolatedContainer> Current(IsolatedContainer c, CancellationToken ct) =>
        IsRecent(c) ? Task.FromResult(c) : Reconcile(c, ct, false);

    async Task<IsolatedContainer> Reconcile(IsolatedContainer c, CancellationToken ct, bool reap = true)
    {
        if (c.Intent == "create") { await Remove(c, true, true, ct, silent: true); return c; }
        if (c.Intent == "delete")
        {
            await Remove(c, true, true, ct);
            if (!reap) throw IsolatedFault.Missing("container");
            return c with { State = "removed" };
        }
        if (c.State != "running" && c.Intent == null)
        {
            if (reap && c.State == "exited" && c.AutoRemove) await Remove(c, false, true, ct);
            return c;
        }
        var machine = Machine(c);
        if (!await Platform.Running(machine, ct))
        {
            await Release(c.Id); StopRyuk(c.Id);
            if (addresses.Remove(c.Id)) await RefreshDns(c, ct, bestEffort: true);
            // The catalog records a stopped placement, but absent ground truth is not a guessed program exit code.
            throw IsolatedFault.Unavailable("container placement is stopped");
        }
        var observed = await guest.Inspect(machine, c.GuestId!, ct);
        if (observed == null)
        {
            await Release(c.Id); StopRyuk(c.Id);
            if (addresses.Remove(c.Id)) await RefreshDns(c, ct, bestEffort: true);
            throw IsolatedFault.Unavailable("containerd lost the bound resource");
        }
        if (observed.Status != "running")
        {
            if (observed.Status == "created" && c.Intent == "start")
            {
                c = c with { Intent = null, State = "created" }; State.Containers[c.Id] = c; Save(); return c;
            }
            if (observed.Status != "exited") throw IsolatedFault.Unavailable("unexpected containerd lifecycle state");
            return await Exit(c, observed.ExitCode, observed.Finished, ct, reap);
        }
        return await ObserveRunning(c, observed, ct);
    }
    async Task<IsolatedContainer> ObserveRunning(IsolatedContainer c, IsolatedGuest.Observation observed, CancellationToken ct)
    {
        bool networkChanged = !addresses.TryGetValue(c.Id, out var before) || before.Count != observed.Ips.Count ||
            observed.Ips.Any(pair => before.GetValueOrDefault(pair.Key) != pair.Value);
        addresses[c.Id] = observed.Ips;
        if (c.Intent == "start" || c.Ports.Length != 0 && !publications.ContainsKey(c.Id))
        {
            var lease = await Reserve(c, ct);
            try
            {
                if (lease != null)
                {
                    await RoutePublication(c, observed.Ips, ct);
                    await lease.Commit(ct);
                    if (!lease.Active) throw IsolatedFault.Unavailable();
                    publications[c.Id] = lease;
                }
                c = c with { State = "running", Intent = null, Started = c.Started ?? observed.Started ?? DateTimeOffset.UtcNow };
                State.Containers[c.Id] = c; Save();
            }
            catch { if (lease != null) await lease.DisposeAsync(); publications.Remove(c.Id); throw; }
        }
        if (publications.TryGetValue(c.Id, out var active) && !active.Active)
        {
            await Release(c.Id); throw new IsolatedFault(403, "container publication was revoked");
        }
        if (networkChanged || c.Networks.Any(n => networkSwitch.HasFailed(n.Id))) await RefreshDns(c, ct, bestEffort: true);
        if (c.RyukSession != null) await StartRyuk(c, ct);
        RecordObservation(c);
        return c;
    }
}
