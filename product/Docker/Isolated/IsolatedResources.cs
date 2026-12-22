// SPDX-License-Identifier: GPL-2.0-or-later
using System.Globalization;
using System.Text;
using System.Text.Json;
using static Chrix.Product.IsolatedValues;

namespace Chrix.Product;

internal sealed partial class IsolatedService
{
    string NetworkPlacement(Dictionary<string, string> labels) => labels.GetValueOrDefault("com.docker.compose.project") is { Length: > 0 } project
        ? "project:" + Token(project, "Compose project") : labels.GetValueOrDefault("org.testcontainers.sessionId") is { Length: > 0 } session
        ? "session:" + Token(session, "network session") : "explicit";
    IsolatedNetwork NewNetwork(string name, Dictionary<string, string> labels, string placement, bool restricted, string? identity = null)
    {
        if (State.Networks.Count >= 200) throw new IsolatedFault(409, "isolated network limit reached");
        var used = State.Networks.Values.Select(x => x.Subnet).ToHashSet(StringComparer.Ordinal);
        if (placement == "private-default")
        {
            int local = Enumerable.Range(20, 220).First(i => !used.Contains($"10.233.{i}.0/24"));
            return new(identity ?? Id(), name, placement, $"10.233.{local}.0/24", $"10.233.{local}.1", labels, restricted, DateTimeOffset.UtcNow);
        }
        int n = Enumerable.Range(20, 220).First(i => i != 233 && !used.Contains($"10.{i}.0.0/16"));
        return new(identity ?? Id(), name, placement, $"10.{n}.0.0/16", $"10.{n}.0.1", labels, restricted, DateTimeOffset.UtcNow, new());
    }
    IsolatedNetwork DefaultNetwork(string placement)
    {
        // Standalone gets a private instance of the conventional bridge. No implicit cross-VM links.
        string scope = placement.StartsWith("project:", StringComparison.Ordinal) ? placement : "private-default";
        string id = Sha(Encoding.UTF8.GetBytes("bridge\0" + scope))[7..];
        if (State.Networks.TryGetValue(id, out var net)) return net;
        string name = scope == "private-default" ? "bridge" : scope[8..] + "_default";
        var declared = State.Networks.Values.FirstOrDefault(x => x.Name == name && x.Placement == scope);
        if (declared != null) return declared;
        if (State.Networks.Values.Any(x => x.Name == name)) throw new IsolatedFault(409, "default network name already in use");
        net = NewNetwork(name, new(), scope, false, id); State.Networks.Add(id, net); Save(); return net;
    }
    void CheckNetworkScope(IsolatedNetwork n, Dictionary<string, string> labels)
    {
        if (n.Placement is "private-default" or "explicit") return;
        if (NetworkPlacement(labels) != n.Placement) throw new IsolatedFault(403, "network belongs to a different placement scope");
    }
    IsolatedNetworkJoin[] Joins(JsonElement body, JsonElement config, Dictionary<string, string> labels, string placement, string name)
    {
        var request = At(body, "NetworkingConfig"); Options(request, "EndpointsConfig");
        string mode = Text(config, "NetworkMode");
        if (mode == "none")
        {
            if (Object(request, "EndpointsConfig").Length != 0) throw IsolatedFault.Bad("network mode none has named endpoints");
            return [];
        }
        if (mode is "host" or "container" || mode.StartsWith("container:", StringComparison.Ordinal)) throw new IsolatedFault(403, "sharing the placement network namespace is not allowed");
        var joins = new List<IsolatedNetworkJoin>();
        foreach (var field in Object(request, "EndpointsConfig"))
        {
            Options(field.Value, "Aliases", "NetworkID");
            var n = field.Name is "bridge" or "default" ? DefaultNetwork(placement) : Network(field.Name, null);
            string expected = Text(field.Value, "NetworkID");
            if (expected != "" && expected != n.Id) throw new IsolatedFault(409, "network identity changed");
            CheckNetworkScope(n, labels);
            joins.Add(new(n.Id, Aliases(name, Strings(field.Value, "Aliases"))));
        }
        if (joins.Count == 0)
        {
            var n = mode is "" or "default" or "bridge" ? DefaultNetwork(placement) : Network(mode, null);
            CheckNetworkScope(n, labels); joins.Add(new(n.Id, [name]));
        }
        if (joins.Count > 5 || joins.Select(j => j.Id).Distinct().Count() != joins.Count) throw IsolatedFault.Bad("invalid number of network attachments");
        return joins.ToArray();
    }
    static string[] Aliases(string name, string[] requested) => requested.Prepend(name).Select(x => Token(x, "network alias")).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
    async Task EnsureNetworks(IsolatedMachine machine, string placement, IsolatedNetwork[] networks, CancellationToken ct)
    {
        if (networks.Length == 0) return;
        await Platform.ConfigureNetworks(machine, networks, ct);
        foreach (var n in networks)
        {
            string[] range = [];
            if (n.PlacementSlots is { } slots)
            {
                if (!slots.TryGetValue(placement, out int slot))
                {
                    var occupied = slots.Values.ToHashSet();
                    slot = Enumerable.Range(0, 256).FirstOrDefault(i => !occupied.Contains(i), -1);
                    if (slot < 0) throw new IsolatedFault(409, "isolated network placement limit reached");
                    slots.Add(placement, slot); Save();
                }
                range = ["--ip-range", $"10.{NetworkOctet(n)}.{slot}.0/24"];
            }
            else if (n.Placement != "private-default" && State.Containers.Values.Any(c => c.Machine != null && c.Machine != machine && c.Networks.Any(j => j.Id == n.Id)))
                throw IsolatedFault.Unsupported("this existing network has no per-placement address ranges");
            string name = IsolatedGuest.NetworkName(n.Id);
            var result = await guest.Run(machine, "nerd", ["network", "inspect", name], ct);
            if (result.Exit != 0)
            {
                string[] args = ["network", "create", "--driver", "bridge", "--subnet", n.Subnet, "--gateway", n.Gateway];
                await guest.Require(machine, "nerd", [.. args, .. range, .. n.Internal ? new[] { "--internal" } : System.Array.Empty<string>(), name], ct);
            }
            await guest.Require(machine, "network-config", [name], ct);
        }
    }

    static byte NetworkOctet(IsolatedNetwork network) => byte.Parse(network.Gateway.Split('.')[1], CultureInfo.InvariantCulture);

    async Task RefreshDns(IsolatedContainer changed, CancellationToken ct, bool bestEffort = false, bool starting = false)
    {
        if (changed.Machine == null) return;
        foreach (var j in changed.Networks)
        {
            if (!State.Networks.TryGetValue(j.Id, out var net)) continue;
            string name = IsolatedGuest.NetworkName(net.Id);
            var running = State.Containers.Values.Where(x => x.State == "running" && x.Networks.Any(y => y.Id == net.Id) &&
                x.Machine != null && addresses.ContainsKey(x.Id)).ToArray();
            var members = starting ? running.Append(changed) : running;
            var placements = members.GroupBy(x => Machine(x)).ToArray();
            try
            {
                await networkSwitch.Refresh(net, placements, ct);
                foreach (var placement in placements)
                {
                    if (starting && placement.Key != changed.Machine) continue;
                    var visible = net.Placement == "private-default" ? running.Where(x => x.Machine == placement.Key) : running;
                    var records = visible.SelectMany(x =>
                    {
                        if (addresses[x.Id].GetValueOrDefault(name) is not { Length: > 0 } ip) return System.Array.Empty<string>();
                        return x.Networks.First(y => y.Id == net.Id).Aliases.Select(a => ip + "=" + a);
                    }).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray();
                    var key = (net.Id, placement.Key);
                    var fingerprint = string.Join('\n', records);
                    if (dnsRecords.TryGetValue(key, out var prior) && prior == fingerprint) continue;
                    await guest.Require(placement.Key, "dns", [name, net.Gateway, net.PrefixLength.ToString(CultureInfo.InvariantCulture),
                        net.Internal ? "true" : "false", ..records], ct);
                    dnsRecords[key] = fingerprint;
                }
            }
            catch (Exception e) when (bestEffort && e is IOException or IsolatedFault or OperationCanceledException) { }
            foreach (var prior in dnsRecords.Keys.Where(k => k.Item1 == net.Id && placements.All(p => p.Key != k.Item2)).ToArray())
                dnsRecords.Remove(prior);
        }
    }
    async Task EnsureVolumes(IsolatedContainer c, CancellationToken ct)
    {
        foreach (var m in c.Mounts.Where(x => x.Type is "volume" or "anonymous"))
        {
            if (!State.Volumes.TryGetValue(m.Source, out var v))
            {
                v = new(m.Source, c.Placement, new Dictionary<string, string>(c.Labels, StringComparer.Ordinal), m.Type == "anonymous", DateTimeOffset.UtcNow);
            }
            if (v.Machine != null && v.Machine != c.Machine || v.Placement.StartsWith("project:", StringComparison.Ordinal) && v.Placement != c.Placement)
                throw new IsolatedFault(409, "volume has private data in a different placement");
            if (v.Labels.GetValueOrDefault("org.testcontainers.sessionId") is { } session && c.Labels.GetValueOrDefault("org.testcontainers.sessionId") != session)
                throw new IsolatedFault(403, "volume belongs to another Testcontainers session");
            State.Volumes[v.Name] = v with { Machine = c.Machine, Placement = c.Placement }; Save();
            await guest.Require(Machine(c), "volume", ["create", IsolatedGuest.MountRoot(v.Name)], ct);
        }
    }
    object NetworkView(IsolatedNetwork n, RyukScope? scope) => new
    {
        n.Name, Id = n.Id, n.Created, Scope = "local", Driver = "bridge", EnableIPv6 = false, n.Internal, Attachable = true, Ingress = false, n.Labels,
        IPAM = new { Driver = "default", Config = new[] { new { n.Subnet, n.Gateway } } },
        Containers = State.Containers.Values.Where(c => c.State == "running" && Owns(c, scope) && c.Networks.Any(j => j.Id == n.Id))
            .ToDictionary(c => c.Id, c => new { c.Name, EndpointID = c.Id, IPv4Address = addresses.GetValueOrDefault(c.Id)?.GetValueOrDefault(IsolatedGuest.NetworkName(n.Id)) is { } ip ? ip + "/" + n.PrefixLength : "", IPv6Address = "" }),
        Options = new Dictionary<string, string>()
    };
    static object VolumeView(IsolatedVolume v) => new { v.Name, Driver = "local", Mountpoint = IsolatedGuest.MountRoot(v.Name), CreatedAt = v.Created.ToString("O"), v.Labels, Scope = "local", Options = new Dictionary<string, string>() };
    bool NetworkUsed(string id) => State.Containers.Values.Any(x => x.Networks.Any(n => n.Id == id));
    bool VolumeUsed(string name) => State.Containers.Values.Any(x => x.Mounts.Any(m => m.Type is "volume" or "anonymous" && m.Source == name));
    void DeleteNetwork(IsolatedNetwork n)
    {
        if (NetworkUsed(n.Id) || n.Placement == "private-default") throw new IsolatedFault(409, "network has active endpoints or is reserved");
        networkSwitch.Forget(n.Id);
        State.Networks.Remove(n.Id); Save(); Emit("network", "destroy", n.Id, n.Labels, ("name", n.Name));
    }
    async Task DeleteVolume(IsolatedVolume v, CancellationToken ct)
    {
        if (VolumeUsed(v.Name)) throw new IsolatedFault(409, "volume is in use");
        if (v.Machine != null)
        {
            if (!await Platform.Running(v.Machine, ct)) throw IsolatedFault.Unavailable("volume placement is not running");
            await guest.Require(v.Machine, "volume", ["remove", IsolatedGuest.MountRoot(v.GuestSource ?? v.Name)], ct);
        }
        State.Volumes.Remove(v.Name); Save(); Emit("volume", "destroy", v.Name, v.Labels);
    }
    async Task NetworkVolumeRoutes(IsolatedWire wire, IsolatedRequest req, IsolatedRoute r, RyukScope? scope, CancellationToken ct)
    {
        var body = r.Id is "networkCreate" or "networkConnect" or "networkDisconnect" or "volumeCreate" ? await req.Json(ct) : default;
        var result = await Locked(ct, async () =>
        {
            switch (r.Id)
            {
                case "networkList":
                {
                    var f = new IsolatedFilters(r.Get("filters"), "id", "name", "label", "label!", "driver", "scope", "type", "dangling");
                    return (200, (object?)State.Networks.Values.Where(n => Owns(n.Labels, scope) && f.Labels(n.Labels) &&
                        f.Any("id", v => n.Id.StartsWith(v, StringComparison.Ordinal)) && f.Any("name", v => n.Name.Contains(v, StringComparison.Ordinal)) &&
                        f.Equal("driver", "bridge") && f.Equal("scope", "local") && f.Equal("type", n.Placement == "private-default" ? "builtin" : "custom") &&
                        f.Equal("dangling", NetworkUsed(n.Id) ? "false" : "true")).Select(n => NetworkView(n, scope)).ToArray());
                }
                case "networkInspect":
                    if (r.Flag("verbose") || r.Get("scope") is not ("" or "local")) throw IsolatedFault.Unsupported("unsupported network inspection option");
                    return (200, NetworkView(Network(r.Resource, scope), scope));
                case "networkCreate":
                {
                    Options(body, "Name", "Driver", "EnableIPv4", "EnableIPv6", "Internal", "Attachable", "CheckDuplicate", "Labels", "IPAM");
                    var ipam = At(body, "IPAM"); Options(ipam, "Driver", "Config");
                    if (Text(ipam, "Driver") is not ("" or "default") || Array(ipam, "Config").Any(x => !Default(x)) || Flag(body, "EnableIPv6") || !Flag(body, "EnableIPv4", true) ||
                        Text(body, "Driver") is not ("" or "bridge")) throw IsolatedFault.Unsupported("unsupported network driver or IPAM setting");
                    string name = Token(Text(body, "Name"), "network name");
                    if (name is "bridge" or "host" or "none" || State.Networks.Values.Any(x => x.Name == name)) throw new IsolatedFault(409, "network name in use");
                    var labels = Map(body, "Labels"); var network = NewNetwork(name, labels, NetworkPlacement(labels), Flag(body, "Internal"));
                    State.Networks.Add(network.Id, network); Save(); Emit("network", "create", network.Id, labels, ("name", name));
                    return (201, new { Id = network.Id, Warning = "" });
                }
                case "networkConnect": case "networkDisconnect":
                {
                    Options(body, "Container", "EndpointConfig", "Force");
                    var c = Container(Text(body, "Container"), scope); var n = Network(r.Resource, scope); CheckNetworkScope(n, c.Labels);
                    bool connect = r.Id == "networkConnect";
                    var endpoint = At(body, "EndpointConfig"); Options(endpoint, "Aliases");
                    if (connect != !c.Networks.Any(x => x.Id == n.Id)) throw new IsolatedFault(409, "invalid network membership transition");
                    c = await Materialize(c, ct);
                    await EnsureNetworks(Machine(c), c.Placement, [n], ct);
                    var guestName = IsolatedGuest.NetworkName(n.Id);
                    var applied = await guest.Run(Machine(c), "nerd", ["network", connect ? "connect" : "disconnect", guestName, IsolatedGuest.ContainerName(c.GuestId!)], ct);
                    if (applied.Exit != 0) throw IsolatedFault.Unsupported("placement containerd frontend cannot change this endpoint live");
                    var previous = c;
                    c = c with { Networks = connect ? [.. c.Networks, new(n.Id, Aliases(c.Name, Strings(endpoint, "Aliases")))] : c.Networks.Where(j => j.Id != n.Id).ToArray() };
                    State.Containers[c.Id] = c; Save();
                    _ = await Reconcile(c, ct, false);
                    await RefreshDns(connect ? c : previous, ct); Emit("network", connect ? "connect" : "disconnect", n.Id, n.Labels, ("container", c.Id));
                    return (200, null);
                }
                case "networkDelete": DeleteNetwork(Network(r.Resource, scope)); return (204, null);
                case "networkPrune":
                {
                    var f = new IsolatedFilters(r.Get("filters"), "label", "label!", "until");
                    var unused = State.Networks.Values.Where(n => n.Placement != "private-default" && !NetworkUsed(n.Id) && f.Labels(n.Labels) &&
                        f.Any("until", u => n.Created <= Timestamp(u))).ToArray();
                    foreach (var n in unused) DeleteNetwork(n);
                    return (200, new { NetworksDeleted = unused.Select(n => n.Name).ToArray() });
                }
                case "volumeList":
                {
                    var f = new IsolatedFilters(r.Get("filters"), "name", "driver", "label", "label!", "dangling");
                    return (200, new { Volumes = State.Volumes.Values.Where(v => Owns(v.Labels, scope) && f.Labels(v.Labels) && f.Equal("driver", "local") &&
                        f.Any("name", n => v.Name.Contains(n, StringComparison.Ordinal)) && f.Equal("dangling", VolumeUsed(v.Name) ? "false" : "true")).Select(VolumeView).ToArray(),
                        Warnings = System.Array.Empty<string>() });
                }
                case "volumeInspect": return (200, VolumeView(Volume(r.Resource, scope)));
                case "volumeCreate":
                {
                    Options(body, "Name", "Driver", "DriverOpts", "Labels");
                    if (Text(body, "Driver") is not ("" or "local") || Object(body, "DriverOpts").Length != 0) throw IsolatedFault.Unsupported("only local volumes without driver options are supported");
                    string name = Text(body, "Name"); bool anonymous = name == ""; name = anonymous ? Id() : Token(name, "volume name");
                    var labels = Map(body, "Labels");
                    if (!State.Volumes.TryGetValue(name, out var v))
                    {
                        if (State.Volumes.Count >= 4096) throw new IsolatedFault(409, "isolated volume limit reached");
                        State.Volumes.Add(name, v = new(name, NetworkPlacement(labels), labels, anonymous, DateTimeOffset.UtcNow)); Save(); Emit("volume", "create", name, labels);
                    }
                    return (201, VolumeView(v));
                }
                case "volumeDelete": _ = r.Flag("force"); await DeleteVolume(Volume(r.Resource, scope), ct); return (204, null);
                case "volumePrune":
                {
                    var f = new IsolatedFilters(r.Get("filters"), "label", "label!", "all");
                    var unused = State.Volumes.Values.Where(v => (v.Anonymous || r.Get("filters") != "" && !f.Equal("all", "false")) &&
                        f.Labels(v.Labels) && !VolumeUsed(v.Name)).ToArray();
                    foreach (var v in unused) await DeleteVolume(v, ct);
                    return (200, new { VolumesDeleted = unused.Select(v => v.Name).ToArray(), SpaceReclaimed = 0L });
                }
                default: throw IsolatedFault.Unsupported();
            }
        });
        if (result.Item2 == null) await wire.Fixed(result.Item1, ReadOnlyMemory<byte>.Empty, null, req, ct);
        else await wire.Json(result.Item1, result.Item2, req, ct);
    }

    IsolatedImage ResolveImage(string name)
    {
        if (Digest(name) && State.Images.TryGetValue(name, out var manifest)) return manifest;
        if (name == "") throw IsolatedFault.Bad("image is required");
        var byId = State.Images.Values.Where(x => (x.ConfigDigest == name || name.Length >= 12 && x.ConfigDigest[7..].StartsWith(name, StringComparison.Ordinal))).ToArray();
        if (byId.Length == 1) return byId[0];
        if (byId.Length > 1) throw new IsolatedFault(409, "ambiguous image ID");
        var reference = IsolatedReference.Parse(name);
        return State.Tags.TryGetValue(reference.Name, out string? digest) && State.Images.TryGetValue(digest, out var image) ? image : throw IsolatedFault.Missing("image");
    }
    string[] Tags(string digest, bool repoDigests = false) => State.Tags.Where(x => x.Value == digest && x.Key.Contains('@') == repoDigests)
        .Select(x => IsolatedReference.Parse(x.Key).Display).Order(StringComparer.Ordinal).ToArray();
    void CatalogImage(IsolatedImage image, IEnumerable<string> names)
    {
        foreach (var name in names)
        {
            var parsed = IsolatedReference.Parse(name);
            State.Tags[parsed.Name] = image.Digest;
            State.Tags[parsed.Registry + "/" + parsed.Repository + "@" + image.Digest] = image.Digest;
        }
        State.Images[image.Digest] = image; Save();
    }
    static async Task Progress(IsolatedWire wire, IsolatedRequest req, CancellationToken ct, Func<Task<object>> action)
    {
        await wire.Headers(200, "application/json", null, req.Keep && req.Body.Complete, ct, chunks: true);
        try
        {
            await wire.JsonLine(new { status = "Processing in Chrix isolated mode" }, ct);
            await wire.JsonLine(await action(), ct);
        }
        catch (Exception e) when (e is IsolatedFault or IOException or InvalidDataException or HttpRequestException or JsonException)
        {
            string reason = e is IsolatedFault fault ? fault.Message : "isolated image or build operation failed";
            await wire.JsonLine(new { error = reason, errorDetail = new { message = reason } }, ct);
        }
        await wire.EndChunks(ct);
    }
    async Task<(IsolatedImage Image, string[] Names)[]> LoadArchive(IsolatedRequest req, string arch, CancellationToken ct)
    {
        string path = images.Temporary();
        try
        {
            using (var target = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None)) await req.Body.Copy(target, IsolatedBody.Limit, ct);
            return await images.Load(path, arch, ct);
        }
        finally { File.Delete(path); }
    }
    static string ArchiveArch(IsolatedRoute r, string fallback)
    {
        string[] args = r.All("platform");
        if (args.Length == 0 || args is [""]) return fallback;
        if (args.Length != 1) throw IsolatedFault.Unsupported("select one archive platform");
        if (!args[0].StartsWith('{')) return PlatformArch(args[0], fallback);
        try
        {
            using var doc = JsonDocument.Parse(args[0]);
            var value = doc.RootElement;
            string os = Text(value, "os", Text(value, "OS", "linux"));
            string arch = Text(value, "architecture", Text(value, "Architecture", fallback));
            string variant = Text(value, "variant", Text(value, "Variant"));
            return PlatformArch(os + "/" + arch + (variant == "" ? "" : "/" + variant), fallback);
        }
        catch (JsonException) { throw IsolatedFault.Bad("invalid archive platform"); }
    }
    async Task ImageRoutes(IsolatedWire wire, IsolatedRequest req, IsolatedRoute r, CancellationToken ct)
    {
        switch (r.Id)
        {
            case "imagePull":
            {
                var reference = IsolatedReference.Parse(r.Get("fromImage"), r.Get("tag"));
                string arch = PlatformArch(r.Get("platform"), Arch);
                string auth = req.Header("X-Registry-Auth");
                images.AdmitPull(reference, auth);
                await Progress(wire, req, ct, async () =>
                {
                    var image = await images.Pull(reference, arch, auth, ct);
                    await Locked(ct, () => { CatalogImage(image, [reference.Name]); Emit("image", "pull", image.ConfigDigest, new(), ("name", reference.Display)); return true; });
                    return new { status = "Verified image " + reference.Display, id = image.Digest };
                }); return;
            }
            case "imageLoad":
            {
                _ = r.Flag("quiet");
                var loaded = await LoadArchive(req, ArchiveArch(r, Arch), ct);
                await Locked(ct, () => { foreach (var (image, names) in loaded) { CatalogImage(image, names); Emit("image", "load", image.ConfigDigest, new()); } return true; });
                await Progress(wire, req, ct, () => Task.FromResult<object>(new { stream = "Loaded image: " + string.Join(", ", loaded.SelectMany(x => x.Names.DefaultIfEmpty(x.Image.ConfigDigest))) + "\n" })); return;
            }
            case "imageSave": case "imageSaveOne":
            {
                var names = r.Id == "imageSaveOne" ? [r.Resource] : r.All("names");
                if (names.Length == 0 || names.Length > 64) throw IsolatedFault.Bad("select images to save");
                string platform = ArchiveArch(r, "");
                var entries = await Locked(ct, () => names.Select(name =>
                {
                    var i = ResolveImage(name);
                    if (platform != "" && platform != i.Arch) throw IsolatedFault.Missing("requested platform");
                    return (i, Tags(i.Digest));
                }).DistinctBy(x => x.i.Digest).ToArray());
                string file = await images.Export(entries, true, ct);
                try
                {
                    using var content = File.OpenRead(file);
                    await wire.Headers(200, "application/x-tar", content.Length, req.Keep, ct);
                    byte[] buffer = new byte[32768];
                    for (int n; (n = await content.ReadAsync(buffer, ct)) != 0;) await wire.Write(buffer.AsMemory(0, n), ct);
                }
                finally { File.Delete(file); }
                return;
            }
            case "build": await Build(wire, req, r, ct); return;
            case "buildSession": case "buildkitGrpc":
                await BuildSession(wire, req, r, ct); return;
        }
        var result = await Locked(ct, () =>
        {
            switch (r.Id)
            {
                case "imageList":
                {
                    if (r.Flag("shared-size")) throw IsolatedFault.Unsupported("shared-size accounting is not available");
                    _ = r.Flag("all"); _ = r.Flag("digests");
                    var f = new IsolatedFilters(r.Get("filters"), "reference", "dangling", "label", "label!");
                    return (200, (object?)State.Images.Values.Where(x => f.Labels(Map(x.Config, "Labels")) && f.Any("reference", v => Tags(x.Digest).Any(t => t == v)) &&
                        f.Equal("dangling", Tags(x.Digest).Length == 0 ? "true" : "false")).Select(x => new
                        {
                            Id = x.ConfigDigest, RepoTags = Tags(x.Digest), RepoDigests = Tags(x.Digest, true), Created = x.Created.ToUnixTimeSeconds(),
                            x.Size, SharedSize = -1, Containers = State.Containers.Values.Count(c => c.ImageDigest == x.Digest), Labels = Map(x.Config, "Labels")
                        }).ToArray());
                }
                case "imageInspect":
                {
                    var image = ResolveImage(r.Resource);
                    return (200, new { Id = image.ConfigDigest, RepoTags = Tags(image.Digest), RepoDigests = Tags(image.Digest, true), Os = "linux",
                        Architecture = image.Arch, image.Size, Created = image.Created.ToString("O"), image.Config,
                        Manifests = r.Flag("manifests") ? new[] { images.ManifestSummary(image, State.Containers.Values
                            .Where(c => c.ImageDigest == image.Digest && c.Intent != "create").Select(c => c.Id).ToArray()) } : null });
                }
                case "imageTag":
                {
                    var image = ResolveImage(r.Resource); var tag = IsolatedReference.Parse(r.Get("repo"), r.Get("tag"));
                    if (tag.ByDigest) throw IsolatedFault.Bad("cannot tag by digest");
                    CatalogImage(image, [tag.Name]); Emit("image", "tag", image.ConfigDigest, new(), ("name", tag.Display)); return (201, null);
                }
                case "imageDelete":
                {
                    _ = r.Flag("noprune"); bool force = r.Flag("force"); var image = ResolveImage(r.Resource);
                    var removed = new List<object>();
                    string? selected = null;
                    if (!Digest(r.Resource) && !image.ConfigDigest[7..].StartsWith(r.Resource, StringComparison.Ordinal))
                        selected = IsolatedReference.Parse(r.Resource).Name;
                    if (selected != null && State.Tags.ContainsKey(selected) && State.Tags.Count(x => x.Value == image.Digest && !x.Key.Contains('@')) > 1)
                    {
                        State.Tags.Remove(selected); removed.Add(new { Untagged = IsolatedReference.Parse(selected).Display }); Save();
                        return (200, removed);
                    }
                    if (State.Containers.Values.Any(c => c.ImageDigest == image.Digest) || (!force && Tags(image.Digest).Length > 1)) throw new IsolatedFault(409, "image is in use");
                    DeleteImage(image, removed); return (200, removed);
                }
                case "imagePrune":
                {
                    var f = new IsolatedFilters(r.Get("filters"), "dangling", "label", "label!", "until"); var removed = new List<object>();
                    var unused = State.Images.Values.Where(i => f.Labels(Map(i.Config, "Labels")) && f.Any("until", v => i.Created <= Timestamp(v)) &&
                        !State.Containers.Values.Any(c => c.ImageDigest == i.Digest) && (Tags(i.Digest).Length == 0 || !f.Equal("dangling", "true"))).ToArray();
                    foreach (var image in unused) DeleteImage(image, removed);
                    // CAS blobs are retained for digest deduplication. Removing image references reclaims no blob bytes.
                    return (200, new { ImagesDeleted = removed, SpaceReclaimed = 0L });
                }
                default: throw IsolatedFault.Unsupported();
            }
        });
        if (result.Item2 == null) await wire.Fixed(result.Item1, ReadOnlyMemory<byte>.Empty, null, req, ct);
        else await wire.Json(result.Item1, result.Item2, req, ct);
    }
    void DeleteImage(IsolatedImage image, List<object> removed)
    {
        foreach (var tag in State.Tags.Where(x => x.Value == image.Digest).Select(x => x.Key).ToArray())
        { State.Tags.Remove(tag); removed.Add(new { Untagged = IsolatedReference.Parse(tag).Display }); }
        State.Images.Remove(image.Digest); Save(); removed.Add(new { Deleted = image.ConfigDigest });
        Emit("image", "delete", image.ConfigDigest, new());
    }
    async Task Build(IsolatedWire wire, IsolatedRequest req, IsolatedRoute r, CancellationToken ct)
    {
        if (!Builder) throw IsolatedFault.Unavailable("verified isolated BuildKit worker not available");
        if (r.Get("version", "2") is not ("1" or "2") || r.Get("session") != "" || req.Header("X-Registry-Config") is not ("" or "e30=" or "e30"))
            throw IsolatedFault.Unsupported("only local tar builds without a Docker client session or registry credentials are supported");
        string arch = PlatformArch(r.Get("platform"), Arch);
        string dockerfile = r.Get("dockerfile", "Dockerfile"); _ = Path("/" + dockerfile);
        var tags = r.All("t").Select(x => IsolatedReference.Parse(x).Name).ToArray();
        if (tags.Any(x => x.Contains('@'))) throw IsolatedFault.Bad("build tags cannot be digest references");
        var args = new List<string> { dockerfile, "platform=linux/" + arch };
        if (r.Get("target") is { Length: > 0 } target) args.Add("target=" + Token(target, "build target"));
        if (r.Flag("nocache")) args.Add("no-cache=");
        if (r.Flag("pull")) args.Add("image-resolve-mode=force-pull");
        foreach (var (kind, key) in new[] { ("build-arg:", "buildargs"), ("label:", "labels") })
        {
            if (r.Get(key) is not { Length: > 0 } json) continue;
            try
            {
                using var doc = JsonDocument.Parse(json);
                foreach (var field in doc.RootElement.EnumerateObject())
                {
                    if (field.Value.ValueKind != JsonValueKind.String) throw IsolatedFault.Unsupported("inherited build arguments are not supported");
                    args.Add(kind + Token(field.Name, key) + "=" + field.Value.GetString());
                }
            }
            catch (Exception e) when (e is JsonException or InvalidOperationException) { throw IsolatedFault.Bad("invalid build options"); }
        }
        var builder = await Platform.Provision("builder:" + arch, arch, ct);
        await using var channel = await IsolatedGuestChannel.Open(builder, "build", args.ToArray(), ct);
        byte[] input = new byte[32768];
        for (int n; (n = await req.Body.Read(input, ct)) != 0;) await channel.Write(input.AsMemory(0, n), ct);
        await channel.EndInput(ct);
        await Progress(wire, req, ct, async () =>
        {
            string file = images.Temporary();
            try
            {
                long size = 0;
                await using (var artifact = new FileStream(file, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    int exit = await channel.Drain(async (kind, data) =>
                    {
                        if (kind == 1)
                        {
                            if ((size += data.Length) > IsolatedBody.Limit) throw IsolatedFault.Bad("BuildKit image exceeds store limit");
                            await artifact.WriteAsync(data.AsMemory(), ct);
                        }
                    }, ct);
                    if (exit != 0 || size == 0) throw new IsolatedFault(500, "BuildKit did not export an image");
                }
                var image = await PublishBuildImage(file, arch, tags, ct);
                return new { aux = new { ID = image.ConfigDigest } };
            }
            finally { File.Delete(file); }
        });
    }
}
