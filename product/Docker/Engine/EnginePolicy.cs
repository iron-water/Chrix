// SPDX-License-Identifier: GPL-2.0-or-later
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Chrix.Product;

internal sealed record EngineBinding(string Name, string InstanceId, string RunId, int BrokerPid, string StateDirectory,
    bool AllowPrivileged = false, bool AllowNonLoopback = false, bool AllowAutomaticRebind = true, string Architecture = "amd64")
{
    internal string Scope => InstanceId + ":" + RunId;
}
internal sealed record EngineMount(string WindowsPath, string Target, bool ReadOnly);
internal sealed record EngineShare(EngineMount Mount, string GrantRef, string GuestPath);
internal sealed record EnginePort(string Protocol, int ContainerPort, string HostIp, int HostPort, int GuestPort)
{
    internal string DockerKey => FormattableString.Invariant($"{ContainerPort}/{Protocol}");
}
internal sealed record EnginePublication(EnginePort Port, string PortId);
internal sealed record EnginePlan(string ContainerId, EngineShare[] Shares, EnginePort[] Ports);

// These operations do not accept the engine machine name supplied by a Docker
// client. The daemon resolves its configured containers-profile instance
// and authenticates the generation before invoking any P1 operation.
internal abstract class EngineHost
{
    internal abstract ValueTask<EngineBinding?> Resolve(CancellationToken ct);
    internal virtual Task<EngineRelayStream> Open(EngineBinding machine, CancellationToken ct) =>
        EngineRelayStream.Connect(machine.InstanceId, machine.RunId, machine.BrokerPid, ct);
    // Require a live, identity-checked directory anchor and preserve read-only
    // mode at NinePShare itself; mounting aliases must not broaden P1 authority.
    internal abstract ValueTask<EngineShare> Share(EngineBinding machine, EngineMount mount, CancellationToken ct);
    internal abstract ValueTask ReleaseShares(EngineBinding machine, IReadOnlyList<EngineShare> shares, CancellationToken ct);
    internal abstract ValueTask RequireShare(EngineBinding machine, EngineShare share, CancellationToken ct);
    // Return only this exact run/container's owned publications. A restore or
    // live fork must not rediscover a Windows listener by matching port alone.
    internal abstract ValueTask<EnginePublication[]> Publications(EngineBinding machine, string containerId, CancellationToken ct);
    internal abstract ValueTask<EngineReservation> Reserve(EngineBinding machine, string containerId, EnginePort[] plans, CancellationToken ct);
    internal abstract ValueTask Unpublish(EngineBinding machine, string containerId, CancellationToken ct);
}

// Reserved sockets are retained and not accepting forwarded traffic until
// commit. Disposing an uncommitted reservation rolls it back. Registry's P1
// owner must enforce current scope/grants at commit as well as reserve.
internal abstract class EngineReservation : IAsyncDisposable
{
    internal abstract ValueTask Commit(CancellationToken ct);
    public abstract ValueTask DisposeAsync();
}

internal static class EnginePolicy
{
    internal const string GuestIp = "192.168.127.2", SharePrefix = "/run/chrix-docker/shares/";
    internal const int Slots = 128;
    static EngineHttpFault Invalid() => new(400, "invalid Docker port or bind configuration");
    static EngineHttpFault Denied() => new(403, "the host does not allow this Docker publication or share");
    static EngineHttpFault Unsupported() => new(501, "unsupported Docker host publication or bind option");

    internal static bool ContainerId(string value) => value.Length == 64 && value.All(c => char.IsAsciiDigit(c) || c is >= 'a' and <= 'f');
    internal static JsonObject Object(JsonNode? node) => node as JsonObject ?? throw Invalid();
    static string Text(JsonNode? node) => node is JsonValue v && v.TryGetValue<string>(out var value) ? value : throw Invalid();
    static string OptionalText(JsonNode? node) => node == null ? "" : Text(node);
    static bool Bool(JsonNode? node) => node == null ? false : node is JsonValue v && v.TryGetValue<bool>(out bool b) ? b : throw Invalid();
    static void Casing(JsonObject node, params string[] fields)
    {
        foreach (var (key, _) in node)
            if (fields.Any(f => key.Equals(f, StringComparison.OrdinalIgnoreCase) && key != f)) throw Invalid();
    }
    static readonly JsonSerializerOptions JsonInput = new() { MaxDepth = 64, AllowDuplicateProperties = false };
    internal static JsonNode Decode(byte[] body)
    {
        try
        {
            // The upstream parser must see the same JSON field view that the
            // bridge authorizes. Do not accept duplicate fields.
            var value = JsonSerializer.Deserialize<JsonElement>(body, JsonInput);
            return JsonNode.Parse(value.GetRawText()) ?? throw Invalid();
        }
        catch (Exception e) when (e is JsonException or ArgumentException or InvalidOperationException) { throw Invalid(); }
    }
    internal static bool WantsAll(JsonObject b)
    {
        Casing(b, "HostConfig", "ExposedPorts", "Image");
        if (b["HostConfig"] == null) return false;
        var host = Object(b["HostConfig"]);
        Casing(host, "PublishAllPorts", "PortBindings", "Mounts", "Binds", "NetworkMode");
        return Bool(host["PublishAllPorts"]);
    }
    internal static (bool Windows, string Source, string Target, string Mode) SplitBind(string bind)
    {
        bool drive = bind.Length >= 2 && char.IsAsciiLetter(bind[0]) && bind[1] == ':';
        bool windows = drive || bind.StartsWith('\\') || bind.StartsWith("//", StringComparison.Ordinal);
        var pieces = (drive ? bind[2..] : bind).Split(':');
        if (!windows && pieces.Length == 1) return (false, "", bind, ""); // anonymous volume
        if (pieces.Length is < 2 or > 3) throw Invalid();
        return (windows, (drive ? bind[..2] : "") + pieces[0], pieces[1], pieces.Length == 3 ? pieces[2] : "rw");
    }
    static bool Reserved(string path)
    {
        if (!path.StartsWith('/')) return false;
        var parts = new List<string>();
        foreach (var item in path.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            if (item == ".") continue;
            if (item == "..") { if (parts.Count > 0) parts.RemoveAt(parts.Count - 1); }
            else parts.Add(item);
        }
        if (parts.Count > 1 && parts[0] == "var" && parts[1] == "run") parts.RemoveAt(0);
        return parts.Count >= 2 && parts[0] == "run" && parts[1] == "chrix-docker";
    }
    internal static string WindowsPath(string source)
    {
        if (source.Length < 3 || source.Length > 2048 || !char.IsAsciiLetter(source[0]) || source[1] != ':' || source[2] is not ('\\' or '/'))
            throw Unsupported();
        if (source[2..].Any(c => c < 32 || c is ':' or '"' or '<' or '>' or '|' or '?' or '*')) throw Invalid();
        if (source[3..].Split(['\\', '/']).Any(p => p is "." or ".." || p.EndsWith('.') || p.EndsWith(' '))) throw Invalid();
        return char.ToUpperInvariant(source[0]) + source[1..].Replace('/', '\\');
    }
    static void Target(string target)
    {
        if (target.Length < 2 || target[0] != '/' || target[1..].Split('/').Any(s => s is "" or "." or ".." || s.Any(char.IsControl)) ||
            target.Contains('\\') || Reserved(target)) throw Invalid();
    }
    static EngineMount ParseMount(string src, string target, bool ro)
    {
        Target(target);
        return new(WindowsPath(src), target, ro);
    }
    static void VerifyShare(EngineShare share, EngineMount expected)
    {
        if (share.Mount != expected || string.IsNullOrEmpty(share.GrantRef) || !share.GuestPath.StartsWith(SharePrefix, StringComparison.Ordinal))
            throw Denied();
        string tag = share.GuestPath[SharePrefix.Length..];
        if (tag.Length is < 1 or > 128 || !tag.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_')) throw Denied();
    }

    internal static async Task<EngineShare[]> RewriteMounts(EngineHost api, EngineBinding machine, JsonObject b, CancellationToken ct)
    {
        if (b["HostConfig"] == null) return [];
        var host = Object(b["HostConfig"]);
        var staged = new List<EngineShare>();
        var targets = new HashSet<string>(StringComparer.Ordinal);
        async Task<EngineShare> Grant(EngineMount mount)
        {
            if (staged.Count >= Slots || !targets.Add(mount.Target)) throw Invalid();
            var grant = await api.Share(machine, mount, ct);
            staged.Add(grant);
            VerifyShare(grant, mount);
            return grant;
        }
        try
        {
            if (host["Binds"] is { } raw)
            {
                var binds = raw as JsonArray ?? throw Invalid();
                for (int i = 0; i < binds.Count; i++)
                {
                    var (windows, src, dst, mode) = SplitBind(Text(binds[i]));
                    if (!windows) { if (Reserved(src)) throw Denied(); continue; }
                    if (mode is not ("ro" or "rw")) throw Unsupported();
                    var grant = await Grant(ParseMount(src, dst, mode == "ro"));
                    binds[i] = $"{grant.GuestPath}:{dst}:{mode}";
                }
            }
            if (host["Mounts"] is { } mounts)
            {
                foreach (var node in mounts as JsonArray ?? throw Invalid())
                {
                    var m = Object(node);
                    Casing(m, "Type", "Source", "Target", "ReadOnly", "BindOptions");
                    if (OptionalText(m["Type"]) != "bind") continue;
                    var src = OptionalText(m["Source"]);
                    if (src.StartsWith('/') && !src.StartsWith("//", StringComparison.Ordinal))
                    { if (Reserved(src)) throw Denied(); continue; }
                    if (m["BindOptions"] is JsonObject options && options.Any(p => p.Value != null)) throw Unsupported();
                    var grant = await Grant(ParseMount(src, Text(m["Target"]), Bool(m["ReadOnly"])));
                    m["Source"] = grant.GuestPath;
                }
            }
            return staged.ToArray();
        }
        catch
        {
            if (staged.Count != 0) await api.ReleaseShares(machine, staged, CancellationToken.None);
            throw;
        }
    }

    static int PortNumber(string s, bool zero = false) => int.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out int n)
        && n >= (zero ? 0 : 1) && n <= 65535 ? n : throw Invalid();
    static (int Port, string Protocol) DockerPort(string key)
    {
        var bits = key.Split('/');
        if (bits.Length != 2) throw Invalid();
        if (bits[1] is not ("tcp" or "udp")) throw Unsupported();
        return (PortNumber(bits[0]), bits[1]);
    }
    static string ValidateHost(string? ip, int hostPort, EngineBinding machine)
    {
        if (string.IsNullOrEmpty(ip)) ip = "127.0.0.1";
        if (ip is "0.0.0.0" or "::") throw Denied();
        if (!IPAddress.TryParse(ip, out var parsed) || parsed.AddressFamily != AddressFamily.InterNetwork || parsed.ToString() != ip)
            throw Invalid();
        var bytes = parsed.GetAddressBytes();
        if (bytes[0] == 0 || (bytes[0] & 0xf0) == 0xe0 || parsed.Equals(IPAddress.Broadcast) ||
            !IPAddress.IsLoopback(parsed) && !machine.AllowNonLoopback || hostPort is > 0 and < 1024 && !machine.AllowPrivileged) throw Denied();
        return ip;
    }
    internal static EnginePort[] RewritePorts(EngineBinding machine, JsonObject b, JsonObject? inheritedExposed, ISet<(string, int)> assigned)
    {
        if (b["HostConfig"] == null) return [];
        var host = Object(b["HostConfig"]);
        bool all = WantsAll(b);
        var plan = new List<EnginePort>();
        var rewritten = new JsonObject();
        var requested = host["PortBindings"] == null ? new JsonObject() : Object(host["PortBindings"]);
        var keys = requested.Select(x => x.Key).ToHashSet(StringComparer.Ordinal);
        if (all)
        {
            foreach (var port in inheritedExposed ?? new JsonObject()) keys.Add(port.Key);
            foreach (var port in b["ExposedPorts"] == null ? new JsonObject() : Object(b["ExposedPorts"])) keys.Add(port.Key);
        }
        if (keys.Count == 0) return [];
        if (OptionalText(host["NetworkMode"]) is "host" or "none" || OptionalText(host["NetworkMode"]).StartsWith("container:", StringComparison.Ordinal))
            throw Unsupported();
        var hostKeys = new HashSet<(string, string, int)>();
        foreach (string key in keys.Order(StringComparer.Ordinal))
        {
            var (container, protocol) = DockerPort(key);
            JsonNode? req = requested[key];
            var entries = req == null ? new JsonArray() : req as JsonArray ?? throw Invalid();
            if (entries.Count == 0) entries = new JsonArray(new JsonObject());
            var guest = new JsonArray();
            foreach (var row in entries)
            {
                if (plan.Count >= Slots) throw Invalid();
                var opts = Object(row);
                Casing(opts, "HostIp", "HostPort");
                string hostText = OptionalText(opts["HostPort"]);
                int hostPort = string.IsNullOrEmpty(hostText) ? 0 : PortNumber(hostText, zero: true);
                string ip = ValidateHost(OptionalText(opts["HostIp"]), hostPort, machine);
                if (hostPort != 0 && !hostKeys.Add((protocol, ip, hostPort))) throw Invalid();
                int target = 0;
                for (int i = 0; i < 64 && target == 0; i++)
                {
                    int candidate = Random.Shared.Next(49152, 65536);
                    if (assigned.Add((protocol, candidate))) target = candidate;
                }
                if (target == 0) throw new EngineHttpFault(409, "no engine publication slot is available");
                plan.Add(new(protocol, container, ip, hostPort, target));
                guest.Add(new JsonObject { ["HostIp"] = GuestIp, ["HostPort"] = target.ToString(CultureInfo.InvariantCulture) });
            }
            rewritten[key] = guest;
        }
        host["PublishAllPorts"] = false;
        host["PortBindings"] = rewritten;
        return plan.ToArray();
    }

    internal static bool Running(JsonObject inspect) => inspect["State"] is JsonObject state && Bool(state["Running"]);
    internal static bool Reachable(JsonObject inspect, EnginePort[] ports) => ports.Length == 0 ||
        inspect["NetworkSettings"]?["Ports"] is JsonObject found && ports.All(p => found[p.DockerKey] is JsonArray a &&
            a.Any(row => row is JsonObject m && OptionalText(m["HostIp"]) == GuestIp && OptionalText(m["HostPort"]) == p.GuestPort.ToString(CultureInfo.InvariantCulture)));

    static void MountProjection(JsonArray? mounts, EngineShare[] shares)
    {
        if (mounts == null) return;
        foreach (var row in mounts.OfType<JsonObject>())
        {
            var share = shares.FirstOrDefault(s => OptionalText(row["Source"]) == s.GuestPath);
            if (share != null) row["Source"] = share.Mount.WindowsPath;
        }
    }
    internal static void Project(JsonObject row, EnginePlan plan, IReadOnlyList<EnginePublication> actual, bool inspect)
    {
        MountProjection(row["Mounts"] as JsonArray, plan.Shares);
        if (inspect && row["HostConfig"] is JsonObject h)
        {
            MountProjection(h["Mounts"] as JsonArray, plan.Shares);
            if (h["Binds"] is JsonArray list)
                for (int i = 0; i < list.Count; i++)
                {
                    var bind = Text(list[i]);
                    foreach (var share in plan.Shares)
                        if (bind.StartsWith(share.GuestPath + ":", StringComparison.Ordinal))
                        { list[i] = share.Mount.WindowsPath + bind[share.GuestPath.Length..]; break; }
                }
            if (plan.Ports.Length > 0)
                h["PortBindings"] = PortMap(plan.Ports, null); // requested Windows tuple, not guest address
        }
        if (plan.Ports.Length == 0) return;
        if (inspect && row["NetworkSettings"] is JsonObject settings)
        {
            var found = settings["Ports"] as JsonObject ?? new JsonObject();
            var projection = PortMap(plan.Ports, actual);
            foreach (var (key, value) in projection) found[key] = value?.DeepClone();
            if (settings["Ports"] == null) settings["Ports"] = found;
        }
        else if (!inspect && row["Ports"] is JsonArray ports)
        {
            for (int i = ports.Count - 1; i >= 0; i--)
                if (ports[i] is JsonObject m && m["PrivatePort"] is JsonValue v && v.TryGetValue<int>(out int priv) &&
                    plan.Ports.Any(p => p.ContainerPort == priv && p.Protocol == OptionalText(m["Type"]))) ports.RemoveAt(i);
            foreach (var p in actual)
                ports.Add(new JsonObject { ["IP"] = p.Port.HostIp, ["PrivatePort"] = p.Port.ContainerPort, ["PublicPort"] = p.Port.HostPort, ["Type"] = p.Port.Protocol });
        }
    }
    static JsonObject PortMap(EnginePort[] plans, IReadOnlyList<EnginePublication>? actual)
    {
        var map = new JsonObject();
        foreach (var group in plans.GroupBy(p => p.DockerKey))
        {
            var bindings = new JsonArray();
            foreach (var p in actual == null ? group : actual.Select(a => a.Port).Where(p => p.DockerKey == group.Key))
                bindings.Add(new JsonObject { ["HostIp"] = p.HostIp, ["HostPort"] = p.HostPort == 0 ? "" : p.HostPort.ToString(CultureInfo.InvariantCulture) });
            map[group.Key] = bindings.Count == 0 ? null : bindings;
        }
        return map;
    }
}
