// SPDX-License-Identifier: GPL-2.0-or-later
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Chrix.Product;

// This binding is returned by the privileged-in-process *chrixd* Machine/P1 adapter, never by Docker input.
internal sealed record IsolatedMachine(string Name, string InstanceId, string Arch, string Compatibility);
internal sealed record IsolatedPort(string Key, string Protocol, int ContainerPort, string HostIp, int HostPort, int GuestPort);
internal sealed record IsolatedMount(string Type, string Source, string Target, bool ReadOnly, string? GuestSource = null, string? Grant = null);
internal sealed record IsolatedNetworkJoin(string Id, string[] Aliases);
internal sealed record IsolatedProcess(string[] Args, string[] Env, string User, string WorkingDir, bool Tty, bool Stdin, bool Stdout, bool Stderr);
internal sealed record IsolatedExec(string Id, string ContainerId, IsolatedProcess Process, string State = "created", int ExitCode = 0);
internal sealed record IsolatedImage(string Digest, string ConfigDigest, string Arch, long Size, DateTimeOffset Created, JsonElement Config);
internal sealed record IsolatedContainer(
    string Id, string Name, string Placement, string Arch, string ImageName, string ImageDigest, string ImageId,
    string[] Entrypoint, string[] Cmd, string[] Env, string User, string WorkingDir, string Hostname,
    bool Tty, bool OpenStdin, bool AutoRemove, Dictionary<string, string> Labels,
    IsolatedNetworkJoin[] Networks, IsolatedMount[] Mounts, IsolatedPort[] Ports, string[] Exposed,
    JsonElement Healthcheck, string StopSignal, string? RyukSession, DateTimeOffset Created,
    IsolatedMachine? Machine = null, string? GuestId = null, string State = "created", string? Intent = null,
    DateTimeOffset? Started = null, DateTimeOffset? Finished = null, int ExitCode = 0, uint Generation = 0,
    bool? Restored = null, double? StartMilliseconds = null, string? Health = null);
internal sealed record IsolatedNetwork(string Id, string Name, string Placement, string Subnet, string Gateway,
    Dictionary<string, string> Labels, bool Internal, DateTimeOffset Created, Dictionary<string, int>? PlacementSlots = null)
{
    internal int PrefixLength => PlacementSlots == null ? 24 : 16;
}
internal sealed record IsolatedVolume(string Name, string Placement, Dictionary<string, string> Labels, bool Anonymous,
    DateTimeOffset Created, IsolatedMachine? Machine = null, string? GuestSource = null);
internal sealed record IsolatedTemplate(string Key, string Scope, string RuntimeFingerprint, IsolatedMachine Source, string Token, string GuestId,
    Dictionary<string, string> AnonymousSources);
internal sealed record IsolatedPlatformStatus(string Arch, string RuntimeIdentity, string? BuildKitIdentity, string UserScope,
    string CheckpointCompatibility, bool BuildKitSessions = false, IsolatedMachine? BuildKitMachine = null);

// P1 owns actual Windows listeners, policy, guest transport, and revocation. These leases are not serialized.
// Reservation authorizes the resolved port (including an ephemeral one), binds before launch, and never accepts
// into a workload until Commit. Dispose closes listener AND active flows. TryFreezeIngress must be atomic with
// recording first accepted traffic; when a route could have admitted traffic before reconnect, return null.
internal interface IIsolatedPublication : IAsyncDisposable
{
    IsolatedPort[] Ports { get; }
    Task Commit(CancellationToken ct);
    Task<IIsolatedIngressFreeze?> TryFreezeIngress(CancellationToken ct);
    bool Active { get; }
}

internal interface IIsolatedIngressFreeze : IAsyncDisposable
{
    // Check the same run+fence generation while admitting a completed capture artifact.
    Task<bool> StillFrozen(CancellationToken ct);
}

internal interface IIsolatedPlatform
{
    // Verify the pinned containers fixture/runtime before the endpoint starts. No registry/login side effects.
    Task<IsolatedPlatformStatus> Probe(CancellationToken ct);
    // Stable, private Machine ownership (and per-user limits). Containers' IDs/names never select an arbitrary Machine.
    Task<IsolatedMachine> Provision(string placement, string arch, CancellationToken ct);
    Task<bool> Running(IsolatedMachine machine, CancellationToken ct);
    Task Retire(IsolatedMachine machine, CancellationToken ct);
    Task<IIsolatedPublication> Reserve(IsolatedMachine machine, string containerId, IsolatedPort[] ports, CancellationToken ct);
    // Distinct project/guest subnets, no host adapter changes. Must fail closed if links cannot be scoped.
    Task ConfigureNetworks(IsolatedMachine machine, IsolatedNetwork[] networks, CancellationToken ct);
    // The provider canonicalizes/reopens Win32 by stable identity and admits before mapping (no raw guest bind).
    Task<IsolatedMount> Bind(IsolatedMachine machine, string containerId, IsolatedMount requested, CancellationToken ct) =>
        throw new IsolatedFault(403, "isolated host share was not admitted");
    Task CheckBinds(IsolatedMachine machine, string containerId, IsolatedMount[] mounts, CancellationToken ct) =>
        mounts.Length == 0 ? Task.CompletedTask : throw new IsolatedFault(403, "isolated host shares are unavailable");
    Task Unbind(IsolatedMachine machine, string containerId, IsolatedMount mount, CancellationToken ct) =>
        throw IsolatedFault.Unavailable("isolated host shares are unavailable");
    // Read-only, verified layer provision is allowed only in this approved guest. Return only after the guest can
    // import the OCI archive and select the digest. Implementations may stage EROFS and mount it via verified P1 grants.
    Task PrepareImage(IsolatedMachine machine, IsolatedImage image, string verifiedOciArchive, CancellationToken ct);
    // Per-worker readiness capture with bounded ingress freeze, compatibility/ownership validation and cleanup.
    Task<string> Capture(IsolatedMachine machine, string label, CancellationToken ct);
    Task<IsolatedMachine> Fork(IsolatedTemplate template, string placement, string arch, CancellationToken ct);
    Task Drop(IsolatedTemplate template, CancellationToken ct);
}

internal sealed class IsolatedState
{
    public int Schema { get; init; } = 1;
    public Dictionary<string, IsolatedContainer> Containers { get; init; } = new(StringComparer.Ordinal);
    public Dictionary<string, IsolatedExec> Execs { get; init; } = new(StringComparer.Ordinal);
    public Dictionary<string, IsolatedImage> Images { get; init; } = new(StringComparer.Ordinal);
    public Dictionary<string, string> Tags { get; init; } = new(StringComparer.Ordinal);
    public Dictionary<string, IsolatedVolume> Volumes { get; init; } = new(StringComparer.Ordinal);
    public Dictionary<string, IsolatedNetwork> Networks { get; init; } = new(StringComparer.Ordinal);
    public Dictionary<string, IsolatedTemplate> Templates { get; init; } = new(StringComparer.Ordinal);
}

internal sealed class IsolatedStore : IDisposable
{
    internal const int Limit = 32 << 20;
    static readonly JsonSerializerOptions Json = new() { DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingDefault, MaxDepth = 64 };
    readonly FileStream lease;
    readonly string file;
    bool faulted;
    internal string Root { get; }
    internal IsolatedState Data { get; }
    internal IsolatedStore(string home)
    {
        Root = Path.Combine(home, ".docker-isolated-v1");
        NoLink(home); NoLink(Root); Directory.CreateDirectory(Root); NoLink(Root);
        file = Path.Combine(Root, "resources.json");
        string lockFile = Path.Combine(Root, "owner.lock");
        NoLink(lockFile); NoLink(file);
        lease = new FileStream(lockFile, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        try
        {
            if (File.Exists(file))
            {
                using var input = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read);
                if (input.Length is < 2 or > Limit) throw new InvalidDataException("isolated resource inventory size");
                Data = JsonSerializer.Deserialize<IsolatedState>(input, Json) ?? throw new InvalidDataException("isolated resource inventory missing");
                if (Data.Schema != 1) throw new InvalidDataException("isolated resource schema mismatch");
            }
            else Data = new();
        }
        catch { lease.Dispose(); throw; }
    }
    internal static void NoLink(string path)
    {
        try
        {
            if (File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint)) throw new IOException("linked isolated resource storage refused");
        }
        catch (FileNotFoundException) { }
        catch (DirectoryNotFoundException) { }
    }
    internal void Check()
    {
        if (faulted) throw IsolatedFault.Unavailable("isolated resource store requires reconciliation");
    }
    internal void Save()
    {
        Check();
        string tmp = file + "." + Guid.NewGuid().ToString("N") + ".part";
        try
        {
            byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(Data, Json);
            if (bytes.Length > Limit) throw new IOException("isolated resource inventory quota exceeded");
            using (var f = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None)) { f.Write(bytes); f.Flush(true); }
            NoLink(file);
            File.Move(tmp, file, true);
        }
        catch { faulted = true; throw; }
        finally { if (File.Exists(tmp)) File.Delete(tmp); }
    }
    public void Dispose() => lease.Dispose();
}

internal static class IsolatedValues
{
    internal static string Id() => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
    internal static string Sha(ReadOnlySpan<byte> value) => "sha256:" + Convert.ToHexStringLower(SHA256.HashData(value));
    internal static bool Digest(string value) => value.Length == 71 && value.StartsWith("sha256:", StringComparison.Ordinal) && value[7..].All(c => c is >= 'a' and <= 'f' or >= '0' and <= '9');
    internal static bool HexId(string value) => value.Length == 64 && value.All(c => c is >= 'a' and <= 'f' or >= '0' and <= '9');
    internal static string Token(string value, string field) => Regex.IsMatch(value, @"\A[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\z", RegexOptions.CultureInvariant) ? value : throw IsolatedFault.Bad($"invalid {field}");
    internal static string Scope(Dictionary<string, string> labels, string id)
    {
        if (labels.GetValueOrDefault("chrix.placement") is { } set && set != "container") throw IsolatedFault.Unsupported("unsupported placement label");
        return labels.GetValueOrDefault("com.docker.compose.project") is { Length: > 0 } project &&
            labels.GetValueOrDefault("chrix.placement") != "container" && labels.GetValueOrDefault("org.testcontainers") != "true"
            ? "project:" + Token(project, "Compose project") : "container:" + id;
    }
    internal static JsonElement At(JsonElement value, string key) => value.ValueKind == JsonValueKind.Object && value.TryGetProperty(key, out var field) ? field : default;
    internal static bool Some(JsonElement value) => value.ValueKind is not (JsonValueKind.Undefined or JsonValueKind.Null);
    internal static string Text(JsonElement value, string key, string fallback = "", int max = 4096)
    {
        var x = At(value, key);
        if (!Some(x)) return fallback;
        if (x.ValueKind != JsonValueKind.String) throw IsolatedFault.Bad($"invalid {key}");
        var text = x.GetString()!;
        if (Encoding.UTF8.GetByteCount(text) > max || text.Contains('\0')) throw IsolatedFault.Bad($"invalid {key}");
        return text;
    }
    internal static string[] Strings(JsonElement value, string key, string[]? fallback = null, int limit = 256)
    {
        var x = At(value, key);
        if (!Some(x)) return fallback ?? [];
        if (x.ValueKind != JsonValueKind.Array || x.GetArrayLength() > limit) throw IsolatedFault.Bad($"invalid {key}");
        return x.EnumerateArray().Select(v => v.ValueKind == JsonValueKind.String && Encoding.UTF8.GetByteCount(v.GetString()!) <= 4096 && !v.GetString()!.Contains('\0')
            ? v.GetString()! : throw IsolatedFault.Bad($"invalid {key}")).ToArray();
    }
    internal static Dictionary<string, string> Map(JsonElement value, string key)
    {
        var entries = Object(value, key); var result = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var property in entries)
        {
            if (result.Count == 256 || property.Name.Length > 512 || property.Name.Contains('\0') || property.Value.ValueKind != JsonValueKind.String ||
                property.Value.GetString() is not { Length: <= 4096 } text || text.Contains('\0')) throw IsolatedFault.Bad($"invalid {key}");
            result.Add(property.Name, text);
        }
        return result;
    }
    internal static JsonProperty[] Object(JsonElement value, string key)
    {
        var x = At(value, key);
        if (!Some(x)) return [];
        return x.ValueKind == JsonValueKind.Object ? x.EnumerateObject().ToArray() : throw IsolatedFault.Bad($"invalid {key}");
    }
    internal static JsonElement[] Array(JsonElement value, string key)
    {
        var x = At(value, key);
        if (!Some(x)) return [];
        return x.ValueKind == JsonValueKind.Array && x.GetArrayLength() <= 256 ? x.EnumerateArray().ToArray() : throw IsolatedFault.Bad($"invalid {key}");
    }
    internal static bool Flag(JsonElement value, string key, bool fallback = false)
    {
        return At(value, key).ValueKind switch
        {
            JsonValueKind.True => true, JsonValueKind.False => false,
            JsonValueKind.Undefined or JsonValueKind.Null => fallback, _ => throw IsolatedFault.Bad($"invalid {key}")
        };
    }
    internal static int Number(JsonElement value, string key, int fallback = 0, int min = 0, int max = int.MaxValue)
    {
        var x = At(value, key);
        return !Some(x) ? fallback : x.ValueKind == JsonValueKind.Number && x.TryGetInt32(out var n) && n >= min && n <= max
            ? n : throw IsolatedFault.Bad($"invalid {key}");
    }
    internal static bool Default(JsonElement value) => value.ValueKind switch
    {
        JsonValueKind.False or JsonValueKind.Null or JsonValueKind.Undefined => true,
        JsonValueKind.String => value.GetString() == "",
        JsonValueKind.Number => value.TryGetInt64(out var n) && n == 0,
        JsonValueKind.Array => value.GetArrayLength() == 0,
        JsonValueKind.Object => !value.EnumerateObject().Any(), _ => false
    };
    internal static void Options(JsonElement node, params string[] supported)
    {
        if (!Some(node)) return;
        if (node.ValueKind != JsonValueKind.Object) throw IsolatedFault.Bad("expected JSON object");
        foreach (var field in node.EnumerateObject())
        {
            if (supported.Contains(field.Name, StringComparer.Ordinal) || Default(field.Value)) continue;
            string option = field.Name is { Length: > 0 and <= 64 } && field.Name.All(char.IsAsciiLetterOrDigit)
                ? " " + field.Name : "";
            throw IsolatedFault.Unsupported("unsupported Docker option" + option);
        }
    }
    internal static string Path(string path)
    {
        if (!path.StartsWith('/') || path.Length < 2 || path.EndsWith('/') || path.Contains(',') || path.Contains(':') ||
            path.Split('/').Skip(1).Any(p => p is "" or "." or ".." || p.Any(char.IsControl))) throw IsolatedFault.Bad("invalid absolute container pathname");
        return path;
    }
    internal static string[] Environment(string[] image, string[] requested)
    {
        var env = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var entry in image.Concat(requested))
        {
            int k = entry.IndexOf('=');
            string name = k < 0 ? entry : entry[..k];
            if (name.Length == 0 || name.Any(c => char.IsControl(c))) throw IsolatedFault.Bad("invalid container environment variable");
            if (k < 0) env.Remove(name); else env[name] = entry[(k + 1)..];
        }
        return env.Select(x => x.Key + "=" + x.Value).ToArray();
    }
    internal static (int Number, string Protocol) Port(string value)
    {
        var fields = value.Split('/');
        if (fields.Length > 2 || !int.TryParse(fields[0], NumberStyles.None, CultureInfo.InvariantCulture, out int n) || n is < 1 or > 65535)
            throw IsolatedFault.Bad("invalid container port");
        string protocol = fields.Length == 1 ? "tcp" : fields[1];
        if (protocol is not ("tcp" or "udp")) throw IsolatedFault.Unsupported("unsupported port transport");
        return (n, protocol);
    }
    internal static string Platform(string platform, string fallback) => platform switch
    {
        "" => fallback, "linux/amd64" => "amd64", "linux/arm64" or "linux/arm64/v8" => "arm64", _ => throw IsolatedFault.Unsupported("unsupported image platform")
    };
    internal static string Signal(string requested, string fallback = "SIGTERM")
    {
        var v = requested == "" ? fallback : requested.ToUpperInvariant();
        if (int.TryParse(v, NumberStyles.None, CultureInfo.InvariantCulture, out var signal) && signal is >= 1 and <= 64) return v;
        if (!v.StartsWith("SIG", StringComparison.Ordinal)) v = "SIG" + v;
        string[] allowed = ["SIGHUP", "SIGINT", "SIGQUIT", "SIGKILL", "SIGUSR1", "SIGUSR2", "SIGTERM", "SIGSTOP", "SIGCONT", "SIGWINCH", "SIGABRT", "SIGALRM", "SIGPIPE"];
        return allowed.Contains(v, StringComparer.Ordinal) ? v : throw IsolatedFault.Bad("invalid signal");
    }
}

internal sealed class IsolatedFilters
{
    readonly Dictionary<string, HashSet<string>> sets = new(StringComparer.Ordinal);
    internal IsolatedFilters(string raw, params string[] allowed)
    {
        if (raw == "") return;
        try
        {
            using var doc = JsonDocument.Parse(raw, new JsonDocumentOptions { MaxDepth = 8 });
            if (doc.RootElement.ValueKind != JsonValueKind.Object) throw IsolatedFault.Bad("invalid Docker filters");
            foreach (var pair in doc.RootElement.EnumerateObject())
            {
                if (!allowed.Contains(pair.Name)) throw IsolatedFault.Unsupported("unsupported Docker filter");
                var set = new HashSet<string>(StringComparer.Ordinal);
                if (!sets.TryAdd(pair.Name, set)) throw IsolatedFault.Bad("duplicate Docker filter");
                if (pair.Value.ValueKind == JsonValueKind.Array)
                {
                    foreach (var v in pair.Value.EnumerateArray())
                        if (v.ValueKind == JsonValueKind.String) set.Add(v.GetString()!); else throw IsolatedFault.Bad("invalid Docker filter value");
                }
                else if (pair.Value.ValueKind == JsonValueKind.Object)
                {
                    foreach (var v in pair.Value.EnumerateObject())
                    {
                        if (v.Value.ValueKind == JsonValueKind.True) set.Add(v.Name);
                        else if (v.Value.ValueKind != JsonValueKind.False) throw IsolatedFault.Bad("invalid Docker filter value");
                    }
                }
                else throw IsolatedFault.Bad("invalid Docker filter shape");
            }
        }
        catch (JsonException) { throw IsolatedFault.Bad("invalid Docker filters"); }
    }
    internal bool Any(string key, Func<string, bool> match) => !sets.TryGetValue(key, out var s) || s.Count == 0 || s.Any(match);
    internal bool Equal(string key, string value) => Any(key, v => v == value);
    internal bool Labels(IReadOnlyDictionary<string, string> labels)
    {
        bool Match(string rule)
        {
            int equals = rule.IndexOf('=');
            return equals < 0 ? labels.ContainsKey(rule) : labels.TryGetValue(rule[..equals], out var label) && label == rule[(equals + 1)..];
        }
        // Docker label filters can require multiple labels. In particular, do not broaden Ryuk's scope.
        return (!sets.TryGetValue("label", out var pos) || pos.All(Match)) && (!sets.TryGetValue("label!", out var neg) || !neg.Any(Match));
    }
}

internal static class IsolatedTemplateKey
{
    // Canonical Unicode scalar order equals lexicographic UTF-8 order, not UTF-16 ordinal order.
    static readonly IComparer<string> ScalarOrder = Comparer<string>.Create((a, b) => Encoding.UTF8.GetBytes(a).AsSpan().SequenceCompareTo(Encoding.UTF8.GetBytes(b)));
    internal static string Hash(string digest, string[] env, string[] entrypoint, string[] cmd, IEnumerable<IsolatedMount> mounts)
    {
        var normal = new SortedDictionary<string, object>(ScalarOrder)
        {
            ["imageDigest"] = digest, ["env"] = new SortedDictionary<string, object>(env.ToDictionary(s => s[..s.IndexOf('=')], s => (object)s[(s.IndexOf('=') + 1)..]), ScalarOrder),
            ["entrypoint"] = entrypoint, ["cmd"] = cmd,
            ["mounts"] = mounts.OrderBy(x => x.Target, ScalarOrder).Select(x =>
            {
                var m = new SortedDictionary<string, object>(ScalarOrder) { ["type"] = x.Type, ["target"] = x.Target, ["mode"] = x.ReadOnly ? "ro" : "rw" };
                if (x.Source.Length != 0 && x.Type is not ("anonymous" or "ryuk")) m["source"] = x.Source;
                if (x.Type == "anonymous") m["type"] = "volume";
                return (object)m;
            }).ToArray()
        };
        return IsolatedValues.Sha(Encoding.UTF8.GetBytes(Canonical(normal)));
    }
    static string Canonical(object value) => value switch
    {
        string text => Quote(text), SortedDictionary<string, object> kv => "{" + string.Join(',', kv.Select(x => Quote(x.Key) + ":" + Canonical(x.Value))) + "}",
        IEnumerable<object> list => "[" + string.Join(',', list.Select(Canonical)) + "]", _ => throw new ArgumentException("unsupported template key field")
    };
    static string Quote(string text)
    {
        var b = new StringBuilder().Append('"');
        foreach (char c in text) b.Append(c switch
        {
            '"' => "\\\"", '\\' => "\\\\", '\b' => "\\b", '\t' => "\\t", '\n' => "\\n", '\f' => "\\f", '\r' => "\\r",
            < ' ' => "\\u" + ((int)c).ToString("x4", CultureInfo.InvariantCulture), _ => c.ToString()
        });
        return b.Append('"').ToString();
    }
}
