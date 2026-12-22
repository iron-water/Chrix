// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace Chrix.Product;

internal sealed record LivePortCheckpoint(
    [property: JsonPropertyName("protocol")] string Protocol,
    [property: JsonPropertyName("hostAddress")] string HostAddress,
    [property: JsonPropertyName("hostPort")] int HostPort,
    [property: JsonPropertyName("guestPort")] int GuestPort);

internal sealed class LivePortFault(int code, string message) : IOException(message)
{
    internal int Code { get; } = code;
}

// Owned by one broker/network generation. The network helper keeps the real bound
// sockets and revokes them on parent EOF. Never call into this from the guest RPC path.
internal sealed partial class LivePorts : IDisposable
{
    const int Invalid = -32602, Unsupported = -32003, NotFound = -32004, Conflict = -32005;
    const int FrameLimit = 64 * 1024, PublicationLimit = 256, WireVersion = 1;
    const int AllocationAttempts = 48, LowestDynamicPort = 49152;
    static readonly TimeSpan IoBudget = TimeSpan.FromSeconds(5);
    static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    sealed record WireRequest(string Op, string? Id = null, LivePortCheckpoint? Binding = null,
        string[]? Ids = null, ulong? Generation = null);
    sealed record WireAnswer(string Status, int Version = 0, Entry[]? Ports = null, ulong Generation = 0);
    sealed record Entry(string Id, LivePortCheckpoint Binding);
    sealed record ListInput(string? Cursor = null, int Limit = 100);
    sealed record Publication(string PortId, string HostIp, int HostPort, int GuestPort, string Protocol);

    readonly NamedPipeServerStream pipe;
    readonly Task connection;
    readonly SemaphoreSlim gate = new(1, 1);
    readonly LivePortCheckpoint[] initial;
    readonly string cursorScope = Guid.NewGuid().ToString("N");
    readonly Func<LivePortCheckpoint, bool> authorize;
    readonly bool allocateOnConflict, allowPrivileged, allowNonLoopback, isolated;
    bool ready, disposed, failed;
    internal string[] Arguments { get; }
    internal bool IsActive => Volatile.Read(ref ready);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool GetNamedPipeClientProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe, out uint pid);

    internal LivePorts(IEnumerable<string> legacyForwards, IReadOnlyList<LivePortCheckpoint>? restore,
                       bool allocateOnConflict, Func<LivePortCheckpoint, bool> authorize,
                       bool allowPrivileged = false, bool allowNonLoopback = false, bool isolated = false)
    {
        ArgumentNullException.ThrowIfNull(authorize);
        this.authorize = authorize;
        this.allowPrivileged = allowPrivileged;
        this.allowNonLoopback = allowNonLoopback;
        this.isolated = isolated;
        this.allocateOnConflict = restore != null && allocateOnConflict;
        // An explicit empty restore/fork overrides stale legacy forwards. Only live
        // checkpoint records contain the actual previously bound (never zero) port.
        initial = (restore ?? legacyForwards.Select(ParseLegacy).Take(PublicationLimit + 1).ToArray()).ToArray();
        if (initial.Length > PublicationLimit) throw new LivePortFault(Invalid, "Too many saved port publications");
        var unique = new HashSet<(string, string, int)>();
        foreach (var entry in initial)
        {
            Validate(entry, false);
            if (!unique.Add((entry.Protocol, entry.HostAddress, entry.HostPort)))
                throw new LivePortFault(Invalid, "Duplicate saved listener");
        }
        string name = "chrix-net-port-" + Guid.NewGuid().ToString("N");
        pipe = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        Arguments = ["--port-control", name];
        connection = pipe.WaitForConnectionAsync();
    }

    static LivePortCheckpoint ParseLegacy(string spec)
    {
        var m = Regex.Match(spec, @"\A(udp:)?([0-9.]+):([0-9]{1,5})=([0-9]{1,5})\z", RegexOptions.CultureInvariant);
        if (!m.Success) throw new LivePortFault(Invalid, "Invalid legacy port publication");
        return new(m.Groups[1].Success ? "udp" : "tcp", m.Groups[2].Value,
            int.Parse(m.Groups[3].Value, System.Globalization.CultureInfo.InvariantCulture),
            int.Parse(m.Groups[4].Value, System.Globalization.CultureInfo.InvariantCulture));
    }

    static IPAddress Validate(LivePortCheckpoint? b, bool allowZero)
    {
        if (b is null || b.Protocol is not ("tcp" or "udp") ||
            !IPAddress.TryParse(b.HostAddress, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork ||
            ip.ToString() != b.HostAddress || b.HostPort < (allowZero ? 0 : 1) || b.HostPort > 65535 || b.GuestPort is < 1 or > 65535)
            throw new LivePortFault(Invalid, "Invalid IPv4 port publication");
        byte[] octets = ip.GetAddressBytes();
        if (octets[0] == 0 || ip.Equals(IPAddress.Broadcast) || (octets[0] & 0xf0) == 0xe0)
            throw new LivePortFault(Invalid, "Publication needs a concrete IPv4 unicast address");
        return ip;
    }

    bool Allowed(LivePortCheckpoint b, IPAddress ip) => (IPAddress.IsLoopback(ip) || allowNonLoopback)
        && (b.HostPort >= 1024 || allowPrivileged) && authorize(b);

    // Call only after launching the matching chrix-net. Use its PID when supplied
    // by NetworkBackend; the random pipe is already current-user-only, and the Go
    // child verifies the server PID is its parent before sending anything.
    internal void Start(int? expectedHelperPid = null)
    {
        gate.Wait();
        try
        {
            if (disposed || failed || ready) throw new InvalidOperationException("Port control is no longer starting");
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(12));
            var cancel = deadline.Token;
            connection.WaitAsync(cancel).GetAwaiter().GetResult();
            if (expectedHelperPid is int pid && (!GetNamedPipeClientProcessId(pipe.SafePipeHandle, out uint actual) || actual != (uint)pid))
                throw new LivePortFault(Unsupported, "Unexpected private network helper");
            StartAsync(cancel).GetAwaiter().GetResult();
            Volatile.Write(ref ready, true);
        }
        catch
        {
            Break(); // EOF discards the entire batch if any reserve/commit failed.
            throw;
        }
        finally { gate.Release(); }
    }

    async Task StartAsync(CancellationToken cancel)
    {
        var hello = await Send(new(isolated ? "isolated-hello" : "hello"), cancel);
        if (hello.Status != "ok" || hello.Version != WireVersion)
            throw new LivePortFault(Unsupported, "Incompatible private network helper");
        if (initial.Length == 0) return;
        var ids = new List<string>(initial.Length);
        foreach (var binding in initial)
            ids.Add((await Reserve(binding, allocateOnConflict, cancel)).Id);
        Check(await Send(new("commit", Ids: ids.ToArray()), cancel));
    }

    static bool ValidId(string? value) => value is { Length: 32 } && value.Any(c => c != '0') &&
        value.All(c => char.IsAsciiDigit(c) || c is >= 'a' and <= 'f');

    async Task<Entry> Reserve(LivePortCheckpoint requested, bool reallocate, CancellationToken cancel, Func<LivePortCheckpoint, bool>? extra = null)
    {
        IPAddress ip = Validate(requested, true);
        string id = Guid.NewGuid().ToString("N");
        const string denied = "Host publication is not allowed by current policy";
        if (requested.HostPort != 0)
        {
            if (!Allowed(requested, ip) || extra?.Invoke(requested) == false) throw new LivePortFault(Unsupported, denied);
            var fixedReply = await Send(new("reserve", id, requested), cancel);
            if (fixedReply.Status == "ok") return new(id, requested);
            if (!reallocate || fixedReply.Status != "conflict") Check(fixedReply);
        }

        // Choose and authorize the concrete tuple before binding it. No bind-probe,
        // no close/rebind gap. A fixed port denied by the OS is never remapped.
        // With port zero, Windows can exclude individual candidate ports (10013);
        // discard that exact candidate, then separately authorize a new one.
        // The helper keeps the real socket until commit or rollback.
        var attempted = new HashSet<int> { requested.HostPort };
        bool allowedAny = false, occupied = false;
        for (int i = 0; i < AllocationAttempts; i++)
        {
            cancel.ThrowIfCancellationRequested();
            int port = Random.Shared.Next(LowestDynamicPort, 65536);
            if (!attempted.Add(port)) continue;
            var candidate = requested with { HostPort = port };
            if (!Allowed(candidate, ip) || extra?.Invoke(candidate) == false) continue;
            allowedAny = true;
            var reply = await Send(new("reserve", id, candidate), cancel);
            if (reply.Status == "ok") return new(id, candidate);
            if (reply.Status == "denied") continue;
            if (reply.Status != "conflict") Check(reply);
            occupied = true;
        }
        throw allowedAny && occupied ? new LivePortFault(Conflict, "No authorized candidate host port could be bound")
            : new LivePortFault(Unsupported, denied);
    }

    static void Check(WireAnswer answer)
    {
        if (answer.Status == "ok") return;
        throw answer.Status switch
        {
            "invalid" => new LivePortFault(Invalid, "Invalid network helper request"),
            "conflict" => new LivePortFault(Conflict, "Host listener is already occupied"),
            "notFound" => new LivePortFault(NotFound, "Port publication not found in this machine run"),
            "limit" => new LivePortFault(Conflict, "Port publication limit reached"),
            "denied" => new LivePortFault(Unsupported, "Windows denied this listener"),
            "unavailable" => new LivePortFault(Conflict, "Network helper could not bind or is unavailable"),
            _ => new InvalidDataException("Unexpected private network helper result"),
        };
    }

    async Task<WireAnswer> Send(WireRequest request, CancellationToken cancel)
    {
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(request, Json);
        if (payload.Length > FrameLimit) throw new InvalidDataException("Private port request exceeds the limit");
        var header = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(header, payload.Length);
        await pipe.WriteAsync(header, cancel);
        await pipe.WriteAsync(payload, cancel);
        await pipe.FlushAsync(cancel);
        await pipe.ReadExactlyAsync(header, cancel);
        int bytes = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (bytes is < 1 or > FrameLimit) throw new InvalidDataException("Private port response exceeds the limit");
        payload = new byte[bytes];
        await pipe.ReadExactlyAsync(payload, cancel);
        return JsonSerializer.Deserialize<WireAnswer>(payload, Json)
            ?? throw new InvalidDataException("Empty private port response");
    }

    async Task<Entry[]> List(CancellationToken cancel)
    {
        var reply = await Send(new("list"), cancel);
        Check(reply);
        var ports = reply.Ports ?? [];
        if (ports.Length > PublicationLimit || ports.Any(p => !ValidId(p.Id)) ||
            ports.Select(p => p.Id).Distinct(StringComparer.Ordinal).Count() != ports.Length)
            throw new InvalidDataException("Invalid private publication list");
        foreach (var p in ports) _ = Validate(p.Binding, false);
        return ports;
    }

    internal LivePortCheckpoint[] Capture()
    {
        gate.Wait();
        try
        {
            if (disposed) return [];
            Available();
            using var deadline = new CancellationTokenSource(IoBudget);
            return List(deadline.Token).GetAwaiter().GetResult().Where(p => !IsEnginePort(p.Id) && !IsIsolatedPort(p.Id)).Select(p => p.Binding)
                .OrderBy(p => p.Protocol, StringComparer.Ordinal).ThenBy(p => p.HostAddress, StringComparer.Ordinal)
                .ThenBy(p => p.HostPort).ToArray();
        }
        catch (Exception e) when (FaultedTransport(e)) { Break(); throw; }
        finally { gate.Release(); }
    }

    static bool FaultedTransport(Exception ex) => ex is not LivePortFault &&
        ex is (IOException or JsonException or ObjectDisposedException or OperationCanceledException);

    void Available()
    {
        if (!ready || disposed || failed) throw new LivePortFault(Unsupported, "Dynamic forwarding is not available for this machine run");
    }

    static Publication Public(Entry p) => new(p.Id, p.Binding.HostAddress, p.Binding.HostPort, p.Binding.GuestPort, p.Binding.Protocol);
    static Outcome Result(object o) => new(0, Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(o, Json)));
    internal static Outcome Error(int code, string text) => new(code, Convert.ToBase64String(Encoding.UTF8.GetBytes(text)));
    internal static bool IsOperation(string op) => op is "ports-publish" or "ports-list" or "ports-unpublish";

    static T Input<T>(Operation req)
    {
        if (req.Base64 is not { Length: > 0 and <= 4096 }) throw new LivePortFault(Invalid, "Invalid port operation body");
        try { return JsonSerializer.Deserialize<T>(Convert.FromBase64String(req.Base64), Json) ?? throw new JsonException(); }
        catch (Exception e) when (e is FormatException or JsonException) { throw new LivePortFault(Invalid, "Invalid port operation body"); }
    }

    internal async Task<Outcome> Handle(Operation req, CancellationToken cancellation)
    {
        await gate.WaitAsync(cancellation);
        try
        {
            if (req.Op == "ports-list" && disposed) return Result(new { ports = Array.Empty<Publication>() });
            Available();
            // Once a request starts changing the private channel, do not cancel a
            // half-written frame on the public connection's cancellation. The
            // broker deadline bounds it; a transport failure retires the channel.
            using var deadline = new CancellationTokenSource(IoBudget);
            var cancel = deadline.Token;
            if (req.Op == "ports-publish")
            {
                var p = await Reserve(Input<LivePortCheckpoint>(req), false, cancel);
                try { Check(await Send(new("commit", Ids: [p.Id]), cancel)); }
                catch { Break(); throw; } // pending socket cannot survive an ambiguous commit
                return Result(Public(p));
            }
            if (req.Op == "ports-unpublish")
            {
                if (!ValidId(req.Path) || IsEnginePort(req.Path) || IsIsolatedPort(req.Path)) throw new LivePortFault(NotFound, "Port publication not found in this machine run");
                Check(await Send(new("remove", req.Path), cancel));
                return Result(new { removed = true });
            }
            if (req.Op == "ports-list")
            {
                var page = Input<ListInput>(req);
                string start = "";
                if (page.Limit is < 1 or > 100) throw new LivePortFault(Invalid, "Invalid port list limit");
                if (page.Cursor is string cursor)
                {
                    if (cursor.Length != 65 || !cursor.StartsWith(cursorScope + ".", StringComparison.Ordinal) || !ValidId(cursor[33..]))
                        throw new LivePortFault(Invalid, "Invalid port cursor for this machine run");
                    start = cursor[33..];
                }
                var rows = (await List(cancel)).Where(p => !IsEnginePort(p.Id) && !IsIsolatedPort(p.Id) && string.CompareOrdinal(p.Id, start) > 0)
                    .OrderBy(p => p.Id, StringComparer.Ordinal).Take(page.Limit + 1).ToArray();
                return Result(new { ports = rows.Take(page.Limit).Select(Public).ToArray(),
                    cursor = rows.Length > page.Limit ? cursorScope + "." + rows[page.Limit - 1].Id : null });
            }
            throw new LivePortFault(Unsupported, "Unsupported port operation");
        }
        catch (LivePortFault e) { return Error(e.Code, e.Message); }
        catch (Exception e) when (FaultedTransport(e))
        {
            Break();
            return Error(Conflict, "Private network helper unavailable; publications retired");
        }
        finally { gate.Release(); }
    }

    void Break()
    {
        failed = true;
        Volatile.Write(ref ready, false);
        pipe.Dispose();
    }

    public void Dispose()
    {
        gate.Wait();
        try
        {
            if (disposed) return;
            disposed = true;
            try
            {
                if (ready)
                {
                    using var deadline = new CancellationTokenSource(IoBudget);
                    Check(Send(new("stop"), deadline.Token).GetAwaiter().GetResult());
                }
            }
            catch (Exception e) when (e is LivePortFault || FaultedTransport(e)) { /* EOF still retires the socket set. */ }
            finally { Volatile.Write(ref ready, false); pipe.Dispose(); }
        }
        finally { gate.Release(); }
    }
}
