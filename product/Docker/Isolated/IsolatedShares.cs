// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text.Json;

namespace Chrix.Product;

internal sealed record IsolatedShareRequest(string Owner, IsolatedMount Mount);

internal sealed class IsolatedShareRun : IDisposable
{
    internal const string Prefix = "/run/chrix-isolated/shares/";
    readonly EngineShares carrier;
    readonly Dictionary<(string Owner, string Alias), EngineShare> exports = [];
    readonly SemaphoreSlim gate = new(1, 1);
    readonly Instance machine;
    bool disposed;

    internal IsolatedShareRun(Instance machine, Control control, CancellationToken lifetime)
    {
        this.machine = machine;
        carrier = new(Prefix, (mount, reference) => LiveGrants.OpenIsolatedShare(machine, mount, reference), _ => false, args =>
        {
            var result = control.RunInternalGuest("/usr/bin/python3",
                ["-S", "/usr/local/lib/chrix/isolated-runtime.py", "share", .. args], [], 25, lifetime).GetAwaiter().GetResult();
            if (result.Exit != 0)
            {
                Console.Error.WriteLine($"[docker-isolated] guest share {args[0]} failed: exit={result.Exit}");
                try
                {
                    var (_, stderr) = GuestProgram.Split(result);
                    if (stderr.Length != 0) Console.Error.WriteLine(System.Text.Encoding.UTF8.GetString(stderr.AsSpan(0, Math.Min(stderr.Length, 1024))));
                }
                catch (Exception e) when (e is IOException or InvalidDataException or FormatException) { }
            }
            return result;
        });
    }
    internal bool HasExports => carrier.HasExports;
    internal byte[] Serve(byte[] bytes) => carrier.Serve(bytes);
    internal static bool IsOperation(string op) => op is "iso-share-open" or "iso-share-check" or "iso-share-release";

    internal async Task<Outcome> Handle(Operation op, CancellationToken ct)
    {
        if (op.Path != machine.Id || machine.DockerIsolated?.CanBind != true || op.Base64 is not { Length: > 0 and <= 16000 }) return new(403, "");
        await gate.WaitAsync(ct);
        try
        {
            if (disposed) return new(503, "");
            var req = JsonSerializer.Deserialize<IsolatedShareRequest>(Convert.FromBase64String(op.Base64), IsolatedBootstrap.Json);
            if (req?.Mount is not { Type: "bind" } mount || !IsolatedValues.HexId(req.Owner)) return new(400, "");
            var request = new EngineMount(mount.Source, mount.Target, mount.ReadOnly);
            if (op.Op == "iso-share-open")
            {
                if (mount.GuestSource != null || mount.Grant != null) return new(400, "");
                // The pinned guest exposes one virtio-9P channel per placement.
                if (exports.Count != 0)
                {
                    _ = LiveGrants.OpenIsolatedShare(machine, request);
                    return new(409, "");
                }
                var share = carrier.Open(request);
                exports.Add((req.Owner, share.GuestPath), share);
                var admitted = mount with { Grant = share.GrantRef, GuestSource = share.GuestPath };
                return new(0, Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(admitted, IsolatedBootstrap.Json)));
            }
            var key = (req.Owner, mount.GuestSource ?? "");
            if (!exports.TryGetValue(key, out var issued) || issued.Mount != request || issued.GrantRef != mount.Grant)
                return new(op.Op == "iso-share-release" ? 0 : 403, "");
            if (op.Op == "iso-share-check") carrier.Check(issued);
            else { carrier.Release(issued); exports.Remove(key); }
            return new(0, "");
        }
        catch (EngineHttpFault e) { Console.Error.WriteLine($"[docker-isolated] share {op.Op}: {e.Status} {e.Message}"); return new(e.Status, ""); }
        catch (InvalidDataException) when (op.Op == "iso-share-open") { return new(403, ""); }
        catch (Exception e) when (e is JsonException or FormatException or ArgumentException) { return new(400, ""); }
        catch (Exception e) when (e is IOException or TimeoutException or UnauthorizedAccessException)
        { Console.Error.WriteLine($"[docker-isolated] share {op.Op}: {e.GetType().Name}"); return new(503, ""); }
        finally { gate.Release(); }
    }

    public void Dispose()
    {
        gate.Wait();
        try { disposed = true; carrier.Dispose(); }
        finally { gate.Release(); }
    }
}

internal sealed partial class IsolatedDaemonHost
{
    Task<IsolatedMount> Bind(IsolatedMachine machine, string owner, IsolatedMount mount, CancellationToken ct) =>
        Share(machine, owner, mount, "iso-share-open", ct);

    async Task CheckBinds(IsolatedMachine machine, string owner, IsolatedMount[] mounts, CancellationToken ct)
    {
        foreach (var mount in mounts) await Share(machine, owner, mount, "iso-share-check", ct);
    }

    async Task Unbind(IsolatedMachine machine, string owner, IsolatedMount mount, CancellationToken ct)
    {
        if (await Running(machine, ct)) await Share(machine, owner, mount, "iso-share-release", ct);
    }

    async Task<IsolatedMount> Share(IsolatedMachine machine, string owner, IsolatedMount mount, string op, CancellationToken ct)
    {
        var instance = Bound(machine);
        var data = Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(new IsolatedShareRequest(owner, mount), IsolatedBootstrap.Json));
        var result = await Request(instance, new(op, instance.Id, data, 32), ct);
        if (result.Exit == 409) throw new IsolatedFault(409, "The placement already uses its Windows 9P mount.");
        if (result.Exit != 0) throw new IsolatedFault(result.Exit == 403 ? 403 : 503, "Could not verify the isolated Windows bind.");
        return op == "iso-share-open" ? Decode<IsolatedMount>(result) : mount;
    }
}
