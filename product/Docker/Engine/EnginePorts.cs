// SPDX-License-Identifier: GPL-2.0-or-later
namespace Chrix.Product;

internal sealed record EngineLeaseReceipt(string LeaseId);

internal sealed partial class LivePorts
{
    // Broker-only ownership. The wire helper still owns the actual Windows sockets.
    // These records cannot be reached via generic Machine port IDs, and are not part
    // of checkpoint/restore. A fork therefore never inherits a Windows publication.
    sealed record OwnedPort(EnginePort Plan, Entry Socket);
    sealed record OwnedLease(string Owner, OwnedPort[] Entries, long Expires);
    readonly Dictionary<string, List<OwnedPort>> enginePorts = new(StringComparer.Ordinal);
    readonly Dictionary<string, OwnedLease> engineLeases = new(StringComparer.Ordinal);

    bool IsEnginePort(string id) => enginePorts.Values.SelectMany(p => p).Any(p => p.Socket.Id == id) ||
        engineLeases.Values.SelectMany(l => l.Entries).Any(p => p.Socket.Id == id);

    async Task<T> EngineOperation<T>(Func<CancellationToken, Task<T>> invoke, CancellationToken cancellation)
    {
        await gate.WaitAsync(cancellation);
        try
        {
            if (!IsActive) throw new EngineHttpFault(503, "Engine network is unavailable");
            // Finish a private wire transaction under its own budget: a canceled HTTP
            // client must never leave a partial control frame on the Go helper channel.
            using var deadline = new CancellationTokenSource(IoBudget);
            return await invoke(deadline.Token);
        }
        catch (LivePortFault e)
        {
            throw new EngineHttpFault(e.Code switch { Invalid => 400, Unsupported => 403, NotFound => 404, _ => 409 }, e.Message);
        }
        catch (Exception e) when (e is not EngineHttpFault && FaultedTransport(e))
        {
            Break();
            throw new EngineHttpFault(503, "Engine network control failed; sockets retired");
        }
        finally { gate.Release(); }
    }

    static void ValidateOwner(string owner)
    { if (!EnginePolicy.ContainerId(owner)) throw new EngineHttpFault(400, "invalid Docker container identity"); }

    async Task RemoveEngineSockets(IEnumerable<OwnedPort> entries, CancellationToken ct)
    {
        foreach (var p in entries)
        {
            var answer = await Send(new("remove", p.Socket.Id), ct);
            // The request is by allocated socket identity, never by a port number that
            // might now name an unrelated machine or another container's listener.
            if (answer.Status is not ("ok" or "notFound")) throw new IOException("Engine socket could not be retired");
        }
    }

    internal Task<EngineLeaseReceipt> ReserveEngine(string owner, EnginePort[] ports,
        Func<EnginePort, LivePortCheckpoint, bool> authorizeEngine, CancellationToken cancellation) => EngineOperation(async ct =>
    {
        ValidateOwner(owner);
        if (ports is not { Length: > 0 and <= EnginePolicy.Slots } || ports.Distinct().Count() != ports.Length ||
            ports.Any(p => p == null || p.ContainerPort is < 1 or > 65535))
            throw new EngineHttpFault(400, "invalid Engine publication batch");
        if (engineLeases.Count >= 64) throw new EngineHttpFault(409, "too many pending Engine reservations");
        var accepted = new List<OwnedPort>(ports.Length);
        try
        {
            foreach (EnginePort p in ports)
            {
                if (enginePorts.TryGetValue(owner, out var current) && current.Any(x => x.Plan == p) ||
                    engineLeases.Values.Any(l => l.Owner == owner && l.Entries.Any(x => x.Plan == p)))
                    throw new EngineHttpFault(409, "Engine publication already reserved or committed");
                var entry = await Reserve(new(p.Protocol, p.HostIp, p.HostPort, p.GuestPort), false, ct, b => authorizeEngine(p, b));
                accepted.Add(new(p, entry));
            }
            var id = Guid.NewGuid().ToString("N");
            engineLeases.Add(id, new(owner, accepted.ToArray(), Environment.TickCount64 + 120_000));
            return new EngineLeaseReceipt(id);
        }
        catch
        {
            await RemoveEngineSockets(accepted, ct);
            throw;
        }
    }, cancellation);

    internal Task CommitEngine(string owner, string id, Func<EnginePort, LivePortCheckpoint, bool> authorizeEngine,
        CancellationToken cancellation) => EngineOperation(async ct =>
    {
        ValidateOwner(owner);
        if (!engineLeases.TryGetValue(id, out var hold) || hold.Owner != owner)
            throw new EngineHttpFault(409, "Engine reservation no longer belongs to this run and container");
        try
        {
            if (Environment.TickCount64 >= hold.Expires) throw new EngineHttpFault(409, "Engine reservation expired");
            foreach (var p in hold.Entries)
                if (!Allowed(p.Socket.Binding, Validate(p.Socket.Binding, false)) || !authorizeEngine(p.Plan, p.Socket.Binding))
                    throw new EngineHttpFault(403, "Engine publication is no longer authorized");
            Check(await Send(new("commit", Ids: hold.Entries.Select(p => p.Socket.Id).ToArray()), ct));
            if (!enginePorts.TryGetValue(owner, out var current)) enginePorts.Add(owner, current = []);
            current.AddRange(hold.Entries);
            engineLeases.Remove(id);
            return true;
        }
        catch
        {
            await RemoveEngineSockets(hold.Entries, ct);
            engineLeases.Remove(id);
            throw;
        }
    }, cancellation);

    internal Task AbortEngine(string owner, string id, CancellationToken cancellation) => EngineOperation(async ct =>
    {
        ValidateOwner(owner);
        if (engineLeases.TryGetValue(id, out var hold) && hold.Owner == owner)
        {
            await RemoveEngineSockets(hold.Entries, ct);
            engineLeases.Remove(id);
        }
        return true;
    }, cancellation);

    internal Task<EnginePublication[]> ListEngine(string owner, CancellationToken cancellation) => EngineOperation(async ct =>
    {
        ValidateOwner(owner);
        if (!enginePorts.TryGetValue(owner, out var entries)) return [];
        var active = (await List(ct)).ToDictionary(p => p.Id, StringComparer.Ordinal);
        entries.RemoveAll(p => !active.ContainsKey(p.Socket.Id));
        if (entries.Any(p => active[p.Socket.Id].Binding != p.Socket.Binding)) throw new IOException("Engine publication identity changed");
        return entries.Select(p => new EnginePublication(p.Plan with { HostPort = p.Socket.Binding.HostPort }, p.Socket.Id)).ToArray();
    }, cancellation);

    internal Task RemoveEngine(string owner, CancellationToken cancellation) => EngineOperation(async ct =>
    {
        ValidateOwner(owner);
        if (enginePorts.TryGetValue(owner, out var entries))
        {
            await RemoveEngineSockets(entries, ct);
            enginePorts.Remove(owner);
        }
        foreach (var (id, hold) in engineLeases.Where(l => l.Value.Owner == owner).ToArray())
        {
            await RemoveEngineSockets(hold.Entries, ct);
            engineLeases.Remove(id);
        }
        return true;
    }, cancellation);

    internal Task ReapEngine(CancellationToken cancellation, bool allPending = false) => EngineOperation(async ct =>
    {
        foreach (var (id, hold) in engineLeases.Where(l => allPending || Environment.TickCount64 >= l.Value.Expires).ToArray())
        {
            await RemoveEngineSockets(hold.Entries, ct);
            engineLeases.Remove(id);
        }
        return true;
    }, cancellation);

    internal Task RemoveAllEngine(CancellationToken cancellation) => EngineOperation(async ct =>
    {
        foreach (string owner in enginePorts.Keys.ToArray())
        {
            if (!enginePorts.TryGetValue(owner, out var entries)) continue;
            await RemoveEngineSockets(entries, ct);
            enginePorts.Remove(owner);
        }
        foreach (string id in engineLeases.Keys.ToArray())
        {
            if (!engineLeases.Remove(id, out var hold)) continue;
            await RemoveEngineSockets(hold.Entries, ct);
        }
        return true;
    }, cancellation);
}
