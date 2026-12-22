// SPDX-License-Identifier: GPL-2.0-or-later
using System.Globalization;

namespace Chrix.Product;

internal sealed partial class LivePorts
{
    internal sealed record IsolatedPlan(string LeaseId, IsolatedPort[] Plan);
    internal sealed record IsolatedReservation(string LeaseId, IsolatedPort[] Ports);
    internal sealed record IsolatedFence(ulong Generation);
    sealed record Lease(Entry[] Entries, bool Committed);
    readonly Dictionary<string, Lease> isolatedLeases = new(StringComparer.Ordinal);

    bool IsIsolatedPort(string id) => isolatedLeases.Values.Any(l => l.Entries.Any(e => e.Id == id));

    internal static bool IsIsolatedOperation(string op) =>
        op is "iso-ports-reserve" or "iso-ports-commit" or "iso-ports-abort" or "iso-ports-freeze" or "iso-ports-thaw" or "iso-ports-check";

    internal async Task<Outcome> IsolatedHandle(IsolatedPlacement placement, Operation req, CancellationToken cancellation)
    {
        await gate.WaitAsync(cancellation);
        try
        {
            Available();
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            deadline.CancelAfter(IoBudget);
            var cancel = deadline.Token;
            if (!ValidId(req.Path)) throw new LivePortFault(Invalid, "Invalid isolated publication lease");
            if (req.Op == "iso-ports-reserve")
                return await ReserveIsolated(placement, req, cancel);
            if (!isolatedLeases.TryGetValue(req.Path, out var lease))
                return req.Op == "iso-ports-abort" ? Result(new { ok = true }) : Error(NotFound, "Isolated publication lease not found");
            switch (req.Op)
            {
                case "iso-ports-commit":
                    if (!lease.Committed)
                    {
                        Check(await Send(new("isolated-commit", req.Path, Ids: lease.Entries.Select(e => e.Id).ToArray()), cancel));
                        isolatedLeases[req.Path] = lease with { Committed = true };
                    }
                    break;
                case "iso-ports-abort":
                    await RemoveIsolated(lease.Entries, cancel);
                    isolatedLeases.Remove(req.Path);
                    break;
                case "iso-ports-freeze":
                    var frozen = await Send(new("isolated-freeze", req.Path), cancel);
                    Check(frozen);
                    if (frozen.Generation == 0) throw new IOException("Network helper returned an invalid fence");
                    return Result(new IsolatedFence(frozen.Generation));
                case "iso-ports-check":
                case "iso-ports-thaw":
                    if (!ulong.TryParse(req.Base64, NumberStyles.None, CultureInfo.InvariantCulture, out ulong generation) || generation == 0)
                        throw new LivePortFault(Invalid, "Invalid ingress fence generation");
                    Check(await Send(new(req.Op == "iso-ports-check" ? "isolated-check" : "isolated-thaw", req.Path, Generation: generation), cancel));
                    break;
            }
            return Result(new { ok = true });
        }
        catch (LivePortFault e) { return Error(e.Code, e.Message); }
        catch (Exception e) when (FaultedTransport(e))
        {
            Break();
            return Error(Conflict, "Private network helper unavailable. Isolated publications retired.");
        }
        finally { gate.Release(); }
    }

    async Task<Outcome> ReserveIsolated(IsolatedPlacement placement, Operation req, CancellationToken cancel)
    {
        var input = Input<IsolatedPlan>(req);
        if (input.LeaseId != req.Path || isolatedLeases.ContainsKey(req.Path) || input.Plan is not { Length: > 0 and <= 64 } ||
            input.Plan.Any(p => p == null || p.Key != $"{p.ContainerPort}/{p.Protocol}" ||
                !placement.Permits(p, p.HostPort == 0 ? LowestDynamicPort : p.HostPort)) ||
            input.Plan.Select(p => (p.Protocol, p.GuestPort)).Distinct().Count() != input.Plan.Length)
            throw new LivePortFault(Unsupported, "Publication is outside the isolated placement policy");
        var entries = new List<Entry>(input.Plan.Length);
        try
        {
            foreach (var p in input.Plan)
                entries.Add(await Reserve(new(p.Protocol, p.HostIp, p.HostPort, p.GuestPort), false, cancel,
                    candidate => placement.Permits(p, candidate.HostPort)));
            isolatedLeases.Add(req.Path, new(entries.ToArray(), false));
            return Result(new IsolatedReservation(req.Path, input.Plan.Select((p, i) => p with { HostPort = entries[i].Binding.HostPort }).ToArray()));
        }
        catch
        {
            using var cleanup = new CancellationTokenSource(IoBudget);
            await RemoveIsolated(entries, cleanup.Token);
            throw;
        }
    }

    async Task RemoveIsolated(IEnumerable<Entry> entries, CancellationToken cancel)
    {
        foreach (var entry in entries)
        {
            var reply = await Send(new("remove", entry.Id), cancel);
            if (reply.Status is not ("ok" or "notFound"))
                throw new IOException("Network helper could not revoke an isolated publication");
        }
    }
}
