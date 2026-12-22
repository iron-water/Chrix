// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text;
using System.Text.Json;

namespace Chrix.Product;

// Daemon side of P3. Bind once to an explicitly chosen instance ID; a stopped,
// replaced or deauthorized machine never redirects Docker to another machine.
internal sealed class DaemonEngineHost(Instance selected, string daemonPipe) : EngineHost
{
    internal override async ValueTask<EngineBinding?> Resolve(CancellationToken ct)
    {
        try
        {
            if (!EngineEndpoint.Listening) return null;
            var x = Workspace.Get(selected.Name, selected.Id);
            if (x.DockerEngine is not { Rebind: true } profile || !x.Network || Workspace.IsIdle(x.Name)) return null;
            profile.Validate(x);
            if (x.Architecture != selected.Architecture) return null;
            using var ping = CancellationTokenSource.CreateLinkedTokenSource(ct);
            ping.CancelAfter(TimeSpan.FromSeconds(2));
            var result = await Control.Request(Workspace.Pipe(x), new("engine-claim", x.Id, daemonPipe, 1), ping.Token);
            if (result.Exit != 0) return null;
            var run = Read<EngineRunReceipt>(result);
            if (run.InstanceId != x.Id || !LiveGrants.ValidId(run.RunId) || run.BrokerPid <= 0) return null;
            return new(x.Name, x.Id, run.RunId, run.BrokerPid, Path.Combine(Workspace.ExistingDir(x.Name), "docker-engine-state"),
                AllowAutomaticRebind: profile.Rebind, Architecture: profile.Architecture);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or TimeoutException or JsonException or FormatException ||
                                  e is OperationCanceledException && !ct.IsCancellationRequested) { return null; }
    }

    static T Read<T>(Outcome result) => JsonSerializer.Deserialize<T>(Convert.FromBase64String(result.Base64), EngineMachine.Json)
        ?? throw new IOException("empty Engine broker reply");

    static async ValueTask<T> Request<T>(EngineBinding m, string op, EngineRunRequest value, CancellationToken ct)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(23));
        string encoded = Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(value, EngineMachine.Json));
        var result = await Control.Request(Workspace.Pipe(Workspace.Get(m.Name, m.InstanceId)),
            new(op, m.InstanceId, encoded, 23), deadline.Token, checked((uint)m.BrokerPid));
        if (result.Exit != 0)
        {
            var message = "Docker Engine broker request failed";
            if (result.Base64 is { Length: > 0 and <= 1024 }) message = Encoding.UTF8.GetString(Convert.FromBase64String(result.Base64));
            throw new EngineHttpFault(result.Exit is >= 400 and <= 599 ? result.Exit : 503, message);
        }
        return Read<T>(result);
    }

    internal override ValueTask<EngineShare> Share(EngineBinding m, EngineMount mount, CancellationToken ct) =>
        Request<EngineShare>(m, "engine-share-open", new(m.RunId, Mount: mount), ct);
    internal override async ValueTask ReleaseShares(EngineBinding m, IReadOnlyList<EngineShare> shares, CancellationToken ct)
    { foreach (var share in shares) _ = await Request<bool>(m, "engine-share-release", new(m.RunId, Share: share), ct); }
    internal override async ValueTask RequireShare(EngineBinding m, EngineShare share, CancellationToken ct)
    { _ = await Request<bool>(m, "engine-share-check", new(m.RunId, Share: share), ct); }
    internal override ValueTask<EnginePublication[]> Publications(EngineBinding m, string id, CancellationToken ct) =>
        Request<EnginePublication[]>(m, "engine-ports-list", new(m.RunId, Container: id), ct);
    internal override async ValueTask<EngineReservation> Reserve(EngineBinding m, string id, EnginePort[] plans, CancellationToken ct) =>
        new Reservation(m, id, await Request<EngineLeaseReceipt>(m, "engine-ports-reserve", new(m.RunId, id, Ports: plans), ct));
    internal override async ValueTask Unpublish(EngineBinding m, string id, CancellationToken ct)
    { _ = await Request<bool>(m, "engine-ports-remove", new(m.RunId, Container: id), ct); }

    sealed class Reservation(EngineBinding m, string owner, EngineLeaseReceipt lease) : EngineReservation
    {
        bool committed;
        internal override async ValueTask Commit(CancellationToken ct)
        { _ = await Request<bool>(m, "engine-ports-commit", new(m.RunId, owner, lease.LeaseId), ct); committed = true; }
        public override async ValueTask DisposeAsync()
        {
            if (committed) return;
            using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(4));
            try { _ = await Request<bool>(m, "engine-ports-abort", new(m.RunId, owner, lease.LeaseId), cleanup.Token); }
            catch (Exception e) when (e is IOException or OperationCanceledException or TimeoutException or UnauthorizedAccessException) { }
        }
    }
}
