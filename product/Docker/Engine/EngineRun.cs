// SPDX-License-Identifier: GPL-2.0-or-later
using System.IO.Pipes;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Chrix.Product;

internal sealed record EngineRunRequest(string RunId, string? Container = null, string? LeaseId = null,
    EnginePort[]? Ports = null, EngineMount? Mount = null, EngineShare? Share = null);
internal sealed record EngineRunReceipt(string InstanceId, string RunId, int BrokerPid);

// A single worker/broker generation owns the physical relay, pinned P1 exports and
// socket leases. The Windows listener and its Docker HTTP state stay in chrixd.
internal sealed class EngineRun : IDisposable
{
    readonly LiveResources host;
    readonly LivePorts ports;
    readonly Control control;
    readonly Instance machine;
    readonly EngineProfile profile;
    readonly string runId;
    readonly EngineRelayBroker relay;
    readonly EngineShares shares;
    readonly SemaphoreSlim claims = new(1, 1);
    readonly CancellationTokenSource stop;
    Task? maintenance;
    int attached;

    internal EngineRun(LiveResources host, LivePorts ports, Control control, CancellationToken cancel)
    {
        this.host = host;
        this.ports = ports;
        this.control = control;
        machine = host.Machine;
        profile = machine.DockerEngine ?? throw new InvalidOperationException("missing Engine profile");
        profile.Validate(machine);
        runId = control.RunId;
        relay = new(machine.Id, runId, 0);
        stop = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        shares = new(machine, argv => control.RunInternalGuest("/usr/local/lib/chrix-docker/engine", argv, [], 6, stop.Token).GetAwaiter().GetResult());
    }

    internal byte[] ServeRelay(byte[] bytes) => relay.Exchange(bytes);
    internal byte[] ServeShare(byte[] bytes) => shares.Serve(bytes);
    internal bool HasExports => shares.HasExports;
    internal void Retire()
    {
        Volatile.Write(ref attached, 0);
        stop.Cancel();
        relay.Retire();
    }
    bool Usable => Volatile.Read(ref attached) != 0 && profile.Rebind && !stop.IsCancellationRequested && !host.NetworkRevoked && ports.IsActive &&
        relay.ListenerActive && relay.Ready;

    internal void Attach()
    {
        Volatile.Write(ref attached, 1);
        maintenance = Task.Run(Maintain);
    }

    async Task Maintain()
    {
        byte[]? key = null;
        var ct = stop.Token;
        try
        {
            ct.ThrowIfCancellationRequested();
            key = relay.CopyBootstrapKey();
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
            deadline.CancelAfter(TimeSpan.FromMinutes(5));
            while (!deadline.IsCancellationRequested)
            {
                try
                {
                    if ((await control.RunInternalGuest("/usr/local/lib/chrix-docker/relay", ["--bootstrap-key-stdin"], key, 3, deadline.Token)).Exit == 0)
                        break;
                }
                catch (Exception e) when (e is IOException or TimeoutException) { }
                await Task.Delay(500, deadline.Token);
            }
        }
        catch (OperationCanceledException) { }
        catch (ObjectDisposedException) when (ct.IsCancellationRequested) { }
        finally { if (key != null) CryptographicOperations.ZeroMemory(key); }
        try
        {
            while (!ct.IsCancellationRequested)
            {
                await Task.Delay(1000, ct);
                if (ports.IsActive) await ports.ReapEngine(ct);
            }
        }
        catch (Exception e) when (e is IOException or OperationCanceledException or ObjectDisposedException) { }
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
    static extern bool GetNamedPipeServerProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe, out uint pid);

    static async Task<NamedPipeClientStream> ConnectDaemonPipe(string name, int senderPid, CancellationToken ct)
    {
        var pipe = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        try
        {
            await pipe.ConnectAsync(1000, ct);
            if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out uint pid) || pid != (uint)senderPid)
                throw new UnauthorizedAccessException("Engine daemon pipe owner mismatch");
            return pipe;
        }
        catch { pipe.Dispose(); throw; }
    }

    static Outcome Ok<T>(T data) => new(0, Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(data, EngineMachine.Json)));
    static Outcome Reject(int code, string error) => new(code, Convert.ToBase64String(Encoding.UTF8.GetBytes(error)));
    internal async Task<Outcome> Handle(Operation operation, int senderPid, CancellationToken cancel)
    {
        if (senderPid == 0 || operation.Path != machine.Id || stop.IsCancellationRequested) return Reject(403, "invalid Engine machine binding");
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(stop.Token, cancel);
        budget.CancelAfter(TimeSpan.FromSeconds(25));
        CancellationToken ct = budget.Token;
        try
        {
            if (operation.Op == "engine-share-revoke")
            {
                if (!LiveGrants.ValidId(operation.Base64 ?? "")) return Reject(400, "invalid Engine share reference");
                await host.Gate.WaitAsync(ct);
                try { return shares.Revoke(operation.Base64!) ? Ok(true) : Reject(404, "Engine share approval not found"); }
                finally { host.Gate.Release(); }
            }
            if (operation.Op == "engine-claim")
            {
                if (operation.Base64 is not { Length: > 0 and <= 240 } daemonPipe || !Usable)
                    return Reject(503, "registered guest Engine is not ready");
                await claims.WaitAsync(ct);
                try
                {
                    if (relay.DaemonPid != senderPid)
                    {
                        // Prove possession of both the same-user Machine listener and
                        // the first-instance Docker endpoint, not a caller-supplied PID.
                        string dockerEndpoint = EngineEndpoint.PipeForControl(daemonPipe);
                        if (daemonPipe.Equals(Workspace.Pipe(machine), StringComparison.OrdinalIgnoreCase) ||
                            daemonPipe.Equals(dockerEndpoint, StringComparison.OrdinalIgnoreCase))
                            return Reject(403, "invalid Engine daemon binding");
                        using var check = CancellationTokenSource.CreateLinkedTokenSource(ct);
                        check.CancelAfter(TimeSpan.FromSeconds(1));
                        using var machinePipe = await ConnectDaemonPipe(DaemonServer.CheckName(daemonPipe), senderPid, check.Token);
                        using var dockerPipe = await ConnectDaemonPipe(dockerEndpoint, senderPid, check.Token);
                        // If the former endpoint is saturated or replaced, do not transfer
                        // a live PID binding without proving the new listener above.
                        await host.Gate.WaitAsync(ct);
                        try { await ports.ReapEngine(ct, allPending: true); relay.BindDaemon(senderPid); }
                        finally { host.Gate.Release(); }
                    }
                    return Usable ? Ok(new EngineRunReceipt(machine.Id, runId, Environment.ProcessId)) : Reject(503, "Engine run retired");
                }
                finally { claims.Release(); }
            }
            if (relay.DaemonPid != senderPid) return Reject(403, "caller is not the Engine daemon");
            if (operation.Base64 is not { Length: > 0 and <= 64000 }) return Reject(400, "invalid Engine request length");
            var req = JsonSerializer.Deserialize<EngineRunRequest>(Convert.FromBase64String(operation.Base64), EngineMachine.Json);
            if (req == null || req.RunId != runId) return Reject(503, "Engine generation changed");
            bool cleanup = operation.Op is "engine-share-release" or "engine-ports-abort" or "engine-ports-remove";
            await host.Gate.WaitAsync(ct);
            try
            {
                if (relay.DaemonPid != senderPid) return Reject(403, "Engine daemon binding retired");
                if (!cleanup && !Usable) return Reject(503, "Engine guest or network is unavailable");
                string Owner() => req.Container ?? throw new EngineHttpFault(400, "missing Docker container ID");
                string Lease() => req.LeaseId != null && LiveGrants.ValidId(req.LeaseId) ? req.LeaseId : throw new EngineHttpFault(400, "missing Engine lease ID");
                bool Authorize(EnginePort plan, LivePortCheckpoint actual) => !host.NetworkRevoked && profile.Permits(plan, actual);
                switch (operation.Op)
                {
                    case "engine-share-open": return Ok(shares.Open(req.Mount ?? throw new EngineHttpFault(400, "missing share")));
                    case "engine-share-check": shares.Check(req.Share ?? throw new EngineHttpFault(400, "missing share")); break;
                    case "engine-share-release": shares.Release(req.Share ?? throw new EngineHttpFault(400, "missing share")); break;
                    case "engine-ports-list": return Ok(await ports.ListEngine(Owner(), ct));
                    case "engine-ports-reserve": return Ok(await ports.ReserveEngine(Owner(), req.Ports ?? [], Authorize, ct));
                    case "engine-ports-commit": await ports.CommitEngine(Owner(), Lease(), Authorize, ct); break;
                    case "engine-ports-abort": await ports.AbortEngine(Owner(), Lease(), ct); break;
                    case "engine-ports-remove": await ports.RemoveEngine(Owner(), ct); break;
                    default: return Reject(400, "unknown Engine broker operation");
                }
                return Ok(true);
            }
            finally { host.Gate.Release(); }
        }
        catch (EngineHttpFault e) { return Reject(e.Status, e.Message); }
        catch (UnauthorizedAccessException) { return Reject(403, "Engine authorization denied"); }
        catch (Exception e) when (e is ArgumentException or FormatException or JsonException) { return Reject(400, "invalid Engine broker request"); }
        catch (Exception e) when (e is IOException or InvalidOperationException or OperationCanceledException or TimeoutException)
        { return Reject(503, "Engine broker operation unavailable"); }
    }

    public void Dispose()
    {
        Retire();
        claims.Wait(); claims.Release();
        host.Gate.Wait(); host.Gate.Release(); // drain any admitted P1 operation before disposing its exports/leases
        try { maintenance?.GetAwaiter().GetResult(); }
        finally
        {
            try { ports.RemoveAllEngine(CancellationToken.None).GetAwaiter().GetResult(); }
            catch (Exception e) when (e is IOException or OperationCanceledException or ObjectDisposedException) { }
            try { relay.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
            finally { shares.Dispose(); stop.Dispose(); }
        }
    }
}
