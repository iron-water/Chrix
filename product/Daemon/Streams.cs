// SPDX-License-Identifier: GPL-2.0-or-later
using System.IO.Pipes;
using System.Text.Json;

namespace Chrix.Product;

// A stream ticket is scoped to exactly one control connection. The listener
// exists before the open response, and all arguments are claimed together.
internal sealed class StreamTickets : IDisposable
{
    const int PendingLimit = 16;
    static readonly SemaphoreSlim Slots = new(256, 256);
    readonly Dictionary<string, Ticket> tickets = new(StringComparer.Ordinal);
    bool closed;

    sealed class Ticket(string direction, NamedPipeServerStream pipe, Task ready, CancellationTokenSource expiry)
    {
        internal string Direction => direction;
        internal NamedPipeServerStream Pipe => pipe;
        internal Task Ready => ready;
        internal void Release(bool claimed)
        {
            expiry.Cancel();
            if (!claimed) pipe.Dispose();
            Slots.Release();
        }
    }

    internal object Open(string direction)
    {
        lock (tickets)
        {
            if (closed) throw new OperationCanceledException();
            if (tickets.Count >= PendingLimit || !Slots.Wait(0)) throw new RpcFault(-32005, "too many streams");
            string streamId = Guid.NewGuid().ToString("N");
            string pipeName = "chrix-stream-" + Guid.NewGuid().ToString("N");
            NamedPipeServerStream? pipe = null;
            try
            {
                pipe = DaemonServer.Listen(pipeName, true, true);
                var expiry = new CancellationTokenSource();
                var ticket = new Ticket(direction, pipe, pipe.WaitForConnectionAsync(), expiry);
                tickets.Add(streamId, ticket);
                _ = Reap(streamId, ticket, expiry);
                return new { streamId, pipeName };
            }
            catch { pipe?.Dispose(); Slots.Release(); throw; }
        }
    }

    async Task Reap(string id, Ticket ticket, CancellationTokenSource expiry)
    {
        try
        {
            await Task.Delay(30000, expiry.Token);
            lock (tickets) if (tickets.Remove(id)) ticket.Release(false);
        }
        catch (OperationCanceledException) { }
        finally
        {
            expiry.Dispose();
            try { await ticket.Ready; } catch (Exception e) when (e is IOException or ObjectDisposedException or OperationCanceledException) { }
        }
    }

    internal object Close(string id)
    {
        lock (tickets)
        {
            if (!tickets.TryGetValue(id, out var t)) throw new RpcFault(-32004, "unknown stream");
            if (t.Ready.IsCompletedSuccessfully || t.Pipe.IsConnected) throw new RpcFault(-32005, "already connected");
            tickets.Remove(id);
            t.Release(false);
            return new { closed = true };
        }
    }

    internal async Task Claim(RpcCall call)
    {
        var targets = new Dictionary<string, (string Key, string Direction)>(StringComparer.Ordinal);
        foreach (var (key, direction) in Contract.StreamKeys(call.Method))
        {
            if (!call.Has(key)) continue;
            if (!targets.TryAdd(call.Str(key), (key, direction)))
                throw new RpcFault(-32005, "duplicate stream reference");
        }
        if (targets.Count == 0) return;
        Task ready;
        lock (tickets)
        {
            foreach (var (id, spec) in targets)
            {
                if (!tickets.TryGetValue(id, out var t)) throw new RpcFault(-32004, "unknown stream");
                if (t.Direction != spec.Direction) throw new RpcFault(-32602, "stream direction");
            }
            ready = Task.WhenAll(targets.Keys.Select(id => tickets[id].Ready));
        }
        // A successful client CreateFile may precede delivery of ConnectNamedPipe's
        // completion by several scheduling quanta. Never wait indefinitely for a peer.
        try { await ready.WaitAsync(TimeSpan.FromMilliseconds(250), call.Cancellation); }
        catch (TimeoutException) { throw new RpcFault(-32005, "connect data pipe before use"); }
        catch (IOException) { throw new RpcFault(-32004, "expired stream"); }
        lock (tickets)
        {
            if (targets.Keys.Any(id => !tickets.ContainsKey(id))) throw new RpcFault(-32004, "stream already consumed");
            foreach (var (id, spec) in targets)
            {
                tickets.Remove(id, out var t);
                t!.Release(true);
                call.Attach(spec.Key, t.Pipe);
            }
        }
    }

    public void Dispose()
    {
        lock (tickets)
        {
            closed = true;
            foreach (var ticket in tickets.Values) ticket.Release(false);
            tickets.Clear();
        }
    }
}
