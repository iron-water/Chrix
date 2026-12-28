// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text.Json;
using Chrix.Devices;
using Chrix.Wayland;

namespace Chrix.Product;

// One worker generation owns the 4044 grant. CHRX dispatch only trades bounded messages
// with this queue. A single background task per presentation lease owns all named-pipe I/O.
internal sealed class WaylandRuntime(string instanceId, string runId, bool enabled, bool clipboardText) : IDisposable
{
    const int HeartbeatMs = 50, HelloTimeoutMs = 5000, MaxFlows = 2, MaxJobs = 32, MaxQueuedBytes = 2 * 1024 * 1024;
    readonly object gate = new();
    readonly Guid session = Guid.NewGuid();
    Lease? lease;
    ulong lastStream;
    uint generation;
    bool parked, disposed, displayEnabled = enabled, clipboardAllowed = enabled && clipboardText;

    internal Guid Session => session;
    internal long SectionBytes { get { lock (gate) return lease?.SectionBytes ?? 0; } }

    sealed class Flow(ulong id)
    {
        internal ulong Id { get; } = id;
        internal long OpenedAt { get; } = Environment.TickCount64;
        internal bool Started, Pending, Terminal;
        internal byte[]? Reply;
    }

    sealed record Job(ulong Stream, uint Command, byte[] Body, Flow? Flow = null, TaskCompletionSource? Done = null);

    sealed class Lease(uint generation)
    {
        internal Guid Id { get; } = Guid.NewGuid();
        internal Guid PixelSection { get; } = OperatingSystem.IsWindows() &&
            Environment.GetEnvironmentVariable("CHRIX_NO_WAYLAND_SECTION") != "1" ? Guid.NewGuid() : Guid.Empty;
        internal long SectionBytes;
        internal uint Generation { get; } = generation;
        internal readonly CancellationTokenSource Stop = new();
        internal readonly SemaphoreSlim Wake = new(0, 1);
        internal Task Cancelled = Task.CompletedTask;
        internal readonly Dictionary<ulong, Flow> Flows = [];
        internal readonly Queue<Job> Jobs = [];
        internal int QueuedBytes;
        internal WaylandSessionStatus Status;
    }

    internal WaylandSessionStatus Status { get { lock (gate) return lease?.Status ?? default; } }

    internal Outcome Present(string request)
    {
        lock (gate)
        {
            const string detach = "detach:";
            if (request.StartsWith(detach, StringComparison.Ordinal) && Guid.TryParseExact(request.AsSpan(detach.Length), "N", out var id))
            {
                if (lease is not { } active || active.Id != id) return new(2, "");
                EndLocked(active);
                return new(0, "");
            }
            if (request != "attach") return new(22, "");
            if (disposed || !displayEnabled) return new(13, "");
            if (parked || lease != null || generation == uint.MaxValue) return new(16, "");
            var next = lease = new Lease(++generation);
            _ = Task.Run(() => ServeAsync(next));
            byte[] info = JsonSerializer.SerializeToUtf8Bytes(new
            {
                instanceId, runId, resourceSession = session, lease = next.Id,
                leaseGeneration = next.Generation, clipboardText = clipboardAllowed, pixelSection = next.PixelSection
            });
            return new(0, Convert.ToBase64String(info));
        }
    }

    internal bool AllowsDrop(Guid leaseId, ulong epoch)
    {
        lock (gate)
        {
            if (disposed || parked || lease is not { } active || active.Id != leaseId) return false;
            // The relay epoch is (leaseGeneration << 32) | per-hello counter; only a permit
            // from this presenter generation can authorize a drop on this machine instance.
            if (epoch == 0 || (epoch >> 32) != active.Generation) return false;
            var status = active.Status;
            return status.Attached && status.Connected && !status.Parked && status.Epoch == epoch;
        }
    }

    internal void Configure(bool enable, bool clipboard, bool restrictOnly = false)
    {
        lock (gate)
        {
            if (disposed) return;
            if (restrictOnly)
            {
                enable &= displayEnabled;
                clipboard &= clipboardAllowed;
            }
            clipboard &= enable;
            if (enable == displayEnabled && clipboard == clipboardAllowed) return;
            displayEnabled = enable;
            clipboardAllowed = clipboard;
            if (lease is { } active) EndLocked(active);
        }
    }

    internal byte[] Dispatch(ulong stream, uint command, byte[] body)
    {
        lock (gate)
        {
            var active = lease;
            if (command == WaylandResource.Open)
            {
                if (stream <= lastStream) return [0];
                lastStream = stream;
                if (parked || active is not { Status.Attached: true } || active.Flows.Count >= MaxFlows) return [0];
                active.Flows.Add(stream, new Flow(stream));
                return [1];
            }
            if (active == null || !active.Flows.TryGetValue(stream, out var flow))
                return command == WaylandResource.Close ? [] : command == WaylandResource.ReadReply ? [WaylandResource.Reset] : [0];
            switch (command)
            {
                case WaylandResource.Frame:
                    if (flow.Pending || flow.Terminal || !QueueLocked(active, new(stream, command, body, flow))) return [0];
                    flow.Pending = true;
                    return [1];
                case WaylandResource.ReadReply:
                    if (flow.Reply is not { } reply) return [WaylandResource.Deferred];
                    flow.Reply = null;
                    flow.Pending = false;
                    return reply;
                case WaylandResource.Close:
                    active.Flows.Remove(stream);
                    if (flow.Started) QueueLocked(active, new(stream, command, []));
                    return [];
                case WaylandResource.IsOpen:
                    if (!flow.Pending && !flow.Started && !parked && Environment.TickCount64 - flow.OpenedAt >= HelloTimeoutMs)
                    {
                        active.Flows.Remove(stream);
                        return [0];
                    }
                    return [1];
                default:
                    throw new ArgumentException("Invalid private Wayland operation.");
            }
        }
    }

    bool QueueLocked(Lease target, Job job)
    {
        if (target.Jobs.Count >= MaxJobs || job.Body.Length > MaxQueuedBytes - target.QueuedBytes)
        {
            EndLocked(target);
            return false;
        }
        target.Jobs.Enqueue(job);
        target.QueuedBytes += job.Body.Length;
        if (target.Wake.CurrentCount == 0) target.Wake.Release();
        return true;
    }

    internal async Task SetParkedAsync(bool value)
    {
        Task acknowledged;
        Lease active;
        CancellationToken stop;
        lock (gate)
        {
            parked = value;
            if (lease is not { } current) return;
            active = current;
            if (!active.Status.Attached) { EndLocked(active); return; }
            var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            if (!QueueLocked(active, new(0, value ? WaylandPresentationChannel.Park : WaylandPresentationChannel.Resume, [], Done: done))) return;
            acknowledged = done.Task;
            stop = active.Stop.Token;
        }
        try { await acknowledged.WaitAsync(TimeSpan.FromSeconds(2), stop).ConfigureAwait(false); }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        catch (TimeoutException)
        {
            lock (gate) { if (lease == active) EndLocked(active); }
        }
    }

    async Task ServeAsync(Lease target)
    {
        var stop = target.Stop.Token;
        try
        {
            using var pipe = new WaylandPresentationClient(WaylandPresentationChannel.Name(instanceId, runId, target.Id), target.PixelSection);
            await pipe.ConnectAsync(stop).ConfigureAwait(false);
            long nextCheck = 0;
            while (!stop.IsCancellationRequested)
            {
                long now = Environment.TickCount64;
                if (now >= nextCheck)
                {
                    await SampleAsync(target, pipe, stop).ConfigureAwait(false);
                    nextCheck = now + HeartbeatMs;
                }
                Job? job;
                lock (gate)
                {
                    if (lease != target) break;
                    if (target.Jobs.TryDequeue(out job)) target.QueuedBytes -= job.Body.Length;
                }
                if (job == null) await target.Wake.WaitAsync(HeartbeatMs, stop).ConfigureAwait(false);
                else await ForwardAsync(target, job, pipe, stop).ConfigureAwait(false);
            }
        }
        catch (Exception e) when (e is IOException or InvalidDataException or TimeoutException or OperationCanceledException or UnauthorizedAccessException) { }
        finally
        {
            lock (gate) { if (lease == target) EndLocked(target); }
            await target.Cancelled.ConfigureAwait(false);
            target.Wake.Dispose();
            target.Stop.Dispose();
        }
    }

    async Task SampleAsync(Lease target, WaylandPresentationClient pipe, CancellationToken stop)
    {
        Flow[] flows;
        lock (gate) flows = target.Flows.Values.Where(flow => flow.Started && !flow.Terminal).ToArray();
        foreach (var flow in flows)
        {
            byte[] state = await pipe.ExchangeAsync(flow.Id, WaylandResource.IsOpen, [], stop).ConfigureAwait(false);
            if (state is [1]) continue;
            if (state is not [0]) throw new InvalidDataException("Invalid Wayland stream state.");
            lock (gate) target.Flows.Remove(flow.Id);
        }
        var status = await pipe.ReadStatusAsync(stop).ConfigureAwait(false);
        if (!status.Attached) throw new IOException("The Wayland presenter withdrew its lease.");
        lock (gate) { if (lease == target) target.Status = status; }
    }

    async Task ForwardAsync(Lease target, Job job, WaylandPresentationClient pipe, CancellationToken stop)
    {
        if (job.Flow is not { } flow)
        {
            byte[] reply = await pipe.ExchangeAsync(job.Stream, job.Command, [], stop).ConfigureAwait(false);
            if (job.Done != null)
            {
                if (reply is not [1]) throw new InvalidDataException("Invalid Wayland pause response.");
                job.Done.TrySetResult();
            }
            else if (reply.Length != 0) throw new InvalidDataException("Invalid Wayland close response.");
            return;
        }
        bool start;
        lock (gate)
        {
            if (!target.Flows.ContainsKey(flow.Id)) return;
            start = !flow.Started;
            flow.Started = true;
        }
        bool open = true;
        if (start)
        {
            byte[] reply = await pipe.ExchangeAsync(flow.Id, WaylandResource.Open, [], stop).ConfigureAwait(false);
            if (reply is not ([0] or [1])) throw new InvalidDataException("Invalid Wayland open response.");
            open = reply[0] == 1;
        }
        byte[] frame = open ? await pipe.ExchangeAsync(job.Stream, job.Command, job.Body, stop).ConfigureAwait(false) : [WaylandResource.Reset];
        if (frame.Length == 0 || frame[0] > WaylandResource.ReplyThenReset)
            throw new InvalidDataException("Invalid Wayland frame response.");
        lock (gate)
        {
            if (lease != target || !target.Flows.ContainsKey(flow.Id)) return;
            target.SectionBytes = pipe.SectionBytes;
            flow.Terminal = frame[0] != WaylandResource.Keep;
            flow.Reply = frame;
        }
    }

    void EndLocked(Lease target)
    {
        lease = null;
        target.Jobs.Clear();
        target.Flows.Clear();
        target.Cancelled = target.Stop.CancelAsync();
    }

    public void Dispose()
    {
        lock (gate)
        {
            disposed = true;
            if (lease is { } active) EndLocked(active);
        }
    }
}
