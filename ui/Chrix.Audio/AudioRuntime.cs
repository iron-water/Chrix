// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text.Json;

namespace Chrix.Audio;

public readonly record struct AudioPresentationResult(int Exit, string Base64);

// One worker generation owns the 4046 grant. CHRX dispatch only trades bounded messages
// with this queue. A single background task per presentation lease owns all named-pipe I/O.
public sealed class AudioRuntime(string instanceId, string runId, bool enabled = true, bool capture = false) : IDisposable
{
    const int HeartbeatMs = 50, HelloTimeoutMs = Wire.HelloTimeoutMs, MaxFlows = Wire.FlowsPerLease;
    const int MaxJobs = 32, MaxQueuedBytes = 2 * 1024 * 1024;
    readonly object gate = new();
    readonly Guid session = Guid.NewGuid();
    Lease? lease;
    ulong lastStream;
    uint generation;
    bool disposed, audioEnabled = enabled, captureAllowed = enabled && capture;

    public Guid Session => session;

    sealed class Flow(ulong id)
    {
        internal ulong Id { get; } = id;
        internal long OpenedAt { get; } = Environment.TickCount64;
        internal bool Started, Pending, Terminal;
        internal byte[]? Reply;
    }

    sealed record Job(ulong Stream, uint Command, byte[] Body, Flow? Flow = null);

    sealed class Lease(uint generation)
    {
        internal Guid Id { get; } = Guid.NewGuid();
        internal uint Generation { get; } = generation;
        internal readonly CancellationTokenSource Stop = new();
        internal readonly SemaphoreSlim Wake = new(0, 1);
        internal Task Cancelled = Task.CompletedTask;
        internal readonly Dictionary<ulong, Flow> Flows = [];
        internal readonly Queue<Job> Jobs = [];
        internal int QueuedBytes;
        internal AudioSessionStatus Status;
    }

    public AudioSessionStatus Status { get { lock (gate) return lease?.Status ?? default; } }

    public AudioPresentationResult Present(string request)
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
            if (disposed || !audioEnabled) return new(13, "");
            if (lease != null || generation == uint.MaxValue) return new(16, "");
            var next = lease = new Lease(++generation);
            _ = Task.Run(() => ServeAsync(next));
            byte[] info = JsonSerializer.SerializeToUtf8Bytes(new
            {
                instanceId, runId, resourceSession = session, lease = next.Id, leaseGeneration = next.Generation,
                capture = captureAllowed
            });
            return new(0, Convert.ToBase64String(info));
        }
    }

    // capture is the separate explicit microphone opt-in; it can never exceed enable.
    public void Configure(bool enable, bool capture, bool restrictOnly = false)
    {
        lock (gate)
        {
            if (disposed) return;
            if (restrictOnly)
            {
                enable &= audioEnabled;
                capture &= captureAllowed;
            }
            capture &= enable;
            if (enable == audioEnabled && capture == captureAllowed) return;
            audioEnabled = enable;
            captureAllowed = capture;
            if (lease is { } active) EndLocked(active);
        }
    }

    public byte[] Dispatch(ulong stream, uint command, byte[] body)
    {
        lock (gate)
        {
            var active = lease;
            if (command == AudioResource.Open)
            {
                if (stream <= lastStream) return [0];
                lastStream = stream;
                if (!audioEnabled || active is not { Status.Attached: true } || active.Flows.Count >= MaxFlows) return [0];
                active.Flows.Add(stream, new Flow(stream));
                return [1];
            }
            if (active == null || !active.Flows.TryGetValue(stream, out var flow))
                return command == AudioResource.Close ? [] : command == AudioResource.ReadReply ? [AudioResource.Reset] : [0];
            switch (command)
            {
                case AudioResource.Frame:
                    if (flow.Pending || flow.Terminal || !QueueLocked(active, new(stream, command, body, flow))) return [0];
                    flow.Pending = true;
                    return [1];
                case AudioResource.ReadReply:
                    if (flow.Reply is not { } reply) return [AudioResource.Deferred];
                    flow.Reply = null;
                    flow.Pending = false;
                    return reply;
                case AudioResource.Close:
                    active.Flows.Remove(stream);
                    if (flow.Started) QueueLocked(active, new(stream, command, [], flow));
                    return [];
                case AudioResource.IsOpen:
                    if (!flow.Pending && !flow.Started && Environment.TickCount64 - flow.OpenedAt >= HelloTimeoutMs)
                    {
                        active.Flows.Remove(stream);
                        return [0];
                    }
                    return [1];
                default:
                    throw new ArgumentException("Invalid private audio operation.");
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

    async Task ServeAsync(Lease target)
    {
        var stop = target.Stop.Token;
        try
        {
            using var pipe = new AudioPresentationClient(AudioPresentationChannel.Name(instanceId, runId, target.Id));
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

    async Task SampleAsync(Lease target, AudioPresentationClient pipe, CancellationToken stop)
    {
        Flow[] flows;
        lock (gate) flows = target.Flows.Values.Where(flow => flow.Started && !flow.Terminal).ToArray();
        foreach (var flow in flows)
        {
            byte[] state = await pipe.ExchangeAsync(flow.Id, AudioResource.IsOpen, [], stop).ConfigureAwait(false);
            if (state is [1]) continue;
            if (state is not [0]) throw new InvalidDataException("Invalid audio stream state.");
            lock (gate) target.Flows.Remove(flow.Id);
        }
        var status = await pipe.ReadStatusAsync(stop).ConfigureAwait(false);
        if (!status.Attached) throw new IOException("The audio presenter withdrew its lease.");
        lock (gate) { if (lease == target) target.Status = status; }
    }

    async Task ForwardAsync(Lease target, Job job, AudioPresentationClient pipe, CancellationToken stop)
    {
        if (job.Flow is not { } flow) return;
        if (job.Command == AudioResource.Close)
        {
            byte[] closed = await pipe.ExchangeAsync(job.Stream, AudioResource.Close, [], stop).ConfigureAwait(false);
            if (closed.Length != 0) throw new InvalidDataException("Invalid audio close response.");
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
            byte[] reply = await pipe.ExchangeAsync(flow.Id, AudioResource.Open, [], stop).ConfigureAwait(false);
            if (reply is not ([0] or [1])) throw new InvalidDataException("Invalid audio open response.");
            open = reply[0] == 1;
        }
        byte[] frame = open
            ? await pipe.ExchangeAsync(job.Stream, AudioResource.Frame, job.Body, stop).ConfigureAwait(false)
            : [AudioResource.Reset];
        if (frame.Length == 0 || frame[0] > AudioResource.ReplyThenReset)
            throw new InvalidDataException("Invalid audio frame response.");
        lock (gate)
        {
            if (lease != target || !target.Flows.ContainsKey(flow.Id)) return;
            flow.Terminal = frame[0] != AudioResource.Keep;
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
