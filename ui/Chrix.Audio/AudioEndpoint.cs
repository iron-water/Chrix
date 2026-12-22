// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;

namespace Chrix.Audio;

public readonly record struct AudioSessionStatus(bool Attached, bool Connected, uint FeatureBits,
    uint Rate, int Channels, int QueuedRenderFrames, int QueuedCaptureFrames,
    AudioDeviceCaps Caps = AudioDeviceCaps.None);

/// <summary>One worker generation owns the 4046 grant. Constructed only by a trusted host audio
/// presenter after a current machine/run policy decision; constructing or attaching grants nothing.</summary>
public sealed class AudioEndpoint : IDisposable
{
    public const uint Port = 4046;
    public string InstanceId { get; }
    public string RunId { get; }
    readonly Guid resourceSession;
    readonly object gate = new();
    readonly Dictionary<ulong, Flow> flows = [];
    AudioLease? lease;
    ulong highestStream, epoch, activeStream;
    readonly ulong lastEpoch;
    bool closed;

    sealed class Flow(ulong id, long opened)
    {
        internal readonly ulong Id = id;
        internal readonly long OpenedAt = opened;
        internal bool Started;
        internal uint LastSeq;
        internal ulong Epoch;
        internal AudioSession? Session;
        internal AudioStatus Terminal;
    }

    public AudioEndpoint(string instanceId, string runId, Guid resourceSession, uint leaseGeneration = 0)
    {
        if (!AudioPresentationChannel.IsIdentity(instanceId) || !AudioPresentationChannel.IsIdentity(runId) || resourceSession == Guid.Empty)
            throw new ArgumentException("A broker instance, run and private worker session are required.");
        InstanceId = instanceId;
        RunId = runId;
        this.resourceSession = resourceSession;
        // A replacement presenter has its own epoch range in the same worker generation.
        epoch = (ulong)leaseGeneration << 32;
        lastEpoch = epoch | uint.MaxValue;
    }

    /// <summary>Attach the single sound lease of this run. <paramref name="caps"/> is what the host
    /// audio device can actually do right now (None means explicitly unavailable).</summary>
    public AudioLease Attach(AudioDeviceCaps caps)
    {
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(closed, this);
            if (lease != null) throw new InvalidOperationException("An audio lease is already attached for this run");
            if ((caps & ~(AudioDeviceCaps.Playback | AudioDeviceCaps.Capture)) != 0)
                throw new ArgumentException("Unknown audio capability bits.", nameof(caps));
            return lease = new AudioLease(this, caps);
        }
    }

    // stream is a non-reused generation allocated by the actual worker VsockDevice, not guest
    // port, CID or epoch. resource is the identity of the bound private channel.
    public bool Open(Guid resource, ulong stream)
    {
        lock (gate)
        {
            if (closed || resource != resourceSession || stream <= highestStream) return false;
            highestStream = stream;
            Sweep();
            if (lease == null || !lease.Valid || flows.Count >= Wire.FlowsPerLease) return false;
            flows.Add(stream, new Flow(stream, Environment.TickCount64));
            return true;
        }
    }

    public AudioFlowReply Exchange(Guid resource, ulong stream, ReadOnlySpan<byte> frame)
    {
        DecodedRequest req;
        try { req = Wire.DecodeRequest(frame); }
        catch (InvalidAudioWire)
        {
            lock (gate) { if (resource == resourceSession) CloseLocked(stream); }
            return AudioFlowReply.Reset;
        }
        lock (gate)
        {
            if (closed || resource != resourceSession) return AudioFlowReply.Reset;
            Sweep();
            if (!flows.TryGetValue(stream, out var f)) return AudioFlowReply.Reset;

            if (f.Terminal != AudioStatus.Ok)
            {
                // Revocation wins over data and events: one terminal reply, then the device applies
                // ReplyThenReset. poll receives a stopped event; other requests receive the reason.
                AudioStatus reason = f.Terminal;
                ulong assigned = f.Epoch;
                CloseLocked(stream);
                if (req.Kind == AudioRequestKind.Poll)
                    return new(AudioFlowAction.ReplyThenReset, Wire.ReplyFrame(req.Seq, assigned, AudioStatus.Ok, 0,
                        [new AudioEvent(AudioEventKind.Stopped, StoppedPayload(reason))]));
                return new(AudioFlowAction.ReplyThenReset, Wire.ReplyFrame(req.Seq, assigned, reason));
            }

            if (!f.Started) return ExchangeHelloLocked(f, stream, req);
            if (req.Epoch != f.Epoch || f.LastSeq == uint.MaxValue || req.Seq != f.LastSeq + 1)
            {
                CloseLocked(stream);
                return AudioFlowReply.Reset;
            }
            f.LastSeq = req.Seq;
            var session = f.Session!;
            switch (req.Kind)
            {
                case AudioRequestKind.Hello:
                    CloseLocked(stream);
                    return new(AudioFlowAction.ReplyThenReset, Wire.ReplyFrame(req.Seq, f.Epoch, AudioStatus.BadState));
                case AudioRequestKind.Play:
                {
                    if ((session.Features & AudioFeatures.Playback) == 0)
                    {
                        CloseLocked(stream);
                        return new(AudioFlowAction.ReplyThenReset, Wire.ReplyFrame(req.Seq, f.Epoch, AudioStatus.Unsupported));
                    }
                    if (req.Pcm.Length % session.FrameBytes != 0)
                    {
                        CloseLocked(stream);
                        return new(AudioFlowAction.ReplyThenReset, Wire.ReplyFrame(req.Seq, f.Epoch, AudioStatus.BadBuffer));
                    }
                    int frames = req.Pcm.Length / session.FrameBytes;
                    int free = session.EnqueueRender(req.Pcm, frames);
                    if (free < 0)
                        return new(AudioFlowAction.Keep, Wire.ReplyFrame(req.Seq, f.Epoch, AudioStatus.Limit, (uint)session.FreeRenderFrames));
                    return new(AudioFlowAction.Keep, Wire.ReplyFrame(req.Seq, f.Epoch, AudioStatus.Ok, (uint)free));
                }
                case AudioRequestKind.Poll:
                    // Poll also reports the current render window so a guest with a full queue can
                    // learn when space freed up (free frames otherwise only ride on play replies).
                    return new(AudioFlowAction.Keep, Wire.ReplyFrame(req.Seq, f.Epoch, AudioStatus.Ok,
                        (uint)session.FreeRenderFrames, session.TakeCaptureEvents()));
                case AudioRequestKind.Bye:
                    CloseLocked(stream);
                    return new(AudioFlowAction.ReplyThenReset, Wire.ReplyFrame(req.Seq, f.Epoch, AudioStatus.Ok));
                default:
                    CloseLocked(stream);
                    return AudioFlowReply.Reset;
            }
        }
    }

    AudioFlowReply ExchangeHelloLocked(Flow f, ulong stream, DecodedRequest req)
    {
        if (req.Kind != AudioRequestKind.Hello || req.Seq != 1 || req.Epoch != 0)
        {
            CloseLocked(stream);
            return AudioFlowReply.Reset;
        }
        if (req.Major != Wire.Major) return HelloFail(stream, req.Seq, AudioStatus.VersionMismatch);
        if (lease is not { } active || !active.Valid) return HelloFail(stream, req.Seq, AudioStatus.Denied);
        if (activeStream != 0) return HelloFail(stream, req.Seq, AudioStatus.Busy);
        if (active.Caps == AudioDeviceCaps.None) return HelloFail(stream, req.Seq, AudioStatus.Unavailable);
        uint features = req.Features & (uint)active.Caps & 3;
        if (features == 0) return HelloFail(stream, req.Seq, AudioStatus.Unsupported);
        if (epoch == lastEpoch) return HelloFail(stream, req.Seq, AudioStatus.Limit);
        ulong assigned = ++epoch;
        uint chunk = (uint)Math.Clamp((int)(req.Rate / 20), (int)Wire.ChunkFramesMin, (int)Wire.ChunkFramesMax);
        bool playback = (features & (uint)AudioFeatures.Playback) != 0;
        bool capture = (features & (uint)AudioFeatures.Capture) != 0;
        uint renderFrames = playback ? (uint)Math.Clamp((long)req.Rate, Wire.RenderFramesMin, Wire.RenderFramesMax) : 0;
        uint captureFrames = capture ? (uint)Math.Clamp((long)req.Rate / 10, 256, Wire.CaptureFramesMax) : 0;
        var session = new AudioSession((AudioFeatures)features, req.Rate, req.Channels, req.Format, chunk,
            renderFrames, captureFrames);
        f.Started = true;
        f.Epoch = assigned;
        f.LastSeq = 1;
        f.Session = session;
        activeStream = stream;
        active.SetSession(session);
        return new(AudioFlowAction.Keep,
            Wire.HelloReplyFrame(req.Seq, assigned, features, req.Rate, req.Channels, Wire.FormatS16Le, chunk,
                renderFrames, captureFrames));
    }

    AudioFlowReply HelloFail(ulong stream, uint seq, AudioStatus status)
    {
        CloseLocked(stream);
        return new(AudioFlowAction.ReplyThenReset, Wire.ReplyFrame(seq, 0, status));
    }

    // Private broker observation for audio.status. This cannot attach or authorize a presenter.
    public AudioSessionStatus GetState()
    {
        lock (gate)
        {
            Sweep();
            return lease?.Status ?? default;
        }
    }

    // Worker can call from its own device tick/wake path, independently of a guest poll.
    public bool IsOpen(Guid resource, ulong stream)
    {
        lock (gate)
        {
            if (resource != resourceSession) return false;
            Sweep();
            return flows.ContainsKey(stream);
        }
    }

    public void Close(Guid resource, ulong stream)
    {
        lock (gate) { if (resource == resourceSession) CloseLocked(stream); }
    }

    void Sweep()
    {
        long now = Environment.TickCount64;
        foreach (var entry in flows.Where(x => !x.Value.Started && now - x.Value.OpenedAt >= Wire.HelloTimeoutMs).ToArray())
            CloseLocked(entry.Key);
    }

    void CloseLocked(ulong stream)
    {
        if (!flows.Remove(stream, out var f)) return;
        if (f.Session is { } session)
        {
            if (activeStream == stream)
            {
                activeStream = 0;
                lease?.ClearSession(session);
            }
            f.Session = null;
        }
    }

    internal void StopLease(AudioLease target, AudioStatus reason)
    {
        lock (gate) StopLeaseLocked(target, reason);
    }

    internal void Detach(AudioLease target) => StopLease(target, AudioStatus.Revoked);

    // Called only by a trusted presenter that withdraws its lease (UI closed, policy changed).
    public void Revoke()
    {
        lock (gate) { if (lease is { } active) StopLeaseLocked(active, AudioStatus.Revoked); }
    }

    void StopLeaseLocked(AudioLease target, AudioStatus reason)
    {
        if (!ReferenceEquals(lease, target)) return;
        lease = null;
        target.Invalidate();
        foreach (var entry in flows.ToArray())
        {
            if (entry.Value.Started) entry.Value.Terminal = reason;
            else flows.Remove(entry.Key);
            entry.Value.Session = null;
        }
        activeStream = 0;
    }

    public void Dispose()
    {
        lock (gate)
        {
            closed = true;
            if (lease is { } active) StopLeaseLocked(active, AudioStatus.Revoked);
        }
    }

    internal static byte[] StoppedPayload(AudioStatus reason)
    {
        byte[] payload = new byte[4];
        BinaryPrimitives.WriteUInt16LittleEndian(payload, (ushort)reason);
        return payload;
    }
}

/// <summary>Trusted host audio lease. Not a public Machine RPC and not a RAM view.
/// The WASAPI engine pulls queued guest PCM and pushes captured PCM through this object.</summary>
public sealed class AudioLease : IDisposable
{
    readonly AudioEndpoint owner;
    readonly object gate = new();
    AudioSession? session;
    volatile bool invalid;

    internal AudioLease(AudioEndpoint owner, AudioDeviceCaps caps)
    {
        this.owner = owner;
        Caps = caps;
    }

    public AudioDeviceCaps Caps { get; }
    public bool Valid => !invalid;
    public string InstanceId => owner.InstanceId;
    public string RunId => owner.RunId;

    internal void Invalidate() { lock (gate) { invalid = true; session = null; } }
    internal void SetSession(AudioSession value) { lock (gate) { if (!invalid) session = value; } }
    internal void ClearSession(AudioSession value) { lock (gate) { if (ReferenceEquals(session, value)) session = null; } }

    public AudioSessionStatus Status
    {
        get
        {
            lock (gate)
            {
                var s = session;
                return new(!invalid, s != null, (uint)(s?.Features ?? 0), s?.Rate ?? 0, s?.Channels ?? 0,
                    s?.QueuedRenderFrames ?? 0, s?.QueuedCaptureFrames ?? 0, Caps);
            }
        }
    }

    /// <summary>Dequeue guest playback PCM (interleaved s16le at the negotiated rate/channels).
    /// Returns bytes copied; the count is always a whole number of frames. 0 means nothing queued.</summary>
    public int TakeRender(Span<byte> destination)
    {
        lock (gate) return invalid ? 0 : session?.TakeRender(destination) ?? 0;
    }

    /// <summary>Queue host-captured PCM for the guest's next poll. False when capture was not
    /// negotiated or the lease is gone; the queue is bounded and drops oldest chunks.</summary>
    public bool PushCapture(ReadOnlySpan<byte> pcm)
    {
        lock (gate) return !invalid && session is not null && session.PushCapture(pcm);
    }

    /// <summary>The host device stopped (lost/unplugged). Current flows receive one terminal
    /// poll event with <paramref name="reason"/> and the lease is retired.</summary>
    public void Stop(AudioStatus reason) => owner.StopLease(this, reason);

    public void Dispose() => owner.Detach(this);
}

internal sealed class AudioSession
{
    internal readonly AudioFeatures Features;
    internal readonly uint Rate;
    internal readonly ushort Channels;
    internal readonly ushort Format;
    internal readonly uint ChunkFrames;
    internal readonly uint RenderFrames;
    internal readonly uint CaptureFrames;
    internal readonly int FrameBytes;
    readonly object gate = new();
    readonly byte[]? render;
    int renderHead, renderCount;
    readonly Queue<byte[]> capture = new();
    long captureBytes;

    internal AudioSession(AudioFeatures features, uint rate, ushort channels, ushort format, uint chunkFrames,
        uint renderFrames, uint captureFrames)
    {
        Features = features;
        Rate = rate;
        Channels = channels;
        Format = format;
        ChunkFrames = chunkFrames;
        RenderFrames = renderFrames;
        CaptureFrames = captureFrames;
        FrameBytes = channels * 2;
        if ((features & AudioFeatures.Playback) != 0) render = new byte[checked((int)(renderFrames * (uint)FrameBytes))];
    }

    internal int QueuedRenderFrames { get { lock (gate) return renderCount / FrameBytes; } }
    internal int QueuedCaptureFrames { get { lock (gate) return (int)(captureBytes / FrameBytes); } }
    internal int FreeRenderFrames { get { lock (gate) return ((render?.Length ?? 0) - renderCount) / FrameBytes; } }

    // Returns free frames after the enqueue, or -1 when the whole chunk does not fit.
    internal int EnqueueRender(ReadOnlySpan<byte> pcm, int frames)
    {
        lock (gate)
        {
            if (render is null) return -1;
            int bytes = frames * FrameBytes;
            if (bytes > render.Length - renderCount) return -1;
            int tail = (renderHead + renderCount) % render.Length;
            int first = Math.Min(bytes, render.Length - tail);
            pcm[..first].CopyTo(render.AsSpan(tail));
            if (bytes > first) pcm[first..].CopyTo(render);
            renderCount += bytes;
            return (render.Length - renderCount) / FrameBytes;
        }
    }

    internal int TakeRender(Span<byte> destination)
    {
        lock (gate)
        {
            if (render is null || renderCount == 0) return 0;
            int n = Math.Min(destination.Length, renderCount);
            n -= n % FrameBytes;
            if (n == 0) return 0;
            int first = Math.Min(n, render.Length - renderHead);
            render.AsSpan(renderHead, first).CopyTo(destination);
            if (n > first) render.AsSpan(0, n - first).CopyTo(destination[first..]);
            renderHead = (renderHead + n) % render.Length;
            renderCount -= n;
            return n;
        }
    }

    internal bool PushCapture(ReadOnlySpan<byte> pcm)
    {
        lock (gate)
        {
            if ((Features & AudioFeatures.Capture) == 0) return false;
            int bytes = pcm.Length - pcm.Length % FrameBytes;
            if (bytes == 0) return false;
            int chunkBytes = checked((int)(CaptureFrames * (uint)FrameBytes));
            for (int at = 0; at < bytes; at += chunkBytes)
            {
                int n = Math.Min(chunkBytes, bytes - at);
                capture.Enqueue(pcm.Slice(at, n).ToArray());
                captureBytes += n;
            }
            long limit = (long)Wire.CaptureQueueFramesMax * FrameBytes;
            while (captureBytes > limit && capture.Count > 1)
                captureBytes -= capture.Dequeue().Length;
            return true;
        }
    }

    internal AudioEvent[] TakeCaptureEvents()
    {
        lock (gate)
        {
            if (capture.Count == 0) return [];
            int count = Math.Min(capture.Count, Wire.EventsPerReply);
            var events = new AudioEvent[count];
            for (int i = 0; i < count; i++)
            {
                byte[] chunk = capture.Dequeue();
                captureBytes -= chunk.Length;
                events[i] = new AudioEvent(AudioEventKind.CaptureData, chunk);
            }
            return events;
        }
    }
}
