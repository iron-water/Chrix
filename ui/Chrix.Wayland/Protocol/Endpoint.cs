// SPDX-License-Identifier: GPL-2.0-or-later
namespace Chrix.Wayland;

public enum WaylandFlowAction : byte { Keep, Reset, ReplyThenReset }
public readonly record struct WaylandFlowReply(WaylandFlowAction Action, byte[] Payload)
{
    internal static WaylandFlowReply Reset => new(WaylandFlowAction.Reset, []);
}

public readonly record struct WaylandSessionStatus(bool Attached, bool Parked, bool Connected, uint FeatureBits, ulong Epoch = 0);

// Construct once, as part of a broker-owned worker resource session. None of these
// arguments is sourced from CWLD or from a client-selected Machine RPC field.
public sealed class WaylandEndpoint : IDisposable
{
    public const uint Port = 4044;
    public string InstanceId { get; }
    public string RunId { get; }
    readonly Guid resourceSession;

    public WaylandEndpoint(string instanceId, string runId, Guid resourceSession, uint leaseGeneration = 0)
    {
        if (!WaylandPresentationChannel.IsIdentity(instanceId) || !WaylandPresentationChannel.IsIdentity(runId) || resourceSession == Guid.Empty)
            throw new ArgumentException("A broker instance, run and private worker session are required.");
        InstanceId = instanceId;
        RunId = runId;
        this.resourceSession = resourceSession;
        // A replacement presenter has its own epoch range in the same worker generation.
        epoch = (ulong)leaseGeneration << 32;
        lastEpoch = epoch | uint.MaxValue;
    }
    readonly object gate = new();
    sealed class Flow(long opened) { internal long Opened = opened; internal Relay? Relay; }
    readonly Dictionary<ulong, Flow> flows = [];
    WaylandDisplay? display;
    Relay? active;
    SectionReader? section;
    internal void SetSection(SectionReader? value)
    {
        lock (gate)
        {
            if (flows.Count != 0 || active != null) throw new InvalidDataException("Cannot replace a live pixel section.");
            section = value;
        }
    }
    ulong highestStream, epoch;
    readonly ulong lastEpoch;
    bool closed;

    // Only a trusted presentation endpoint, AFTER a current machine/run policy decision,
    // calls this. Merely registering the feature or constructing the endpoint grants nothing.
    public WaylandDisplay Attach(bool allowTextClipboard = false, bool allowTextInput = false)
    {
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(closed, this);
            if (display != null) throw new InvalidOperationException("A display is already authorized for this run");
            return display = new WaylandDisplay(this, allowTextClipboard, allowTextInput);
        }
    }

    // stream is a non-reused generation allocated by the actual worker VsockDevice, not
    // guest port, CID or epoch. resource is the identity of the bound private channel.
    public bool Open(Guid resource, ulong stream)
    {
        lock (gate)
        {
            if (closed || resource != resourceSession || stream <= highestStream) return false;
            highestStream = stream;
            Sweep();
            if (display == null || display.Suspended || flows.Count >= Wire.Clients) return false;
            flows.Add(stream, new Flow(display.Now));
            return true;
        }
    }

    public WaylandFlowReply Exchange(Guid resource, ulong stream, ReadOnlySpan<byte> frame) => Exchange(resource, stream, frame, null);

    internal WaylandFlowReply Exchange(Guid resource, ulong stream, ReadOnlySpan<byte> frame, SectionRead? receipt)
    {
        // Validate only the binary envelope here (no platform or Wayland object operations).
        Wire.Header header;
        try { header = Wire.Decode(frame, receipt); }
        catch (InvalidWire) { Close(resource, stream); return WaylandFlowReply.Reset; }
        lock (gate)
        {
            if (closed || resource != resourceSession || display == null) return WaylandFlowReply.Reset;
            Sweep();
            if (!flows.TryGetValue(stream, out var f)) return WaylandFlowReply.Reset;
            if (f.Relay != null)
            {
                var reply = f.Relay.Exchange(header, frame, receipt);
                if (reply.Action != WaylandFlowAction.Keep) CloseLocked(stream);
                return reply;
            }
            if (header.Kind != RequestKind.Hello || header.Seq != 1 || header.Epoch != 0 || display.Suspended)
            { CloseLocked(stream); return WaylandFlowReply.Reset; }
            var r = new Reader(frame[Wire.HeaderBytes..]);
            uint features = r.U32() & (Wire.Software | (display.ClipboardAllowed ? Wire.Clipboard : 0) |
                (display.TextInputAllowed ? Wire.TextInput : 0));
            Status status = header.Major != Wire.Major ? Status.VersionMismatch : active != null ? Status.Busy :
                (features & Wire.Software) == 0 ? Status.Unsupported : epoch == lastEpoch ? Status.Limit : Status.Ok;
            if (status != Status.Ok)
            {
                CloseLocked(stream);
                return new(WaylandFlowAction.ReplyThenReset, Wire.ReplyTo(header, 0, status));
            }
            active = f.Relay = new Relay(display, ++epoch, features, stream, section);
            display.SetRelay(active);
            return new(WaylandFlowAction.Keep, Wire.ReplyTo(header, epoch, Status.Ok, features));
        }
    }

    // Private broker observation for wayland.status. This cannot attach or authorize a display.
    public WaylandSessionStatus GetState()
    {
        lock (gate)
        {
            Sweep();
            return new(display != null, display?.Suspended == true, active != null, active?.Features ?? 0, active?.Epoch ?? 0);
        }
    }

    // Worker can call from its own device tick/wake path, independently of a guest poll.
    public bool IsOpen(Guid resource, ulong stream)
    {
        lock (gate) { if (resource != resourceSession) return false; Sweep(); return flows.ContainsKey(stream); }
    }

    public void Close(Guid resource, ulong stream)
    {
        lock (gate) { if (resource == resourceSession) CloseLocked(stream); }
    }

    void Sweep()
    {
        if (display == null) return;
        long now = display.Now;
        foreach (var entry in flows.Where(x => x.Value.Relay?.Stopped ?? now - x.Value.Opened >= Wire.Timeout).ToArray())
            CloseLocked(entry.Key);
    }

    void CloseLocked(ulong stream)
    {
        if (!flows.Remove(stream, out var entry) || entry.Relay == null) return;
        entry.Relay.Stop();
        if (ReferenceEquals(entry.Relay, active))
        {
            active = null;
            display?.SetRelay(null);
        }
    }

    // Called only by trusted checkpoint orchestration; never serialize these objects.
    public void SetParked(bool parked) { lock (gate) display?.SetParked(parked); }

    public void Revoke() { lock (gate) DetachLocked(display); }
    internal void Detach(WaylandDisplay lease) { lock (gate) DetachLocked(lease); }
    void DetachLocked(WaylandDisplay? lease)
    {
        if (lease == null || !ReferenceEquals(display, lease)) return;
        lease.Invalidate(); // invalidate presentation/input before disposing epoch state
        foreach (ulong token in flows.Keys.ToArray()) CloseLocked(token);
        display = null;
        section = null;
    }
    public void Dispose() { lock (gate) { closed = true; DetachLocked(display); } }
}

internal sealed class RelaySlot(uint id)
{
    internal uint Id { get; } = id;
    internal volatile bool Alive = true;
}

internal sealed class Relay
{
    readonly object gate = new();
    readonly Dictionary<uint, RelaySlot> slots = [];
    sealed record Work(RelaySlot? Slot, RequestKind Kind, byte[]? Data, int Size, long Ticket,
        Action<Compositor>? Ui = null, Action? Cancel = null, SectionRead? Section = null);
    readonly Queue<Work> work = [];
    readonly LinkedList<QueuedEvent> events = [];
    readonly SemaphoreSlim wake = new(0, 1);
    int workBytes, eventBytes;
    uint lastSeq = 1, highestClient;
    internal volatile bool Stopped;
    internal WaylandDisplay Display { get; }
    internal ulong Epoch { get; }
    internal uint Features { get; }
    internal long Now => Display.Now;
    internal readonly ByteBudget Staging = new(Wire.Staging);

    internal SectionReader? Section { get; }
    internal ulong Stream { get; }
    internal Relay(WaylandDisplay display, ulong epoch, uint features, ulong stream, SectionReader? section)
    {
        Display = display; Epoch = epoch; Features = features; Stream = stream; Section = section;
        _ = Task.Run(RunAsync);
    }

    internal WaylandFlowReply Exchange(Wire.Header h, ReadOnlySpan<byte> frame, SectionRead? receipt)
    {
        lock (gate)
        {
            if (Stopped || h.Kind == RequestKind.Hello || h.Epoch != Epoch || lastSeq == uint.MaxValue || h.Seq != lastSeq + 1)
            { StopLocked(); return WaylandFlowReply.Reset; }
            lastSeq = h.Seq;
            int charge = frame.Length + (receipt?.Length ?? 0);
            List<QueuedEvent>? batch = null;
            Status status = Status.Ok;
            switch (h.Kind)
            {
                case RequestKind.Poll:
                    batch = [];
                    int size = Wire.ReplyBytes;
                    long sentAt = Now;
                    while (events.First is { Value: var next } && batch.Count < Wire.EventsPerReply && size + next.Size <= Wire.MaxFrame)
                    {
                        events.RemoveFirst(); eventBytes -= next.Size;
                        if (next.InputTicket != 0 && !Display.AcceptTicket(next.InputTicket)) continue;
                        if (next.Delivery?.Section is { } read) Section!.Publish(read);
                        if (next.Delivery != null) Volatile.Write(ref next.Delivery.SentAt, sentAt);
                        batch.Add(next); size += next.Size;
                    }
                    if (batch.Count != 0) Wake();
                    break;
                case RequestKind.OpenClient:
                    if (h.Client <= highestClient) status = Status.BadState;
                    else
                    {
                        highestClient = h.Client;
                        if (slots.Count >= Wire.Clients) status = Status.Limit;
                        else slots.Add(h.Client, new RelaySlot(h.Client));
                    }
                    break;
                default:
                    if (!slots.TryGetValue(h.Client, out var slot))
                    { RemoveEvents(h.Client); status = Status.NoClient; }
                    else if (h.Kind == RequestKind.CloseClient) DropSlot(slot);
                    else if (h.Kind == RequestKind.ClipboardData && (Features & Wire.Clipboard) == 0)
                    { DropSlot(slot); status = Status.Unsupported; }
                    else if (charge > Wire.QueueBytes - workBytes || work.Count >= Wire.Objects)
                    { DropSlot(slot); status = Status.Limit; }
                    else
                    {
                        work.Enqueue(new(slot, h.Kind, frame[Wire.HeaderBytes..].ToArray(), charge, 0, Section: receipt));
                        workBytes += charge; Wake();
                    }
                    break;
            }
            var bytes = Wire.ReplyTo(h, Epoch, status, events: batch);
            if (lastSeq != uint.MaxValue) return new(WaylandFlowAction.Keep, bytes);
            StopLocked();
            return new(WaylandFlowAction.ReplyThenReset, bytes);
        }
    }

    internal bool Input(int bytes, long ticket, Action<Compositor> apply, Action? cancel = null)
    {
        lock (gate)
        {
            if (Stopped || Display.Suspended || !Display.AcceptTicket(ticket)) return false;
            if (work.Count >= Wire.Objects || bytes > Wire.QueueBytes - workBytes) { StopLocked(); return false; }
            work.Enqueue(new(null, 0, null, bytes, ticket, apply, cancel));
            workBytes += bytes; Wake(); return true;
        }
    }

    internal void Event(RelaySlot slot, EventKind kind, byte[] payload, Delivery? delivery = null, long inputTicket = 0)
    {
        lock (gate)
        {
            if (Stopped || !slot.Alive || (inputTicket != 0 && !Display.AcceptTicket(inputTicket))) return;
            AppendEvent(new(slot, kind, payload, Now, delivery) { InputTicket = inputTicket });
        }
    }

    internal bool CancelDelivery(Delivery delivery)
    {
        lock (gate)
        {
            if (delivery.SentAt >= 0) return true;
            for (var node = events.First; node != null; node = node.Next)
                if (ReferenceEquals(node.Value.Delivery, delivery))
                { eventBytes -= node.Value.Size; events.Remove(node); break; }
            return false;
        }
    }

    void AppendEvent(QueuedEvent evt)
    {
        if (events.Count == Wire.QueueItems || evt.Size > Wire.QueueBytes - eventBytes || evt.Size > Wire.MaxFrame - Wire.ReplyBytes)
        { StopLocked(); return; }
        events.AddLast(evt); eventBytes += evt.Size;
    }

    void RemoveEvents(uint id)
    {
        for (var node = events.First; node != null;)
        {
            var next = node.Next;
            if (node.Value.Slot.Id == id) { eventBytes -= node.Value.Size; events.Remove(node); }
            node = next;
        }
    }

    void DropSlot(RelaySlot slot)
    {
        slots.Remove(slot.Id); slot.Alive = false; RemoveEvents(slot.Id);
        // Pending work for a dropped slot can never be applied, and releases admission now.
        for (int i = work.Count; i > 0; i--)
        {
            var item = work.Dequeue();
            if (ReferenceEquals(item.Slot, slot)) workBytes -= item.Size;
            else work.Enqueue(item);
        }
        Wake();
    }

    internal void KillClient(RelaySlot slot, Status reason)
    {
        lock (gate)
        {
            if (Stopped || !slot.Alive) return;
            DropSlot(slot);
            var w = new Writer(4); w.U16((ushort)reason); w.U16(0);
            AppendEvent(new(slot, EventKind.ClientClosed, w.Array(), Now, null));
        }
    }

    void Wake() { if (wake.CurrentCount == 0) wake.Release(); } // all producers hold gate
    internal void Stop() { lock (gate) StopLocked(); }
    void StopLocked()
    {
        if (Stopped) return;
        Stopped = true;
        foreach (var slot in slots.Values) slot.Alive = false;
        slots.Clear(); events.Clear(); eventBytes = 0;
        foreach (var item in work) item.Cancel?.Invoke();
        work.Clear(); workBytes = 0; Wake();
    }

    async Task RunAsync()
    {
        using var compositor = new Compositor(this);
        try
        {
            while (!Stopped)
            {
                if (Display.Suspended) { await wake.WaitAsync(20).ConfigureAwait(false); continue; }
                compositor.Tick();
                Work? w = null;
                lock (gate)
                {
                    if (events.First is { Value: var head } && Now - head.Enqueued >= Wire.Timeout) StopLocked();
                    if (!Stopped && work.TryDequeue(out w)) workBytes -= w.Size;
                }
                if (w == null) { if (!Stopped) await wake.WaitAsync(20).ConfigureAwait(false); continue; }
                if (w.Ui != null)
                {
                    if (!Stopped && Display.AcceptTicket(w.Ticket)) w.Ui(compositor);
                    else w.Cancel?.Invoke();
                }
                else if (w.Slot is { Alive: true } slot && !Stopped) compositor.Apply(slot, w.Kind, w.Data!, w.Section);
            }
        }
        catch (Exception e)
        {
            Stop();
            System.Diagnostics.Trace.TraceError("Wayland actor stopped: {0}", e.GetType().Name);
        }
    }
}
