// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Reflection.PortableExecutable;
using System.Text.Json;
using Chrix.Devices;

namespace Chrix.Product;

internal sealed record CaptureSettings(string InstanceId, EventCapture Capture, int RetentionSeconds)
{
    const string FileName = "event-capture.json";
    internal static CaptureSettings Read(Instance instance)
    {
        string path = Path.Combine(Workspace.ExistingDir(instance.Name), FileName);
        try
        {
            if ((File.GetAttributes(path) & (FileAttributes.ReparsePoint | FileAttributes.Directory)) != 0) throw EventWire.InvalidFrame();
        }
        catch (FileNotFoundException) { return new(instance.Id, new(false, [], "1"), 3600); }
        using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
        if ((File.GetAttributes(input.SafeFileHandle) & (FileAttributes.ReparsePoint | FileAttributes.Directory)) != 0 ||
            input.Length is < 2 or > 16 * 1024) throw EventWire.InvalidFrame();
        byte[] bytes = new byte[(int)input.Length]; input.ReadExactly(bytes);
        var settings = EventWire.Read<CaptureSettings>(bytes);
        if (settings.InstanceId != instance.Id || settings.RetentionSeconds is < 1 or > 86400) throw EventWire.InvalidFrame();
        _ = EventWire.NativePolicy(settings.Capture);
        return settings;
    }

    // The running broker or the stopped configure caller holds the instance lease.
    internal void Save(Instance instance)
    {
        _ = Workspace.Get(instance.Name, instance.Id);
        string path = Path.Combine(Workspace.ExistingDir(instance.Name), FileName), part = path + "." + Guid.NewGuid().ToString("N") + ".part";
        try
        {
            var data = EventWire.Bytes(this);
            using (var f = new FileStream(part, FileMode.CreateNew, FileAccess.Write, FileShare.None)) { f.Write(data); f.Flush(true); }
            File.Move(part, path, overwrite: true);
        }
        finally { File.Delete(part); }
    }

    internal CaptureSettings With(EventConfiguration config)
    {
        var prefixes = config.WritePrefixes ?? Capture.WritePrefixes;
        _ = EventWire.Prefixes(prefixes);
        int retention = config.RetentionSeconds ?? RetentionSeconds;
        if (retention is < 1 or > 86400) throw EventWire.InvalidFrame();
        if (config.Enabled == Capture.Enabled && prefixes.SequenceEqual(Capture.WritePrefixes, StringComparer.Ordinal))
            return this with { RetentionSeconds = retention };
        if (!EventWire.TryU64(Capture.CaptureRevision, out ulong revision) || revision == ulong.MaxValue) throw EventWire.InvalidFrame();
        return this with { Capture = new(config.Enabled, prefixes, EventWire.U64(revision + 1)), RetentionSeconds = retention };
    }
    internal object Public(string name) => new { name, Capture.Enabled, Capture.WritePrefixes, RetentionSeconds };
}
internal sealed record EventConfiguration(bool Enabled, string[]? WritePrefixes = null, int? RetentionSeconds = null);

// Lifetime of one trusted Control/ResourceSession pair. Worker owns appointments,
// sampling and stop actions; daemon subscriptions never influence their progress.
internal sealed class TelemetryBroker
{
    const int ControlBytes = 16 * 1024, LossLimit = 32;
    readonly Instance instance;
    readonly string runId;
    readonly uint cpus;
    readonly object gate = new();
    readonly Queue<EventBatchFrame> kernel = new(EventWire.BrokerBatches);
    readonly Queue<OwnerReport> owner = new(EventWire.BrokerReports);
    readonly List<EventLoss> loss = new(LossLimit);
    readonly Dictionary<(ulong Revision, uint Cpu), ulong> acknowledgedSources = [];
    CaptureSettings settings;
    ulong ownerSeen, workerSeen, acknowledgedOwner, requestSeq, deliverySeq;
    KernelWatermark seen = new();
    EventDelivery? delivery;
    byte ownerState;
    long lastOwner, parkedMs;
    bool ready, started, supportsCapture, supportsBudget, observed, ended, faulted, terminalRetired;
    bool Paused => (ownerState & EventWire.Paused) != 0;
    internal bool WorkAdmitted
    {
        get
        {
            lock (gate)
                return started && !ended && !faulted && Environment.TickCount64 - lastOwner < 5000 &&
                    (ownerState & EventWire.AdmissionDenied) == 0;
        }
    }
    // Stale state, checkpoints and owner failures cannot renew a task lease.
    internal bool TaskParked
    {
        get { lock (gate) return started && !ended && !faulted && Paused && Environment.TickCount64 - lastOwner < 5000; }
    }
    // Run-local monotonic clock while the worker is live. A negative value
    // rejects a stale owner, checkpoint, shutdown or failed budget action.
    internal long TaskParkedMs
    {
        get
        {
            lock (gate)
            {
                long age = Environment.TickCount64 - lastOwner;
                if (!started || ended || faulted || age >= 5000 || (!Paused && ownerState != 0)) return -1;
                return parkedMs + (Paused ? age : 0);
            }
        }
    }
    internal bool BudgetPaused { get { lock (gate) return Paused; } }
    internal bool FinalDrained { get { lock (gate) return !ready || terminalRetired; } }

    internal void DrainAtExit()
    {
        lock (gate)
        {
            FinishLocked(true);
            long deadline = Environment.TickCount64 + 1500;
            while (started && observed && !terminalRetired && Environment.TickCount64 < deadline)
                Monitor.Wait(gate, (int)Math.Max(1, deadline - Environment.TickCount64));
        }
    }
    internal TaskAccounting? Tasks { get; }
    Pending? pending;
    sealed class Pending(EventCommand cmd, CaptureSettings? next)
    {
        internal readonly EventCommand Command = cmd;
        internal readonly CaptureSettings? Next = next;
        internal readonly TaskCompletionSource<EventAck> Finish = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal bool Taken;
    }

    internal TelemetryBroker(Instance instance, string runId, uint cpus,
        Func<Operation, CancellationToken, Task<Outcome>>? taskGuest = null, CancellationToken stop = default,
        Func<Operation, CancellationToken, Task<Outcome>>? continuation = null)
    {
        if (!EventWire.Opaque(runId) || cpus is < 1 or > 8) throw EventWire.InvalidFrame();
        this.instance = instance; this.runId = runId; this.cpus = cpus;
        settings = CaptureSettings.Read(instance);
        if (taskGuest != null) Tasks = new(runId, taskGuest, () => WorkAdmitted, TaskReport, TaskLoss, stop,
            () => TaskParked, () => TaskParkedMs, continuation);
    }

    internal static bool IsControl(string op) => op is "p7-info" or "p7-drain" or "p7-ack" or "p7-capture" or "p7-command" or
        "p7-task-open" or "p7-task-step" or "p7-task-close";

    void TaskReport(OwnerReport item)
    {
        lock (gate)
        {
            if (ended) return;
            if (item.RunId != runId || !Telemetry.ValidReport(item) || !item.Data.GetProperty("scope").ValueEquals("task"))
            { Mark(new("ownerLoss")); return; }
            AddOwner(1, item);
        }
    }

    void TaskLoss() { lock (gate) if (!ended) Mark(new("ownerLoss")); }

    void AddOwner(ulong advance, OwnerReport? item)
    {
        if (advance > ulong.MaxValue - ownerSeen) { Mark(new("ownerLoss")); return; }
        ownerSeen += advance;
        if (item != null && owner.Count < EventWire.BrokerReports)
            owner.Enqueue(item with { ReportSeq = EventWire.U64(ownerSeen) });
    }
    void ApplyState(byte state)
    {
        if (state != 0 && state != EventWire.AdmissionDenied && state != (EventWire.Paused | EventWire.AdmissionDenied)) throw EventWire.InvalidFrame();
        long now = Environment.TickCount64;
        if (Paused && now - lastOwner < 5000) parkedMs += now - lastOwner;
        ownerState = state;
        lastOwner = now;
    }
    static Outcome Reply(int exit, object? value = null) => new(exit, value == null ? "" : Convert.ToBase64String(EventWire.Bytes(value)));
    static byte[] Body(Operation operation)
    {
        if (operation.Base64 is not { Length: <= ControlBytes } text) throw EventWire.InvalidFrame();
        return Convert.FromBase64String(text);
    }
    ulong Revision => EventWire.TryU64(settings.Capture.CaptureRevision, out ulong r) ? r : throw EventWire.InvalidFrame();
    uint CpuMask => (1u << (int)cpus) - 1u;

    void Mark(EventLoss item)
    {
        if (loss.Contains(item)) return;
        if (loss.Count == LossLimit) loss.RemoveAt(0);
        loss.Add(item);
    }
    void Warn(uint mask, string? revision = null)
    {
        if ((mask & ~CpuMask) != 0) throw EventWire.InvalidFrame();
        if (!settings.Capture.Enabled) return;
        for (uint v = 0; v < cpus; v++)
            if (((mask >> (int)v) & 1) != 0 && seen.MarkUnknown(v)) Mark(new("sourceLoss", v, revision ?? settings.Capture.CaptureRevision));
    }

    internal byte[] Worker(ushort op, byte[] body)
    {
        lock (gate)
        {
            if (op == EventWire.Hello)
            {
                if (ready || ended || body.Length != 3 || body[0] != 1 || body[1] != cpus ||
                    (body[2] & ~(EventWire.CaptureSupport | EventWire.BudgetSupport)) != 0) throw EventWire.InvalidFrame();
                ready = true;
                supportsCapture = (body[2] & EventWire.CaptureSupport) != 0;
                supportsBudget = (body[2] & EventWire.BudgetSupport) != 0;
                // Hello alone does not admit work: the first Poll follows policy installation.
                ownerState = EventWire.AdmissionDenied;
                return EventWire.Bytes(new EventHello(runId, (int)cpus, settings.Capture, 1));
            }
            if (!ready || ended || faulted) throw new IOException("telemetry worker is not available");
            switch (op)
            {
                case EventWire.Poll when body.Length == 1:
                    ApplyState(body[0]);
                    started = true;
                    if (pending is not { Taken: false } p) return [];
                    p.Taken = true;
                    return EventWire.Bytes(p.Command);
                case EventWire.Batch:
                    if (!supportsCapture || !settings.Capture.Enabled) throw EventWire.InvalidFrame();
                    if (!KernelBatch.TryParse(body, (int)cpus, Revision, settings.Capture.WritePrefixes.Length, out var parsed))
                    { Warn(CpuMask); return []; }
                    int progress = seen.Advance(parsed!, out _);
                    if (progress < 0) Warn(1u << (int)parsed!.Vcpu);
                    if (progress > 0 && kernel.Count < EventWire.BrokerBatches)
                        kernel.Enqueue(new EventBatchFrame(body, (int)cpus, settings.Capture.WritePrefixes.Length));
                    return [];
                case EventWire.Ack:
                    if (body.Length > EventWire.ReportBytes || pending is not { Taken: true } awaiting) throw EventWire.InvalidFrame();
                    var ack = EventWire.Read<EventAck>(body);
                    if (ack.Id != awaiting.Command.Id || (ack.Uncertain & ~CpuMask) != 0) throw EventWire.InvalidFrame();
                    ApplyState(ack.State);
                    pending = null;
                    if (ack.Status == 0 && awaiting.Next is { } config)
                    {
                        Warn(ack.Uncertain);
                        try { config.Save(instance); }
                        catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException)
                        {
                            faulted = true;
                            Mark(new("ownerLoss")); Warn(CpuMask);
                            awaiting.Finish.TrySetResult(new(ack.Id, -32603)); return [];
                        }
                        settings = config; seen = new();
                        ack = ack with { Value = EventWire.Value(settings.Public(instance.Name)) };
                    }
                    awaiting.Finish.TrySetResult(ack);
                    return [];
                case EventWire.Report:
                    if (!supportsBudget || body.Length > EventWire.ReportBytes) throw EventWire.InvalidFrame();
                    var report = EventWire.Read<OwnerReport>(body);
                    if (report.RunId != runId || !EventWire.TryU64(report.ReportSeq, out ulong n) || n == 0 ||
                        !Telemetry.ValidReport(report) || !report.Data.GetProperty("scope").ValueEquals("machine"))
                    { Mark(new("ownerLoss")); return []; }
                    if (n > workerSeen)
                    {
                        AddOwner(n - workerSeen, report);
                        workerSeen = n;
                    }
                    return [];
                case EventWire.Warn when body.Length == 4:
                    Warn(BinaryPrimitives.ReadUInt32LittleEndian(body)); return [];
                case EventWire.End when body.Length is >= 12 and <= 84:
                    ulong finalOwner = BinaryPrimitives.ReadUInt64LittleEndian(body);
                    uint uncertain = BinaryPrimitives.ReadUInt32LittleEndian(body.AsSpan(8));
                    if (finalOwner < workerSeen || (uncertain & ~(CpuMask | EventWire.OwnerTailUncertain)) != 0)
                        throw EventWire.InvalidFrame();
                    if (body.Length != 12 && (body.Length != 20 + 8 * cpus || !supportsCapture ||
                        BinaryPrimitives.ReadUInt64LittleEndian(body.AsSpan(12)) != Revision)) throw EventWire.InvalidFrame();
                    Span<ulong> final = stackalloc ulong[(int)cpus];
                    if (settings.Capture.Enabled && body.Length > 12)
                    {
                        for (uint cpu = 0; cpu < cpus; cpu++)
                        {
                            final[(int)cpu] = BinaryPrimitives.ReadUInt64LittleEndian(body.AsSpan(20 + (int)cpu * 8));
                            if (final[(int)cpu] < seen.Seen(cpu)) throw EventWire.InvalidFrame();
                        }
                        for (uint cpu = 0; cpu < cpus; cpu++)
                            if (final[(int)cpu] != 0) Mark(new("sourceLoss", cpu, settings.Capture.CaptureRevision, EventWire.U64(final[(int)cpu])));
                    }
                    AddOwner(finalOwner - workerSeen, null);
                    if (ownerSeen != 0) Mark(new("ownerLoss", Through: EventWire.U64(ownerSeen)));
                    if ((uncertain & EventWire.OwnerTailUncertain) != 0 || Tasks?.HasAdmissions == true) Mark(new("ownerLoss"));
                    Warn(body.Length == 12 && supportsCapture ? CpuMask : uncertain & CpuMask);
                    FinishLocked(false);
                    return [];
                default: throw EventWire.InvalidFrame();
            }
        }
    }

    void FinishLocked(bool unexpected)
    {
        if (ended) return;
        if (unexpected && ready) { if (supportsCapture) Warn(CpuMask); Mark(new("ownerLoss")); }
        ended = true;
        pending?.Finish.TrySetResult(new(pending.Command.Id, EventWire.Conflict));
        pending = null;
    }
    internal void WorkerLost() { lock (gate) FinishLocked(true); }

    // Seed a new daemon with what was consumed in the previous epoch. Advancing
    // these bases on ACK keeps previously published records out of loss counts.
    void Acknowledge(EventDelivery delivered)
    {
        void Source(ulong revision, uint cpu, ulong through)
        {
            var key = (revision, cpu);
            acknowledgedSources[key] = Math.Max(acknowledgedSources.GetValueOrDefault(key), through);
        }
        foreach (var frame in delivered.Batches)
        {
            var b = frame.Bytes.AsSpan();
            Source(BinaryPrimitives.ReadUInt64LittleEndian(b[24..]), BinaryPrimitives.ReadUInt32LittleEndian(b[16..]),
                BinaryPrimitives.ReadUInt64LittleEndian(b[40..]));
        }
        foreach (var report in delivered.Reports)
            if (EventWire.TryU64(report.ReportSeq, out ulong seq)) acknowledgedOwner = Math.Max(acknowledgedOwner, seq);
        foreach (var gap in delivered.Loss)
        {
            if (!EventWire.TryU64(gap.Through, out ulong through)) continue;
            if (gap.Reason == "ownerLoss") acknowledgedOwner = Math.Max(acknowledgedOwner, through);
            else if (gap.VcpuId is uint cpu && EventWire.TryU64(gap.CaptureRevision, out ulong rev)) Source(rev, cpu, through);
        }
        var revisions = acknowledgedSources.Keys.Select(x => x.Revision).Distinct().OrderDescending().Skip(4).ToHashSet();
        if (revisions.Count != 0)
            foreach (var key in acknowledgedSources.Keys.Where(x => revisions.Contains(x.Revision)).ToArray()) acknowledgedSources.Remove(key);
    }

    internal async Task<Outcome> Control(Operation op, CancellationToken cancel)
    {
        if (op.Path != runId) return Reply(EventWire.Conflict);
        try
        {
            if (op.Op is "p7-task-open" or "p7-task-step" or "p7-task-close")
            {
                if (Tasks == null) return Reply(EventWire.Unsupported);
                if (op.Op == "p7-task-open") return await Tasks.Open(EventWire.Read<TaskAccounting.OpenRequest>(Body(op)), cancel);
                if (op.Base64 is not { Length: <= 33000 }) return Reply(EventWire.Invalid);
                byte[] bytes = Convert.FromBase64String(op.Base64);
                if (bytes.Length < 32 || op.Op == "p7-task-close" && bytes.Length != 32) return Reply(EventWire.Invalid);
                string id = System.Text.Encoding.ASCII.GetString(bytes, 0, 32);
                if (!EventWire.Opaque(id)) return Reply(EventWire.Invalid);
                return await Tasks.Step(id, bytes[32..], op.Op == "p7-task-close", cancel);
            }
            EventCommand? requested = op.Op == "p7-command" ? EventWire.Read<EventCommand>(Body(op)) : null;
            if (requested?.Task != null)
            {
                if (requested.Operation is not ("metrics.get" or "budget.set" or "budget.get" or "budget.clear" or "budget.resume"))
                    return Reply(EventWire.Unsupported);
                return Tasks == null ? Reply(EventWire.Unsupported) : await Tasks.Command(requested, cancel);
            }
            Pending job;
            lock (gate)
            {
                if (op.Op == "p7-info")
                {
                    if (!started || ended || faulted || Environment.TickCount64 - lastOwner >= 5000) return Reply(EventWire.Conflict);
                    return Reply(0, new EventSupport(supportsCapture, supportsBudget, Paused));
                }
                if (op.Op is "p7-drain" or "p7-ack")
                {
                    if (!started) return Reply(EventWire.Conflict);
                    observed = true;
                    var ack = op.Base64 == null ? "0" : EventWire.Read<string>(Body(op));
                    if (!EventWire.TryU64(ack, out ulong n) || n > deliverySeq) return Reply(EventWire.Invalid);
                    if (delivery != null && n == deliverySeq)
                    {
                        Acknowledge(delivery);
                        terminalRetired |= delivery.Ended;
                        if (terminalRetired) Monitor.PulseAll(gate);
                        delivery = null;
                    }
                    if (op.Op == "p7-ack") return Reply(0, new { });
                    // A broken pipe must not erase a terminal watermark or a batch.
                    // Only one delivery is retained until the daemon acks its ID.
                    if (delivery == null)
                    {
                        if (deliverySeq == ulong.MaxValue) return Reply(EventWire.Conflict);
                        delivery = new EventDelivery(runId, kernel.ToArray(), owner.ToArray(), loss.ToArray(), ended, Paused, (int)cpus,
                            EventWire.U64(++deliverySeq), settings.RetentionSeconds,
                            supportsCapture && settings.Capture.Enabled ? settings.Capture.CaptureRevision : null,
                            acknowledgedSources.Count == 0 ? null : acknowledgedSources.Select(x =>
                                new EventSourceBase(x.Key.Cpu, EventWire.U64(x.Key.Revision), EventWire.U64(x.Value))).ToArray(),
                            acknowledgedOwner == 0 ? null : EventWire.U64(acknowledgedOwner));
                        kernel.Clear(); owner.Clear(); loss.Clear();
                    }
                    return Reply(0, delivery);
                }
                if (!started || ended || faulted || pending != null || requestSeq == ulong.MaxValue) return Reply(EventWire.Conflict);
                cancel.ThrowIfCancellationRequested();
                if (op.Op == "p7-capture")
                {
                    if (!supportsCapture) return Reply(EventWire.Unsupported);
                    var next = settings.With(EventWire.Read<EventConfiguration>(Body(op)));
                    if (next.Capture == settings.Capture)
                    {
                        if (next != settings) next.Save(instance);
                        settings = next;
                        return Reply(0, settings.Public(instance.Name));
                    }
                    pending = job = new(new(++requestSeq, "events.configure", Capture: next.Capture), next);
                }
                else
                {
                    if (!supportsBudget) return Reply(EventWire.Unsupported);
                    var cmd = requested ?? throw EventWire.InvalidFrame();
                    if (cmd.Operation is not ("metrics.get" or "budget.set" or "budget.get" or "budget.clear" or "budget.resume")) return Reply(EventWire.Unsupported);
                    pending = job = new(cmd with { Id = ++requestSeq }, null);
                }
            }
            EventAck answer;
            try { answer = await job.Finish.Task.WaitAsync(TimeSpan.FromSeconds(5), cancel); }
            catch (TimeoutException) { return Reply(EventWire.Conflict); }
            finally
            {
                lock (gate) if (ReferenceEquals(pending, job) && !job.Taken) pending = null;
            }
            return Reply(answer.Status, answer.Value);
        }
        catch (Exception e) when (e is FormatException or InvalidDataException or JsonException) { return Reply(EventWire.Invalid); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return Reply(-32603); }
    }
}

internal sealed record EventSupport(bool Capture, bool Budget, bool Paused);

internal static class Telemetry
{
    // Find the optional amd64 descriptor and the matching native exports without loading a DLL in chrixd.
    static PEReader OpenPe(string path) => new(File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete));
    internal static bool HasKernel(string runtime, string? kernel = null, bool requireTaskControl = false)
    {
        try
        {
            using var image = OpenPe(kernel ?? Path.Combine(Path.GetDirectoryName(runtime)!, "x64", "chrix-kernel.dll"));
            var section = image.GetSectionData(".chrix");
            int length = requireTaskControl ? 216 : 208;
            if (section.Length < length) return false;
            var header = section.GetContent(0, length).AsSpan();
            return header[..8].SequenceEqual("CHRXG1\0\0"u8) &&
                BinaryPrimitives.ReadUInt32LittleEndian(header[128..]) == 62 && header[192..200].SequenceEqual("CHRXEVP1"u8) &&
                BinaryPrimitives.ReadUInt64LittleEndian(header[200..]) is >= 65536 and <= uint.MaxValue &&
                (!requireTaskControl || header[208..216].SequenceEqual("CHRXACT1"u8));
        }
        catch (Exception e) when (e is IOException or BadImageFormatException or UnauthorizedAccessException or ArgumentException) { return false; }
    }

    internal static bool HasShim(string runtime) => HasExports(Path.Combine(runtime, "chrix-device-shim.dll"),
        ["g3_events_present", "g3_event_runtime", "g3_event_configure", "g3_event_read",
         "g3_event_warnings", "g3_event_terminal", "g3_event_pause", "g3_event_parked_mask"]);

    internal static bool HasExports(string path, IEnumerable<string> exports)
    {
        try
        {
            using var image = OpenPe(path);
            int exportRva = image.PEHeaders.PEHeader?.ExportTableDirectory.RelativeVirtualAddress ?? 0;
            if (exportRva == 0) return false;
            var export = image.GetSectionData(exportRva);
            if (export.Length < 40) return false;
            var fields = export.GetContent(0, 40).AsSpan();
            int count = BinaryPrimitives.ReadInt32LittleEndian(fields[24..]);
            int names = BinaryPrimitives.ReadInt32LittleEndian(fields[32..]);
            if (count is < 1 or > 4096 || names <= 0) return false;
            var table = image.GetSectionData(names).GetContent(0, count * 4).AsSpan();
            var required = exports.ToHashSet(StringComparer.Ordinal);
            for (int i = 0; i < count && required.Count != 0; i++)
            {
                int rva = BinaryPrimitives.ReadInt32LittleEndian(table[(i * 4)..]);
                var name = image.GetSectionData(rva);
                var text = name.GetContent(0, Math.Min(name.Length, 64)).AsSpan();
                int n = text.IndexOf((byte)0);
                if (n > 0) required.Remove(System.Text.Encoding.ASCII.GetString(text[..n]));
            }
            return required.Count == 0;
        }
        catch (Exception e) when (e is IOException or BadImageFormatException or UnauthorizedAccessException or ArgumentException) { return false; }
    }
    static readonly ConcurrentDictionary<string, Follow> Tracks = new(StringComparer.Ordinal);
    const int FollowLimit = 64;
    sealed class Follow(Instance instance, string runId)
    {
        internal readonly Instance Instance = instance;
        internal readonly string RunId = runId;
        internal readonly CancellationTokenSource Stop = new();
        internal readonly TaskCompletionSource Finished = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly Dictionary<ulong, KernelWatermark> Sources = [];
        internal readonly Dictionary<(ulong Rev, uint Vcpu), ulong> Through = [];
        internal ulong Owner, Delivered;
        internal bool OwnerUnknown, Ended, Acked, Paused, RetentionReady;
        internal long LastOk = Environment.TickCount64;
        internal uint Cpus;
        internal string? LastRevision;
    }

    internal static async Task<object> Handle(RpcCall call)
    {
        if (call.Method.StartsWith("replay.", StringComparison.Ordinal))
            throw new RpcFault(EventWire.Unsupported, "Replay requests belong to the replay endpoint.");
        var instance = call.Instance;
        if (instance.Architecture != "amd64") throw new RpcFault(EventWire.Unsupported, "telemetry is unavailable for this guest architecture");
        if (call.Method == "events.configure")
        {
            string[]? prefixes = call.Has("writePrefixes") ? call.Params.GetProperty("writePrefixes").EnumerateArray().Select(x => x.GetString()!).ToArray() : null;
            try { if (prefixes != null) _ = EventWire.Prefixes(prefixes); }
            catch (InvalidDataException) { throw new RpcFault(EventWire.Invalid, "invalid guest write prefix"); }
            var config = new EventConfiguration(call.Bool("enabled"), prefixes, call.Has("retentionSeconds") ? call.Int("retentionSeconds") : null);
            if (Workspace.IsIdle(instance.Name))
            {
                if (!HasKernel(Program.Runtime)) throw new RpcFault(EventWire.Unsupported, "the installed kernel has no event capture");
                using var lease = Workspace.AcquireLease(instance.Name);
                _ = Workspace.Get(instance.Name, instance.Id);
                var settings = CaptureSettings.Read(instance).With(config); settings.Save(instance);
                ApplyRetention(instance);
                return settings.Public(instance.Name);
            }
            string run = Lifecycle.RunId(instance);
            var result = await Ask(instance, "p7-capture", run, config, call.Cancellation);
            Attach(instance, run);
            ApplyRetention(instance);
            return result;
        }
        if (Workspace.IsIdle(instance.Name)) throw new RpcFault(EventWire.Conflict, "machine has no active metering owner");
        string id = Lifecycle.RunId(instance);
        var limits = call.Has("limits") ? call.Params.GetProperty("limits").EnumerateObject().ToDictionary(x => x.Name, x => x.Value.GetString()!, StringComparer.Ordinal) : null;
        var command = new EventCommand(0, call.Method, call.Has("taskId") ? call.Str("taskId") : null, Limits: limits,
            Action: call.Has("action") ? call.Str("action") : null);
        var answer = await Ask(instance, "p7-command", id, command, call.Cancellation);
        Attach(instance, id);
        if (call.Method == "metrics.get") return new { name = instance.Name, runId = id, sample = answer };
        if (call.Method is "budget.set" or "budget.get")
        {
            var result = answer.EnumerateObject().ToDictionary(p => p.Name, p => p.Value, StringComparer.Ordinal);
            result.Add("name", EventWire.Value(instance.Name));
            return result;
        }
        return answer;
    }

    static async Task<JsonElement> Ask(Instance instance, string op, string run, object? payload, CancellationToken cancel, int deadlineMs = 6000)
    {
        try
        {
            using var budget = CancellationTokenSource.CreateLinkedTokenSource(cancel);
            budget.CancelAfter(deadlineMs);
            _ = Workspace.Get(instance.Name, instance.Id);
            var reply = await Control.Request(Workspace.Pipe(instance), new Operation(op, run,
                payload == null ? null : Convert.ToBase64String(EventWire.Bytes(payload)), 5), budget.Token);
            if (reply.Exit != 0) throw new RpcFault(reply.Exit is -32602 or -32003 or -32004 or -32005 ? reply.Exit : -32603,
                "telemetry owner declined the operation");
            return EventWire.Read<JsonElement>(Convert.FromBase64String(reply.Base64));
        }
        catch (OperationCanceledException) when (!cancel.IsCancellationRequested) { throw new RpcFault(EventWire.Conflict, "telemetry control deadline elapsed"); }
        catch (Exception e) when (e is IOException or TimeoutException or UnauthorizedAccessException or InvalidDataException or FormatException or JsonException)
        { throw new RpcFault(EventWire.Conflict, "telemetry owner is unavailable"); }
    }

    static readonly object TrackGate = new();
    internal static EventSupport? Probe(Instance instance, string runId, CancellationToken cancel)
    {
        if (instance.Architecture != "amd64") return null;
        try
        {
            return Ask(instance, "p7-info", runId, null, cancel, deadlineMs: 800).GetAwaiter().GetResult()
                .Deserialize<EventSupport>(EventWire.Json);
        }
        catch (Exception e) when (e is RpcFault or JsonException) { return null; }
    }
    internal static void ApplyRetention(Instance instance)
    {
        // Re-read the committed atomic file, not a retired delivery's retained copy.
        // Serialize setter calls to avoid delayed adoption overwriting a new value.
        lock (TrackGate)
        {
            _ = Workspace.Get(instance.Name, instance.Id);
            Lifecycle.SetRetention(instance, CaptureSettings.Read(instance).RetentionSeconds);
        }
    }
    internal static void ImportRetention(Instance instance)
    {
        if (instance.Architecture != "amd64") return;
        try { ApplyRetention(instance); }
        catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException or JsonException)
        { /* A damaged policy cannot enable capture. Keep the available lifecycle journal. */ }
    }

    internal static void Attach(Instance instance, string runId, bool paused = false)
    {
        if (instance.Architecture != "amd64" || !EventWire.Opaque(runId)) return;
        lock (TrackGate)
        {
            if (Tracks.TryGetValue(instance.Id, out var old))
            {
                if (old.RunId == runId) return;
                old.Stop.Cancel(); Tracks.TryRemove(instance.Id, out _);
            }
            if (Tracks.Count >= FollowLimit) return;
            var follow = new Follow(instance, runId) { Paused = paused };
            Tracks[instance.Id] = follow;
            _ = Task.Run(() => Pump(follow));
        }
    }
    internal static bool IsPaused(Instance instance, string? runId = null) => Tracks.TryGetValue(instance.Id, out var f) &&
        (runId == null || f.RunId == runId) && Volatile.Read(ref f.Paused);
    internal static void DrainAndDetach(Instance instance, string runId)
    {
        if (!Tracks.TryGetValue(instance.Id, out var track) || track.RunId != runId) return;
        if (track.Finished.Task.Wait(300)) return;
        lock (TrackGate)
            if (Tracks.TryGetValue(instance.Id, out var current) && ReferenceEquals(track, current)) track.Stop.Cancel();
        track.Finished.Task.GetAwaiter().GetResult();
    }

    static void SourceGap(Follow f, uint cpu, string revision, ulong? lost = null) =>
        Lifecycle.PublishSourceGap(f.Instance.Name, f.RunId, cpu, revision, lost);
    static void OwnerGap(Follow f, ulong? lost = null) => Lifecycle.PublishOwnerGap(f.Instance.Name, f.RunId, lost);
    static KernelWatermark Source(Follow f, ulong revision)
    {
        if (!f.Sources.TryGetValue(revision, out var marks))
        {
            if (f.Sources.Count >= 4)
            {
                ulong first = f.Sources.Keys.Min(); f.Sources.Remove(first);
                foreach (var key in f.Through.Keys.Where(k => k.Rev == first).ToArray()) f.Through.Remove(key);
            }
            f.Sources.Add(revision, marks = new());
        }
        return marks;
    }

    static async Task Pump(Follow f)
    {
        try
        {
            while (!f.Stop.IsCancellationRequested)
            {
                try
                {
                    var ack = EventWire.U64(f.Delivered);
                    if (f.Ended)
                    {
                        _ = await Ask(f.Instance, "p7-ack", f.RunId, ack, f.Stop.Token);
                        f.Acked = true;
                        break;
                    }
                    var raw = await Ask(f.Instance, "p7-drain", f.RunId, ack, f.Stop.Token);
                    var delivery = raw.Deserialize<EventDelivery>(EventWire.Json) ?? throw EventWire.InvalidFrame();
                    if (!EventWire.TryU64(delivery.DeliveryId, out ulong id) || id == 0 || id < f.Delivered) throw EventWire.InvalidFrame();
                    if (id > f.Delivered)
                    {
                        if (!f.RetentionReady) { ApplyRetention(f.Instance); f.RetentionReady = true; }
                        Read(f, delivery);
                        f.Delivered = id;
                    }
                    f.LastOk = Environment.TickCount64;
                    if (f.Ended) continue;
                }
                catch (Exception e) when (e is RpcFault or InvalidDataException or JsonException)
                {
                    if (Environment.TickCount64 - f.LastOk > 6000 || Workspace.IsIdle(f.Instance.Name)) break;
                }
                await Task.Delay(100, f.Stop.Token);
            }
        }
        catch (Exception e) when (e is OperationCanceledException or IOException or UnauthorizedAccessException) { }
        finally
        {
            if (!f.Acked)
            {
                if (f.LastRevision is { } rev && EventWire.TryU64(rev, out ulong r))
                    for (uint cpu = 0; cpu < f.Cpus; cpu++) if (Source(f, r).MarkUnknown(cpu)) SourceGap(f, cpu, rev);
                if (!f.OwnerUnknown) OwnerGap(f);
            }
            lock (TrackGate)
            {
                if (Tracks.TryGetValue(f.Instance.Id, out var cur) && ReferenceEquals(cur, f)) Tracks.TryRemove(f.Instance.Id, out _);
                f.Stop.Dispose();
            }
            f.Finished.TrySetResult();
        }
    }

    internal static bool ValidReport(OwnerReport report)
    {
        var d = report.Data;
        if (d.ValueKind != JsonValueKind.Object || !d.TryGetProperty("scope", out var scope) || scope.ValueKind != JsonValueKind.String) return false;
        bool task = scope.ValueEquals("task");
        if (!task && !scope.ValueEquals("machine")) return false;
        if (task && (!Str(d, "taskId", out var t) || !EventWire.Correlation(t) || !Str(d, "accountingId", out var a) || !EventWire.Opaque(a))) return false;
        string[] extra;
        if (report.Kind == "meter.sample")
        {
            extra = ["elapsedMs", "counters"];
            if (!Number(d, "elapsedMs", false) || !d.TryGetProperty("counters", out var values) || values.ValueKind != JsonValueKind.Object ||
                values.EnumerateObject().Count() is < 1 or > 6 || values.EnumerateObject().Any(x =>
                    !EventBudgets.Metrics.Contains(x.Name) || x.Value.ValueKind != JsonValueKind.String || !EventWire.TryU64(x.Value.GetString(), out _))) return false;
        }
        else if (report.Kind is "budget.exceeded" or "budget.unavailable")
        {
            extra = report.Kind == "budget.exceeded" ? ["budgetRevision", "metric", "limit", "observed", "action", "outcome"] : ["budgetRevision", "metric", "action", "outcome"];
            if (!Number(d, "budgetRevision", true) || !Str(d, "metric", out var key) || !EventBudgets.Metrics.Contains(key) ||
                !Str(d, "action", out var action) || action is not ("pause" or "terminate") ||
                !Str(d, "outcome", out var outcome) || outcome is not ("failed" or "applied")) return false;
            if (report.Kind == "budget.exceeded" && (!Number(d, "limit", true) || !Number(d, "observed", true) ||
                !EventWire.TryU64(d.GetProperty("limit").GetString(), out var lim) || !EventWire.TryU64(d.GetProperty("observed").GetString(), out var obs) || obs <= lim)) return false;
        }
        else return false;
        var fields = d.EnumerateObject().Select(x => x.Name).ToArray();
        return fields.Length == extra.Length + (task ? 3 : 1) && fields.All(k => k == "scope" || task && k is ("taskId" or "accountingId") || extra.Contains(k));
    }
    static bool Str(JsonElement d, string key, out string value)
    {
        value = "";
        if (!d.TryGetProperty(key, out var v) || v.ValueKind != JsonValueKind.String || v.GetString() is not { } s) return false;
        value = s; return true;
    }
    static bool Number(JsonElement d, string key, bool positive) => Str(d, key, out var s) && EventWire.TryU64(s, out ulong n) && (!positive || n > 0);

    static void Read(Follow f, EventDelivery delivery)
    {
        if (delivery.RunId != f.RunId || delivery.Cpus is < 1 or > 8 || delivery.RetentionSeconds is < 1 or > 86400 ||
            delivery.CaptureRevision != null && (!EventWire.TryU64(delivery.CaptureRevision, out ulong current) || current == 0) ||
            delivery.Batches.Length > EventWire.BrokerBatches || delivery.Reports.Length > EventWire.BrokerReports ||
            delivery.Loss.Length > 32 || delivery.AcknowledgedSources?.Length > 32)
            throw EventWire.InvalidFrame();
        if (delivery.AcknowledgedOwner is { } ackOwner)
        {
            if (!EventWire.TryU64(ackOwner, out ulong through) || through == 0) throw EventWire.InvalidFrame();
            f.Owner = Math.Max(f.Owner, through);
        }
        foreach (var basis in delivery.AcknowledgedSources ?? [])
        {
            if (basis.VcpuId >= delivery.Cpus || !EventWire.TryU64(basis.CaptureRevision, out ulong rev) || rev == 0 ||
                !EventWire.TryU64(basis.Through, out ulong through) || through == 0) throw EventWire.InvalidFrame();
            Source(f, rev).SetAcknowledged(basis.VcpuId, through);
            var key = (rev, basis.VcpuId);
            f.Through[key] = Math.Max(f.Through.GetValueOrDefault(key), through);
        }
        foreach (var frame in delivery.Batches)
        {
            if (frame.Cpus != delivery.Cpus || frame.Bytes.Length < EventWire.HeaderBytes) throw EventWire.InvalidFrame();
            ulong revision = BinaryPrimitives.ReadUInt64LittleEndian(frame.Bytes.AsSpan(24));
            if (!KernelBatch.TryParse(frame.Bytes, frame.Cpus, revision, frame.Prefixes, out var k)) throw EventWire.InvalidFrame();
            var batch = k!;
            int n = Source(f, revision).Advance(batch, out ulong lost);
            f.LastRevision = EventWire.U64(revision); f.Cpus = (uint)frame.Cpus;
            if (n < 0 && Source(f, revision).MarkUnknown(batch.Vcpu)) SourceGap(f, batch.Vcpu, f.LastRevision);
            if (n <= 0) continue;
            f.Through[(revision, batch.Vcpu)] = batch.Through;
            if (lost != 0) SourceGap(f, batch.Vcpu, f.LastRevision, lost);
            foreach (var row in batch.Records)
                Lifecycle.PublishKernel(f.Instance.Name, f.RunId, batch.Vcpu, f.LastRevision, row);
        }
        foreach (var report in delivery.Reports)
        {
            if (report.RunId != f.RunId || !EventWire.TryU64(report.ReportSeq, out ulong n) || n == 0 || !ValidReport(report)) throw EventWire.InvalidFrame();
            if (n <= f.Owner) continue;
            if (n - f.Owner > 1) OwnerGap(f, n - f.Owner - 1);
            f.Owner = n; f.OwnerUnknown = false;
            Lifecycle.PublishReport(f.Instance.Name, f.RunId, report);
        }
        foreach (var gap in delivery.Loss)
        {
            bool known = EventWire.TryU64(gap.Through, out ulong through);
            if (gap.Reason == "sourceLoss" && gap.VcpuId is uint cpu && cpu < delivery.Cpus && EventWire.TryU64(gap.CaptureRevision, out ulong rev) && rev != 0)
            {
                if (known)
                {
                    ulong previous = f.Through.GetValueOrDefault((rev, cpu));
                    if (through > previous) { SourceGap(f, cpu, gap.CaptureRevision!, through - previous); f.Through[(rev, cpu)] = through; }
                }
                else if (Source(f, rev).MarkUnknown(cpu)) SourceGap(f, cpu, gap.CaptureRevision!);
            }
            else if (gap.Reason == "ownerLoss" && gap.VcpuId == null && gap.CaptureRevision == null)
            {
                if (known)
                {
                    if (through > f.Owner) { OwnerGap(f, through - f.Owner); f.Owner = through; }
                }
                else if (!f.OwnerUnknown) { f.OwnerUnknown = true; OwnerGap(f); }
            }
            else throw EventWire.InvalidFrame();
        }
        f.Cpus = (uint)delivery.Cpus;
        f.LastRevision = delivery.CaptureRevision;
        f.Ended = delivery.Ended;
        bool previousPause = Volatile.Read(ref f.Paused);
        Volatile.Write(ref f.Paused, delivery.Paused);
        if (!f.Ended && previousPause != delivery.Paused)
            Lifecycle.Emit(delivery.Paused ? "machine.paused" : "machine.resumed", f.Instance.Name, new { }, f.RunId);
    }
}
