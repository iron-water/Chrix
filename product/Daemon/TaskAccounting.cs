// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Text;
using System.Text.Json;
using Chrix.Devices;

namespace Chrix.Product;

// One activation owns the task table and the EXE1 channels. Daemon connections
// carry execution I/O, but budget checks and lease cleanup run here.
internal sealed class TaskAccounting(string runId, Func<Operation, CancellationToken, Task<Outcome>> guest,
    Func<bool> machineAllowed, System.Action<OwnerReport> report, System.Action loss, CancellationToken stop,
    Func<bool>? machineParked = null, Func<long>? parkedMs = null,
    Func<Operation, CancellationToken, Task<Outcome>>? continuation = null)
{
    internal static readonly string CapabilityProbe = Convert.ToBase64String("EXA1"u8);
    internal static readonly string CapabilityProbeV2 = Convert.ToBase64String("EXA2"u8);
    // Private step acknowledgement. Generated only before Exchange, never for
    // a launch, a partially consumed frame or a guest status.
    internal const int ParkedBeforeSend = 11;
    const int MaxScopes = 64, LeaseMs = 15_000, MaxLaunch = 24 * 1024 + 4, MaxStep = 10 + 16 * 1024;
    readonly object gate = new();
    readonly Dictionary<string, Slot> tasks = new(StringComparer.Ordinal);
    readonly Dictionary<string, Admission> admitted = new(StringComparer.Ordinal);
    readonly SemaphoreSlim probe = new(1, 1);
    int capabilities, deferred;
    bool checkpoint, capabilityProbing;

    sealed class Slot(string runId, string taskId, int metrics)
    {
        internal readonly string TaskId = taskId;
        internal readonly EventBudgets Budgets = new(runId, null, metrics, taskPause: true, taskTerminate: true);
        internal readonly SemaphoreSlim Serial = new(1, 1);
        internal int Users;
        internal volatile bool Unconfirmed;
        // Publish only committed policy descriptions. A parked exchange may
        // hold Serial and the meter lock longer than the control RPC deadline.
        internal volatile Outcome? Policy;
        internal bool HasPolicy => Policy != null;
        internal void PublishPolicy()
        {
            var answer = Budgets.Request(new(1, "budget.get", TaskId));
            Policy = answer.Status == 0 ? Ok(answer.Value!.Value) : null;
        }
        internal Admission? Active;
        internal JsonElement? Final;
        internal long Used;
    }

    sealed class Admission(Slot slot, string execution)
    {
        internal readonly Slot Slot = slot;
        internal readonly string Id = Guid.NewGuid().ToString("N"), Execution = execution;
        internal TaskMeter? Meter;
        internal string? Handle;
        internal bool Launched, Bound;
        internal long Client = Environment.TickCount64, NextSample;
    }

    enum Action : byte { Prepare = 1, Sample, Pause, Resume, Kill, Retire }
    readonly record struct Reading(ulong Group, ulong? Cpu, ulong? Memory, ulong? Instructions, uint Status, uint Flags)
    {
        internal bool Frozen => (Flags & 4) != 0;
        internal bool Populated => (Flags & 8) != 0;
        internal bool Retired => (Flags & 16) != 0;
    }

    sealed class TaskMeter(Func<Operation, CancellationToken, Task<Outcome>> guest, string id, string handle,
        bool extended, CancellationToken stop) : IEventMeter
    {
        ulong seq, group;
        internal bool Broken, Failed;
        internal Func<long>? ParkedMs;
        internal Func<Operation, CancellationToken, Task<Outcome>> TransportCall = guest;
        internal Reading Current;
        public int Metrics { get; private set; }
        public bool Supports(string action) => action is "pause" or "resume" or "terminate";
        public ulong?[] Sample() => [Current.Cpu, Current.Instructions, Current.Memory, null, null, null];

        internal async Task<Reading> Query(Action action)
        {
            if (Broken) throw new IOException("accounted relay is unavailable");
            byte[] request = new byte[56];
            "EXA1"u8.CopyTo(request);
            request[4] = (byte)action;
            if (extended) request[5] = 1;
            BinaryPrimitives.WriteUInt64LittleEndian(request.AsSpan(8), checked(++seq));
            Encoding.ASCII.GetBytes(id, request.AsSpan(16, 32));
            BinaryPrimitives.WriteUInt64LittleEndian(request.AsSpan(48), group);
            byte[] reply = await Exchange(request, stop);
            if (reply.Length != (extended ? 88 : 80) || !reply.AsSpan(0, 48).SequenceEqual(request.AsSpan(0, 48))) throw Bad();
            ulong found = BinaryPrimitives.ReadUInt64LittleEndian(reply.AsSpan(48));
            uint status = BinaryPrimitives.ReadUInt32LittleEndian(reply.AsSpan(56));
            uint flags = BinaryPrimitives.ReadUInt32LittleEndian(reply.AsSpan(60));
            ulong cpu = BinaryPrimitives.ReadUInt64LittleEndian(reply.AsSpan(64));
            ulong memory = BinaryPrimitives.ReadUInt64LittleEndian(reply.AsSpan(72));
            ulong instructions = extended ? BinaryPrimitives.ReadUInt64LittleEndian(reply.AsSpan(80)) : 0;
            if (found == 0 || (group != 0 && found != group) || (flags & ~(extended ? 63u : 31u)) != 0 ||
                ((flags & 1) == 0 && cpu != 0) || ((flags & 2) == 0 && memory != 0) ||
                ((flags & 32) == 0 && instructions != 0) || instructions == ulong.MaxValue ||
                (flags & 24) == 24) throw Bad();
            group = found;
            var reading = new Reading(found, (flags & 1) == 0 ? null : cpu, (flags & 2) == 0 ? null : memory,
                (flags & 32) == 0 ? null : instructions, status, flags);
            if (action == Action.Prepare)
            {
                if (reading.Status != 0 || reading.Cpu == null || reading.Frozen || reading.Populated || reading.Retired) throw Bad();
                Metrics = EventBudgets.Cpu | (reading.Memory.HasValue ? EventBudgets.Memory : 0) |
                    (reading.Instructions.HasValue ? EventBudgets.Retired : 0);
            }
            Current = reading;
            return reading;
        }

        private IOException Bad() { Broken = true; return new IOException("invalid EXA1 cgroup confirmation"); }

        internal async Task<byte[]> Exchange(byte[] body, CancellationToken cancel)
        {
            if (Broken) throw new IOException("accounted relay is unavailable");
            try { return await GuestProcessChannel.Exchange(TransportCall, handle, body, cancel, ParkedMs); }
            catch (Exception e) when (Transport(e))
            {
                Console.Error.WriteLine($"[task-accounting] relay exchange failed: {e.GetType().Name}/{e.Message}");
                Broken = true;
                throw; // A partially sent frame cannot be retried on the same stream.
            }
        }

        public bool Apply(string action)
        {
            Action code = action switch { "pause" => Action.Pause, "resume" => Action.Resume, _ => Action.Kill };
            try
            {
                Reading answer = Query(code).GetAwaiter().GetResult();
                bool confirmed = answer.Status == 0 && (code switch
                {
                    Action.Pause => answer.Frozen && answer.Populated,
                    Action.Resume => !answer.Frozen && answer.Populated,
                    _ => !answer.Populated,
                });
                Failed |= !confirmed;
                return confirmed;
            }
            catch (Exception e) when (Transport(e)) { Failed = true; return false; }
        }
    }

    static bool Transport(Exception e) => e is IOException or TimeoutException or OperationCanceledException or FormatException or UnauthorizedAccessException;
    static Outcome Error(int code) => new(code, "");
    static Outcome Ok(object value) => new(0, Convert.ToBase64String(EventWire.Bytes(value)));
    static string Encode(ReadOnlySpan<byte> data) => Convert.ToBase64String(data);

    async Task<int> Capabilities(CancellationToken cancel)
    {
        if (Volatile.Read(ref capabilities) != 0) return capabilities;
        await probe.WaitAsync(cancel);
        try
        {
            if (capabilities != 0) return capabilities;
            lock (gate)
            {
                if (checkpoint) throw new IOException("task capability probe conflicts with checkpoint");
                capabilityProbing = true;
            }
            if (!machineAllowed()) return 0;
            var reply = await guest(new("process-open", "EXE1", CapabilityProbeV2, 3), cancel);
            bool extended = reply.Exit != 22; // A legacy EXA1 agent rejects the unknown probe with EINVAL.
            if (!extended) reply = await guest(new("process-open", "EXE1", CapabilityProbe, 3), cancel);
            if (reply.Exit == EventWire.Conflict) throw new IOException("task capability probe interrupted by machine state");
            if (reply.Exit != 0) return 0;
            byte[] b = Convert.FromBase64String(reply.Base64);
            int known = extended ? 0x23 : 3;
            if (b.Length != 8 || !b.AsSpan(0, 4).SequenceEqual(extended ? "EXA2"u8 : "EXA1"u8) ||
                (b[4] & ~known) != 0 || (b[4] & 1) == 0 || b.AsSpan(5).IndexOfAnyExcept((byte)0) != -1) return 0;
            int available = EventBudgets.Cpu | ((b[4] & 2) != 0 ? EventBudgets.Memory : 0) |
                ((b[4] & 0x20) != 0 ? EventBudgets.Retired : 0);
            Volatile.Write(ref capabilities, available);
            return available;
        }
        finally
        {
            lock (gate) capabilityProbing = false;
            probe.Release();
        }
    }

    Task<Outcome> OpenRelay(string id, CancellationToken cancel) =>
        guest(new("process-open", "EXE1", Encode(Encoding.ASCII.GetBytes(id)), 3), cancel);

    static string RelayHandle(byte[] descriptor)
    {
        if (descriptor.Length != 24) throw new IOException("invalid EXA1 descriptor");
        return Convert.ToHexStringLower(descriptor.AsSpan(0, 16));
    }

    async Task CloseRelay(string handle)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(stop);
        limit.CancelAfter(1500);
        try { _ = await guest(new("stream-close", handle, "", 2), limit.Token); }
        catch (Exception e) when (Transport(e)) { /* The relay and then the agent reap the pinned cgroup. */ }
    }

    Slot? Acquire(string task, int metrics, bool create)
    {
        lock (gate)
        {
            if (checkpoint) return null;
            if (!tasks.TryGetValue(task, out Slot? slot))
            {
                if (!create) return null;
                if (tasks.Count == MaxScopes)
                {
                    var evict = tasks.Values.Where(s => s.Users == 0 && s.Active == null && !s.HasPolicy && !s.Unconfirmed)
                        .MinBy(s => s.Used);
                    if (evict == null) return null;
                    tasks.Remove(evict.TaskId);
                }
                tasks.Add(task, slot = new(runId, task, metrics));
            }
            slot.Users++;
            slot.Used = Environment.TickCount64;
            return slot;
        }
    }

    void Release(Slot slot) { lock (gate) slot.Users--; }
    internal bool HasAdmissions { get { lock (gate) return capabilityProbing || admitted.Count != 0 || deferred != 0 || tasks.Values.Any(x => x.Unconfirmed); } }
    internal IDisposable Checkpoint()
    {
        lock (gate)
        {
            if (checkpoint || capabilityProbing || admitted.Count != 0 || tasks.Values.Any(x => x.Users != 0 || x.HasPolicy || x.Unconfirmed))
                throw new IOException("live capture conflicts with task accounting");
            checkpoint = true;
            return new Guard(this);
        }
    }
    sealed class Guard(TaskAccounting owner) : IDisposable
    {
        public void Dispose() { lock (owner.gate) owner.checkpoint = false; }
    }

    internal async Task<Outcome> Command(EventCommand cmd, CancellationToken cancel)
    {
        if (!EventWire.Correlation(cmd.Task)) return Error(EventWire.Invalid);
        try
        {
            // Clearing an absent policy is NotFound, even on an activation
            // that has yet to negotiate (or cannot negotiate) task metrics.
            int metrics = cmd.Operation == "budget.clear" ? Volatile.Read(ref capabilities) : await Capabilities(cancel);
            if (metrics == 0) return Error(cmd.Operation == "budget.clear" ? EventWire.NotFound : EventWire.Unsupported);
            var slot = Acquire(cmd.Task!, metrics, create: cmd.Operation == "budget.set");
            if (slot == null) return Error(cmd.Operation is "metrics.get" or "budget.get" or "budget.clear"
                ? EventWire.NotFound : EventWire.Conflict);
            try
            {
                cancel.ThrowIfCancellationRequested();
                if (cmd.Operation == "budget.get") return slot.Policy ?? Error(EventWire.NotFound);
                await slot.Serial.WaitAsync(cancel);
                try
                {
                    if (slot.Unconfirmed && cmd.Operation is "budget.set" or "budget.resume") return Error(EventWire.Conflict);
                    if (cmd.Operation == "metrics.get" && slot.Active == null && slot.Final is { } final) return Ok(final);
                    if (slot.Active is {Launched: true, Bound: true} a && machineAllowed() &&
                        cmd.Operation is "budget.set" or "budget.resume" or "metrics.get") await Refresh(a);
                    if (cmd.Operation == "budget.resume" && !machineAllowed()) return Error(EventWire.Conflict);
                    var answer = slot.Budgets.Request(cmd);
                    if (answer.Status == 0 && cmd.Operation is "budget.set" or "budget.clear" or "budget.resume")
                        slot.PublishPolicy();
                    Drain(slot);
                    return answer.Status == 0 ? Ok(answer.Value!.Value) : Error(answer.Status);
                }
                finally { slot.Serial.Release(); }
            }
            finally { Release(slot); }
        }
        catch (Exception e) when (Transport(e)) { return Error(EventWire.Conflict); }
    }

    internal sealed record OpenRequest(string TaskId, string ExecutionId);
    internal async Task<Outcome> Open(OpenRequest request, CancellationToken cancel)
    {
        if (!EventWire.Correlation(request.TaskId) || !EventWire.Correlation(request.ExecutionId)) return Error(EventWire.Invalid);
        if (!machineAllowed()) return Error(EventWire.Conflict);
        int metrics;
        try { metrics = await Capabilities(cancel); }
        catch (Exception e) when (Transport(e)) { return Error(EventWire.Conflict); }
        if (metrics == 0) return Error(EventWire.Unsupported);
        var slot = Acquire(request.TaskId, metrics, create: true);
        if (slot == null) return Error(EventWire.Conflict);
        try
        {
            await slot.Serial.WaitAsync(cancel);
            try
            {
                if (slot.Active != null || slot.Unconfirmed || !machineAllowed()) return Error(EventWire.Conflict);
                var a = new Admission(slot, request.ExecutionId);
                lock (gate) { slot.Active = a; admitted.Add(a.Id, a); }
                bool prepared = false;
                try
                {
                    var opened = await OpenRelay(a.Id, cancel);
                    if (opened.Exit != 0) return Error(opened.Exit is 22 or 95 ? EventWire.Unsupported : EventWire.Conflict);
                    byte[] descriptor = Convert.FromBase64String(opened.Base64);
                    string handle = RelayHandle(descriptor);
                    a.Handle = handle;
                    if (!descriptor.AsSpan(16).SequenceEqual("EXA1\0\0\0\0"u8)) return Error(EventWire.Unsupported);
                    a.Meter = new(guest, a.Id, handle, (metrics & EventBudgets.Retired) != 0, stop);
                    await a.Meter.Query(Action.Prepare);
                    a.Client = Environment.TickCount64;
                    prepared = true;
                    _ = Task.Run(() => Monitor(a));
                    return Ok(new { accountingId = a.Id });
                }
                finally { if (!prepared) await Close(a); }
            }
            finally { slot.Serial.Release(); }
        }
        finally { Release(slot); }
    }

    internal async Task<Outcome> Step(string id, byte[] body, bool close, CancellationToken cancel)
    {
        Admission? a;
        lock (gate) admitted.TryGetValue(id, out a);
        if (a == null) return Error(EventWire.NotFound);
        var slot = a.Slot;
        await slot.Serial.WaitAsync(cancel);
        try
        {
            if (slot.Active != a) return Error(EventWire.NotFound);
            if (close) { await Close(a); return Ok(new { }); }
            if (a.Meter!.Failed || a.Meter.Broken) { await Close(a); return Error(EventWire.Conflict); }
            if (a.Launched && (body.Length is < 10 or > MaxStep || body[0] > 5)) return Error(EventWire.Invalid);
            if (!machineAllowed())
            {
                if (a.Launched && a.Bound && machineParked?.Invoke() == true)
                {
                    a.Client = Environment.TickCount64;
                    return Error(ParkedBeforeSend);
                }
                if (!machineAllowed()) return Error(EventWire.Conflict);
            }
            a.Client = Environment.TickCount64;
            if (!a.Launched)
            {
                if (body.Length is < 17 or > MaxLaunch || !body.AsSpan(4, 4).SequenceEqual("EXA1"u8)) return Error(EventWire.Invalid);
                int status = slot.Budgets.BindTask(slot.TaskId, a.Id, a.Meter, requireFresh: true);
                if (status != 0) { await Close(a); return Error(status); }
                slot.Final = null;
                a.Bound = true;
                if (slot.HasPolicy) slot.PublishPolicy();
            }
            byte[] reply = await a.Meter.Exchange(body, cancel);
            a.Client = Environment.TickCount64;
            bool launching = !a.Launched;
            a.Launched = true;
            if (launching)
            {
                if (reply.Length != 1 || reply[0] is not (0 or 126 or 127)) throw new IOException("invalid EXA1 execution confirmation");
                if (reply[0] == 0 && continuation != null)
                {
                    a.Meter.TransportCall = continuation;
                    a.Meter.ParkedMs = parkedMs;
                }
                a.NextSample = Environment.TickCount64 + 100;
            }
            else if (reply.Length < 12) throw new IOException("invalid EXA1 execution result");
            if ((launching && reply[0] != 0) || (!launching && BinaryPrimitives.ReadInt16LittleEndian(reply.AsSpan(6)) >= 0))
                await Seal(a);
            return new(0, Encode(reply));
        }
        catch (Exception e) when (Transport(e)) { await Close(a); return Error(EventWire.Conflict); }
        finally { slot.Serial.Release(); }
    }

    async Task Monitor(Admission a)
    {
        try
        {
            while (!stop.IsCancellationRequested)
            {
                await Task.Delay(50, stop);
                var slot = a.Slot;
                if (!await slot.Serial.WaitAsync(0, stop)) continue;
                try
                {
                    if (slot.Active != a) return;
                    long now = Environment.TickCount64;
                    if (now - a.Client >= LeaseMs || a.Meter!.Failed) { await Close(a); return; }
                    if (!a.Launched || !a.Bound || now < a.NextSample || !machineAllowed()) continue;
                    a.NextSample = now + 100;
                    await Refresh(a);
                    if (a.Meter.Current.Retired) await Seal(a);
                    else { slot.Budgets.Tick(); Drain(slot); }
                    if (a.Meter.Failed || a.Meter.Broken) { await Close(a); return; }
                }
                catch (Exception e) when (Transport(e)) { await Close(a); return; }
                finally { slot.Serial.Release(); }
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { loss(); }
    }

    static async Task Refresh(Admission a)
    {
        try
        {
            if ((await a.Meter!.Query(Action.Sample)).Status != 0) a.Meter.Current = default;
        }
        catch (Exception e) when (Transport(e)) { a.Meter!.Current = default; }
    }
    void Drain(Slot slot)
    {
        while (slot.Budgets.TakeReport() is { } next) report(next);
    }

    async Task Seal(Admission a)
    {
        if (!a.Bound) return;
        Reading final = a.Meter!.Current;
        if (!final.Retired) final = await a.Meter.Query(Action.Retire);
        if (final.Status != 0 || !final.Retired || final.Populated) throw new IOException("guest task retirement was not confirmed");
        a.Bound = false;
        var slot = a.Slot;
        var (sample, at) = slot.Budgets.RetireTask(slot.TaskId, a.Id, sample: true);
        if (slot.HasPolicy) slot.PublishPolicy();
        slot.Final = sample;
        Drain(slot);
        if (sample is { } value)
        {
            if (at <= Environment.TickCount64) report(new(runId, "0", "meter.sample", value));
            else if (Interlocked.Increment(ref deferred) <= MaxScopes) _ = FinalReport(value, at);
            else { Interlocked.Decrement(ref deferred); loss(); }
        }
        else loss();
    }

    async Task FinalReport(JsonElement value, long at)
    {
        try
        {
            await Task.Delay((int)Math.Clamp(at - Environment.TickCount64, 0, 1000), stop);
            report(new(runId, "0", "meter.sample", value));
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { loss(); }
        finally { Interlocked.Decrement(ref deferred); }
    }

    async Task Close(Admission a)
    {
        var slot = a.Slot;
        try
        {
            if (a.Bound) await Seal(a);
            else if (!a.Launched && a.Meter is { } m && m.Current.Group != 0)
            {
                var retired = await m.Query(Action.Retire);
                if (retired.Status != 0 || !retired.Retired) throw new IOException("guest prepared cgroup was not retired");
            }
        }
        catch (Exception e) when (Transport(e))
        {
            if (a.Bound)
            {
                _ = slot.Budgets.RetireTask(slot.TaskId, a.Id);
                a.Bound = false;
                if (slot.HasPolicy) slot.PublishPolicy();
            }
            slot.Unconfirmed = true;
            loss();
        }
        finally
        {
            if (a.Handle is { } handle) await CloseRelay(handle);
            lock (gate) { admitted.Remove(a.Id); slot.Active = null; }
        }
    }
}
