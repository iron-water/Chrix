// SPDX-License-Identifier: GPL-2.0-or-later
using System.Globalization;
using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Chrix.Devices;

namespace Chrix.Product;

// One chrixd journal for lifecycle records and typed telemetry from the bound owner.
internal static class Lifecycle
{
    const int RingCapacity = 4096, ByteCapacity = 8 * 1024 * 1024, ItemLimit = 2048;
    const int PerConnection = 4, TotalSubscriptions = 64, DefaultPage = 32;
    const long RetentionMs = 3_600_000;
    const int InvalidParams = -32602, NotFound = -32004, Conflict = -32005;
    const int RunCacheLimit = 4096;
    static readonly JsonSerializerOptions Json = new() { DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull };
    static readonly JsonElement Empty = JsonSerializer.SerializeToElement(new { });

    // This lock serializes cursor changes, append/read, subscription registration and one-frame
    // delivery reservations. Neither broker I/O nor pipe writes (nor a wait on either) run under it.
    static readonly object Gate = new();
    static readonly Entry[] Ring = new Entry[RingCapacity];
    static readonly Dictionary<string, SubscriberConnection> Owners = new(StringComparer.Ordinal);
    static readonly Dictionary<string, RetentionPolicy> Retentions = new(StringComparer.Ordinal);
    static readonly Timer Expiry = new(OnExpiry, null, Timeout.Infinite, Timeout.Infinite);
    static string epoch = NewId();
    static ulong floor, head;
    static int journalBytes, subscriptions;
    static long? armedExpiry;

    static readonly object RunGate = new();
    static readonly Dictionary<string, RunEntry> Runs = new(StringComparer.Ordinal);

    enum Audience { Lifecycle, Kernel, Owner }
    readonly record struct RetentionPolicy(string InstanceId, long Duration);
    readonly record struct Entry(string Name, string? InstanceId, string Kind, Audience Audience,
        JsonElement Item, int Bytes, long AppendedAt, long ExpiresAt);
    readonly record struct Position(string Epoch, ulong Seq)
    {
        internal object Wire() => new { epoch = Epoch, seq = Seq.ToString(CultureInfo.InvariantCulture) };
    }
    sealed record Filter(string? Name, HashSet<string>? Kinds, bool Kernel, bool Owner)
    {
        internal bool Includes(Entry entry) => (Name == null || entry.Name == Name) && (entry.Audience switch
        {
            Audience.Kernel => Kernel && (entry.Kind == "stream.gap" || Kinds == null || Kinds.Contains(entry.Kind)),
            Audience.Owner => Owner && (entry.Kind == "stream.gap" || Kinds == null || Kinds.Contains(entry.Kind)),
            _ => Kinds == null || Kinds.Contains(entry.Kind),
        });
    }
    sealed class Subscription(Filter filter, Position position)
    {
        internal readonly string Id = NewId();
        internal readonly Filter Filter = filter;
        internal Position Position = position;
        internal bool Ready;
    }
    sealed class SubscriberConnection(string id, Func<string, object, Task> notify)
    {
        internal readonly string Id = id;
        internal readonly Func<string, object, Task> Notify = notify;
        internal readonly List<Subscription> Items = [];
        internal bool Closed, PumpStarted;
        internal int Pick;
        internal Subscription? InFlight;
        internal TaskCompletionSource? Idle, Drain;

        internal void WakeLocked()
        {
            var signal = Idle;
            Idle = null;
            signal?.TrySetResult();
        }
    }
    sealed class RunEntry(Instance instance, string? stableOwnerRunId)
    {
        internal readonly Lazy<string> Id = stableOwnerRunId == null
            ? new(() => ReadBrokerRunId(instance))
            : new(stableOwnerRunId);
        internal bool Retired;
        internal int Readers;
    }

    internal static Task<object> Handle(RpcCall call) => call.Method switch
    {
        "events.subscribe" => Task.FromResult(Subscribe(call)),
        "events.unsubscribe" => Unsubscribe(call),
        "events.query" => Task.FromResult(Query(call)),
        _ => throw new RpcFault(-32601, "unknown events method")
    };

    static string NewId() => Guid.NewGuid().ToString("N");
    static long WallTimeMs() => Math.Max(0, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
    static int Slot(ulong seq) => (int)((seq - 1) % RingCapacity);
    static Position HeadLocked() => new(epoch, head);

    static Position? ReadAfter(RpcCall call)
    {
        if (!call.Has("after")) return null;
        var value = call.Params.GetProperty("after");
        if (!ulong.TryParse(value.GetProperty("seq").GetString(), NumberStyles.None, CultureInfo.InvariantCulture, out ulong seq))
            throw new RpcFault(InvalidParams, "invalid event cursor");
        return new Position(value.GetProperty("epoch").GetString()!, seq);
    }

    static Filter ReadFilter(RpcCall call)
    {
        var kinds = call.Has("kinds")
            ? call.Params.GetProperty("kinds").EnumerateArray().Select(x => x.GetString()!).ToHashSet(StringComparer.Ordinal)
            : null;
        return new Filter(call.Has("name") ? call.Name : null, kinds,
            call.Capabilities.Contains("kernelEvents") && (kinds == null || kinds.Any(k => k.StartsWith("kernel.", StringComparison.Ordinal))),
            call.Capabilities.Contains("resourceBudgets") && (kinds == null || kinds.Overlaps(["meter.sample", "budget.exceeded", "budget.unavailable"])));
    }

    static void CheckAfterLocked(Position? after)
    {
        if (after is { } p && p.Epoch == epoch && p.Seq > head)
            throw new RpcFault(InvalidParams, "event cursor is beyond the head");
    }

    static object Query(RpcCall call)
    {
        var after = ReadAfter(call);
        var filter = ReadFilter(call);
        int limit = call.Int("limit", DefaultPage);
        lock (Gate)
        {
            TrimLocked(Environment.TickCount64);
            CheckAfterLocked(after);
            var position = after ?? new Position(epoch, floor);
            var items = new List<JsonElement>(limit);
            while (items.Count < limit && ReadNextLocked(filter, ref position) is { } item)
                items.Add(item);
            return new { items, next = position.Wire(), head = HeadLocked().Wire(), hasMore = position.Seq < head };
        }
    }

    static object Subscribe(RpcCall call)
    {
        var after = ReadAfter(call);
        var filter = ReadFilter(call);
        SubscriberConnection owner;
        Subscription subscription;
        Position current;
        bool register;
        lock (Gate)
        {
            call.Cancellation.ThrowIfCancellationRequested();
            TrimLocked(Environment.TickCount64);
            CheckAfterLocked(after);
            current = HeadLocked();
            register = !Owners.TryGetValue(call.ConnectionId, out var existing);
            owner = existing ?? new SubscriberConnection(call.ConnectionId, call.NotifyAsync);
            if (subscriptions >= TotalSubscriptions || owner.Items.Count >= PerConnection)
                throw new RpcFault(Conflict, "event subscription limit reached");
            if (register) Owners.Add(owner.Id, owner);
            subscription = new Subscription(filter, after ?? current);
            subscriptions++;
            owner.Items.Add(subscription);
        }
        if (register) call.OnDisconnect(() => Disconnect(owner));
        call.AfterReply(() => Activate(owner, subscription));
        return new { subscriptionId = subscription.Id, head = current.Wire() };
    }

    static void Activate(SubscriberConnection owner, Subscription subscription)
    {
        lock (Gate)
        {
            if (owner.Closed || !owner.Items.Contains(subscription)) return;
            subscription.Ready = true;
            if (!owner.PumpStarted)
            {
                owner.PumpStarted = true;
                _ = Task.Run(() => Pump(owner));
            }
            owner.WakeLocked();
        }
    }

    static async Task<object> Unsubscribe(RpcCall call)
    {
        string id = call.Str("subscriptionId");
        Task? drain = null;
        lock (Gate)
        {
            if (!Owners.TryGetValue(call.ConnectionId, out var owner))
                throw new RpcFault(NotFound, "event subscription not found on this connection");
            int index = owner.Items.FindIndex(item => item.Id == id);
            if (index < 0) throw new RpcFault(NotFound, "event subscription not found on this connection");
            var subscription = owner.Items[index];
            owner.Items.RemoveAt(index);
            subscriptions--;
            // A reservation made before removal can still be writing. An ACK must follow that frame,
            // not just its enqueue. NotifyAsync completes only after write, with the transport deadline.
            if (ReferenceEquals(owner.InFlight, subscription))
                drain = (owner.Drain ??= new(TaskCreationOptions.RunContinuationsAsynchronously)).Task;
        }
        if (drain != null) await drain.WaitAsync(call.Cancellation).ConfigureAwait(false);
        return Empty;
    }

    static void Disconnect(SubscriberConnection owner)
    {
        lock (Gate)
        {
            if (owner.Closed) return;
            owner.Closed = true;
            Owners.Remove(owner.Id);
            subscriptions -= owner.Items.Count;
            owner.Items.Clear();
            owner.WakeLocked();
        }
    }

    static async Task Pump(SubscriberConnection owner)
    {
        try
        {
            while (true)
            {
                JsonElement item = default;
                string? subscriptionId = null;
                Task? idle = null;
                lock (Gate)
                {
                    if (owner.Closed) return;
                    TrimLocked(Environment.TickCount64);
                    int count = owner.Items.Count;
                    for (int i = 0; i < count; i++)
                    {
                        int index = (owner.Pick + i) % count;
                        var next = owner.Items[index];
                        if (!next.Ready || ReadNextLocked(next.Filter, ref next.Position) is not { } selected)
                            continue;
                        owner.Pick = (index + 1) % count;
                        owner.InFlight = next;
                        subscriptionId = next.Id;
                        item = selected;
                        break;
                    }
                    if (subscriptionId == null)
                        idle = (owner.Idle ??= new(TaskCreationOptions.RunContinuationsAsynchronously)).Task;
                }
                if (idle != null)
                {
                    await idle.ConfigureAwait(false);
                    continue;
                }
                try { await owner.Notify("events.item", new { subscriptionId, item }).ConfigureAwait(false); }
                finally
                {
                    lock (Gate)
                    {
                        owner.InFlight = null;
                        owner.Drain?.TrySetResult();
                        owner.Drain = null;
                    }
                }
            }
        }
        catch (Exception e) when (e is IOException or OperationCanceledException or InvalidOperationException or RpcFault)
        {
            // RpcConnection aborts its transport on a failed or timed-out write; no notification retry.
        }
        finally { Disconnect(owner); }
    }

    static JsonElement? ReadNextLocked(Filter filter, ref Position position)
    {
        // Gaps are positions, not journal entries. Advance once before serving the retained suffix.
        string? reason = position.Epoch != epoch ? "epochChanged" : position.Seq < floor ? "retention" : null;
        if (reason != null)
        {
            position = new Position(epoch, floor);
            return JsonSerializer.SerializeToElement(new
            {
                cursor = position.Wire(), timeUnixMs = WallTimeMs(),
                kind = "stream.gap", data = new { reason }
            });
        }
        while (position.Seq < head)
        {
            position = new Position(epoch, position.Seq + 1);
            var entry = Ring[Slot(position.Seq)];
            if (filter.Includes(entry)) return entry.Item;
        }
        return null;
    }

    static void DropFirstLocked()
    {
        int slot = Slot(++floor);
        journalBytes -= Ring[slot].Bytes;
        Ring[slot] = default;
    }

    static void ArmExpiryLocked(long now, long? until)
    {
        if (armedExpiry == until) return;
        armedExpiry = until;
        Expiry.Change(until is long due ? Math.Max(1, due - now) : Timeout.Infinite, Timeout.Infinite);
    }

    static void TrimLocked(long now, bool changed = false)
    {
        if (!changed && (armedExpiry == null || armedExpiry > now)) return;
        ulong expired = floor;
        for (ulong seq = floor; seq < head; seq++)
            if (Ring[Slot(seq + 1)].ExpiresAt <= now) expired = seq + 1;
        while (floor < expired) DropFirstLocked();
        long? earliest = null;
        for (ulong seq = floor; seq < head; seq++)
        {
            long next = Ring[Slot(seq + 1)].ExpiresAt;
            if (earliest == null || next < earliest) earliest = next;
        }
        ArmExpiryLocked(now, earliest);
    }

    static void OnExpiry(object? _)
    {
        lock (Gate)
        {
            armedExpiry = null;
            TrimLocked(Environment.TickCount64, changed: true);
        }
    }

    internal static void SetRetention(Instance instance, int seconds)
    {
        if (seconds is < 1 or > 86400) throw EventWire.InvalidFrame();
        lock (Gate)
        {
            long now = Environment.TickCount64;
            TrimLocked(now);
            var policy = new RetentionPolicy(instance.Id, seconds * 1000L);
            if (Retentions.TryGetValue(instance.Name, out var previous) && previous == policy) return;
            Retentions[instance.Name] = policy;
            for (ulong seq = floor; seq < head; seq++)
            {
                ref var entry = ref Ring[Slot(seq + 1)];
                if (entry.InstanceId == instance.Id) entry = entry with { ExpiresAt = entry.AppendedAt + policy.Duration };
            }
            TrimLocked(now, changed: true);
            foreach (var owner in Owners.Values) owner.WakeLocked();
        }
    }

    internal static void ForgetRetention(Instance instance)
    {
        lock (Gate)
            if (Retentions.TryGetValue(instance.Name, out var policy) && policy.InstanceId == instance.Id)
                Retentions.Remove(instance.Name);
    }

    internal static void Emit(string kind, string name, object data, string? runId = null)
    {
        if (!MachineName(name) || Project(kind, data, runId) is not { } payload)
        {
            // Mutations are already committed here; don't reclassify their results as a failure
            // or put untrusted input in the journal / exception / diagnostic channel.
            Console.Error.WriteLine("[chrixd] Invalid lifecycle event discarded.");
            return;
        }
        Append(Audience.Lifecycle, kind, name, runId, payload);
    }

    internal static void PublishKernel(string name, string runId, uint cpu, string revision, KernelRecord row)
    {
        var (kind, data) = row.Public(cpu, revision);
        Append(Audience.Kernel, kind, name, runId, data);
    }

    internal static void PublishReport(string name, string runId, OwnerReport report)
    {
        if (report.RunId != runId || !Telemetry.ValidReport(report)) return;
        var data = report.Data;
        string Read(string key) => data.GetProperty(key).GetString()!;
        string scope = Read("scope");
        string? taskId = scope == "task" ? Read("taskId") : null;
        string? accountingId = scope == "task" ? Read("accountingId") : null;
        object payload = report.Kind switch
        {
            "meter.sample" => new { scope, taskId, accountingId, elapsedMs = Read("elapsedMs"),
                counters = data.GetProperty("counters").EnumerateObject().ToDictionary(x => x.Name, x => x.Value.GetString()!) },
            "budget.exceeded" => new { scope, taskId, accountingId, budgetRevision = Read("budgetRevision"), metric = Read("metric"),
                limit = Read("limit"), observed = Read("observed"), action = Read("action"), outcome = Read("outcome") },
            _ => new { scope, taskId, accountingId, budgetRevision = Read("budgetRevision"), metric = Read("metric"),
                action = Read("action"), outcome = Read("outcome") },
        };
        Append(Audience.Owner, report.Kind, name, runId, payload);
    }

    internal static void PublishSourceGap(string name, string runId, uint cpu, string revision, ulong? lost) =>
        Append(Audience.Kernel, "stream.gap", name, runId, new
        { reason = "sourceLoss", vcpuId = cpu, captureRevision = revision, lost = lost is ulong n ? EventWire.U64(n) : null });

    internal static void PublishOwnerGap(string name, string runId, ulong? lost) =>
        Append(Audience.Owner, "stream.gap", name, runId, new
        { reason = "ownerLoss", lost = lost is ulong n ? EventWire.U64(n) : null });

    static void Append(Audience audience, string kind, string name, string? runId, object payload)
    {
        lock (Gate)
        {
            long now = Environment.TickCount64;
            TrimLocked(now);
            if (head == ulong.MaxValue)
            {
                Array.Clear(Ring);
                epoch = NewId();
                floor = head = 0;
                journalBytes = 0;
                ArmExpiryLocked(now, null);
            }
            var position = new Position(epoch, head + 1);
            var item = JsonSerializer.SerializeToElement(new
            {
                cursor = position.Wire(), timeUnixMs = WallTimeMs(),
                kind, name, runId, data = payload
            }, Json);
            int bytes = Encoding.UTF8.GetByteCount(item.GetRawText());
            if (bytes > ItemLimit) return; // Whitelisted lifecycle shapes are smaller than the limit.
            bool droppedExpiry = false;
            while (head - floor >= RingCapacity || journalBytes + bytes > ByteCapacity)
            {
                droppedExpiry |= Ring[Slot(floor + 1)].ExpiresAt == armedExpiry;
                DropFirstLocked();
            }
            bool configured = Retentions.TryGetValue(name, out var policy);
            long expires = now + (configured ? policy.Duration : RetentionMs);
            Ring[Slot(position.Seq)] = new Entry(name, configured ? policy.InstanceId : null, kind, audience, item, bytes, now, expires);
            head = position.Seq;
            journalBytes += bytes;
            if (droppedExpiry) TrimLocked(now, changed: true);
            else if (armedExpiry == null || expires < armedExpiry) ArmExpiryLocked(now, expires);
            foreach (var owner in Owners.Values)
                if (owner.Items.Count != 0) owner.WakeLocked();
        }
    }

    // Read only the typed scalar fields that the frozen schema permits; never serialize arbitrary caller data.
    static object? Field(object data, string name) => data.GetType().GetProperty(name, BindingFlags.Instance | BindingFlags.Public)?.GetValue(data);
    static object? Project(string kind, object data, string? runId)
    {
        bool running = kind is "machine.started" or "machine.paused" or "machine.resumed" or "machine.stopped" or "machine.failed"
            or "exec.started" or "exec.exited" or "exec.lost";
        if (running ? !IsRunId(runId) : runId != null) return null;
        switch (kind)
        {
            case "machine.created": case "machine.configured": case "machine.deleted":
            case "machine.started": case "machine.paused": case "machine.resumed": case "machine.stopped": case "machine.failed":
                return Empty;
            case "snapshot.created": case "snapshot.dropped":
                return Field(data, "tag") is string tag && MachineName(tag) ? new { tag } : null;
            case "snapshot.forked": case "snapshot.restored":
            {
                if (Field(data, "target") is not string target || !MachineName(target)) return null;
                var tagValue = Field(data, "tag");
                if (tagValue == null && kind == "snapshot.forked") return new { target };
                return tagValue is string branchTag && MachineName(branchTag) ? new { target, tag = branchTag } : null;
            }
            case "exec.started": case "exec.exited": case "exec.lost":
            {
                if (Field(data, "executionId") is not string executionId || !Correlation(executionId)) return null;
                var suppliedTaskId = Field(data, "taskId");
                string? taskId = suppliedTaskId as string;
                if (suppliedTaskId != null && (taskId == null || !Correlation(taskId))) return null;
                return kind != "exec.exited" ? new { executionId, taskId }
                    : Field(data, "exit") is int exit && exit is >= 0 and <= 255 ? new { executionId, taskId, exit } : null;
            }
            default: return null;
        }
    }

    static bool MachineName(string value)
    {
        if (value.Length is < 1 or > 40 || value[0] is < 'a' or > 'z' ||
            value is "con" or "prn" or "aux" or "nul") return false;
        if (value.Length == 4 && value[3] is >= '1' and <= '9' &&
            (value.StartsWith("com", StringComparison.Ordinal) || value.StartsWith("lpt", StringComparison.Ordinal))) return false;
        foreach (char c in value)
            if (c is not (>= 'a' and <= 'z' or >= '0' and <= '9' or '-')) return false;
        return true;
    }

    static bool Correlation(string value)
    {
        if (value.Length is < 1 or > 128 || !char.IsAsciiLetterOrDigit(value[0])) return false;
        foreach (char c in value)
            if (!char.IsAsciiLetterOrDigit(c) && c is not ('_' or '.' or '-')) return false;
        return true;
    }

    static bool IsRunId(string? value)
    {
        if (value is not { Length: 32 }) return false;
        bool nonzero = false;
        foreach (char c in value)
        {
            if (c is not (>= '0' and <= '9' or >= 'a' and <= 'f')) return false;
            nonzero |= c != '0';
        }
        return nonzero;
    }

    // Call after real readiness. An ID already confirmed by the trusted owner can seed the cache
    // without a second broker request; it must be the same activation ID recoverable on a cache miss.
    internal static string BeginRun(Instance instance, string? stableOwnerRunId = null)
    {
        if (stableOwnerRunId != null && !IsRunId(stableOwnerRunId))
            throw new RpcFault(-32603, "invalid owner run identity");
        return ResolveRun(instance, begin: true, stableOwnerRunId: stableOwnerRunId);
    }

    // On daemon restart the first RunId reconstructs the cache through the instance-bound broker pipe.
    internal static string RunId(Instance instance) => ResolveRun(instance, begin: false);
    internal static void EndRun(Instance instance, string? runId = null)
    {
        lock (RunGate)
        {
            if (Runs.TryGetValue(instance.Id, out var entry) &&
                (runId == null || entry.Id.IsValueCreated && entry.Id.Value == runId))
            {
                entry.Retired = true;
                Runs.Remove(instance.Id);
            }
        }
    }

    static string ResolveRun(Instance instance, bool begin, string? stableOwnerRunId = null)
    {
        RunEntry entry;
        lock (RunGate)
        {
            if (begin && Runs.Remove(instance.Id, out var old)) old.Retired = true;
            if (!Runs.TryGetValue(instance.Id, out entry!))
            {
                if (Runs.Count == RunCacheLimit)
                {
                    string? evict = Runs.FirstOrDefault(x => x.Value.Readers == 0).Key;
                    if (evict == null) throw new RpcFault(Conflict, "broker identity cache is busy");
                    Runs.Remove(evict);
                }
                Runs.Add(instance.Id, entry = new RunEntry(instance, stableOwnerRunId));
            }
            entry.Readers++;
        }
        try
        {
            string id = entry.Id.Value;
            lock (RunGate)
                if (entry.Retired) throw new RpcFault(Conflict, "machine run has changed");
            return id;
        }
        catch
        {
            lock (RunGate)
                if (Runs.TryGetValue(instance.Id, out var current) && ReferenceEquals(entry, current)) Runs.Remove(instance.Id);
            throw;
        }
        finally { lock (RunGate) entry.Readers--; }
    }

    static string ReadBrokerRunId(Instance instance)
    {
        Outcome response;
        try
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            response = Workspace.Call(instance.Name, new Operation("daemon-run-id", "run-id", Timeout: 1),
                deadline.Token, expectedId: instance.Id);
        }
        catch (Exception e) when (e is IOException or TimeoutException or OperationCanceledException or UnauthorizedAccessException or JsonException)
        {
            throw new RpcFault(Conflict, "machine run identity is unavailable");
        }
        Span<byte> bytes = stackalloc byte[32];
        if (response.Exit == 0 && response.Base64 is { Length: 44 } encoded &&
            Convert.TryFromBase64String(encoded, bytes, out int written) && written == bytes.Length)
        {
            string id = Encoding.ASCII.GetString(bytes);
            if (IsRunId(id)) return id;
        }
        throw new RpcFault(-32603, "invalid broker run identity");
    }
}
