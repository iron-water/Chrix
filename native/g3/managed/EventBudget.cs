// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text.Json;

namespace Chrix.Devices;

// A source is a resource owner (vCPU accounting or a trusted task group), not a
// guest diagnostic stream. Characteristic support is checked at policy admission;
// absent/regressed samples after admission are an enforcement condition.
internal interface IEventMeter
{
    int Metrics { get; }
    bool Supports(string action);
    ulong?[] Sample();
    bool Apply(string action);
}

internal sealed class EventBudgets(string runId, IEventMeter? machine, int taskMetrics = 0,
    bool taskPause = false, bool taskTerminate = false, long? activationTick = null)
{
    internal static readonly string[] Metrics = ["cpuTimeNs", "retiredInstructions", "memoryBytes", "diskWriteBytes", "networkRxBytes", "networkTxBytes"];
    internal const int Cpu = 1, Retired = 2, Memory = 4, Disk = 8, Rx = 16, Tx = 32;
    static readonly int MaxScopes = 64;
    sealed class Policy(ulong revision, Dictionary<string, ulong> limits, string action)
    {
        internal ulong Revision = revision;
        internal readonly Dictionary<string, ulong> Limits = limits;
        internal readonly string Action = action;
        internal bool Triggered;
    }
    sealed class Scope(string? task, string? id, IEventMeter? source)
    {
        internal readonly string? Task = task;
        internal string? Id = id;
        internal long Start = Environment.TickCount64, LastReport = -1_000_000;
        internal ulong Revision;
        internal IEventMeter? Source = source;
        internal bool Paused, Faulted;
        internal Policy? Policy;
        internal readonly ulong?[] Last = new ulong?[Metrics.Length];
        internal readonly ulong?[] Values = new ulong?[Metrics.Length];
    }
    readonly Scope vm = new(null, null, machine) { Start = activationTick ?? Environment.TickCount64 };
    readonly Dictionary<string, Scope> tasks = new(StringComparer.Ordinal);
    readonly object gate = new();
    readonly Queue<OwnerReport> outbox = new(EventWire.OwnerReports);
    ulong seq;
    long next;
    bool checkpoint;

    internal bool WorkAdmitted => (ControlState & EventWire.AdmissionDenied) == 0;
    internal byte ControlState
    {
        get
        {
            lock (gate)
                return (byte)((vm.Paused ? EventWire.Paused : 0) |
                    (vm.Paused || vm.Faulted || checkpoint ? EventWire.AdmissionDenied : 0));
        }
    }
    internal IDisposable EnterCheckpoint()
    {
        lock (gate)
        {
            if (checkpoint || vm.Policy != null || vm.Paused || vm.Faulted || tasks.Values.Any(x => x.Source != null || x.Policy != null))
                throw new IOException("live capture conflicts with resource accounting");
            checkpoint = true;
            return new CheckpointGuard(this);
        }
    }
    sealed class CheckpointGuard(EventBudgets owner) : IDisposable
    {
        public void Dispose() { lock (owner.gate) owner.checkpoint = false; }
    }

    internal OwnerReport? TakeReport() { lock (gate) return outbox.Count == 0 ? null : outbox.Dequeue(); }
    internal ulong Watermark { get { lock (gate) return seq; } }

    void Report(string kind, JsonElement data)
    {
        if (seq == ulong.MaxValue) return; // decisions remain in force, never wrap or reuse an ID
        string n = EventWire.U64(++seq);
        if (outbox.Count < EventWire.OwnerReports) outbox.Enqueue(new OwnerReport(runId, n, kind, data));
    }

    static int Metric(string name) => Array.IndexOf(Metrics, name);
    static string ScopeKind(Scope scope) => scope.Task == null ? "machine" : "task";
    static string Next(ulong revision) => EventWire.U64(revision);
    static bool Bump(Scope scope)
    {
        if (scope.Revision == ulong.MaxValue) return false;
        scope.Revision++;
        return true;
    }

    static Dictionary<string, string> Counters(Scope scope)
    {
        var counters = new Dictionary<string, string>(Metrics.Length, StringComparer.Ordinal);
        for (int i = 0; i < Metrics.Length; i++)
            if (scope.Values[i] is ulong value) counters.Add(Metrics[i], EventWire.U64(value));
        return counters;
    }

    static JsonElement SampleData(Scope scope, Dictionary<string, string> counters, long now) => EventWire.Value(new
    {
        scope = ScopeKind(scope), taskId = scope.Task, accountingId = scope.Id,
        elapsedMs = EventWire.U64((ulong)Math.Max(0, now - scope.Start)), counters,
    });

    void Update(Scope scope)
    {
        ulong?[]? values;
        try { values = scope.Source?.Sample(); }
        catch (Exception e) when (e is IOException or InvalidDataException or OverflowException or InvalidOperationException or UnauthorizedAccessException) { values = null; }
        for (int i = 0; i < Metrics.Length; i++)
        {
            ulong? v = values is { Length: 6 } && (scope.Source!.Metrics & (1 << i)) != 0 ? values[i] : null;
            if (i != 2 && v is ulong n && scope.Last[i] is ulong last && n < last) v = null;
            scope.Values[i] = v;
            if (v != null) scope.Last[i] = v;
        }
    }

    static (int Metric, ulong? Observed) Violation(Scope scope, Policy policy)
    {
        int unavailable = -1;
        for (int i = 0; i < Metrics.Length; i++)
        {
            if (!policy.Limits.TryGetValue(Metrics[i], out ulong limit)) continue;
            if (scope.Values[i] is ulong value)
            {
                if (value > limit) return (i, value);
            }
            else if (unavailable < 0) unavailable = i;
        }
        return (unavailable, null);
    }

    bool Act(Scope scope, string action)
    {
        try { return scope.Source?.Apply(action) == true; }
        catch (Exception e) when (e is IOException or InvalidDataException or InvalidOperationException or UnauthorizedAccessException or TimeoutException) { return false; }
    }

    void Enforce(Scope scope, long now, bool sample)
    {
        if (scope.Source == null) return;
        Update(scope);
        if (scope.Policy is { Triggered: false } p && Violation(scope, p) is var (i, observed) && i >= 0)
        {
            p.Triggered = true;
            bool applied = p.Action == "pause" && scope.Paused || Act(scope, p.Action);
            string outcome = applied ? "applied" : "failed";
            string metric = Metrics[i];
            scope.Paused |= applied && p.Action == "pause";
            scope.Faulted = !applied;
            if (observed is ulong n)
                Report("budget.exceeded", EventWire.Value(new
                {
                    scope = ScopeKind(scope), taskId = scope.Task, accountingId = scope.Id,
                    budgetRevision = Next(p.Revision), metric, limit = EventWire.U64(p.Limits[metric]), observed = EventWire.U64(n),
                    action = p.Action, outcome,
                }));
            else Report("budget.unavailable", EventWire.Value(new
            {
                scope = ScopeKind(scope), taskId = scope.Task, accountingId = scope.Id,
                budgetRevision = Next(p.Revision), metric, action = p.Action, outcome,
            }));
        }
        if (!sample || now - scope.LastReport < 1000) return;
        var counters = Counters(scope);
        if (counters.Count == 0) return;
        scope.LastReport = now;
        Report("meter.sample", SampleData(scope, counters, now));
    }

    internal void Tick()
    {
        lock (gate)
        {
            long now = Environment.TickCount64;
            if (now < next) return;
            next = now + 50;
            Enforce(vm, now, true);
            foreach (var scope in tasks.Values) Enforce(scope, now, true);
        }
    }

    // Reused only for a real, independently enforced relay task group. Refuse a
    // budgeted task if direct execution or the guest runtime cannot bind its group.
    internal int AdmitTask(string task, IEventMeter source, out string? accountingId)
    {
        string id = Guid.NewGuid().ToString("N");
        int status = BindTask(task, id, source);
        accountingId = status == 0 ? id : null;
        return status;
    }

    internal int BindTask(string task, string accountingId, IEventMeter source, bool requireFresh = false)
    {
        if (taskMetrics == 0) return EventWire.Unsupported;
        if (!EventWire.Correlation(task) || !EventWire.Opaque(accountingId)) return EventWire.Invalid;
        lock (gate)
        {
            if (vm.Paused || vm.Faulted || checkpoint) return EventWire.Conflict;
            if (!tasks.TryGetValue(task, out var scope))
            {
                if (tasks.Count >= MaxScopes) return EventWire.Conflict;
                tasks.Add(task, scope = new(task, null, null));
            }
            if (scope.Source != null) return EventWire.Conflict;
            if (scope.Policy is { } p)
            {
                if (!Admissible(source, p.Limits, p.Action)) return EventWire.Unsupported;
                if (requireFresh)
                {
                    var sample = source.Sample();
                    foreach (var (name, limit) in p.Limits)
                    {
                        if (sample[Metric(name)] is not ulong value) return EventWire.Unsupported;
                        if (value > limit) return EventWire.Conflict;
                    }
                }
                if (!Bump(scope)) return EventWire.Conflict;
                p.Revision = scope.Revision;
                p.Triggered = false;
            }
            scope.Source = source;
            scope.Start = Environment.TickCount64;
            scope.LastReport = scope.Start - 1000;
            scope.Paused = scope.Faulted = false;
            Array.Clear(scope.Last); Array.Clear(scope.Values);
            scope.Id = accountingId;
            return 0;
        }
    }

    internal (JsonElement? Final, long PublishAt) RetireTask(string task, string accountingId, bool sample = false)
    {
        lock (gate)
        {
            if (!tasks.TryGetValue(task, out var scope) || scope.Id != accountingId) return default;
            long now = Environment.TickCount64;
            JsonElement? final = null;
            if (sample)
            {
                Update(scope);
                var counters = Counters(scope);
                if (counters.Count != 0) final = SampleData(scope, counters, now);
            }
            scope.Source = null; scope.Id = null; scope.Paused = scope.Faulted = false;
            if (scope.Policy == null) tasks.Remove(task);
            return (final, Math.Max(now, scope.LastReport + 1000));
        }
    }

    static bool SupportsLimits(int mask, Dictionary<string, ulong> limits) => limits.Keys.All(metric => (mask & (1 << Metric(metric))) != 0);
    static bool Admissible(IEventMeter source, Dictionary<string, ulong> limits, string action) => source.Supports(action) && SupportsLimits(source.Metrics, limits);

    internal EventAck Request(EventCommand request)
    {
        EventAck Fail(int code) => new(request.Id, code);
        EventAck Result(object payload) => new(request.Id, 0, EventWire.Value(payload));
        bool task = request.Task != null;
        if (task && !EventWire.Correlation(request.Task)) return Fail(EventWire.Invalid);
        if (task && taskMetrics == 0) return Fail(EventWire.Unsupported);
        lock (gate)
        {
            var scope = task ? tasks.GetValueOrDefault(request.Task!) : vm;
            var old = scope?.Policy;
            switch (request.Operation)
            {
                case "metrics.get":
                    if (scope?.Source == null) return Fail(EventWire.NotFound);
                    Enforce(scope, Environment.TickCount64, false);
                    var counters = Counters(scope);
                    return counters.Count == 0 ? Fail(EventWire.Unsupported) : Result(SampleData(scope, counters, Environment.TickCount64));
                case "budget.set":
                    if (checkpoint) return Fail(EventWire.Conflict);
                    if (request.Limits is not { Count: >= 1 and <= 6 } || request.Action is not ("pause" or "terminate")) return Fail(EventWire.Invalid);
                    var limits = new Dictionary<string, ulong>(StringComparer.Ordinal);
                    foreach (var (metric, value) in request.Limits)
                    {
                        if (Metric(metric) < 0 || !EventWire.TryU64(value, out var n) || n == 0) return Fail(EventWire.Invalid);
                        limits.Add(metric, n);
                    }
                    if (scope?.Source is { } bound)
                    {
                        if (!Admissible(bound, limits, request.Action)) return Fail(EventWire.Unsupported);
                        Update(scope);
                        if (limits.Keys.Any(key => scope.Values[Metric(key)] == null)) return Fail(EventWire.Unsupported);
                    }
                    else if (!task || !SupportsLimits(taskMetrics, limits) || !(request.Action == "pause" ? taskPause : taskTerminate))
                        return Fail(EventWire.Unsupported);
                    if (scope == null)
                    {
                        if (tasks.Count == MaxScopes) return Fail(EventWire.Conflict);
                        tasks.Add(request.Task!, scope = new(request.Task, null, null));
                    }
                    if (!Bump(scope)) return Fail(EventWire.Conflict);
                    scope.Policy = new(scope.Revision, limits, request.Action);
                    scope.Faulted = false; // explicit, validated re-admission; never resumes a paused scope
                    Enforce(scope, Environment.TickCount64, false);
                    return Result(Description(scope, scope.Policy));
                case "budget.get":
                    return old == null ? Fail(EventWire.NotFound) : Result(Description(scope!, old));
                case "budget.clear":
                    if (old == null) return Fail(EventWire.NotFound);
                    scope!.Policy = null;
                    if (scope.Task != null && scope.Source == null) tasks.Remove(scope.Task);
                    return Result(new { removed = true });
                case "budget.resume":
                    if (scope?.Source == null || !scope.Paused || !scope.Source.Supports("resume")) return Fail(EventWire.Conflict);
                    Update(scope);
                    if (scope.Values.All(value => value == null) || old != null && Violation(scope, old).Metric >= 0 ||
                        scope.Revision == ulong.MaxValue) return Fail(EventWire.Conflict);
                    if (!Act(scope, "resume")) return Fail(EventWire.Conflict);
                    _ = Bump(scope);
                    if (old != null) { old.Revision = scope.Revision; old.Triggered = false; }
                    scope.Paused = scope.Faulted = false;
                    return Result(new { resumed = true });
                default: return Fail(EventWire.Unsupported);
            }
        }
    }

    static object Description(Scope scope, Policy p) => new
    {
        scope = ScopeKind(scope), taskId = scope.Task, accountingId = scope.Id,
        budgetRevision = Next(p.Revision), limits = p.Limits.ToDictionary(x => x.Key, x => EventWire.U64(x.Value), StringComparer.Ordinal),
        action = p.Action,
    };
}