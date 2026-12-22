// SPDX-License-Identifier: GPL-2.0-or-later
// Targeted deterministic component checks; not guest or service conformance.
using System.Buffers.Binary;
using System.Text.Json;
using Chrix.Devices;
using Chrix.Product;

internal static class Checks
{
    const string RunId = "11111111111111111111111111111111";
    const string InstanceId = "22222222222222222222222222222222";
    static int assertions;
    static void Need(bool yes, string evidence)
    {
        if (!yes) throw new Exception(evidence);
        assertions++;
    }
    static void Bad(Action action, string evidence)
    {
        try { action(); }
        catch (InvalidDataException) { assertions++; return; }
        throw new Exception(evidence);
    }
    static byte[] Packet(ulong first, ulong through, ulong seq, byte kind = 1, int index = 0)
    {
        byte[] bytes = new byte[80];
        "CHRXEVT1"u8.CopyTo(bytes);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(8), 1);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(10), 48);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(12), 32);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(14), 1);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(24), 2);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(32), first);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(40), through);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(48), seq);
        bytes[56] = kind;
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(60), 7);
        if (kind == 2)
        {
            BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(64), (ushort)index);
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(72), 13);
        }
        else if (kind == 3) { bytes[57] = 6; bytes[58] = 1; }
        return bytes;
    }
    static void Wire()
    {
        var native = EventWire.NativePolicy(new(true, ["/", "/work", "/work/out"], "2"));
        Need(native.Length == 2080 && native[8] == 1 && native[9] == 3, "policy ABI");
        foreach (string p in new[] { "relative", "/bad\\name", "/a//b", "/a/../b", "/a/", "/a\0b", "/" + new string('好', 100), "/\uD800" })
            Bad(() => EventWire.Prefixes([p]), "invalid prefix accepted");
        Bad(() => EventWire.Prefixes(["/a", "/a"]), "duplicate prefix");
        var p1 = Packet(1, 1, 1);
        var p2 = Packet(2, 5, 3, 2, 1);
        Need(KernelBatch.TryParse(p1, 1, 2, 2, out var b1), "valid exec");
        Need(KernelBatch.TryParse(p2, 1, 2, 2, out var b2), "valid fileWrite");
        var marks = new KernelWatermark();
        Need(marks.Advance(b1!, out var lost) == 1 && lost == 0, "first watermark");
        Need(marks.Advance(b2!, out lost) == 1 && lost == 3, "watermark counts dropped attempts");
        Need(marks.Advance(b2!, out lost) == 0 && lost == 0, "duplicate");
        Need(marks.Advance(b2! with { Through = 6 }, out lost) == -1 && lost == 0, "partial overlap");
        Need(marks.MarkUnknown(0) && !marks.MarkUnknown(0), "unknown coalesces per source");
        Need(!KernelBatch.TryParse(p2, 1, 3, 2, out _), "old revision");
        Need(!KernelBatch.TryParse(p2, 1, 2, 1, out _), "prefix out of range");
        Need(!KernelBatch.TryParse(p1.AsSpan(..^1), 1, 2, 0, out _), "truncated");
        p1[67] = 1;
        Need(!KernelBatch.TryParse(p1, 1, 2, 0, out _), "nonzero reserved bytes");
        Need(KernelBatch.TryParse(Packet(6, 6, 6, 3), 1, 2, 2, out var b3), "valid IPv6 connection");
        var (kind, data) = b3!.Records[0].Public(0, "2");
        var json = EventWire.Value(data);
        Need(kind == "kernel.connect" && json.GetProperty("family").GetString() == "ipv6" && json.EnumerateObject().Count() == 5, "scalar-only projection");
    }
    sealed class Meter : IEventMeter
    {
        internal ulong? Cpu = 10, Disk = 1;
        internal int Pauses, Resumes;
        internal bool Succeed = true;
        public int Metrics => EventBudgets.Cpu | EventBudgets.Disk;
        public bool Supports(string action) => action is "pause" or "resume";
        public ulong?[] Sample() => [Cpu, null, null, Disk, null, null];
        public bool Apply(string action)
        {
            if (action == "pause") Pauses++;
            else if (action == "resume") Resumes++;
            return Succeed && Supports(action);
        }
    }
    static EventCommand Cmd(string op, string? task = null) => new(1, op, task);
    static EventCommand Set(string metric, string limit) => new(1, "budget.set", Limits: new() { [metric] = limit }, Action: "pause");
    static void Budgets()
    {
        var src = new Meter();
        var budgets = new EventBudgets(RunId, src);
        using (budgets.EnterCheckpoint())
            Need(!budgets.WorkAdmitted && budgets.Request(Set("cpuTimeNs", "10")).Status == EventWire.Conflict, "checkpoint exclusion");
        Need(budgets.Request(Set("memoryBytes", "10")).Status == EventWire.Unsupported, "unmetered memory rejected");
        Need(budgets.Request(Set("cpuTimeNs", "10") with { Action = "terminate" }).Status == EventWire.Unsupported, "unsupported action rejected");
        Need(budgets.Request(Set("cpuTimeNs", "10") with { Task = "job" }).Status == EventWire.Unsupported, "detached task rejected");
        Need(budgets.Request(Set("cpuTimeNs", "10")).Status == 0 && src.Pauses == 0, "exactly at threshold");
        try { using var ignored = budgets.EnterCheckpoint(); throw new Exception("active budget checkpoint accepted"); }
        catch (IOException) { assertions++; }
        src.Cpu = 11;
        Need(budgets.Request(Cmd("metrics.get")).Status == 0 && src.Pauses == 1 && !budgets.WorkAdmitted, "apply before reporting");
        _ = budgets.Request(Cmd("metrics.get"));
        var report = budgets.TakeReport();
        Need(src.Pauses == 1 && report?.Kind == "budget.exceeded" && Telemetry.ValidReport(report!) && budgets.TakeReport() == null, "one action per revision");
        Need(budgets.Request(Cmd("budget.resume")).Status == EventWire.Conflict && src.Resumes == 0, "must re-admit");
        Need(budgets.Request(Cmd("budget.clear")).Status == 0 && !budgets.WorkAdmitted, "clear still paused");
        Need(budgets.Request(Cmd("budget.clear")).Status == EventWire.NotFound && !budgets.WorkAdmitted, "missing budget cannot return a removal receipt");
        Need(budgets.Request(Cmd("budget.resume")).Status == 0 && src.Resumes == 1 && budgets.WorkAdmitted, "explicit resume");
        Need(budgets.Request(Set("cpuTimeNs", "20")).Status == 0, "replace budget");
        src.Cpu = null;
        _ = budgets.Request(Cmd("metrics.get"));
        var lost = budgets.TakeReport();
        Need(lost?.Kind == "budget.unavailable" && !lost.Data.TryGetProperty("observed", out _) && !budgets.WorkAdmitted, "lost counter fails closed");
        var failed = new Meter { Succeed = false };
        var x = new EventBudgets(RunId, failed);
        Need(x.Request(Set("cpuTimeNs", "1")).Status == 0 && x.ControlState == EventWire.AdmissionDenied, "failed action does not report paused");
        Need(x.TakeReport()?.Data.GetProperty("outcome").GetString() == "failed", "truthful outcome");
    }
    static async Task Broker()
    {
        var instance = new Instance("demo", InstanceId);
        var cfg = CaptureSettings.Read(instance);
        Need(!cfg.Capture.Enabled && cfg.Capture.WritePrefixes.Length == 0 && cfg.RetentionSeconds == 3600, "default disabled");
        var defaultBroker = new TelemetryBroker(instance, RunId, 1);
        _ = defaultBroker.Worker(EventWire.Hello, [1, 1, EventWire.CaptureSupport | EventWire.BudgetSupport]);
        Need((await defaultBroker.Control(new("p7-info", RunId), default)).Exit == EventWire.Conflict, "Hello alone is not ready");
        _ = defaultBroker.Worker(EventWire.Poll, [0]);
        var first = await defaultBroker.Control(new("p7-drain", RunId), default);
        Need(first.Exit == 0 && EventWire.Read<EventDelivery>(Convert.FromBase64String(first.Base64)).CaptureRevision == null,
            "capture-disabled initial delivery round trips before configuration");
        cfg.With(new(true, ["/work"], 100)).Save(instance);
        var broker = new TelemetryBroker(instance, RunId, 1);
        var hello = EventWire.Read<EventHello>(broker.Worker(EventWire.Hello, [1, 1, EventWire.CaptureSupport | EventWire.BudgetSupport]));
        Need(hello.RunId == RunId && hello.Capture.CaptureRevision == "2", "worker bound to exact run");
        Need(!broker.FinalDrained && !broker.WorkAdmitted, "hello is not an admission");
        _ = broker.Worker(EventWire.Poll, [0]);
        Need(broker.WorkAdmitted, "active broker confirmed");
        for (ulong seq = 1; seq <= 30; seq++) _ = broker.Worker(EventWire.Batch, Packet(seq, seq, seq));
        var sample = new OwnerReport(RunId, "1", "meter.sample",
            EventWire.Value(new { scope = "machine", elapsedMs = "1", counters = new { cpuTimeNs = "100" } }));
        _ = broker.Worker(EventWire.Report, EventWire.Bytes(sample));
        async Task<EventDelivery> Drain(string? ack = null)
        {
            var reply = await broker.Control(new("p7-drain", RunId, ack == null ? null : Convert.ToBase64String(EventWire.Bytes(ack))), default);
            Need(reply.Exit == 0, "broker drain accepted");
            return EventWire.Read<EventDelivery>(Convert.FromBase64String(reply.Base64));
        }
        var one = await Drain();
        Need(one.Batches.Length == EventWire.BrokerBatches && one.RetentionSeconds == 100, "bounded broker batches");
        Need((await Drain()).DeliveryId == one.DeliveryId, "unacknowledged delivery retained");
        _ = broker.Worker(EventWire.Poll, [EventWire.Paused | EventWire.AdmissionDenied]);
        Need(broker.BudgetPaused && !broker.WorkAdmitted, "control state outside report ring");
        byte[] end = new byte[28];
        BinaryPrimitives.WriteUInt64LittleEndian(end, 1);
        BinaryPrimitives.WriteUInt64LittleEndian(end.AsSpan(12), 2);
        BinaryPrimitives.WriteUInt64LittleEndian(end.AsSpan(20), 29);
        Bad(() => broker.Worker(EventWire.End, end), "terminal regression rejected without closing the run");
        BinaryPrimitives.WriteUInt64LittleEndian(end.AsSpan(20), 30);
        _ = broker.Worker(EventWire.End, end);
        var last = await Drain(one.DeliveryId);
        Need(last.Ended && last.Batches.Length == 0 && last.Loss.Any(x => x.Reason == "sourceLoss" && x.Through == "30") &&
            !broker.FinalDrained, "terminal watermark captured");
        Need(last.AcknowledgedOwner == "1" && last.AcknowledgedSources?.Single() == new EventSourceBase(0, "2", "24"),
            "drain rebind seeds previously acknowledged owner and kernel positions");
        var ackResult = await broker.Control(new("p7-ack", RunId, Convert.ToBase64String(EventWire.Bytes(last.DeliveryId))), default);
        Need(ackResult.Exit == 0 && broker.FinalDrained, "terminal drain acknowledged");
        Need((await broker.Control(new("p7-drain", InstanceId), default)).Exit == EventWire.Conflict, "wrong run rejected");
    }
    internal static async Task Main(string[] args)
    {
        Workspace.Root = Path.GetFullPath(args.Single());
        Directory.CreateDirectory(Workspace.Root);
        File.Delete(Path.Combine(Workspace.Root, "event-capture.json"));
        Wire(); Budgets(); await Broker();
        foreach (string op in new[] { "replay.record", "replay.stop", "replay.start", "replay.list", "replay.drop" })
        {
            try { _ = await Telemetry.Handle(new RpcCall(op)); }
            catch (RpcFault fault) when (fault.Code == EventWire.Unsupported) { assertions++; continue; }
            throw new Exception("unavailable replay accepted");
        }
        Console.WriteLine($"P7: {assertions} wire, budget, broker and replay-rejection assertions passed (component only)");
    }
}
