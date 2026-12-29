// SPDX-License-Identifier: GPL-2.0-or-later
using System.Diagnostics;
using System.Text.Json;

namespace Chrix.Product;

// Opt in on a foreground daemon and collect its stderr and the existing broker
// logs. No new control message, persisted field or CLI result property. Windows
// QPC is shared across processes: align nested/overlapping spans, don't add them.
internal sealed class LiveTiming : IDisposable
{
    static readonly bool Enabled = Environment.GetEnvironmentVariable("CHRIX_LIVE_TIMING") == "1";
    internal static LiveTiming? Start(string operation) => Enabled ? new(operation, Stopwatch.GetTimestamp()) : null;

    // Only the synchronous launcher call stack contributes nested spans. Do
    // not flow the batch to unrelated tasks or other simultaneous forks. The
    // live session retains its own reference until the first usable status.
    [ThreadStatic] static Batch? current;
    internal static Batch? Collect() => Enabled && current == null ? current = new Batch() : null;

    internal sealed class Batch : IDisposable
    {
        readonly List<object> pending = [];
        internal void Add(object record) { lock (pending) pending.Add(record); }
        internal void Flush()
        {
            object[] snapshot;
            lock (pending)
            {
                if (pending.Count == 0) return;
                snapshot = pending.ToArray();
                pending.Clear();
            }
            Emit(snapshot);
        }
        public void Dispose() { current = null; Flush(); }
    }

    readonly record struct Phase(string name, double ms, long endTicks);
    readonly record struct ProbeSample(int round, string kind, double atMs, double ms, bool? exitZero);
    readonly string operation;
    readonly long startTicks;
    readonly Batch? batch = current;
    readonly List<Phase> phases = [];
    readonly List<ProbeSample> probes = [];
    long cursor, waitTicks;
    int rounds;

    LiveTiming(string operation, long start)
    {
        this.operation = operation;
        startTicks = cursor = start;
    }

    static double Ms(long ticks) => Math.Round(ticks * 1000.0 / Stopwatch.Frequency, 3);

    // Only completed phases get a name. On early exit tailMs includes the
    // unfinished phase. Callers pass literal labels, never a request or result.
    internal void Step(string name)
    {
        long now = Stopwatch.GetTimestamp();
        phases.Add(new(name, Ms(now - cursor), now));
        cursor = now;
    }

    internal void Round() => ++rounds;
    internal long Timestamp => Stopwatch.GetTimestamp();
    internal void Waited(long since) => waitTicks += Stopwatch.GetTimestamp() - since;
    internal void Probe(string kind, long since, bool? exitZero) =>
        probes.Add(new(rounds, kind, Ms(since - startTicks), Ms(Stopwatch.GetTimestamp() - since), exitZero));

    public void Dispose()
    {
        long endTicks = Stopwatch.GetTimestamp();
        var record = new {
            operation, startTicks, endTicks, frequency = Stopwatch.Frequency, elapsedMs = Ms(endTicks - startTicks),
            phases, tailMs = Ms(endTicks - cursor), rounds, waitMs = Ms(waitTicks), probeCount = probes.Count, probes
        };
        if (batch != null) batch.Add(record);
        else Emit([record]);
    }

    internal void Flush() => batch?.Flush();

    static void Emit(object[] records)
    {
        try
        {
            long begin = Stopwatch.GetTimestamp();
            string data = JsonSerializer.Serialize(records);
            long serialized = Stopwatch.GetTimestamp();
            Console.Error.WriteLine("[live-timing] " + data);
            // Measure the first write too; this numeric footer is not recursive.
            long written = Stopwatch.GetTimestamp();
            Console.Error.WriteLine(FormattableString.Invariant($"[live-timing-io] {begin} {serialized} {written}"));
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException or UnauthorizedAccessException) { }
    }
}
