// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Chrix.Devices;

// Instantiated once per activation (never restored from a hot bank). Registration,
// retired steps, and final CPU samples come from the real owning vCPU threads.
internal sealed class WorkerEventMeter(int cpus, bool calibratedRetired, bool canPark,
    Func<ulong?[]>? devices = null, int extraMetrics = 0) : IEventMeter, IDisposable
{
    const string Shim = "chrix-device-shim";
    [DllImport("kernel32.dll", ExactSpelling = true)] static extern nint GetCurrentThread();
    [DllImport("kernel32.dll", ExactSpelling = true)] static extern nint GetCurrentProcess();
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    static extern bool DuplicateHandle(nint process, nint source, nint target, out SafeFileHandle result, uint access, bool inherit, uint options);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    static extern bool GetThreadTimes(SafeFileHandle thread, out ulong start, out ulong exit, out ulong kernel, out ulong user);
    [DllImport(Shim, ExactSpelling = true)] static extern int g3_event_runtime();
    [DllImport(Shim, ExactSpelling = true)] static extern ulong g3_event_memory_bytes();
    [DllImport(Shim, ExactSpelling = true)] static extern int g3_event_enable_task_retired();
    [DllImport(Shim, ExactSpelling = true)] static extern int g3_event_pause(int suspend);
    [DllImport(Shim, ExactSpelling = true)] static extern uint g3_event_parked_mask();

    sealed class Counter
    {
        internal SafeFileHandle? Thread;
        internal ulong? Base, Final;
        internal ulong Retired;
        internal bool CountBad, Finished;
    }
    readonly Counter[] sources = Enumerable.Range(0, cpus).Select(_ => new Counter()).ToArray();
    internal readonly long ActivationTick = Environment.TickCount64;
    bool paused, parkReady;
    // 0 waiting for the first guest sample, -1 pre-gauge shim, 1 available.
    int memoryState;
    readonly object gate = new();
    public int Metrics => EventBudgets.Cpu | (calibratedRetired ? EventBudgets.Retired : 0) |
        (Volatile.Read(ref memoryState) == 1 ? EventBudgets.Memory : 0) | extraMetrics;
    public bool Supports(string action) => parkReady && action is ("pause" or "resume");
    internal bool Paused => Volatile.Read(ref paused);
    internal bool CanBudget => parkReady && Sample()[0].HasValue;
    internal void Initialize()
    {
        if (!canPark) return;
        try { parkReady = g3_event_runtime() == 1; }
        catch (EntryPointNotFoundException) { parkReady = false; }
        if (parkReady && calibratedRetired)
        {
            // Only vCPU 0 may enable the kernel's per-cgroup instruction source.
            // A separate guest probe verifies support before admitting a task.
            try { _ = g3_event_enable_task_retired(); }
            catch (EntryPointNotFoundException) { /* pre-extension shim */ }
        }
    }

    ulong? GuestMemory()
    {
        // The first vCPU rendezvous can precede allocator initialization. Probe
        // until Linux publishes a sample. Only the missing export is permanent.
        if (!parkReady || Volatile.Read(ref memoryState) < 0) return null;
        try
        {
            ulong bytes = g3_event_memory_bytes();
            if (bytes == ulong.MaxValue) return null;
            Volatile.Write(ref memoryState, 1);
            return bytes;
        }
        catch (EntryPointNotFoundException)
        {
            Volatile.Write(ref memoryState, -1);
            return null;
        }
    }

    static ulong? Times(SafeFileHandle thread) => GetThreadTimes(thread, out _, out _, out ulong kernel, out ulong user) &&
        user <= ulong.MaxValue - kernel ? user + kernel : null;

    internal void Enter(uint cpu)
    {
        if (cpu >= sources.Length) throw EventWire.InvalidFrame();
        lock (gate)
        {
            var r = sources[cpu];
            if (r.Thread != null || r.Finished) throw EventWire.InvalidFrame();
            nint process = GetCurrentProcess();
            if (!DuplicateHandle(process, GetCurrentThread(), process, out var thread, 0, false, 2))
            {
                thread?.Dispose(); r.Finished = true; return;
            }
            r.Thread = thread;
            r.Base = Times(thread);
        }
    }

    internal void RetireSteps(uint cpu, ulong count)
    {
        if (!calibratedRetired || cpu >= sources.Length) return;
        // A single writer for each row. No device, syscall or TCP callback can update it.
        var r = sources[cpu];
        if (count < Volatile.Read(ref r.Retired)) Volatile.Write(ref r.CountBad, true);
        else Volatile.Write(ref r.Retired, count);
    }

    internal void Exit(uint cpu)
    {
        if (cpu >= sources.Length) return;
        lock (gate)
        {
            var r = sources[cpu];
            if (r.Thread != null)
            {
                r.Final = Times(r.Thread); r.Thread.Dispose(); r.Thread = null;
            }
            r.Finished = true;
        }
    }

    public ulong?[] Sample()
    {
        ulong? total = 0, retired = calibratedRetired ? 0UL : null;
        lock (gate)
        {
            foreach (var r in sources)
            {
                ulong? end = r.Finished ? r.Final : r.Thread != null ? Times(r.Thread) : null;
                total = total is ulong sum && end is ulong e && r.Base is ulong b && e >= b &&
                    e - b <= ulong.MaxValue - sum ? sum + (e - b) : null;
                ulong steps = Volatile.Read(ref r.Retired);
                retired = r.Base != null && !Volatile.Read(ref r.CountBad) && retired is ulong prior &&
                    steps <= ulong.MaxValue - prior ? prior + steps : null;
            }
        }
        var values = devices?.Invoke() ?? new ulong?[6];
        if (values.Length != 6) throw EventWire.InvalidFrame();
        values[0] = total is ulong ticks && ticks <= ulong.MaxValue / 100 ? ticks * 100 : null;
        values[1] = retired;
        values[2] = GuestMemory();
        return values;
    }

    public bool Apply(string action)
    {
        if (!Supports(action)) return false;
        if (action == "resume")
        {
            if (!Paused || g3_event_pause(0) != 1) return false;
            Volatile.Write(ref paused, false);
            return true;
        }
        if (Paused) return true;
        if (g3_event_pause(1) != 1) return false;
        uint expected = (1u << cpus) - 1u;
        long deadline = Environment.TickCount64 + 2000;
        do
        {
            uint parked = g3_event_parked_mask();
            if (parked == expected) { Volatile.Write(ref paused, true); return true; }
            if (parked == uint.MaxValue) break;
            Thread.Sleep(1);
        } while (Environment.TickCount64 < deadline);
        _ = g3_event_pause(0); // do not strand only part of an SMP machine
        return false;
    }

    public void Dispose()
    {
        lock (gate)
        {
            foreach (var source in sources)
            {
                source.Thread?.Dispose();
                source.Thread = null;
                source.Finished = true;
            }
        }
    }
}

internal sealed class WorkerEvents(ResourceClient client, int cpus, WorkerEventMeter meter) : IDisposable
{
    const string Shim = "chrix-device-shim";
    [DllImport(Shim, ExactSpelling = true)] static extern int g3_events_present();
    [DllImport(Shim, ExactSpelling = true)] static extern int g3_event_configure(byte[] bytes, uint length);
    [DllImport(Shim, ExactSpelling = true)] static extern int g3_event_read([Out] byte[] bytes, uint length);
    [DllImport(Shim, ExactSpelling = true)] static extern int g3_event_warnings();
    [DllImport(Shim, ExactSpelling = true)] static extern int g3_event_terminal([Out] ulong[] words, uint count);
    readonly CancellationTokenSource stop = new(), stopMeter = new();
    Thread? transport, metering;
    internal WorkerEventMeter Meter => meter;
    internal EventBudgets? Budgets { get; private set; }
    bool capture, joined, meterSettled;
    int disposal;

    // Called on vCPU 0's CLR stack after the first (or restored) rendezvous,
    // only when the broker's exact resource session has negotiated P7.
    // Older paired kernels/shims can provide truthful meter counters without events.
    internal void Start()
    {
        meter.Initialize();
        try { capture = g3_events_present() == 1; }
        catch (EntryPointNotFoundException) { capture = false; }
        bool canBudget = meter.CanBudget;
        byte support = (byte)((capture ? EventWire.CaptureSupport : 0) | (canBudget ? EventWire.BudgetSupport : 0));
        var body = client.Call(EventWire.Hello, payload: [1, (byte)cpus, support]);
        var hello = EventWire.Read<EventHello>(body);
        if (hello.Protocol != 1 || hello.Cpus != cpus || !EventWire.Opaque(hello.RunId)) throw EventWire.InvalidFrame();
        if (capture)
        {
            var policy = EventWire.NativePolicy(hello.Capture);
            if (g3_event_configure(policy, (uint)policy.Length) != 0) throw EventWire.InvalidFrame();
        }
        else if (hello.Capture.Enabled) throw new IOException("registered kernel capture is unavailable");
        Budgets = new(hello.RunId, meter, activationTick: meter.ActivationTick);
        // Complete the initial admission exchange before publishing live readiness.
        if (client.Call(EventWire.Poll, payload: [Budgets.ControlState]).Length != 0) throw EventWire.InvalidFrame();
        if (canBudget)
        {
            metering = new Thread(() =>
            {
                while (!stopMeter.Token.WaitHandle.WaitOne(40)) Budgets.Tick();
            }) { IsBackground = true, Name = "chrix-meter" };
            metering.Start();
        }
        transport = new Thread(Exchange) { IsBackground = true, Name = "chrix-events" };
        transport.Start();
    }

    void Drain(byte[] buffer)
    {
        if (capture)
        {
            for (int i = 0; i < EventWire.NativeBatches; i++)
            {
                int size = g3_event_read(buffer, (uint)buffer.Length);
                if (size == 0) break;
                if (size < EventWire.HeaderBytes || size > buffer.Length) throw EventWire.InvalidFrame();
                _ = client.CallSpanBody(EventWire.Batch, buffer.AsSpan(0, size));
            }
            uint warn = (uint)g3_event_warnings();
            if (warn != 0)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(buffer, warn);
                _ = client.CallSpanBody(EventWire.Warn, buffer.AsSpan(0, 4));
            }
        }
        for (int i = 0; i < EventWire.OwnerReports && Budgets!.TakeReport() is { } report; i++)
        {
            byte[] raw = EventWire.Bytes(report);
            if (raw.Length > EventWire.ReportBytes) throw EventWire.InvalidFrame();
            _ = client.Call(EventWire.Report, payload: raw);
        }
    }

    void Exchange()
    {
        byte[] buffer = new byte[EventWire.BatchBytes];
        try
        {
            while (!stop.Token.WaitHandle.WaitOne(30))
            {
                Drain(buffer);
                byte[] bytes = client.Call(EventWire.Poll, payload: [Budgets!.ControlState]);
                if (bytes.Length == 0) continue;
                if (bytes.Length > 16 * 1024) throw EventWire.InvalidFrame();
                var command = EventWire.Read<EventCommand>(bytes);
                EventAck ack;
                if (command.Operation == "events.configure")
                {
                    if (!capture || command.Capture == null) ack = new(command.Id, EventWire.Unsupported);
                    else
                    {
                        byte[] policy = EventWire.NativePolicy(command.Capture);
                        int mask = g3_event_configure(policy, (uint)policy.Length);
                        ack = mask < 0 ? new(command.Id, EventWire.Conflict) : new(command.Id, 0, Uncertain: (uint)mask);
                    }
                }
                else ack = Budgets!.Request(command);
                _ = client.Call(EventWire.Ack, payload: EventWire.Bytes(ack with { State = Budgets!.ControlState }));
            }
            // The stopping worker has joined its vCPUs before Dispose. Drain the sealed
            // suffix and send the attempted owner watermark, not an assumed clean tail.
            Drain(buffer);
            BinaryPrimitives.WriteUInt64LittleEndian(buffer, Budgets!.Watermark);
            uint warn = capture ? (uint)g3_event_warnings() : 0;
            if (!meterSettled || !joined) warn |= EventWire.OwnerTailUncertain;
            ulong[] terminal = new ulong[1 + cpus];
            int size = 12;
            if (capture && joined && g3_event_terminal(terminal, (uint)terminal.Length) == 1)
            {
                foreach (ulong word in terminal)
                {
                    BinaryPrimitives.WriteUInt64LittleEndian(buffer.AsSpan(size), word);
                    size += 8;
                }
            }
            else if (capture) warn |= (1u << cpus) - 1u;
            BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(8), warn);
            _ = client.CallSpanBody(EventWire.End, buffer.AsSpan(0, size));
        }
        catch (Exception e) when (e is IOException or InvalidDataException or System.Text.Json.JsonException or ObjectDisposedException or OverflowException)
        { /* Broker declares uncertain tail; the separate meter continues to enforce admitted budgets. */ }
    }

    internal void Complete(bool allVcpusStopped)
    {
        joined = allVcpusStopped;
        Dispose();
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref disposal, 1) != 0) return;
        stopMeter.Cancel();
        meterSettled = metering == null || metering.Join(2500);
        if (meterSettled) stopMeter.Dispose();
        stop.Cancel();
        if (transport == null || transport.Join(2500)) stop.Dispose();
        meter.Dispose();
    }
}
