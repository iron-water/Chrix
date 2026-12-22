// SPDX-License-Identifier: GPL-2.0-or-later
// Deterministic protocol and timeout checks. task-parking.py covers the real transport.
using System.Buffers.Binary;
using System.Text.Json;
using Chrix.Devices;
using Chrix.Product;

internal static class ParkingChecks
{
    static int checks;
    static void Need(bool ok, string message)
    {
        if (!ok) throw new Exception(message);
        checks++;
    }

    static async Task Timers()
    {
        long parked = 8000;
        long now = Environment.TickCount64;
        var timer = new GuestProcessChannel.Deadline(now + GuestProcessChannel.TransferMs, () => parked);
        var frame = new GuestProcessChannel.Deadline(now + GuestProcessChannel.FrameMs, () => parked);
        var plain = new GuestProcessChannel.Deadline(now + GuestProcessChannel.FrameMs, null);
        Need(timer.Expires == now + 4500 && frame.Expires == now + 5000, "no historical credit");
        parked += 5500;
        Need(timer.Expires == now + 10000 && frame.Expires == now + 10500, "only confirmed pause added");
        Need(plain.Expires == now + 5000, "unaccounted and startup frames have no credit");
        parked += 8000;
        Need(timer.Expires >= now + 12000 && frame.Expires <= Environment.TickCount64 + 12000 &&
             timer.Expires <= Environment.TickCount64 + 12000, "12 second wall cap");
        parked = -1;
        Need(timer.Expires == now + 4500, "stale owner cannot renew");
        var invalid = new GuestProcessChannel.Deadline(now + 5000, () => parked);
        parked = 9000;
        Need(invalid.Expires == now + 5000, "stale admission cannot gain credit");

        var ready = new TaskCompletionSource<Outcome>(TaskCreationOptions.RunContinuationsAsynchronously);
        var wait = new GuestProcessChannel.Deadline(Environment.TickCount64 + 100, () => parked).Wait(ready.Task, default);
        parked += 1200;
        await Task.Delay(175);
        Need(!wait.IsCompleted, "wait survives original expiry");
        ready.SetResult(new(0, "ok"));
        Need((await wait).Base64 == "ok", "same pending reply");
        try
        {
            await new GuestProcessChannel.Deadline(Environment.TickCount64 + 25, () => parked)
                .Wait(new TaskCompletionSource<Outcome>().Task, default);
            throw new Exception("an active timeout must expire");
        }
        catch (TimeoutException) { checks++; }

        int pushes = 0;
        Task<Outcome> Fault(Operation op, CancellationToken cancel)
        {
            pushes++;
            parked += 20;
            return Task.FromException<Outcome>(new TimeoutException("upstream"));
        }
        try { await GuestProcessChannel.Exchange(Fault, "test", [1], default, () => parked); throw new Exception("fault missing"); }
        catch (TimeoutException e) when (e.Message == "upstream") { Need(pushes == 1, "failed transfer replayed"); }
        using var stop = new CancellationTokenSource();
        stop.Cancel();
        try { await GuestProcessChannel.Exchange(Fault, "test", [1], stop.Token, () => parked); throw new Exception("cancel missing"); }
        catch (OperationCanceledException) { Need(pushes == 1, "cancelled transfer sent"); }
        using var pendingStop = new CancellationTokenSource();
        var blocked = new TaskCompletionSource<Outcome>();
        var pending = GuestProcessChannel.Exchange((_, _) => blocked.Task, "test", [1], pendingStop.Token, () => parked);
        pendingStop.Cancel();
        try { await pending.WaitAsync(TimeSpan.FromSeconds(1)); throw new Exception("cancel missing"); }
        catch (OperationCanceledException) { checks++; }
    }

    // A transport double records each protocol write. It does not run a guest.
    static async Task Admission()
    {
        bool paused = false;
        int launches = 0, steps = 0;
        const string task = "active";
        using var stop = new CancellationTokenSource();
        var send = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var complete = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        async Task<Outcome> Deliver(Operation op, CancellationToken cancel, bool continuation)
        {
            if (op.Op == "stream-close") return new(0, "");
            if (op.Op == "process-open")
            {
                Need(!continuation && !paused, "open during pause");
                if (op.Base64 == TaskAccounting.CapabilityProbeV2)
                    return new(0, Convert.ToBase64String("EXA2\x01\0\0\0"u8));
                var info = new byte[24];
                "EXA1"u8.CopyTo(info.AsSpan(16));
                return new(0, Convert.ToBase64String(info));
            }
            byte[] request = Convert.FromBase64String(op.Base64!);
            byte[] body = request[8..];
            byte[] answer;
            if (body.Length == 56 && body.AsSpan(0, 4).SequenceEqual("EXA1"u8))
            {
                Need(continuation == (body[4] != 1), "prepare or sample routed to incorrect transport");
                answer = new byte[80];
                body.CopyTo(answer, 0);
                answer[48] = 7;
                answer[60] = body[4] switch { 1 => 1, 6 => 17, _ => 9 };
            }
            else if (body.Length == 17)
            {
                Need(!continuation && !paused, "launch on parked stream");
                launches++;
                answer = [0];
            }
            else
            {
                Need(continuation && body.Length == 10, "unexpected continuation");
                steps++;
                send.TrySetResult();
                await complete.Task.WaitAsync(cancel);
                answer = new byte[12]; // guest exit zero
            }
            byte[] packet = new byte[16 + answer.Length];
            BinaryPrimitives.WriteInt32LittleEndian(packet, request.Length - 4);
            BinaryPrimitives.WriteInt32LittleEndian(packet.AsSpan(12), answer.Length);
            answer.CopyTo(packet, 16);
            return new(0, Convert.ToBase64String(packet));
        }
        var owner = new TaskAccounting(Guid.NewGuid().ToString("N"), (op, ct) => Deliver(op, ct, false),
            () => !paused, _ => { }, () => throw new Exception("unexpected loss"), stop.Token,
            () => paused, () => 0, (op, ct) => Deliver(op, ct, true));
        var set = new EventCommand(1, "budget.set", task, Limits: new() { ["cpuTimeNs"] = "100" }, Action: "terminate");
        var get = new EventCommand(2, "budget.get", task);
        Need((await owner.Command(set, default)).Exit == 0, "set");
        JsonElement Decode(Outcome o) => EventWire.Read<JsonElement>(Convert.FromBase64String(o.Base64));
        var admission = await owner.Open(new(task, "exec1"), default);
        string id = Decode(admission).GetProperty("accountingId").GetString()!;
        var body = new byte[17];
        "EXA1"u8.CopyTo(body.AsSpan(4));
        paused = true;
        Need((await owner.Step(id, body, false, default)).Exit == EventWire.Conflict && launches == 0, "parked launch transmitted");
        paused = false;
        Need((await owner.Step(id, body, false, default)).Exit == 0 && launches == 1, "initial launch");
        paused = true;
        Need((await owner.Step(id, new byte[10], false, default)).Exit == TaskAccounting.ParkedBeforeSend && steps == 0,
            "parked step was sent");
        paused = false;
        var inFlight = owner.Step(id, new byte[10], false, default);
        await send.Task.WaitAsync(TimeSpan.FromSeconds(1));
        paused = true;
        var policy = Decode(await owner.Command(get, default).WaitAsync(TimeSpan.FromSeconds(1)));
        Need(policy.GetProperty("accountingId").GetString() == id && policy.GetProperty("budgetRevision").GetString() == "2",
            "bound policy unavailable while slot is held");
        paused = false;
        complete.SetResult();
        Need((await inFlight).Exit == 0 && steps == 1 && launches == 1, "in-flight frame replayed");
        Need(!Decode(await owner.Command(get, default)).TryGetProperty("accountingId", out _), "identity left on retired policy");
        Need((await owner.Step(id, [], true, default)).Exit == 0, "close");
        Need((await owner.Command(new(3, "budget.clear", task), default)).Exit == 0 &&
             (await owner.Command(get, default)).Exit == EventWire.NotFound, "stale policy after removal");
    }

    internal static async Task Main(string[] args)
    {
        await Checks.Main(args);
        await Timers();
        await Admission();
        Console.WriteLine($"EXA1 parking: {checks} deadline, admission and policy checks passed (component only)");
    }
}
