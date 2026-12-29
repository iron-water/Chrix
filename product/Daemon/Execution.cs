// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;

namespace Chrix.Product;

internal static class Execution
{
    const int Unsupported = -32003, NotFound = -32004, Conflict = -32005;
    const int StaleControl = 3, UnconfirmedControl = 5 /* EIO */, UnsupportedControl = 95;
    const int NativeInputLimit = GuestStream.Block, NativeOutputLimit = 65536 - 4;
    const int Chunk = 16 * 1024, MaxSpec = 24 * 1024;
    const int MaxJobs = 64, MaxJobsPerInstance = 4, MaxHistory = 512;
    static readonly object Gate = new();
    static readonly Dictionary<(string Instance, string Id), Job> Active = new(), Terminals = new();
    static readonly Dictionary<(string Instance, string Id), Completion> History = new();
    static readonly Queue<((string Instance, string Id) Key, Completion Value)> Finished = new();
    static readonly Dictionary<string, Owner> Owners = new(StringComparer.Ordinal);
    static int liveJobs;

    enum ActionCode : byte { None, Signal, Cancel, Deadline, Resize, Hangup }
    sealed class RelayUnavailable(string message) : Exception(message);
    sealed record Launch(string[]? Argv, string? Cwd, byte[] Spec, bool AllowDirect, int Cols, int Rows, byte Pipes)
    {
        internal byte[] Encode(int timeout, bool native, bool accounted)
        {
            using var buffer = new MemoryStream();
            using var writer = new BinaryWriter(buffer, new UTF8Encoding(false, true), leaveOpen: true);
            writer.Write(timeout);
            if (!native) writer.Write(Spec);
            else
            {
                writer.Write(accounted ? "EXA1"u8 : "EXE1"u8);
                writer.Write(checked((ushort)Cols));
                writer.Write(checked((ushort)Rows));
                writer.Write(Pipes);
                writer.Write((byte)0);
                writer.Write(checked((ushort)(Argv?.Length ?? 0)));
                void Text(string value) { writer.Write(value.AsSpan()); writer.Write((byte)0); }
                Text(Cwd ?? "");
                if (Argv != null) foreach (string arg in Argv) Text(arg);
            }
            if (buffer.Length > MaxSpec + 4) throw new RpcFault(-32602, "guest launch envelope exceeds 24 KiB");
            return buffer.ToArray();
        }
    }
    sealed record Command(ActionCode Action, ushort A, ushort B)
    {
        internal readonly TaskCompletionSource<int> Ack = new(TaskCreationOptions.RunContinuationsAsynchronously);
    }
    sealed record Completion(int? Exit, RpcFault? Fault, long At)
    {
        internal int ExitCode => Fault is { } fault ? throw fault : Exit!.Value;
        internal object Result() => new { exit = ExitCode };
    }
    sealed class Owner(string id)
    {
        internal readonly string Id = id;
        internal readonly HashSet<Job> Jobs = [];
        internal bool Disconnected;
        internal void OnDisconnect() => Disconnect(this);
    }
    sealed class Job(Instance instance, Owner owner, string id, string? ptyId, string runId, string? taskId, int timeoutMs)
    {
        internal readonly Instance Instance = instance;
        internal readonly Owner Owner = owner;
        internal readonly string Id = id, RunId = runId;
        internal readonly string? PtyId = ptyId, TaskId = taskId;
        internal readonly int TimeoutMs = timeoutMs;
        internal readonly long Opened = Environment.TickCount64;
        internal readonly CancellationTokenSource Lost = new();
        internal readonly Channel<Command> Commands = Channel.CreateBounded<Command>(16);
        internal readonly TaskCompletionSource<Completion> Done = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource<RpcFault?> Started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal (string, string) Key => (Instance.Id, Id);
        internal (string, string) TerminalKey => (Instance.Id, PtyId!);
        // Gate protects registration and control; only the owning worker mutates event state.
        internal CancellationTokenSource? Withdrawal, DirectCancellation;
        internal Task? Cancelling;
        internal bool ControlsFinished;
        internal bool Cli { get; init; }
        internal IDisposable? LiveRegistration;
        internal bool Dispatched, StartedConfirmed, LiveCancelled;
        internal int? GuestExit;

        object Correlation() => TaskId is { } taskId ? new { executionId = Id, taskId } : (object)new { executionId = Id };

        internal void StopWorker()
        {
            try { Lost.Cancel(); }
            catch (ObjectDisposedException) { }
        }

        // The last local veto and the first (possibly partial) launch write must
        // have a single ordering. Never hold Gate across transport I/O.
        internal void CommitLaunch(CancellationToken token)
        {
            lock (Gate)
            {
                token.ThrowIfCancellationRequested();
                Withdrawal!.Token.ThrowIfCancellationRequested();
                DirectCancellation?.Token.ThrowIfCancellationRequested(); // linked token callbacks may still be queued
                if (Owner.Disconnected || Lost.IsCancellationRequested) throw new OperationCanceledException();
                Dispatched = true;
            }
        }

        internal void ConfirmStarted()
        {
            if (StartedConfirmed) return;
            StartedConfirmed = true;
            if (!Cli) Lifecycle.Emit("exec.started", Instance.Name, Correlation(), RunId);
        }

        internal void ConfirmExit(int exit)
        {
            if (exit is < 0 or > 255) throw new InvalidDataException("invalid guest exit code");
            GuestExit = exit;
            lock (Gate) ControlsFinished = true;
        }

        internal void EmitOutcome()
        {
            if (Cli || !Dispatched) return;
            if (GuestExit is int exit)
            {
                object data = TaskId is { } taskId ? new { executionId = Id, taskId, exit } : new { executionId = Id, exit };
                Lifecycle.Emit("exec.exited", Instance.Name, data, RunId);
            }
            else
                Lifecycle.Emit("exec.lost", Instance.Name, Correlation(), RunId);
        }
    }

    internal static async Task<object> Handle(RpcCall call)
    {
        switch (call.Method)
        {
            case "exec.run": return await Begin(call, false, false);
            case "exec.spawn": return await Begin(call, true, false);
            case "exec.wait":
            {
                var (job, prior) = Find(call);
                if (prior != null) return prior.Result();
                if (!call.Has("timeoutMs")) return (await job!.Done.Task.WaitAsync(call.Cancellation)).Result();
                try { return (await job!.Done.Task.WaitAsync(TimeSpan.FromMilliseconds(call.Int("timeoutMs")), call.Cancellation)).Result(); }
                catch (TimeoutException) { throw new RpcFault(Conflict, "execution wait timed out"); }
            }
            case "exec.cancel":
            {
                var (job, _) = Find(call);
                return new { cancelled = job != null && await Cancel(job, call.Cancellation) };
            }
            case "exec.signal":
            {
                var (job, _) = Find(call);
                if (job == null) throw new RpcFault(Conflict, "execution has completed");
                int status = await Dispatch(job, ActionCode.Signal, call.Int("signal"), 0, call.Cancellation);
                CheckAction(status, "guest signal");
                return new { sent = true };
            }
            default: return await Terminal.Handle(call);
        }
    }

    internal static async Task<object> Resize(RpcCall call)
    {
        Job job = FindTerminal(call);
        int cols = call.Int("cols"), rows = call.Int("rows");
        CheckAction(await Dispatch(job, ActionCode.Resize, cols, rows, call.Cancellation), "terminal resize");
        return new { cols, rows };
    }

    internal static async Task<object> Close(RpcCall call)
    {
        Job job = FindTerminal(call);
        CheckAction(await Dispatch(job, ActionCode.Hangup, 0, 0, call.Cancellation), "terminal close");
        _ = await job.Done.Task.WaitAsync(call.Cancellation);
        return new { closed = true };
    }

    static void CheckAction(int status, string operation)
    {
        if (status == 0) return;
        if (status == 2) throw new RpcFault(NotFound, "terminal is no longer available");
        if (status == StaleControl) throw new RpcFault(Conflict, "execution has completed");
        if (status == UnsupportedControl) throw new RpcFault(Unsupported, "this execution backend does not support POSIX signal delivery");
        throw new RpcFault(-32603, $"{operation} failed (guest errno {status})");
    }

    static async Task<bool> Cancel(Job job, CancellationToken ct)
    {
        int status = await Dispatch(job, ActionCode.Cancel, 0, 0, ct);
        if (status == StaleControl) return false;
        CheckAction(status, "guest cancellation");
        return true;
    }

    static async Task<int> Dispatch(Job job, ActionCode action, int a, int b, CancellationToken cancel)
    {
        cancel.ThrowIfCancellationRequested();
        var command = new Command(action, checked((ushort)a), checked((ushort)b));
        lock (Gate)
        {
            bool terminalControl = action is ActionCode.Resize or ActionCode.Hangup;
            if (!terminalControl && job.ControlsFinished) return StaleControl;
            if (job.DirectCancellation != null) return DispatchDirect(job, action);
            if (action == ActionCode.Cancel && !job.Dispatched && job.Withdrawal != null)
            {
                if (job.Owner.Disconnected || job.Lost.IsCancellationRequested || job.Done.Task.IsCompleted) return StaleControl;
                // CancelAsync sets the token synchronously; CommitLaunch checks it
                // under this same lock, even if Open returns a descriptor late.
                job.ControlsFinished = true;
                job.Cancelling = job.Withdrawal.CancelAsync();
                return 0; // locally prevented; no guest signal or exit is inferred
            }
            if (!job.Commands.Writer.TryWrite(command))
            {
                if (job.Done.Task.IsCompleted || job.Lost.IsCancellationRequested)
                    return terminalControl ? 2 /* ENOENT */ : StaleControl;
                throw new RpcFault(Conflict, "execution control queue full");
            }
        }
        return await command.Ack.Task.WaitAsync(cancel);
    }

    // These backends can withdraw their broker request or retire their shell, but they cannot
    // claim that an arbitrary signal was delivered or infer a POSIX exit from a dropped reply.
    static int DispatchDirect(Job job, ActionCode action)
    {
        if (job.ControlsFinished || job.Lost.IsCancellationRequested) return StaleControl;
        if (action != ActionCode.Cancel) return UnsupportedControl;
        job.Cancelling ??= job.DirectCancellation!.CancelAsync();
        // The legacy exec.run fallback has no signal acknowledgement after handoff.
        // Withdrawing the local request alone cannot prove the guest stopped.
        if (job.Withdrawal != null && job.Dispatched) return UnconfirmedControl;
        return 0; // local withdrawal or session retirement, not a POSIX exit
    }

    static CancellationToken EnableDirect(Job job)
    {
        lock (Gate)
        {
            job.Withdrawal?.Token.ThrowIfCancellationRequested();
            job.DirectCancellation = new CancellationTokenSource();
            // A cancel/signal may already be queued while the optional relay was being discovered.
            while (job.Commands.Reader.TryRead(out var waiting))
                waiting.Ack.TrySetResult(DispatchDirect(job, waiting.Action));
            return job.DirectCancellation.Token;
        }
    }

    static (Job? Job, Completion? Completed) Find(RpcCall call)
    {
        var key = (call.Instance.Id, call.Str("executionId"));
        lock (Gate)
        {
            PruneHistory();
            if (Active.TryGetValue(key, out var job)) return (job, null);
            if (History.TryGetValue(key, out var prior)) return (null, prior);
        }
        throw new RpcFault(NotFound, "execution not found");
    }

    static Job FindTerminal(RpcCall call)
    {
        lock (Gate)
            return Terminals.TryGetValue((call.Instance.Id, call.Str("ptyId")), out var job) ? job
                : throw new RpcFault(NotFound, "terminal not found");
    }

    static void PruneHistory()
    {
        long cutoff = Environment.TickCount64 - 300_000;
        while (Finished.TryPeek(out var item) && (Finished.Count > MaxHistory || item.Value.At < cutoff))
        {
            Finished.Dequeue();
            if (History.TryGetValue(item.Key, out var current) && ReferenceEquals(current, item.Value))
                History.Remove(item.Key);
        }
    }

    static string RunningId(Instance instance)
    {
        if (!Catalog.Running(instance)) throw new RpcFault(Conflict, "machine is not running");
        return Lifecycle.RunId(instance);
    }

    static void CheckRun(Job job)
    {
        if (RunningId(job.Instance) != job.RunId) throw new RpcFault(Conflict, "machine run has changed");
    }

    static Job Reserve(RpcCall call, string runId, bool terminal, int timeoutMs, bool wire = false)
    {
        // CLI streams share owner lifetime and slot limits, not the public execution
        // registry, history or events. A caller's --id is only a live CLI handle.
        bool cli = call.Method == "cli.invoke";
        string id = call.Str("executionId", Guid.NewGuid().ToString("N"));
        bool register;
        Owner owner;
        Job job;
        lock (Gate)
        {
            var key = (call.Instance.Id, id);
            if (!cli && Active.ContainsKey(key)) throw new RpcFault(Conflict, "executionId is already active");
            if (liveJobs >= MaxJobs || Owners.Values.Sum(o => o.Jobs.Count(j => j.Instance.Id == call.Instance.Id)) >= MaxJobsPerInstance)
                throw new RpcFault(Conflict, "guest execution slots are busy");
            register = !Owners.TryGetValue(call.ConnectionId, out var existing);
            owner = existing ?? new Owner(call.ConnectionId);
            if (owner.Disconnected) throw new OperationCanceledException();
            if (register) Owners.Add(call.ConnectionId, owner);
            job = new Job(call.Instance, owner, id, terminal ? Guid.NewGuid().ToString("N") : null,
                runId, call.Has("taskId") ? call.Str("taskId") : null, timeoutMs) { Cli = cli, Withdrawal = wire ? new() : null };
            if (!cli)
            {
                Active.Add(key, job);
                History.Remove(key);
            }
            if (terminal) Terminals.Add(job.TerminalKey, job);
            owner.Jobs.Add(job);
            liveJobs++;
        }
        if (register) call.OnDisconnect(owner.OnDisconnect);
        return job;
    }

    static void Disconnect(Owner owner)
    {
        Job[] jobs;
        lock (Gate)
        {
            owner.Disconnected = true;
            if (owner.Jobs.Count == 0) Owners.Remove(owner.Id);
            jobs = [.. owner.Jobs];
        }
        foreach (var job in jobs) job.StopWorker();
    }

    static void Complete(Job job, int? exit, RpcFault? fault)
    {
        var result = new Completion(exit, fault, Environment.TickCount64);
        lock (Gate)
        {
            if (job.Done.Task.IsCompleted) return;
            if (job.Cli) job.LiveRegistration?.Dispose();
            else
            {
                Active.Remove(job.Key);
                History[job.Key] = result;
                Finished.Enqueue((job.Key, result));
                PruneHistory();
            }
            job.Done.TrySetResult(result);
        }
        job.Started.TrySetResult(fault);
    }

    static void PublishCompletion(Job job, int? exit, RpcFault? fault)
    {
        try { job.EmitOutcome(); }
        finally { Complete(job, exit, fault ?? (exit == null ? new RpcFault(-32603, "guest execution ended without a confirmed result") : null)); }
    }

    static void Release(Job job)
    {
        lock (Gate)
        {
            job.ControlsFinished = true;
            if (job.PtyId != null) Terminals.Remove(job.TerminalKey);
            job.Owner.Jobs.Remove(job);
            if (job.Owner.Disconnected && job.Owner.Jobs.Count == 0) Owners.Remove(job.Owner.Id);
            liveJobs--;
        }
        job.Commands.Writer.TryComplete();
        while (job.Commands.Reader.TryRead(out var waiting))
            waiting.Ack.TrySetResult(waiting.Action is ActionCode.Resize or ActionCode.Hangup ? 2 :
                job.Dispatched && job.GuestExit == null ? UnconfirmedControl : StaleControl);
        job.Lost.Dispose();
        if (job.Withdrawal is { } withdrawal) _ = DisposeCancellation(withdrawal, job.Cancelling);
        if (job.DirectCancellation is { } direct) _ = DisposeCancellation(direct, job.Cancelling);
    }

    static async Task DisposeCancellation(CancellationTokenSource source, Task? cancellation)
    {
        try { if (cancellation != null) await cancellation; }
        catch (AggregateException) { } // completion and cleanup must not depend on cancellation callbacks
        finally { source.Dispose(); }
    }

    // Extras has already authenticated the session/connection and checked expectedId. Use this
    // scope around one session.run/session.exec, not for the lifetime of an open session. It shares
    // the executionId registry with exec.run; Dispose after closing the claimed raw output pipes.
    internal static SessionExecution BeginSession(RpcCall call, string runId) => SessionExecution.Open(call, runId);

    internal sealed class SessionExecution : IDisposable
    {
        readonly Job job;
        readonly CancellationTokenSource stop;
        int disposed;

        SessionExecution(Job job, CancellationTokenSource stop) { this.job = job; this.stop = stop; }

        internal static SessionExecution Open(RpcCall call, string runId)
        {
            call.Cancellation.ThrowIfCancellationRequested();
            if (RunningId(call.Instance) != runId) throw new RpcFault(Conflict, "machine run has changed");
            var job = Reserve(call, runId, terminal: false, timeoutMs: 0);
            var cancel = EnableDirect(job);
            return new(job, CancellationTokenSource.CreateLinkedTokenSource(cancel, job.Lost.Token));
        }

        internal CancellationToken Cancellation => stop.Token;

        internal void MarkDispatched()
        {
            Cancellation.ThrowIfCancellationRequested();
            CheckRun(job);
            job.Dispatched = true;
        }

        // Call only for a trustworthy backend result, never for a local deadline, disconnect,
        // or a guessed signal code. This backend confirms launch and exit in the same reply.
        internal void ConfirmExit(int exit)
        {
            if (!job.Dispatched || job.GuestExit != null) throw new InvalidOperationException("session did not dispatch or already finished");
            job.ConfirmExit(exit);
            job.ConfirmStarted();
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref disposed, 1) != 0) return;
            try { PublishCompletion(job, job.GuestExit, null); }
            finally { stop.Dispose(); Release(job); }
        }
    }

    internal static async Task<object> Begin(RpcCall call, bool spawn, bool terminal)
    {
        string[]? argv = call.Has("argv") ? call.Params.GetProperty("argv").EnumerateArray().Select(e => e.GetString()!).ToArray() : null;
        string? cwd = call.Has("cwd") ? call.Str("cwd") : terminal && argv == null ? null : "/";
        int timeoutMs = call.Int("timeoutMs", terminal ? 0 : 120_000);
        var job = Start(call, argv, cwd, timeoutMs, call.Has("stdin"), terminal, allowDirect: !spawn && !terminal);
        if (!spawn) return (await job.Done.Task.WaitAsync(call.Cancellation)).Result();
        if (await job.Started.Task.WaitAsync(call.Cancellation) is { } fault) throw fault;
        return terminal ? new { ptyId = job.PtyId, executionId = job.Id } : (object)new { executionId = job.Id };
    }

    internal static async Task<int> RunCli(RpcCall call, string[] argv, string cwd, int timeoutMs,
        bool hasInput, string? liveId, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var job = Start(call, argv, cwd, timeoutMs, hasInput && call.Has("stdin"), terminal: false, allowDirect: false, liveId);
        // cli.invoke also has an outer request deadline, independent of connection loss.
        using var stop = ct.Register(job.StopWorker);
        int exit = (await job.Done.Task.WaitAsync(ct)).ExitCode;
        // Either a local withdrawal before dispatch or an acknowledged guest cancel.
        return job.LiveCancelled ? 130 : exit;
    }

    static Job Start(RpcCall call, string[]? argv, string? cwd, int timeoutMs, bool stdin,
        bool terminal, bool allowDirect, string? liveId = null)
    {
        if ((argv == null && !terminal) || (argv != null && (argv.Length == 0 || string.IsNullOrEmpty(argv[0]) || argv.Any(arg => arg == null || arg.Contains('\0')))))
            throw new RpcFault(-32602, "argv must have a nonempty program and contain no NUL");
        if (cwd != null && (!cwd.StartsWith('/') || cwd.Contains('\0')))
            throw new RpcFault(-32602, "cwd must be an absolute Linux path");
        int cols = terminal ? call.Int("cols") : 0, rows = terminal ? call.Int("rows") : 0;
        byte[] spec = JsonSerializer.SerializeToUtf8Bytes(new
        {
            argv, cwd, cols, rows,
            stdin, stdout = call.Has("stdout"), stderr = call.Has("stderr")
        });
        if (spec.Length > MaxSpec) throw new RpcFault(-32602, "guest argv and cwd exceed the 24 KiB launch envelope");
        call.Cancellation.ThrowIfCancellationRequested();
        string runId = RunningId(call.Instance);
        Job job = Reserve(call, runId, terminal, timeoutMs, wire: true);
        Stream input = Stream.Null, output = Stream.Null, error = Stream.Null;
        try
        {
            if (stdin) input = call.TakeStream("stdin");
            output = call.TakeStream("stdout"); error = call.TakeStream("stderr");
            if (liveId != null) job.LiveRegistration = Compatibility.RegisterLive(job.Instance, liveId, ct => Cancel(job, ct));
        }
        catch
        {
            ClosePipe(input); ClosePipe(output); ClosePipe(error);
            Complete(job, null, new RpcFault(-32603, "could not take ownership of execution streams"));
            Release(job);
            throw;
        }
        byte pipes = (byte)((stdin ? 1 : 0) | (call.Has("stdout") ? 2 : 0) | (call.Has("stderr") ? 4 : 0));
        _ = Work(job, new Launch(argv, cwd, spec, allowDirect, cols, rows, pipes), input, output, error);
        return job;
    }

    static void ClosePipe(Stream stream)
    {
        try { stream.Dispose(); }
        catch (Exception e) when (e is IOException or ObjectDisposedException) { }
    }

    static async Task Work(Job job, Launch launch, Stream input, Stream output, Stream error)
    {
        CancellationToken lost = job.Lost.Token;
        GuestWire? wire = null;
        Command? inFlight = null;
        Task<int>? reader = null;
        Task stdout = Task.CompletedTask, stderr = Task.CompletedTask;
        using var inputStop = CancellationTokenSource.CreateLinkedTokenSource(lost);
        using var outputStop = CancellationTokenSource.CreateLinkedTokenSource(lost);
        ValueTask CancellationNotice()
        {
            outputStop.CancelAfter(TimeSpan.FromSeconds(30));
            return error.WriteAsync(Encoding.UTF8.GetBytes("chrix live: cancelled" + Environment.NewLine), outputStop.Token);
        }
        long limit = job.TimeoutMs == 0 ? long.MaxValue : job.Opened + job.TimeoutMs;
        long keepUntil = 0, lastWrite = Environment.TickCount64;
        bool stdinClosed = false, terminalClosed = false;
        RpcFault? fault = null;
        int? exit = null;
        try
        {
            using (var opening = CancellationTokenSource.CreateLinkedTokenSource(lost, job.Withdrawal!.Token))
            {
                // An old image may need to launch the Python relay. Never extend the caller's deadline.
                int openBudget = job.Instance.Architecture == "arm64" ? 130_000 : 45_000;
                opening.CancelAfter((int)Math.Clamp(limit - Environment.TickCount64, 1, openBudget));
                CheckRun(job);
                try { wire = job.TaskId == null ? await GuestWire.Open(job.Instance, opening.Token) : await GuestWire.OpenTask(job, opening.Token); }
                catch (RelayUnavailable unavailable)
                {
                    if (!launch.AllowDirect || job.TaskId != null) throw new RpcFault(Unsupported, unavailable.Message);
                }
                if (wire != null)
                {
                    CheckRun(job);
                    int remaining = (int)Math.Clamp(limit - Environment.TickCount64, 0, int.MaxValue);
                    if (job.TimeoutMs != 0 && remaining == 0) throw new OperationCanceledException();
                    var payload = launch.Encode(job.TimeoutMs == 0 ? 0 : remaining, wire.Native, job.TaskId != null);
                    job.CommitLaunch(opening.Token);
                    byte[] status = await wire.Exchange(payload, opening.Token);
                    if (status.Length != 1 || status[0] is not (0 or 126 or 127))
                        throw new IOException("invalid guest launch acknowledgement");
                    if (status[0] == 0) job.ConfirmStarted();
                }
            }
            if (wire == null)
            {
                exit = await RunDirect(job, launch, input, output, error, limit);
                return;
            }
            job.Started.TrySetResult(null);

            var buffer = new byte[Chunk];
            int offset = 0, count = 0;
            bool inputEof = input == Stream.Null, deadlineSent = false;
            while (true)
            {
                lost.ThrowIfCancellationRequested();
                long now = Environment.TickCount64;
                if (keepUntil != 0 && now >= keepUntil) break;
                if (deadlineSent && exit == null && now >= limit + 5000)
                    throw new IOException("guest did not confirm termination after the execution deadline");
                if (stdout.IsCompleted) await stdout;
                if (stderr.IsCompleted) await stderr;
                if (!job.Done.Task.IsCompleted && now >= lastWrite + 30_000 && (!stdout.IsCompleted || !stderr.IsCompleted))
                    throw new IOException("execution download pipe stopped accepting data");

                if (!stdinClosed && !inputEof && count == 0)
                {
                    reader ??= input.ReadAsync(buffer.AsMemory(), inputStop.Token).AsTask();
                    if (reader.IsCompleted)
                    {
                        count = await reader;
                        offset = 0;
                        reader = null;
                        inputEof = count == 0;
                    }
                }
                ActionCode action;
                if (!deadlineSent && exit == null && now >= limit) { action = ActionCode.Deadline; deadlineSent = true; }
                else
                {
                    job.Commands.Reader.TryRead(out inFlight);
                    action = inFlight?.Action ?? ActionCode.None;
                }
                if ((action is ActionCode.Signal or ActionCode.Cancel) && exit != null)
                {
                    inFlight!.Ack.TrySetResult(StaleControl);
                    inFlight = null;
                    continue;
                }
                int send = stdinClosed ? 0 : count;
                int maxOut = output == Stream.Null || !stdout.IsCompleted || keepUntil != 0 ? 0 : Chunk;
                int maxErr = error == Stream.Null || !stderr.IsCompleted || keepUntil != 0 ? 0 : Chunk;
                byte[] request = new byte[10 + send];
                request[0] = (byte)action;
                request[1] = inputEof || stdinClosed ? (byte)1 : (byte)0;
                BinaryPrimitives.WriteUInt16LittleEndian(request.AsSpan(2), inFlight?.A ?? 0);
                BinaryPrimitives.WriteUInt16LittleEndian(request.AsSpan(4), inFlight?.B ?? 0);
                BinaryPrimitives.WriteUInt16LittleEndian(request.AsSpan(6), (ushort)maxOut);
                BinaryPrimitives.WriteUInt16LittleEndian(request.AsSpan(8), (ushort)maxErr);
                buffer.AsSpan(offset, send).CopyTo(request.AsSpan(10));
                var reply = await wire.Exchange(request, lost, continuation: true);
                if (reply.Length < 12) throw new IOException("truncated guest execution exchange");
                int consumed = BinaryPrimitives.ReadUInt16LittleEndian(reply);
                int outCount = BinaryPrimitives.ReadUInt16LittleEndian(reply.AsSpan(2));
                int errCount = BinaryPrimitives.ReadUInt16LittleEndian(reply.AsSpan(4));
                int code = BinaryPrimitives.ReadInt16LittleEndian(reply.AsSpan(6));
                int ack = BinaryPrimitives.ReadUInt16LittleEndian(reply.AsSpan(8));
                int flags = BinaryPrimitives.ReadUInt16LittleEndian(reply.AsSpan(10));
                if (consumed > send || outCount > maxOut || errCount > maxErr || code is < -1 or > 255 ||
                    flags > 1 || 12 + outCount + errCount != reply.Length)
                    throw new IOException("invalid guest execution exchange");
                offset += consumed; count -= consumed;
                if (outCount != 0) stdout = output.WriteAsync(reply.AsMemory(12, outCount), outputStop.Token).AsTask();
                if (errCount != 0) stderr = error.WriteAsync(reply.AsMemory(12 + outCount, errCount), outputStop.Token).AsTask();
                if (outCount != 0 || errCount != 0) lastWrite = Environment.TickCount64;
                if (flags == 1 && !stdinClosed)
                {
                    stdinClosed = true;
                    inputStop.Cancel();
                    ClosePipe(input);
                }
                if (action == ActionCode.Hangup && ack == 0)
                {
                    lock (Gate) Terminals.Remove(job.TerminalKey);
                    terminalClosed = true;
                }
                if (job.Cli && action == ActionCode.Cancel && ack == 0) job.LiveCancelled = true;
                inFlight?.Ack.TrySetResult(ack);
                inFlight = null;
                if (code >= 0 && exit == null)
                {
                    job.ConfirmExit(code);
                    exit = code;
                }
                if (exit != null && keepUntil == 0)
                {
                    // Exec relays close their socket immediately after the final reply. Drain the
                    // outstanding raw pipe writes before publishing the result; do not poll again.
                    await Task.WhenAll(stdout, stderr).WaitAsync(TimeSpan.FromSeconds(30), lost);
                    if (job.LiveCancelled) await CancellationNotice();
                    ClosePipe(output); ClosePipe(error);
                    PublishCompletion(job, exit, null);
                    if (job.PtyId == null || terminalClosed) break;
                    keepUntil = Environment.TickCount64 + 30_000;
                }
                if (terminalClosed && keepUntil != 0) break;
                if (consumed == 0 && outCount == 0 && errCount == 0 && action == ActionCode.None)
                    await Task.Delay(keepUntil != 0 ? 250 : 5, lost);
            }
        }
        catch (Exception ex)
        {
            // Close the local veto window before deciding the outcome of an open failure.
            lock (Gate) job.ControlsFinished = true;
            if (job.Withdrawal!.IsCancellationRequested)
            {
                // Only the CLI has a synthetic local cancellation status. Machine API
                // callers must not receive an invented guest exit, start or exit event.
                if (job.Cli)
                {
                    try { await CancellationNotice(); exit = 130; }
                    catch (Exception e) when (e is IOException or ObjectDisposedException or OperationCanceledException)
                    { fault = new RpcFault(-32603, "could not deliver local cancellation status"); }
                }
                else fault = new RpcFault(-32603, "execution cancelled before guest launch");
            }
            else if (ex is OperationCanceledException && job.DirectCancellation?.IsCancellationRequested == true && !lost.IsCancellationRequested)
                fault = new RpcFault(-32603, job.Dispatched
                    ? "legacy guest cancellation requested; guest exit was not confirmed" : "execution cancelled before guest launch");
            else if (ex is OperationCanceledException && !job.Dispatched && !lost.IsCancellationRequested && Environment.TickCount64 >= limit)
                exit = 124; // local deadline, only before any possible launch write
            else
            {
                if (ex is not RpcFault && !lost.IsCancellationRequested)
                    Console.Error.WriteLine($"[execution] {ex.GetType().Name}/{ex.TargetSite?.Name} dispatched={job.Dispatched} started={job.StartedConfirmed}");
                fault = ex as RpcFault ?? new RpcFault(-32603, lost.IsCancellationRequested
                    ? "execution owner disconnected" : "guest execution transport failed");
            }
        }
        finally
        {
            try
            {
                inputStop.Cancel(); outputStop.Cancel();
                ClosePipe(input); ClosePipe(output); ClosePipe(error);
                if (wire != null) await wire.DisposeAsync();
            }
            finally
            {
                inFlight?.Ack.TrySetResult(UnconfirmedControl);
                try { if (!job.Done.Task.IsCompleted) PublishCompletion(job, exit, fault); }
                finally { Release(job); }
            }
            if (reader != null) await IgnorePipeLoss(reader);
            await IgnorePipeLoss(stdout);
            await IgnorePipeLoss(stderr);
        }
    }

    static async Task<int> RunDirect(Job job, Launch launch, Stream input, Stream output, Stream error, long limit)
    {
        // Only pre-launch, positively identified relay unavailability permits this downgrade.
        // ARG1 takes an absolute guest path and literal argv, not shell text or a Windows path.
        var argv = launch.Argv!;
        if (!argv[0].StartsWith('/')) throw new RpcFault(Unsupported, "legacy guest execution requires an absolute argv[0]");
        if (job.TimeoutMs > 120_000) throw new RpcFault(Unsupported, "legacy guest execution is limited to 120 seconds");
        var requested = EnableDirect(job);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(job.Lost.Token, requested);
        deadline.CancelAfter((int)Math.Clamp(limit - Environment.TickCount64, 1, int.MaxValue));
        var cancel = deadline.Token;
        byte[] stdin = [];
        if (input != Stream.Null)
        {
            var buffer = new byte[NativeInputLimit + 1];
            int count = await input.ReadAtLeastAsync(buffer, buffer.Length, throwOnEndOfStream: false, cancellationToken: cancel);
            if (count > NativeInputLimit) throw new RpcFault(Unsupported, "guest streaming is unavailable; legacy stdin is limited to 48 KiB");
            stdin = buffer[..count];
            ClosePipe(input);
        }
        Outcome result = await Task.Run(() =>
        {
            cancel.ThrowIfCancellationRequested();
            CheckRun(job);
            long left = limit - Environment.TickCount64;
            if (left <= 0) throw new OperationCanceledException(cancel);
            int seconds = (int)Math.Clamp((left + 999) / 1000, 1, 120);
            Operation request;
            try { request = GuestProgram.Pack(argv[0], argv[1..], launch.Cwd!, stdin, seconds); }
            catch (Exception e) when (e is InvalidDataException or ArgumentException)
            { throw new RpcFault(Unsupported, "guest streaming is unavailable and argv or cwd exceeds the legacy ARG1 envelope"); }
            job.CommitLaunch(cancel);
            return Workspace.Call(job.Instance.Name, request, cancel, expectedId: job.Instance.Id);
        }, cancel);
        CheckRun(job);
        if (result.Exit == 124 && result.Base64.Length == 0) return 124; // unconfirmed broker deadline
        var (stdout, stderr) = GuestProgram.Split(result);
        // ARG1 reports both an actual exit(75) and aggregation overflow as 75. Overflow can
        // only occur within one 4096-byte read of the cap. Never publish ambiguous partial output.
        int totalOutput = stdout.Length + stderr.Length;
        if (totalOutput > NativeOutputLimit) throw new IOException("invalid legacy guest output length");
        if (result.Exit == 75 && totalOutput > NativeOutputLimit - 4096)
            throw new RpcFault(Unsupported, "guest streaming is unavailable; legacy output may have exceeded 64 KiB");
        job.ConfirmExit(result.Exit);
        job.ConfirmStarted(); // ARG1 has a single terminal acknowledgement, no separate start frame.
        using var drain = CancellationTokenSource.CreateLinkedTokenSource(job.Lost.Token);
        drain.CancelAfter(30_000);
        await Task.WhenAll(output.WriteAsync(stdout.AsMemory(), drain.Token).AsTask(),
            error.WriteAsync(stderr.AsMemory(), drain.Token).AsTask());
        return result.Exit;
    }

    static async Task IgnorePipeLoss(Task task)
    {
        try { await task; }
        catch (Exception e) when (e is IOException or OperationCanceledException or ObjectDisposedException) { }
    }

    // Control binds every random stream handle to the original agent session. New agents
    // use a private socketpair. Older agents can still start a guest-only loopback server.
    sealed class GuestWire(Instance instance, string handle, bool native = false, string? accountingRun = null) : IAsyncDisposable
    {
        internal bool Native => native;
        static Task<Outcome> Broker(Instance x, Operation op, CancellationToken cancel) =>
            Task.Run(() => Workspace.Call(x.Name, op, cancel, x.Id), cancel);

        internal static async Task<GuestWire> OpenTask(Job job, CancellationToken cancel)
        {
            var request = new TaskAccounting.OpenRequest(job.TaskId!, job.Id);
            Outcome result = await Broker(job.Instance, new("p7-task-open", job.RunId,
                Convert.ToBase64String(Chrix.Devices.EventWire.Bytes(request)), 8), cancel);
            RequireAccounted(result);
            var reply = Chrix.Devices.EventWire.Read<JsonElement>(Convert.FromBase64String(result.Base64));
            string? id = reply.GetProperty("accountingId").GetString();
            if (!Chrix.Devices.EventWire.Opaque(id)) throw new IOException("invalid accounted EXE1 descriptor");
            return new GuestWire(job.Instance, id!, native: true, accountingRun: job.RunId);
        }

        static void RequireAccounted(Outcome result)
        {
            if (result.Exit != 0) throw new RpcFault(result.Exit is Unsupported or NotFound or Conflict or Chrix.Devices.EventWire.Invalid ? result.Exit : -32603,
                "guest task accounting owner declined the operation");
        }

        internal static async Task<GuestWire> Open(Instance instance, CancellationToken cancel)
        {
            var session = await Broker(instance, new("process-open", "EXE1", "", 10), cancel);
            if (session.Exit == 0)
            {
                var descriptor = Convert.FromBase64String(session.Base64);
                if (descriptor.Length != 24 || !descriptor.AsSpan(16, 8).SequenceEqual("EXE1\0\0\0\0"u8))
                    throw new IOException("invalid guest process channel");
                return new GuestWire(instance, Convert.ToHexStringLower(descriptor.AsSpan(0, 16)), native: true);
            }
            if (session.Exit == 16) throw new RpcFault(Conflict, "guest process slots are busy");
            if (session.Exit is not (22 or 95)) throw new IOException("guest process channel unavailable");
            byte[] token = RandomNumberGenerator.GetBytes(16);
            byte[] bootstrap = Encoding.UTF8.GetBytes($"TOKEN = bytes.fromhex('{Convert.ToHexStringLower(token)}')\n" + Terminal.GuestSource + "\n" + GuestSource + "\n");
            Outcome boot = await Broker(instance, GuestProgram.Pack("/usr/bin/python3",
                ["-I", "-S", "-c", "import sys; exec(compile(sys.stdin.buffer.read(), '<chrix-execution>', 'exec'))"], "/", bootstrap, instance.Architecture == "arm64" ? 120 : 40), cancel);
            if (boot.Exit is 126 or 127) throw new RelayUnavailable("execution streaming requires guest /usr/bin/python3");
            if (boot.Exit == 124) throw new RpcFault(Conflict, "guest execution relay startup timed out before dispatch");
            var (portBytes, _) = GuestProgram.Split(boot);
            if (boot.Exit != 0 || !int.TryParse(Encoding.ASCII.GetString(portBytes), NumberStyles.None, CultureInfo.InvariantCulture, out int port) || port is < 1 or > 65535)
                throw new IOException("could not start guest execution relay");
            Outcome open = await Broker(instance, new("stream-open", port.ToString(CultureInfo.InvariantCulture), "", 3), cancel);
            if (open.Exit == 16) throw new RpcFault(Conflict, "guest stream slots are busy");
            if (open.Exit is 22 or 95) throw new RelayUnavailable("guest agent does not support loopback streams");
            if (open.Exit != 0) throw new IOException("guest relay loopback connect failed");
            byte[] info = Convert.FromBase64String(open.Base64);
            if (info.Length != 24) throw new IOException("invalid guest relay handle");
            var wire = new GuestWire(instance, Convert.ToHexStringLower(info.AsSpan(0, 16)));
            try
            {
                if (!(await wire.Exchange(token, cancel)).AsSpan().SequenceEqual("ok"u8))
                    throw new IOException("guest relay token rejected");
                return wire;
            }
            catch { await wire.DisposeAsync(); throw; }
        }

        internal async Task<byte[]> Exchange(byte[] body, CancellationToken cancel, bool continuation = false)
        {
            if (accountingRun == null) return await GuestProcessChannel.Exchange((op, ct) => Broker(instance, op, ct), handle, body, cancel);
            byte[] request = new byte[32 + body.Length];
            Encoding.ASCII.GetBytes(handle, request.AsSpan(0, 32));
            body.CopyTo(request, 32);
            // Workspace.Call adds pipe slack. Bound the whole step here as well,
            // including all pre-send acks. Opening retains the original deadline.
            const int stepSeconds = 7 + GuestProcessChannel.MaxParkMs / 1000;
            var operation = new Operation("p7-task-step", accountingRun, Convert.ToBase64String(request), continuation ? stepSeconds : 7);
            using var wait = continuation ? CancellationTokenSource.CreateLinkedTokenSource(cancel) : null;
            wait?.CancelAfter(TimeSpan.FromSeconds(stepSeconds));
            CancellationToken step = wait?.Token ?? cancel;
            long parkedDeadline = Environment.TickCount64 + GuestProcessChannel.MaxParkMs;
            while (true)
            {
                Outcome reply = await Broker(instance, operation, step);
                if (!continuation || reply.Exit != TaskAccounting.ParkedBeforeSend)
                {
                    RequireAccounted(reply);
                    return Convert.FromBase64String(reply.Base64);
                }
                // The owner explicitly confirmed that no bytes were sent. Never
                // retry an uncertain transport, lost reply, launch or guest error.
                long remaining = parkedDeadline - Environment.TickCount64;
                if (remaining > 0) await Task.Delay((int)Math.Min(100L, remaining), step);
                if (Environment.TickCount64 >= parkedDeadline) throw new TimeoutException("task channel remained parked");
            }
        }

        public async ValueTask DisposeAsync()
        {
            using var limit = new CancellationTokenSource(2000);
            try
            {
                if (accountingRun == null) _ = await Broker(instance, new("stream-close", handle, "", 2), limit.Token);
                else _ = await Broker(instance, new("p7-task-close", accountingRun, Convert.ToBase64String(Encoding.ASCII.GetBytes(handle)), 5), limit.Token);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or OperationCanceledException or TimeoutException or InvalidDataException) { }
        }
    }

    // Only this fixed source reaches the guest interpreter. Caller argv/cwd travel as data, not code.
    // A one-shot loopback endpoint authenticates before fork/exec. It also kills and reaps its guest
    // process group on EOF or when the daemon stops refreshing this socket, independent of host RPCs.
    const string GuestSource = """
        import errno, hmac, json, os, signal, socket, struct, subprocess, time

        CHUNK = 16384
        LEASE = 15

        def recv_exact(sock, n):
            data = bytearray()
            until = time.monotonic() + LEASE
            while len(data) < n:
                sock.settimeout(max(0.001, until - time.monotonic()))
                if time.monotonic() >= until:
                    raise TimeoutError()
                piece = sock.recv(n - len(data))
                if not piece:
                    raise EOFError()
                data.extend(piece)
            return bytes(data)

        def receive(sock, limit):
            n, = struct.unpack('<I', recv_exact(sock, 4))
            if not 0 < n <= limit:
                raise ValueError('invalid frame length')
            return recv_exact(sock, n)

        def send(sock, body):
            sock.settimeout(LEASE)
            sock.sendall(struct.pack('<I', len(body)) + body)

        def read_fd(fd, limit, pty=False):
            if fd is None or not limit:
                return b'', False
            try:
                data = os.read(fd, limit)
                return data, not data
            except BlockingIOError:
                return b'', False
            except OSError as ex:
                if pty and ex.errno == errno.EIO:
                    return b'', True
                raise

        def kill_group(process, sig):
            # Called only before wait(): waitid(WNOWAIT) leaves the group leader PID pinned.
            try:
                os.killpg(process.pid, sig)
                return 0
            except ProcessLookupError:
                return errno.ESRCH
            except OSError as ex:
                return ex.errno

        def relay(sock):
            if not hmac.compare_digest(receive(sock, 16), TOKEN):
                return
            send(sock, b'ok')
            launch = receive(sock, 4 + 24 * 1024)
            timeout, = struct.unpack_from('<i', launch)
            spec = json.loads(launch[4:])
            end = time.monotonic() + timeout / 1000 if timeout else float('inf')
            pty = None
            process = None
            failure = b''
            result = None
            force_deadline = False
            kill_at = float('inf')
            input_fd = out_fd = err_fd = None
            try:
                cols, rows = spec['cols'], spec['rows']
                if cols:
                    pty = PtyDevice(cols, rows, spec['argv'] is not None)
                try:
                    if pty is not None:
                        process = pty.start(spec['argv'], spec['cwd'])
                        input_fd = out_fd = pty.master
                    else:
                        process = subprocess.Popen(spec['argv'], cwd=spec['cwd'], start_new_session=True,
                            stdin=subprocess.PIPE if spec['stdin'] else subprocess.DEVNULL,
                            stdout=subprocess.PIPE if spec['stdout'] else subprocess.DEVNULL,
                            stderr=subprocess.PIPE if spec['stderr'] else subprocess.DEVNULL)
                        input_fd, out_fd, err_fd = (s.fileno() if s is not None else None
                            for s in (process.stdin, process.stdout, process.stderr))
                except (OSError, ValueError, subprocess.SubprocessError) as ex:
                    result = 127 if isinstance(ex, FileNotFoundError) and ex.filename != spec['cwd'] else 126
                    failure = b'chrix: could not launch guest program\n'
                    if pty is None and not spec['stderr']:
                        failure = b''

                for fd in {input_fd, out_fd, err_fd} - {None}:
                    os.set_blocking(fd, False)
                send(sock, bytes([0 if result is None else result]))
                while True:
                    data = receive(sock, 10 + CHUNK)
                    action, eof, a, b, out_max, err_max = struct.unpack_from('<BBHHHH', data)
                    if action > 5 or eof > 1 or out_max > CHUNK or err_max > CHUNK:
                        raise ValueError('invalid step parameters')
                    now = time.monotonic()
                    if result is None and os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None:
                        kill_group(process, signal.SIGKILL)
                        status = process.wait()
                        result = 124 if force_deadline else status if status >= 0 else 128 - status
                    ack = 0
                    if action in (1, 2):
                        sig = a if action == 1 else signal.SIGTERM
                        if not 1 <= sig <= 64:
                            raise ValueError('invalid signal')
                        ack = errno.ESRCH if result is not None else kill_group(process, sig)
                        if action == 2 and ack == 0:
                            kill_at = min(kill_at, now + 0.25)
                    if action == 4:
                        if pty is None or pty.master is None:
                            ack = errno.ENOENT
                        else:
                            try:
                                pty.resize(a, b)
                            except OSError as ex:
                                ack = ex.errno
                    if action == 5:
                        if pty is None or pty.master is None:
                            ack = errno.ENOENT
                        else:
                            pty.close_master()
                            input_fd = out_fd = None
                            if result is None:
                                kill_group(process, signal.SIGHUP)
                                kill_at = min(kill_at, now + 0.25)
                    if result is None and (action == 3 or now >= end or now >= kill_at):
                        force_deadline |= action == 3 or now >= end
                        kill_group(process, signal.SIGKILL)
                        kill_at = float('inf')
                        end = float('inf')

                    consumed = 0
                    if result is not None:
                        input_fd = None
                    if input_fd is not None and len(data) > 10:
                        try:
                            consumed = os.write(input_fd, data[10:])
                        except BlockingIOError:
                            pass
                        except BrokenPipeError:
                            input_fd = None
                        except OSError as ex:
                            if pty is None or ex.errno != errno.EIO:
                                raise
                            input_fd = None
                    if input_fd is not None and eof and consumed == len(data) - 10:
                        if pty is None:
                            process.stdin.close()
                            input_fd = None
                        elif pty.send_eof():
                            input_fd = None
                    out, out_done = read_fd(out_fd, out_max, pty is not None)
                    err, err_done = read_fd(err_fd, err_max)
                    if out_done:
                        out_fd = None
                    if err_done:
                        err_fd = None
                    if failure and (out_max if pty else err_max):
                        if pty:
                            out = failure
                        else:
                            err = failure
                        failure = b''
                    done = result if result is not None and out_fd is None and err_fd is None and not failure else -1
                    send(sock, struct.pack('<HHHhHH', consumed, len(out), len(err), done, ack, input_fd is None) + out + err)
                    if done >= 0 and (pty is None or pty.master is None):
                        return
            finally:
                if pty is not None:
                    pty.close()
                if process is not None and process.returncode is None:
                    kill_group(process, signal.SIGKILL)
                    process.wait()

        def main():
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
                server.bind(('127.0.0.1', 0))
                server.listen(1)
                server.settimeout(LEASE)
                port = server.getsockname()[1]
                # Return the port via the structured `run` reply without occupying its guest-agent worker.
                if os.fork() != 0:
                    os.write(1, str(port).encode('ascii'))
                    os._exit(0)
                try:
                    os.setsid()
                    fd = os.open('/dev/null', os.O_RDWR)
                    for dest in (0, 1, 2):
                        os.dup2(fd, dest)
                    os.close(fd)
                    client, _ = server.accept()
                    server.close()
                    with client:
                        client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                        relay(client)
                finally:
                    os._exit(0)

        main()
        """;
}
