// SPDX-License-Identifier: GPL-2.0-or-later
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Chrix.Product;

// Long-lived host<->guest execution session reusing one keep-alive Broker NamedPipe
// (eliminating per-call chrix.exe cold spawn + NamedPipe connect overhead) and
// optionally one persistent in-guest POSIX shell PTY (eliminating per-call /bin/sh
// fork+exec startup while delimiting output with per-command 128-bit random nonces).
//
// Lifecycle rules for the persistent worker:
// - Every command revalidates the same authorized environment lease (instance identity).
// - Timeout, output-cap, cancellation, shell crash/exit, protocol corruption, transport
//   loss and lease revocation all retire the persistent shell instead of reusing
//   uncertain state; the next explicit shell command opens a fresh PTY.
// - Per-command timing and failure classification are reported through the detailed
//   APIs and the NDJSON session CLI while the legacy tuple APIs keep their behavior.
internal sealed class GuestExecSession : IDisposable
{
    const int MaxShellOutputBytes = 65536;
    const int MaxShellScriptBytes = 3900;
    readonly string envName;
    readonly string instanceId;
    readonly Control.PersistentClient client;
    readonly PersistentWorkerLease lease;
    readonly object shellLock = new();
    readonly object lastLock = new();
    string? ptyHandle;
    int disposedFlag;
    long commandCount, okCount, guestNonZeroCount, failureCount;
    readonly long[] kindCounts = new long[16];
    readonly long[] retirementCounts = new long[32];
    long shellOpenCount, shellRetirementCount;
    string? lastRetirementReason;
    CommandSnapshot? lastCommand;

    internal GuestExecSession(string name, string? expectedId = null, Control.PersistentClient? sharedClient = null)
    {
        var inst = Workspace.Get(name, expectedId);
        envName = inst.Name;
        instanceId = inst.Id;
        lease = new PersistentWorkerLease(inst.Name, inst.Id);
        client = sharedClient ?? new Control.PersistentClient(Workspace.Pipe(inst));
        ownsClient = sharedClient == null;
    }

    readonly bool ownsClient;
    bool IsDisposed => Volatile.Read(ref disposedFlag) != 0;
    internal bool HasPersistentShell { get { lock (shellLock) return ptyHandle != null; } }
    internal bool IsRetired => lease.IsRevoked || IsDisposed;
    internal bool IsLeaseActive => !lease.IsRevoked && !IsDisposed;
    internal string LeaseRevocationReason => lease.RevocationReason ?? "";
    internal long CommandCount => Volatile.Read(ref commandCount);
    internal long ShellOpenCount => Volatile.Read(ref shellOpenCount);
    internal long ShellRetirementCount => Volatile.Read(ref shellRetirementCount);

    internal CommandSnapshot? LastCommandSnapshot() { lock (lastLock) return lastCommand; }

    string? LastRetirementReason() { lock (lastLock) return lastRetirementReason; }

    void NoteRetirement(WorkerRetirementReason reason)
    {
        string text = WorkerRetirement.Describe(reason);
        lock (lastLock) lastRetirementReason = text;
        int i = (int)reason;
        if ((uint)i < (uint)retirementCounts.Length) Interlocked.Increment(ref retirementCounts[i]);
    }

    CommandSnapshot RecordCommand(AgentCommandKind kind, int? exit, CommandTiming timing, bool retired, string? retirementReason)
    {
        Interlocked.Increment(ref commandCount);
        int i = (int)kind;
        if ((uint)i < (uint)kindCounts.Length) Interlocked.Increment(ref kindCounts[i]);
        if (kind == AgentCommandKind.Ok) Interlocked.Increment(ref okCount);
        else if (kind == AgentCommandKind.GuestExit) Interlocked.Increment(ref guestNonZeroCount);
        else Interlocked.Increment(ref failureCount);
        var snap = new CommandSnapshot(kind, exit, timing, retired, retirementReason);
        lock (lastLock) lastCommand = snap;
        return snap;
    }

    AgentCommandKind ClassifyFailure(Exception ex)
    {
        if (lease.IsRevoked)
            return lease.RevocationReason == "lease-lost" ? AgentCommandKind.LeaseLost : AgentCommandKind.LeaseRevoked;
        return ex switch
        {
            PersistentWorkerTimeoutException => AgentCommandKind.Timeout,
            TimeoutException => AgentCommandKind.Timeout,
            PersistentWorkerOutputLimitException => AgentCommandKind.OutputLimit,
            PersistentWorkerShellExitedException => AgentCommandKind.ShellExited,
            PersistentWorkerProtocolException => AgentCommandKind.Protocol,
            OperationCanceledException => AgentCommandKind.Cancelled,
            UnauthorizedAccessException => AgentCommandKind.LeaseRevoked,
            ArgumentException => AgentCommandKind.InvalidRequest,
            InvalidDataException => AgentCommandKind.Protocol,
            JsonException => AgentCommandKind.Protocol,
            FormatException => AgentCommandKind.Protocol,
            IOException => AgentCommandKind.Transport,
            _ => AgentCommandKind.Unknown
        };
    }

    static WorkerRetirementReason RetirementReasonFor(AgentCommandKind kind) => kind switch
    {
        AgentCommandKind.Timeout => WorkerRetirementReason.Timeout,
        AgentCommandKind.OutputLimit => WorkerRetirementReason.OutputLimit,
        AgentCommandKind.Cancelled => WorkerRetirementReason.Cancelled,
        AgentCommandKind.ShellExited => WorkerRetirementReason.ShellExited,
        AgentCommandKind.Protocol => WorkerRetirementReason.Protocol,
        AgentCommandKind.Transport => WorkerRetirementReason.Transport,
        AgentCommandKind.LeaseRevoked => WorkerRetirementReason.LeaseRevoked,
        AgentCommandKind.LeaseLost => WorkerRetirementReason.LeaseLost,
        _ => WorkerRetirementReason.Transport
    };

    static bool ShouldCloseRemote(AgentCommandKind kind) =>
        kind is AgentCommandKind.Timeout or AgentCommandKind.OutputLimit or AgentCommandKind.Cancelled or AgentCommandKind.Protocol;

    void EnsureLeaseValid()
    {
        bool wasRevoked = lease.IsRevoked;
        try { _ = lease.Validate(); }
        catch
        {
            var reason = lease.RevocationReason == "lease-lost" ? WorkerRetirementReason.LeaseLost : WorkerRetirementReason.LeaseRevoked;
            if (!RetireShell(reason, closeRemote: false) && !wasRevoked) NoteRetirement(reason);
            throw;
        }
    }

    internal Outcome Call(Operation op, CancellationToken cancel = default)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        // Re-verify instance identity has not been replaced on disk before dispatching.
        EnsureLeaseValid();
        return CallCore(op, cancel);
    }

    Outcome CallCore(Operation op, CancellationToken cancel)
    {
        lease.ThrowIfRevoked();
        try { return client.Request(op, cancel); }
        catch (OperationCanceledException)
        {
            RetireShell(WorkerRetirementReason.Cancelled, closeRemote: true);
            throw;
        }
        catch (Exception ex) when (ex is IOException or TimeoutException or InvalidDataException or JsonException)
        {
            var reason = ex is InvalidDataException or JsonException ? WorkerRetirementReason.Protocol : WorkerRetirementReason.Transport;
            RetireShell(reason, closeRemote: false);
            throw;
        }
    }

    byte[] PtyRpcCore(string op, string path, byte[] data, CancellationToken cancel)
    {
        var r = CallCore(new Operation(op, path, Convert.ToBase64String(data), 10), cancel);
        if (r.Exit != 0) throw new IOException($"{op}: guest error {r.Exit}");
        return Convert.FromBase64String(r.Base64);
    }

    void TryCloseRemote(string handle, int timeoutSeconds)
    {
        try
        {
            int t = Math.Clamp(timeoutSeconds, 1, 10);
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(t));
            _ = client.Request(new Operation("pty-close", handle, "", t), cts.Token);
        }
        catch { }
    }

    bool ClosePersistentShellLocked(WorkerRetirementReason reason, bool closeRemote = true)
    {
        string? h = ptyHandle;
        ptyHandle = null;
        if (h == null) return false;
        Interlocked.Increment(ref shellRetirementCount);
        NoteRetirement(reason);
        if (closeRemote) TryCloseRemote(h, 5);
        return true;
    }

    bool RetireShell(WorkerRetirementReason reason, bool closeRemote)
    {
        lock (shellLock) return ClosePersistentShellLocked(reason, closeRemote);
    }

    internal void OpenPersistentShell(CancellationToken cancel = default)
    {
        lock (shellLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            if (ptyHandle != null) return;
            EnsureLeaseValid();
            OpenPersistentShellLocked(cancel, out _);
        }
    }

    void OpenPersistentShellLocked(CancellationToken cancel, out double openMs)
    {
        long t0 = Stopwatch.GetTimestamp();
        openMs = 0;
        lease.ThrowIfRevoked();
        if (ptyHandle != null) return;
        try
        {
            string h = GuestTerminal.Token(PtyRpcCore("pty-open", "/bin/bash", GuestTerminal.Geometry(200, 40), cancel));
            ptyHandle = h;
            Interlocked.Increment(ref shellOpenCount);
            string initNonce = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
            string initMarker = $"__CHRIX_INIT_{initNonce}__";
            // Split literal prefix/nonce across printf args so PTY echo before `stty -echo` can NEVER match initMarker.
            string initCmd = $"stty -echo -onlcr 2>/dev/null; PS1=''; PS2=''; PROMPT_COMMAND=''; printf '%s%s\\n' '__CHRIX_INIT_' '{initNonce}__'\n";
            SendAllAndWaitMarker(h, initCmd, initMarker, 15, cancel);
        }
        catch (Exception ex)
        {
            var kind = ClassifyFailure(ex);
            ClosePersistentShellLocked(RetirementReasonFor(kind), closeRemote: ShouldCloseRemote(kind));
            throw;
        }
        finally
        {
            openMs = TimingClock.ElapsedMs(t0);
        }
    }

    string SendAllAndWaitMarker(string h, string script, string marker, int timeoutSeconds, CancellationToken cancel)
    {
        byte[] pending = Encoding.UTF8.GetBytes(script);
        int sentTotal = 0;
        var acc = new MemoryStream(4096);
        long deadline = Environment.TickCount64 + Math.Clamp(timeoutSeconds, 1, 120) * 1000L;
        while (true)
        {
            cancel.ThrowIfCancellationRequested();
            if (Environment.TickCount64 >= deadline)
                throw new PersistentWorkerTimeoutException("persistent guest shell command timed out");
            int chunkLen = Math.Min(pending.Length - sentTotal, 4000);
            byte[] chunk = chunkLen > 0 ? pending[sentTotal..(sentTotal + chunkLen)] : [];
            var batch = GuestTerminal.Parse(PtyRpcCore("pty-io", h, chunk, cancel), chunk.Length);
            sentTotal += batch.Accepted;
            if (batch.Output.Length > 0)
            {
                if (acc.Length + batch.Output.Length > MaxShellOutputBytes + 256)
                    throw new PersistentWorkerOutputLimitException("persistent guest shell output exceeded 64 KiB limit");
                acc.Write(batch.Output);
                string text = Encoding.UTF8.GetString(acc.GetBuffer(), 0, (int)acc.Length);
                int idx = text.IndexOf(marker, StringComparison.Ordinal);
                if (idx >= 0)
                {
                    // Ensure trailing newline after marker (including exit code suffix) has arrived.
                    int nl = text.IndexOf('\n', idx + marker.Length);
                    if (nl >= 0) return text;
                }
            }
            if (batch.Exit is int exited)
            {
                ClosePersistentShellLocked(WorkerRetirementReason.ShellExited, closeRemote: false);
                throw new PersistentWorkerShellExitedException($"persistent guest shell exited unexpectedly ({exited})");
            }
        }
    }

    static string SingleQuoteSh(string s) => "'" + s.Replace("'", "'\\''") + "'";

    internal (int Exit, string Output, double ElapsedMs) Exec(string command, int timeout = 60, bool? usePersistentShell = null, string? cwd = null, CancellationToken cancel = default)
    {
        var r = ExecDetailed(command, timeout, usePersistentShell, cwd, cancel);
        return (r.Exit, r.Output, r.ElapsedMs);
    }

    internal CommandResult ExecDetailed(string command, int timeout = 60, bool? usePersistentShell = null, string? cwd = null, CancellationToken cancel = default)
    {
        long totalStart = Stopwatch.GetTimestamp();
        try
        {
            if (string.IsNullOrEmpty(command) || command.Contains('\0'))
                throw new ArgumentException("invalid guest command");
            if (timeout is < 1 or > 120)
                throw new ArgumentException("exec timeout 1..120 seconds");
            if (cwd != null && (!cwd.StartsWith('/') || cwd.Contains('\0')))
                throw new ArgumentException("cwd must be an absolute Linux path");
        }
        catch (ArgumentException)
        {
            var badTiming = new CommandTiming(0, 0, 0, 0, TimingClock.ElapsedMs(totalStart), false, false);
            RecordCommand(AgentCommandKind.InvalidRequest, null, badTiming, false, null);
            throw;
        }

        ObjectDisposedException.ThrowIf(IsDisposed, this);
        bool wantShell = usePersistentShell ?? HasPersistentShell;
        long leaseStart = Stopwatch.GetTimestamp();
        try { EnsureLeaseValid(); }
        catch (Exception ex)
        {
            var kind = ClassifyFailure(ex);
            var timing = new CommandTiming(TimingClock.ElapsedMs(leaseStart), 0, 0, 0, TimingClock.ElapsedMs(totalStart), wantShell, false);
            RecordCommand(kind, null, timing, true, LastRetirementReason() ?? WorkerRetirement.Describe(RetirementReasonFor(kind)));
            throw;
        }
        double leaseMs = TimingClock.ElapsedMs(leaseStart);

        if (wantShell)
        {
            lock (shellLock)
            {
                ObjectDisposedException.ThrowIf(IsDisposed, this);
                if (lease.IsRevoked)
                {
                    var ex = new UnauthorizedAccessException("persistent worker lease revoked: " + (lease.RevocationReason ?? "unknown"));
                    var kind = ClassifyFailure(ex);
                    var timing = new CommandTiming(leaseMs, 0, 0, 0, TimingClock.ElapsedMs(totalStart), true, false);
                    RecordCommand(kind, null, timing, true, LastRetirementReason() ?? WorkerRetirement.Describe(RetirementReasonFor(kind)));
                    throw ex;
                }
                double openMs = 0;
                bool opened = false;
                if (ptyHandle == null)
                {
                    long openRetireBefore = Volatile.Read(ref shellRetirementCount);
                    try { OpenPersistentShellLocked(cancel, out openMs); opened = true; }
                    catch (Exception ex)
                    {
                        var kind = ClassifyFailure(ex);
                        var reason = RetirementReasonFor(kind);
                        bool retired = Volatile.Read(ref shellRetirementCount) > openRetireBefore || lease.IsRevoked;
                        var timing = new CommandTiming(leaseMs, openMs, 0, 0, TimingClock.ElapsedMs(totalStart), true, false);
                        RecordCommand(kind, null, timing, retired, retired ? (LastRetirementReason() ?? WorkerRetirement.Describe(reason)) : null);
                        throw;
                    }
                }
                string h = ptyHandle!;
                string nonce = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
                string startMark = $"__CHRIX_S_{nonce}__";
                string endMark = $"__CHRIX_E_{nonce}__:";
                string body = cwd != null ? $"( cd -- {SingleQuoteSh(cwd)} && {{ {command}\n}} )" : $"{{ {command}\n}}";
                // Split prefix/nonce across printf args so even if a command re-enables PTY echo, echoed input never matches markers.
                string script = $"printf '%s%s\\n' '__CHRIX_S_' '{nonce}__'; {body}; __cxs=$?; printf '%s%s:%d\\n' '__CHRIX_E_' '{nonce}__' \"$__cxs\"\n";
                if (Encoding.UTF8.GetByteCount(script) > MaxShellScriptBytes)
                {
                    // Oversized command falls back cleanly to framed exec on the same persistent NamedPipe.
                    wantShell = false;
                }
                else
                {
                    long dispatchStart = Stopwatch.GetTimestamp();
                    string raw = "";
                    long retireBefore = Volatile.Read(ref shellRetirementCount);
                    try { raw = SendAllAndWaitMarker(h, script, endMark, timeout, cancel); }
                    catch (Exception ex)
                    {
                        var kind = ClassifyFailure(ex);
                        var reason = RetirementReasonFor(kind);
                        _ = ClosePersistentShellLocked(reason, closeRemote: ShouldCloseRemote(kind));
                        bool retired = Volatile.Read(ref shellRetirementCount) > retireBefore || lease.IsRevoked;
                        var timing = new CommandTiming(leaseMs, openMs, TimingClock.ElapsedMs(dispatchStart), 0, TimingClock.ElapsedMs(totalStart), true, opened);
                        RecordCommand(kind, null, timing, retired, retired ? (LastRetirementReason() ?? WorkerRetirement.Describe(reason)) : null);
                        throw;
                    }
                    long shellDecodeStart = Stopwatch.GetTimestamp();
                    double dispatchMs = TimingClock.ElapsedMs(dispatchStart, shellDecodeStart);
                    int sIdx = raw.IndexOf(startMark, StringComparison.Ordinal);
                    int eIdx = raw.IndexOf(endMark, sIdx >= 0 ? sIdx + startMark.Length : 0, StringComparison.Ordinal);
                    if (sIdx < 0 || eIdx < 0)
                    {
                        _ = ClosePersistentShellLocked(WorkerRetirementReason.Protocol, closeRemote: true);
                        var timing = new CommandTiming(leaseMs, openMs, dispatchMs, TimingClock.ElapsedMs(shellDecodeStart), TimingClock.ElapsedMs(totalStart), true, opened);
                        RecordCommand(AgentCommandKind.Protocol, null, timing, true, WorkerRetirement.Describe(WorkerRetirementReason.Protocol));
                        throw new PersistentWorkerProtocolException("corrupted persistent shell frame");
                    }
                    int contentStart = raw.IndexOf('\n', sIdx + startMark.Length);
                    if (contentStart < 0 || contentStart > eIdx) contentStart = sIdx + startMark.Length;
                    else contentStart++;
                    int nlEnd = raw.IndexOf('\n', eIdx + endMark.Length);
                    string exitStr = raw[(eIdx + endMark.Length)..(nlEnd >= 0 ? nlEnd : raw.Length)].Trim();
                    int code = int.TryParse(exitStr, out int parsed) ? parsed : 1;
                    string output = raw[contentStart..eIdx];
                    double decodeMs = TimingClock.ElapsedMs(shellDecodeStart);
                    double totalMs = TimingClock.ElapsedMs(totalStart);
                    var okTiming = new CommandTiming(leaseMs, openMs, dispatchMs, decodeMs, totalMs, true, opened);
                    var okKind = code == 0 ? AgentCommandKind.Ok : AgentCommandKind.GuestExit;
                    RecordCommand(okKind, code, okTiming, false, null);
                    return new CommandResult(code, output, totalMs, okKind, okTiming, false, null);
                }
            }
        }
        string effCmd = cwd != null ? $"cd -- {SingleQuoteSh(cwd)} && {command}" : command;
        long framedStart = Stopwatch.GetTimestamp();
        Outcome res = default!;
        long framedRetireBefore = Volatile.Read(ref shellRetirementCount);
        try { res = CallCore(new Operation("exec", effCmd, Timeout: timeout), cancel); }
        catch (Exception ex)
        {
            var kind = ClassifyFailure(ex);
            var reason = RetirementReasonFor(kind);
            if (kind is AgentCommandKind.Transport or AgentCommandKind.Cancelled or AgentCommandKind.Protocol or AgentCommandKind.ShellExited or AgentCommandKind.Timeout or AgentCommandKind.OutputLimit or AgentCommandKind.LeaseRevoked or AgentCommandKind.LeaseLost)
                _ = RetireShell(reason, closeRemote: ShouldCloseRemote(kind));
            bool retired = Volatile.Read(ref shellRetirementCount) > framedRetireBefore || lease.IsRevoked;
            var timing = new CommandTiming(leaseMs, 0, TimingClock.ElapsedMs(framedStart), 0, TimingClock.ElapsedMs(totalStart), false, false);
            RecordCommand(kind, null, timing, retired, retired ? (LastRetirementReason() ?? WorkerRetirement.Describe(reason)) : null);
            throw;
        }
        long decodeStart = Stopwatch.GetTimestamp();
        double framedDispatchMs = TimingClock.ElapsedMs(framedStart, decodeStart);
        string outputText;
        try
        {
            outputText = Encoding.UTF8.GetString(Convert.FromBase64String(res.Base64));
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException or DecoderFallbackException)
        {
            var timing = new CommandTiming(leaseMs, 0, framedDispatchMs, TimingClock.ElapsedMs(decodeStart), TimingClock.ElapsedMs(totalStart), false, false);
            RecordCommand(AgentCommandKind.Protocol, res.Exit, timing, false, null);
            throw;
        }
        double framedDecodeMs = TimingClock.ElapsedMs(decodeStart);
        double framedTotalMs = TimingClock.ElapsedMs(totalStart);
        var framedTiming = new CommandTiming(leaseMs, 0, framedDispatchMs, framedDecodeMs, framedTotalMs, false, false);
        var framedKind = res.Exit == 0 ? AgentCommandKind.Ok : AgentCommandKind.GuestExit;
        RecordCommand(framedKind, res.Exit, framedTiming, false, null);
        return new CommandResult(res.Exit, outputText, framedTotalMs, framedKind, framedTiming, false, null);
    }

    internal (int Exit, byte[] Stdout, byte[] Stderr, double ElapsedMs) Run(string path, string[] args, string cwd = "/", byte[]? stdin = null, int timeout = 120, string abi = "native", CancellationToken cancel = default)
    {
        var r = RunDetailed(path, args, cwd, stdin, timeout, abi, cancel);
        return (r.Exit, r.Stdout, r.Stderr, r.ElapsedMs);
    }

    internal ProgramCommandResult RunDetailed(string path, string[] args, string cwd = "/", byte[]? stdin = null, int timeout = 120, string abi = "native", CancellationToken cancel = default)
    {
        long totalStart = Stopwatch.GetTimestamp();
        Operation op = default!;
        try { op = GuestProgram.ForAbi(abi, path, args, cwd, stdin ?? [], timeout); }
        catch (Exception ex) when (ex is ArgumentException or InvalidDataException)
        {
            var timing = new CommandTiming(0, 0, 0, 0, TimingClock.ElapsedMs(totalStart), false, false);
            RecordCommand(AgentCommandKind.InvalidRequest, null, timing, false, null);
            throw;
        }
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        long leaseStart = Stopwatch.GetTimestamp();
        try { EnsureLeaseValid(); }
        catch (Exception ex)
        {
            var kind = ClassifyFailure(ex);
            var timing = new CommandTiming(TimingClock.ElapsedMs(leaseStart), 0, 0, 0, TimingClock.ElapsedMs(totalStart), false, false);
            RecordCommand(kind, null, timing, true, LastRetirementReason() ?? WorkerRetirement.Describe(RetirementReasonFor(kind)));
            throw;
        }
        double leaseMs = TimingClock.ElapsedMs(leaseStart);
        long dispatchStart = Stopwatch.GetTimestamp();
        Outcome res = default!;
        long retireBefore = Volatile.Read(ref shellRetirementCount);
        try { res = CallCore(op, cancel); }
        catch (Exception ex)
        {
            var kind = ClassifyFailure(ex);
            var reason = RetirementReasonFor(kind);
            if (kind is AgentCommandKind.Transport or AgentCommandKind.Cancelled or AgentCommandKind.Protocol or AgentCommandKind.ShellExited or AgentCommandKind.Timeout or AgentCommandKind.OutputLimit or AgentCommandKind.LeaseRevoked or AgentCommandKind.LeaseLost)
                _ = RetireShell(reason, closeRemote: ShouldCloseRemote(kind));
            bool retired = Volatile.Read(ref shellRetirementCount) > retireBefore || lease.IsRevoked;
            var timing = new CommandTiming(leaseMs, 0, TimingClock.ElapsedMs(dispatchStart), 0, TimingClock.ElapsedMs(totalStart), false, false);
            RecordCommand(kind, null, timing, retired, retired ? (LastRetirementReason() ?? WorkerRetirement.Describe(reason)) : null);
            throw;
        }
        long decodeStart = Stopwatch.GetTimestamp();
        double dispatchMs = TimingClock.ElapsedMs(dispatchStart, decodeStart);
        byte[] so = [];
        byte[] se = [];
        try { (so, se) = GuestProgram.Split(res); }
        catch (Exception)
        {
            var kind = res.Exit == 124 ? AgentCommandKind.Timeout : AgentCommandKind.Protocol;
            var timing = new CommandTiming(leaseMs, 0, dispatchMs, TimingClock.ElapsedMs(decodeStart), TimingClock.ElapsedMs(totalStart), false, false);
            RecordCommand(kind, res.Exit, timing, false, null);
            throw;
        }
        double decodeMs = TimingClock.ElapsedMs(decodeStart);
        double totalMs = TimingClock.ElapsedMs(totalStart);
        var okTiming = new CommandTiming(leaseMs, 0, dispatchMs, decodeMs, totalMs, false, false);
        var okKind = res.Exit == 0 ? AgentCommandKind.Ok : AgentCommandKind.GuestExit;
        RecordCommand(okKind, res.Exit, okTiming, false, null);
        return new ProgramCommandResult(res.Exit, so, se, totalMs, okKind, okTiming, false, null);
    }

    internal void ClosePersistentShell() { lock (shellLock) ClosePersistentShellLocked(WorkerRetirementReason.ExplicitClose, closeRemote: true); }

    internal bool RevokeLease(string reason = "revoked")
    {
        bool newly = lease.Revoke(reason);
        if (!RetireShell(WorkerRetirementReason.LeaseRevoked, closeRemote: true) && newly)
            NoteRetirement(WorkerRetirementReason.LeaseRevoked);
        return newly;
    }

    internal object Status()
    {
        CommandSnapshot? last = LastCommandSnapshot();
        object? lastJson = null;
        if (last != null)
            lastJson = new
            {
                kind = AgentCommandKinds.Describe(last.Kind),
                exit = last.Exit,
                retired = last.Retired,
                retirementReason = last.RetirementReason,
                timing = last.Timing.ToJson()
            };
        var kinds = new Dictionary<string, long>(StringComparer.Ordinal);
        for (int i = 0; i < kindCounts.Length; i++)
        {
            long n = Volatile.Read(ref kindCounts[i]);
            if (n > 0) kinds[AgentCommandKinds.Describe((AgentCommandKind)i)] = n;
        }
        var retirements = new Dictionary<string, long>(StringComparer.Ordinal);
        for (int i = 0; i < retirementCounts.Length; i++)
        {
            long n = Volatile.Read(ref retirementCounts[i]);
            if (n > 0) retirements[WorkerRetirement.Describe((WorkerRetirementReason)i)] = n;
        }
        return new
        {
            environment = envName,
            instanceId,
            persistentShell = HasPersistentShell,
            lease = lease.ToJson(),
            retired = IsRetired,
            commands = CommandCount,
            failures = Volatile.Read(ref failureCount),
            guestNonZero = Volatile.Read(ref guestNonZeroCount),
            kinds,
            shellOpens = ShellOpenCount,
            shellRetirements = ShellRetirementCount,
            retirements,
            lastRetirementReason = LastRetirementReason() ?? lease.RevocationReason,
            last = lastJson
        };
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref disposedFlag, 1) != 0) return;
        lock (shellLock) ClosePersistentShellLocked(WorkerRetirementReason.Dispose, closeRemote: true);
        if (ownsClient) client.Dispose();
    }

    internal static object McpTool() => new
    {
        name = "guest_session",
        description = "Open, execute commands in, inspect, or close a persistent long-lived guest execution session reusing one Broker NamedPipe and optional persistent guest shell (eliminates per-call CLI spawn, pipe handshake, and /bin/sh startup latency).",
        inputSchema = new
        {
            type = "object",
            properties = new
            {
                environment = new { type = "string" },
                action = new { type = "string", @enum = new[] { "open", "exec", "run", "status", "close" } },
                persistentShell = new { type = "boolean" },
                command = new { type = "string" },
                path = new { type = "string" },
                args = new { type = "array", items = new { type = "string" }, maxItems = 64 },
                cwd = new { type = "string" },
                abi = new { type = "string", @enum = new[] { "native", "amd64", "i386" } },
                stdinBase64 = new { type = "string", maxLength = 65536 },
                timeout = new { type = "integer", minimum = 1, maximum = 120 }
            },
            required = new[] { "environment", "action" },
            additionalProperties = false
        }
    };

    // NDJSON host session CLI: `chrix session NAME [--shell]`
    internal static int Cli(string[] a)
    {
        if (a.Length < 2 || a.Length > 3)
            throw new ArgumentException("session NAME [--shell]");
        bool openShell = a.Length == 3 && a[2] == "--shell";
        if (a.Length == 3 && !openShell)
            throw new ArgumentException("unknown session option: " + a[2]);
        using var session = new GuestExecSession(a[1]);
        if (openShell) session.OpenPersistentShell();
        using var input = Console.OpenStandardInput();
        var buf = new List<byte>(4096);
        static void Reply(object obj) { Console.WriteLine(JsonSerializer.Serialize(obj)); Console.Out.Flush(); }
        for (;;)
        {
            int c = input.ReadByte();
            if (c < 0) return buf.Count == 0 ? 0 : 2;
            if (c != 10)
            {
                if (c != 13) buf.Add((byte)c);
                if (buf.Count > 128 * 1024) return 2;
                continue;
            }
            if (buf.Count == 0) continue;
            JsonElement? id = null;
            try
            {
                using var doc = JsonDocument.Parse(buf.ToArray());
                var root = doc.RootElement;
                if (root.TryGetProperty("id", out var idEl)) id = idEl.Clone();
                string op = root.GetProperty("op").GetString() ?? "";
                if (op == "ping")
                {
                    Reply(new { id, ok = true, env = session.envName, persistentShell = session.HasPersistentShell, retired = session.IsRetired, leaseActive = session.IsLeaseActive, commands = session.CommandCount, shellOpens = session.ShellOpenCount, shellRetirements = session.ShellRetirementCount });
                }
                else if (op == "status")
                {
                    Reply(new { id, ok = true, status = session.Status() });
                }
                else if (op == "open-shell")
                {
                    session.OpenPersistentShell();
                    Reply(new { id, ok = true, persistentShell = true });
                }
                else if (op == "close-shell")
                {
                    session.ClosePersistentShell();
                    Reply(new { id, ok = true, persistentShell = false });
                }
                else if (op == "revoke")
                {
                    bool newly = session.RevokeLease("cli-revoke");
                    Reply(new { id, ok = true, revoked = true, newlyRevoked = newly, persistentShell = session.HasPersistentShell, status = session.Status() });
                }
                else if (op == "close")
                {
                    session.ClosePersistentShell();
                    Reply(new { id, ok = true, closed = true });
                    return 0;
                }
                else if (op == "exec")
                {
                    string cmd = root.GetProperty("command").GetString() ?? "";
                    int to = root.TryGetProperty("timeout", out var tv) ? tv.GetInt32() : 60;
                    bool? useSh = root.TryGetProperty("shell", out var sv) ? sv.GetBoolean() : null;
                    string? cwd = root.TryGetProperty("cwd", out var cv) ? cv.GetString() : null;
                    var r = session.ExecDetailed(cmd, to, useSh, cwd);
                    Reply(new { id, exit = r.Exit, output = r.Output, elapsedMs = r.ElapsedMs, kind = AgentCommandKinds.Describe(r.Kind), retired = r.Retired, retirementReason = r.RetirementReason, timing = r.Timing.ToJson(), persistentShell = session.HasPersistentShell });
                }
                else if (op == "run")
                {
                    string path = root.GetProperty("path").GetString() ?? "";
                    string[] args = root.TryGetProperty("args", out var av)
                        ? av.EnumerateArray().Select(e => e.GetString() ?? throw new ArgumentException("null arg")).ToArray()
                        : [];
                    string cwd = root.TryGetProperty("cwd", out var cv) ? cv.GetString() ?? "/" : "/";
                    byte[] stdin = root.TryGetProperty("stdinBase64", out var sb) ? Convert.FromBase64String(sb.GetString() ?? "") : [];
                    int to = root.TryGetProperty("timeout", out var tv) ? tv.GetInt32() : 120;
                    string abi = root.TryGetProperty("abi", out var abv) ? abv.GetString() ?? "native" : "native";
                    var r = session.RunDetailed(path, args, cwd, stdin, to, abi);
                    Reply(new { id, exit = r.Exit, stdoutBase64 = Convert.ToBase64String(r.Stdout), stderrBase64 = Convert.ToBase64String(r.Stderr), elapsedMs = r.ElapsedMs, kind = AgentCommandKinds.Describe(r.Kind), retired = r.Retired, retirementReason = r.RetirementReason, timing = r.Timing.ToJson() });
                }
                else if (op == "read")
                {
                    string path = root.GetProperty("path").GetString() ?? "";
                    var r = session.Call(new("get", path));
                    Reply(new { id, exit = r.Exit, base64 = r.Base64 });
                }
                else if (op == "write")
                {
                    string path = root.GetProperty("path").GetString() ?? "";
                    string b64 = root.GetProperty("base64").GetString() ?? "";
                    var r = session.Call(new("put", path, b64));
                    Reply(new { id, exit = r.Exit });
                }
                else
                {
                    Reply(new { id, error = "unknown session op: " + op });
                }
            }
            catch (Exception ex)
            {
                var last = session.LastCommandSnapshot();
                object? timing = null;
                if (last != null) timing = last.Timing.ToJson();
                Reply(new { id, error = ex.GetBaseException().Message, kind = last == null ? null : AgentCommandKinds.Describe(last.Kind), retired = last?.Retired, retirementReason = last?.RetirementReason, timing, persistentShell = session.HasPersistentShell });
            }
            finally
            {
                buf.Clear();
            }
        }
    }
}
