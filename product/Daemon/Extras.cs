// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Chrix.Product;

internal static class Extras
{
    const int InvalidParams = -32602, Unsupported = -32003, NotFound = -32004, Conflict = -32005;
    const int FetchInputLimit = 32 * 1024;

    internal interface IHostCommandListLease : IDisposable
    {
        IReadOnlySet<string> Aliases { get; }
    }

    internal static Func<Instance, string, string, IHostCommandListLease?>? AcquireHostCommandListGrant { private get; set; }

    internal static async Task<object> Handle(RpcCall call) => call.Method switch
    {
        "guest.fetch" => await FetchAsync(call),
        "shm.list" or "shm.create" or "shm.stat" or "shm.read" or "shm.write" or "shm.close" => await ShmAsync(call),
        "hostCommands.list" => await HostCommandListAsync(call),
        // The legacy broker dequeues across *all* aliases and accepts bare uint callback IDs.
        // Do not claim any callbacks until P1 provides an atomic binding-filtered broker protocol.
        "hostCommands.poll" or "hostCommands.reply" => throw new RpcFault(Unsupported, "Authorized host callbacks are unavailable"),
        "session.open" or "session.status" or "session.run" or "session.exec" or "session.close" => await SessionAsync(call),
        _ => throw new RpcFault(Unsupported, "Unsupported extended operation")
    };

    static string RunningId(Instance instance)
    {
        if (!Catalog.Running(instance)) throw new RpcFault(Conflict, "Machine is not running");
        return Lifecycle.RunId(instance);
    }

    static void CheckRun(Instance instance, string runId)
    {
        if (RunningId(instance) != runId) throw new RpcFault(Conflict, "Machine run has changed");
    }

    static async Task<Outcome> BrokerAsync(Instance instance, string runId, Operation op, CancellationToken cancel)
    {
        try
        {
            return await Task.Run(() =>
            {
                cancel.ThrowIfCancellationRequested();
                CheckRun(instance, runId);
                return Workspace.Call(instance.Name, op, cancel, expectedId: instance.Id);
            }, cancel);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            throw new RpcFault(NotFound, "Machine is no longer registered");
        }
        catch (Exception ex) when (ex is TimeoutException or IOException or UnauthorizedAccessException)
        {
            throw new RpcFault(Conflict, "Machine control is unavailable");
        }
    }

    // Include one sentinel byte. A short read on a pipe isn't EOF, and reaching the limit
    // without EOF isn't a complete upload. In particular, never commit just the prefix for shm.write.
    static async Task<byte[]> UploadAsync(Stream source, int limit, CancellationToken cancel, bool exact = false)
    {
        byte[] buffer = new byte[limit + 1];
        int received = await source.ReadAtLeastAsync(buffer, buffer.Length, false, cancel);
        if (received > limit || (exact && received != limit))
            throw new RpcFault(InvalidParams, exact ? "Upload length does not match lengthBytes" : "Upload exceeds the backend byte limit");
        return buffer[..received];
    }

    static int Seconds(int milliseconds) => (milliseconds - 1) / 1000 + 1;

    static async Task<object> FetchAsync(RpcCall call)
    {
        var instance = call.Instance;
        string runId = RunningId(instance);
        string method = call.Str("method", "GET");
        string path = call.Str("path");
        int port = call.Int("port"), timeoutMs = call.Int("timeoutMs", 15000);
        if (call.Has("stdin") && method is "GET" or "HEAD")
            throw new RpcFault(InvalidParams, "GET and HEAD cannot have a request body");
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(call.Cancellation);
        deadline.CancelAfter(timeoutMs);
        var cancel = deadline.Token;
        try
        {
            byte[] input = call.Has("stdin") ? await UploadAsync(call.Stream("stdin"), FetchInputLimit, cancel) : [];
            Operation op;
            try { op = GuestHttp.BuildOperation(port, path, method, null, input, Seconds(timeoutMs)); }
            catch (ArgumentException) { throw new RpcFault(InvalidParams, "Invalid guest HTTP request"); }

            var reply = await BrokerAsync(instance, runId, op, cancel);
            if (reply.Exit == 111) throw new RpcFault(NotFound, "No listener on this guest loopback port");
            if (reply.Exit != 0) throw new RpcFault(Conflict, "Guest loopback HTTP exchange failed");
            (int status, string statusText, Dictionary<string, string> headers, byte[] body) decoded;
            try { decoded = GuestHttp.Read(Convert.FromBase64String(reply.Base64), method); }
            catch (Exception ex) when (ex is InvalidDataException or FormatException or ArgumentException or IndexOutOfRangeException)
            {
                throw new RpcFault(Conflict, "Invalid response from guest loopback service");
            }
            var (status, statusText, headers, body) = decoded;
            if (headers.Count > 128 || body.Length > 65536 || headers.Values.Any(value => value.Length > 8192))
                throw new RpcFault(Conflict, "Guest HTTP response exceeds the metadata or body limit");
            CheckRun(instance, runId);
            await call.Stream("stdout").WriteAsync(body, cancel);
            return new { status, statusText, headers, bodyBytes = body.Length };
        }
        catch (OperationCanceledException) when (deadline.IsCancellationRequested && !call.Cancellation.IsCancellationRequested)
        {
            throw new RpcFault(Conflict, "Guest loopback HTTP exchange timed out");
        }
    }

    sealed record RegionInfo(string Region, int SizeBytes, bool Writable, long Generation);

    static RegionInfo Region(JsonElement value) => new(value.GetProperty("name").GetString()!,
        value.GetProperty("size").GetInt32(), value.GetProperty("writable").GetBoolean(), value.GetProperty("generation").GetInt64());

    static RpcFault ShmFault(int errno) => errno switch
    {
        2 or 13 => new RpcFault(NotFound, "Shared-memory region or grant is not available"),
        22 => new RpcFault(InvalidParams, "Invalid shared-memory operation or slice"),
        17 or 28 => new RpcFault(Conflict, "Shared-memory region already exists or quota was reached"),
        _ => new RpcFault(Conflict, "Shared-memory broker operation failed")
    };

    static async Task<object> ShmAsync(RpcCall call)
    {
        var instance = call.Instance;
        string action = call.Method[4..];
        if (!Catalog.Running(instance))
        {
            if (action == "list") return new { regions = Array.Empty<RegionInfo>() };
            throw ShmFault(13);
        }
        string runId = RunningId(instance);
        string region = call.Str("region");
        int offset = call.Int("offsetBytes"), length = call.Int("lengthBytes");
        var cancel = call.Cancellation;
        byte[] data = action == "write" ? await UploadAsync(call.Stream("streamId"), length, cancel, exact: true) : [];
        Outcome reply;
        // No client stream I/O while holding the binding. In particular, resolve the *current*
        // sharedMemory grant after the writer has supplied exactly lengthBytes and then EOF.
        // The final grant check and data operation share the broker revoke lock.
        {
            if (!LiveGrants.ListPermissions(instance).Any(x => x.Kind == "sharedMemory"))
            {
                if (action == "list") return new { regions = Array.Empty<RegionInfo>() };
                throw ShmFault(13);
            }
            byte[] request;
            if (action is "read" or "write")
            {
                var name = Encoding.ASCII.GetBytes(region);
                request = new byte[16 + name.Length + data.Length];
                "CSHM"u8.CopyTo(request);
                request[4] = action == "read" ? (byte)1 : (byte)2;
                request[5] = (byte)name.Length;
                BinaryPrimitives.WriteInt32LittleEndian(request.AsSpan(8), offset);
                BinaryPrimitives.WriteInt32LittleEndian(request.AsSpan(12), length);
                name.CopyTo(request, 16);
                data.CopyTo(request, 16 + name.Length);
            }
            else
            {
                bool writable = call.Bool("writable", true);
                request = JsonSerializer.SerializeToUtf8Bytes(new ShmStore.ShmRequest(action,
                    action == "list" ? null : region, Size: call.Int("sizeBytes"), Writable: writable));
            }
            reply = await BrokerAsync(instance, runId, new("machine-shm", Convert.ToBase64String(Encoding.ASCII.GetBytes(runId)), Convert.ToBase64String(request)), cancel);
        }
        if (reply.Exit != 0)
        {
            if (action == "list" && reply.Exit == 13) return new { regions = Array.Empty<RegionInfo>() };
            throw ShmFault(reply.Exit);
        }
        byte[] raw = Convert.FromBase64String(reply.Base64);
        if (action is "read" or "write")
        {
            if (raw.Length < 20 || !raw.AsSpan(0, 4).SequenceEqual("CSHM"u8))
                throw new RpcFault(Conflict, "Invalid shared-memory broker reply");
            int errno = BinaryPrimitives.ReadInt32LittleEndian(raw.AsSpan(4));
            if (errno != 0) throw ShmFault(errno);
            long generation = BinaryPrimitives.ReadInt64LittleEndian(raw.AsSpan(8));
            int returned = action == "read" ? length : 0;
            if (generation < 1 || raw.Length != 20 + returned || BinaryPrimitives.ReadInt32LittleEndian(raw.AsSpan(16)) != returned)
                throw new RpcFault(Conflict, "Invalid shared-memory result size or generation");
            if (action == "write") return new { bytesWritten = length, generation };
            CheckRun(instance, runId);
            await call.Stream("streamId").WriteAsync(raw.AsMemory(20), cancel);
            return new { bytesRead = length, generation };
        }
        using var document = JsonDocument.Parse(raw);
        var result = document.RootElement;
        if (!result.GetProperty("ok").GetBoolean())
        {
            int errno = result.GetProperty("errno").GetInt32();
            if (action == "list" && errno == 13) return new { regions = Array.Empty<RegionInfo>() };
            throw ShmFault(errno);
        }
        return action switch
        {
            "list" => new { regions = result.GetProperty("regions").EnumerateArray().Select(Region).ToArray() },
            "close" => new { closed = true },
            _ => Region(result)
        };
    }

    static async Task<object> HostCommandListAsync(RpcCall call)
    {
        var instance = call.Instance;
        var acquireGrant = AcquireHostCommandListGrant;
        if (acquireGrant == null || !Catalog.Running(instance)) return new { commands = Array.Empty<string>() };
        string runId = RunningId(instance);
        using var grant = acquireGrant(instance, runId, call.ConnectionId);
        if (grant == null) return new { commands = Array.Empty<string>() };
        var reply = await BrokerAsync(instance, runId, new("hostcmd-list", ""), call.Cancellation);
        if (reply.Exit == 13) return new { commands = Array.Empty<string>() };
        if (reply.Exit != 0) throw new RpcFault(Conflict, "Host-command broker is unavailable");
        using var response = JsonDocument.Parse(Convert.FromBase64String(reply.Base64));
        var approved = new HashSet<string>(grant.Aliases, StringComparer.Ordinal);
        var commands = response.RootElement.GetProperty("allowed").EnumerateArray().Select(alias => alias.GetString()!)
            .Where(approved.Contains).Distinct(StringComparer.Ordinal).ToArray();
        return new { commands };
    }

    const int SessionInputLimit = 48 * 1024, MaxSessions = 128, MaxSessionsPerConnection = 16, MaxSessionsPerRun = 8;
    // Broker/guest PTY handles expire after 60 s without activity; expire the lease conservatively
    // rather than report an idle shell alive or silently reopen it with a different cwd/environment.
    const int ShellIdleMs = 55_000;
    // Guest `pty-io` accepts 16 KiB per request; write chunks stay below that. The shell is a
    // text channel, so its captured output keeps the same 64 KiB bound as the legacy reader.
    const int ShellChunkBytes = 4000, ShellOutputBytes = 65_536;
    // The guest agent's own outcome for an execution whose host request was withdrawn: it answers
    // the next poll with "gone", kills the process group and reports 130 (native/g3/guest/agent.c).
    // `chrix live exec` reports the same 130 for a cancelled execution.
    const int CancelledExit = 130;
    // Every registry critical section lives in a synchronous helper: a lock owned by a method
    // that also carries an async state machine is compiled with the compiler's "run finally
    // bodies" guard, which must not decide whether a monitor is released.
    static readonly object SessionGate = new();
    static void GateIn() => Monitor.Enter(SessionGate);
    static void GateOut() => Monitor.Exit(SessionGate);

    static void CountSessionOut()
    {
        GateIn();
        try { sessionCount--; }
        finally { GateOut(); }
    }
    static readonly Dictionary<string, SessionLease> Sessions = new(StringComparer.Ordinal);
    static readonly HashSet<string> SessionOwners = new(StringComparer.Ordinal);
    static int sessionCount;

    sealed class SessionLease(Instance instance, string runId, string owner, bool persistent)
    {
        internal readonly string Id = Guid.NewGuid().ToString("N"), RunId = runId, Owner = owner;
        internal readonly Instance Instance = instance;
        internal readonly bool Persistent = persistent;
        internal readonly GuestExecSession Backend = new(instance.Name, instance.Id);
        internal readonly CancellationTokenSource Lost = new();
        // Held during initial open, then by at most one operation; release only after backend I/O stops.
        internal readonly SemaphoreSlim Gate = new(0, 1);
        internal Task? Closing;
        internal long LastShellActivity;
        // The guest PTY is owned here rather than by GuestExecSession: a cancelled command is
        // interrupted through its own foreground job group instead of retiring the shell, so the
        // shell's working directory and environment survive the cancellation.
        internal string? ShellHandle;
        internal long ShellProcess;
        internal int ShellReady;

        internal object Describe() => new { sessionId = Id, instanceId = Instance.Id, persistentShell = Persistent };
    }

    static Task RetireSessionLocked(SessionLease session)
    {
        if (session.Closing != null) return session.Closing;
        Sessions.Remove(session.Id);
        Task stopped = session.Lost.CancelAsync();
        return session.Closing = Task.Run(async () =>
        {
            try { await stopped; }
            finally
            {
                await session.Gate.WaitAsync();
                try
                {
                    CloseShell(session);
                    session.Backend.Dispose();
                }
                finally
                {
                    session.Lost.Dispose();
                    session.Gate.Dispose();
                    CountSessionOut();
                }
            }
        });
    }

    static Task RetireSession(SessionLease session)
    {
        GateIn();
        try { return RetireSessionLocked(session); }
        finally { GateOut(); }
    }

    static void DisconnectSessions(string owner)
    {
        GateIn();
        try
        {
            SessionOwners.Remove(owner);
            foreach (var session in Sessions.Values.Where(s => s.Owner == owner).ToArray())
                _ = RetireSessionLocked(session);
        }
        finally { GateOut(); }
    }

    // May be called by the lifecycle owner as soon as the corresponding run stops. Lookup
    // and dispatch still check the generation (also covers callers outside this stop path).
    internal static void RetireRun(Instance instance, string runId)
    {
        GateIn();
        try
        {
            foreach (var session in Sessions.Values.Where(s => s.Instance.Id == instance.Id && s.RunId == runId).ToArray())
                _ = RetireSessionLocked(session);
        }
        finally { GateOut(); }
    }

    static async Task<object> OpenSessionAsync(RpcCall call)
    {
        Instance instance = call.Instance;
        string owner = call.ConnectionId, runId = RunningId(instance);
        SessionLease session = RegisterSession(call, instance, runId, owner, out bool subscribe);
        try
        {
            if (subscribe) call.OnDisconnect(() => DisconnectSessions(owner));
            using var cancelled = CancellationTokenSource.CreateLinkedTokenSource(session.Lost.Token, call.Cancellation);
            if (session.Persistent)
            {
                await Task.Run(() =>
                {
                    CheckRun(instance, runId);
                    OpenShell(session, cancelled.Token);
                }, cancelled.Token);
            }
            cancelled.Token.ThrowIfCancellationRequested();
            CheckRun(instance, runId);
            return session.Describe();
        }
        catch
        {
            _ = RetireSession(session);
            throw;
        }
        finally { session.Gate.Release(); }
    }

    // Admits one persistent or one-shot lease against the per-run and per-connection budget,
    // dropping leases whose run or idle shell already expired.
    static SessionLease RegisterSession(RpcCall call, Instance instance, string runId, string owner, out bool subscribe)
    {
        GateIn();
        try
        {
            long now = Environment.TickCount64;
            foreach (var stale in Sessions.Values.Where(s => s.Instance.Name == instance.Name &&
                (s.Instance.Id != instance.Id || s.RunId != runId || ShellExpired(s, now))).ToArray())
                _ = RetireSessionLocked(stale);
            if (sessionCount >= MaxSessions || Sessions.Values.Count(s => s.Owner == owner) >= MaxSessionsPerConnection ||
                Sessions.Values.Count(s => s.Instance.Id == instance.Id && s.RunId == runId) >= MaxSessionsPerRun)
                throw new RpcFault(Conflict, "Guest session slots are busy");
            call.Cancellation.ThrowIfCancellationRequested();
            var session = new SessionLease(instance, runId, owner, call.Bool("persistentShell", true));
            Sessions.Add(session.Id, session);
            sessionCount++;
            subscribe = SessionOwners.Add(owner);
            return session;
        }
        finally { GateOut(); }
    }

    // Fast ownership probe for foreign or unknown leases, bounded so one busy registry cannot
    // turn another client's stale id into an unbounded wait.
    static bool SessionOwned(RpcCall call, string key)
    {
        if (!Monitor.TryEnter(SessionGate, TimeSpan.FromSeconds(1)))
            throw new RpcFault(Conflict, "Session registry busy");
        try
        {
            return Sessions.TryGetValue(key, out var lease) && lease.Owner == call.ConnectionId && lease.Instance.Id == call.Instance.Id;
        }
        finally { Monitor.Exit(SessionGate); }
    }

    // Resolves the caller's lease and claims its single-operation gate (status and close need no
    // claim). Runs synchronously so the registry lock and the claim stay paired.
    static SessionLease ClaimSession(RpcCall call, string? runId, out Task? closing, out object? status)
    {
        GateIn();
        try
        {
            var s = FindSessionLocked(call, runId);
            closing = null;
            status = null;
            if (call.Method == "session.status") status = s.Describe();
            else if (call.Method == "session.close") closing = RetireSessionLocked(s);
            else if (!s.Gate.Wait(0)) throw new RpcFault(Conflict, "Guest session is busy");
            return s;
        }
        finally { GateOut(); }
    }

    // Opens the session's persistent guest shell and completes the marker handshake. The shell's
    // PID is captured so an interrupted command can be signalled by its foreground job group.
    static void OpenShell(SessionLease session, CancellationToken cancel)
    {
        if (Volatile.Read(ref session.ShellReady) != 0) return;
        try
        {
            Outcome open = session.Backend.Call(new Operation("pty-open", "/bin/bash",
                Convert.ToBase64String(GuestTerminal.Geometry(200, 40)), 10), cancel);
            if (open.Exit != 0) throw new IOException($"pty-open: guest error {open.Exit}");
            session.ShellHandle = GuestTerminal.Token(Convert.FromBase64String(open.Base64));
            string nonce = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
            string marker = $"__CHRIX_INIT_{nonce}__";
            // Split the literal prefix and nonce across printf arguments so PTY echo before
            // `stty -echo` can never match the marker; add the shell PID for interrupt targeting.
            string script = $"stty -echo -onlcr 2>/dev/null; PS1=''; PS2=''; PROMPT_COMMAND=''; printf '%s%s:%d\\n' '__CHRIX_INIT_' '{nonce}__' $$\n";
            string text = ShellExchange(session, session.ShellHandle, script, 15_000, cancel, CancellationToken.None,
                t => LineAfter(t, marker) != null);
            string identity = LineAfter(text, marker)!;
            if (!long.TryParse(identity.TrimStart(':').Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out long pid) || pid <= 0)
                throw new IOException("invalid guest shell identity");
            session.ShellProcess = pid;
            Volatile.Write(ref session.LastShellActivity, Environment.TickCount64);
            Volatile.Write(ref session.ShellReady, 1);
        }
        catch
        {
            CloseShell(session);
            throw;
        }
    }

    // Releases the session-owned guest PTY. Never reports success for a failed pty-close:
    // the worker lease or the guest PTY lease already owns the teardown in that case.
    static void CloseShell(SessionLease session)
    {
        string? handle = session.ShellHandle;
        session.ShellHandle = null;
        session.ShellProcess = 0;
        Volatile.Write(ref session.ShellReady, 0);
        if (handle == null) return;
        try
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(session.Lost.Token);
            limit.CancelAfter(TimeSpan.FromSeconds(5));
            _ = session.Backend.Call(new Operation("pty-close", handle, "", 5), limit.Token);
        }
        catch (Exception ex) when (ex is not RpcFault) { /* A retired worker already owns the PTY teardown. */ }
    }

    // Returns the text between `marker` and its terminating newline, or null while that line is
    // still incomplete. PTY output is a byte stream that may split a line across exchanges.
    static string? LineAfter(string text, string marker)
    {
        int idx = text.IndexOf(marker, StringComparison.Ordinal);
        if (idx < 0) return null;
        int start = idx + marker.Length, newline = text.IndexOf('\n', start);
        return newline < 0 ? null : text[start..newline];
    }

    // Pumps one framed guest shell script through the session PTY until the caller's marker check
    // is satisfied. `interrupt` is polled between exchanges: when it answers true the foreground
    // job group is signalled (SIGTERM, then SIGKILL) and the exchange keeps waiting, so the shell
    // survives and reports the interrupted command's own 128+signal exit status.
    static string ShellExchange(SessionLease session, string handle, string script, int timeoutMs,
        CancellationToken abort, CancellationToken expired, Func<string, bool> complete, Func<bool>? interrupt = null)
    {
        byte[] pending = Encoding.UTF8.GetBytes(script);
        int sent = 0;
        var accumulated = new MemoryStream();
        long deadline = Environment.TickCount64 + Math.Max(timeoutMs, 1);
        long signalledAt = Environment.TickCount64 - 1000, firstSignalAt = 0;
        try
        {
            for (; ; )
            {
                abort.ThrowIfCancellationRequested();
                if (expired.IsCancellationRequested || Environment.TickCount64 >= deadline)
                    throw new PersistentWorkerTimeoutException("persistent guest shell command timed out");
                byte[] chunk = sent < pending.Length
                    ? pending[sent..Math.Min(sent + ShellChunkBytes, pending.Length)]
                    : [];
                Outcome reply;
                using (var round = CancellationTokenSource.CreateLinkedTokenSource(abort, expired))
                {
                    try
                    {
                        reply = session.Backend.Call(new Operation("pty-io", handle, Convert.ToBase64String(chunk), 10), round.Token);
                    }
                    catch (OperationCanceledException) when (!abort.IsCancellationRequested)
                    {
                        throw new PersistentWorkerTimeoutException("persistent guest shell command timed out");
                    }
                }
                if (reply.Exit != 0) throw new IOException($"pty-io: guest error {reply.Exit}");
                var batch = GuestTerminal.Parse(Convert.FromBase64String(reply.Base64), chunk.Length);
                sent += batch.Accepted;
                if (batch.Output.Length > 0)
                {
                    if (accumulated.Length + batch.Output.Length > ShellOutputBytes + 256)
                        throw new PersistentWorkerOutputLimitException("persistent guest shell output exceeded 64 KiB limit");
                    accumulated.Write(batch.Output);
                    Volatile.Write(ref session.LastShellActivity, Environment.TickCount64);
                    string text = Encoding.UTF8.GetString(accumulated.GetBuffer(), 0, (int)accumulated.Length);
                    if (complete(text)) return text;
                }
                if (batch.Exit is int exited)
                    throw new PersistentWorkerShellExitedException($"persistent guest shell exited unexpectedly ({exited})");
                // Only after the whole script was accepted, and only the foreground job group.
                // A cancellation that raced the dispatch is retried until the job really exists.
                if (interrupt?.Invoke() == true && sent >= pending.Length && Environment.TickCount64 - signalledAt >= 250)
                {
                    signalledAt = Environment.TickCount64;
                    if (firstSignalAt == 0) firstSignalAt = signalledAt;
                    InterruptForeground(session, abort, signalledAt - firstSignalAt >= 500 ? "KILL" : "TERM");
                }
            }
        }
        catch (Exception ex) when (ex is not RpcFault && ex is not OperationCanceledException)
        {
            // Timeout, output-limit, protocol and transport failures leave the shell in an
            // unknown state: retire it rather than reuse a possibly mid-command PTY.
            CloseShell(session);
            throw;
        }
    }

    // Signals only the terminal's foreground job group (the command), located through the shell's
    // /proc/<pid>/stat tpgid field. The shell keeps its own process group, so it survives with its
    // working directory and environment and then reports the command's own 128+signal status.
    // SIGINT would abort the whole framed command line inside an interactive bash, so the job is
    // terminated with SIGTERM (as the exec relay does) and escalated to SIGKILL when it lingers.
    static void InterruptForeground(SessionLease session, CancellationToken abort, string signal)
    {
        string script =
            "s=$(cat /proc/" + session.ShellProcess.ToString(CultureInfo.InvariantCulture) + "/stat 2>/dev/null) || exit 3; " +
            "s=${s##*) }; set -- $s; case \"$6\" in ''|0|\"$3\") exit 3;; esac; kill -" + signal + " -\"$6\" 2>/dev/null || exit 4";
        try { _ = session.Backend.Call(new Operation("exec", script, Timeout: 10), abort); }
        catch (Exception ex) when (ex is not RpcFault) { /* Best effort; the pump retries while the command runs. */ }
    }

    static string SingleQuoteSh(string value) => "'" + value.Replace("'", "'\\''", StringComparison.Ordinal) + "'";

    // One framed persistent-shell command. The markers are unpredictable per call, and the shell
    // reports the command's own status, so an interrupted command yields 128+signal (143 for the
    // SIGTERM that ends the job group).
    static (int Exit, string Output) ShellCommand(SessionLease session, string command, string? cwd, int timeoutMs,
        Func<bool> cancelled, CancellationToken abort, CancellationToken expired)
    {
        string handle = session.ShellHandle ?? throw new RpcFault(NotFound, "Persistent guest shell retired");
        string nonce = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
        string startMark = $"__CHRIX_S_{nonce}__";
        string endMark = $"__CHRIX_E_{nonce}__:";
        string body = cwd != null ? $"( cd -- {SingleQuoteSh(cwd)} && {{ {command}\n}} )" : $"{{ {command}\n}}";
        // Split prefix/nonce across printf arguments so echoed input can never match the markers.
        string script = $"printf '%s%s\\n' '__CHRIX_S_' '{nonce}__'; {body}; __cxs=$?; printf '%s%s:%d\\n' '__CHRIX_E_' '{nonce}__' \"$__cxs\"\n";
        string text = ShellExchange(session, handle, script, timeoutMs, abort, expired,
            t => LineAfter(t, endMark) != null, cancelled);
        int sIdx = text.IndexOf(startMark, StringComparison.Ordinal);
        int eIdx = text.IndexOf(endMark, sIdx >= 0 ? sIdx + startMark.Length : 0, StringComparison.Ordinal);
        if (sIdx < 0 || eIdx < 0)
            throw new PersistentWorkerProtocolException("corrupted persistent shell frame");
        int contentStart = text.IndexOf('\n', sIdx + startMark.Length);
        if (contentStart < 0 || contentStart > eIdx) contentStart = sIdx + startMark.Length;
        else contentStart++;
        string exitText = text[(eIdx + endMark.Length)..];
        int nlEnd = exitText.IndexOf('\n');
        exitText = (nlEnd >= 0 ? exitText[..nlEnd] : exitText).Trim();
        int code = int.TryParse(exitText, NumberStyles.None, CultureInfo.InvariantCulture, out int parsed) ? parsed : 1;
        return (code, text[contentStart..eIdx]);
    }

    static bool ShellExpired(SessionLease s, long now)
    {
        long last = Volatile.Read(ref s.LastShellActivity);
        return Volatile.Read(ref s.ShellReady) != 0 && s.Gate.CurrentCount != 0 && now - last >= ShellIdleMs;
    }

    static SessionLease FindSessionLocked(RpcCall call, string? currentRun)
    {
        if (!Sessions.TryGetValue(call.Str("sessionId"), out var s) || s.Owner != call.ConnectionId || s.Instance.Id != call.Instance.Id)
            throw new RpcFault(NotFound, "Guest session not found");
        if (currentRun != s.RunId || ShellExpired(s, Environment.TickCount64))
        {
            _ = RetireSessionLocked(s);
            throw new RpcFault(NotFound, "Guest session expired");
        }
        return s;
    }

    static async Task<object> SessionAsync(RpcCall call)
    {
        try
        {
            if (call.Method == "session.open") return await OpenSessionAsync(call);
            var instance = call.Instance;
            var key = call.Str("sessionId");
            // Fail fast on foreign leases without probing the current run or
            // waiting for another client's PTY shutdown to complete.
            if (!SessionOwned(call, key))
            {
                call.Phase("session-denied");
                throw new RpcFault(NotFound, "Guest session not found");
            }
            call.Phase("session-owner");
            string? runId = Catalog.Running(instance) ? Lifecycle.RunId(instance) : null;
            SessionLease s = ClaimSession(call, runId, out Task? closing, out object? status);
            if (status != null) return status;
            if (closing != null)
            {
                call.Phase("session-retiring");
                await closing;
                return new { closed = true };
            }
            try { return await SessionCommandAsync(call, s); }
            finally { s.Gate.Release(); }
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException or UnauthorizedAccessException)
        {
            throw new RpcFault(NotFound, "Guest session or machine is no longer available");
        }
        catch (Exception ex) when (ex is IOException or TimeoutException or InvalidDataException or JsonException or FormatException)
        {
            throw new RpcFault(Conflict, "Guest session control is unavailable");
        }
    }

    static async Task<object> SessionCommandAsync(RpcCall call, SessionLease s)
    {
        bool shell = call.Method == "session.exec";
        bool persistent = shell && call.Bool("persistentShell", s.Persistent);
        string? cwd = call.Has("cwd") ? call.Str("cwd") : null;
        string command = shell ? call.Str("command") : "";
        if (persistent)
        {
            // The existing PTY is a text channel with a single combined output. Do not silently
            // drop caller input, label merged output as independent stderr, or fallback to /bin/sh.
            if (call.Has("stdin") || call.Has("stderr"))
                throw new RpcFault(Unsupported, "Persistent guest shell does not support stdin or separate stderr; use one-shot execution");
            command = "{\n" + command + "\n} </dev/null 2>/dev/null";
            int cwdBytes = cwd == null ? 0 : Encoding.UTF8.GetByteCount(SingleQuoteSh(cwd)) + 32;
            const int LegacyScriptLimit = 3900, MarkerReserve = 256;
            if (Encoding.UTF8.GetByteCount(command) + cwdBytes > LegacyScriptLimit - MarkerReserve)
                throw new RpcFault(InvalidParams, "Persistent shell command exceeds the guest PTY framing limit");
        }
        using var execution = Execution.BeginSession(call, s.RunId);
        using var outPipe = call.TakeStream("stdout");
        using var errPipe = call.TakeStream("stderr");
        long started = Stopwatch.GetTimestamp();
        int timeoutMs = Math.Min(call.Int("timeoutMs", 120_000), 120_000);
        using var deadline = new CancellationTokenSource(timeoutMs);
        // Connection loss, session retirement and the deadline abort the backend request.
        // exec.cancel (direct cancellation) deliberately does not: the waiting call must still
        // settle with the guest's final exit status, so cancellation is relayed to the guest job
        // instead of turning the call into an RPC error before the command has terminated.
        using var abortSource = CancellationTokenSource.CreateLinkedTokenSource(s.Lost.Token, call.Cancellation);
        var abort = abortSource.Token;
        var expired = deadline.Token;
        bool CancelRequested() => execution.Cancellation.IsCancellationRequested && !abort.IsCancellationRequested;
        bool executed = false;
        try
        {
            byte[] input = call.Has("stdin") ? await UploadAsync(call.Stream("stdin"), SessionInputLimit, abort) : [];
            (int Exit, byte[] Stdout, byte[] Stderr) result;
            if (persistent)
            {
                result = await Task.Run(() =>
                {
                    CheckRun(s.Instance, s.RunId);
                    if (Volatile.Read(ref s.ShellReady) == 0)
                        throw new RpcFault(NotFound, Volatile.Read(ref s.LastShellActivity) != 0
                            ? "Persistent guest shell retired" : "Persistent guest shell is not available");
                    if (CancelRequested()) return (CancelledExit, Array.Empty<byte>(), Array.Empty<byte>());
                    try { execution.MarkDispatched(); }
                    catch (OperationCanceledException) when (!abort.IsCancellationRequested)
                    {
                        // exec.cancel raced the dispatch: the guest command never starts, and the
                        // result settles as a cancelled execution rather than an RPC error.
                        return (CancelledExit, Array.Empty<byte>(), Array.Empty<byte>());
                    }
                    var r = ShellCommand(s, command, cwd, timeoutMs, CancelRequested, abort, expired);
                    execution.ConfirmExit(r.Exit);
                    Volatile.Write(ref s.LastShellActivity, Environment.TickCount64);
                    // The legacy reader decodes the PTY as text. It cannot distinguish a literal
                    // U+FFFD from replacement of malformed UTF-8, so do not report lossless output.
                    if (call.Has("stdout") && r.Output.Contains('\ufffd'))
                        throw new RpcFault(Conflict, "Guest shell ran but its output cannot be sent losslessly");
                    return (r.Exit, Encoding.UTF8.GetBytes(r.Output), Array.Empty<byte>());
                }, abort);
            }
            else
            {
                string[] argv = shell ? ["/bin/sh", "-c", command] :
                    call.Params.GetProperty("argv").EnumerateArray().Select(e => e.GetString()!).ToArray();
                string abi = shell ? "native" : call.Str("abi", "native");
                result = await Task.Run(() =>
                {
                    CheckRun(s.Instance, s.RunId);
                    try { execution.MarkDispatched(); }
                    catch (OperationCanceledException) when (!abort.IsCancellationRequested)
                    {
                        return (CancelledExit, Array.Empty<byte>(), Array.Empty<byte>());
                    }
                    string guestAbi = SessionAbi(s.Instance, abi);
                    Operation op;
                    try { op = GuestProgram.ForAbi(guestAbi, argv[0], argv[1..], cwd ?? "/", input, Seconds(timeoutMs)); }
                    catch (Exception ex) when (ex is InvalidDataException or ArgumentException)
                    { throw new RpcFault(InvalidParams, "Guest argv, cwd or stdin exceeds the structured execution envelope"); }
                    using var round = CancellationTokenSource.CreateLinkedTokenSource(abort, expired, execution.Cancellation);
                    try
                    {
                        var r = s.Backend.Call(op, round.Token);
                        if (r.Exit == 124 && r.Base64.Length == 0) return (124, Array.Empty<byte>(), Array.Empty<byte>());
                        var (stdout, stderr) = GuestProgram.Split(r);
                        execution.ConfirmExit(r.Exit);
                        return (r.Exit, stdout, stderr);
                    }
                    catch (OperationCanceledException) when (CancelRequested())
                    {
                        // exec.cancel withdrew the broker request, so the guest agent answers the
                        // next poll with "gone" and kills the process group with its own cancelled
                        // status (130), the same outcome `chrix live exec` reports. The dropped reply
                        // carries no interim output, which is why this path publishes none.
                        execution.ConfirmExit(CancelledExit);
                        return (CancelledExit, Array.Empty<byte>(), Array.Empty<byte>());
                    }
                }, abort);
            }
            executed = true;
            CheckRun(s.Instance, s.RunId);
            if (result.Exit is < 0 or > 255) throw new RpcFault(Conflict, "Invalid guest exit result");
            await Task.WhenAll(outPipe.WriteAsync(result.Stdout, abort).AsTask(),
                errPipe.WriteAsync(result.Stderr, abort).AsTask());
            return new { exit = result.Exit, elapsedMs = Stopwatch.GetElapsedTime(started).Ticks / TimeSpan.TicksPerMillisecond };
        }
        catch (Exception ex) when (ex is PersistentWorkerTimeoutException ||
            ex is OperationCanceledException && !abort.IsCancellationRequested && deadline.IsCancellationRequested)
        {
            if (executed) throw new RpcFault(Conflict, "Session download timed out");
            // A deadline never confirms a guest exit, so it reports the same 124 request outcome
            // as exec.run and never reuses a shell that may still be running the command.
            if (persistent) _ = RetireSession(s);
            else if (Volatile.Read(ref s.ShellReady) == 0 && Volatile.Read(ref s.LastShellActivity) != 0) _ = RetireSession(s);
            return new { exit = 124, elapsedMs = Stopwatch.GetElapsedTime(started).Ticks / TimeSpan.TicksPerMillisecond };
        }
        catch
        {
            if (s.Backend.IsRetired || Volatile.Read(ref s.ShellReady) == 0 && Volatile.Read(ref s.LastShellActivity) != 0)
                _ = RetireSession(s);
            throw;
        }
    }

    static string SessionAbi(Instance x, string abi)
    {
        if (abi == "native" || abi == x.Architecture) return "native";
        var assets = Workspace.ReadAssets(x.Architecture);
        if (!assets.ForeignAbis || DistroImages.Resolve(x.RootSha, assets).Erofs)
            throw new RpcFault(Unsupported, "This guest image does not support the requested ABI");
        return abi;
    }
}
