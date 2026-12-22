// SPDX-License-Identifier: GPL-2.0-or-later
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading.Channels;
using static Chrix.Product.IsolatedValues;

namespace Chrix.Product;

internal sealed partial class IsolatedService
{
    internal bool HasWork => Volatile.Read(ref openClients) > 0 || !execWork.IsEmpty || Volatile.Read(ref hasRunning) != 0;
    int openClients, hasRunning;
    static DateTimeOffset Timestamp(string raw, DateTimeOffset? relativeTo = null)
    {
        if (decimal.TryParse(raw, NumberStyles.AllowDecimalPoint | NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out decimal seconds))
        {
            try { return DateTimeOffset.UnixEpoch.AddTicks(checked((long)(seconds * TimeSpan.TicksPerSecond))); }
            catch (Exception e) when (e is OverflowException or ArgumentOutOfRangeException) { throw IsolatedFault.Bad("invalid Docker timestamp"); }
        }
        if (DateTimeOffset.TryParse(raw, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var time)) return time;
        var m = Regex.Match(raw, @"\A([0-9]+)(s|m|h)\z", RegexOptions.CultureInvariant);
        if (m.Success && int.TryParse(m.Groups[1].Value, out int n) && n <= 876000)
            return (relativeTo ?? DateTimeOffset.UtcNow).AddSeconds(-n * (m.Groups[2].Value switch { "s" => 1d, "m" => 60d, _ => 3600d }));
        throw IsolatedFault.Bad("invalid Docker timestamp");
    }
    sealed record MachineRow(string ContainerId, string[] Names, string Image, string State, string? Name);
    internal Task<object> MachineList(bool all, int limit, string cursor, CancellationToken ct) => Locked<object>(ct, () =>
    {
        if (limit is < 1 or > 100 || cursor.Length != 0 && !HexId(cursor)) throw IsolatedFault.Bad("invalid isolated container cursor");
        var rows = State.Containers.Values.Where(c => c.Intent != "create" && (all || c.State == "running") && string.CompareOrdinal(c.Id, cursor) > 0)
            .OrderBy(c => c.Id, StringComparer.Ordinal).Take(limit + 1).ToArray();
        return new { containers = rows.Take(limit).Select(c => new MachineRow(c.Id, ["/" + c.Name], c.ImageName, c.State, c.Machine?.Name)).ToArray(),
            cursor = rows.Length > limit ? rows[limit - 1].Id : null };
    });
    async Task Wait(IsolatedWire wire, IsolatedRequest request, IsolatedRoute route, CancellationToken ct)
    {
        string condition = route.Get("condition", "not-running");
        if (condition is not ("not-running" or "next-exit" or "removed")) throw IsolatedFault.Bad("invalid wait condition");
        var bound = await Locked(ct, () => Container(route.Resource, null));
        await wire.Headers(200, "application/json", null, request.Keep, ct, chunks: true);
        while (true)
        {
            var check = await Locked(ct, () =>
            {
                var c = State.Containers.GetValueOrDefault(bound.Id);
                var last = exited.TryGetValue(bound.Id, out var x) ? x : default;
                int? code = condition switch
                {
                    "removed" => c == null ? last.Code : null,
                    "not-running" => c == null ? last.Code : c.State != "running" && c.Intent != "start" ? c.ExitCode : null,
                    _ => c == null ? last.Code : last.Generation > bound.Generation || bound.State == "running" && last.Generation == bound.Generation && last.Generation != 0 ? last.Code : null
                };
                return (code, signal: changed.Task);
            });
            if (check.code.HasValue)
            {
                await wire.JsonLine(new { StatusCode = check.code.Value }, ct); await wire.EndChunks(ct); return;
            }
            await check.signal.WaitAsync(ct);
        }
    }
    async Task StreamEvents(IsolatedWire wire, IsolatedRequest req, IsolatedRoute r, CancellationToken ct)
    {
        var f = new IsolatedFilters(r.Get("filters"), "type", "event", "container", "image", "network", "volume", "label", "label!");
        DateTimeOffset now = DateTimeOffset.UtcNow;
        long? since = r.Get("since") is { Length: > 0 } s ? (Timestamp(s, now).UtcTicks - DateTimeOffset.UnixEpoch.UtcTicks) : null;
        DateTimeOffset? until = r.Get("until") is { Length: > 0 } u ? Timestamp(u, now) : null;
        bool Match(DockerEvent e) => (!since.HasValue || e.timeNano / 100 >= since.Value) &&
            (!until.HasValue || e.timeNano / 100 <= until.Value.UtcTicks - DateTimeOffset.UnixEpoch.UtcTicks) && f.Equal("type", e.Type) && f.Equal("event", e.Action) &&
            f.Any("container", v => e.Type == "container" && (e.Actor.ID.StartsWith(v, StringComparison.Ordinal) || e.Actor.Attributes.GetValueOrDefault("name") == v)) &&
            f.Any("image", v => (e.Type == "image" && (e.Actor.ID == v || e.Actor.Attributes.GetValueOrDefault("name") == v)) || e.Actor.Attributes.GetValueOrDefault("image") == v) &&
            f.Any("network", v => e.Type == "network" && (e.Actor.ID.StartsWith(v, StringComparison.Ordinal) || e.Actor.Attributes.GetValueOrDefault("name") == v)) &&
            f.Any("volume", v => e.Type == "volume" && e.Actor.ID == v) && f.Labels(e.Actor.Attributes);
        string id = Id();
        var feed = Channel.CreateBounded<DockerEvent>(new BoundedChannelOptions(256) { SingleReader = true, SingleWriter = true });
        var history = await Locked(ct, () => { subscriptions[id] = feed; return since.HasValue ? events.Where(Match).ToArray() : []; });
        try
        {
            await wire.Headers(200, "application/json", null, req.Keep, ct, chunks: true);
            foreach (var e in history) await wire.JsonLine(e, ct);
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
            if (until != null)
            {
                var remaining = until.Value - DateTimeOffset.UtcNow;
                if (remaining <= TimeSpan.Zero) { await wire.EndChunks(ct); return; }
                if (remaining <= TimeSpan.FromDays(30)) deadline.CancelAfter(remaining);
                else throw IsolatedFault.Bad("events until exceeds subscription limit");
            }
            try
            {
                await foreach (var e in feed.Reader.ReadAllAsync(deadline.Token)) if (Match(e)) await wire.JsonLine(e, ct);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested) { }
            await wire.EndChunks(ct);
        }
        finally
        {
            await gate.WaitAsync(); try { subscriptions.Remove(id); } finally { gate.Release(); }
        }
    }
    async Task Logs(IsolatedWire wire, IsolatedRequest req, IsolatedRoute r, CancellationToken ct)
    {
        bool stdout = r.Flag("stdout"), stderr = r.Flag("stderr");
        var c = await Locked(ct, () => Container(r.Resource, null));
        if (!stdout && !stderr) throw IsolatedFault.Bad("select stdout or stderr");
        if (c.Machine == null && c.State == "created")
        {
            await wire.Fixed(200, ReadOnlyMemory<byte>.Empty, c.Tty ? IsolatedWire.Raw : IsolatedWire.Mux, req, ct);
            return;
        }
        await using var channel = await LogChannel(c, r, ct);
        await wire.Headers(200, c.Tty ? IsolatedWire.Raw : IsolatedWire.Mux, null, req.Keep, ct, chunks: true);
        int code = await channel.Drain((kind, data) => kind is 1 or 2 && (c.Tty || kind == 1 && stdout || kind == 2 && stderr)
            ? wire.Chunk(IsolatedWire.Stdio(kind, data, c.Tty), ct) : Task.CompletedTask, ct);
        if (code != 0) throw new IOException("guest log stream failed");
        await wire.EndChunks(ct);
    }
    async Task<IsolatedGuestChannel> LogChannel(IsolatedContainer c, IsolatedRoute r, CancellationToken ct)
    {
        var cmd = new List<string> { "logs" };
        if (r.Flag("follow")) cmd.Add("--follow");
        if (r.Flag("timestamps")) cmd.Add("--timestamps");
        foreach (string key in new[] { "since", "until" }) if (r.Get(key) is { Length: > 0 } v)
            cmd.AddRange(["--" + key, Timestamp(v).ToString("O", CultureInfo.InvariantCulture)]);
        if (r.Get("tail") is { Length: > 0 } tail && tail != "all")
            cmd.AddRange(["--tail", r.Int("tail", 0, 0, int.MaxValue).ToString(CultureInfo.InvariantCulture)]);
        cmd.Add(IsolatedGuest.ContainerName(c.GuestId!));
        var ch = await IsolatedGuestChannel.Open(Machine(c), "nerd", cmd.ToArray(), ct);
        try { await ch.EndInput(ct); return ch; }
        catch { await ch.DisposeAsync(); throw; }
    }
    // This runtime's logger replays the entire file when following, even with
    // --tail 0 or --since. Establish the cursor before acknowledging attach.
    // stdout/stderr can interleave differently, so verify each prefix separately.
    // Keep only its length and digest. Rotation must not expose old bytes.
    sealed class LogCursor : IDisposable
    {
        readonly IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        long remaining;
        byte[]? expected;
        internal void Count(byte[] data)
        {
            remaining = checked(remaining + data.Length);
            hash.AppendData(data);
        }
        internal void Seal() => expected = hash.GetHashAndReset();
        internal byte[] After(byte[] data)
        {
            if (remaining == 0) return data;
            int skip = (int)Math.Min(remaining, data.Length);
            hash.AppendData(data, 0, skip);
            remaining -= skip;
            if (remaining == 0 && !hash.GetHashAndReset().AsSpan().SequenceEqual(expected))
                throw new IOException("guest log changed before attach");
            return skip == data.Length ? [] : data[skip..];
        }
        public void Dispose() => hash.Dispose();
    }

    async Task Attach(IsolatedWire wire, IsolatedRequest request, IsolatedRoute route, CancellationToken ct)
    {
        if (route.Get("detachKeys") != "") throw IsolatedFault.Unsupported("custom detach keys are not supported");
        bool logs = route.Flag("logs"), stream = route.Flag("stream"), input = route.Flag("stdin"), output = route.Flag("stdout"), error = route.Flag("stderr");
        var c = await Locked(ct, () => MarkInteractive(route.Resource));
        if (input && !c.OpenStdin) throw IsolatedFault.Bad("container stdin is not open");
        if (input && !stream) throw IsolatedFault.Bad("attach stdin requires streaming");
        bool upgraded = request.IsUpgrade("tcp");
        if (request.Header("Upgrade") != "" && !upgraded) throw IsolatedFault.Bad("invalid stdio upgrade");
        using var stdoutCursor = new LogCursor();
        using var stderrCursor = new LogCursor();
        if (!input && !logs && stream && c.State == "running")
        {
            await using var history = await LogChannel(c, new IsolatedRoute("containerLogs", c.Id, route.Version, new()), ct);
            if (await history.Drain((kind, data) =>
                {
                    if (kind is 1 or 2) (kind == 1 ? stdoutCursor : stderrCursor).Count(data);
                    return Task.CompletedTask;
                }, ct) != 0) throw new IOException("guest log cursor failed");
            stdoutCursor.Seal();
            stderrCursor.Seal();
        }
        wire.CloseAfterReply();
        await StdioHeaders(wire, c.Tty, upgraded, ct);
        bool waitingForStart = stream && c.State == "created";
        if (waitingForStart)
        {
            // Docker run attaches before start, often on a separate HTTP connection. Do not hold the mutation lock.
            while (true)
            {
                var entry = await Locked(ct, () => (State.Containers.GetValueOrDefault(c.Id), changed.Task));
                if (entry.Item1 == null) return;
                c = entry.Item1;
                if (c.State != "created") break;
                await entry.Item2.WaitAsync(ct);
            }
        }
        // Detached nerdctl processes route stdout/stderr to a binary logging
        // driver, not to attachable FIFOs. One follower preserves channel IDs
        // and avoids losing output between history and live subscriptions.
        if (!input && stream && c.State == "running")
        {
            var query = new Dictionary<string, string[]> { ["follow"] = ["1"] };
            var follow = new IsolatedRoute("containerLogs", c.Id, route.Version, query);
            await using var log = await LogChannel(c, follow, ct);
            using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(ct);
            var drain = log.Drain((kind, data) =>
            {
                if (kind is not (1 or 2)) return Task.CompletedTask;
                var fresh = (kind == 1 ? stdoutCursor : stderrCursor).After(data);
                return fresh.Length == 0 ? Task.CompletedTask : StdioOutput(wire, c.Tty, output, error, kind, fresh, ct);
            }, lifetime.Token);
            try
            {
                // The detached logger can keep following an already closed file.
                // Watch the same generation as wait and give its final records time to drain.
                while (!drain.IsCompleted)
                {
                    var check = await Locked(ct, () => (running: State.Containers.TryGetValue(c.Id, out var now) &&
                        now.Generation == c.Generation && now.State == "running", signal: changed.Task));
                    if (!check.running)
                    {
                        if (await Task.WhenAny(drain, Task.Delay(TimeSpan.FromSeconds(2), ct)) != drain)
                            break;
                    }
                    else await Task.WhenAny(drain, check.signal).WaitAsync(ct);
                }
            }
            finally
            {
                await lifetime.CancelAsync();
                try
                {
                    if (await drain != 0) throw new IOException("guest attach output subscription failed");
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested) { }
            }
            return;
        }
        if ((logs || waitingForStart && c.State == "exited") && c.Machine != null)
        {
            var none = new IsolatedRoute("containerLogs", c.Id, 48, new());
            await using var history = await LogChannel(c, none, ct);
            if (await history.Drain((kind, data) => StdioOutput(wire, c.Tty, output, error, kind, data, ct), ct) != 0)
                throw new IOException("guest attach log history failed");
        }
        if (!stream || c.State != "running") return;
        await using var channel = await IsolatedGuestChannel.Open(Machine(c), "stdio", [c.Tty ? "tty" : "mux", c.GuestId!, "attach", IsolatedGuest.ContainerName(c.GuestId!)], ct);
        _ = await Duplex(wire, channel, c.Tty, input, output, error, ct);
    }
    static Task StdioHeaders(IsolatedWire wire, bool tty, bool upgrade, CancellationToken ct) =>
        wire.Headers(upgrade ? 101 : 200, tty ? IsolatedWire.Raw : IsolatedWire.Mux, null, false, ct, upgrade: upgrade ? "tcp" : null);
    static Task StdioOutput(IsolatedWire wire, bool tty, bool stdout, bool stderr, byte kind, byte[] data, CancellationToken ct) =>
        kind is 1 or 2 && (tty && (stdout || stderr) || kind == 1 && stdout || kind == 2 && stderr)
            ? wire.Write(IsolatedWire.Stdio(kind, data, tty), ct).AsTask() : Task.CompletedTask;
    static async Task<int> Duplex(IsolatedWire wire, IsolatedGuestChannel guest, bool tty, bool stdin, bool stdout, bool stderr, CancellationToken ct)
    {
        wire.CloseAfterReply();
        using var input = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var writer = stdin ? wire.PumpInput(guest.Write, guest.EndInput, input.Token) : guest.EndInput(input.Token).AsTask();
        try { return await guest.Drain((kind, data) => StdioOutput(wire, tty, stdout, stderr, kind, data, ct), ct); }
        finally
        {
            await input.CancelAsync();
            try { await writer; } catch (Exception e) when (e is IOException or OperationCanceledException or ChannelClosedException) { }
        }
    }
    async Task ExecRoutes(IsolatedWire wire, IsolatedRequest req, IsolatedRoute r, CancellationToken ct)
    {
        switch (r.Id)
        {
            case "execCreate":
            {
                var body = await req.Json(ct);
                Options(body, "Cmd", "Env", "User", "WorkingDir", "Tty", "AttachStdin", "AttachStdout", "AttachStderr", "DetachKeys");
                if (Text(body, "DetachKeys") != "") throw IsolatedFault.Unsupported("custom detach keys are not supported");
                var argv = Strings(body, "Cmd"); if (argv.Length == 0 || argv[0] == "") throw IsolatedFault.Bad("missing exec command");
                string cwd = Text(body, "WorkingDir"); if (cwd != "" && cwd != "/") _ = Path(cwd);
                var process = new IsolatedProcess(argv, Environment([], Strings(body, "Env")), Text(body, "User"), cwd,
                    Flag(body, "Tty"), Flag(body, "AttachStdin"), Flag(body, "AttachStdout"), Flag(body, "AttachStderr"));
                string id = await Locked(ct, async () =>
                {
                    var c = await Current(Container(r.Resource, null), ct);
                    if (c.State != "running") throw new IsolatedFault(409, "container is not running");
                    if (State.Execs.Count >= 4096) throw new IsolatedFault(409, "isolated exec limit reached");
                    string eid = Id(); State.Execs.Add(eid, new(eid, c.Id, process)); Save(); Emit(c, "exec_create", ("execID", eid)); return eid;
                });
                await wire.Json(201, new { Id = id }, req, ct); return;
            }
            case "execStart":
            {
                var b = await req.Json(ct); Options(b, "Detach", "Tty", "ConsoleSize");
                if (Array(b, "ConsoleSize").Any(x => !Default(x))) throw IsolatedFault.Unsupported("initial exec console size is not supported");
                var detached = Flag(b, "Detach");
                if (req.Header("Upgrade") != "" && !req.IsUpgrade("tcp")) throw IsolatedFault.Bad("invalid exec upgrade");
                var prep = await Locked(ct, async () =>
                {
                    var ex = FindExec(r.Resource);
                    var c = await Current(OwnedId(ex.ContainerId), ct);
                    if (ex.State != "created" || c.State != "running") throw new IsolatedFault(409, "exec is not startable");
                    if (Some(At(b, "Tty")) && Flag(b, "Tty") != ex.Process.Tty) throw IsolatedFault.Bad("exec terminal mode differs from create");
                    var channel = await IsolatedGuestChannel.Open(Machine(c), "exec", [ex.Process.Tty ? "tty" : "mux", ex.Id, ..IsolatedGuest.ExecArgs(c.GuestId!, ex.Process)], detached ? stop.Token : ct);
                    try
                    {
                        State.Execs[ex.Id] = ex with { State = "running" }; Save(); Emit(c, "exec_start", ("execID", ex.Id));
                        return (ex, channel);
                    }
                    catch { await channel.DisposeAsync(); throw; }
                });
                if (detached)
                {
                    var worker = Detached(prep.ex, prep.channel);
                    execWork[prep.ex.Id] = worker;
                    _ = worker.ContinueWith(completed => { execWork.TryRemove(prep.ex.Id, out Task? removed); _ = completed.Exception; }, TaskScheduler.Default);
                    await wire.Fixed(200, ReadOnlyMemory<byte>.Empty, null, req, ct); return;
                }
                await using var channel = prep.channel;
                await StdioHeaders(wire, prep.ex.Process.Tty, req.IsUpgrade("tcp"), ct);
                int result = await Duplex(wire, channel, prep.ex.Process.Tty, prep.ex.Process.Stdin, prep.ex.Process.Stdout, prep.ex.Process.Stderr, ct);
                await FinishExec(prep.ex, result, ct); return;
            }
            case "execInspect":
            {
                var observed = await ReconcileExec(r.Resource, ct);
                var obj = await Locked(ct, () =>
                {
                    var ex = FindExec(observed.Id);
                    return new { ID = ex.Id, ContainerID = ex.ContainerId, Running = ex.State == "running", ex.ExitCode, CanRemove = ex.State == "exited",
                        OpenStdin = ex.Process.Stdin, OpenStdout = ex.Process.Stdout, OpenStderr = ex.Process.Stderr,
                        ProcessConfig = new { tty = ex.Process.Tty, entrypoint = ex.Process.Args[0], arguments = ex.Process.Args.Skip(1).ToArray(), user = ex.Process.User, privileged = false } };
                });
                await wire.Json(200, obj, req, ct); return;
            }
            case "execResize": await Resize(wire, req, r, true, ct); return;
            default: throw IsolatedFault.Unsupported();
        }
    }
    IsolatedExec FindExec(string id) => State.Execs.GetValueOrDefault(id) ?? throw IsolatedFault.Missing("exec instance");
    async Task<IsolatedExec> ReconcileExec(string id, CancellationToken ct)
    {
        var (ex, c) = await Locked(ct, () =>
        {
            var current = FindExec(id);
            return (current, OwnedId(current.ContainerId));
        });
        if (ex.State != "running") return ex;
        // Never hold the catalog lock while waiting for the guest to flush an
        // exit receipt. The stream's FinishExec needs the same lock.
        var answer = await guest.Run(Machine(c), "exec-status", [id], ct);
        return await Locked(ct, () =>
        {
            var current = FindExec(id);
            if (!ReferenceEquals(current, ex) || answer.Exit == 44) return current;
            if (answer.Exit != 0 || !int.TryParse(answer.Output, out int code)) throw IsolatedFault.Unavailable("cannot verify exec state");
            State.Execs[id] = current = ex with { State = "exited", ExitCode = code };
            Save(); Emit(OwnedId(ex.ContainerId), "exec_die", ("execID", id)); return current;
        });
    }
    async Task Detached(IsolatedExec ex, IsolatedGuestChannel channel)
    {
        try
        {
            await using var cleanup = channel;
            await channel.EndInput(stop.Token);
            int code = await channel.Drain((_, _) => Task.CompletedTask, stop.Token);
            await FinishExec(ex, code, stop.Token);
        }
        catch (Exception e) when (e is IOException or OperationCanceledException or IsolatedFault or ChannelClosedException) { }
    }
    Task FinishExec(IsolatedExec ex, int code, CancellationToken ct) => Locked(ct, () =>
    {
        if (State.Execs.TryGetValue(ex.Id, out var saved) && saved.State == "running")
        {
            State.Execs[ex.Id] = saved with { State = "exited", ExitCode = code }; Save(); Emit(OwnedId(ex.ContainerId), "exec_die", ("execID", ex.Id));
        }
        return Task.CompletedTask;
    });
    async Task Resize(IsolatedWire wire, IsolatedRequest req, IsolatedRoute r, bool exec, CancellationToken ct)
    {
        int h = r.Int("h", 0, 1, 65535), w = r.Int("w", 0, 1, 65535);
        if (h == 0 || w == 0) throw IsolatedFault.Bad("missing console dimensions");
        await Locked(ct, async () =>
        {
            var ex = exec ? FindExec(r.Resource) : null;
            var c = ex == null ? Container(r.Resource, null) : OwnedId(ex.ContainerId);
            if (!(ex?.Process.Tty ?? c.Tty)) throw new IsolatedFault(409, "no terminal allocated");
            var result = await guest.Run(Machine(c), "exec-resize", [ex?.Id ?? c.GuestId!, h.ToString(CultureInfo.InvariantCulture), w.ToString(CultureInfo.InvariantCulture)], ct);
            if (result.Exit == 44) throw new IsolatedFault(409, "no active terminal stream");
            if (result.Exit != 0) throw new IsolatedFault(500, "guest terminal resize failed");
        });
        await wire.Fixed(exec ? 201 : 200, ReadOnlyMemory<byte>.Empty, null, req, ct);
    }
    IsolatedContainer MarkInteractive(string id)
    {
        var c = Container(id, null); interactiveContainers.Add(c.Id); return c;
    }
    async Task Archive(IsolatedWire wire, IsolatedRequest req, IsolatedRoute r, CancellationToken ct)
    {
        string raw = r.Get("path");
        string path = raw.TrimEnd('/'); if (raw == "/") path = "/"; else _ = Path(path);
        if (r.Flag("copyUIDGID") || r.Flag("noOverwriteDirNonDir")) throw IsolatedFault.Unsupported("unsupported archive ownership or overwrite option");
        var c = await Locked(ct, () => Materialize(MarkInteractive(r.Resource), ct));
        if (r.Id == "containerArchivePut")
        {
            await using var ch = await IsolatedGuestChannel.Open(Machine(c), "archive-put", [c.GuestId!, path], ct);
            byte[] bytes = new byte[32768];
            for (int n; (n = await req.Body.Read(bytes, ct)) > 0;) await ch.Write(bytes.AsMemory(0, n), ct);
            await ch.EndInput(ct);
            if (await ch.Drain((_, _) => Task.CompletedTask, ct) != 0) throw new IsolatedFault(500, "container archive extraction failed");
            await wire.Fixed(200, ReadOnlyMemory<byte>.Empty, null, req, ct); return;
        }
        await using var channel = await IsolatedGuestChannel.Open(Machine(c), "archive-get", [c.GuestId!, path, r.Id == "containerArchiveInfo" ? "stat" : "tar"], ct);
        await channel.EndInput(ct);
        var stat = await channel.Frame(ct);
        if (stat.Kind == 3) throw IsolatedFault.Missing("container path");
        if (stat.Kind != 5) throw IsolatedFault.Unavailable("invalid container archive metadata");
        var headers = new Dictionary<string, string> { ["X-Docker-Container-Path-Stat"] = Convert.ToBase64String(stat.Data) };
        if (r.Id == "containerArchiveInfo")
        {
            if (await channel.Drain((_, _) => Task.CompletedTask, ct) != 0) throw IsolatedFault.Missing("container path");
            await wire.Fixed(200, ReadOnlyMemory<byte>.Empty, null, req, ct, headers); return;
        }
        await wire.Headers(200, "application/x-tar", null, req.Keep, ct, headers, chunks: true);
        if (await channel.Drain((kind, data) => kind == 1 ? wire.Chunk(data, ct) : Task.CompletedTask, ct) != 0) throw new IOException("guest archive failed");
        await wire.EndChunks(ct);
    }
}
