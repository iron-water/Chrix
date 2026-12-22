// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;

namespace Chrix.Product;

// Private, authenticated guest channel over the existing broker's *guest-loopback-only* byte stream.
// No host TCP listener, guest Docker API server, external program, or fallback to docker_engine.
internal sealed class IsolatedGuestChannel : IAsyncDisposable
{
    readonly string pipe, handle;
    readonly int ioSeconds;
    readonly Channel<byte[]> incoming = Channel.CreateBounded<byte[]>(2), outgoing = Channel.CreateBounded<byte[]>(2);
    readonly CancellationTokenSource lifetime;
    readonly Task pump;
    byte[] current = [];
    int offset;

    IsolatedGuestChannel(string pipe, string handle, int ioSeconds, CancellationToken ct)
    {
        this.pipe = pipe; this.handle = handle; this.ioSeconds = ioSeconds;
        lifetime = CancellationTokenSource.CreateLinkedTokenSource(ct);
        pump = Pump(lifetime.Token);
    }

    internal static async Task<IsolatedGuestChannel> Open(IsolatedMachine binding, string op, string[] args, CancellationToken ct, CancellationToken setup = default)
    {
        string nonce = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
        // The name cannot rebind after admission: all following requests use the pipe of this exact instance.
        Instance instance;
        try { instance = Workspace.Get(binding.Name, binding.InstanceId); }
        catch (Exception e) when (e is IOException or InvalidOperationException or ArgumentException) { throw IsolatedFault.Unavailable(); }
        if (instance.Architecture != binding.Arch) throw IsolatedFault.Unavailable();
        string pipe = Workspace.Pipe(instance);
        try
        {
            bool arm64 = binding.Arch == "arm64";
            int launchSeconds = arm64 ? 90 : 45;
            using var handshake = CancellationTokenSource.CreateLinkedTokenSource(ct, setup);
            handshake.CancelAfter(TimeSpan.FromSeconds(arm64 ? 150 : 55));
            var started = await Control.Request(pipe, GuestProgram.Pack("/usr/bin/python3", ["-S", "/usr/local/lib/chrix/isolated-runtime.py", "launch"],
                "/", Encoding.ASCII.GetBytes(nonce), launchSeconds), handshake.Token);
            if (started.Exit != 0) throw IsolatedFault.Unavailable($"Pinned isolated guest runtime launch failed (exit {started.Exit}).");
            var (stdout, _) = GuestProgram.Split(started);
            if (!int.TryParse(Encoding.ASCII.GetString(stdout).Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out int port) || port is < 1024 or > 65535)
                throw IsolatedFault.Unavailable("invalid isolated guest handshake");
            var open = await Control.Request(pipe, new("stream-open", port.ToString(CultureInfo.InvariantCulture), "", 5), handshake.Token);
            byte[] token = Convert.FromBase64String(open.Base64);
            if (open.Exit != 0 || token.Length != 24) throw IsolatedFault.Unavailable("private guest stream unavailable");
            bool buildkit = op is "buildkit-control" or "buildkit-session";
            int ioSeconds = arm64 || buildkit ? 30 : 5;
            var channel = new IsolatedGuestChannel(pipe, Convert.ToHexStringLower(token.AsSpan(0, 16)), ioSeconds, ct);
            try
            {
                byte[] json = JsonSerializer.SerializeToUtf8Bytes(new { nonce, op, args });
                if (json.Length > 262144) throw IsolatedFault.Bad("container parameters exceed guest command limit");
                byte[] prefix = new byte[4]; BinaryPrimitives.WriteInt32BigEndian(prefix, json.Length);
                await channel.Write(prefix, handshake.Token);
                await channel.Write(json, handshake.Token);
                var ready = await channel.Frame(handshake.Token);
                if (ready.Kind != 4) throw IsolatedFault.Unavailable("isolated guest rejected the operation handshake");
                return channel;
            }
            catch { await channel.DisposeAsync(); throw; }
        }
        catch (Exception e) when (e is IOException or TimeoutException or FormatException || e is OperationCanceledException && !ct.IsCancellationRequested && !setup.IsCancellationRequested)
        {
            Console.Error.WriteLine($"[docker-isolated] guest channel {op}: {e.GetType().Name}");
            throw IsolatedFault.Unavailable("isolated guest control unavailable");
        }
    }

    async Task Pump(CancellationToken ct)
    {
        byte[] pending = [];
        int sent = 0;
        bool fin = false;
        using var client = new Control.PersistentClient(pipe);
        try
        {
            while (!ct.IsCancellationRequested)
            {
                if (!fin && sent == pending.Length && outgoing.Reader.TryRead(out var next))
                {
                    pending = next; sent = 0; fin = pending.Length == 0;
                }
                var wire = new byte[4 + pending.Length - sent];
                BinaryPrimitives.WriteUInt32LittleEndian(wire, fin ? 1u : 0u);
                pending.AsSpan(sent).CopyTo(wire.AsSpan(4));
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeout.CancelAfter(TimeSpan.FromSeconds(ioSeconds + 7));
                var r = await client.RequestAsync(new("stream-io", handle, Convert.ToBase64String(wire), ioSeconds), timeout.Token);
                if (r.Exit != 0) throw new IOException($"guest relay terminated (status {r.Exit})");
                byte[] response = Convert.FromBase64String(r.Base64);
                if (response.Length is < 12 or > 49164) throw new IOException("invalid guest relay frame");
                int accepted = BinaryPrimitives.ReadInt32LittleEndian(response);
                uint flags = BinaryPrimitives.ReadUInt32LittleEndian(response.AsSpan(4));
                int error = BinaryPrimitives.ReadInt32LittleEndian(response.AsSpan(8));
                if (accepted < 0 || accepted > wire.Length - 4 || (flags & ~3u) != 0) throw new IOException("invalid guest relay accounting");
                sent += accepted;
                if (response.Length > 12) await incoming.Writer.WriteAsync(response[12..], ct);
                if ((flags & 1) != 0) break;
                if (error != 0 || (flags & 2) != 0 && !fin && sent != pending.Length) throw new IOException("guest relay closed input");
                if (accepted == 0 && response.Length == 12) await Task.Delay(ioSeconds == 30 ? 25 : 5, ct);
            }
            incoming.Writer.TryComplete();
        }
        catch (Exception e) { incoming.Writer.TryComplete(e); }
        finally
        {
            outgoing.Writer.TryComplete();
            try
            {
                using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(2));
                _ = await Control.Request(pipe, new("stream-close", handle, "", 1), cleanup.Token);
            }
            catch (Exception e) when (e is IOException or OperationCanceledException or TimeoutException) { }
        }
    }
    internal async ValueTask Write(ReadOnlyMemory<byte> bytes, CancellationToken ct)
    {
        while (!bytes.IsEmpty)
        {
            int n = Math.Min(32768, bytes.Length);
            try { await outgoing.Writer.WriteAsync(bytes[..n].ToArray(), ct); }
            catch (ChannelClosedException e) { throw new IOException("Isolated guest stream closed during input.", e); }
            bytes = bytes[n..];
        }
    }
    internal async ValueTask EndInput(CancellationToken ct)
    {
        try { await outgoing.Writer.WriteAsync([], ct); }
        catch (ChannelClosedException)
        {
            // A reply may finish before an output-only caller closes stdin. Drain carries the result or transport error.
        }
    }
    async ValueTask Exact(Memory<byte> bytes, CancellationToken ct)
    {
        while (!bytes.IsEmpty)
        {
            if (offset == current.Length)
            {
                current = await incoming.Reader.ReadAsync(ct); offset = 0;
            }
            int n = Math.Min(bytes.Length, current.Length - offset);
            current.AsMemory(offset, n).CopyTo(bytes); bytes = bytes[n..]; offset += n;
        }
    }
    internal async Task<(byte Kind, byte[] Data)> Frame(CancellationToken ct)
    {
        var h = new byte[5];
        try { await Exact(h, ct); }
        catch (ChannelClosedException e) { throw new IOException("isolated guest stream ended", e); }
        int size = BinaryPrimitives.ReadInt32BigEndian(h.AsSpan(1));
        if (h[0] is < 1 or > 6 || size < 0 || size > 65536 || h[0] == 3 && size != 4) throw new IOException("invalid isolated guest frame");
        var data = new byte[size];
        try { await Exact(data, ct); }
        catch (ChannelClosedException e) { throw new IOException("truncated isolated guest frame", e); }
        return (h[0], data);
    }
    internal async Task SendFile(Stream source, CancellationToken ct)
    {
        byte[] buffer = new byte[32768];
        for (int n; (n = await source.ReadAsync(buffer, ct)) != 0;) await Write(buffer.AsMemory(0, n), ct);
        await EndInput(ct);
    }
    internal async Task<int> Drain(Func<byte, byte[], Task> onOutput, CancellationToken ct)
    {
        while (true)
        {
            var frame = await Frame(ct);
            if (frame.Kind == 3) return BinaryPrimitives.ReadInt32BigEndian(frame.Data);
            if (frame.Kind is not (1 or 2 or 5)) throw new IOException("unexpected isolated guest frame");
            await onOutput(frame.Kind, frame.Data);
        }
    }
    public async ValueTask DisposeAsync()
    {
        await lifetime.CancelAsync();
        await pump;
        lifetime.Dispose();
    }
}

internal sealed class IsolatedGuest
{
    internal async Task<(int Exit, string Output)> Run(IsolatedMachine machine, string op, string[] args, CancellationToken ct, bool reportFailure = false)
    {
        var direct = op == "nerd" ? NerdCommand(args) : op is "dns" or "network-config" or "publication" or "inspect" ? Direct(op, args) : null;
        if (direct != null)
        {
            var instance = Workspace.Get(machine.Name, machine.InstanceId);
            if (instance.Architecture != machine.Arch) throw IsolatedFault.Unavailable();
            using var budget = CancellationTokenSource.CreateLinkedTokenSource(ct);
            budget.CancelAfter(TimeSpan.FromSeconds(direct.Timeout + 6));
            var result = await Control.Request(Workspace.Pipe(instance), direct, budget.Token);
            if (result.Base64.Length == 0) throw IsolatedFault.Unavailable("Guest process did not return a result.");
            var (stdout, stderr) = GuestProgram.Split(result);
            if (result.Exit != 0 && (reportFailure || op != "nerd")) Report(stderr.AsSpan(0, Math.Min(stderr.Length, 4096)));
            return (result.Exit, Encoding.UTF8.GetString(stdout).Trim());
        }
        await using var session = await IsolatedGuestChannel.Open(machine, op, args, ct);
        await session.EndInput(ct);
        using var output = new MemoryStream();
        using var error = new MemoryStream();
        int exit = await session.Drain((kind, data) =>
        {
            if (kind == 1)
            {
                if (output.Length + data.Length > 1 << 20) throw new IOException("isolated guest command exceeded output limit");
                output.Write(data);
            }
            if (reportFailure && kind == 2 && error.Length < 4096)
                error.Write(data.AsSpan(0, Math.Min(data.Length, 4096 - (int)error.Length)));
            return Task.CompletedTask;
        }, ct);
        if (exit != 0) Report(error.ToArray());
        return (exit, Encoding.UTF8.GetString(output.ToArray()).Trim());
    }

    static void Report(ReadOnlySpan<byte> stderr)
    {
        if (!stderr.IsEmpty)
            Console.Error.WriteLine("[docker-isolated] guest runtime: " + Encoding.UTF8.GetString(stderr).Replace('\r', ' ').Replace('\n', ' ').Trim());
    }

    static Operation? Direct(string operation, string[] args)
    {
        try { return GuestProgram.Pack("/usr/bin/python3", ["-S", "/usr/local/lib/chrix/isolated-runtime.py", "control", operation, .. args], "/", [], 85); }
        catch (InvalidDataException) { return null; }
    }

    static Operation? NerdCommand(string[] args)
    {
        // Small control commands fit an ordinary guest-agent request. Larger argv
        // vectors still use the existing stream envelope.
        try { return GuestProgram.Pack("/usr/bin/python3", ["-S", "/usr/local/lib/chrix/isolated-runtime.py", "nerd", .. args], "/", [], 85); }
        catch (InvalidDataException) { return null; }
    }

    internal async Task<string> Require(IsolatedMachine machine, string op, string[] args, CancellationToken ct)
    {
        var run = await Run(machine, op, args, ct);
        if (run.Exit != 0) throw new IsolatedFault(500, "isolated guest operation failed");
        return run.Output;
    }
    internal Task<string> Nerd(IsolatedMachine machine, string[] args, CancellationToken ct) => Require(machine, "nerd", args, ct);

    internal sealed record Observation(string Status, int ExitCode, DateTimeOffset? Started, DateTimeOffset? Finished, int Pid, Dictionary<string, string> Ips);
    internal async Task<Observation?> Inspect(IsolatedMachine machine, string id, CancellationToken ct)
    {
        var result = await Run(machine, "inspect", [id], ct);
        if (result.Exit == 44) return null; // helper proves absence by querying the containerd metadata namespace
        if (result.Exit != 0) throw IsolatedFault.Unavailable();
        try
        {
            using var j = JsonDocument.Parse(result.Output);
            var root = j.RootElement;
            var state = root.GetProperty("State");
            string status = IsolatedValues.Text(state, "Status");
            int pid = IsolatedValues.Number(state, "Pid");
            int code = IsolatedValues.Number(state, "ExitCode");
            // nerdctl leaves State.Status empty before containerd creates a task.
            if (status == "" && pid == 0 && code == 0 && !IsolatedValues.Flag(state, "Running")) status = "created";
            if (status is not ("created" or "running" or "exited" or "stopped")) throw new InvalidDataException();
            DateTimeOffset? Time(string key) => DateTimeOffset.TryParse(IsolatedValues.Text(state, key), CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal, out var d) && d.Year > 1 ? d : null;
            var ips = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var net in IsolatedValues.Object(IsolatedValues.At(root, "NetworkSettings"), "Networks"))
            {
                string ip = IsolatedValues.Text(net.Value, "IPAddress");
                if (System.Net.IPAddress.TryParse(ip, out var address) && address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                    ips[net.Name] = ip;
            }
            return new(status == "stopped" ? "exited" : status, code, Time("StartedAt"), Time("FinishedAt"), pid, ips);
        }
        catch (Exception e) when (e is FormatException or InvalidOperationException or JsonException or KeyNotFoundException or InvalidDataException)
        { throw IsolatedFault.Unavailable("invalid containerd state response"); }
    }

    internal static string NetworkName(string id) => "cx-" + id[..20];
    internal static string ContainerName(string id) => HexName(id);
    static string HexName(string id) => IsolatedValues.HexId(id) ? "cxi-" + id : throw IsolatedFault.Unavailable("invalid private guest identity");
    internal static string MountRoot(string name) => "/var/lib/chrix-isolated/volumes/" + IsolatedValues.Sha(Encoding.UTF8.GetBytes(name))[7..];
    internal async Task Create(IsolatedContainer c, IsolatedNetwork[] networks, string imageRef, CancellationToken ct)
    {
        var machine = c.Machine!;
        var args = new List<string> { "create", "--name", ContainerName(c.GuestId!), "--pull=never", "--hostname", c.Hostname,
            "--label", "chrix-isolated.owner=" + c.GuestId! };
        if (c.OpenStdin) args.Add("--interactive");
        if (c.Tty) args.Add("--tty");
        if (c.User != "") args.AddRange(["--user", c.User]);
        if (c.WorkingDir != "") args.AddRange(["--workdir", c.WorkingDir]);
        args.AddRange(["--stop-signal", c.StopSignal]);
        foreach (var env in c.Env) args.AddRange(["--env", env]);
        // Override an image-level env explicitly when Docker's bare NAME removes it. The helper receives the list
        // separately for checking OCI runtime behavior; unsupported effective removals are rejected before creation.
        if (networks.Length == 0) args.Add("--network=none");
        else
        {
            foreach (var n in networks) args.AddRange(["--network", NetworkName(n.Id)]);
            foreach (var n in networks) args.AddRange(["--dns", n.Gateway]);
        }

        foreach (var m in c.Mounts)
        {
            switch (m.Type)
            {
                case "tmpfs": args.AddRange(["--tmpfs", m.Target + (m.ReadOnly ? ":ro" : "")]); break;
                case "volume" or "anonymous":
                    string volume = MountRoot(m.GuestSource ?? m.Source);
                    await Require(machine, "volume", ["create", volume], ct);
                    args.AddRange(["--mount", $"type=bind,src={volume},dst={m.Target}{(m.ReadOnly ? ",ro" : "")}"]);
                    break;
                case "bind" when m.Grant != null && m.GuestSource != null:
                    args.AddRange(["--mount", $"type=bind,src={m.GuestSource},dst={m.Target}{(m.ReadOnly ? ",ro" : "")}"]);
                    break;
                case "ryuk":
                    await Require(machine, "ryuk-dir", [c.GuestId!], ct);
                    // Mount the directory to allow the supervised Unix socket broker to rebind after daemon restart.
                    args.AddRange(["--mount", $"type=bind,src=/run/chrix-isolated/ryuk/{c.GuestId},dst=/var/run,ro"]);
                    break;
                default: throw IsolatedFault.Unsupported("unsupported isolated mount type");
            }
        }
        var cmd = c.Entrypoint.Concat(c.Cmd).ToArray();
        if (cmd.Length == 0 || cmd[0].Length == 0) throw IsolatedFault.Bad("no container command specified");
        args.AddRange(["--entrypoint", cmd[0], "--", imageRef]);
        args.AddRange(cmd.Skip(1));
        await Nerd(machine, args.ToArray(), ct);
    }

    internal static string[] ExecArgs(string guestId, IsolatedProcess p)
    {
        var args = new List<string> { "exec" };
        if (p.Stdin) args.Add("-i");
        if (p.Tty) args.Add("-t");
        if (p.User != "") args.AddRange(["--user", p.User]);
        if (p.WorkingDir != "") args.AddRange(["--workdir", p.WorkingDir]);
        foreach (var env in p.Env) args.AddRange(["--env", env]);
        args.AddRange(["--", ContainerName(guestId), ..p.Args]);
        return args.ToArray();
    }
}
