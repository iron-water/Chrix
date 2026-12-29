// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.Json;

namespace Chrix.Product;

// cli.invoke and mcp.open have no routing, stream ownership, or authorization
// exceptions to the Machine API. Their schemas are checked by Contract/Router.
internal static class Compatibility
{
    const string VirtualRoot = "/workspace";
    const string RawFile = ":chrix-stdio";
    internal const int SmallFileLimit = 65536;
    internal const long StreamedFileLimit = 1L << 30;
    static readonly HashSet<string> ForbiddenOptions = new(StringComparer.Ordinal)
    {
        "--admin-opt-in", "--admin-firewall", "--net-wintun", "--large-pages", "--gc-large-pages",
        "--priority", "--etw-dir", "--from-env", "--rebuild", "--bridge", "--daemon-broker",
        "--allow-non-loopback-forward",
    };

    internal static bool IsPrivateEntry(string[] a) => a.Length > 0 && (a[0] == "--internal-runtime-owner"
        || a.Length > 1 && (a[0] == "live" && a[1] == "--serve"
           || a[0] == "admin-cache" && a[1] == "--service-run"
           || a[0] == "mount" && (a[1] == "serve" || a.Length > 2 && a[2] == "serve")));

    static bool Allowed(string[] a)
    {
        if (a.Length == 0 || IsPrivateEntry(a)) return false;
        string sub = a.Length > 1 ? a[1] : "";
        return a[0] switch
        {
            "version" or "help" or "info" or "list" => a.Length == 1,
            "boot" or "start" or "create" or "configure" or "session" or "stop" or "exec" or "run"
            or "service" or "pkg" or "upload" or "download" or "put" or "get" or "fetch" or "hostcmd" or "shm"
            or "revoke" or "observe" or "resize" or "desktop" or "mount" or "unmount" or "workspace" or "projfs-mount"
            or "fork" or "snapshot" or "restore" or "export" or "import" or "rollback" or "host-info" or "capabilities" or "tier" => true,
            "live" => sub is "start" or "status" or "checkpoint" or "checkpoints" or "fork" or "restore" or "drop" or "exec" or "cancel",
            "distro" => sub is "list" or "add" or "index" or "add-range" or "range-status" or "range-read",
            "overlay" => sub is "status" or "discard",
            "template" => sub is "list" or "save" or "fork" or "delete",
            "branch" => sub is "checkpoint" or "checkpoints" or "rollback" or "create" or "fanout" or "list" or "promote" or "discard" or "prune",
            "ssh" => sub is "key" or "enable" or "config" or "proxy" or "status",
            "storage" => sub is "status" or "grow",
            "vscode" => sub is "prep" or "status",
            "slot" => sub is "status" or "commit" or "rollback" or "stage",
            "kernel" => sub is "status" or "verify" or "diagnostics" or "commit" or "rollback",
            "audit" => sub is "elf" or "image",
            "secret" => sub is "set" or "remove" or "check" or "list",
            "egress" or "compute" => sub == "status",
            "capsule" => sub is "export" or "verify" or "run",
            "admin-net" => sub == "inspect",
            "etw" => sub is "status" or "analyze",
            _ => false,
        };
    }

    // Same-user access to the daemon does not grant a general host filesystem
    // context. /workspace is the service's designated staging directory, never
    // a Windows cwd and never the machine catalog (environment.json, leases...).
    static string[] WorkspaceSegments(string path)
    {
        if (path == VirtualRoot || path == VirtualRoot + "/" || path == "/") return [];
        if (!path.StartsWith(VirtualRoot + "/", StringComparison.Ordinal))
            throw new RpcFault(-32602, "expected a virtual path under /workspace");
        string[] parts = path[(VirtualRoot.Length + 1)..].Split('/');
        foreach (string part in parts)
        {
            if (part.Length is < 1 or > 255 || part[^1] is '.' or ' ' || part.Any(c => c < ' ' || c is '\\' or ':' or '*' or '?' or '"' or '<' or '>' or '|'))
                throw new RpcFault(-32602, "invalid /workspace path component");
            string stem = part.Split('.', 2)[0].TrimEnd(' ').ToUpperInvariant();
            if (stem is "CON" or "PRN" or "AUX" or "NUL" or "CONIN$" or "CONOUT$"
                || stem.Length == 4 && (stem.StartsWith("COM", StringComparison.Ordinal) || stem.StartsWith("LPT", StringComparison.Ordinal))
                    && "0123456789¹²³".Contains(stem[3]))
                throw new RpcFault(-32602, "DOS device paths are not allowed in /workspace");
        }
        return parts;
    }

    internal static string WorkspacePath(string value, string cwd = VirtualRoot)
    {
        if (value.Length == 0) throw new RpcFault(-32602, "empty workspace path");
        string path = value.StartsWith('/') ? value : (cwd == "/" ? VirtualRoot : cwd.TrimEnd('/')) + "/" + value;
        if (path == "/") throw new RpcFault(-32602, "expected a virtual path under /workspace");
        string root = Path.Combine(Workspace.Home, ".cli-workspace");
        string full = Path.Combine([root, .. WorkspaceSegments(path)]);
        // Check every existing path component, including the workspace root. A
        // link/junction into the host or the environment catalog is not a grant.
        for (string? p = full; p != null; p = Path.GetDirectoryName(p))
        {
            try
            {
                if ((File.GetAttributes(p) & FileAttributes.ReparsePoint) != 0)
                    throw new RpcFault(-32602, "reparse points are not allowed in /workspace");
            }
            catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException) { }
        }
        return full;
    }

    // Preserve the original callback/builtin grants, not executable paths
    // chosen by the caller. Program's CLI delegates to the Broker admissions.
    static void CheckHostCommand(string spec)
    {
        int eq = spec.IndexOf('=');
        HostCommandBroker.ValidateName(eq < 0 ? spec : spec[..eq]);
        if (eq >= 0 && spec[(eq + 1)..] is not ("callback" or "builtin:echo" or "builtin:upper" or "builtin:sha256" or "builtin:time"))
            throw new RpcFault(-32602, "only callback and builtin host command grants may go through chrixd");
    }

    static string[] CheckArguments(string[] args, string cwd, CliFileGrant? boot)
    {
        if (!Allowed(args)) throw new RpcFault(-32003, "command is not permitted through chrixd");
        if (args is ["start", "--daemon-broker", ..]) throw new RpcFault(-32602, "internal daemon broker entrypoint is not a CLI operation");
        _ = WorkspaceSegments(cwd);
        string[] a = (string[])args.Clone();
        string command = a[0], sub = a.Length > 1 ? a[1] : "";
        void Resolve(int i) { if (i < a.Length) a[i] = boot?.PathAt(i) ?? WorkspacePath(a[i], cwd); }
        switch (command)
        {
            case "boot": Resolve(1); break;
            case "import": Resolve(1); break;
            case "put" or "upload" when !IsRawFileCopy(a): Resolve(2); break;
            case "get" or "download" when !IsRawFileCopy(a):
            case "export": Resolve(3); break;
            case "pkg" when a.Length == 4: Resolve(3); break;
            case "distro" when sub is "add" or "add-range": Resolve(sub == "add" ? 3 : 2); break;
            case "distro" when sub == "index": Resolve(2); break;
            case "kernel" when sub == "verify": Resolve(2); break;
            case "etw" when sub == "analyze":
            case "audit": Resolve(2); break;
            case "capsule" when sub is "verify" or "run": Resolve(2); break;
            case "hostcmd" when a.Length == 4 && a[2] == "register": CheckHostCommand(a[3]); break;
        }

        int first = command switch
        {
            "boot" => 6,
            "start" or "create" or "configure" or "mount" or "projfs-mount" or "capsule" or "admin-net" => 2,
            "audit" or "ssh" or "vscode" or "storage" or "slot" => 3,
            "kernel" when sub == "verify" => 3,
            "distro" when sub == "index" => 3,
            "host-info" or "capabilities" or "tier" or "branch" or "template" => 1,
            "secret" => 3,
            _ => a.Length,
        };
        for (int i = first; i < a.Length; i++)
        {
            string option = a[i];
            // Advance with the same operand boundaries as the fixed command's
            // parser so text values cannot change how a later option is checked.
            if (command == "audit" && sub == "elf" && option == "--") break;
            if (ForbiddenOptions.Contains(option) || command is ("host-info" or "capabilities" or "tier") && option == "--pipe")
                throw new RpcFault(-32602, "host administration or external processes are not permitted through chrixd: " + option);
            // A kernel override becomes a native DLL loaded by the worker. A
            // workspace path or a matching content digest is not permission to load it.
            if (option == "--kernel" && (command is ("boot" or "slot" or "audit") || command == "capsule" && sub == "run"))
                throw new RpcFault(-32003, "a native kernel override is not permitted through chrixd");
            if (option == "--allow-host-cmd" && command is ("start" or "boot"))
            {
                if (++i >= a.Length) throw new RpcFault(-32602, "missing host command grant");
                CheckHostCommand(a[i]);
                continue;
            }
            if (IsHostPathOption(command, sub, option))
            {
                if (++i >= a.Length) throw new RpcFault(-32602, "missing workspace path for " + option);
                if (command != "boot" && CliDirectoryGrant.Consume(args, i, cwd) is { } approved) a[i] = approved;
                else Resolve(i);
                if (command == "boot" && BootPathHasSecondOperand(option) && ++i >= a.Length)
                    throw new RpcFault(-32602, "missing second operand for " + option);
                continue;
            }
            if (HasValue(command, option)) i++;
        }
        return a;
    }

    static bool BootPathHasSecondOperand(string option) => option is "--lower" or "--lower-range";

    internal static IEnumerable<(int Index, bool Directory)> BootPathOperands(string[] args)
    {
        if (args.Length < 6) yield break;
        yield return (1, false);
        for (int i = 6; i < args.Length; i++)
        {
            string option = args[i];
            if (IsHostPathOption("boot", "", option))
            {
                if (++i >= args.Length) throw new ArgumentException("missing boot path for " + option);
                if (option != "--kernel") yield return (i, option is "--share-ro" or "--share-rw");
                if (BootPathHasSecondOperand(option) && ++i >= args.Length)
                    throw new ArgumentException("missing second operand for " + option);
            }
            else if (HasValue("boot", option) || option == "--allow-host-cmd") i++;
        }
    }

    static FileStream? BindWorkspaceBootCa(ref string[] args)
    {
        int policyIndex = 0;
        foreach (var (index, _) in BootPathOperands(args))
        {
            if (index == 1) continue;
            if (args[index - 1] == "--egress-upstream-ca") return null;
            if (args[index - 1] == "--egress-policy") policyIndex = index;
        }
        if (policyIndex == 0) return null;

        // Keep the checked policy stable until the child has read it. An embedded
        // CA follows the same workspace rules as an explicit CA argument.
        var policy = File.OpenRead(args[policyIndex]);
        try
        {
            using var reader = new StreamReader(policy, Encoding.UTF8, leaveOpen: true);
            using var json = JsonDocument.Parse(reader.ReadToEnd());
            string? ca = null;
            foreach (var property in json.RootElement.EnumerateObject())
                if (property.Name.Equals("upstreamCaFile", StringComparison.OrdinalIgnoreCase)) ca = property.Value.GetString();
            if (!string.IsNullOrWhiteSpace(ca))
            {
                string parent = Path.GetDirectoryName(args[policyIndex])!;
                string relative = Path.GetRelativePath(Path.Combine(Workspace.Home, ".cli-workspace"), parent).Replace('\\', '/');
                string cwd = relative == "." ? VirtualRoot : VirtualRoot + "/" + relative;
                args = [.. args, "--egress-upstream-ca", WorkspacePath(ca.Replace('\\', '/'), cwd)];
            }
            return policy;
        }
        catch { policy.Dispose(); throw; }
    }

    static bool HasValue(string command, string option) => command switch
    {
        "boot" or "start" => option is "--arch" or "--cpus" or "--ram" or "--timeout" or "--forward" or "--init"
            or "--egress-mode" or "--egress-allow" or "--egress-secret" or "--cpu-affinity" or "--cpu-cap-pct" or "--shared-aot"
            or "--compute-bridge" or "--compute-max-concurrency" or "--compute-max-rps" or "--compute-max-req-bytes"
            or "--compute-max-resp-bytes" or "--compute-timeout" or "--disk-cache",
        "create" or "configure" => option is "--arch" or "--distro" or "--disk-size" or "--ram" or "--cpus" or "--forward",
        "mount" or "projfs-mount" => option is "--backend" or "--guest-root" or "--ram" or "--timeout",
        "branch" or "template" => option is "--from-snapshot" or "--from-template" or "--group" or "--profile" or "--ram" or "--cpus"
            or "--count" or "--names" or "--prefix" or "--target" or "--backup-label" or "--arch" or "--label",
        "ssh" => option is "--user" or "--transport" or "--port" or "--guest-port",
        "vscode" => option is "--commit" or "--prewarm-timeout",
        "kernel" => option is "--arch" or "--reason",
        "slot" => option is "--cmdline" or "--ram" or "--cpus" or "--label" or "--attempts" or "--reason",
        "distro" => option is "--name" or "--arch" or "--format" or "--chunk-size",
        "audit" => option is "--arg" or "--timeout" or "--guest-timeout" or "--ram" or "--mode" or "--fstype",
        "capsule" => option is "--cmd" or "--env" or "--workdir" or "--description" or "--name" or "--arch" or "--format"
            or "--chunk-size" or "--url" or "--kernel-profile" or "--initramfs-url" or "--workspace-mount" or "--cpus" or "--ram" or "--mode" or "--timeout",
        "storage" => option == "--size",
        "admin-net" => option == "--forward",
        _ => false,
    };

    static bool IsHostPathOption(string command, string sub, string option) => command switch
    {
        "boot" => option is "--lower" or "--lower-range" or "--upper" or "--kernel" or "--share-ro" or "--share-rw" or "--egress-policy" or "--egress-upstream-ca",
        "start" => option is "--egress-policy" or "--egress-upstream-ca",
        "create" or "configure" => option is "--share-ro" or "--share-rw" or "--cache" or "--egress-policy",
        "mount" or "projfs-mount" => option is "--root" or "--mount-dir",
        "host-info" or "capabilities" or "tier" => option is "--home" or "--shared-cache",
        "branch" or "template" => option == "--cache",
        "ssh" => option == "--export",
        "vscode" => option == "--tar",
        "kernel" when sub == "verify" => option == "--config",
        "slot" => option is "--initrd" or "--kernel",
        "distro" when sub == "index" => option == "--out",
        "audit" => option is "--kernel" or "--out",
        "capsule" => option is "--out" or "--rootfs" or "--workspace" or "--kernel" or "--initramfs" or "--blank",
        _ => false,
    };

    internal static async Task<object> Handle(RpcCall call)
    {
        if (call.Method == "mcp.open")
        {
            Instance? instance = call.Instance ?? (call.Has("name") ? Catalog.Resolve(call.Name) : null);
            return new { exit = await Mcp.RunAsync(instance, call.Stream("stdin"), call.Stream("stdout"), call.Cancellation).ConfigureAwait(false) };
        }
        if (call.Method != "cli.invoke") throw new RpcFault(-32601, "unknown compatibility method");
        string[] argv = call.Params.GetProperty("argv").EnumerateArray().Select(x => x.GetString()!).ToArray();
        string cwd = call.Str("cwd");
        using var boot = CliFileGrant.Consume(argv, cwd);
        var args = CheckArguments(argv, cwd, boot);
        using var policy = boot == null && args[0] == "boot" ? BindWorkspaceBootCa(ref args) : null;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(call.Cancellation);
        deadline.CancelAfter(IsForegroundBoot(args) ? TimeSpan.FromHours(25) : TimeSpan.FromMinutes(16));
        CancellationToken ct = deadline.Token;
        int exit = await InvokeAsync(call, args, boot, ct).ConfigureAwait(false);
        if (exit is < 0 or > 255) throw new RpcFault(-32603, "Chrix did not produce a valid application exit code");
        return new { exit };
    }

    static async Task<int> InvokeAsync(RpcCall call, string[] args, CliFileGrant? boot, CancellationToken ct)
    {
        // Hot legacy entrypoints stay on typed Workspace/Broker operations. No
        // child launcher, interpolated shell argv, or extra RPC method is needed.
        switch (args[0])
        {
            case "version": return await Print(call, $"chrix {typeof(Compatibility).Assembly.GetName().Version?.ToString(3)}", ct).ConfigureAwait(false);
            case "info": return await Print(call, JsonSerializer.Serialize(HostCapabilities.Probe(), Workspace.Json), ct).ConfigureAwait(false);
            case "list": return await Print(call, JsonSerializer.Serialize(Workspace.List(), Workspace.Json), ct).ConfigureAwait(false);
            case "exec":
            {
                if (!(args.Length == 3 || args.Length == 5 && args[3] == "--timeout")) throw new RpcFault(-32602, "exec NAME COMMAND [--timeout SECONDS]");
                int seconds = args.Length == 3 ? 120 : Seconds(args[4]);
                var instance = Catalog.Resolve(args[1]);
                var result = await BrokerCall(instance, new("exec", args[2], Timeout: seconds), ct).ConfigureAwait(false);
                await call.Stream("stdout").WriteAsync(Convert.FromBase64String(result.Base64), ct).ConfigureAwait(false);
                return result.Exit;
            }
            case "put" or "get" or "upload" or "download" when IsRawFileCopy(args):
                return await CopyFileAsync(call, args, ct).ConfigureAwait(false);
            case "run":
            case "live" when args[1] == "exec": return await RunGuestAsync(call, args, ct).ConfigureAwait(false);
            case "live" when args[1] == "cancel": return await CancelLiveAsync(call, args, ct).ConfigureAwait(false);
            case "live" when args is [_, "fork", var name, var target]:
            {
                var source = Catalog.Resolve(name);
                var result = await Task.Run(() => Branching.HotFork(source.Name, Workspace.Name(target),
                    expectedId: source.Id, cancellation: ct), ct).ConfigureAwait(false);
                return await Print(call, JsonSerializer.Serialize(result), ct).ConfigureAwait(false);
            }
            default: return await RunChildAsync(call, args, boot, ct).ConfigureAwait(false);
        }
    }

    static Task<Outcome> BrokerCall(Instance instance, Operation op, CancellationToken ct) =>
        Task.Run(() => Workspace.Call(instance.Name, op, ct, instance.Id), ct);

    // The marker cannot be a Windows workspace path. File bytes pass through the
    // claimed streams, and the daemon only ever sees the guest path and byte count.
    internal static string RawFileOperand(long? length) => length is long n
        ? RawFile + ":" + n.ToString(CultureInfo.InvariantCulture) : RawFile;

    static bool IsRawFileCopy(string[] a) => a.Length == 4 && (a[0] switch
    {
        "put" or "upload" => a[2].StartsWith(RawFile + ":", StringComparison.Ordinal),
        "get" or "download" => a[3] == RawFile,
        _ => false,
    });

    static async Task<int> CopyFileAsync(RpcCall call, string[] args, CancellationToken ct)
    {
        string command = args[0];
        bool upload = command is "put" or "upload", small = command is "put" or "get";
        string path = args[upload ? 3 : 2];
        if (!path.StartsWith('/') || path.Contains('\0') || Encoding.UTF8.GetByteCount(path) > 4096 ||
            (!small && (path.Length < 2 || path.EndsWith('/'))))
            throw new RpcFault(-32602, "expected absolute guest file path");
        long length = 0;
        if (upload && (!call.Has("stdin") ||
            !long.TryParse(args[2].AsSpan(RawFile.Length + 1), NumberStyles.None, CultureInfo.InvariantCulture, out length) ||
            length < 0 || length > (small ? SmallFileLimit : StreamedFileLimit)))
            throw new RpcFault(-32602, "missing input stream or invalid file length");

        var guest = Catalog.Resolve(args[1]);
        var data = call.Stream(upload ? "stdin" : "stdout");
        if (!small) return await CopyStreamedFileAsync(guest, path, data, upload, length, ct).ConfigureAwait(false);
        if (upload)
        {
            // Include one extra byte to distinguish exact EOF from a longer request.
            byte[] payload = new byte[(int)length + 1];
            if (await data.ReadAtLeastAsync(payload, payload.Length, false, ct).ConfigureAwait(false) != length)
                throw new RpcFault(-32005, "upload length differs from the declared file length");
            return (await BrokerCall(guest, new("put", path, Convert.ToBase64String(payload, 0, (int)length)), ct).ConfigureAwait(false)).Exit;
        }
        var reply = await BrokerCall(guest, new("get", path), ct).ConfigureAwait(false);
        if (reply.Exit == 0) await data.WriteAsync(Convert.FromBase64String(reply.Base64), ct).ConfigureAwait(false);
        return reply.Exit;
    }

    static async Task<int> CopyStreamedFileAsync(Instance guest, string path, Stream data, bool upload, long expected, CancellationToken ct)
    {
        static byte[] Offset(long value)
        {
            var bytes = new byte[8];
            BinaryPrimitives.WriteInt64LittleEndian(bytes, value);
            return bytes;
        }
        async Task<byte[]> Transfer(string op, string target, byte[] payload, CancellationToken token)
        {
            var reply = await BrokerCall(guest, new(op, target, Convert.ToBase64String(payload), op == "file-abort" ? 2 : 30), token).ConfigureAwait(false);
            if (reply.Exit != 0) throw new RpcFault(-32005, $"{op}: guest exit {reply.Exit}; destination not replaced");
            return Convert.FromBase64String(reply.Base64);
        }
        byte[] header = await Transfer(upload ? "file-write" : "file-read", path, upload ? Offset(expected) : [], ct).ConfigureAwait(false);
        if (header.Length != 24) throw new RpcFault(-32603, "invalid guest file header");
        string handle = Convert.ToHexStringLower(header.AsSpan(0, 16));
        bool sealedTransfer = false;
        try
        {
            long length = BinaryPrimitives.ReadInt64LittleEndian(header.AsSpan(16));
            if (length is < 0 or > StreamedFileLimit || (upload && length != expected))
                throw new RpcFault(-32603, "invalid guest file length");
            for (long pos = 0; pos < length;)
            {
                int count = (int)Math.Min(GuestStream.Block, length - pos);
                if (upload)
                {
                    byte[] payload = new byte[8 + count];
                    BinaryPrimitives.WriteInt64LittleEndian(payload, pos);
                    if (await data.ReadAtLeastAsync(payload.AsMemory(8), count, false, ct).ConfigureAwait(false) != count)
                        throw new RpcFault(-32005, "upload ended before the declared file length");
                    if ((await Transfer("file-data", handle, payload, ct).ConfigureAwait(false)).Length != 0)
                        throw new RpcFault(-32603, "unexpected guest write reply");
                }
                else
                {
                    byte[] payload = await Transfer("file-data", handle, Offset(pos), ct).ConfigureAwait(false);
                    if (payload.Length != count) throw new RpcFault(-32005, "short guest file read");
                    await data.WriteAsync(payload, ct).ConfigureAwait(false);
                }
                pos += count;
            }
            if (upload && await data.ReadAsync(new byte[1], ct).ConfigureAwait(false) != 0)
                throw new RpcFault(-32005, "upload exceeds the declared file length");
            ct.ThrowIfCancellationRequested();
            // Sealing an upload publishes the file. Allow the admitted commit to finish.
            if ((await Transfer("file-seal", handle, [], CancellationToken.None).ConfigureAwait(false)).Length != 0)
                throw new RpcFault(-32603, "unexpected guest seal reply");
            sealedTransfer = true;
            return 0;
        }
        finally
        {
            if (!sealedTransfer)
                try { _ = await Transfer("file-abort", handle, [], CancellationToken.None).ConfigureAwait(false); }
                catch (Exception e) when (e is RpcFault or IOException or OperationCanceledException or FormatException) { }
        }
    }

    static async Task<int> Print(RpcCall call, string value, CancellationToken ct, bool error = false, int exit = 0)
    {
        await call.Stream(error ? "stderr" : "stdout").WriteAsync(Encoding.UTF8.GetBytes(value + Environment.NewLine), ct).ConfigureAwait(false);
        return exit;
    }

    static int Seconds(string text) => int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out int t) && t is >= 1 and <= 120
        ? t : throw new RpcFault(-32602, "exec timeout 1..120 seconds");

    static string LiveId(string value) => value.Length is >= 1 and <= 64 && char.IsAsciiLetterOrDigit(value[0])
        && value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.')
        ? value : throw new RpcFault(-32602, "invalid live execution id");

    // Pin the registration under Router's normal gate, before claiming the pipes.
    // Only launches are subject to the budget pause; cancellation must stay available.
    internal static (string? Name, bool Launching) ExecutionTarget(JsonElement argv)
    {
        if (argv.GetArrayLength() >= 2 && argv[0].ValueEquals("run")) return (argv[1].GetString(), true);
        if (argv.GetArrayLength() >= 3 && argv[0].ValueEquals("live") && argv[1].GetString() is "exec" or "cancel")
            return (argv[2].GetString(), argv[1].ValueEquals("exec"));
        return (null, false);
    }

    // A single CLI namespace for both backends. Capture the precise operation,
    // never look up the id a second time (it may already have been reused).
    static readonly ConcurrentDictionary<(string Instance, string Id), LiveRun> LiveRuns = new();
    sealed class LiveRun((string Instance, string Id) key, Func<CancellationToken, Task<bool>> cancel) : IDisposable
    {
        internal Task<bool> Cancel(CancellationToken ct) => cancel(ct);
        public void Dispose() => LiveRuns.TryRemove(new(key, this));
    }

    internal static IDisposable RegisterLive(Instance instance, string id, Func<CancellationToken, Task<bool>> cancel)
    {
        var key = (instance.Id, id);
        var running = new LiveRun(key, cancel);
        if (!LiveRuns.TryAdd(key, running))
            throw new RpcFault(-32005, $"live exec id '{id}' is already running in environment '{instance.Name}'");
        return running;
    }

    static async Task<int> CancelLiveAsync(RpcCall call, string[] args, CancellationToken ct)
    {
        if (args is not ["live", "cancel", var name, "--id", var executionId]) throw new RpcFault(-32602, "live cancel NAME --id ID");
        string id = LiveId(executionId);
        var instance = Catalog.Resolve(name, call.Instance.Id);
        if (LiveRuns.TryGetValue((instance.Id, id), out var running) && await running.Cancel(ct).ConfigureAwait(false))
            return await Print(call, JsonSerializer.Serialize(new { cancelled = true, environment = instance.Name, id }), ct).ConfigureAwait(false);
        return await Print(call, $"chrix live: no live exec '{id}' in environment '{instance.Name}'", ct, error: true, exit: 2).ConfigureAwait(false);
    }

    static async Task<int> RunGuestAsync(RpcCall call, string[] args, CancellationToken ct)
    {
        const int InputLimit = 48 * 1024;
        bool live = args[0] == "live", hasInput = false, stream = false;
        int at = live ? 3 : 2, seconds = 120;
        string cwd = "/", abi = "native";
        string? id = null;
        while (at < args.Length && args[at] != "--")
        {
            switch (args[at++])
            {
                case "--cwd" when at < args.Length: cwd = args[at++]; break;
                case "--timeout" when at < args.Length: seconds = Seconds(args[at++]); break;
                case "--abi" when !live && at < args.Length: abi = args[at++]; break;
                case "--id" when live && at < args.Length: id = LiveId(args[at++]); break;
                case "--stdin": hasInput = true; break;
                case "--stream": stream = true; break;
                default: throw new RpcFault(-32602, "unknown or incomplete run option; use -- before the guest program");
            }
        }
        if (at >= args.Length - 1 || (live && id == null)) throw new RpcFault(-32602, "run requires -- /absolute/guest/program; live exec also requires --id ID");
        call.Instance = Catalog.Resolve(args[live ? 2 : 1], call.Instance.Id);
        if (stream)
        {
            if (abi != "native") throw new RpcFault(-32602, "--stream requires the native guest ABI");
            if (!args[at + 1].StartsWith('/') || Encoding.UTF8.GetByteCount(args[at + 1]) > 4095 || Encoding.UTF8.GetByteCount(cwd) > 4095)
                throw new RpcFault(-32602, "expected absolute guest paths (max 4095 UTF-8 bytes)");
            return await Execution.RunCli(call, args[(at + 1)..], cwd, seconds * 1000, hasInput, id, ct).ConfigureAwait(false);
        }

        // Preserve ARG1's bounded input and redirected background-process semantics by default.
        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(ct);
        async Task<bool> CancelLegacy(CancellationToken _)
        {
            try { await cancel.CancelAsync().ConfigureAwait(false); return true; }
            catch (ObjectDisposedException) { return false; }
        }
        using var running = id == null ? null : RegisterLive(call.Instance, id, CancelLegacy);
        try
        {
            byte[] stdin = [];
            if (hasInput && call.Has("stdin"))
            {
                byte[] data = new byte[InputLimit + 1];
                int length = await call.Stream("stdin").ReadAtLeastAsync(data, data.Length, false, cancel.Token).ConfigureAwait(false);
                if (length > InputLimit) throw new RpcFault(-32602, "guest stdin limit is 48 KiB");
                stdin = data[..length];
            }
            var operation = GuestProgram.ForAbi(abi, args[at + 1], args[(at + 2)..], cwd, stdin, seconds);
            var result = await BrokerCall(call.Instance, operation, cancel.Token).ConfigureAwait(false);
            var (stdout, stderr) = GuestProgram.Split(result);
            await Task.WhenAll(call.Stream("stdout").WriteAsync(stdout, ct).AsTask(),
                call.Stream("stderr").WriteAsync(stderr, ct).AsTask()).ConfigureAwait(false);
            return result.Exit;
        }
        catch (OperationCanceledException) when (cancel.IsCancellationRequested && !ct.IsCancellationRequested)
        {
            return await Print(call, "chrix live: cancelled", ct, error: true, exit: 130).ConfigureAwait(false);
        }
    }

    internal static bool IsForegroundBoot(string[] a) => a[0] is "start" or "boot" || a is ["live", "start", _];

    static async Task<int> RunChildAsync(RpcCall call, string[] argv, CliFileGrant? boot, CancellationToken ct)
    {
        var psi = Client.SelfStartInfo();
        // All host paths were mapped before spawn; neither PATH nor the process
        // working directory comes from the caller. Keep --internal-app constant.
        if (argv.Sum(arg => (long)arg.Length * 2 + 3) > 30_000)
            throw new RpcFault(-32602, "CLI argument vector exceeds the Windows command line budget");
        psi.ArgumentList.Add("--internal-app");
        foreach (string arg in argv) psi.ArgumentList.Add(arg);
        psi.RedirectStandardInput = psi.RedirectStandardOutput = psi.RedirectStandardError = true;
        psi.StandardInputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
        if (boot != null)
        {
            psi.Environment.Remove("CHRIX_NO_JITCACHE");
            psi.Environment.Remove("CHRIX_JITCACHE_DIR");
            if (boot.DisableJitCache) psi.Environment["CHRIX_NO_JITCACHE"] = "1";
            if (boot.JitCacheDirectory is { } cache) psi.Environment["CHRIX_JITCACHE_DIR"] = cache;
        }
        psi.Environment["CHRIX_DAEMON_COMPAT_CLI"] = "1";
        psi.Environment.Remove("CHRIX_INTERNAL_FOREGROUND_TTY");
        if (call.Has("stdin") && IsForegroundBoot(argv)) psi.Environment["CHRIX_INTERNAL_FOREGROUND_TTY"] = "1";

        ct.ThrowIfCancellationRequested();
        using var child = Process.Start(psi) ?? throw new IOException("could not start Chrix's internal app");
        using var pumps = CancellationTokenSource.CreateLinkedTokenSource(ct);
        // The runtime owner observes the child exit. Do not kill sibling or
        // guardian processes by traversing the system process tree.
        using var terminate = pumps.Token.Register(() =>
        {
            try { child.Kill(); }
            catch (Exception e) when (e is InvalidOperationException or Win32Exception) { }
        });
        async Task CopyOutput(Stream source, Stream destination)
        {
            try { await source.CopyToAsync(destination, pumps.Token).ConfigureAwait(false); }
            catch { await pumps.CancelAsync().ConfigureAwait(false); throw; }
        }
        async Task CopyInput()
        {
            try { await call.Stream("stdin").CopyToAsync(child.StandardInput.BaseStream, pumps.Token).ConfigureAwait(false); }
            catch (IOException) { /* The child can close stdin before client EOF. */ }
            finally { await child.StandardInput.BaseStream.DisposeAsync().ConfigureAwait(false); }
        }
        Task output = CopyOutput(child.StandardOutput.BaseStream, call.Stream("stdout"));
        Task error = CopyOutput(child.StandardError.BaseStream, call.Stream("stderr"));
        Task input = CopyInput();
        try
        {
            await child.WaitForExitAsync(pumps.Token).ConfigureAwait(false);
            await Task.WhenAll(output, error).ConfigureAwait(false);
            return child.ExitCode;
        }
        finally
        {
            await pumps.CancelAsync().ConfigureAwait(false);
            try { await Task.WhenAll(input, output, error).ConfigureAwait(false); }
            catch (Exception e) when (e is IOException or OperationCanceledException or ObjectDisposedException) { }
        }
    }
}
