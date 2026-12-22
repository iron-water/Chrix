// SPDX-License-Identifier: GPL-2.0-or-later
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace Chrix.Product;

internal static class HostCallbacks
{
    const int Missing = -32004, Conflict = -32005, Invalid = -32602;
    const int Maximum = 65536;
    internal sealed record Request(string Owner, LiveGrants.HandlerProcess Client, string? Grant,
        string? CallId, int Wait, int Exit, string Stdout, string Stderr);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    static extern bool GetNamedPipeClientProcessId(SafePipeHandle handle, out uint pid);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    static extern bool GetNamedPipeServerProcessId(SafePipeHandle handle, out uint pid);

    internal static LiveGrants.HandlerProcess? Identify(NamedPipeServerStream pipe) =>
        OperatingSystem.IsWindows() && GetNamedPipeClientProcessId(pipe.SafePipeHandle, out uint pid) && pid <= int.MaxValue
            ? LiveGrants.HandlerProcess.Identify((int)pid) : null;

    // The private broker accepts forwarded caller credentials only from the
    // server of the configured local daemon pipe. A direct private caller may
    // not submit a claimed handler PID, connection ID or raw callback ID.
    static async Task<bool> FromDaemon(NamedPipeServerStream incoming, CancellationToken cancel)
    {
        if (!GetNamedPipeClientProcessId(incoming.SafePipeHandle, out uint sender)) return false;
        using var probe = new NamedPipeClientStream(".", DaemonServer.PipeName(), PipeDirection.InOut,
            PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        await probe.ConnectAsync(1000, cancel);
        return GetNamedPipeServerProcessId(probe.SafePipeHandle, out uint server) && sender == server;
    }

    internal static async Task<Outcome> Dispatch(NamedPipeServerStream incoming, Operation op, string run,
        Instance machine, HostCommandBroker? broker, CancellationToken cancel)
    {
        if (op.Path != run || broker is not { Enabled: true } || !await FromDaemon(incoming, cancel)) return new(13, "");
        var request = JsonSerializer.Deserialize<Request>(Convert.FromBase64String(op.Base64 ?? ""));
        if (request?.Client == null || !LiveGrants.ValidId(request.Owner)) return new(13, "");
        string[] Allowed(string grant) => LiveGrants.CallbackAliases(machine, request.Client, grant);
        if (op.Op == "machine-host-poll" && request.Grant is { } grant)
        {
            var allowed = Allowed(grant);
            if (allowed.Length == 0) return new(13, "");
            var result = await Task.Run(() => broker.PollBound(request.Owner, grant, allowed, request.Wait, cancel), cancel);
            if (result == null) return new(0, "");
            if (!broker.Enabled || !Allowed(grant).Contains(result.Command, StringComparer.Ordinal)) return new(13, "");
            byte[] encoded = JsonSerializer.SerializeToUtf8Bytes(result, Wire);
            return encoded.Length <= 192 * 1024 ? new(0, Convert.ToBase64String(encoded)) : new(22, "");
        }
        if (op.Op != "machine-host-reply" || !LiveGrants.ValidId(request.CallId)) return new(2, "");
        bool completed = broker.CompleteBound(request.Owner, request.CallId!, request.Exit, request.Stdout, request.Stderr,
            (reference, alias) => Allowed(reference).Contains(alias, StringComparer.Ordinal));
        return new(completed ? 0 : 2, "");
    }

    static readonly JsonSerializerOptions Wire = new() { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    static async Task<string> Upload(RpcCall call, string key, CancellationToken stop)
    {
        if (!call.Has(key)) return "";
        using var stream = call.TakeStream(key);
        byte[] data = new byte[Maximum + 1];
        int n = await stream.ReadAtLeastAsync(data, data.Length, false, stop);
        if (n > Maximum) throw new RpcFault(Invalid, "Callback output exceeds 64 KiB");
        return Convert.ToBase64String(data, 0, n);
    }

    internal static async Task<object> Handle(RpcCall call)
    {
        var machine = call.Instance;
        try
        {
            if (call.Method == "hostCommands.list")
            {
                var specs = LiveGrants.OpenForLaunch(machine).HostCommands ?? [];
                return new { commands = specs.Select(spec => spec[..spec.IndexOf('=')]).Order(StringComparer.Ordinal).ToArray() };
            }
            var peer = call.ClientProcess;
            if (peer == null || !Catalog.Running(machine)) throw new RpcFault(Missing, "No authorized callback");
            bool poll = call.Method == "hostCommands.poll";
            if (!poll && call.Method != "hostCommands.reply") throw new RpcFault(Invalid, "Invalid callback operation");
            string run = Lifecycle.RunId(machine);
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(call.Cancellation);
            deadline.CancelAfter(12000);
            string? grant = poll ? call.Str("grantRef") : null;
            if (poll && LiveGrants.CallbackAliases(machine, peer, grant!).Length == 0)
                throw new RpcFault(Missing, "No authorized callback");
            using var download = call.TakeStream("streamId");
            string[] outputs = poll ? ["", ""] : await Task.WhenAll(Upload(call, "stdout", deadline.Token), Upload(call, "stderr", deadline.Token));
            var request = new Request(call.ConnectionId, peer, grant, poll ? null : call.Str("callId"),
                call.Int("timeoutMs", 1000), call.Int("exit"), outputs[0], outputs[1]);
            var op = new Operation(poll ? "machine-host-poll" : "machine-host-reply",
                Convert.ToBase64String(Encoding.ASCII.GetBytes(run)), Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(request, Wire)), 10);
            var outcome = await Control.Request(Workspace.Pipe(machine), op, deadline.Token);
            if (outcome.Exit is 2 or 13) throw new RpcFault(Missing, "No authorized callback");
            if (outcome.Exit != 0 || Lifecycle.RunId(machine) != run) throw new RpcFault(Conflict, "Callback unavailable");
            if (!poll) return new { accepted = true };
            if (outcome.Base64.Length == 0) return new { pending = false };
            var item = JsonSerializer.Deserialize<HostCommandBroker.Callback>(Convert.FromBase64String(outcome.Base64))
                ?? throw new RpcFault(Conflict, "No callback data");
            byte[] input = Convert.FromBase64String(item.StdinBase64);
            if (input.Length > Maximum || !item.Cwd.StartsWith('/') || item.Cwd.Length > 4096 || item.Cwd.Contains('\0') ||
                !LiveGrants.CallbackAliases(machine, peer, grant!).Contains(item.Command, StringComparer.Ordinal))
                throw new RpcFault(Conflict, "Invalid or revoked callback");
            await download.WriteAsync(input, deadline.Token);
            return new { pending = true, item.CallId, item.Command, item.Argv, item.Cwd, stdinBytes = input.Length };
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException or JsonException or
               FormatException or TimeoutException or CryptographicException or System.ComponentModel.Win32Exception)
        { throw new RpcFault(Conflict, "Host callback unavailable"); }
    }
}
