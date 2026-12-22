// SPDX-License-Identifier: GPL-2.0-or-later
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;

namespace Chrix.Product;

// G2 ABI stand-ins for the separately owned broker/router boundary. The production
// LivePorts and Ports sources run unchanged against the real Go child and sockets.
internal sealed record Operation(string Op, string Path, string? Base64 = null, int Timeout = 30);
internal sealed record Outcome(int Exit, string Base64);
internal sealed record Instance(string Name, string Id, bool Network);
internal sealed class RpcFault(int code, string message) : Exception(message) { internal int Code { get; } = code; }
internal static class Catalog { internal static bool Running(Instance _) => true; }
internal static class Workspace
{
    internal static Func<string, string?, Operation, CancellationToken, Outcome> Broker = null!;
    internal static Outcome Call(string name, Operation op, CancellationToken cancel, string? expectedId) => Broker(name, expectedId, op, cancel);
}
internal sealed record RpcCall(string Method, Instance Instance, JsonElement Params, CancellationToken Cancellation = default)
{
    internal bool Has(string key) => Params.TryGetProperty(key, out _);
    internal int Int(string key, int fallback = 0) => Has(key) ? Params.GetProperty(key).GetInt32() : fallback;
    internal string Str(string key, string fallback = "") => Has(key) ? Params.GetProperty(key).GetString()! : fallback;
}

internal static class Program
{
    static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    static void Need(bool ok, string why) { if (!ok) throw new InvalidOperationException(why); }
    static string Encode(object value) => Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(value, Json));
    static string Text(Outcome o) => Encoding.UTF8.GetString(Convert.FromBase64String(o.Base64));
    static JsonElement Decode(Outcome o)
    {
        Need(o.Exit == 0, $"broker {o.Exit}: {Text(o)}");
        using var doc = JsonDocument.Parse(Text(o));
        return doc.RootElement.Clone();
    }

    static Socket Hold(string protocol, int port = 0)
    {
        bool tcp = protocol == "tcp";
        var s = new Socket(AddressFamily.InterNetwork, tcp ? SocketType.Stream : SocketType.Dgram, tcp ? ProtocolType.Tcp : ProtocolType.Udp);
        try
        {
            s.ExclusiveAddressUse = true;
            s.Bind(new IPEndPoint(IPAddress.Loopback, port));
            if (tcp) s.Listen(5);
            return s;
        }
        catch { s.Dispose(); throw; }
    }
    static int Port(Socket socket) => ((IPEndPoint)socket.LocalEndPoint!).Port;
    static int FreeCandidate(string protocol)
    {
        using var s = Hold(protocol);
        return Port(s);
    }
    static bool Free(string protocol, int port)
    {
        try { using var s = Hold(protocol, port); return true; }
        catch (SocketException e) when (e.SocketErrorCode is SocketError.AddressAlreadyInUse or SocketError.AccessDenied) { return false; }
    }

    sealed class Helper : IDisposable
    {
        readonly Process child;
        internal int Pid => child.Id;
        internal Helper(string exe, IEnumerable<string> args)
        {
            var start = new ProcessStartInfo(Path.GetFullPath(exe)) { UseShellExecute = false,
                RedirectStandardInput = true, RedirectStandardOutput = true, CreateNoWindow = true };
            foreach (string arg in args) start.ArgumentList.Add(arg);
            child = Process.Start(start) ?? throw new IOException("could not start test helper");
        }
        public void Dispose()
        {
            child.StandardInput.Dispose();
            if (!child.WaitForExit(2000)) { child.Kill(); child.WaitForExit(2000); }
            Need(child.HasExited && child.ExitCode == 0, "network helper did not stop normally on data EOF");
            child.Dispose();
        }
    }

    static Operation Publish(string protocol, int host, int guest) =>
        new("ports-publish", "", Encode(new LivePortCheckpoint(protocol, "127.0.0.1", host, guest)));
    static Operation List(int limit = 100, string? cursor = null) => new("ports-list", "", Encode(new { limit, cursor }));
    static Outcome Invoke(LivePorts ports, Operation op) => ports.Handle(op, default).GetAwaiter().GetResult();
    static LivePortCheckpoint Binding(JsonElement p) => new(p.GetProperty("protocol").GetString()!,
        p.GetProperty("hostIp").GetString()!, p.GetProperty("hostPort").GetInt32(), p.GetProperty("guestPort").GetInt32());

    static async Task Main(string[] args)
    {
        if (args.Length != 1) throw new ArgumentException("expected path to test-built chrix-net.exe");
        string exe = args[0];
        int legacyPort = FreeCandidate("udp");
        using (var legacy = new Helper(exe, [$"udp:127.0.0.1:{legacyPort}=53"]))
            Need(SpinWait.SpinUntil(() => !Free("udp", legacyPort), 1500), "unmanaged legacy listener failed");
        Need(Free("udp", legacyPort), "unmanaged listener survived helper exit");
        LivePortCheckpoint[] saved;
        using (var parent = new LivePorts([$"udp:127.0.0.1:{legacyPort}=53"], null, false, p => p.GuestPort != 6666))
        using (var helper = new Helper(exe, parent.Arguments))
        {
            parent.Start(helper.Pid);
            Need(parent.Capture().SequenceEqual([new("udp", "127.0.0.1", legacyPort, 53)]), "legacy listener missing from capture");
            Need(!Free("udp", legacyPort), "legacy listener absent on Windows");
            using (var occupant = Hold("tcp"))
                Need(Invoke(parent, Publish("tcp", Port(occupant), 8080)).Exit == -32005, "actual Windows occupation did not map to conflict");
            int denied = FreeCandidate("tcp");
            Need(Invoke(parent, Publish("tcp", denied, 6666)).Exit == -32003 && Free("tcp", denied), "denied tuple opened a listener");
            Need(Invoke(parent, new("ports-publish", "", Encode(new LivePortCheckpoint("tcp", "0.0.0.0", 0, 8080)))).Exit == -32602,
                "wildcard host bind accepted");

            var machine = new Instance("parent", "pinned-instance", true);
            Workspace.Broker = (name, expected, op, cancel) =>
            {
                Need(name == machine.Name && expected == machine.Id, "daemon dropped the audited instance pin");
                return parent.Handle(op, cancel).GetAwaiter().GetResult();
            };
            var publish = (JsonElement)await Ports.Handle(new("port.publish", machine, JsonSerializer.SerializeToElement(new { hostPort = 0, guestPort = 8080 })));
            var effective = Binding(publish);
            Need(effective.HostPort >= 49152 && effective.HostAddress == "127.0.0.1" && effective.Protocol == "tcp" && !Free("tcp", effective.HostPort),
                "allocated port is not the actual listener");
            string id = publish.GetProperty("portId").GetString()!;
            var first = Decode(Invoke(parent, List(1)));
            string cursor = first.GetProperty("cursor").GetString()!;
            Need(Decode(Invoke(parent, List(1, cursor))).GetProperty("ports").GetArrayLength() == 1, "list cursor lost a row");

            // Explicit empty inherited metadata overrides p.Forwards on a fork. The
            // parent remains bound, and its ID/cursor cannot address the child.
            using (var fork = new LivePorts([$"udp:127.0.0.1:{legacyPort}=53"], [], false, _ => true))
            using (var forkHelper = new Helper(exe, fork.Arguments))
            {
                fork.Start(forkHelper.Pid);
                Need(fork.Capture().Length == 0 && !Free("tcp", effective.HostPort), "fork acquired or disturbed a parent listener");
                Need(Invoke(fork, new("ports-unpublish", id)).Exit == -32004 && Invoke(fork, List(1, cursor)).Exit == -32602,
                    "parent handle or cursor reached a different run");
                Decode(Invoke(fork, Publish("udp", 0, 1234)));
            }
            saved = parent.Capture();
            Need(saved.Length == 2 && saved.Contains(effective), "checkpoint did not capture effective port");
            Need(Decode(Invoke(parent, new("ports-unpublish", id))).GetProperty("removed").GetBoolean()
                && Free("tcp", effective.HostPort), "unpublish did not close the real TCP listener");
            parent.Dispose();
            Need(Free("udp", legacyPort), "dispose/revoke did not close the real UDP listener before ack");
        }

        // Real occupied port, no mutation of the unrelated Windows owner. Batch
        // first reserves TCP, then hits the UDP conflict and must roll TCP back.
        var capturedUdp = saved.Single(p => p.Protocol == "udp");
        var capturedTcp = saved.Single(p => p.Protocol == "tcp");
        using var blocker = Hold("udp", capturedUdp.HostPort);
        using (var failed = new LivePorts([], saved, false, _ => true))
        using (var helper = new Helper(exe, failed.Arguments))
        {
            try { failed.Start(helper.Pid); throw new InvalidOperationException("default restore did not reject binding collision"); }
            catch (LivePortFault fault) { Need(fault.Code == -32005, $"default restore returned {fault.Code}: {fault.Message}"); }
            Need(SpinWait.SpinUntil(() => Free("tcp", capturedTcp.HostPort), 1000), "failed restore left a partial listener");
        }
        var policyChecks = new List<LivePortCheckpoint>();
        using (var restored = new LivePorts([], saved, true, p => { policyChecks.Add(p); return true; }))
        using (var helper = new Helper(exe, restored.Arguments))
        {
            restored.Start(helper.Pid);
            var after = restored.Capture();
            var rebound = after.Single(p => p.Protocol == "udp");
            Need(after.Contains(capturedTcp) && rebound.HostPort != capturedUdp.HostPort && rebound.HostPort >= 49152 &&
                rebound == capturedUdp with { HostPort = rebound.HostPort } && policyChecks.Contains(capturedUdp) && policyChecks.Contains(rebound),
                "allocated restore changed guest identity or skipped exact tuple authorization");
            Need(!Free("udp", rebound.HostPort) && !Free("udp", capturedUdp.HostPort), "rebound UDP or prior owner is not bound");
        }
        Console.WriteLine("P1net directed pass: real TCP/UDP binds, revoke, legacy, scoped IDs, checkpoint rollback/remap and fork");
    }
}
