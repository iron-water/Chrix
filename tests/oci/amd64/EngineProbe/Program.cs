// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Chrix.Product;

// Test ABI for the separately owned daemon router, plus a scripted dockerd
// peer. Both P3 named pipes and the real broker Exchange run unmodified.
internal sealed class RpcFault(int code, string message) : Exception(message) { internal int Code => code; }
internal sealed class RpcCall
{
    internal string Method => "";
    internal CancellationToken Cancellation => default;
    internal string Str(string key) => "";
    internal bool Bool(string key) => false;
    internal int Int(string key, int fallback) => fallback;
    internal bool Has(string key) => false;
}
internal static class Program
{
    static void Need(bool ok, string why) { if (!ok) throw new InvalidOperationException(why); }
    static byte[] Text(string s) => Encoding.ASCII.GetBytes(s);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool WriteFile(SafePipeHandle pipe, byte[] value, uint count, out uint written, nint overlapped);
    static void Denied(Action a)
    {
        try { a(); }
        catch (IOException) { return; }
        throw new InvalidOperationException("expected rejection");
    }
    static void W(byte[] b, int p, uint v) => BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(p), v);
    static uint U(byte[] b, int p) => BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(p));
    static ulong Session(byte[] b) => BinaryPrimitives.ReadUInt64LittleEndian(b.AsSpan(1));
    static byte[] Packet(byte op, ulong session, uint id, uint n, byte[]? payload = null)
    {
        byte[] b = new byte[17 + (payload?.Length ?? 0)];
        b[0] = op; BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(1), session); W(b, 9, id); W(b, 13, n);
        payload?.CopyTo(b, 17); return b;
    }
    sealed class Fixture(string dir) : EngineHost
    {
        internal volatile EngineBinding Binding = new("engine", Guid.NewGuid().ToString("N"), Guid.NewGuid().ToString("N"), Environment.ProcessId, dir);
        internal readonly ConcurrentQueue<string> Seen = new(), GuestChanges = new();
        internal volatile int Released, Reserved, Committed, Withdrawn;
        internal volatile bool Block;
        internal volatile EnginePublication[] Active = [];
        internal override ValueTask<EngineBinding?> Resolve(CancellationToken ct) => ValueTask.FromResult<EngineBinding?>(Binding);
        internal override ValueTask<EngineShare> Share(EngineBinding m, EngineMount a, CancellationToken ct) =>
            ValueTask.FromResult(new EngineShare(a, Guid.NewGuid().ToString("N"), EnginePolicy.SharePrefix + "mount"));
        internal override ValueTask ReleaseShares(EngineBinding m, IReadOnlyList<EngineShare> shares, CancellationToken ct)
        { Released += shares.Count; return ValueTask.CompletedTask; }
        internal override ValueTask RequireShare(EngineBinding m, EngineShare share, CancellationToken ct) => ValueTask.CompletedTask;
        internal override ValueTask<EnginePublication[]> Publications(EngineBinding m, string id, CancellationToken ct) => ValueTask.FromResult(Active);
        internal override ValueTask<EngineReservation> Reserve(EngineBinding m, string id, EnginePort[] plans, CancellationToken ct)
        {
            if (Block) throw new EngineHttpFault(409, "fixture occupied");
            Reserved++; return ValueTask.FromResult<EngineReservation>(new Reservation(this, plans));
        }
        internal override ValueTask Unpublish(EngineBinding m, string id, CancellationToken ct)
        { Withdrawn++; Active = []; return ValueTask.CompletedTask; }
        sealed class Reservation(Fixture fixture, EnginePort[] p) : EngineReservation
        {
            internal override ValueTask Commit(CancellationToken ct)
            { fixture.Committed++; fixture.Active = p.Select(row => new EnginePublication(row with { HostPort = row.HostPort == 0 ? 54901 : row.HostPort }, "fixture")).ToArray(); return ValueTask.CompletedTask; }
            public override ValueTask DisposeAsync() => ValueTask.CompletedTask;
        }
    }
    sealed class Peer(EngineRelayBroker broker, Fixture fixture)
    {
        const string Container = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        sealed class Flow { internal readonly MemoryStream Input = new(); internal bool Upgraded, Replied; }
        readonly Dictionary<uint, Flow> flows = [];
        bool running, removed;
        uint events;
        string port = "";
        byte[] Send(ulong s, byte op, uint id, uint n = 0, byte[]? ct = null) => broker.Exchange(Packet(op, s, id, n, ct));
        void Output(ulong s, uint id, string bytes, bool fin = true)
        {
            byte[] val = Text(bytes);
            Need(Send(s, 4, id, (uint)val.Length, val)[0] == 8, "relay refused scripted DATA");
            if (fin) Need(Send(s, 5, id)[0] == 8, "relay refused scripted FIN");
        }
        void Http(ulong s, uint id, string status, string body = "") => Output(s, id,
            $"HTTP/1.1 {status}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {body.Length}\r\n\r\n{body}");
        void OnData(ulong s, uint id, Flow f, byte[] b)
        {
            if (f.Upgraded) { f.Input.Write(b); return; }
            f.Input.Write(b);
            string raw = Encoding.ASCII.GetString(f.Input.ToArray());
            int split = raw.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            if (split < 0 || f.Replied) return;
            string[] head = raw[..split].Split("\r\n");
            var framing = head.FirstOrDefault(l => l.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase));
            string body = raw[(split + 4)..];
            if (framing != null && body.Length < int.Parse(framing.Split(':', 2)[1].Trim())) return;
            if (head.Any(l => l.Equals("Transfer-Encoding: chunked", StringComparison.OrdinalIgnoreCase)) && !body.EndsWith("0\r\n\r\n")) return;
            f.Replied = true;
            fixture.Seen.Enqueue(head[0]);
            string[] line = head[0].Split(' ');
            if (line[1].EndsWith("/_ping"))
            {
                Output(s, id, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nAPI-Version: 1.52\r\nOSType: linux\r\n\r\n" + (line[0] == "HEAD" ? "" : "OK")); return;
            }
            if (line[1].EndsWith("/version")) { Http(s, id, "200 OK", "{\"ApiVersion\":\"1.52\",\"MinAPIVersion\":\"1.44\",\"Os\":\"linux\",\"Arch\":\"amd64\"}"); return; }
            if (line[1].StartsWith("/events?", StringComparison.Ordinal))
            {
                events = id;
                Output(s, id, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\n\r\n", false);
                return;
            }
            if (line[1] == "/v1.48/build")
            { Need(body == "4\r\ndata\r\n0\r\n\r\n", "build upload was not streamed chunked"); Output(s, id, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"); return; }
            if (line[1] is "/grpc" or "/v1.48/session")
            {
                f.Upgraded = true; f.Input.SetLength(0);
                Output(s, id, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\nhi", false); return;
            }
            if (line[1].StartsWith("/v1.48/containers/create"))
            {
                var host = JsonNode.Parse(body)!["HostConfig"]!;
                Need(host["Binds"]![0]!.GetValue<string>() == EnginePolicy.SharePrefix + "mount:/app:ro", "bind was not rewritten to the P1 alias");
                var guest = host["PortBindings"]!["80/tcp"]![0]!;
                Need((string?)guest["HostIp"] == EnginePolicy.GuestIp, "guest publication sent a Windows bind address");
                port = guest["HostPort"]!.GetValue<string>();
                Http(s, id, "201 Created", "{\"Id\":\"" + Container + "\",\"Warnings\":[]}"); return;
            }
            if (line[1].EndsWith("/json"))
            {
                if (removed) { Http(s, id, "404 Not Found", "{\"message\":\"fixture missing\"}"); return; }
                Http(s, id, "200 OK", new JsonObject { ["Id"] = Container, ["State"] = new JsonObject { ["Running"] = running },
                    ["HostConfig"] = new JsonObject { ["Binds"] = new JsonArray(EnginePolicy.SharePrefix + "mount:/app:ro") },
                    ["Mounts"] = new JsonArray(new JsonObject { ["Source"] = EnginePolicy.SharePrefix + "mount" }),
                    ["NetworkSettings"] = new JsonObject { ["Ports"] = new JsonObject { ["80/tcp"] = new JsonArray(new JsonObject { ["HostIp"] = EnginePolicy.GuestIp, ["HostPort"] = port }) } }
                }.ToJsonString()); return;
            }
            if (line[1].EndsWith("/start")) { Need(fixture.Reserved > 0 && !fixture.Block, "dockerd start preceded host reservation"); running = true; Http(s, id, "204 No Content"); return; }
            if (line[1].EndsWith("/stop")) { running = false; Http(s, id, "204 No Content"); return; }
            if (line[0] == "DELETE") { removed = true; Http(s, id, "204 No Content"); return; }
            Http(s, id, "404 Not Found", "{\"message\":\"from dockerd\"}");
        }
        internal async Task Run(CancellationToken ct)
        {
            byte[] key = broker.CopyBootstrapKey();
            Denied(() => broker.Exchange(Packet(1, 0, 0, 1, new byte[32])));
            ulong s = Session(broker.Exchange(Packet(1, 0, 0, 1, key)));
            Denied(() => broker.Exchange(Packet(1, 0, 0, 1, key)));
            Denied(() => broker.Exchange(Packet(2, s ^ 2, 0, 0)));
            while (!ct.IsCancellationRequested)
            {
                if (events != 0 && fixture.GuestChanges.TryDequeue(out string? action))
                {
                    running = action == "start";
                    string row = JsonSerializer.Serialize(new { Type = "container", Action = action, Actor = new { ID = Container } }) + "\n";
                    Output(s, events, $"{row.Length:X}\r\n{row}\r\n", false);
                }
                var r = Send(s, 2, 0); uint id = U(r, 9);
                switch (r[0])
                {
                    case 9: try { await Task.Delay(2, ct); } catch (OperationCanceledException) { } break;
                    case 3: flows.Add(id, new Flow()); break;
                    case 4: Need(Send(s, 7, id, U(r, 13))[0] == 8, "credit not restored"); OnData(s, id, flows[id], r[17..]); break;
                    case 5:
                        if (flows[id] is { Upgraded: true } f) Output(s, id, "echo:" + Encoding.ASCII.GetString(f.Input.ToArray()));
                        break;
                    case 6: if (id == events) events = 0; flows.Remove(id); break;
                    default: throw new InvalidOperationException("unexpected relay frame");
                }
            }
        }
    }
    static async Task Main(string[] args)
    {
        if (!OperatingSystem.IsWindows() || args.Length != 1) throw new ArgumentException("provide disposable Windows scratch directory");
        string dir = Path.Combine(Path.GetFullPath(args[0]), "state-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        using var lifetime = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        var ct = lifetime.Token;
        var fixture = new Fixture(dir);
        await using var broker = new EngineRelayBroker(fixture.Binding.InstanceId, fixture.Binding.RunId, Environment.ProcessId);
        var guest = new Peer(broker, fixture).Run(ct);
        string nonce = Guid.NewGuid().ToString("N");
        string pipeName = EngineEndpoint.PipeForControl("chrix-engine-probe-rpc-" + nonce);
        Need(pipeName == "chrix-engine-probe-" + nonce, "probe RPC pipe did not select its private Engine listener");
        Need(EngineEndpoint.PipeForControl("chrix-engine-probe-rpc-invalid") == EngineEndpoint.PipeName,
            "ordinary daemon no longer selects the stable Engine pipe");
        var endpoint = EngineEndpoint.RunPipe(pipeName, fixture, ct);
        using var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        try
        {
            await pipe.ConnectAsync(2000, ct);
            var read = new EngineHttp.Reader(pipe);
            async Task<(EngineHttp.Head Head, string Body)> Request(string method, string path, string extra = "", string body = "")
            {
                await pipe.WriteAsync(Text($"{method} {path} HTTP/1.1\r\nHost: docker\r\n{extra}\r\n{body}"), ct);
                var h = await read.ReadHead(ct) ?? throw new EndOfStreamException("no probe reply");
                if (h.Status == 100) h = await read.ReadHead(ct) ?? throw new EndOfStreamException();
                var data = await read.Collect(EngineHttp.Framing(h, true, method), ct);
                return (h, Encoding.ASCII.GetString(data));
            }
            var ping = await Request("HEAD", "/_ping");
            Need(ping.Head.Header("API-Version") == "1.52" && ping.Body.Length == 0, "HEAD negotiation changed upstream version or wrote a body");
            Need((await Request("GET", "/v1.48/version")).Body.Contains("amd64"), "explicit prefix did not pass");
            Need((await Request("GET", "/v1.90/swarm")).Body.Contains("from dockerd") && fixture.Seen.Contains("GET /v1.90/swarm HTTP/1.1"), "P3 filtered an unknown version or route");
            var build = await Request("POST", "/v1.48/build", "Expect: 100-continue\r\nTransfer-Encoding: chunked\r\n", "4\r\ndata\r\n0\r\n\r\n");
            Need(build.Head.Status == 200 && build.Body == "hello", "chunked build response changed");
            var input = new { Image = "fixture", HostConfig = new { Binds = new[] { @"C:\fixture:/app:ro" }, PortBindings = new Dictionary<string, object> { ["80/tcp"] = new[] { new { HostPort = "0" } } } } };
            string body = JsonSerializer.Serialize(input);
            var created = await Request("POST", "/v1.48/containers/create", $"Content-Type: application/json\r\nContent-Length: {body.Length}\r\n", body);
            Need(created.Head.Status == 201, created.Body);
            fixture.Block = true;
            // Bridge-generated errors intentionally close the affected HTTP connection.
            var conflict = await Request("POST", "/v1.48/containers/test/start");
            Need(conflict.Head.Status == 409 && !fixture.Seen.Any(p => p.EndsWith("/start HTTP/1.1")), "collision did not prevent upstream start");
            fixture.Block = false;
            pipe.Dispose();
            using var next = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.CurrentUserOnly);
            await next.ConnectAsync(2000, ct);
            var follow = new EngineHttp.Reader(next);
            async Task<EngineHttp.Head> Next(string raw)
            { await next.WriteAsync(Text(raw), ct); return await follow.ReadHead(ct) ?? throw new EndOfStreamException(); }
            Need((await Next("POST /v1.48/containers/test/start HTTP/1.1\r\nHost: docker\r\n\r\n")).Status == 204 && fixture.Committed == 1,
                "Windows publication did not commit after reachable guest start");
            var ins = await Next("GET /v1.48/containers/test/json HTTP/1.1\r\nHost: docker\r\n\r\n");
            string projected = Encoding.ASCII.GetString(await follow.Collect(EngineHttp.Framing(ins, true, "GET"), ct));
            Need(projected.Contains("54901") && projected.Contains("fixture") && !projected.Contains(EnginePolicy.SharePrefix), "inspect did not project active Windows mapping");
            async Task Until(Func<bool> predicate, string label)
            {
                long end = Environment.TickCount64 + 2000;
                while (!predicate())
                {
                    Need(Environment.TickCount64 < end, label);
                    await Task.Delay(5, ct);
                }
            }
            int beforeEvent = fixture.Withdrawn;
            fixture.GuestChanges.Enqueue("die");
            await Until(() => fixture.Withdrawn == beforeEvent + 1, "dockerd die event did not inspect and withdraw port");
            fixture.GuestChanges.Enqueue("start");
            await Until(() => fixture.Committed == 2, "authorized dockerd start event did not reconcile publication");
            beforeEvent = fixture.Withdrawn;
            Need((await Next("POST /v1.48/containers/test/stop HTTP/1.1\r\nHost: docker\r\n\r\n")).Status == 204 && fixture.Withdrawn == beforeEvent + 1, "stop did not revoke");
            fixture.Binding = fixture.Binding with { AllowAutomaticRebind = false };
            int inspected = fixture.Seen.Count(p => p.StartsWith("GET /containers/") && p.EndsWith("/json HTTP/1.1"));
            fixture.GuestChanges.Enqueue("start");
            await Until(() => fixture.Seen.Count(p => p.StartsWith("GET /containers/") && p.EndsWith("/json HTTP/1.1")) > inspected,
                "event was not reconciled with inspect");
            ins = await Next("GET /v1.48/containers/test/json HTTP/1.1\r\nHost: docker\r\n\r\n");
            await follow.Collect(EngineHttp.Framing(ins, true, "GET"), ct);
            Need(fixture.Committed == 2 && fixture.Active.Length == 0, "no-rebind scope automatically republished a saved plan");
            Need((await Next("DELETE /v1.48/containers/test HTTP/1.1\r\nHost: docker\r\n\r\n")).Status == 204 && fixture.Released == 1, "remove did not release mount");
            Need((await Next("POST /grpc HTTP/1.1\r\nHost:\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n")).Status == 101, "stock BuildKit h2c upgrade with empty Host lost");
            var sessionRequest = new EngineHttp.Head("POST /v1.48/session HTTP/1.1", [new("Host", ""), new("Connection", "Upgrade"), new("Upgrade", "h2c")]);
            Need(EngineHttp.Parse(sessionRequest).Upgrade, "versioned BuildKit session rejected an empty Host");
            Denied(() => EngineHttp.Parse(new EngineHttp.Head("GET /version HTTP/1.1", [new("Host", "")])));
            await next.WriteAsync(Text("end"), ct);
            // An empty Stream.WriteAsync can be optimized away; Docker's Windows
            // client issues a native zero-length message for write EOF.
            Need(WriteFile(next.SafePipeHandle, new byte[1], 0, out uint written, 0) && written == 0,
                $"Win32 message write EOF failed ({Marshal.GetLastWin32Error()})");
            using var bytes = new MemoryStream();
            await follow.Raw(bytes, ct);
            Need(Encoding.ASCII.GetString(bytes.ToArray()) == "hiecho:end", "write-half EOF failed to drain separate output");
            Denied(() => EnginePolicy.Decode("{\"HostConfig\":{},\"HostConfig\":{}}"u8.ToArray()));
            var invalid = new EngineHttp.Head("POST /_ping HTTP/1.1", [new("Host", "docker"), new("Content-Length", "12"), new("Transfer-Encoding", "chunked")]);
            Denied(() => EngineHttp.Framing(invalid, false, "POST"));
            Need(EnginePolicy.SplitBind(@"D:\folder:/target:rw").Source == @"D:\folder", "drive colon parsed as delimiter");
            Denied(() => EnginePolicy.WindowsPath(@"\\server\directory"));
            Console.WriteLine("P3 directed pass: private Windows pipes, scoped relay, upstream HTTP/1.48, chunked build, h2c+EOF, event reconciliation and no-rebind rule (scripted guest)");
        }
        finally
        {
            await lifetime.CancelAsync();
            await Task.WhenAll(endpoint, guest);
            broker.Retire();
            Need(!broker.Ready, "retired guest relay still claims readiness");
            Denied(() => broker.Exchange(Packet(1, 0, 0, 1, new byte[32])));
            Directory.Delete(dir, recursive: true);
        }
    }
}
