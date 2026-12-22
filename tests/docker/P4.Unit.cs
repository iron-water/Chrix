// SPDX-License-Identifier: GPL-2.0-or-later
using System.Formats.Tar;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
using System.Text.Json;
using Chrix.Product;

static void Need(bool condition, string message)
{
    if (!condition) throw new InvalidOperationException(message);
}
static void Status(int status, Action action)
{
    try { action(); }
    catch (IsolatedFault e) when (e.Status == status) { return; }
    throw new InvalidOperationException("missing HTTP status " + status);
}
if (args is not [var vectorsPath, var scratch]) throw new ArgumentException("usage: P4.Compile VECTORS_JSON SCRATCH");
using var vectors = JsonDocument.Parse(File.ReadAllText(vectorsPath));
foreach (var row in vectors.RootElement.GetProperty("requests").EnumerateArray())
{
    if (row.TryGetProperty("mode", out _)) continue;
    string method = row.GetProperty("method").GetString()!, target = row.GetProperty("target").GetString()!;
    JsonElement expected = row.GetProperty("expect");
    if (!expected.TryGetProperty("route", out var route))
    {
        Status(expected.GetProperty("status").GetInt32(), () => IsolatedRoute.Parse(method, target));
        continue;
    }
    var parsed = IsolatedRoute.Parse(method, target);
    Need(parsed.Id == route.GetString(), target + " route");
    if (expected.TryGetProperty("version", out var v)) Need(v.GetString() == "1." + parsed.Version, target + " version");
    if (expected.TryGetProperty("parameters", out var p)) Need(parsed.Resource == p.EnumerateObject().Single().Value.GetString(), target + " capture");
}
Need(IsolatedRoute.Parse("GET", "/v1.48/images/busybox/json?manifests=1").Flag("manifests"), "Compose manifests");
Status(501, () => IsolatedRoute.Parse("GET", "/v1.47/images/busybox/json?manifests=1"));
Status(400, () => IsolatedRoute.Parse("GET", "/v1.48/images/busybox/json?manifests=x"));
var template = vectors.RootElement.GetProperty("templateBase");
var expectedDigest = vectors.RootElement.GetProperty("templateBaseDigest").GetString();
string[] env = template.GetProperty("env").EnumerateObject().Select(x => x.Name + "=" + x.Value.GetString()).ToArray();
string[] entry = IsolatedValues.Strings(template, "entrypoint"), cmd = IsolatedValues.Strings(template, "cmd");
var mounts = template.GetProperty("mounts").EnumerateArray().Select(m => new IsolatedMount(IsolatedValues.Text(m, "type"), "",
    IsolatedValues.Text(m, "target"), IsolatedValues.Text(m, "mode") == "ro")).ToArray();
string digest = IsolatedValues.Text(template, "imageDigest");
Need(IsolatedTemplateKey.Hash(digest, env, entry, cmd, mounts) == expectedDigest, "template canonical hash");
Need(IsolatedTemplateKey.Hash(digest, env.Reverse().ToArray(), entry, cmd, mounts.Reverse()) == expectedDigest, "template order");
Need(IsolatedTemplateKey.Hash(digest, env, entry, cmd.Reverse().ToArray(), mounts) != expectedDigest, "command order alters key");
foreach (var placement in vectors.RootElement.GetProperty("placement").EnumerateArray())
{
    var scope = IsolatedValues.Scope(IsolatedValues.Map(placement, "labels"), "test");
    Need(scope.StartsWith("project:", StringComparison.Ordinal) == (IsolatedValues.Text(placement, "expect") == "perProject"), "placement");
}
Need(Convert.ToHexStringLower(IsolatedWire.Stdio(1, [65, 0, 66], false)) == "0100000000000003410042", "stdcopy header");
Need(IsolatedWire.Stdio(2, [65, 0, 66], true).SequenceEqual(new byte[] { 65, 0, 66 }), "tty unchanged");
const string post = "POST /v1.48/images/load HTTP/1.1\r\nHost: docker\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nfoo\r\n2\r\n00\r\n0\r\n\r\nHEAD /_ping HTTP/1.1\r\nHost: docker\r\n\r\n";
var wire = new IsolatedWire(new MemoryStream(Encoding.ASCII.GetBytes(post)));
var first = await wire.Request(default) ?? throw new IOException("missing POST");
using var bytes = new MemoryStream(); await first.Body.Copy(bytes, 5, default);
Need(Encoding.ASCII.GetString(bytes.ToArray()) == "foo00" && first.Body.Complete, "chunked binary request");
Need((await wire.Request(default))?.Method == "HEAD", "keep-alive and unread bytes");
try
{
    _ = await new IsolatedWire(new MemoryStream("POST / HTTP/1.1\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n"u8.ToArray())).Request(default);
    throw new InvalidOperationException("ambiguous request framing accepted");
}
catch (IsolatedFault e) when (e.Status == 400) { }
using (var mem = new MemoryStream())
{
    var response = new IsolatedWire(mem);
    await response.Headers(101, IsolatedWire.Mux, null, false, default, upgrade: "tcp");
    await response.Write(IsolatedWire.Stdio(2, [255, 10], false), default);
    Need(mem.ToArray().AsSpan().EndsWith(new byte[] { 2, 0, 0, 0, 0, 0, 0, 2, 255, 10 }), "upgraded bytes");
}
const string sessionRequest = "POST /v1.48/session HTTP/1.1\r\nHost: \r\nConnection: Upgrade\r\nUpgrade: h2c\r\n" +
    "X-Docker-Expose-Session-Uuid: session-one\r\nX-Docker-Expose-Session-Sharedkey: \r\n" +
    "X-Docker-Expose-Session-Grpc-Method: /moby.filesync.v1.FileSync/DiffCopy\r\n" +
    "x-docker-expose-session-grpc-method: /grpc.health.v1.Health/Check\r\n\r\nPRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
var sessionWire = new IsolatedWire(new MemoryStream(Encoding.ASCII.GetBytes(sessionRequest)));
var sessionRequestParsed = (await sessionWire.Request(default))!;
using (var metadata = JsonDocument.Parse(IsolatedService.BuildSessionHeaders(sessionRequestParsed)))
{
    Need(metadata.RootElement.GetProperty(IsolatedRequest.SessionMethod).GetArrayLength() == 2, "all BuildKit session methods preserved");
    Need(metadata.RootElement.GetProperty("x-docker-expose-session-uuid")[0].GetString() == "session-one", "BuildKit session identity");
}
var preface = new byte[24];
Need(await sessionWire.Read(preface, default) == preface.Length && Encoding.ASCII.GetString(preface) == "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", "upgraded connection preserves buffered h2c preface");
foreach (string invalid in new[] { sessionRequest.Replace("/v1.48/session", "/grpc"),
    sessionRequest.Replace("X-Docker-Expose-Session-Uuid: session-one", "X-Docker-Expose-Session-Uuid: session-one\r\nX-Docker-Expose-Session-Uuid: second") })
{
    try
    {
        _ = await new IsolatedWire(new MemoryStream(Encoding.ASCII.GetBytes(invalid))).Request(default);
        throw new InvalidOperationException("invalid duplicate HTTP header accepted");
    }
    catch (IsolatedFault e) when (e.Status == 400) { }
}
if (OperatingSystem.IsWindows())
{
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(6));
    var stop = deadline.Token;
    string name = "chrix-p4-wire-fixture-" + Guid.NewGuid().ToString("N");
    using var server = IsolatedEndpoint.NewPipe(name, true);
    // Synchronous Win32 client handle so native zero-length WriteFile is not optimized away.
    using var client = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.CurrentUserOnly);
    var accepting = server.WaitForConnectionAsync(stop);
    await client.ConnectAsync(stop); await accepting;
    client.ReadMode = PipeTransmissionMode.Byte;
    Need(server.TransmissionMode == PipeTransmissionMode.Message && server.ReadMode == PipeTransmissionMode.Message && client.ReadMode == PipeTransmissionMode.Byte,
        "expected server Message transport/read and client Byte read");
    using var connection = CancellationTokenSource.CreateLinkedTokenSource(stop);
    var watchdog = IsolatedEndpoint.WatchDisconnect(server.SafePipeHandle, connection);
    var eof = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
    var drain = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
    byte[] buffered = [0, 0xff, 13, 10, 1];
    byte[] later = Enumerable.Range(0, 9001).Select(i => (byte)(17 * i)).ToArray();

    async Task ServeUpgrade()
    {
        var ct = connection.Token;
        var protocol = new IsolatedWire(server);
        var request = await protocol.Request(ct) ?? throw new IOException("missing upgrade request");
        var route = IsolatedRoute.Parse(request.Method, request.Target);
        Need(route.Id == "containerAttach" && request.Body.Complete && request.IsUpgrade("tcp"), "fragmented HTTP upgrade");
        await protocol.Headers(101, IsolatedWire.Mux, null, false, ct, upgrade: "tcp");
        using var body = new MemoryStream();
        int halfCloses = 0;
        await protocol.PumpInput(body.WriteAsync, _ => { halfCloses++; return ValueTask.CompletedTask; }, ct);
        Need(halfCloses == 1 && body.ToArray().SequenceEqual(buffered.Concat(later)), "input bytes and exactly one half-close");
        Need(await protocol.Read(new byte[1], ct) == 0, "input remains half-closed");
        eof.SetResult();
        await drain.Task.WaitAsync(ct);
        byte[] frames = [.. IsolatedWire.Stdio(1, "done"u8.ToArray(), false), .. IsolatedWire.Stdio(2, [0xff, 0], false)];
        await protocol.Write(frames.AsMemory(0, 3), ct);
        await protocol.Write(frames.AsMemory(3), ct);
    }
    var serving = ServeUpgrade();
    try
    {
        await client.WriteAsync("POST /v1.48/containers/test/attach?stdin=1&stdout=1&stderr=1&stream=1 HTTP/1.1\r\nHost: docker\r\nConnection: Up"u8.ToArray(), stop);
        await client.WriteAsync("grade\r"u8.ToArray(), stop);
        byte[] headerAndInput = [.. "\nUpgrade: tcp\r\n\r\n"u8, .. buffered];
        await client.WriteAsync(headerAndInput, stop);
        byte[] hdr = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\nContent-Type: application/vnd.docker.multiplexed-stream\r\n\r\n"u8.ToArray();
        byte[] actual = new byte[hdr.Length]; await client.ReadExactlyAsync(actual, stop);
        Need(actual.SequenceEqual(hdr), "client Byte reads unmodified HTTP upgrade bytes");
        await client.WriteAsync(later, stop);
        Need(NativeProbe.WriteFile(client.SafePipeHandle, [0], 0, out uint sent, 0) && sent == 0, "native Win32 write-half EOF");
        await eof.Task.WaitAsync(stop);
        // WatchDisconnect must not treat WriteFile(0) like a vanished client.
        await Task.Delay(450, stop);
        Need(!connection.IsCancellationRequested, "write EOF cancelled the live output half");
        drain.SetResult();
        byte[] expected = [1, 0, 0, 0, 0, 0, 0, 4, 100, 111, 110, 101, 2, 0, 0, 0, 0, 0, 0, 2, 0xff, 0];
        byte[] output = new byte[expected.Length]; await client.ReadExactlyAsync(output, stop);
        Need(output.SequenceEqual(expected), "Byte client drains both output channels across message boundaries after write EOF");
        await serving.WaitAsync(stop);
        client.Dispose();
        await watchdog.WaitAsync(stop);
        Need(connection.IsCancellationRequested && !stop.IsCancellationRequested, "full disconnect was not detected independently of input EOF");
    }
    finally
    {
        await connection.CancelAsync();
        await watchdog;
        try { await serving; } catch (OperationCanceledException) when (connection.IsCancellationRequested) { }
    }

    // Byte-read negative control: a nonempty witness after WriteFile(0) is read first,
    // proving the empty message is swallowed without needing a hanging read.
    string contrast = "chrix-p4-byte-control-" + Guid.NewGuid().ToString("N");
    using var byteServer = IsolatedEndpoint.NewPipe(contrast, true);
    using var byteClient = new NamedPipeClientStream(".", contrast, PipeDirection.InOut, PipeOptions.CurrentUserOnly);
    var secondAccept = byteServer.WaitForConnectionAsync(stop);
    await byteClient.ConnectAsync(stop); await secondAccept;
    byteServer.ReadMode = PipeTransmissionMode.Byte;
    Need(NativeProbe.WriteFile(byteClient.SafePipeHandle, [0], 0, out uint empty, 0) && empty == 0, "negative control WriteFile(0)");
    await byteClient.WriteAsync("X"u8.ToArray(), stop);
    byte[] witness = new byte[1];
    Need(await new IsolatedWire(byteServer).Read(witness, stop) == 1 && witness[0] == 'X', "server Byte should swallow zero-length message");
    Console.WriteLine("PASS real Win32: Message server/Byte client, fragmented HTTP upgrade, one input EOF, post-EOF stdout/stderr, disconnect, Byte negative control");
}
Directory.CreateDirectory(scratch);
var leasePath = Path.Combine(scratch, Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(leasePath);
try
{
    using (var store = new IsolatedStore(leasePath))
    {
        store.Data.Volumes.Add("named", new("named", "project:one", new(), false, DateTimeOffset.UtcNow));
        store.Save();
        try { using var collision = new IsolatedStore(leasePath); throw new InvalidOperationException("double state ownership"); }
        catch (IOException) { }
    }
    using var opened = new IsolatedStore(leasePath);
    Need(opened.Data.Volumes["named"].Placement == "project:one", "durable volume record");
    using var content = new IsolatedImages(opened.Root, [], []);
    var good = ImageTar(leasePath, false);
    var imported = await content.Load(good, "amd64", default);
    Need(imported is [{ Image.Arch: "amd64", Names: ["docker.io/library/p4-test:seed"] }], "verified OCI upload");
    string saved = await content.Export(imported.Select(x => (x.Image, x.Names)), true, default);
    Need((await content.Load(saved, "amd64", default)).Single().Image.Digest == imported.Single().Image.Digest, "OCI save/reimport digest");
    try
    {
        _ = await content.Load(ImageTar(leasePath, true), "amd64", default);
        throw new InvalidOperationException("invalid DiffID was accepted");
    }
    catch (InvalidDataException) { }
}
finally { Directory.Delete(leasePath, recursive: true); }
var facadePath = Path.Combine(scratch, Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(facadePath);
try
{
    await using var facade = new IsolatedService(new(new NoGuest(), facadePath, [], [], new HashSet<string>(), new HashSet<string>()),
        new("amd64", "offline-test", null, "offline-test", "offline-test"), default);
    async Task<(string Head, JsonElement Body)> Exchange(string method, string path, string? body = null, IsolatedService.RyukScope? scope = null)
    {
        string headers = body == null ? "" : $"Content-Length: {Encoding.UTF8.GetByteCount(body)}\r\n";
        using var io = new MemoryExchange(Encoding.UTF8.GetBytes($"{method} /v1.48{path} HTTP/1.1\r\nHost: docker\r\nConnection: close\r\n{headers}\r\n{body}"));
        await facade.Serve(new IsolatedWire(io), scope, default);
        var result = Encoding.UTF8.GetString(io.Response.ToArray()).Split("\r\n\r\n", 2);
        if (result[1] == "") return (result[0], default);
        using var json = JsonDocument.Parse(result[1]); return (result[0], json.RootElement.Clone());
    }
    Need((await Exchange("POST", "/volumes/create", "{\"Name\":\"other\",\"Labels\":{\"org.testcontainers\":\"true\",\"org.testcontainers.sessionId\":\"two\"}}"))
        .Head.StartsWith("HTTP/1.1 201", StringComparison.Ordinal), "durable unrelated volume creation");
    Need((await Exchange("POST", "/volumes/create", "{\"Name\":\"ours\",\"Labels\":{\"org.testcontainers\":\"true\",\"org.testcontainers.sessionId\":\"one\"}}"))
        .Head.StartsWith("HTTP/1.1 201", StringComparison.Ordinal), "durable identified volume creation");
    var helper = new IsolatedService.RyukScope(new string('a', 64), "one");
    var list = await Exchange("GET", "/volumes", scope: helper);
    Need(list.Body.GetProperty("Volumes").EnumerateArray().Select(x => x.GetProperty("Name").GetString()).SequenceEqual(new[] { "ours" }), "scope intersection");
    Need((await Exchange("DELETE", "/volumes/other", scope: helper)).Head.StartsWith("HTTP/1.1 404", StringComparison.Ordinal), "unrelated deletion denied");
    Need((await Exchange("DELETE", "/volumes/ours", scope: helper)).Head.StartsWith("HTTP/1.1 204", StringComparison.Ordinal), "in-scope deletion");
    Need((await Exchange("POST", "/build", scope: helper)).Head.StartsWith("HTTP/1.1 403", StringComparison.Ordinal), "helper cannot build or create arbitrary resources");
}
finally { Directory.Delete(facadePath, recursive: true); }
Console.WriteLine("PASS isolated source: Docker vectors, Win32 half-close, placement/key, atomic store, OCI roundtrip / bad DiffID, scoped resources (no guest)");

static string ImageTar(string directory, bool bad)
{
    string path = Path.Combine(directory, (bad ? "bad" : "good") + ".tar");
    byte[] layer;
    using (var root = new MemoryStream())
    {
        using (var file = new TarWriter(root, leaveOpen: true))
        using (var input = new MemoryStream("P4 asset\n"u8.ToArray()))
            file.WriteEntry(new PaxTarEntry(TarEntryType.RegularFile, "marker") { DataStream = input });
        layer = root.ToArray();
    }
    byte[] config = JsonSerializer.SerializeToUtf8Bytes(new
    {
        os = "linux", architecture = "amd64", rootfs = new { type = "layers", diff_ids = new[] { IsolatedValues.Sha(bad ? "bad"u8 : layer) } }, config = new { }
    });
    object Descriptor(byte[] bytes, string media) => new { mediaType = media, digest = IsolatedValues.Sha(bytes), size = bytes.Length };
    string Blob(byte[] bytes) => "blobs/sha256/" + IsolatedValues.Sha(bytes)[7..];
    byte[] manifest = JsonSerializer.SerializeToUtf8Bytes(new { schemaVersion = 2, mediaType = IsolatedImages.OciManifest,
        config = Descriptor(config, "application/vnd.oci.image.config.v1+json"), layers = new[] { Descriptor(layer, "application/vnd.oci.image.layer.v1.tar") } });
    using var output = new TarWriter(File.Create(path));
    void Put(string name, byte[] bytes)
    {
        using var source = new MemoryStream(bytes);
        output.WriteEntry(new PaxTarEntry(TarEntryType.RegularFile, name) { DataStream = source });
    }
    Put("oci-layout", "{\"imageLayoutVersion\":\"1.0.0\"}"u8.ToArray());
    Put("index.json", JsonSerializer.SerializeToUtf8Bytes(new { schemaVersion = 2, manifests = new[] { new
    {
        digest = IsolatedValues.Sha(manifest), size = manifest.Length, mediaType = IsolatedImages.OciManifest, platform = new { os = "linux", architecture = "amd64" },
        annotations = new Dictionary<string, string> { ["org.opencontainers.image.ref.name"] = "p4-test:seed" }
    } } }));
    Put(Blob(manifest), manifest); Put(Blob(config), config); Put(Blob(layer), layer);
    return path;
}

sealed class MemoryExchange(byte[] request) : Stream
{
    readonly MemoryStream input = new(request);
    internal MemoryStream Response { get; } = new();
    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => true;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override void Flush() { }
    public override int Read(byte[] buffer, int offset, int count) => input.Read(buffer, offset, count);
    public override void Write(byte[] buffer, int offset, int count) => Response.Write(buffer, offset, count);
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => input.ReadAsync(buffer, cancellationToken);
    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) => Response.WriteAsync(buffer, cancellationToken);
    protected override void Dispose(bool disposing) { if (disposing) { input.Dispose(); Response.Dispose(); } base.Dispose(disposing); }
}

sealed class NoGuest : IIsolatedPlatform
{
    public Task<IsolatedPlatformStatus> Probe(CancellationToken ct) => throw new NotSupportedException();
    public Task<IsolatedMachine> Provision(string placement, string arch, CancellationToken ct) => throw new NotSupportedException();
    public Task<bool> Running(IsolatedMachine machine, CancellationToken ct) => throw new NotSupportedException();
    public Task Retire(IsolatedMachine machine, CancellationToken ct) => throw new NotSupportedException();
    public Task<IIsolatedPublication> Reserve(IsolatedMachine machine, string id, IsolatedPort[] plan, CancellationToken ct) => throw new NotSupportedException();
    public Task ConfigureNetworks(IsolatedMachine machine, IsolatedNetwork[] networks, CancellationToken ct) => throw new NotSupportedException();
    public Task PrepareImage(IsolatedMachine machine, IsolatedImage image, string archive, CancellationToken ct) => throw new NotSupportedException();
    public Task<string> Capture(IsolatedMachine machine, string label, CancellationToken ct) => throw new NotSupportedException();
    public Task<IsolatedMachine> Fork(IsolatedTemplate template, string placement, string arch, CancellationToken ct) => throw new NotSupportedException();
    public Task Drop(IsolatedTemplate template, CancellationToken ct) => throw new NotSupportedException();
}

static class NativeProbe
{
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool WriteFile(SafePipeHandle pipe, byte[] bytes, uint count, out uint written, nint overlapped);
}
