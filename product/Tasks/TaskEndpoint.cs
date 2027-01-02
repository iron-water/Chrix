// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.IO.Pipes;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Chrix.Sdk;

namespace Chrix.Product;

// The task listener owns admissions independently of the lifetime of an individual CLI.
// Machine v1 has connection-owned jobs and deliberately retains its original protocol.
internal static class TaskEndpoint
{
    internal const string Help = "chrix task rpc | mcp | serve [--idle-seconds N] | demo [--linux] | exec -- <argv...> (task-v1, current user, CHRIX_TASK_TOKEN)";
    const int MaxFrame = 256 * 1024;
    static readonly JsonSerializerOptions Strict = new() { AllowDuplicateProperties = false, MaxDepth = 24 };
    internal static string Home => Environment.GetEnvironmentVariable("CHRIX_HOME") is { Length: > 0 } home
        ? Path.GetFullPath(home) : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Chrix");
    static string PipeName => "chrix-tasks-v1-" + Hash(EnginePipe.UserSid() + ":" + Path.TrimEndingDirectorySeparator(Home).ToUpperInvariant())[..32];
    internal static string Hash(string value) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
    internal static JsonObject Object(object value) => JsonSerializer.SerializeToNode(value)!.AsObject();
    internal static JsonObject Error(string code) => Object(new { ok = false, error = new { code, message = code } });
    static JsonElement Decode(ReadOnlySpan<byte> data) => JsonSerializer.Deserialize<JsonElement>(data, Strict);

    internal static int Run(string[] args)
    {
        if (args is [] or ["--help"] or ["help"]) { Console.WriteLine(Help); return 0; }
        if (args is ["mcp"]) return TaskMcp.Run();
        if (args is ["order-worker"]) return OrderCheck.Worker();
        if (args is ["version"]) { Console.WriteLine("chrix-task-v1 " + typeof(TaskEndpoint).Assembly.ManifestModule.ModuleVersionId); return 0; }
        if (args is ["serve"] or ["serve", "--idle-seconds", _])
        {
            int idle = args.Length == 1 ? 45 : int.Parse(args[2]);
            if (idle is < 1 or > 86400) throw new ArgumentOutOfRangeException(nameof(args));
            using var stop = new CancellationTokenSource();
            ConsoleCancelEventHandler close = (_, e) => { e.Cancel = true; stop.Cancel(); };
            Console.CancelKeyPress += close;
            try { Serve(idle, stop.Token).GetAwaiter().GetResult(); return 0; }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { return 0; }
            finally { Console.CancelKeyPress -= close; }
        }
        JsonObject reply;
        try
        {
            if (args is ["demo"] or ["demo", "--linux"]) reply = TaskDemo.Run(args.Length > 1).GetAwaiter().GetResult();
            else if (args is ["exec", "--", _, ..])
            {
                var request = JsonSerializer.SerializeToElement(new { method = "task.exec", @params = new {
                    taskId = "exec-" + Guid.NewGuid().ToString("N"), requestId = "start", runtime = "chrix-linux", argv = args[2..] } });
                reply = SendAsync(request, CancellationToken.None).GetAwaiter().GetResult();
            }
            else if (args is ["rpc"])
            {
                using var input = Console.OpenStandardInput();
                byte[] buffer = new byte[MaxFrame + 1];
                int size = input.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);
                if (size > MaxFrame) throw new InvalidDataException();
                reply = SendAsync(Decode(buffer.AsSpan(0, size)), CancellationToken.None).GetAwaiter().GetResult();
            }
            else reply = Error("invalidCommand");
        }
        catch (Exception e) { reply = Failure(e); }
        Console.WriteLine(reply.ToJsonString());
        if (reply["ok"]?.GetValue<bool>() != true) return 1;
        return args[0] == "exec" ? reply["result"]?["exitCode"]?.GetValue<int>() ?? 125 : 0;
    }

    static JsonObject Failure(Exception e) => e switch
    {
        TaskFault f => Error(f.Code),
        UnauthorizedAccessException => Error("accessDenied"),
        InvalidOperationException { Message: "requestConflict" } => Error("requestConflict"),
        JsonException or ArgumentException or KeyNotFoundException or FormatException or InvalidOperationException or InvalidDataException => Error("invalidRequest"),
        OperationCanceledException or TimeoutException or IOException => Error("executionUnknown"),
        _ => Error("internalError")
    };

    internal static async Task<JsonObject> SendAsync(JsonElement request, CancellationToken cancel)
    {
        string? token = Environment.GetEnvironmentVariable("CHRIX_TASK_TOKEN");
        if (token is null || token.Length is < 32 or > 256 || token.Any(c => c < 33 || c > 126)) return Error("accessDenied");
        string name = PipeName;
        if (Client.Absent(name)) Client.Launch(name, tasks: true);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        deadline.CancelAfter(TimeSpan.FromSeconds(12));
        await using var pipe = new NamedPipeClientStream(".", name, PipeDirection.InOut, LocalPipePeer.Options);
        await pipe.ConnectAsync(deadline.Token);
        LocalPipePeer.Verify(pipe);
        deadline.CancelAfter(TimeSpan.FromMinutes(6));
        await Write(pipe, new { token, request }, deadline.Token);
        return JsonNode.Parse((await Read(pipe, deadline.Token)).GetRawText())!.AsObject();
    }

    static async Task Write(Stream stream, object value, CancellationToken ct)
    {
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(value);
        if (bytes.Length > MaxFrame) throw new InvalidDataException();
        byte[] header = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(header, bytes.Length);
        await stream.WriteAsync(header, ct);
        await stream.WriteAsync(bytes, ct);
    }

    static async Task<JsonElement> Read(Stream stream, CancellationToken ct)
    {
        byte[] header = new byte[4];
        await stream.ReadExactlyAsync(header, ct);
        int count = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (count is < 1 or > MaxFrame) throw new InvalidDataException();
        byte[] bytes = new byte[count];
        await stream.ReadExactlyAsync(bytes, ct);
        return Decode(bytes);
    }

    static async Task Handle(NamedPipeServerStream pipe, CancellationToken stop)
    {
        await using var connection = pipe;
        using var io = CancellationTokenSource.CreateLinkedTokenSource(stop);
        JsonObject response;
        try
        {
            io.CancelAfter(TimeSpan.FromSeconds(10));
            var envelope = await Read(pipe, io.Token);
            string? raw = envelope.GetProperty("token").GetString();
            if (raw is null || raw.Length is < 32 or > 256 || raw.Any(c => c < 33 || c > 126))
                throw new UnauthorizedAccessException();
            // Only daemon shutdown can cancel an admitted persistent request here.
            var result = await TaskService.Execute(envelope.GetProperty("request"), Hash(raw), stop);
            response = new JsonObject { ["ok"] = true, ["result"] = result };
        }
        catch (Exception e) { response = Failure(e); }
        try
        {
            using var send = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            await Write(pipe, response, send.Token);
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException or OperationCanceledException or InvalidDataException) { }
    }

    static async Task Serve(int idle, CancellationToken stop)
    {
        string name = PipeName;
        NamedPipeServerStream? listener = EnginePipe.Create(name, 65, message: false, first: true);
        var active = new List<Task>();
        try
        {
            TaskGuest.RecoverScratch();
            while (!stop.IsCancellationRequested)
            {
                var accept = listener.WaitForConnectionAsync(stop);
                long last = Environment.TickCount64;
                while (!accept.IsCompleted)
                {
                    if (active.Count != 0) last = Environment.TickCount64;
                    active.RemoveAll(t => t.IsCompleted);
                    if (active.Count == 0 && Environment.TickCount64 - last >= idle * 1000L) return;
                    await Task.WhenAny(accept, Task.Delay(500, stop));
                }
                await accept;
                var channel = listener;
                listener = null;
                active.Add(Task.Run(() => Handle(channel, stop)));
                if (active.Count >= 32) await Task.WhenAny(active);
                active.RemoveAll(t => t.IsCompleted);
                listener = EnginePipe.Create(name, 65, message: false, first: false);
            }
        }
        finally { listener?.Dispose(); await Task.WhenAll(active); }
    }
}

internal sealed class TaskFault(string code) : Exception(code)
{
    internal string Code => Message;
}
