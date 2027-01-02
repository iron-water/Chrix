// SPDX-License-Identifier: GPL-2.0-or-later
// JSON-lines bridge used by tests/task-sdk/live/run.py to drive the real .NET
// task SDK (sdk/dotnet/TaskClient.cs, namespace Chrix.Sdk) one call at a time.
//
// stdin/stdout protocol (one JSON object per line):
//   {"id":"c1","op":"call","method":"task.run","params":{...},"token":"...","home":"...","cli":["dotnet","..."],"timeoutMs":60000}
//     -> {"id":"c1","ok":true,"result":{...}} | {"id":"c1","ok":false,"error":{"kind":"rpc","code":"...","message":"..."}}
//   {"id":"s1","op":"start", ...same fields...}
//     -> {"id":"s1","ok":true,"started":true}
//     -> later {"event":"done","id":"s1","ok":true,"result":{...}} | {"event":"done","id":"s1","ok":false,"error":{...}}
//   {"id":"s1","op":"cancel"} -> {"id":"s1","ok":true,"cancelRequested":true}
//   {"id":"quit","op":"quit"} -> {"id":"quit","ok":true,"bye":true} then exit 0
//
// The bridge never prints tokens; it only forwards them to the SDK as the
// explicit token option (which places them in the child environment only).

using System.Collections.Concurrent;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Chrix.Sdk;

namespace Chrix.TaskSdk.Live;

internal static class Program
{
    private static readonly object OutputLock = new();
    private static readonly ConcurrentDictionary<string, CancellationTokenSource> Started = new(StringComparer.Ordinal);

    private static async Task<int> Main()
    {
        Console.InputEncoding = new UTF8Encoding(false);
        Console.OutputEncoding = new UTF8Encoding(false);

        string? line;
        while ((line = Console.In.ReadLine()) is not null)
        {
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }

            JsonDocument document;
            try
            {
                document = JsonDocument.Parse(line);
            }
            catch (JsonException)
            {
                Write(new JsonObject
                {
                    ["id"] = null,
                    ["ok"] = false,
                    ["error"] = MakeError("driver", "invalid JSON command", null),
                });
                continue;
            }

            using (document)
            {
                JsonElement cmd = document.RootElement;
                string? id = cmd.TryGetProperty("id", out JsonElement idElement) && idElement.ValueKind == JsonValueKind.String
                    ? idElement.GetString()
                    : null;
                string op = cmd.TryGetProperty("op", out JsonElement opElement) && opElement.ValueKind == JsonValueKind.String
                    ? opElement.GetString()!
                    : string.Empty;
                switch (op)
                {
                    case "call":
                        await HandleCallAsync(id, cmd).ConfigureAwait(false);
                        break;
                    case "start":
                        HandleStart(id, cmd);
                        break;
                    case "cancel":
                        HandleCancel(id);
                        break;
                    case "quit":
                        Write(new JsonObject { ["id"] = id ?? "quit", ["ok"] = true, ["bye"] = true });
                        return 0;
                    default:
                        Write(new JsonObject
                        {
                            ["id"] = id,
                            ["ok"] = false,
                            ["error"] = MakeError("driver", $"unknown op: {op}", null),
                        });
                        break;
                }
            }
        }

        return 0;
    }

    private static async Task HandleCallAsync(string? id, JsonElement cmd)
    {
        try
        {
            string method = cmd.GetProperty("method").GetString()!;
            object? parameters = ReadParameters(cmd);
            TaskClient client = MakeClient(cmd);
            JsonElement result = await client.CallAsync(method, parameters).ConfigureAwait(false);
            Write(new JsonObject
            {
                ["id"] = id,
                ["ok"] = true,
                ["result"] = JsonNode.Parse(result.GetRawText()),
            });
        }
        catch (Exception error)
        {
            Write(new JsonObject { ["id"] = id, ["ok"] = false, ["error"] = MapError(error) });
        }
    }

    private static void HandleStart(string? id, JsonElement cmd)
    {
        if (id is null)
        {
            Write(new JsonObject
            {
                ["id"] = null,
                ["ok"] = false,
                ["error"] = MakeError("driver", "start requires an id", null),
            });
            return;
        }

        var cts = new CancellationTokenSource();
        if (!Started.TryAdd(id, cts))
        {
            cts.Dispose();
            Write(new JsonObject
            {
                ["id"] = id,
                ["ok"] = false,
                ["error"] = MakeError("driver", "duplicate start id", null),
            });
            return;
        }

        string method;
        object? parameters;
        TaskClient client;
        try
        {
            method = cmd.GetProperty("method").GetString()!;
            parameters = ReadParameters(cmd);
            client = MakeClient(cmd);
        }
        catch (Exception error)
        {
            Started.TryRemove(id, out _);
            cts.Dispose();
            Write(new JsonObject
            {
                ["event"] = "done",
                ["id"] = id,
                ["ok"] = false,
                ["error"] = MapError(error),
            });
            return;
        }

        Write(new JsonObject { ["id"] = id, ["ok"] = true, ["started"] = true });
        _ = Task.Run(async () =>
        {
            JsonObject message;
            try
            {
                JsonElement result = await client.CallAsync(method, parameters, cancellationToken: cts.Token).ConfigureAwait(false);
                message = new JsonObject
                {
                    ["event"] = "done",
                    ["id"] = id,
                    ["ok"] = true,
                    ["result"] = JsonNode.Parse(result.GetRawText()),
                };
            }
            catch (Exception error)
            {
                message = new JsonObject
                {
                    ["event"] = "done",
                    ["id"] = id,
                    ["ok"] = false,
                    ["error"] = MapError(error),
                };
            }
            finally
            {
                Started.TryRemove(id, out _);
                cts.Dispose();
            }

            Write(message);
        });
    }

    private static void HandleCancel(string? id)
    {
        bool found = false;
        if (id is not null && Started.TryGetValue(id, out CancellationTokenSource? cts))
        {
            found = true;
            try
            {
                cts.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }
        }

        Write(new JsonObject { ["id"] = id, ["ok"] = true, ["cancelRequested"] = found });
    }

    private static object? ReadParameters(JsonElement cmd)
    {
        if (!cmd.TryGetProperty("params", out JsonElement parameters))
        {
            return null;
        }

        if (parameters.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined)
        {
            return null;
        }

        return parameters.Clone();
    }

    private static TaskClient MakeClient(JsonElement cmd)
    {
        string[] cli = cmd.GetProperty("cli").EnumerateArray().Select(item => item.GetString()!).ToArray();
        string? token = cmd.TryGetProperty("token", out JsonElement tokenElement) && tokenElement.ValueKind == JsonValueKind.String
            ? tokenElement.GetString()
            : null;
        string? home = cmd.TryGetProperty("home", out JsonElement homeElement) && homeElement.ValueKind == JsonValueKind.String
            ? homeElement.GetString()
            : null;
        int timeoutMs = cmd.TryGetProperty("timeoutMs", out JsonElement timeoutElement) && timeoutElement.ValueKind == JsonValueKind.Number
            ? timeoutElement.GetInt32()
            : 60000;
        return new TaskClient(cli, token: token, home: home, timeout: TimeSpan.FromMilliseconds(timeoutMs));
    }

    private static JsonObject MapError(Exception error)
    {
        switch (error)
        {
            case TaskRpcException rpc:
                JsonObject rpcError = MakeError("rpc", rpc.Message, rpc.Code);
                rpcError["method"] = rpc.Method;
                return rpcError;
            case OperationCanceledException cancelled:
                return MakeError("cancelled", cancelled.Message, null);
            case TaskTimeoutException timeout:
                return MakeError("timeout", timeout.Message, null);
            case TaskProtocolException protocol:
                return MakeError("protocol", protocol.Message, null);
            case TaskTransportException transport:
                JsonObject transportError = MakeError("transport", transport.Message, null);
                if (transport.ExitCode is int exitCode)
                {
                    transportError["exitCode"] = exitCode;
                }

                return transportError;
            case ArgumentException invalid:
                return MakeError("invalid", invalid.Message, null);
            default:
                return MakeError("error", error.Message, null);
        }
    }

    private static JsonObject MakeError(string kind, string message, string? code)
    {
        var error = new JsonObject { ["kind"] = kind, ["message"] = message };
        if (code is not null)
        {
            error["code"] = code;
        }

        return error;
    }

    private static void Write(JsonObject message)
    {
        string text = message.ToJsonString();
        lock (OutputLock)
        {
            Console.Out.WriteLine(text);
            Console.Out.Flush();
        }
    }
}
