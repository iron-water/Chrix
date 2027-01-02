// SPDX-License-Identifier: GPL-2.0-or-later
using System.Collections;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Chrix.Product;

// `chrix task mcp`: stdio MCP server for persistent Chrix tasks (P1-04/P2-05).
//
// Transport: JSON-RPC 2.0 over newline-delimited UTF-8 JSON on stdin/stdout.
// This layer owns protocol framing, tool gating, flow control, cancellation
// and output bounds. Each tool call is delegated to TaskEndpoint as
// {method, params}; TaskEndpoint returns {ok:true,result} or
// {ok:false,error:{code,message}} and owns environment authorization and the
// persistent task store, so this process keeps no task state across reconnects.
internal static class TaskMcp
{
    internal const string WriteEnv = "CHRIX_TASK_MCP_WRITE";
    internal const string ServerName = "chrix-task";
    internal const string ServerVersion = "0.1-dev";
    internal const string LatestProtocol = "2025-06-18";
    internal const int MaxRequestBytes = 1024 * 1024;
    internal const int OutputLimitBytes = 32 * 1024;
    internal const int MaxInFlightCalls = 8;
    internal const int DrainTimeoutMs = 2000;
    const int WriteTimeoutMs = 30_000;
    const int ToolNameEchoLimit = 64;
    const string TruncationNote = "result exceeded the MCP output limit; request a narrower view (for example a lower maxBytes)";
    static readonly string[] SupportedProtocols = [LatestProtocol, "2025-03-26", "2024-11-05"];
    static readonly byte[] Newline = "\n"u8.ToArray();
    static readonly JsonSerializerOptions Wire = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping, WriteIndented = false };
    static readonly Lazy<string[]> Secrets = new(LoadSecrets);

    const string Instructions =
        "Chrix task MCP server for persistent Linux task workspaces. Task state lives in the Chrix daemon and survives restarts of this process; after a reconnect call initialize, then task_observe with the last cursor you saw. " +
        "Tool arguments are forwarded to the daemon as the request params: every request carries taskId, mutations carry a requestId and, except task_run and task_exec, leaseEpoch plus expectedRevision from the last observation. " +
        "By default only task_observe is exposed; starting the server with CHRIX_TASK_MCP_WRITE=1 additionally enables task_run, case_capture, case_try, case_compare, artifact_take, task_exec, task_output and task_cancel. " +
        "Tool results are UTF-8 JSON text capped at 32768 bytes; a larger result is replaced by {truncated:true,limitBytes,originalBytes,note,preview}. " +
        "JSON-RPC request lines are capped at 1048576 bytes, at most 8 tool calls may be in flight, and an in-flight call can be cancelled with notifications/cancelled. " +
        "Secrets belong in server-side grants, never in tool arguments.";

    sealed record ToolSpec(string Name, string Method, bool Write, string Description, string InputSchema)
    {
        internal JsonObject ToWire() => new()
        {
            ["name"] = Name,
            ["description"] = Description + " Result text is UTF-8 JSON capped at " + OutputLimitBytes +
                " bytes; a larger result is replaced by {\"truncated\":true,\"limitBytes\":" + OutputLimitBytes +
                ",\"originalBytes\":N,\"preview\":\"...\"}, so request a narrower view when that happens.",
            ["inputSchema"] = JsonNode.Parse(InputSchema),
        };
    }

    // MCP tool names use underscores; TaskEndpoint methods use the plan naming.
    // Every request carries taskId. Write requests carry an idempotency requestId
    // and, except task.run, leaseEpoch + expectedRevision so a stale or replayed
    // caller cannot mutate a task it no longer holds.
    static readonly ToolSpec ObserveTool = new(
        "task_observe", "task.observe", false,
        "Read the current state of a persistent Chrix task: changes since a cursor, diagnostics, pending approvals and suggested next actions. With waitMs the call may long-poll for new events. Call this first after (re)connecting; task state lives in the daemon, not in this MCP session.",
        """
        {"type":"object","properties":{"taskId":{"type":"string","minLength":1,"maxLength":128,"description":"Task id."},"since":{"type":"integer","minimum":0,"description":"Event cursor from a previous observation; only newer changes are reported."},"maxBytes":{"type":"integer","minimum":1024,"maximum":65536,"description":"Requested size budget for the observation text. The MCP server still caps each tool result at 32768 bytes."},"waitMs":{"type":"integer","minimum":0,"maximum":30000,"description":"Long-poll budget in milliseconds to wait for new events."}},"required":["taskId"],"additionalProperties":false}
        """);

    static readonly ToolSpec RunTool = new(
        "task_run", "task.run", true,
        "Start a task on a runtime: run the checkRef check against the chosen dataBaseline with an optional sources map (S0/S1/S2 to SQL). Returns the task id and initial status; follow progress with task_observe instead of polling raw output. requestId makes the start idempotent.",
        """
        {"type":"object","properties":{"taskId":{"type":"string","minLength":1,"maxLength":128,"description":"Task id to create."},"requestId":{"type":"string","minLength":1,"maxLength":128,"description":"Idempotency key for this write request."},"runtime":{"type":"string","enum":["host-fixture","chrix-linux"],"description":"Where the task runs."},"checkRef":{"type":"string","minLength":1,"maxLength":128,"description":"Check definition to run; the current fixture is prices-v1."},"dataBaseline":{"type":"string","enum":["D0","D1"],"description":"Dataset baseline: D0 is the original failure data, D1 is the backfilled data."},"maxExecutions":{"type":"integer","minimum":1,"maximum":64,"description":"Execution budget, 1 to 64."},"sources":{"type":"object","additionalProperties":false,"properties":{"S0":{"type":"string","description":"SQL for source S0."},"S1":{"type":"string","description":"SQL for source S1."},"S2":{"type":"string","description":"SQL for source S2."}},"description":"Optional source versions mapped to SQL."},"goal":{"type":"string","maxLength":256,"description":"Optional task goal."},"ttlSeconds":{"type":"integer","minimum":1,"maximum":604800,"description":"Optional task lifetime in seconds, at most 604800 (7 days)."}},"required":["taskId","requestId","runtime","checkRef","dataBaseline","maxExecutions"],"additionalProperties":false}
        """);

    static readonly ToolSpec CaptureTool = new(
        "case_capture", "case.capture", true,
        "Capture a reproducible failure case from a task execution. Captured cases can be branched with case_try and compared with case_compare. Fenced by leaseEpoch and expectedRevision.",
        """
        {"type":"object","properties":{"taskId":{"type":"string","minLength":1,"maxLength":128,"description":"Task id."},"requestId":{"type":"string","minLength":1,"maxLength":128,"description":"Idempotency key for this write request."},"leaseEpoch":{"type":"integer","minimum":1,"description":"Lease epoch fencing this write; must match the task's current lease."},"expectedRevision":{"type":"integer","minimum":1,"description":"Task revision the caller observed; the write is rejected if the task has moved on."},"caseId":{"type":"string","minLength":1,"maxLength":128,"description":"Case id to capture under."},"executionId":{"type":"string","minLength":1,"maxLength":128,"description":"Execution id of the run to capture."}},"required":["taskId","requestId","leaseEpoch","expectedRevision","caseId","executionId"],"additionalProperties":false}
        """);

    static readonly ToolSpec TryTool = new(
        "case_try", "case.try", true,
        "Create an isolated trial from a captured case. The trial starts from the same failure state as the case and has its own writable state, so parallel trials do not contaminate each other or the original case. Fenced by leaseEpoch and expectedRevision.",
        """
        {"type":"object","properties":{"taskId":{"type":"string","minLength":1,"maxLength":128,"description":"Task id."},"requestId":{"type":"string","minLength":1,"maxLength":128,"description":"Idempotency key for this write request."},"leaseEpoch":{"type":"integer","minimum":1,"description":"Lease epoch fencing this write; must match the task's current lease."},"expectedRevision":{"type":"integer","minimum":1,"description":"Task revision the caller observed; the write is rejected if the task has moved on."},"caseId":{"type":"string","minLength":1,"maxLength":128,"description":"Case id returned by case_capture."},"candidate":{"type":"string","minLength":1,"maxLength":128,"description":"Candidate label for the new trial."},"requireLive":{"type":"boolean","description":"Optional: require the trial to fork the captured live running state."}},"required":["taskId","requestId","leaseEpoch","expectedRevision","caseId","candidate"],"additionalProperties":false}
        """);

    static readonly ToolSpec CompareTool = new(
        "case_compare", "case.compare", true,
        "Run the same case against several candidates under fixed conditions and report which candidates pass. vary lists what each candidate may change (currently source); everything else stays at the case baseline. Fenced by leaseEpoch and expectedRevision.",
        """
        {"type":"object","properties":{"taskId":{"type":"string","minLength":1,"maxLength":128,"description":"Task id."},"requestId":{"type":"string","minLength":1,"maxLength":128,"description":"Idempotency key for this write request."},"leaseEpoch":{"type":"integer","minimum":1,"description":"Lease epoch fencing this write; must match the task's current lease."},"expectedRevision":{"type":"integer","minimum":1,"description":"Task revision the caller observed; the write is rejected if the task has moved on."},"caseId":{"type":"string","minLength":1,"maxLength":128,"description":"Case id whose baseline conditions are reproduced."},"vary":{"type":"array","minItems":1,"maxItems":8,"items":{"type":"string","enum":["source"]},"description":"What each candidate is allowed to change; [\"source\"] varies only the source files."},"checkRef":{"type":"string","minLength":1,"maxLength":128,"description":"Check definition to run; the current fixture is prices-v1."},"dataBaseline":{"type":"string","enum":["D0","D1"],"description":"Dataset baseline to restore before every candidate: D0 original, D1 backfilled."},"candidates":{"type":"array","minItems":1,"maxItems":16,"items":{"type":"string","minLength":1,"maxLength":128},"description":"Candidate trial ids to compare under identical conditions."},"maxExecutions":{"type":"integer","minimum":1,"maximum":64,"description":"Execution budget for the comparison, 1 to 64."}},"required":["taskId","requestId","leaseEpoch","expectedRevision","caseId","vary","checkRef","dataBaseline","candidates","maxExecutions"],"additionalProperties":false}
        """);

    static readonly ToolSpec TakeTool = new(
        "artifact_take", "artifact.take", true,
        "Extract a selected artifact (for example a source patch, build output or report) from a task so it can be delivered without keeping the machine or its pending external actions. Fenced by leaseEpoch and expectedRevision.",
        """
        {"type":"object","properties":{"taskId":{"type":"string","minLength":1,"maxLength":128,"description":"Task id."},"requestId":{"type":"string","minLength":1,"maxLength":128,"description":"Idempotency key for this write request."},"leaseEpoch":{"type":"integer","minimum":1,"description":"Lease epoch fencing this write; must match the task's current lease."},"expectedRevision":{"type":"integer","minimum":1,"description":"Task revision the caller observed; the write is rejected if the task has moved on."},"artifactId":{"type":"string","minLength":1,"maxLength":128,"description":"Artifact id to extract."}},"required":["taskId","requestId","leaseEpoch","expectedRevision","artifactId"],"additionalProperties":false}
        """);

    static readonly ToolSpec ExecTool = new("task_exec", "task.exec", true,
        "Run argv once in a disposable Linux guest. Files are selected relative paths mapped to base64. No host fallback or automatic promotion.",
        """
        {"type":"object","properties":{"taskId":{"type":"string","maxLength":64},"requestId":{"type":"string","maxLength":64},"runtime":{"type":"string","enum":["chrix-linux"]},"argv":{"type":"array","items":{"type":"string"},"minItems":1,"maxItems":256},"service":{"type":"object","properties":{"argv":{"type":"array","items":{"type":"string"}},"port":{"type":"integer","minimum":1024,"maximum":65535},"path":{"type":"string"},"expectedSha256":{"type":"string","pattern":"^[a-f0-9]{64}$"},"readySeconds":{"type":"integer","minimum":1,"maximum":60}},"required":["argv","port","path","expectedSha256"],"additionalProperties":false},"files":{"type":"object","maxProperties":512,"additionalProperties":{"type":"string"}},"timeoutSeconds":{"type":"integer","minimum":1,"maximum":240},"maxOutputBytes":{"type":"integer","minimum":1,"maximum":32768},"ttlSeconds":{"type":"integer","minimum":1,"maximum":604800},"goal":{"type":"string","maxLength":256}},"required":["taskId","requestId","runtime","argv"],"additionalProperties":false}
        """);
    static readonly ToolSpec OutputTool = new("task_output", "task.output", true,
        "Read retained command output as base64, by byte offset. Requires an explicit grant to see raw logs.",
        """
        {"type":"object","properties":{"taskId":{"type":"string"},"executionId":{"type":"string"},"offset":{"type":"integer","minimum":0},"length":{"type":"integer","minimum":1,"maximum":16384}},"required":["taskId","executionId"],"additionalProperties":false}
        """);
    static readonly ToolSpec CancelTool = new("task_cancel", "task.cancel", true,
        "Request cancellation of the exact active execution. Observe the task to confirm termination.",
        """
        {"type":"object","properties":{"taskId":{"type":"string"},"requestId":{"type":"string"},"leaseEpoch":{"type":"integer","minimum":1},"expectedRevision":{"type":"integer","minimum":1},"executionId":{"type":"string"}},"required":["taskId","requestId","leaseEpoch","expectedRevision","executionId"],"additionalProperties":false}
        """);
    static readonly ToolSpec[] ToolSpecs = [ObserveTool, RunTool, CaptureTool, TryTool, CompareTool, TakeTool, ExecTool, OutputTool, CancelTool];

    static ToolSpec? FindTool(string name)
    {
        foreach (var tool in ToolSpecs) if (string.Equals(tool.Name, name, StringComparison.Ordinal)) return tool;
        return null;
    }

    internal static int Run()
    {
        using var input = Console.OpenStandardInput();
        using var output = Console.OpenStandardOutput();
        using var lifetime = new CancellationTokenSource();
        ConsoleCancelEventHandler stop = (_, e) => { e.Cancel = true; lifetime.Cancel(); };
        Console.CancelKeyPress += stop;
        try { return RunAsync(input, output, lifetime.Token).GetAwaiter().GetResult(); }
        finally { Console.CancelKeyPress -= stop; }
    }

    internal static async Task<int> RunAsync(Stream input, Stream output, CancellationToken cancel)
    {
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        bool writeEnabled = string.Equals(Environment.GetEnvironmentVariable(WriteEnv), "1", StringComparison.Ordinal);
        var writeLock = new SemaphoreSlim(1, 1);
        var active = new Dictionary<string, CancellationTokenSource>(StringComparer.Ordinal);
        var calls = new List<Task>();
        bool outputBroken = false;

        async Task<bool> WriteLineAsync(JsonNode payload)
        {
            if (lifetime.IsCancellationRequested || outputBroken) return false;
            using var delivery = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
            delivery.CancelAfter(WriteTimeoutMs);
            bool held = false;
            try
            {
                await writeLock.WaitAsync(delivery.Token).ConfigureAwait(false);
                held = true;
                if (lifetime.IsCancellationRequested || outputBroken) return false;
                byte[] bytes = Encoding.UTF8.GetBytes(payload.ToJsonString(Wire));
                await output.WriteAsync(bytes, delivery.Token).ConfigureAwait(false);
                await output.WriteAsync(Newline, delivery.Token).ConfigureAwait(false);
                await output.FlushAsync(delivery.Token).ConfigureAwait(false);
                return true;
            }
            catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { return false; }
            catch (Exception ex) when (ex is IOException or OperationCanceledException or ObjectDisposedException or NotSupportedException)
            {
                outputBroken = true;
                lifetime.Cancel();
                return false;
            }
            finally { if (held) writeLock.Release(); }
        }

        JsonObject ErrorResponse(JsonNode? id, int code, string message) => new()
        {
            ["jsonrpc"] = "2.0",
            ["id"] = id?.DeepClone(),
            ["error"] = new JsonObject { ["code"] = code, ["message"] = message },
        };

        JsonObject ResultResponse(JsonNode? id, JsonNode result) => new()
        {
            ["jsonrpc"] = "2.0",
            ["id"] = id?.DeepClone(),
            ["result"] = result,
        };

        JsonObject ToolResultResponse(JsonNode? id, string text, bool isError) => new()
        {
            ["jsonrpc"] = "2.0",
            ["id"] = id?.DeepClone(),
            ["result"] = new JsonObject
            {
                ["content"] = new JsonArray(new JsonObject { ["type"] = "text", ["text"] = text }),
                ["isError"] = isError,
            },
        };

        void HandleNotification(string method, JsonElement root)
        {
            if (method != "notifications/cancelled") return;
            if (!root.TryGetProperty("params", out var parameters) || parameters.ValueKind != JsonValueKind.Object) return;
            if (!parameters.TryGetProperty("requestId", out var requested) || requested.ValueKind is not (JsonValueKind.String or JsonValueKind.Number)) return;
            CancellationTokenSource? target = null;
            lock (active)
                if (active.TryGetValue(IdKey(requested), out var state)) target = state;
            if (target == null) return;
            try { target.Cancel(); } catch (ObjectDisposedException) { }
        }

        async Task RunCallAsync(JsonNode id, string idKey, JsonElement endpointRequest, CancellationTokenSource callCts)
        {
            JsonObject? reply = null;
            try
            {
                JsonObject? receipt = null;
                bool cancelled = false, failed = false;
                string failureDetail = "";
                try
                {
                    receipt = await TaskEndpoint.SendAsync(endpointRequest, callCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (callCts.IsCancellationRequested) { cancelled = true; }
                catch (Exception ex) { failed = true; failureDetail = Clamp(Redact(ex.GetBaseException().Message), 4000); }
                if (cancelled)
                {
                    if (!lifetime.IsCancellationRequested) reply = ErrorResponse(id, -32800, "request cancelled");
                }
                else if (failed)
                {
                    string text = ErrorText(JsonValue.Create("endpoint_failed"), failureDetail.Length == 0 ? "task endpoint failed" : "task endpoint failed: " + failureDetail);
                    reply = ToolResultResponse(id, CapText(text), true);
                }
                else
                {
                    bool? ok = null;
                    if (receipt != null && receipt.TryGetPropertyValue("ok", out var okNode) && okNode is JsonValue okValue && okValue.TryGetValue<bool>(out bool okBool)) ok = okBool;
                    if (ok == null)
                    {
                        reply = ToolResultResponse(id, ErrorText(JsonValue.Create("invalid_receipt"), "task endpoint returned an invalid receipt"), true);
                    }
                    else if (ok.Value)
                    {
                        receipt!.TryGetPropertyValue("result", out var resultNode);
                        string text = resultNode == null ? "null" : resultNode.ToJsonString(Wire);
                        reply = ToolResultResponse(id, CapText(text), false);
                    }
                    else
                    {
                        JsonNode? code = null;
                        string message = "task endpoint reported a failure";
                        if (receipt!.TryGetPropertyValue("error", out var errorNode) && errorNode is JsonObject error)
                        {
                            if (error.TryGetPropertyValue("code", out var codeNode) && codeNode is JsonValue &&
                                codeNode.GetValueKind() is JsonValueKind.String or JsonValueKind.Number)
                                code = codeNode;
                            if (error.TryGetPropertyValue("message", out var messageNode) && messageNode is JsonValue messageValue &&
                                messageValue.TryGetValue<string>(out var rawMessage) && rawMessage.Length > 0)
                                message = rawMessage;
                        }
                        string errorText = ErrorText(code ?? JsonValue.Create("error"), Clamp(Redact(message), 4000));
                        reply = ToolResultResponse(id, CapText(errorText), true);
                    }
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                reply = ErrorResponse(id, -32603, "internal error: " + Clamp(Redact(ex.Message), 256));
            }
            finally
            {
                // Release the request id before the response is written so an
                // immediate client retry with the same id is never treated as a
                // duplicate in-flight call.
                lock (active) active.Remove(idKey);
                callCts.Dispose();
            }
            if (reply == null) return;
            try { await WriteLineAsync(reply).ConfigureAwait(false); }
            catch (Exception) { }
        }

        async Task DispatchToolCallAsync(JsonElement root, JsonNode id, string idKey)
        {
            if (!root.TryGetProperty("params", out var parameters) || parameters.ValueKind != JsonValueKind.Object)
            {
                await WriteLineAsync(ErrorResponse(id, -32602, "invalid params: expected an object with name and arguments")).ConfigureAwait(false);
                return;
            }
            if (!parameters.TryGetProperty("name", out var nameElement) || nameElement.ValueKind != JsonValueKind.String)
            {
                await WriteLineAsync(ErrorResponse(id, -32602, "invalid params: tool name must be a string")).ConfigureAwait(false);
                return;
            }
            string name = nameElement.GetString()!;
            ToolSpec? spec = FindTool(name);
            if (spec == null || (spec.Write && !writeEnabled))
            {
                string shown = Printable(Redact(name), ToolNameEchoLimit);
                string message = spec == null
                    ? "tool not available: " + shown
                    : "tool not available: " + shown + " (write tools require " + WriteEnv + "=1)";
                await WriteLineAsync(ErrorResponse(id, -32602, message)).ConfigureAwait(false);
                return;
            }
            JsonElement arguments = default;
            bool hasArguments = parameters.TryGetProperty("arguments", out arguments) && arguments.ValueKind != JsonValueKind.Null;
            if (hasArguments && arguments.ValueKind != JsonValueKind.Object)
            {
                await WriteLineAsync(ErrorResponse(id, -32602, "invalid params: arguments must be an object")).ConfigureAwait(false);
                return;
            }
            JsonElement endpointRequest;
            try
            {
                JsonNode parametersNode = hasArguments ? JsonNode.Parse(arguments.GetRawText())! : new JsonObject();
                var requestObject = new JsonObject { ["method"] = spec.Method, ["params"] = parametersNode };
                using var requestDocument = JsonDocument.Parse(requestObject.ToJsonString(Wire));
                endpointRequest = requestDocument.RootElement.Clone();
            }
            catch (ArgumentException)
            {
                await WriteLineAsync(ErrorResponse(id, -32602, "invalid params: malformed arguments object")).ConfigureAwait(false);
                return;
            }
            CancellationTokenSource? callCts = null;
            bool duplicate = false, saturated = false;
            lock (active)
            {
                if (active.ContainsKey(idKey)) duplicate = true;
                else if (active.Count >= MaxInFlightCalls) saturated = true;
                else
                {
                    callCts = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
                    active.Add(idKey, callCts);
                }
            }
            if (duplicate)
            {
                await WriteLineAsync(ErrorResponse(id, -32600, "duplicate in-flight request id")).ConfigureAwait(false);
                return;
            }
            if (saturated)
            {
                await WriteLineAsync(ErrorResponse(id, -32029, $"task MCP concurrency limit reached ({MaxInFlightCalls}/{MaxInFlightCalls} in-flight); retry after an active call completes")).ConfigureAwait(false);
                return;
            }
            calls.RemoveAll(task => task.IsCompleted);
            calls.Add(RunCallAsync(id, idKey, endpointRequest, callCts!));
        }

        JsonObject InitializeResult(JsonElement root)
        {
            string protocol = LatestProtocol;
            if (root.TryGetProperty("params", out var parameters) && parameters.ValueKind == JsonValueKind.Object &&
                parameters.TryGetProperty("protocolVersion", out var requested) && requested.ValueKind == JsonValueKind.String)
            {
                string? value = requested.GetString();
                if (value != null && Array.IndexOf(SupportedProtocols, value) >= 0) protocol = value;
            }
            return new JsonObject
            {
                ["protocolVersion"] = protocol,
                ["capabilities"] = new JsonObject { ["tools"] = new JsonObject { ["listChanged"] = false } },
                ["serverInfo"] = new JsonObject { ["name"] = ServerName, ["version"] = ServerVersion },
                ["instructions"] = Instructions,
            };
        }

        JsonObject ListTools()
        {
            var tools = new JsonArray();
            foreach (var tool in ToolSpecs)
                if (!tool.Write || writeEnabled) tools.Add(tool.ToWire());
            return new JsonObject { ["tools"] = tools };
        }

        async Task HandleLineAsync(byte[] line)
        {
            JsonDocument doc;
            try { doc = JsonDocument.Parse(line); }
            catch (JsonException)
            {
                await WriteLineAsync(ErrorResponse(null, -32700, "parse error")).ConfigureAwait(false);
                return;
            }
            using (doc)
            {
                var root = doc.RootElement;
                if (root.ValueKind != JsonValueKind.Object)
                {
                    await WriteLineAsync(ErrorResponse(null, -32600, "request must be a JSON object")).ConfigureAwait(false);
                    return;
                }
                if (!root.TryGetProperty("jsonrpc", out var version) || version.ValueKind != JsonValueKind.String || version.GetString() != "2.0")
                {
                    await WriteLineAsync(ErrorResponse(null, -32600, "jsonrpc must be \"2.0\"")).ConfigureAwait(false);
                    return;
                }
                if (!root.TryGetProperty("method", out var methodElement) || methodElement.ValueKind != JsonValueKind.String)
                {
                    await WriteLineAsync(ErrorResponse(null, -32600, "method must be a string")).ConfigureAwait(false);
                    return;
                }
                string method = methodElement.GetString()!;
                bool hasId = root.TryGetProperty("id", out var idElement);
                if (hasId && idElement.ValueKind is not (JsonValueKind.String or JsonValueKind.Number))
                {
                    await WriteLineAsync(ErrorResponse(null, -32600, "id must be a string or a number")).ConfigureAwait(false);
                    return;
                }
                if (!hasId)
                {
                    HandleNotification(method, root);
                    return;
                }
                string idKey = IdKey(idElement);
                JsonNode id = JsonNode.Parse(idElement.GetRawText())!;
                try
                {
                    switch (method)
                    {
                        case "ping":
                            await WriteLineAsync(ResultResponse(id, new JsonObject())).ConfigureAwait(false);
                            break;
                        case "initialize":
                            await WriteLineAsync(ResultResponse(id, InitializeResult(root))).ConfigureAwait(false);
                            break;
                        case "tools/list":
                            await WriteLineAsync(ResultResponse(id, ListTools())).ConfigureAwait(false);
                            break;
                        case "tools/call":
                            await DispatchToolCallAsync(root, id, idKey).ConfigureAwait(false);
                            break;
                        default:
                            await WriteLineAsync(ErrorResponse(id, -32601, "Method not found: " + Printable(Redact(method), ToolNameEchoLimit))).ConfigureAwait(false);
                            break;
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    await WriteLineAsync(ErrorResponse(id, -32603, "internal error: " + Clamp(Redact(ex.Message), 256))).ConfigureAwait(false);
                }
            }
        }

        byte[] lineBuffer = new byte[MaxRequestBytes];
        int lineLength = 0;
        bool discarding = false;
        byte[] chunk = new byte[16 * 1024];
        bool interrupted = false;
        for (;;)
        {
            int read;
            try { read = await input.ReadAsync(chunk, lifetime.Token).ConfigureAwait(false); }
            catch (OperationCanceledException) { interrupted = true; break; }
            catch (IOException) { interrupted = true; break; }
            if (read == 0) break;
            for (int index = 0; index < read; index++)
            {
                byte value = chunk[index];
                if (value == '\r') continue;
                if (value != '\n')
                {
                    if (discarding) continue;
                    if (lineLength == MaxRequestBytes) { discarding = true; lineLength = 0; continue; }
                    lineBuffer[lineLength++] = value;
                    continue;
                }
                if (discarding)
                {
                    discarding = false;
                    lineLength = 0;
                    await WriteLineAsync(ErrorResponse(null, -32600, $"request line exceeds {MaxRequestBytes} bytes")).ConfigureAwait(false);
                    continue;
                }
                if (lineLength == 0) continue;
                byte[] message = lineBuffer.AsSpan(0, lineLength).ToArray();
                lineLength = 0;
                await HandleLineAsync(message).ConfigureAwait(false);
            }
        }

        bool partial = discarding || lineLength > 0;
        await lifetime.CancelAsync().ConfigureAwait(false);
        Task[] pending = calls.ToArray();
        bool drained = true;
        if (pending.Length > 0)
        {
            Task all = Task.WhenAll(pending);
            using var drain = new CancellationTokenSource();
            Task finished = await Task.WhenAny(all, Task.Delay(DrainTimeoutMs, drain.Token)).ConfigureAwait(false);
            drained = finished == all;
            await drain.CancelAsync().ConfigureAwait(false);
            if (drained) { try { await all.ConfigureAwait(false); } catch { drained = false; } }
        }
        return interrupted || partial || !drained || outputBroken ? 2 : 0;
    }

    static string IdKey(JsonElement id) => id.ValueKind == JsonValueKind.String ? "s:" + id.GetString() : "n:" + id.GetRawText();

    static string ErrorText(JsonNode? code, string message)
    {
        var error = new JsonObject();
        if (code is JsonValue && code.GetValueKind() is JsonValueKind.String or JsonValueKind.Number) error["code"] = code.DeepClone();
        else error["code"] = "error";
        error["message"] = message;
        return new JsonObject { ["error"] = error }.ToJsonString(Wire);
    }

    static string TruncationEnvelope(string preview, int originalBytes) => new JsonObject
    {
        ["truncated"] = true,
        ["limitBytes"] = OutputLimitBytes,
        ["originalBytes"] = originalBytes,
        ["note"] = TruncationNote,
        ["preview"] = preview,
    }.ToJsonString(Wire);

    // Hard output bound: the text handed to the model never exceeds
    // OutputLimitBytes of UTF-8 JSON. Larger results keep a bounded preview.
    static string CapText(string text)
    {
        int totalBytes = Encoding.UTF8.GetByteCount(text);
        if (totalBytes <= OutputLimitBytes) return text;
        string empty = TruncationEnvelope("", totalBytes);
        int emptyBytes = Encoding.UTF8.GetByteCount(empty);
        if (emptyBytes > OutputLimitBytes) return empty;
        int budget = OutputLimitBytes - emptyBytes;
        int prefix = 0, used = 0;
        while (prefix < text.Length)
        {
            char c = text[prefix];
            if (char.IsHighSurrogate(c) && prefix + 1 < text.Length && char.IsLowSurrogate(text[prefix + 1]))
            {
                if (used + 4 > budget) break;
                prefix += 2;
                used += 4;
                continue;
            }
            int width = c <= 0x7F ? 1 : c <= 0x7FF ? 2 : 3;
            if (used + width > budget) break;
            prefix++;
            used += width;
        }
        int room = Math.Max(0, OutputLimitBytes - emptyBytes);
        for (;;)
        {
            if (prefix > 0 && prefix < text.Length && char.IsHighSurrogate(text[prefix - 1])) prefix--;
            string envelope = TruncationEnvelope(text[..prefix], totalBytes);
            int envelopeBytes = Encoding.UTF8.GetByteCount(envelope);
            if (envelopeBytes <= OutputLimitBytes || prefix == 0) return envelope;
            // Escaping can expand the preview (quotes and backslashes), so
            // scale the prefix by the measured expansion and retry. This keeps
            // the preview close to the hard limit in a couple of iterations.
            int previewBytes = Math.Max(1, envelopeBytes - emptyBytes);
            long scaled = (long)prefix * room / previewBytes;
            prefix = (int)Math.Max(0, Math.Min(prefix - 1L, scaled));
        }
    }

    static string Clamp(string value, int max) => value.Length <= max ? value : value[..max] + "...";

    static string Printable(string value, int max)
    {
        var builder = new StringBuilder(Math.Min(value.Length, max) + 3);
        foreach (char c in value)
        {
            if (builder.Length >= max) { builder.Append("..."); break; }
            builder.Append(char.IsControl(c) ? '?' : c);
        }
        return builder.ToString();
    }

    static string Redact(string text)
    {
        if (string.IsNullOrEmpty(text)) return text;
        foreach (string secret in Secrets.Value)
            if (text.Contains(secret, StringComparison.Ordinal))
                text = text.Replace(secret, "[redacted]", StringComparison.Ordinal);
        return text;
    }

    // Defense in depth only: this server never reads the authorization token
    // for protocol work and never prints its environment. Secret-looking
    // environment values that reach an outgoing error message are masked.
    static string[] LoadSecrets()
    {
        var values = new List<string>();
        foreach (DictionaryEntry entry in Environment.GetEnvironmentVariables())
        {
            if (entry.Key is not string name || entry.Value is not string value || value.Length < 4) continue;
            if (name.EndsWith("_TOKEN", StringComparison.OrdinalIgnoreCase) ||
                name.EndsWith("_SECRET", StringComparison.OrdinalIgnoreCase) ||
                name.EndsWith("_PASSWORD", StringComparison.OrdinalIgnoreCase) ||
                name.EndsWith("_PASSWD", StringComparison.OrdinalIgnoreCase))
                values.Add(value);
        }
        return values.Distinct(StringComparer.Ordinal).OrderByDescending(value => value.Length).ToArray();
    }
}
