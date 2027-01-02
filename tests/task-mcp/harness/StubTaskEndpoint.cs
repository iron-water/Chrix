// SPDX-License-Identifier: GPL-2.0-or-later
// Test stub for TaskEndpoint: deterministic receipts driven by a test-only
// `stub` argument. Never compiled into the product.
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Chrix.Product;

internal static class TaskEndpoint
{
    internal static async Task<JsonObject> SendAsync(JsonElement request, CancellationToken cancel)
    {
        string method = request.GetProperty("method").GetString() ?? "";
        bool hasParameters = request.TryGetProperty("params", out var parameters) && parameters.ValueKind == JsonValueKind.Object;
        JsonNode? echoParams = hasParameters ? JsonNode.Parse(parameters.GetRawText()) : null;
        string? behavior = hasParameters && parameters.TryGetProperty("stub", out var stub) && stub.ValueKind == JsonValueKind.String ? stub.GetString() : null;
        switch (behavior)
        {
            case "error":
                string taskId = hasParameters && parameters.TryGetProperty("taskId", out var t) && t.ValueKind == JsonValueKind.String ? t.GetString() ?? "" : "";
                return Failure(JsonValue.Create("task_not_found"), "task " + taskId + " not found");
            case "numeric_error":
                return Failure(JsonValue.Create(409), "revision conflict");
            case "throw":
                throw new InvalidOperationException(
                    "stub failure token=" + Environment.GetEnvironmentVariable("STUB_AUTH_TOKEN") +
                    " secret=" + Environment.GetEnvironmentVariable("STUB_API_SECRET"));
            case "malformed":
                return new JsonObject { ["result"] = 42 };
            case "null_receipt":
                return null!;
            case "big":
                return Success(new JsonObject { ["blob"] = new string('x', parameters.GetProperty("size").GetInt32()) });
            case "bigquote":
                return Success(new JsonObject { ["quote"] = new string('"', parameters.GetProperty("size").GetInt32()) });
            case "bigerror":
                return Failure(JsonValue.Create("too_loud"), new string('e', parameters.GetProperty("size").GetInt32()));
            case "text":
                return Success(new JsonObject { ["text"] = parameters.GetProperty("text").GetString() ?? "" });
            case "slow":
                await Task.Delay(parameters.GetProperty("ms").GetInt32(), cancel).ConfigureAwait(false);
                return Success(Echo(method, echoParams));
            case "hang":
                await new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously).Task.ConfigureAwait(false);
                return Success(Echo(method, echoParams));
            default:
                return Success(Echo(method, echoParams));
        }
    }

    static JsonObject Echo(string method, JsonNode? parameters) => new()
    {
        ["method"] = method,
        ["params"] = parameters,
    };

    static JsonObject Success(JsonNode? result) => new() { ["ok"] = true, ["result"] = result };

    static JsonObject Failure(JsonNode? code, string message) => new()
    {
        ["ok"] = false,
        ["error"] = new JsonObject { ["code"] = code, ["message"] = message },
    };
}
