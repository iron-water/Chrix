// SPDX-License-Identifier: GPL-2.0-or-later
using System.Security.Cryptography;
using System.Text.Json;

namespace Chrix.Sdk.Tests;

internal sealed record OpenRpcCondition(string Param, string? EqualsString, bool? EqualsBool, string[] Requires);

/// <summary>
/// Loads api/machine-v1/openrpc.json at runtime so the SDK contract tests derive method names,
/// capability gates, event-kind gates and wire constants from the contract instead of a second
/// hard-coded copy.
/// </summary>
internal sealed class OpenRpcSpec
{
    public required string Path { get; init; }

    public required string Sha256 { get; init; }

    public required int ProtocolMajor { get; init; }

    public required int MaxFrameBytes { get; init; }

    public required int MinFrameBytes { get; init; }

    public required int LengthPrefixBytes { get; init; }

    public required string LengthPrefixType { get; init; }

    public required string LengthPrefixByteOrder { get; init; }

    public required string EncodingName { get; init; }

    public required bool Batch { get; init; }

    public required string Params { get; init; }

    public required string InitializeMethod { get; init; }

    public required HashSet<string> Methods { get; init; }

    public required Dictionary<string, string[]> MethodRequires { get; init; }

    public required Dictionary<string, List<OpenRpcCondition>> Conditions { get; init; }

    public required Dictionary<string, string> EventKindCapabilities { get; init; }

    public required List<string> CapabilityVocabulary { get; init; }

    public required Dictionary<string, string[]> CapabilityRequires { get; init; }

    public required List<string> Notifications { get; init; }

    public required Dictionary<string, HashSet<int>> MethodErrorCodes { get; init; }

    public static OpenRpcSpec Load(string path)
    {
        var bytes = File.ReadAllBytes(path);
        var sha256 = Convert.ToHexStringLower(SHA256.HashData(bytes));
        using var document = JsonDocument.Parse(bytes);
        var root = document.RootElement;

        var methods = new HashSet<string>(StringComparer.Ordinal);
        var methodRequires = new Dictionary<string, string[]>(StringComparer.Ordinal);
        var conditions = new Dictionary<string, List<OpenRpcCondition>>(StringComparer.Ordinal);
        var methodErrorCodes = new Dictionary<string, HashSet<int>>(StringComparer.Ordinal);
        var errorRefs = new Dictionary<string, int>(StringComparer.Ordinal);
        if (root.TryGetProperty("components", out var components)
            && components.TryGetProperty("errors", out var errorsElement)
            && errorsElement.ValueKind == JsonValueKind.Object)
        {
            foreach (var entry in errorsElement.EnumerateObject())
            {
                var error = entry.Value;
                if (error.TryGetProperty("$ref", out var reference))
                {
                    continue;
                }

                if (error.TryGetProperty("code", out var code) && code.TryGetInt32(out int value))
                {
                    errorRefs[entry.Name] = value;
                }
            }

            // resolve refs like {"$ref": "#/components/errors/Conflict"}
            foreach (var entry in errorsElement.EnumerateObject())
            {
                var error = entry.Value;
                if (error.TryGetProperty("$ref", out var reference))
                {
                    var refName = reference.GetString()!.Split('/').Last();
                    if (errorRefs.TryGetValue(refName, out int value))
                    {
                        errorRefs[entry.Name] = value;
                    }
                }
            }
        }

        foreach (var method in root.GetProperty("methods").EnumerateArray())
        {
            var name = method.GetProperty("name").GetString()!;
            methods.Add(name);

            if (method.TryGetProperty("x-chrix-requires", out var requires) && requires.ValueKind == JsonValueKind.Array)
            {
                var list = requires.EnumerateArray().Select(x => x.GetString()!).ToArray();
                if (list.Length > 0)
                {
                    methodRequires[name] = list;
                }
            }

            if (method.TryGetProperty("x-chrix-capability-conditions", out var conditionArray) && conditionArray.ValueKind == JsonValueKind.Array)
            {
                var list = new List<OpenRpcCondition>();
                foreach (var condition in conditionArray.EnumerateArray())
                {
                    var param = condition.GetProperty("param").GetString()!;
                    var equals = condition.GetProperty("equals");
                    string? equalsString = equals.ValueKind == JsonValueKind.String ? equals.GetString() : null;
                    bool? equalsBool = equals.ValueKind switch
                    {
                        JsonValueKind.True => true,
                        JsonValueKind.False => false,
                        _ => null,
                    };
                    var requiresList = condition.GetProperty("requires").EnumerateArray().Select(x => x.GetString()!).ToArray();
                    list.Add(new OpenRpcCondition(param, equalsString, equalsBool, requiresList));
                }

                if (list.Count > 0)
                {
                    conditions[name] = list;
                }
            }

            var codes = new HashSet<int> { -32700, -32600, -32601 };
            if (method.TryGetProperty("errors", out var methodErrors) && methodErrors.ValueKind == JsonValueKind.Array)
            {
                foreach (var error in methodErrors.EnumerateArray())
                {
                    if (error.TryGetProperty("$ref", out var reference))
                    {
                        var refName = reference.GetString()!.Split('/').Last();
                        if (errorRefs.TryGetValue(refName, out int value))
                        {
                            codes.Add(value);
                        }
                    }
                    else if (error.TryGetProperty("code", out var code) && code.TryGetInt32(out int value))
                    {
                        codes.Add(value);
                    }
                }
            }

            methodErrorCodes[name] = codes;
        }

        var vocabulary = new List<string>();
        var capabilityRequires = new Dictionary<string, string[]>(StringComparer.Ordinal);
        if (root.TryGetProperty("x-chrix-capabilities", out var capabilities) && capabilities.ValueKind == JsonValueKind.Object)
        {
            foreach (var entry in capabilities.EnumerateObject())
            {
                vocabulary.Add(entry.Name);
                var requires = entry.Value.TryGetProperty("requires", out var req) && req.ValueKind == JsonValueKind.Array
                    ? req.EnumerateArray().Select(x => x.GetString()!).ToArray()
                    : [];
                capabilityRequires[entry.Name] = requires;
            }
        }

        var eventKindCapabilities = new Dictionary<string, string>(StringComparer.Ordinal);
        if (root.TryGetProperty("x-chrix-event-kind-capabilities", out var kindCaps) && kindCaps.ValueKind == JsonValueKind.Object)
        {
            foreach (var entry in kindCaps.EnumerateObject())
            {
                eventKindCapabilities[entry.Name] = entry.Value.GetString()!;
            }
        }

        var notifications = new List<string>();
        if (root.TryGetProperty("x-chrix-notifications", out var notificationArray) && notificationArray.ValueKind == JsonValueKind.Array)
        {
            foreach (var notification in notificationArray.EnumerateArray())
            {
                notifications.Add(notification.GetProperty("name").GetString()!);
            }
        }

        var transport = root.GetProperty("x-chrix-transport");
        var localPipe = transport.GetProperty("localPipe");

        return new OpenRpcSpec
        {
            Path = path,
            Sha256 = sha256,
            ProtocolMajor = root.GetProperty("x-chrix-protocol-major").GetInt32(),
            MaxFrameBytes = localPipe.GetProperty("maxFrameBytes").GetInt32(),
            MinFrameBytes = localPipe.GetProperty("minFrameBytes").GetInt32(),
            LengthPrefixBytes = localPipe.GetProperty("lengthPrefixBytes").GetInt32(),
            LengthPrefixType = localPipe.GetProperty("lengthPrefixType").GetString()!,
            LengthPrefixByteOrder = localPipe.GetProperty("lengthPrefixByteOrder").GetString()!,
            EncodingName = localPipe.GetProperty("encoding").GetString()!,
            Batch = transport.GetProperty("batch").GetBoolean(),
            Params = transport.GetProperty("params").GetString()!,
            InitializeMethod = transport.GetProperty("initializeMethod").GetString()!,
            Methods = methods,
            MethodRequires = methodRequires,
            Conditions = conditions,
            EventKindCapabilities = eventKindCapabilities,
            CapabilityVocabulary = vocabulary,
            CapabilityRequires = capabilityRequires,
            Notifications = notifications,
            MethodErrorCodes = methodErrorCodes,
        };
    }

    public void AssertDeclaredError(string method, int code)
    {
        if (!MethodErrorCodes.TryGetValue(method, out var codes))
        {
            throw new TestFailure($"openrpc has no method {method}");
        }

        if (!codes.Contains(code))
        {
            throw new TestFailure($"{method}: error code {code} is not declared for this method (declared: {string.Join(",", codes.Order())})");
        }
    }
}
