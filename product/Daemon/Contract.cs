// SPDX-License-Identifier: GPL-2.0-or-later
using System.Collections.Frozen;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Kind = System.Text.Json.JsonValueKind;

namespace Chrix.Product;

internal static class Contract
{
    sealed record Method(JsonElement Schema, JsonElement Requires, JsonElement Conditions, bool Bound,
        FrozenDictionary<string, string> Streams);

    static readonly JsonElement Spec = Load();
    static readonly JsonElement Components = Spec.GetProperty("components");
    static readonly FrozenDictionary<string, JsonElement> Schemas = Components.GetProperty("schemas")
        .EnumerateObject().ToFrozenDictionary(p => "#/components/schemas/" + p.Name, p => p.Value, StringComparer.Ordinal);
    static readonly FrozenDictionary<string, Method> Methods = Spec.GetProperty("methods").EnumerateArray()
        .ToFrozenDictionary(m => m.GetProperty("name").GetString()!, m => new Method(
            m.GetProperty("x-chrix-params-schema"), m.GetProperty("x-chrix-requires"), Get(m, "x-chrix-capability-conditions"),
            Get(m, "x-chrix-instance-bound").ValueKind == Kind.True, Strings(Get(m, "x-chrix-stream-params"))), StringComparer.Ordinal);
    static readonly FrozenDictionary<string, string> EventKinds = Strings(Spec.GetProperty("x-chrix-event-kind-capabilities"));
    static readonly string Initialize = Spec.GetProperty("x-chrix-transport").GetProperty("initializeMethod").GetString()!;
    static readonly JsonElement EmptyParams = JsonSerializer.SerializeToElement(new { });
    static readonly TimeSpan PatternTimeout = TimeSpan.FromMilliseconds(100);

    internal static int ProtocolMajor { get; } = Spec.GetProperty("x-chrix-protocol-major").GetInt32();
    internal static bool Known(string method) => Methods.ContainsKey(method);
    internal static bool InstanceBound(string method) => Methods.TryGetValue(method, out var entry) && entry.Bound;
    internal static IReadOnlyDictionary<string, string> StreamKeys(string method) =>
        Methods.TryGetValue(method, out var entry) ? entry.Streams : FrozenDictionary<string, string>.Empty;

    internal static void Check(string method, JsonElement parameters, IReadOnlySet<string> capabilities)
    {
        if (!Methods.TryGetValue(method, out var entry)) throw Fault("MethodNotFound");
        if (parameters.ValueKind == Kind.Undefined) parameters = EmptyParams; // omitted, not explicit null
        try
        {
            if (parameters.ValueKind != Kind.Object || !Matches(parameters, entry.Schema))
                throw Fault("InvalidParams", $"does not match the schema for {method}");
        }
        catch (RegexMatchTimeoutException) { throw Fault("InvalidParams", "pattern check timed out"); }

        // Only a schema-valid major reaches version negotiation (it need not fit Int32).
        if (method == Initialize && parameters.GetProperty("major").GetInt64() != ProtocolMajor)
            throw Fault("VersionMismatch");
        RequireAll(entry.Requires, capabilities);
        if (entry.Conditions.ValueKind == Kind.Array)
            foreach (var condition in entry.Conditions.EnumerateArray())
                if (parameters.TryGetProperty(condition.GetProperty("param").GetString()!, out var value) &&
                    JsonElement.DeepEquals(value, condition.GetProperty("equals")))
                    RequireAll(condition.GetProperty("requires"), capabilities);
        if ((method is "events.subscribe" or "events.query") && parameters.TryGetProperty("kinds", out var kinds))
            foreach (var kind in kinds.EnumerateArray())
                if (EventKinds.TryGetValue(kind.GetString()!, out var capability)) Require(capability, capabilities);
    }

    static JsonElement Load()
    {
        using var stream = typeof(Contract).Assembly.GetManifestResourceStream("Chrix.Machine.OpenRpc")
            ?? throw new InvalidOperationException("Missing embedded Machine API OpenRPC contract");
        using var document = JsonDocument.Parse(stream);
        return document.RootElement.Clone();
    }

    static JsonElement Get(JsonElement node, string name) =>
        node.ValueKind == Kind.Object && node.TryGetProperty(name, out var value) ? value : default;
    static FrozenDictionary<string, string> Strings(JsonElement node) => node.ValueKind == Kind.Undefined
        ? FrozenDictionary<string, string>.Empty
        : node.EnumerateObject().ToFrozenDictionary(p => p.Name, p => p.Value.GetString()!, StringComparer.Ordinal);

    static RpcFault Fault(string key, string? detail = null)
    {
        var error = Components.GetProperty("errors").GetProperty(key);
        var message = error.GetProperty("message").GetString()!;
        return new RpcFault(error.GetProperty("code").GetInt32(), detail is null ? message : $"{message}: {detail}");
    }

    static void RequireAll(JsonElement required, IReadOnlySet<string> capabilities)
    {
        foreach (var capability in required.EnumerateArray()) Require(capability.GetString()!, capabilities);
    }

    static void Require(string capability, IReadOnlySet<string> capabilities)
    {
        if (!capabilities.Contains(capability)) throw Fault("Unsupported", $"requires {capability}");
    }

    // Draft-07 subset used by the embedded parameter schemas. Defaults and descriptions are annotations.
    static bool Matches(JsonElement value, JsonElement schema, int depth = 0)
    {
        if (depth > 64) return false;
        if (schema.ValueKind != Kind.Object) return schema.ValueKind is Kind.Undefined or Kind.True;
        if (Get(schema, "$ref") is { ValueKind: Kind.String } reference)
            return Matches(value, Schemas[reference.GetString()!], depth + 1);

        var type = Get(schema, "type");
        if (type.ValueKind == Kind.String && !IsType(value, type.GetString()!)) return false;
        if (type.ValueKind == Kind.Array && !type.EnumerateArray().Any(t => IsType(value, t.GetString()!))) return false;
        if (!(value.ValueKind switch
        {
            Kind.Object => ObjectMatches(value, schema, depth),
            Kind.Array => ArrayMatches(value, schema, depth),
            Kind.String => StringMatches(value, schema),
            Kind.Number => Within(value.GetDouble(), schema, "minimum", "maximum"),
            _ => true
        })) return false;

        if (Get(schema, "const") is { ValueKind: not Kind.Undefined } literal && !JsonElement.DeepEquals(value, literal)) return false;
        if (Get(schema, "enum") is { ValueKind: Kind.Array } choices && !choices.EnumerateArray().Any(x => JsonElement.DeepEquals(value, x))) return false;
        if (Get(schema, "allOf") is { ValueKind: Kind.Array } all)
            foreach (var branch in all.EnumerateArray()) if (!Matches(value, branch, depth + 1)) return false;
        if (Get(schema, "anyOf") is { ValueKind: Kind.Array } any && !any.EnumerateArray().Any(x => Matches(value, x, depth + 1))) return false;
        if (Get(schema, "oneOf") is { ValueKind: Kind.Array } one && one.EnumerateArray().Count(x => Matches(value, x, depth + 1)) != 1) return false;
        if (Get(schema, "not") is { ValueKind: not Kind.Undefined } negated && Matches(value, negated, depth + 1)) return false;
        return Get(schema, "if") is not { ValueKind: not Kind.Undefined } condition ||
            Matches(value, Get(schema, Matches(value, condition, depth + 1) ? "then" : "else"), depth + 1);
    }

    static bool IsType(JsonElement value, string type) => type switch
    {
        "object" => value.ValueKind == Kind.Object,
        "array" => value.ValueKind == Kind.Array,
        "string" => value.ValueKind == Kind.String,
        "boolean" => value.ValueKind is Kind.True or Kind.False,
        "null" => value.ValueKind == Kind.Null,
        "number" => value.ValueKind == Kind.Number,
        // Match the wire oracle and the handlers' integer accessors. All v1 integer bounds fit Int64.
        "integer" => value.ValueKind == Kind.Number && value.TryGetInt64(out _),
        _ => false
    };

    static bool Within(double n, JsonElement schema, string min, string max) =>
        (Get(schema, min) is not { ValueKind: Kind.Number } low || n >= low.GetDouble()) &&
        (Get(schema, max) is not { ValueKind: Kind.Number } high || n <= high.GetDouble());

    static bool ObjectMatches(JsonElement value, JsonElement schema, int depth)
    {
        if (!Within(value.GetPropertyCount(), schema, "minProperties", "maxProperties")) return false;
        var properties = Get(schema, "properties");
        var extra = Get(schema, "additionalProperties");
        var propertyNames = Get(schema, "propertyNames");
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var property in value.EnumerateObject())
        {
            string name;
            try { name = property.Name; }
            catch (InvalidOperationException) { return false; } // malformed Unicode escape
            if (!seen.Add(name)) return false;
            if (propertyNames.ValueKind != Kind.Undefined && !Matches(JsonSerializer.SerializeToElement(name), propertyNames, depth + 1)) return false;
            var child = Get(properties, name);
            if (!Matches(property.Value, child.ValueKind == Kind.Undefined ? extra : child, depth + 1)) return false;
        }
        if (Get(schema, "required") is { ValueKind: Kind.Array } required)
            foreach (var key in required.EnumerateArray()) if (!seen.Contains(key.GetString()!)) return false;
        return true;
    }

    static bool ArrayMatches(JsonElement value, JsonElement schema, int depth)
    {
        if (!Within(value.GetArrayLength(), schema, "minItems", "maxItems")) return false;
        var items = Get(schema, "items");
        // A tuple may constrain just the first item (e.g. argv[0]); remaining items are allowed by default.
        int prefix = items.ValueKind == Kind.Array ? items.GetArrayLength() : 0, i = 0;
        var tail = items.ValueKind == Kind.Array ? Get(schema, "additionalItems") : items;
        List<JsonElement>? seen = Get(schema, "uniqueItems").ValueKind == Kind.True ? [] : null;
        foreach (var item in value.EnumerateArray())
        {
            if (!Matches(item, i < prefix ? items[i] : tail, depth + 1)) return false;
            i++;
            if (seen is null) continue;
            foreach (var peer in seen) if (JsonElement.DeepEquals(peer, item)) return false;
            seen.Add(item);
        }
        return true;
    }

    static bool StringMatches(JsonElement value, JsonElement schema)
    {
        string text;
        try { text = value.GetString()!; }
        catch (InvalidOperationException) { return false; } // malformed Unicode escape
        if (Get(schema, "minLength").ValueKind == Kind.Number || Get(schema, "maxLength").ValueKind == Kind.Number)
        {
            int length = 0;
            foreach (var _ in text.EnumerateRunes()) length++;
            if (!Within(length, schema, "minLength", "maxLength")) return false;
        }
        if (Get(schema, "pattern") is { ValueKind: Kind.String } pattern &&
            !Regex.IsMatch(text, pattern.GetString()!, RegexOptions.CultureInvariant, PatternTimeout)) return false;
        // HostIp is the only format assertion reachable from v1 parameters. Bind policy is separate.
        return Get(schema, "format") is not { ValueKind: Kind.String } format || !format.ValueEquals("ipv4") ||
            (text.Length <= 15 && IPAddress.TryParse(text, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork && ip.ToString() == text);
    }
}
