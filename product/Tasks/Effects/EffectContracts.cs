// SPDX-License-Identifier: GPL-2.0-or-later
using System.Net;
using System.Security.Cryptography;
using System.Text.Json.Nodes;

namespace Chrix.Product.Tasks.Effects;

// Managed external effects (P2-04 / P3-01).
//
// The ledger is host-side state, deliberately outside every VM snapshot. A
// managed upload approval binds content digest, target, lease, permission and
// a host-clock deadline. Consumption is journaled and flushed BEFORE a single
// send starts; the approval can never be consumed twice, even after the guest
// is rolled back or forked from an old snapshot. Loopback is the only transport
// shipped here; any other target is refused before a socket is opened.

public enum EffectState { Pending, Sending, Delivered, NotDelivered, Unknown, Unresolved, Revoked, Expired }

public enum EffectSendStatus { Delivered, NotDelivered, Unknown }

public sealed class EffectException(string code, string message, JsonObject? extra = null) : Exception(message)
{
    public string Code { get; } = code;
    public JsonObject? Extra { get; } = extra;
}

public static class EffectDigest
{
    public const string Prefix = "sha256:";

    public static string Of(ReadOnlySpan<byte> data) => Prefix + Convert.ToHexStringLower(SHA256.HashData(data));

    public static string Normalize(string? digest)
    {
        string text = (digest ?? "").Trim();
        if (text.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase)) text = text[Prefix.Length..];
        if (text.Length != 64 || !IsHex(text)) throw new EffectException("invalid-request", "digest must be sha256:<64 hex>");
        return Prefix + text.ToLowerInvariant();
    }

    public static bool IsValid(string? digest)
    {
        try { Normalize(digest); return true; }
        catch (EffectException) { return false; }
    }

    static bool IsHex(string text)
    {
        foreach (char c in text) if (!char.IsAsciiHexDigit(c)) return false;
        return true;
    }
}

public sealed record EffectTarget(string Name, string Host, int Port, string Path)
{
    public const int MaxName = 128, MaxPath = 256;

    public static bool IsLoopbackHost(string? host)
    {
        if (string.IsNullOrWhiteSpace(host)) return false;
        if (string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase)) return true;
        return IPAddress.TryParse(host, out IPAddress? address) && IPAddress.IsLoopback(address);
    }

    internal static EffectTarget Parse(JsonNode? node)
    {
        if (node is not JsonObject o) throw new EffectException("invalid-request", "target must be an object");
        string name = JsonText.Required(o, "name");
        string host = JsonText.Required(o, "host");
        long port = JsonText.RequiredLong(o, "port");
        string path = JsonText.Optional(o, "path") ?? "/";
        Validate(name, host, port, path);
        return new EffectTarget(name, host, (int)port, path);
    }

    internal static void Validate(string name, string host, long port, string path)
    {
        if (!SafeToken(name, MaxName)) throw new EffectException("invalid-request", "target name must be 1..128 visible characters");
        if (path.Length is 0 or > MaxPath || path[0] != '/' || path.Any(c => char.IsControl(c) || char.IsWhiteSpace(c)))
            throw new EffectException("invalid-request", "target path must start with '/' and contain no whitespace");
        if (port is < 1 or > 65535) throw new EffectException("invalid-request", "target port must be 1..65535");
        if (!IsLoopbackHost(host))
            throw new EffectException("non-loopback-target", $"target host '{host}' is not loopback; this build only reaches the local mock receiver");
    }

    public JsonObject ToJson() => new() { ["name"] = Name, ["host"] = Host, ["port"] = Port, ["path"] = Path };

    public string Describe() => $"{Host}:{Port}{Path}";

    static bool SafeToken(string text, int max) =>
        text.Length > 0 && text.Length <= max && !text.Any(c => char.IsControl(c) || char.IsWhiteSpace(c));
}

public sealed record EffectSendRequest(string Id, string TaskId, string LeaseId, long LeaseEpoch, string PermissionId,
    EffectTarget Target, string Digest, long Length, ReadOnlyMemory<byte> Content, long Deadline);

public sealed record EffectSendResult(EffectSendStatus Status, string? Receipt, string? Reason, long BytesSent)
{
    public static EffectSendResult Delivered(string? receipt, long bytes) => new(EffectSendStatus.Delivered, receipt, null, bytes);
    public static EffectSendResult NotDelivered(string? reason, long bytes = 0) => new(EffectSendStatus.NotDelivered, null, reason, bytes);
    public static EffectSendResult Unknown(string? reason, long bytes = 0) => new(EffectSendStatus.Unknown, null, reason, bytes);
}

public interface IEffectTransport
{
    Task<EffectSendResult> SendAsync(EffectSendRequest request, CancellationToken cancel);
}

public interface IEffectAuthority
{
    bool LeaseActive(string taskId, string leaseId, long leaseEpoch);
    bool PermissionActive(string taskId, string permissionId);
}

internal static class JsonText
{
    internal static string Required(JsonObject o, string key)
    {
        string? value = Optional(o, key);
        if (string.IsNullOrEmpty(value)) throw new EffectException("invalid-request", $"'{key}' is required");
        return value;
    }

    internal static string? Optional(JsonObject o, string key)
    {
        if (!o.TryGetPropertyValue(key, out JsonNode? node) || node is null) return null;
        if (node is JsonValue value && value.TryGetValue(out string? text)) return text;
        throw new EffectException("invalid-request", $"'{key}' must be a string");
    }

    internal static long RequiredLong(JsonObject o, string key) =>
        OptionalLong(o, key) ?? throw new EffectException("invalid-request", $"'{key}' is required");

    internal static long? OptionalLong(JsonObject o, string key)
    {
        if (!o.TryGetPropertyValue(key, out JsonNode? node) || node is null) return null;
        if (node is JsonValue value)
        {
            if (value.TryGetValue(out long number)) return number;
            if (value.TryGetValue(out int small)) return small;
            if (value.TryGetValue(out double real) && real == Math.Floor(real) && real >= long.MinValue && real <= long.MaxValue)
                return (long)real;
        }
        throw new EffectException("invalid-request", $"'{key}' must be an integer");
    }

    internal static bool? OptionalBool(JsonObject o, string key)
    {
        if (!o.TryGetPropertyValue(key, out JsonNode? node) || node is null) return null;
        if (node is JsonValue value && value.TryGetValue(out bool flag)) return flag;
        throw new EffectException("invalid-request", $"'{key}' must be a boolean");
    }
}
