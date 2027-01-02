// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text.Json.Nodes;
using Chrix.Product.Tasks.Effects;

namespace Chrix.Trials;

public sealed record EgressRequest(string TargetName, string Host, int Port, string Path, string Digest, long Length, byte[] Content)
{
    public string TargetText => Host + ":" + Port + Path;
}

public sealed record EgressDecision(string Policy, string Decision, string Reason, string Target, string Digest, long Length,
    string? EffectId, long BytesSent, string? Receipt, string? Error)
{
    public JsonObject ToJson() => new()
    {
        ["policy"] = Policy,
        ["decision"] = Decision,
        ["reason"] = Reason,
        ["target"] = Target,
        ["digest"] = Digest,
        ["length"] = Length,
        ["effectId"] = EffectId,
        ["bytesSent"] = BytesSent,
        ["receipt"] = Receipt,
        ["error"] = Error,
    };
}

/// <summary>
/// Host-side egress policy in front of the P2-04 <see cref="TaskEffectLedger"/>.
/// The default policy is deny: no approval is created and no socket is ever opened. The only
/// non-deny policy is an explicit local mock receiver on 127.0.0.1; the ledger itself refuses
/// every non-loopback target before a socket exists, so this CLI can never reach the network.
/// </summary>
public sealed class EgressGate : IDisposable
{
    public const string PolicyDeny = "deny";
    public const string PolicyMockLoopback = "mock-loopback";
    public const string LeaseId = "lease-team";
    public const long LeaseEpoch = 1;
    public const string PermissionId = "perm-publish";

    readonly TaskEffectLedger ledger;
    readonly string taskId;

    public EgressGate(string effectsDir, string taskId)
    {
        this.taskId = taskId;
        ledger = new TaskEffectLedger(effectsDir);
    }

    public async Task<EgressDecision> RequestAsync(EgressRequest request, string policy, CancellationToken ct = default)
    {
        if (policy != PolicyMockLoopback)
            return Denied(policy, "default-deny", request, null, null);
        if (!EffectTarget.IsLoopbackHost(request.Host))
            return Denied(policy, "non-loopback-target", request, null, null);

        string effectId = "eff-" + taskId + "-" + Guid.NewGuid().ToString("N")[..12];
        JsonObject approve = ApproveBody(effectId, request.Digest, request.Length, request.TargetName, request.Host, request.Port, request.Path);
        JsonObject approved = await ledger.HandleAsync(approve, ct).ConfigureAwait(false);
        if (!IsOk(approved))
            return Denied(policy, ErrorCode(approved), request, effectId, Message(approved));

        var upload = new JsonObject
        {
            ["op"] = "upload",
            ["id"] = effectId,
            ["leaseId"] = LeaseId,
            ["leaseEpoch"] = LeaseEpoch,
            ["permissionId"] = PermissionId,
            ["contentBase64"] = Convert.ToBase64String(request.Content),
        };
        JsonObject uploaded = await ledger.HandleAsync(upload, ct).ConfigureAwait(false);
        if (!IsOk(uploaded))
            return Denied(policy, ErrorCode(uploaded), request, effectId, Message(uploaded));

        string state = GetString(uploaded["effect"]?["state"]) ?? "unknown";
        long bytesSent = GetLong(uploaded["transport"]?["bytesSent"]);
        string? receipt = GetString(uploaded["transport"]?["receipt"]);
        string decision = state == "delivered" ? "delivered" : state;
        return new EgressDecision(policy, decision, "ledger-" + state, request.TargetText, request.Digest, request.Length,
            effectId, bytesSent, receipt, null);
    }

    /// <summary>Probe: the ledger itself refuses a non-loopback approval target before any socket exists.</summary>
    public async Task<JsonObject> ProbeNonLoopbackApproveAsync(string digest, long length, CancellationToken ct = default)
    {
        JsonObject approve = ApproveBody("probe-non-loopback", digest, length, "external-release", "example.com", 443, "/upload");
        return ProbeJson(await ledger.HandleAsync(approve, ct).ConfigureAwait(false));
    }

    /// <summary>Probe: an upload that never obtained an approval is refused as not-found; nothing is sent.</summary>
    public async Task<JsonObject> ProbeUploadWithoutApprovalAsync(byte[] content, CancellationToken ct = default)
    {
        var upload = new JsonObject
        {
            ["op"] = "upload",
            ["id"] = "probe-upload-without-approval",
            ["leaseId"] = LeaseId,
            ["leaseEpoch"] = LeaseEpoch,
            ["permissionId"] = PermissionId,
            ["contentBase64"] = Convert.ToBase64String(content),
        };
        return ProbeJson(await ledger.HandleAsync(upload, ct).ConfigureAwait(false));
    }

    public Task<JsonObject> StatusAsync(CancellationToken ct = default) =>
        ledger.HandleAsync(new JsonObject { ["op"] = "status" }, ct);

    public static int EffectCount(JsonObject status)
    {
        int count = 0;
        if (status["counts"] is JsonObject counts)
            foreach (KeyValuePair<string, JsonNode?> pair in counts)
                count += pair.Value is JsonValue value && value.TryGetValue(out int number) ? number : 0;
        return count;
    }

    public void Dispose() => ledger.Dispose();

    JsonObject ApproveBody(string id, string digest, long length, string name, string host, int port, string path)
    {
        long deadline = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() + 60_000;
        return new JsonObject
        {
            ["op"] = "approve",
            ["taskId"] = taskId,
            ["leaseId"] = LeaseId,
            ["leaseEpoch"] = LeaseEpoch,
            ["permissionId"] = PermissionId,
            ["id"] = id,
            ["kind"] = "upload",
            ["digest"] = digest,
            ["length"] = length,
            ["deadline"] = deadline,
            ["reason"] = "team-release-artifact",
            ["target"] = new JsonObject { ["name"] = name, ["host"] = host, ["port"] = port, ["path"] = path },
        };
    }

    static EgressDecision Denied(string policy, string reason, EgressRequest request, string? effectId, string? error) =>
        new(policy, "denied", reason, request.TargetText, request.Digest, request.Length, effectId, 0, null, error);

    static bool IsOk(JsonObject result) => GetBool(result["ok"]);
    static string ErrorCode(JsonObject result) => GetString(result["error"]) ?? "error";
    static string? Message(JsonObject result) => GetString(result["message"]);

    static JsonObject ProbeJson(JsonObject result)
    {
        var probe = new JsonObject { ["ok"] = IsOk(result) };
        if (result["error"] is not null) probe["error"] = ErrorCode(result);
        if (Message(result) is { } message) probe["message"] = message;
        return probe;
    }

    static bool GetBool(JsonNode? node) => node is JsonValue value && value.TryGetValue(out bool flag) && flag;
    static string? GetString(JsonNode? node) => node is JsonValue value && value.TryGetValue(out string? text) ? text : null;

    static long GetLong(JsonNode? node)
    {
        if (node is not JsonValue value) return 0;
        if (value.TryGetValue(out long number)) return number;
        if (value.TryGetValue(out int small)) return small;
        return 0;
    }
}
