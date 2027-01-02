// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text.Json.Nodes;

namespace Chrix.Product.Tasks.Effects;

internal sealed class EffectRecord
{
    public string Id = "", TaskId = "", LeaseId = "", PermissionId = "", Kind = "upload", Digest = "";
    public long LeaseEpoch, Length, IssuedAt, Deadline, UpdatedAt;
    public EffectTarget Target = new("", "", 0, "/");
    public EffectState State;
    public int Revision = 1, Attempts;
    public long? StartedAt, SettledAt, UnknownAt, ReconciledAt, RevokedAt;
    public long BytesSent;
    public string? Reason, Receipt, Evidence, RevokeReason, RevokeScope;

    public EffectRecord Clone() => (EffectRecord)MemberwiseClone();

    public void Restore(EffectRecord o)
    {
        Id = o.Id; TaskId = o.TaskId; LeaseId = o.LeaseId; LeaseEpoch = o.LeaseEpoch; PermissionId = o.PermissionId;
        Kind = o.Kind; Target = o.Target; Digest = o.Digest; Length = o.Length; State = o.State; Revision = o.Revision;
        IssuedAt = o.IssuedAt; Deadline = o.Deadline; UpdatedAt = o.UpdatedAt; Attempts = o.Attempts; StartedAt = o.StartedAt;
        SettledAt = o.SettledAt; UnknownAt = o.UnknownAt; ReconciledAt = o.ReconciledAt; RevokedAt = o.RevokedAt;
        BytesSent = o.BytesSent; Reason = o.Reason; Receipt = o.Receipt; Evidence = o.Evidence; RevokeReason = o.RevokeReason;
        RevokeScope = o.RevokeScope;
    }

    public JsonObject ToJson()
    {
        var o = new JsonObject
        {
            ["id"] = Id, ["taskId"] = TaskId, ["leaseId"] = LeaseId, ["leaseEpoch"] = LeaseEpoch,
            ["permissionId"] = PermissionId, ["kind"] = Kind, ["target"] = Target.ToJson(), ["digest"] = Digest,
            ["length"] = Length, ["state"] = Name(State), ["revision"] = Revision, ["issuedAt"] = IssuedAt,
            ["deadline"] = Deadline, ["updatedAt"] = UpdatedAt,
        };
        if (Attempts != 0) o["attempts"] = Attempts;
        if (StartedAt is long started) o["startedAt"] = started;
        if (SettledAt is long settled) o["settledAt"] = settled;
        if (UnknownAt is long unknown) o["unknownAt"] = unknown;
        if (ReconciledAt is long reconciled) o["reconciledAt"] = reconciled;
        if (RevokedAt is long revoked) o["revokedAt"] = revoked;
        if (BytesSent != 0) o["bytesSent"] = BytesSent;
        if (Reason != null) o["reason"] = Reason;
        if (Receipt != null) o["receipt"] = Receipt;
        if (Evidence != null) o["evidence"] = Evidence;
        if (RevokeReason != null) o["revokeReason"] = RevokeReason;
        if (RevokeScope != null) o["revokeScope"] = RevokeScope;
        return o;
    }

    public static EffectRecord FromJson(JsonObject o)
    {
        var target = o["target"] is JsonObject t ? EffectTarget.Parse(t) : throw new EffectException("invalid-request", "record target missing");
        string digest = EffectDigest.Normalize(JsonText.Required(o, "digest"));
        return new EffectRecord
        {
            Id = JsonText.Required(o, "id"), TaskId = JsonText.Required(o, "taskId"), LeaseId = JsonText.Required(o, "leaseId"),
            LeaseEpoch = JsonText.OptionalLong(o, "leaseEpoch") ?? 0, PermissionId = JsonText.Required(o, "permissionId"),
            Kind = JsonText.Optional(o, "kind") ?? "upload", Target = target, Digest = digest,
            Length = JsonText.OptionalLong(o, "length") ?? 0, State = ParseState(JsonText.Optional(o, "state") ?? "pending"),
            Revision = checked((int)(JsonText.OptionalLong(o, "revision") ?? 1)),
            IssuedAt = JsonText.OptionalLong(o, "issuedAt") ?? 0, Deadline = JsonText.OptionalLong(o, "deadline") ?? 0,
            UpdatedAt = JsonText.OptionalLong(o, "updatedAt") ?? 0,
            Attempts = checked((int)(JsonText.OptionalLong(o, "attempts") ?? 0)),
            StartedAt = JsonText.OptionalLong(o, "startedAt"), SettledAt = JsonText.OptionalLong(o, "settledAt"),
            UnknownAt = JsonText.OptionalLong(o, "unknownAt"), ReconciledAt = JsonText.OptionalLong(o, "reconciledAt"),
            RevokedAt = JsonText.OptionalLong(o, "revokedAt"), BytesSent = JsonText.OptionalLong(o, "bytesSent") ?? 0,
            Reason = JsonText.Optional(o, "reason"), Receipt = JsonText.Optional(o, "receipt"),
            Evidence = JsonText.Optional(o, "evidence"), RevokeReason = JsonText.Optional(o, "revokeReason"),
            RevokeScope = JsonText.Optional(o, "revokeScope"),
        };
    }

    public static string Name(EffectState state) => state switch
    {
        EffectState.Pending => "pending",
        EffectState.Sending => "sending",
        EffectState.Delivered => "delivered",
        EffectState.NotDelivered => "notDelivered",
        EffectState.Unknown => "unknown",
        EffectState.Unresolved => "unresolved",
        EffectState.Revoked => "revoked",
        EffectState.Expired => "expired",
        _ => throw new EffectException("invalid-request", $"unknown state {state}"),
    };

    public static EffectState ParseState(string name) => name switch
    {
        "pending" => EffectState.Pending,
        "sending" => EffectState.Sending,
        "delivered" => EffectState.Delivered,
        "notDelivered" => EffectState.NotDelivered,
        "unknown" => EffectState.Unknown,
        "unresolved" => EffectState.Unresolved,
        "revoked" => EffectState.Revoked,
        "expired" => EffectState.Expired,
        _ => throw new EffectException("invalid-request", $"unknown effect state '{name}'"),
    };
}
