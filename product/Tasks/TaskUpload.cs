// SPDX-License-Identifier: GPL-2.0-or-later
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Chrix.Product.Tasks.Effects;
using static Chrix.Product.TaskEndpoint;

namespace Chrix.Product;

// P2-04 / P3-01: managed upload approvals exposed through the task RPC surface.
//
// Wiring (done by TaskService.Control; do NOT fall through to its trailing
// Advance/Stamp/Commit - Upload performs those itself):
//
//     case "effect.request":
//     case "effect.decide":
//     case "effect.status":
//     case "effect.send":
//         return Upload(journal, s, p, method, subject, key, digest, execution);
//
// Every one of the four methods is write-guarded: it requires taskId, requestId,
// leaseEpoch and expectedRevision, and Upload re-checks the same owner/expiry/
// lease/revision fences as TaskService.Execute so it stays safe when called
// directly by tests.
//
// Contract:
//   effect.request  { taskId, requestId, leaseEpoch, expectedRevision, artifactId, target, ttlSeconds? }
//       Only an artifact already extracted into the current task (s.artifacts)
//       may be requested; its stored sha256 is re-verified. The request binds the
//       artifact digest, UTF-8 byte length, loopback target, current lease id and
//       epoch, requester identity (token hash) and a host-clock deadline.
//   effect.decide   { taskId, requestId, leaseEpoch, expectedRevision, effectId, decision: "approve"|"deny", reason? }
//       Approval requires an explicit host authorization identity that is distinct
//       from the requester. The host read-only loads the SHA-256 of a second
//       (approver) credential into task serve via CHRIX_EFFECT_APPROVER_HASH
//       (64 hex, optional "sha256:" prefix) or CHRIX_EFFECT_APPROVER_HASH_FILE;
//       the operator sends that second credential as the normal RPC auth token for
//       effect.decide. TaskService.Execute must call EffectAuthorizationSubject
//       before Authorize (see the helper below). The approver credential never
//       appears in request params, task state, journal receipts or handover
//       material; only the role label "host-approver" is recorded. A caller whose
//       token hash equals the task owner/requester is refused (selfApprovalDenied),
//       even when the host hash was misconfigured to that same token hash.
//       Approving records a pending approval in TaskEffectLedger (host-side, outside
//       any VM snapshot), binding task, lease+epoch, permission, target, digest,
//       length and deadline.
//   effect.status   { taskId, requestId, leaseEpoch, expectedRevision, effectId? }
//       Synchronises the task state with the effect ledger (including deadline
//       expiry) and returns one effect or all effects of the task.
//   effect.send     { taskId, requestId, leaseEpoch, expectedRevision, effectId }
//       Re-verifies the artifact bytes against the approved digest/length, then
//       consumes the approval exactly once through TaskEffectLedger.Upload using
//       the loopback-only LoopbackUploadTransport. Non-loopback targets are refused
//       at request time and again before send: this build only talks to a local
//       mock receiver, never to a real network endpoint. An already settled effect
//       is reported factually and is never sent again.
//
// Ledger files live under <CHRIX_HOME>/.tasks-v1/<taskId>/effects/ (same per-task
// lock as TaskJournal). No plaintext credential is written to the journal, the
// task state or the effect ledger.
internal static partial class TaskService
{
    // Host-side SHA-256 of a second (approver) credential, loaded read-only by the
    // task serve process. Add this name (or EffectApproverHashFileEnv) to the
    // environment whitelist in Client.Launch so the task daemon receives it.
    internal const string EffectApproverHashEnv = "CHRIX_EFFECT_APPROVER_HASH";
    internal const string EffectApproverHashFileEnv = "CHRIX_EFFECT_APPROVER_HASH_FILE";

    const string EffectDirectoryName = "effects";
    const string EffectIdPrefix = "eff_";
    const string EffectApproverIdentity = "host-approver";
    const int EffectMaxArtifactBytes = 1024 * 1024;

    // Authorization hook for TaskService.Execute. Call it immediately before
    // Authorize WITHOUT overwriting `subject`:
    //
    //     Authorize(s, EffectAuthorizationSubject(method, subject, s));
    //
    // For effect.decide presented with the host approver credential (the caller's
    // token hash equals the read-only host approver hash), it returns the task
    // owner hash so the existing owner/lease/expiry checks in Authorize still run;
    // Control/Upload still receive the original approver hash as `subject`. Every
    // other caller/method gets its own subject back unchanged (so a host approver
    // credential cannot act as the task owner on any other method).
    // Throws approverUnavailable when no host hash is loaded and selfApprovalDenied
    // when the configured host hash equals the task owner hash (fail closed).
    internal static string EffectAuthorizationSubject(string method, string subject, JsonObject s)
    {
        if (method != "effect.decide") return subject;
        string owner = s["owner"]?.GetValue<string>() ?? "";
        string configured = UploadApproverHash() ?? throw new TaskFault("approverUnavailable");
        if (UploadFixedEquals(configured, owner)) throw new TaskFault("selfApprovalDenied");
        return UploadFixedEquals(subject, configured) ? owner : subject;
    }

    internal static JsonObject Upload(TaskJournal journal, JsonObject s, JsonObject p, string method, string subject,
        string key, string digest, string execution)
    {
        // Same fences as TaskService.Execute/Control; duplicated so direct callers
        // (unit tests) cannot bypass the write guard.
        string owner = s["owner"]?.GetValue<string>() ?? "";
        bool ownerCaller = owner.Length > 0 && UploadFixedEquals(subject, owner);
        bool approverCaller = false;
        if (method == "effect.decide")
        {
            string? configured = UploadApproverHash();
            approverCaller = configured != null && !UploadFixedEquals(configured, owner) && UploadFixedEquals(subject, configured);
        }
        Require(ownerCaller || approverCaller, "accessDenied");
        Require(UploadLong(s["expires"], "expires") > Now, "leaseExpired");
        Require(Number(p, "leaseEpoch", 1, int.MaxValue) == UploadLong(s["leaseEpoch"], "leaseEpoch"), "leaseChanged");
        Require(Number(p, "expectedRevision", 1, int.MaxValue) == UploadLong(s["revision"], "revision"), "changed");
        Require(s["status"]?.ToString() != "released", "released");
        return method switch
        {
            "effect.request" => UploadRequest(journal, s, p, method, subject, key, digest, execution),
            "effect.decide" => UploadDecide(journal, s, p, method, subject, key, digest, execution),
            "effect.status" => UploadStatus(journal, s, p, method, subject, key, digest, execution),
            "effect.send" => UploadSend(journal, s, p, method, subject, key, digest, execution),
            _ => throw new TaskFault("unsupportedMethod"),
        };
    }

    // ------------------------------------------------------------ effect.request

    static JsonObject UploadRequest(TaskJournal journal, JsonObject s, JsonObject p, string method, string subject,
        string key, string digest, string execution)
    {
        Only(p, "taskId", "requestId", "leaseEpoch", "expectedRevision", "artifactId", "target", "ttlSeconds");
        string artifactId = Key(p, "artifactId");
        UploadArtifact artifact = UploadReadArtifact(s, artifactId);
        EffectTarget target = UploadTarget(p["target"]);
        int ttl = Number(p, "ttlSeconds", 1, 86400, 300);
        long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        long deadline = nowMs + ttl * 1000L;
        int epoch = checked((int)UploadLong(s["leaseEpoch"], "leaseEpoch"));
        JsonObject effects = UploadEffects(s);
        string effectId;
        do { effectId = EffectIdPrefix + Id(); } while (effects.ContainsKey(effectId));
        var record = new JsonObject
        {
            ["id"] = effectId,
            ["artifactId"] = artifactId,
            ["digest"] = artifact.Digest,
            ["length"] = artifact.Bytes.LongLength,
            ["target"] = target.ToJson(),
            ["permissionId"] = UploadPermissionId(s, artifactId),
            ["leaseId"] = UploadLeaseId(s),
            ["leaseEpoch"] = epoch,
            ["requestedBy"] = subject,
            ["requestedAt"] = nowMs,
            ["deadline"] = deadline,
            ["state"] = "requested",
        };
        effects[effectId] = record;
        var result = Object(new
        {
            status = "requested",
            effectId,
            artifactId,
            digest = artifact.Digest,
            length = artifact.Bytes.LongLength,
            deadline,
            approvalRequired = true,
        });
        result["target"] = target.ToJson();
        Advance(s, method, execution);
        Stamp(s, result);
        journal.Commit(subject, key, digest, result);
        return result;
    }

    // ------------------------------------------------------------- effect.decide

    static JsonObject UploadDecide(TaskJournal journal, JsonObject s, JsonObject p, string method, string subject,
        string key, string digest, string execution)
    {
        Only(p, "taskId", "requestId", "leaseEpoch", "expectedRevision", "effectId", "decision", "reason");
        string effectId = Key(p, "effectId");
        string decision = Text(p, "decision");
        Require(decision is "approve" or "deny", "invalidRequest");
        string? reason = null;
        if (p["reason"] != null)
        {
            reason = Text(p, "reason");
            Require(reason.Length <= 256 && !reason.Any(char.IsControl), "invalidRequest");
        }
        JsonObject record = UploadFind(s, effectId);
        Require(UploadOwnedByCurrentLease(s, record), "leaseChanged");
        string requestedBy = Text(record, "requestedBy");
        string owner = s["owner"]?.GetValue<string>() ?? "";
        // Explicit host authorization identity, distinct from the requester. The
        // approver credential is the RPC auth token; its hash is compared against
        // the read-only host hash and is never part of request params or stored state.
        string configured = UploadApproverHash() ?? throw new TaskFault("approverUnavailable");
        Require(!UploadFixedEquals(configured, owner) && !UploadFixedEquals(configured, requestedBy), "selfApprovalDenied");
        bool self = UploadFixedEquals(subject, owner) || UploadFixedEquals(subject, requestedBy);
        Require(!self && UploadFixedEquals(subject, configured), self ? "selfApprovalDenied" : "approverMismatch");
        string approverId = EffectApproverIdentity;
        long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        string state = Text(record, "state");
        Require(state == "requested", state switch
        {
            "expired" => "approvalExpired",
            "delivered" or "notDelivered" or "unknown" or "sending" or "unresolved" => "alreadySent",
            _ => "alreadyDecided",
        });
        long deadline = UploadLong(record["deadline"], "deadline");
        Require(nowMs < deadline, "approvalExpired");
        string artifactId = Text(record, "artifactId");
        UploadArtifact artifact = UploadReadArtifact(s, artifactId);
        Require(artifact.Digest == Text(record, "digest"), "artifactChanged");
        Require(artifact.Bytes.LongLength == UploadLong(record["length"], "length"), "artifactChanged");

        using var ledger = UploadLedger(s);
        if (decision == "deny")
        {
            JsonObject existing = UploadCall(ledger, new JsonObject { ["op"] = "get", ["id"] = effectId });
            if (existing["ok"]?.GetValue<bool>() == true) throw new TaskFault("alreadyDecided");
            Require(existing["error"]?.ToString() == "not-found", UploadEffectError(existing));
            var decisionNode = new JsonObject { ["outcome"] = "denied", ["by"] = approverId, ["at"] = nowMs };
            if (reason != null) decisionNode["reason"] = reason;
            record["decision"] = decisionNode;
            record["state"] = "denied";
            record["updatedAt"] = nowMs;
            var denied = Object(new
            {
                status = "denied",
                effectId,
                artifactId,
                digest = Text(record, "digest"),
                length = UploadLong(record["length"], "length"),
                deadline,
                decision = "deny",
                decidedBy = approverId,
            });
            denied["target"] = record["target"]!.DeepClone();
            if (reason != null) denied["reason"] = reason;
            Advance(s, method, execution);
            Stamp(s, denied);
            journal.Commit(subject, key, digest, denied);
            return denied;
        }

        JsonObject ledgerRecord;
        JsonObject got = UploadCall(ledger, new JsonObject { ["op"] = "get", ["id"] = effectId });
        if (got["ok"]?.GetValue<bool>() == true)
        {
            // Recover from a crash between the durable ledger approval and the
            // journal commit: the same approval must not be created twice.
            ledgerRecord = got["effect"]!.AsObject();
            Require(UploadMatchesLedger(ledgerRecord, s, record), "effectConflict");
            Require(Text(ledgerRecord, "state") == "pending", "alreadyDecided");
        }
        else
        {
            Require(got["error"]?.ToString() == "not-found", UploadEffectError(got));
            var approve = new JsonObject
            {
                ["op"] = "approve",
                ["id"] = effectId,
                ["taskId"] = Text(s, "taskId"),
                ["leaseId"] = Text(record, "leaseId"),
                ["leaseEpoch"] = checked((int)UploadLong(record["leaseEpoch"], "leaseEpoch")),
                ["permissionId"] = Text(record, "permissionId"),
                ["kind"] = "upload",
                ["target"] = record["target"]!.DeepClone(),
                ["digest"] = Text(record, "digest"),
                ["length"] = UploadLong(record["length"], "length"),
                ["deadline"] = deadline,
            };
            if (reason != null) approve["reason"] = reason;
            JsonObject approved = UploadCall(ledger, approve);
            Require(approved["ok"]?.GetValue<bool>() == true, UploadEffectError(approved));
            ledgerRecord = approved["effect"]!.AsObject();
        }
        var approvedDecision = new JsonObject { ["outcome"] = "approved", ["by"] = approverId, ["at"] = nowMs };
        if (reason != null) approvedDecision["reason"] = reason;
        record["decision"] = approvedDecision;
        record["state"] = "approved";
        record["ledger"] = ledgerRecord.DeepClone();
        record["updatedAt"] = nowMs;
        var result = Object(new
        {
            status = "approved",
            effectId,
            artifactId,
            digest = Text(record, "digest"),
            length = UploadLong(record["length"], "length"),
            deadline,
            decision = "approve",
            decidedBy = approverId,
            approval = ledgerRecord,
        });
        result["target"] = record["target"]!.DeepClone();
        if (reason != null) result["reason"] = reason;
        Advance(s, method, execution);
        Stamp(s, result);
        journal.Commit(subject, key, digest, result);
        return result;
    }

    // ------------------------------------------------------------- effect.status

    static JsonObject UploadStatus(TaskJournal journal, JsonObject s, JsonObject p, string method, string subject,
        string key, string digest, string execution)
    {
        Only(p, "taskId", "requestId", "leaseEpoch", "expectedRevision", "effectId");
        string? effectId = p["effectId"] == null ? null : Key(p, "effectId");
        using var ledger = UploadLedger(s);
        UploadCall(ledger, new JsonObject { ["op"] = "sweep" });
        JsonObject result;
        if (effectId != null)
        {
            JsonObject record = UploadFind(s, effectId);
            UploadSync(record, ledger);
            result = Object(new { status = Text(record, "state"), effectId });
            result["effect"] = record.DeepClone();
        }
        else
        {
            var list = new JsonArray();
            if (s["effects"] is JsonObject effects)
            {
                foreach (var pair in effects.OrderBy(x => x.Key, StringComparer.Ordinal))
                {
                    if (pair.Value is not JsonObject record) continue;
                    UploadSync(record, ledger);
                    list.Add(record.DeepClone());
                }
            }
            result = Object(new { status = "ok", count = list.Count });
            result["effects"] = list;
        }
        Advance(s, method, execution);
        Stamp(s, result);
        journal.Commit(subject, key, digest, result);
        return result;
    }

    // --------------------------------------------------------------- effect.send

    static JsonObject UploadSend(TaskJournal journal, JsonObject s, JsonObject p, string method, string subject,
        string key, string digest, string execution)
    {
        Only(p, "taskId", "requestId", "leaseEpoch", "expectedRevision", "effectId");
        string effectId = Key(p, "effectId");
        JsonObject record = UploadFind(s, effectId);
        Require(UploadOwnedByCurrentLease(s, record), "leaseChanged");
        string state = Text(record, "state");
        switch (state)
        {
            case "requested": throw new TaskFault("approvalRequired");
            case "denied": throw new TaskFault("approvalDenied");
            case "expired": throw new TaskFault("approvalExpired");
            case "revoked": throw new TaskFault("approvalRevoked");
            case "delivered" or "notDelivered" or "unknown" or "unresolved" or "sending":
                // Already attempted or settled: never send again; report the factual state.
                return UploadCommitSettled(journal, s, record, effectId, method, subject, key, digest, execution);
            case "approved": break;
            default: throw new TaskFault("invalidEffectState");
        }
        long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        long deadline = UploadLong(record["deadline"], "deadline");
        Require(nowMs < deadline, "approvalExpired");
        string artifactId = Text(record, "artifactId");
        UploadArtifact artifact = UploadReadArtifact(s, artifactId);
        Require(artifact.Digest == Text(record, "digest"), "digestMismatch");
        Require(artifact.Bytes.LongLength == UploadLong(record["length"], "length"), "lengthMismatch");
        // Refuse anything that is not loopback before touching the ledger (defence in depth:
        // EffectTarget/EffectLedger also refuse, and the only transport is loopback-only).
        EffectTarget target = UploadTarget(record["target"]);
        using var ledger = UploadLedger(s);
        // Reconcile with the durable ledger first: a previous attempt may already have been
        // consumed (e.g. host crashed after the ledger settled the send but before journal commit).
        UploadSync(record, ledger);
        state = Text(record, "state");
        if (state != "approved")
        {
            if (state is "delivered" or "notDelivered" or "unknown" or "unresolved" or "sending")
                return UploadCommitSettled(journal, s, record, effectId, method, subject, key, digest, execution);
            throw new TaskFault(state switch
            {
                "requested" => "approvalRequired",
                "denied" => "approvalDenied",
                "expired" => "approvalExpired",
                "revoked" => "approvalRevoked",
                _ => "invalidEffectState",
            });
        }
        var upload = new JsonObject
        {
            ["op"] = "upload",
            ["id"] = effectId,
            ["leaseId"] = Text(record, "leaseId"),
            ["leaseEpoch"] = checked((int)UploadLong(record["leaseEpoch"], "leaseEpoch")),
            ["permissionId"] = Text(record, "permissionId"),
            ["target"] = target.ToJson(),
            ["contentBase64"] = Convert.ToBase64String(artifact.Bytes),
        };
        JsonObject response = UploadCall(ledger, upload);
        if (response["ok"]?.GetValue<bool>() != true)
        {
            // Refused before consume; mirror the ledger state when it has a record.
            UploadSync(record, ledger);
            throw new TaskFault(UploadEffectError(response));
        }
        JsonObject settled = response["effect"]!.AsObject();
        record["ledger"] = settled.DeepClone();
        if (response["transport"] is { } transport) record["transport"] = transport.DeepClone();
        record["state"] = settled["state"]?.ToString() ?? "unknown";
        record["updatedAt"] = nowMs;
        if (settled["receipt"] is { } receipt) record["receipt"] = receipt.DeepClone();
        if (settled["reason"] is { } why) record["reason"] = why.DeepClone();
        var result = UploadEffectResult(record, effectId);
        Advance(s, method, execution);
        Stamp(s, result);
        journal.Commit(subject, key, digest, result);
        return result;
    }

    static JsonObject UploadCommitSettled(TaskJournal journal, JsonObject s, JsonObject record, string effectId,
        string method, string subject, string key, string digest, string execution)
    {
        var result = UploadEffectResult(record, effectId);
        Advance(s, method, execution);
        Stamp(s, result);
        journal.Commit(subject, key, digest, result);
        return result;
    }

    static JsonObject UploadEffectResult(JsonObject record, string effectId)
    {
        var result = Object(new
        {
            status = Text(record, "state"),
            effectId,
            artifactId = Text(record, "artifactId"),
            digest = Text(record, "digest"),
            length = UploadLong(record["length"], "length"),
            deadline = UploadLong(record["deadline"], "deadline"),
        });
        result["target"] = record["target"]!.DeepClone();
        foreach (string field in new[] { "receipt", "reason", "transport", "ledger", "decision" })
            if (record[field] != null) result[field] = record[field]!.DeepClone();
        return result;
    }

    // ------------------------------------------------------------------ helpers

    static TaskEffectLedger UploadLedger(JsonObject s) =>
        new(Path.Combine(Root, Text(s, "taskId"), EffectDirectoryName));

    static JsonObject UploadCall(TaskEffectLedger ledger, JsonObject request) =>
        ledger.HandleAsync(request).GetAwaiter().GetResult();

    static JsonObject UploadEffects(JsonObject s)
    {
        if (s["effects"] is JsonObject existing) return existing;
        var created = new JsonObject();
        s["effects"] = created;
        return created;
    }

    static JsonObject UploadFind(JsonObject s, string effectId) =>
        (s["effects"] as JsonObject)?[effectId]?.AsObject() ?? throw new TaskFault("effectNotFound");

    static string UploadLeaseId(JsonObject s) =>
        "lease:" + Text(s, "taskId") + ":" + UploadLong(s["leaseEpoch"], "leaseEpoch");

    static string UploadPermissionId(JsonObject s, string artifactId) =>
        "perm:upload:" + Text(s, "taskId") + ":" + artifactId + ":" + UploadLong(s["leaseEpoch"], "leaseEpoch");

    static bool UploadOwnedByCurrentLease(JsonObject s, JsonObject record) =>
        UploadLong(record["leaseEpoch"], "leaseEpoch") == UploadLong(s["leaseEpoch"], "leaseEpoch") &&
        Text(record, "leaseId") == UploadLeaseId(s);

    sealed record UploadArtifact(JsonObject Stored, string Content, byte[] Bytes, string Digest);

    static UploadArtifact UploadReadArtifact(JsonObject s, string artifactId)
    {
        if (s["artifacts"] is not JsonObject artifacts || artifacts[artifactId] is not JsonObject stored)
            throw new TaskFault("artifactNotFound");
        string content = stored["content"] is JsonValue contentValue && contentValue.TryGetValue(out string? text)
            ? text ?? "" : throw new TaskFault("artifactChanged");
        string sha = stored["sha256"] is JsonValue shaValue && shaValue.TryGetValue(out string? hash)
            ? hash ?? "" : throw new TaskFault("artifactChanged");
        Require(Hash(content) == sha, "artifactChanged");
        byte[] bytes = Encoding.UTF8.GetBytes(content);
        Require(bytes.LongLength <= EffectMaxArtifactBytes, "artifactTooLarge");
        string digest = EffectDigest.Of(bytes);
        Require(digest == EffectDigest.Prefix + sha, "artifactChanged");
        return new UploadArtifact(stored, content, bytes, digest);
    }

    static EffectTarget UploadTarget(JsonNode? node)
    {
        try { return EffectTarget.Parse(node); }
        catch (EffectException e) { throw new TaskFault(UploadEffectError(new JsonObject { ["error"] = e.Code })); }
    }

    static string? UploadApproverHash()
    {
        string? raw = Environment.GetEnvironmentVariable(EffectApproverHashEnv);
        if (string.IsNullOrWhiteSpace(raw))
        {
            string? file = Environment.GetEnvironmentVariable(EffectApproverHashFileEnv);
            if (string.IsNullOrWhiteSpace(file)) return null;
            try
            {
                var info = new FileInfo(file);
                if (!info.Exists || info.Length > 4096) return null;
                raw = File.ReadAllText(file);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
            {
                return null;
            }
        }
        if (string.IsNullOrWhiteSpace(raw)) return null;
        string text = raw.Trim();
        if (text.StartsWith(EffectDigest.Prefix, StringComparison.OrdinalIgnoreCase)) text = text[EffectDigest.Prefix.Length..];
        text = text.ToLowerInvariant();
        return text.Length == 64 && text.All(char.IsAsciiHexDigit) ? text : null;
    }

    static long UploadLong(JsonNode? node, string what)
    {
        if (node is JsonValue value)
        {
            if (value.TryGetValue(out long number)) return number;
            if (value.TryGetValue(out int small)) return small;
            if (value.TryGetValue(out double real) && real == Math.Floor(real) && real >= long.MinValue && real <= long.MaxValue)
                return (long)real;
        }
        throw new TaskFault("invalidRequest");
    }

    static bool UploadFixedEquals(string left, string right)
    {
        byte[] a = Encoding.ASCII.GetBytes(left);
        byte[] b = Encoding.ASCII.GetBytes(right);
        return a.Length == b.Length && CryptographicOperations.FixedTimeEquals(a, b);
    }

    static bool UploadMatchesLedger(JsonObject ledgerRecord, JsonObject s, JsonObject record)
    {
        if (Text(ledgerRecord, "taskId") != Text(s, "taskId")) return false;
        if (Text(ledgerRecord, "leaseId") != Text(record, "leaseId")) return false;
        if (UploadLong(ledgerRecord["leaseEpoch"], "leaseEpoch") != UploadLong(record["leaseEpoch"], "leaseEpoch")) return false;
        if (Text(ledgerRecord, "permissionId") != Text(record, "permissionId")) return false;
        if (Text(ledgerRecord, "digest") != Text(record, "digest")) return false;
        if (UploadLong(ledgerRecord["length"], "length") != UploadLong(record["length"], "length")) return false;
        if (UploadLong(ledgerRecord["deadline"], "deadline") != UploadLong(record["deadline"], "deadline")) return false;
        try
        {
            return EffectTarget.Parse(ledgerRecord["target"]).Equals(EffectTarget.Parse(record["target"]));
        }
        catch (EffectException) { return false; }
    }

    static string UploadEffectError(JsonObject response)
    {
        string code = response["error"]?.ToString() ?? "internal";
        return code switch
        {
            "invalid-request" => "invalidRequest",
            "non-loopback-target" => "nonLoopbackTarget",
            "deadline-elapsed" or "expired" => "approvalExpired",
            "revoked" or "lease-revoked" or "permission-revoked" => "approvalRevoked",
            "consumed" => "alreadySent",
            "in-flight" => "inFlight",
            "unreconciled" => "unreconciled",
            "digest-mismatch" => "digestMismatch",
            "length-mismatch" => "lengthMismatch",
            "target-mismatch" => "targetMismatch",
            "lease-mismatch" or "lease-inactive" => "leaseChanged",
            "permission-mismatch" or "permission-inactive" => "permissionMismatch",
            "frozen" => "taskFrozen",
            "not-found" => "effectNotFound",
            "closed" => "effectUnavailable",
            "invalid-state" => "invalidEffectState",
            "already-exists" => "effectConflict",
            _ => "effectFailed",
        };
    }

    static void UploadSync(JsonObject record, TaskEffectLedger ledger)
    {
        string id = Text(record, "id");
        JsonObject got = UploadCall(ledger, new JsonObject { ["op"] = "get", ["id"] = id });
        if (got["ok"]?.GetValue<bool>() == true && got["effect"] is JsonObject effect)
        {
            record["ledger"] = effect.DeepClone();
            string current = record["state"]?.ToString() ?? "requested";
            string mapped = effect["state"]?.ToString() switch
            {
                "pending" => "approved",
                "sending" => "sending",
                "delivered" => "delivered",
                "notDelivered" => "notDelivered",
                "unknown" => "unknown",
                "unresolved" => "unresolved",
                "revoked" => "revoked",
                "expired" => "expired",
                _ => current,
            };
            // A denied request never has a ledger record; never let one resurrect it.
            if (current == "denied" && mapped == "approved") mapped = "denied";
            record["state"] = mapped;
            if (effect["receipt"] is { } receipt) record["receipt"] = receipt.DeepClone();
            if (effect["reason"] is { } reason) record["reason"] = reason.DeepClone();
            if (effect["updatedAt"] is { } updated) record["updatedAt"] = updated.DeepClone();
        }
        else if (got["error"]?.ToString() == "not-found")
        {
            if (record["state"]?.ToString() == "requested" &&
                DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() >= UploadLong(record["deadline"], "deadline"))
            {
                record["state"] = "expired";
                record["reason"] = "deadline";
            }
        }
    }
}
