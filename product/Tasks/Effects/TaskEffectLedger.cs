// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Chrix.Product.Tasks.Effects;

// P2-04 managed upload approvals (host-side, persisted outside the machine) and
// P3-01 task freeze / snapshot barrier / failure unfreeze primitives.
//
// Every operation is a JsonObject in and a JsonObject out:
//   approve, upload, get, list, revoke, confirm, reconcile, disconnect, sweep,
//   freeze, unfreeze, snapshot.begin, snapshot.commit, snapshot.abort, status, compact.
//
// Result envelope: {"ok":true, ...} or {"ok":false,"error":"<code>","message":"..."}.
//
// Guarantees:
//  * An approval binds taskId, leaseId (+epoch), permissionId, target, content
//    digest, length and a host-clock deadline. Any mismatch is refused before
//    the approval is touched.
//  * Upload consumes an approval exactly once. The "sending" transition is
//    journaled and fsynced BEFORE the transport is called, so a crash or a
//    guest rollback/fork can never replay a consumed approval.
//  * Revocation is durable and wins against pending approvals; an in-flight
//    send is cancelled and its factual outcome (delivered / notDelivered /
//    unknown) is still recorded, never rewritten.
//  * Disconnects and host restarts turn in-flight sends into "unknown". An
//    unknown send can only be settled by confirm/reconcile; it is never retried.
//  * Freezing a task stops new approvals and consumes, but lets existing
//    effects settle. snapshot.begin refuses while a send is in flight or
//    unreconciled; snapshot.abort/commit release only their own holder, so a
//    failed snapshot cannot unfreeze an unrelated holder.
public sealed class TaskEffectLedger : IDisposable
{
    readonly object gate = new();
    readonly TimeProvider time;
    readonly IEffectTransport transport;
    readonly IEffectAuthority? authority;
    readonly EffectStore store;
    readonly Dictionary<string, EffectRecord> records = new(StringComparer.Ordinal);
    readonly Dictionary<string, ScopeRevocation> revokedLeases = new(StringComparer.Ordinal);
    readonly Dictionary<string, ScopeRevocation> revokedPermissions = new(StringComparer.Ordinal);
    readonly Dictionary<string, CancellationTokenSource> inFlight = new(StringComparer.Ordinal);
    readonly Dictionary<string, TaskFreeze> freezes = new(StringComparer.Ordinal);
    bool disposed;

    sealed class TaskFreeze
    {
        public Dictionary<string, string?> Holders { get; } = new(StringComparer.Ordinal);
    }

    sealed record ScopeRevocation(long At, string? Reason);

    public TaskEffectLedger(string directory, TimeProvider? time = null, IEffectTransport? transport = null,
        IEffectAuthority? authority = null)
    {
        this.time = time ?? TimeProvider.System;
        this.transport = transport ?? new LoopbackUploadTransport();
        this.authority = authority;
        store = new EffectStore(directory);
        if (store.Snapshot is { } snapshot) ApplySnapshot(snapshot);
        foreach (JsonObject body in store.Replay) ApplyEvent(body);
        // A "sending" record found on disk means the host died between the
        // durable consume and a recorded outcome. The bytes may or may not have
        // reached the receiver, so it becomes unknown and needs reconciliation.
        long now = NowMs();
        foreach (EffectRecord rec in records.Values.Where(r => r.State == EffectState.Sending).OrderBy(r => r.Id, StringComparer.Ordinal))
        {
            rec.State = EffectState.Unknown;
            rec.UnknownAt = now;
            rec.Reason = "host-restarted";
            rec.Revision++;
            rec.UpdatedAt = now;
            store.Append(EffectBody(rec));
        }
    }

    public async Task<JsonObject> HandleAsync(JsonObject request, CancellationToken cancel = default)
    {
        try
        {
            if (request is null) throw new EffectException("invalid-request", "request must be a JSON object");
            string op = JsonText.Required(request, "op");
            return op switch
            {
                "approve" => Approve(request),
                "upload" => await UploadAsync(request, cancel).ConfigureAwait(false),
                "get" => Get(request),
                "list" => List(request),
                "revoke" => Revoke(request),
                "confirm" => Confirm(request),
                "reconcile" => Reconcile(request),
                "disconnect" => Disconnect(request),
                "sweep" => Sweep(request),
                "freeze" => Freeze(request),
                "unfreeze" => Unfreeze(request),
                "snapshot.begin" => SnapshotBegin(request),
                "snapshot.commit" => SnapshotRelease(request, "commit"),
                "snapshot.abort" => SnapshotRelease(request, "abort"),
                "status" => Status(request),
                "compact" => Compact(),
                _ => throw new EffectException("unknown-op", $"unknown op '{op}'"),
            };
        }
        catch (EffectException e) { return Fail(e.Code, e.Message, e.Extra); }
        catch (JsonException e) { return Fail("invalid-request", e.Message); }
        catch (Exception e) { return Fail("internal", e.GetType().Name + ": " + e.Message); }
    }

    // ---------------------------------------------------------------- approve

    JsonObject Approve(JsonObject req)
    {
        string taskId = JsonText.Required(req, "taskId");
        string leaseId = JsonText.Required(req, "leaseId");
        string permissionId = JsonText.Required(req, "permissionId");
        string kind = JsonText.Optional(req, "kind") ?? "upload";
        if (kind != "upload") throw new EffectException("invalid-request", "only kind 'upload' is supported");
        long leaseEpoch = JsonText.OptionalLong(req, "leaseEpoch") ?? 0;
        string digest = EffectDigest.Normalize(JsonText.Required(req, "digest"));
        long length = JsonText.RequiredLong(req, "length");
        if (length < 0) throw new EffectException("invalid-request", "'length' must be non-negative");
        long deadline = JsonText.RequiredLong(req, "deadline");
        EffectTarget target = EffectTarget.Parse(req["target"]);
        string? id = JsonText.Optional(req, "id");
        if (id != null) ValidateId(id); else id = "eff_" + Guid.NewGuid().ToString("N");
        string? reason = JsonText.Optional(req, "reason");
        long now = NowMs();
        if (deadline <= now) throw new EffectException("deadline-elapsed", "approval deadline must be in the future");
        lock (gate)
        {
            EnsureOpen();
            if (records.ContainsKey(id)) throw new EffectException("already-exists", $"effect '{id}' already exists");
            if (IsFrozen(taskId)) throw new EffectException("frozen", $"task '{taskId}' is frozen", new JsonObject { ["taskId"] = taskId });
            if (revokedLeases.ContainsKey(leaseId)) throw new EffectException("lease-revoked", $"lease '{leaseId}' was revoked");
            if (revokedPermissions.ContainsKey(permissionId)) throw new EffectException("permission-revoked", $"permission '{permissionId}' was revoked");
            if (authority != null && !authority.LeaseActive(taskId, leaseId, leaseEpoch))
                throw new EffectException("lease-inactive", $"lease '{leaseId}' is not active");
            if (authority != null && !authority.PermissionActive(taskId, permissionId))
                throw new EffectException("permission-inactive", $"permission '{permissionId}' is not active");
            var rec = new EffectRecord
            {
                Id = id, TaskId = taskId, LeaseId = leaseId, LeaseEpoch = leaseEpoch, PermissionId = permissionId, Kind = kind,
                Target = target, Digest = digest, Length = length, State = EffectState.Pending, Revision = 1,
                IssuedAt = now, Deadline = deadline, UpdatedAt = now, Reason = reason,
            };
            store.Append(EffectBody(rec)); // durable before the approval is visible
            records[id] = rec;
            return Ok(new JsonObject { ["effect"] = rec.ToJson() });
        }
    }

    // ----------------------------------------------------------------- upload

    async Task<JsonObject> UploadAsync(JsonObject req, CancellationToken cancel)
    {
        string id = JsonText.Required(req, "id");
        string leaseId = JsonText.Required(req, "leaseId");
        string permissionId = JsonText.Required(req, "permissionId");
        long? epoch = JsonText.OptionalLong(req, "leaseEpoch");
        EffectTarget? presentedTarget = req["target"] is JsonObject targetNode ? EffectTarget.Parse(targetNode) : null;
        string encoded = JsonText.Required(req, "contentBase64");
        byte[] content;
        try { content = Convert.FromBase64String(encoded); }
        catch (FormatException) { throw new EffectException("invalid-request", "'contentBase64' is not valid base64"); }
        string actualDigest = EffectDigest.Of(content);
        if (cancel.IsCancellationRequested) throw new EffectException("cancelled", "upload cancelled before consume");

        EffectRecord rec;
        CancellationTokenSource cts;
        EffectSendRequest send;
        lock (gate)
        {
            EnsureOpen();
            if (!records.TryGetValue(id, out EffectRecord? found)) throw new EffectException("not-found", $"no effect '{id}'");
            rec = found;
            if (rec.State != EffectState.Pending) throw NotConsumable(rec);
            long now = NowMs();
            if (now >= rec.Deadline)
            {
                Mutate(rec, r => { r.State = EffectState.Expired; r.SettledAt = now; r.Reason = "deadline"; });
                throw new EffectException("expired", "approval deadline elapsed", new JsonObject { ["id"] = rec.Id, ["state"] = "expired" });
            }
            if (revokedLeases.ContainsKey(rec.LeaseId))
            {
                Mutate(rec, r => { r.State = EffectState.Revoked; r.RevokedAt = now; r.SettledAt = now; r.RevokeReason = "lease-revoked"; r.RevokeScope = "lease"; });
                throw new EffectException("lease-revoked", $"lease '{rec.LeaseId}' was revoked", new JsonObject { ["id"] = rec.Id, ["state"] = "revoked" });
            }
            if (revokedPermissions.ContainsKey(rec.PermissionId))
            {
                Mutate(rec, r => { r.State = EffectState.Revoked; r.RevokedAt = now; r.SettledAt = now; r.RevokeReason = "permission-revoked"; r.RevokeScope = "permission"; });
                throw new EffectException("permission-revoked", $"permission '{rec.PermissionId}' was revoked", new JsonObject { ["id"] = rec.Id, ["state"] = "revoked" });
            }
            if (IsFrozen(rec.TaskId)) throw new EffectException("frozen", $"task '{rec.TaskId}' is frozen", new JsonObject { ["taskId"] = rec.TaskId });
            if (authority != null && !authority.LeaseActive(rec.TaskId, rec.LeaseId, rec.LeaseEpoch))
                throw new EffectException("lease-inactive", $"lease '{rec.LeaseId}' is not active");
            if (authority != null && !authority.PermissionActive(rec.TaskId, rec.PermissionId))
                throw new EffectException("permission-inactive", $"permission '{rec.PermissionId}' is not active");
            if (!string.Equals(rec.LeaseId, leaseId, StringComparison.Ordinal))
                throw new EffectException("lease-mismatch", $"approval is bound to lease '{rec.LeaseId}'");
            if (epoch is long presentedEpoch && presentedEpoch != rec.LeaseEpoch)
                throw new EffectException("lease-mismatch", $"approval is bound to lease epoch {rec.LeaseEpoch}");
            if (!string.Equals(rec.PermissionId, permissionId, StringComparison.Ordinal))
                throw new EffectException("permission-mismatch", $"approval is bound to permission '{rec.PermissionId}'");
            if (presentedTarget != null && !presentedTarget.Equals(rec.Target))
                throw new EffectException("target-mismatch", $"approval is bound to target {rec.Target.Describe()}");
            if (content.LongLength != rec.Length)
                throw new EffectException("length-mismatch", $"content length {content.LongLength} does not match bound length {rec.Length}");
            if (!string.Equals(actualDigest, rec.Digest, StringComparison.Ordinal))
                throw new EffectException("digest-mismatch", "content digest does not match the approved digest");

            cts = CancellationTokenSource.CreateLinkedTokenSource(cancel);
            try
            {
                // Single-use consume: durable BEFORE any byte may leave the host.
                Mutate(rec, r => { r.State = EffectState.Sending; r.StartedAt = now; r.Attempts = 1; r.Reason = null; });
                long remaining = rec.Deadline - now;
                if (remaining <= int.MaxValue) cts.CancelAfter(TimeSpan.FromMilliseconds(Math.Max(1, remaining)));
                send = new EffectSendRequest(rec.Id, rec.TaskId, rec.LeaseId, rec.LeaseEpoch, rec.PermissionId, rec.Target,
                    rec.Digest, rec.Length, content, rec.Deadline);
                inFlight[id] = cts;
            }
            catch
            {
                cts.Dispose();
                throw;
            }
        }

        EffectSendResult result;
        try
        {
            result = await transport.SendAsync(send, cts.Token).ConfigureAwait(false)
                ?? EffectSendResult.Unknown("transport returned null");
        }
        catch (OperationCanceledException) { result = EffectSendResult.Unknown("cancelled"); }
        catch (Exception e) { result = EffectSendResult.Unknown("transport-error: " + e.GetType().Name); }

        lock (gate)
        {
            if (inFlight.Remove(id, out CancellationTokenSource? owned)) owned.Dispose();
            if (disposed)
                return Ok(new JsonObject { ["effect"] = rec.ToJson(), ["transport"] = TransportJson(result), ["closed"] = true });
            if (rec.State is EffectState.Sending or EffectState.Unknown)
            {
                long now = NowMs();
                switch (result.Status)
                {
                    case EffectSendStatus.Delivered:
                        Mutate(rec, r =>
                        {
                            r.State = EffectState.Delivered; r.SettledAt = now; r.BytesSent = result.BytesSent;
                            if (!string.IsNullOrEmpty(result.Receipt)) r.Receipt = result.Receipt;
                        });
                        break;
                    case EffectSendStatus.NotDelivered:
                        Mutate(rec, r => { r.State = EffectState.NotDelivered; r.SettledAt = now; r.BytesSent = result.BytesSent; r.Reason = result.Reason; });
                        break;
                    default:
                        if (rec.State == EffectState.Sending)
                            Mutate(rec, r => { r.State = EffectState.Unknown; r.UnknownAt = now; r.BytesSent = result.BytesSent; r.Reason = result.Reason; });
                        break;
                }
            }
            return Ok(new JsonObject { ["effect"] = rec.ToJson(), ["transport"] = TransportJson(result) });
        }
    }

    EffectException NotConsumable(EffectRecord rec)
    {
        var extra = new JsonObject { ["id"] = rec.Id, ["state"] = EffectRecord.Name(rec.State) };
        return rec.State switch
        {
            EffectState.Revoked => new EffectException("revoked", "approval was revoked", extra),
            EffectState.Expired => new EffectException("expired", "approval deadline elapsed", extra),
            EffectState.Sending => new EffectException("in-flight", "approval is already being sent", extra),
            EffectState.Unknown => new EffectException("unreconciled", "previous send outcome is unknown and awaits reconciliation", extra),
            _ => new EffectException("consumed", "approval was already consumed", extra),
        };
    }

    // ------------------------------------------------------------------ query

    JsonObject Get(JsonObject req)
    {
        string id = JsonText.Required(req, "id");
        lock (gate)
        {
            if (!records.TryGetValue(id, out EffectRecord? rec)) throw new EffectException("not-found", $"no effect '{id}'");
            return Ok(new JsonObject { ["effect"] = rec.ToJson() });
        }
    }

    JsonObject List(JsonObject req)
    {
        string? taskId = JsonText.Optional(req, "taskId");
        string? leaseId = JsonText.Optional(req, "leaseId");
        string? stateFilter = JsonText.Optional(req, "state");
        EffectState? wanted = stateFilter != null ? EffectRecord.ParseState(stateFilter) : null;
        int limit = (int)Math.Clamp(JsonText.OptionalLong(req, "limit") ?? 1000, 1, 10000);
        lock (gate)
        {
            var effects = new JsonArray();
            foreach (EffectRecord rec in records.Values
                .Where(r => (taskId == null || r.TaskId == taskId) && (leaseId == null || r.LeaseId == leaseId) &&
                    (wanted == null || r.State == wanted))
                .OrderBy(r => r.IssuedAt).ThenBy(r => r.Id, StringComparer.Ordinal).Take(limit))
                effects.Add(rec.ToJson());
            return Ok(new JsonObject { ["effects"] = effects, ["count"] = effects.Count });
        }
    }

    // ------------------------------------------------------ revocation & settle

    JsonObject Revoke(JsonObject req)
    {
        string? id = JsonText.Optional(req, "id");
        string? leaseId = JsonText.Optional(req, "leaseId");
        string? permissionId = JsonText.Optional(req, "permissionId");
        string? taskId = JsonText.Optional(req, "taskId");
        int scopes = (id != null ? 1 : 0) + (leaseId != null ? 1 : 0) + (permissionId != null ? 1 : 0) + (taskId != null ? 1 : 0);
        if (scopes != 1) throw new EffectException("invalid-request", "revoke needs exactly one of id, leaseId, permissionId, taskId");
        string? reason = JsonText.Optional(req, "reason");
        long now = NowMs();
        var cancels = new List<CancellationTokenSource>();
        JsonObject result;
        lock (gate)
        {
            EnsureOpen();
            if (id != null)
            {
                if (!records.TryGetValue(id, out EffectRecord? rec)) throw new EffectException("not-found", $"no effect '{id}'");
                bool changed = RevokeRecord(rec, "approval", reason, now, cancels);
                result = Ok(new JsonObject { ["changed"] = changed, ["effect"] = rec.ToJson() });
            }
            else
            {
                if (leaseId != null) AddTombstone(revokedLeases, "lease", leaseId, reason, now);
                if (permissionId != null) AddTombstone(revokedPermissions, "permission", permissionId, reason, now);
                string scope = leaseId != null ? "lease" : permissionId != null ? "permission" : "task";
                var revoked = new JsonArray();
                foreach (EffectRecord rec in records.Values.OrderBy(r => r.Id, StringComparer.Ordinal))
                {
                    bool match = leaseId != null ? rec.LeaseId == leaseId : permissionId != null ? rec.PermissionId == permissionId : rec.TaskId == taskId;
                    if (match && RevokeRecord(rec, scope, reason, now, cancels)) revoked.Add(rec.Id);
                }
                result = Ok(new JsonObject { ["changed"] = revoked.Count, ["revoked"] = revoked });
            }
        }
        // Cancellation callbacks may run continuations inline; never cancel while
        // holding the ledger lock (lock is reentrant, an inline settle would mutate
        // the record before the revoke response is even returned).
        CancelDeferred(cancels);
        return result;
    }

    bool RevokeRecord(EffectRecord rec, string scope, string? reason, long now, List<CancellationTokenSource> cancels)
    {
        switch (rec.State)
        {
            case EffectState.Pending:
                Mutate(rec, r =>
                {
                    r.State = EffectState.Revoked; r.RevokedAt = now; r.SettledAt = now;
                    r.RevokeReason = reason; r.RevokeScope = scope;
                });
                return true;
            case EffectState.Sending:
            case EffectState.Unknown:
                if (rec.RevokedAt != null) return false;
                if (rec.State == EffectState.Sending && TakeInFlight(rec.Id) is { } cts) cancels.Add(cts);
                Mutate(rec, r => { r.RevokedAt = now; r.RevokeReason = reason; r.RevokeScope = scope; });
                return true;
            default:
                return false;
        }
    }

    void AddTombstone(Dictionary<string, ScopeRevocation> table, string scope, string id, string? reason, long now)
    {
        if (table.ContainsKey(id)) return;
        var rev = new ScopeRevocation(now, reason);
        store.Append(new JsonObject { ["type"] = "scopeRevoked", ["scope"] = scope, ["id"] = id, ["at"] = now, ["reason"] = reason });
        table[id] = rev;
    }

    JsonObject Confirm(JsonObject req)
    {
        string id = JsonText.Required(req, "id");
        EffectState target = JsonText.Required(req, "outcome") switch
        {
            "delivered" => EffectState.Delivered,
            "notDelivered" => EffectState.NotDelivered,
            _ => throw new EffectException("invalid-request", "confirm outcome must be delivered or notDelivered"),
        };
        string? receipt = JsonText.Optional(req, "receipt");
        string? evidence = JsonText.Optional(req, "evidence");
        CancellationTokenSource? cancel;
        JsonObject result;
        lock (gate)
        {
            EnsureOpen();
            if (!records.TryGetValue(id, out EffectRecord? rec)) throw new EffectException("not-found", $"no effect '{id}'");
            if (rec.State is not (EffectState.Sending or EffectState.Unknown))
                throw InvalidState(rec, "confirm requires a sending or unknown effect");
            cancel = rec.State == EffectState.Sending ? TakeInFlight(id) : null;
            long now = NowMs();
            Mutate(rec, r =>
            {
                r.State = target; r.SettledAt = now; r.Reason = null;
                if (target == EffectState.Delivered && !string.IsNullOrEmpty(receipt)) r.Receipt = receipt;
                if (evidence != null) r.Evidence = evidence;
            });
            result = Ok(new JsonObject { ["effect"] = rec.ToJson() });
        }
        CancelDeferred(cancel);
        return result;
    }

    JsonObject Reconcile(JsonObject req)
    {
        string id = JsonText.Required(req, "id");
        EffectState target = JsonText.Required(req, "outcome") switch
        {
            "delivered" => EffectState.Delivered,
            "notDelivered" => EffectState.NotDelivered,
            "unresolved" => EffectState.Unresolved,
            _ => throw new EffectException("invalid-request", "reconcile outcome must be delivered, notDelivered or unresolved"),
        };
        string? receipt = JsonText.Optional(req, "receipt");
        string? evidence = JsonText.Optional(req, "evidence");
        lock (gate)
        {
            EnsureOpen();
            if (!records.TryGetValue(id, out EffectRecord? rec)) throw new EffectException("not-found", $"no effect '{id}'");
            if (rec.State is not (EffectState.Unknown or EffectState.Unresolved))
                throw InvalidState(rec, "reconcile requires an unknown or unresolved effect");
            long now = NowMs();
            Mutate(rec, r =>
            {
                r.State = target; r.ReconciledAt = now; r.SettledAt = now;
                if (target == EffectState.Delivered && !string.IsNullOrEmpty(receipt)) r.Receipt = receipt;
                if (evidence != null) r.Evidence = evidence;
            });
            return Ok(new JsonObject { ["effect"] = rec.ToJson() });
        }
    }

    JsonObject Disconnect(JsonObject req)
    {
        string? taskId = JsonText.Optional(req, "taskId");
        string? leaseId = JsonText.Optional(req, "leaseId");
        if (taskId == null && leaseId == null) throw new EffectException("invalid-request", "disconnect needs taskId or leaseId");
        bool revokePending = JsonText.OptionalBool(req, "revokePending") ?? false;
        long now = NowMs();
        var cancels = new List<CancellationTokenSource>();
        JsonObject result;
        lock (gate)
        {
            EnsureOpen();
            var changed = new JsonArray();
            var unknown = new JsonArray();
            var revoked = new JsonArray();
            foreach (EffectRecord rec in records.Values.OrderBy(r => r.Id, StringComparer.Ordinal))
            {
                if (taskId != null && rec.TaskId != taskId) continue;
                if (leaseId != null && rec.LeaseId != leaseId) continue;
                if (rec.State == EffectState.Sending)
                {
                    if (TakeInFlight(rec.Id) is { } cts) cancels.Add(cts);
                    Mutate(rec, r => { r.State = EffectState.Unknown; r.UnknownAt = now; r.Reason = "disconnected"; });
                    unknown.Add(rec.Id);
                    changed.Add(rec.Id);
                }
                else if (revokePending && rec.State == EffectState.Pending)
                {
                    Mutate(rec, r =>
                    {
                        r.State = EffectState.Revoked; r.RevokedAt = now; r.SettledAt = now;
                        r.RevokeReason = "disconnected"; r.RevokeScope = leaseId != null ? "lease" : "task";
                    });
                    revoked.Add(rec.Id);
                    changed.Add(rec.Id);
                }
            }
            result = Ok(new JsonObject { ["changed"] = changed.Count, ["unknown"] = unknown, ["revoked"] = revoked });
        }
        CancelDeferred(cancels);
        return result;
    }

    JsonObject Sweep(JsonObject req)
    {
        long now = NowMs();
        lock (gate)
        {
            EnsureOpen();
            var expired = new JsonArray();
            foreach (EffectRecord rec in records.Values.OrderBy(r => r.Id, StringComparer.Ordinal))
            {
                if (rec.State != EffectState.Pending || now <= rec.Deadline) continue;
                Mutate(rec, r => { r.State = EffectState.Expired; r.SettledAt = now; r.Reason = "deadline"; });
                expired.Add(rec.Id);
            }
            return Ok(new JsonObject { ["expired"] = expired });
        }
    }

    // ------------------------------------------------- freeze & snapshot fence

    JsonObject Freeze(JsonObject req)
    {
        string taskId = JsonText.Required(req, "taskId");
        string holder = JsonText.Required(req, "holder");
        string? reason = JsonText.Optional(req, "reason");
        lock (gate)
        {
            EnsureOpen();
            if (!freezes.TryGetValue(taskId, out TaskFreeze? state)) freezes[taskId] = state = new TaskFreeze();
            bool already = state.Holders.ContainsKey(holder);
            if (!already) state.Holders[holder] = reason;
            return Ok(new JsonObject
            {
                ["taskId"] = taskId, ["frozen"] = true, ["alreadyHeld"] = already, ["holders"] = HoldersJson(taskId),
            });
        }
    }

    JsonObject Unfreeze(JsonObject req)
    {
        string taskId = JsonText.Required(req, "taskId");
        string holder = JsonText.Required(req, "holder");
        lock (gate)
        {
            bool released = RemoveHolder(taskId, holder);
            return Ok(new JsonObject
            {
                ["taskId"] = taskId, ["released"] = released, ["frozen"] = IsFrozen(taskId), ["holders"] = HoldersJson(taskId),
            });
        }
    }

    JsonObject SnapshotBegin(JsonObject req)
    {
        string taskId = JsonText.Required(req, "taskId");
        bool strict = JsonText.OptionalBool(req, "strict") ?? false;
        lock (gate)
        {
            EnsureOpen();
            long now = NowMs();
            var unresolved = new JsonArray();
            int pending = 0;
            foreach (EffectRecord rec in records.Values.Where(r => r.TaskId == taskId).OrderBy(r => r.Id, StringComparer.Ordinal))
            {
                bool livePending = rec.State == EffectState.Pending && now <= rec.Deadline;
                if (livePending) pending++;
                bool blocks = rec.State is EffectState.Sending or EffectState.Unknown || (strict && livePending);
                if (blocks)
                    unresolved.Add(new JsonObject { ["id"] = rec.Id, ["state"] = EffectRecord.Name(rec.State), ["deadline"] = rec.Deadline });
            }
            if (unresolved.Count > 0)
                throw new EffectException("unresolved-effects", "task has unresolved external effects; settle or reconcile them before snapshot",
                    new JsonObject { ["taskId"] = taskId, ["unresolved"] = unresolved, ["pending"] = pending, ["frozen"] = IsFrozen(taskId), ["strict"] = strict });
            string token = Guid.NewGuid().ToString("N");
            string holder = "snapshot:" + token;
            if (!freezes.TryGetValue(taskId, out TaskFreeze? state)) freezes[taskId] = state = new TaskFreeze();
            state.Holders[holder] = "snapshot";
            return Ok(new JsonObject
            {
                ["taskId"] = taskId, ["token"] = token, ["holder"] = holder, ["frozen"] = true, ["pending"] = pending, ["holders"] = HoldersJson(taskId),
            });
        }
    }

    JsonObject SnapshotRelease(JsonObject req, string outcome)
    {
        string taskId = JsonText.Required(req, "taskId");
        string token = JsonText.Required(req, "token");
        string holder = token.StartsWith("snapshot:", StringComparison.Ordinal) ? token : "snapshot:" + token;
        lock (gate)
        {
            bool released = RemoveHolder(taskId, holder);
            return Ok(new JsonObject
            {
                ["taskId"] = taskId, ["outcome"] = outcome, ["released"] = released, ["frozen"] = IsFrozen(taskId), ["holders"] = HoldersJson(taskId),
            });
        }
    }

    JsonObject Status(JsonObject req)
    {
        string? taskId = JsonText.Optional(req, "taskId");
        lock (gate)
        {
            var counts = new JsonObject();
            foreach (EffectState state in Enum.GetValues<EffectState>()) counts[EffectRecord.Name(state)] = 0;
            var unresolved = new JsonArray();
            foreach (EffectRecord rec in records.Values.Where(r => taskId == null || r.TaskId == taskId).OrderBy(r => r.Id, StringComparer.Ordinal))
            {
                string name = EffectRecord.Name(rec.State);
                counts[name] = (counts[name]?.GetValue<int>() ?? 0) + 1;
                if (rec.State is EffectState.Sending or EffectState.Unknown)
                    unresolved.Add(new JsonObject { ["id"] = rec.Id, ["state"] = name });
            }
            var result = new JsonObject { ["counts"] = counts, ["unresolved"] = unresolved };
            if (taskId != null)
            {
                result["taskId"] = taskId;
                result["frozen"] = IsFrozen(taskId);
                result["holders"] = HoldersJson(taskId);
            }
            else
            {
                var frozenTasks = new JsonArray();
                foreach (string task in freezes.Keys.OrderBy(k => k, StringComparer.Ordinal))
                    if (IsFrozen(task)) frozenTasks.Add(task);
                result["frozenTasks"] = frozenTasks;
            }
            var inflight = new JsonArray();
            foreach (string id in inFlight.Keys.OrderBy(k => k, StringComparer.Ordinal)) inflight.Add(id);
            result["inFlight"] = inflight;
            return Ok(result);
        }
    }

    JsonObject Compact()
    {
        lock (gate)
        {
            EnsureOpen();
            var snapshot = new JsonObject
            {
                ["effects"] = EffectsArray(),
                ["revokedLeases"] = TombstonesJson(revokedLeases),
                ["revokedPermissions"] = TombstonesJson(revokedPermissions),
            };
            store.Compact(snapshot);
            return Ok(new JsonObject { ["seq"] = store.Seq });
        }
    }

    // ----------------------------------------------------------------- helpers

    void EnsureOpen()
    {
        if (disposed) throw new EffectException("closed", "ledger is closed");
    }

    long NowMs() => time.GetUtcNow().ToUnixTimeMilliseconds();

    void Mutate(EffectRecord rec, Action<EffectRecord> change)
    {
        EffectRecord backup = rec.Clone();
        change(rec);
        rec.Revision = backup.Revision + 1;
        rec.UpdatedAt = NowMs();
        try { store.Append(EffectBody(rec)); }
        catch
        {
            rec.Restore(backup);
            throw;
        }
    }

    static JsonObject EffectBody(EffectRecord rec) => new() { ["type"] = "effect", ["record"] = rec.ToJson() };

    // Ownership of an in-flight token is exclusive: whoever removes it from the
    // map (normal settle, revoke, confirm, disconnect, dispose) also cancels and
    // disposes it. Cancellation happens OUTSIDE the ledger lock because a
    // cancellation callback may run the upload continuation inline, and the lock
    // is reentrant.
    CancellationTokenSource? TakeInFlight(string id) => inFlight.Remove(id, out CancellationTokenSource? cts) ? cts : null;

    static void CancelDeferred(List<CancellationTokenSource> cancels)
    {
        foreach (CancellationTokenSource cts in cancels) CancelDeferred(cts);
    }

    static void CancelDeferred(CancellationTokenSource? cts)
    {
        if (cts == null) return;
        try { cts.Cancel(); }
        catch (ObjectDisposedException) { }
        finally { cts.Dispose(); }
    }

    bool IsFrozen(string taskId) => freezes.TryGetValue(taskId, out TaskFreeze? state) && state.Holders.Count > 0;

    bool RemoveHolder(string taskId, string holder)
    {
        if (!freezes.TryGetValue(taskId, out TaskFreeze? state) || !state.Holders.Remove(holder)) return false;
        if (state.Holders.Count == 0) freezes.Remove(taskId);
        return true;
    }

    JsonArray HoldersJson(string taskId)
    {
        var holders = new JsonArray();
        if (!freezes.TryGetValue(taskId, out TaskFreeze? state)) return holders;
        foreach (KeyValuePair<string, string?> pair in state.Holders.OrderBy(p => p.Key, StringComparer.Ordinal))
        {
            var item = new JsonObject { ["holder"] = pair.Key };
            if (pair.Value != null) item["reason"] = pair.Value;
            holders.Add(item);
        }
        return holders;
    }

    JsonArray EffectsArray()
    {
        var effects = new JsonArray();
        foreach (EffectRecord rec in records.Values.OrderBy(r => r.IssuedAt).ThenBy(r => r.Id, StringComparer.Ordinal))
            effects.Add(rec.ToJson());
        return effects;
    }

    static JsonObject TombstonesJson(Dictionary<string, ScopeRevocation> table)
    {
        var o = new JsonObject();
        foreach (KeyValuePair<string, ScopeRevocation> pair in table.OrderBy(p => p.Key, StringComparer.Ordinal))
        {
            var item = new JsonObject { ["at"] = pair.Value.At };
            if (pair.Value.Reason != null) item["reason"] = pair.Value.Reason;
            o[pair.Key] = item;
        }
        return o;
    }

    void ApplySnapshot(JsonObject snapshot)
    {
        if (snapshot["effects"] is JsonArray effects)
            foreach (JsonNode? node in effects)
                if (node is JsonObject o) { EffectRecord rec = EffectRecord.FromJson(o); records[rec.Id] = rec; }
        ReadTombstones(snapshot["revokedLeases"] as JsonObject, revokedLeases);
        ReadTombstones(snapshot["revokedPermissions"] as JsonObject, revokedPermissions);
    }

    static void ReadTombstones(JsonObject? source, Dictionary<string, ScopeRevocation> table)
    {
        if (source == null) return;
        foreach (KeyValuePair<string, JsonNode?> pair in source)
            if (pair.Value is JsonObject item)
                table[pair.Key] = new ScopeRevocation(JsonText.OptionalLong(item, "at") ?? 0, JsonText.Optional(item, "reason"));
    }

    void ApplyEvent(JsonObject body)
    {
        string? type = JsonText.Optional(body, "type");
        if (type == "effect" && body["record"] is JsonObject recordNode)
        {
            EffectRecord rec = EffectRecord.FromJson(recordNode);
            records[rec.Id] = rec;
        }
        else if (type == "scopeRevoked")
        {
            string? scope = JsonText.Optional(body, "scope"), id = JsonText.Optional(body, "id");
            if (id == null) return;
            var rev = new ScopeRevocation(JsonText.OptionalLong(body, "at") ?? 0, JsonText.Optional(body, "reason"));
            if (scope == "lease") revokedLeases[id] = rev;
            else if (scope == "permission") revokedPermissions[id] = rev;
        }
    }

    static void ValidateId(string id)
    {
        if (id.Length is 0 or > 128 || id.Any(c => char.IsControl(c) || char.IsWhiteSpace(c)))
            throw new EffectException("invalid-request", "effect id must be 1..128 non-whitespace characters");
    }

    static EffectException InvalidState(EffectRecord rec, string message) =>
        new("invalid-state", message, new JsonObject { ["id"] = rec.Id, ["state"] = EffectRecord.Name(rec.State) });

    static JsonObject TransportJson(EffectSendResult result) => new()
    {
        ["status"] = result.Status switch
        {
            EffectSendStatus.Delivered => "delivered",
            EffectSendStatus.NotDelivered => "notDelivered",
            _ => "unknown",
        },
        ["receipt"] = result.Receipt,
        ["reason"] = result.Reason,
        ["bytesSent"] = result.BytesSent,
    };

    static JsonObject Ok(JsonObject fields)
    {
        var result = new JsonObject { ["ok"] = true };
        foreach (KeyValuePair<string, JsonNode?> pair in fields) result[pair.Key] = pair.Value?.DeepClone();
        return result;
    }

    static JsonObject Fail(string code, string message, JsonObject? extra = null)
    {
        var result = new JsonObject { ["ok"] = false, ["error"] = code, ["message"] = message };
        if (extra != null)
            foreach (KeyValuePair<string, JsonNode?> pair in extra) result[pair.Key] = pair.Value?.DeepClone();
        return result;
    }

    public void Dispose()
    {
        List<CancellationTokenSource> cancels;
        lock (gate)
        {
            if (disposed) return;
            disposed = true;
            long now = NowMs();
            // In-flight sends cannot be confirmed by a dying host; they become
            // unknown so the next owner reconciles instead of retrying.
            foreach (EffectRecord rec in records.Values.Where(r => r.State == EffectState.Sending).OrderBy(r => r.Id, StringComparer.Ordinal))
            {
                rec.State = EffectState.Unknown;
                rec.UnknownAt = now;
                rec.Reason = "host-closed";
                rec.Revision++;
                rec.UpdatedAt = now;
                try { store.Append(EffectBody(rec)); }
                catch { /* the journal is being closed; recovery on open converts any remaining sending record */ }
            }
            cancels = [.. inFlight.Values];
            inFlight.Clear();
            store.Dispose();
        }
        CancelDeferred(cancels);
    }
}
