// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text;
using System.Text.Json.Nodes;
using Chrix.Product;
using Chrix.Product.Tasks.Effects;

namespace Chrix.TaskUpload.Tests;

internal static class UploadTests
{
    public static void Register()
    {
        Program.Add("request-binds-artifact-and-guards", RequestBindsArtifactAndGuards);
        Program.Add("decide-requires-distinct-host-authority", DecideRequiresDistinctHostAuthority);
        Program.Add("send-delivers-once-and-binds-content", SendDeliversOnceAndBindsContent);
        Program.Add("expiry-and-status", ExpiryAndStatus);
        Program.Add("receiver-refusals-and-unknown", ReceiverRefusalsAndUnknown);
        Program.Add("task-isolation-and-release", TaskIsolationAndRelease);
        Program.Add("crash-recovery-idempotent", CrashRecoveryIdempotent);
    }

    static async Task RequestBindsArtifactAndGuards()
    {
        await Task.CompletedTask;
        using var h = new UploadHarness();
        await using var receiver = new LoopbackUploadReceiver("release-storage", "/release");
        JsonObject target = receiver.Target();

        h.Expect("effect.request", "artifactNotFound", ("artifactId", "patch-missing"), ("target", target));

        h.State["artifacts"]![h.ArtifactId]!["content"] = h.ArtifactContent + "--tampered";
        h.Expect("effect.request", "artifactChanged", ("artifactId", h.ArtifactId), ("target", target));
        h.State["artifacts"]![h.ArtifactId]!["content"] = h.ArtifactContent;

        var remote = new JsonObject { ["name"] = "remote", ["host"] = "example.com", ["port"] = 443, ["path"] = "/upload" };
        h.Expect("effect.request", "nonLoopbackTarget", ("artifactId", h.ArtifactId), ("target", remote));
        remote["host"] = "10.0.0.8";
        h.Expect("effect.request", "nonLoopbackTarget", ("artifactId", h.ArtifactId), ("target", remote));
        var badPath = new JsonObject { ["name"] = "release-storage", ["host"] = "127.0.0.1", ["port"] = receiver.Port, ["path"] = "relative" };
        h.Expect("effect.request", "invalidRequest", ("artifactId", h.ArtifactId), ("target", badPath));

        h.Expect("effect.request", "invalidRequest", ("artifactId", h.ArtifactId), ("target", target), ("command", "curl"));
        h.Expect("effect.request", "invalidRequest", ("artifactId", h.ArtifactId), ("target", target), ("ttlSeconds", 0));
        h.Expect("effect.request", "invalidRequest", ("artifactId", h.ArtifactId), ("target", target), ("ttlSeconds", 86401));

        // Write guards: wrong lease, stale revision, missing guard fields.
        int revision = h.State["revision"]!.GetValue<int>();
        var request = new JsonObject
        {
            ["taskId"] = h.TaskId, ["requestId"] = "bad-lease", ["leaseEpoch"] = 2, ["expectedRevision"] = revision,
            ["artifactId"] = h.ArtifactId, ["target"] = target.DeepClone(),
        };
        h.ExpectInvoke("effect.request", request, "leaseChanged");
        request["leaseEpoch"] = 1;
        request["expectedRevision"] = revision + 5;
        h.ExpectInvoke("effect.request", request, "changed");
        var missing = new JsonObject { ["taskId"] = h.TaskId, ["requestId"] = "no-epoch", ["expectedRevision"] = revision,
            ["artifactId"] = h.ArtifactId, ["target"] = target.DeepClone() };
        h.ExpectInvoke("effect.request", missing, "invalidRequest");

        var requested = h.Request(h.ArtifactId, target, 120);
        string effectId = Kit.Str(requested["effectId"], "effectId");
        Kit.Need(effectId.StartsWith("eff_"), "effect id prefix");
        Kit.Eq("requested", Kit.Str(requested["status"], "status"), "request status");
        Kit.Eq(h.ArtifactId, Kit.Str(requested["artifactId"], "artifactId"), "request artifactId");
        Kit.Eq(EffectDigest.Of(Encoding.UTF8.GetBytes(h.ArtifactContent)), Kit.Str(requested["digest"], "digest"), "request digest");
        Kit.Eq((long)Encoding.UTF8.GetByteCount(h.ArtifactContent), Kit.Long(requested["length"], "length"), "request length");
        Kit.Need(Kit.Bool(requested["approvalRequired"], "approvalRequired"), "approval required flag");
        Kit.Eq(revision + 1, h.State["revision"]!.GetValue<int>(), "request advanced revision once");
        Kit.Eq((long)revision + 1, Kit.Long(requested["revision"], "stamped revision"), "stamped revision");
        Kit.Eq(1L, Kit.Long(requested["leaseEpoch"], "stamped epoch"), "stamped lease epoch");

        JsonObject record = h.State["effects"]![effectId]!.AsObject();
        Kit.Eq("requested", Kit.Str(record["state"], "record state"), "record requested");
        Kit.Eq(h.Subject, Kit.Str(record["requestedBy"], "requestedBy"), "requester token hash bound");
        Kit.Eq(h.LeaseId, Kit.Str(record["leaseId"], "leaseId"), "lease id bound");
        Kit.Eq(1L, Kit.Long(record["leaseEpoch"], "leaseEpoch"), "lease epoch bound");
        Kit.Eq(Kit.Long(requested["deadline"], "deadline"), Kit.Long(record["deadline"], "deadline"), "deadline bound");
        string journalText = h.JournalText();
        Kit.Need(!journalText.Contains(h.AgentToken), "agent token not persisted in plaintext");
        Kit.Need(!journalText.Contains(h.ApproverToken), "approver token not persisted in plaintext");
        Kit.Need(!record.ToJsonString().Contains(h.AgentToken), "agent token not in state");
        Kit.Need(!record.ToJsonString().Contains(h.ApproverToken), "approver token not in state");

        JsonObject? replay = h.Replay();
        Kit.Need(replay != null, "request receipt recorded");
        Kit.Need(JsonNode.DeepEquals(requested, replay), "replay equals request receipt");
    }

    static async Task DecideRequiresDistinctHostAuthority()
    {
        await Task.CompletedTask;
        using var h = new UploadHarness();
        await using var receiver = new LoopbackUploadReceiver("release-storage", "/release");
        JsonObject target = receiver.Target();
        var requested = h.Request(h.ArtifactId, target);
        string effectId = Kit.Str(requested["effectId"], "effectId");

        // No host approver hash loaded: the Execute hook and Upload both fail closed.
        h.ApproverHash = null;
        h.ExpectAs(h.ApproverSubject, "effect.decide", "approverUnavailable", ("effectId", effectId), ("decision", "approve"));
        h.ExpectAs(h.Subject, "effect.decide", "approverUnavailable", ("effectId", effectId), ("decision", "approve"));
        h.ExpectInvoke("effect.decide", new JsonObject
        {
            ["taskId"] = h.TaskId, ["requestId"] = "no-hash-approver", ["leaseEpoch"] = 1,
            ["expectedRevision"] = h.State["revision"]!.GetValue<int>(),
            ["effectId"] = effectId, ["decision"] = "approve",
        }, "accessDenied", h.ApproverSubject);

        // Host hash misconfigured to the agent token hash: fail closed for every caller.
        h.ApproverHash = TaskEndpoint.Hash(h.AgentToken);
        h.ExpectAs(h.Subject, "effect.decide", "selfApprovalDenied", ("effectId", effectId), ("decision", "approve"));
        h.ExpectAs(h.ApproverSubject, "effect.decide", "selfApprovalDenied", ("effectId", effectId), ("decision", "approve"));

        // Valid host approver credential distinct from the agent token.
        h.ApproverHash = TaskEndpoint.Hash(h.ApproverToken);
        // The owner/agent token cannot approve its own upload request.
        h.ExpectAs(h.Subject, "effect.decide", "selfApprovalDenied", ("effectId", effectId), ("decision", "approve"));
        // Unrelated callers are rejected by the normal owner authorization.
        h.ExpectAs(TaskEndpoint.Hash("intruder-" + h.AgentToken), "effect.decide", "accessDenied",
            ("effectId", effectId), ("decision", "approve"));
        // The approver credential cannot act as the task owner on other methods.
        h.ExpectAs(h.ApproverSubject, "effect.request", "accessDenied", ("artifactId", h.ArtifactId), ("target", target));
        h.ExpectAs(h.ApproverSubject, "effect.status", "accessDenied");
        h.ExpectAs(h.ApproverSubject, "effect.send", "accessDenied", ("effectId", effectId));
        // Execute hook maps only effect.decide+host approver to the owner for Authorize.
        Kit.Eq(h.Subject, TaskService.EffectAuthorizationSubject("effect.decide", h.ApproverSubject, h.State), "hook maps host approver to owner");
        Kit.Eq(h.Subject, TaskService.EffectAuthorizationSubject("effect.decide", h.Subject, h.State), "hook keeps owner");
        Kit.Eq(h.ApproverSubject, TaskService.EffectAuthorizationSubject("effect.request", h.ApproverSubject, h.State), "hook keeps approver on other methods");

        h.ExpectAs(h.ApproverSubject, "effect.decide", "effectNotFound", ("effectId", "eff_missing"), ("decision", "approve"));
        h.ExpectAs(h.ApproverSubject, "effect.decide", "invalidRequest", ("effectId", effectId), ("decision", "maybe"));
        h.ExpectAs(h.ApproverSubject, "effect.decide", "invalidRequest", ("effectId", effectId), ("decision", "approve"), ("reason", new string('x', 257)));

        // write guards: stale lease / revision on decide
        int revision = h.State["revision"]!.GetValue<int>();
        var decide = new JsonObject
        {
            ["taskId"] = h.TaskId, ["requestId"] = "bad-decide-lease", ["leaseEpoch"] = 9, ["expectedRevision"] = revision,
            ["effectId"] = effectId, ["decision"] = "approve",
        };
        h.ExpectInvoke("effect.decide", decide, "leaseChanged", h.ApproverSubject);
        decide["leaseEpoch"] = 1;
        decide["expectedRevision"] = revision + 3;
        h.ExpectInvoke("effect.decide", decide, "changed", h.ApproverSubject);

        var approved = h.Decide(effectId, "approve", reason: "checked patch");
        Kit.Eq("approved", Kit.Str(approved["status"], "status"), "approve status");
        string decidedBy = Kit.Str(approved["decidedBy"], "decidedBy");
        Kit.Eq("host-approver", decidedBy, "explicit host approver identity");
        Kit.Need(decidedBy != h.Subject, "approver identity differs from requester");
        Kit.Eq("pending", Kit.Str(approved["approval"]!["state"], "approval state"), "ledger approval pending");
        JsonObject record = h.State["effects"]![effectId]!.AsObject();
        Kit.Eq("approved", Kit.Str(record["state"], "record state"), "record approved");
        Kit.Eq(decidedBy, Kit.Str(record["decision"]!["by"], "decision.by"), "decision identity recorded");
        Kit.Eq("approved", Kit.Str(record["decision"]!["outcome"], "decision.outcome"), "decision outcome recorded");
        Kit.Eq("checked patch", Kit.Str(record["decision"]!["reason"], "decision.reason"), "decision reason recorded");
        string text = h.JournalText();
        Kit.Need(!text.Contains(h.AgentToken) && !text.Contains(h.ApproverToken), "no plaintext credential after approval");
        Kit.Need(!record.ToJsonString().Contains(h.ApproverToken), "approver token not in state after approval");
        Kit.Need(!record.ToJsonString().Contains(h.ApproverHash), "approver hash not in task state");
        Kit.Need(!record.ToJsonString().Contains("approverToken"), "no approverToken in state");
        JsonObject? replay = h.Replay();
        Kit.Need(replay != null && JsonNode.DeepEquals(approved, replay), "approval replay equals receipt");

        h.ExpectAs(h.ApproverSubject, "effect.decide", "alreadyDecided", ("effectId", effectId), ("decision", "approve"));
        h.ExpectAs(h.ApproverSubject, "effect.decide", "alreadyDecided", ("effectId", effectId), ("decision", "deny"));
        h.ExpectAs(h.Subject, "effect.decide", "selfApprovalDenied", ("effectId", effectId), ("decision", "approve"));

        // File-loaded host hash (read-only) works the same way.
        h.ApproverHashFile = Path.Combine(h.Home, "approver.hash");
        File.WriteAllText(h.ApproverHashFile, TaskEndpoint.Hash(h.ApproverToken) + "\n");
        var requested2 = h.Request(h.ArtifactId, target);
        string effect2 = Kit.Str(requested2["effectId"], "effectId2");
        var denied = h.Decide(effect2, "deny", reason: "not now");
        Kit.Eq("denied", Kit.Str(denied["status"], "denied status"), "deny status with file-loaded hash");
        Kit.Eq("denied", Kit.Str(h.State["effects"]![effect2]!["state"], "state2"), "record denied");
        h.ExpectAs(h.ApproverSubject, "effect.decide", "alreadyDecided", ("effectId", effect2), ("decision", "approve"));
        h.Expect("effect.send", "approvalDenied", ("effectId", effect2));
        Kit.Eq(0, receiver.Deliveries(effect2), "denied effect never sent");
        h.ApproverHashFile = null;
    }

    static async Task SendDeliversOnceAndBindsContent()
    {
        using var h = new UploadHarness();
        await using var receiver = new LoopbackUploadReceiver("release-storage", "/release");
        JsonObject target = receiver.Target();
        var requested = h.Request(h.ArtifactId, target);
        string effectId = Kit.Str(requested["effectId"], "effectId");

        h.Expect("effect.send", "approvalRequired", ("effectId", effectId));
        Kit.Eq(0, receiver.Deliveries(effectId), "nothing sent before approval");

        var approved = h.Decide(effectId);
        Kit.Eq("approved", Kit.Str(approved["status"], "status"), "approved");
        Kit.Eq(0, receiver.Deliveries(effectId), "approval itself sends nothing");

        // write guard: stale revision on send
        int revision = h.State["revision"]!.GetValue<int>();
        var send = new JsonObject
        {
            ["taskId"] = h.TaskId, ["requestId"] = "bad-send", ["leaseEpoch"] = 1, ["expectedRevision"] = revision + 1,
            ["effectId"] = effectId,
        };
        h.ExpectInvoke("effect.send", send, "changed");
        send["expectedRevision"] = revision;
        send["leaseEpoch"] = 4;
        h.ExpectInvoke("effect.send", send, "leaseChanged");

        var sent = h.Call("effect.send", ("effectId", effectId));
        Kit.Eq("delivered", Kit.Str(sent["status"], "status"), "send delivered");
        string receipt = Kit.Str(sent["receipt"], "receipt");
        Kit.Need(receipt.StartsWith("rcpt_"), "receiver receipt recorded");
        Kit.Eq("delivered", Kit.Str(sent["transport"]!["status"], "transport status"), "transport delivered");
        Kit.Eq(1, receiver.Deliveries(effectId), "delivered exactly once");
        Kit.Eq(EffectDigest.Of(Encoding.UTF8.GetBytes(h.ArtifactContent)), receiver.Received[0].Digest, "receiver digest");
        Kit.Eq((long)Encoding.UTF8.GetByteCount(h.ArtifactContent), receiver.Received[0].Length, "receiver length");
        Kit.Eq("release-storage", receiver.Received[0].Target, "receiver target");
        Kit.Eq("/release", receiver.Received[0].Path, "receiver path");
        Kit.Eq("delivered", Kit.Str(h.State["effects"]![effectId]!["state"], "state"), "record delivered");
        Kit.Eq(receipt, Kit.Str(h.State["effects"]![effectId]!["receipt"], "state receipt"), "state receipt stored");

        JsonObject? replay = h.Replay();
        Kit.Need(replay != null && JsonNode.DeepEquals(sent, replay), "send replay equals receipt");

        // A second send (new requestId) reports the factual state and never resends.
        var again = h.Call("effect.send", ("effectId", effectId));
        Kit.Eq("delivered", Kit.Str(again["status"], "status"), "already delivered");
        Kit.Eq(receipt, Kit.Str(again["receipt"], "receipt again"), "same receipt returned");
        Kit.Eq(1, receiver.Deliveries(effectId), "no duplicate delivery");

        // Artifact changed after approval: stored sha256 no longer matches content.
        var requested2 = h.Request(h.ArtifactId, target);
        string effect2 = Kit.Str(requested2["effectId"], "effectId2");
        h.Decide(effect2);
        h.State["artifacts"]![h.ArtifactId]!["content"] = h.ArtifactContent + "--tampered";
        h.Expect("effect.send", "artifactChanged", ("effectId", effect2));
        Kit.Eq(0, receiver.Deliveries(effect2), "tampered artifact not sent");
        h.State["artifacts"]![h.ArtifactId]!["content"] = h.ArtifactContent;

        // Content and stored sha256 changed together: approval digest still binds the original.
        string altered = h.ArtifactContent + "--other";
        h.State["artifacts"]![h.ArtifactId]!["content"] = altered;
        h.State["artifacts"]![h.ArtifactId]!["sha256"] = TaskEndpoint.Hash(altered);
        h.Expect("effect.send", "digestMismatch", ("effectId", effect2));
        Kit.Eq(0, receiver.Deliveries(effect2), "digest mismatch not sent");
        h.State["artifacts"]![h.ArtifactId]!["content"] = h.ArtifactContent;
        h.State["artifacts"]![h.ArtifactId]!["sha256"] = TaskEndpoint.Hash(h.ArtifactContent);

        // Lease epoch change (e.g. handover) invalidates an approved effect.
        h.State["leaseEpoch"] = 2;
        h.Expect("effect.send", "leaseChanged", ("effectId", effect2));
        Kit.Eq(0, receiver.Deliveries(effect2), "lease change blocks send");
    }

    static async Task ExpiryAndStatus()
    {
        await Task.CompletedTask;
        using var h = new UploadHarness();
        await using var receiver = new LoopbackUploadReceiver("release-storage", "/release");
        JsonObject target = receiver.Target();

        var requested = h.Request(h.ArtifactId, target, 1);
        string effectId = Kit.Str(requested["effectId"], "effectId");
        Thread.Sleep(1200);
        h.ExpectAs(h.ApproverSubject, "effect.decide", "approvalExpired", ("effectId", effectId), ("decision", "approve"));
        var status = h.Call("effect.status", ("effectId", effectId));
        Kit.Eq("expired", Kit.Str(status["status"], "status"), "request expired in status");
        Kit.Eq("expired", Kit.Str(status["effect"]!["state"], "effect state"), "effect record expired");
        h.Expect("effect.send", "approvalExpired", ("effectId", effectId));
        Kit.Eq(0, receiver.Deliveries(effectId), "expired request never sent");

        var requested2 = h.Request(h.ArtifactId, target, 1);
        string effect2 = Kit.Str(requested2["effectId"], "effectId2");
        h.Decide(effect2);
        Thread.Sleep(1200);
        h.Expect("effect.send", "approvalExpired", ("effectId", effect2));
        var status2 = h.Call("effect.status", ("effectId", effect2));
        Kit.Eq("expired", Kit.Str(status2["status"], "status"), "approved effect expired");
        Kit.Eq("expired", Kit.Str(status2["effect"]!["ledger"]!["state"], "ledger state"), "ledger expired");
        Kit.Eq(0, receiver.Deliveries(effect2), "expired approval never sent");

        var list = h.Call("effect.status");
        Kit.Eq("ok", Kit.Str(list["status"], "list status"), "list status");
        Kit.Eq(2, list["count"]!.GetValue<int>(), "list count");
        var ids = list["effects"]!.AsArray().Select(x => Kit.Str(x!["id"], "id")).ToArray();
        Kit.Need(ids.Contains(effectId) && ids.Contains(effect2), "list contains both effects");
        h.Expect("effect.status", "effectNotFound", ("effectId", "eff_missing"));
        h.Expect("effect.status", "invalidRequest", ("effectId", "bad id"));
    }

    static async Task ReceiverRefusalsAndUnknown()
    {
        using var h = new UploadHarness();
        await using var receiver = new LoopbackUploadReceiver("release-storage", "/release");
        receiver.Behavior = "reject";
        JsonObject target = receiver.Target();
        var requested = h.Request(h.ArtifactId, target);
        string effectId = Kit.Str(requested["effectId"], "effectId");
        h.Decide(effectId);
        var sent = h.Call("effect.send", ("effectId", effectId));
        Kit.Eq("notDelivered", Kit.Str(sent["status"], "status"), "rejected -> notDelivered");
        Kit.Eq("notDelivered", Kit.Str(sent["transport"]!["status"], "transport"), "transport notDelivered");
        Kit.Eq("receiver-policy", Kit.Str(sent["transport"]!["reason"], "transport reason"), "receiver reason");
        Kit.Need(receiver.Rejects.Contains(effectId), "receiver recorded reject");
        Kit.Eq(0, receiver.Deliveries(effectId), "rejected upload not stored");
        var again = h.Call("effect.send", ("effectId", effectId));
        Kit.Eq("notDelivered", Kit.Str(again["status"], "status"), "no retry after notDelivered");
        Kit.Eq(1, receiver.Rejects.Count, "single send attempt");

        receiver.Behavior = "dropAfterStore";
        var requested2 = h.Request(h.ArtifactId, target);
        string effect2 = Kit.Str(requested2["effectId"], "effectId2");
        h.Decide(effect2);
        var unknown = h.Call("effect.send", ("effectId", effect2));
        Kit.Eq("unknown", Kit.Str(unknown["status"], "status"), "dropped acknowledgement -> unknown");
        Kit.Eq(1, receiver.Deliveries(effect2), "receiver stored once");
        var again2 = h.Call("effect.send", ("effectId", effect2));
        Kit.Eq("unknown", Kit.Str(again2["status"], "status"), "still unknown");
        Kit.Eq(1, receiver.Deliveries(effect2), "no automatic retry after unknown");
    }

    static async Task TaskIsolationAndRelease()
    {
        await Task.CompletedTask;
        using var h = new UploadHarness();
        using var other = new UploadHarness(h.Home);
        await using var receiver = new LoopbackUploadReceiver("release-storage", "/release");
        JsonObject target = receiver.Target();
        var requested = h.Request(h.ArtifactId, target);
        string effectId = Kit.Str(requested["effectId"], "effectId");

        other.Expect("effect.request", "artifactNotFound", ("artifactId", h.ArtifactId), ("target", target));
        other.ExpectAs(other.ApproverSubject, "effect.decide", "effectNotFound", ("effectId", effectId), ("decision", "approve"));
        other.Expect("effect.send", "effectNotFound", ("effectId", effectId));
        other.Expect("effect.status", "effectNotFound", ("effectId", effectId));
        var otherList = other.Call("effect.status");
        Kit.Eq(0, otherList["count"]!.GetValue<int>(), "other task sees no effects");

        h.State["status"] = "released";
        h.Expect("effect.request", "released", ("artifactId", h.ArtifactId), ("target", target));
        h.ExpectAs(h.ApproverSubject, "effect.decide", "released", ("effectId", effectId), ("decision", "approve"));
    }

    static async Task CrashRecoveryIdempotent()
    {
        using var h = new UploadHarness();
        await using var receiver = new LoopbackUploadReceiver("release-storage", "/release");
        JsonObject target = receiver.Target();
        var requested = h.Request(h.ArtifactId, target);
        string effectId = Kit.Str(requested["effectId"], "effectId");
        JsonObject record = h.State["effects"]![effectId]!.AsObject();
        string ledgerDir = Path.Combine(h.Home, ".tasks-v1", h.TaskId, "effects");

        // Simulate a crash after the durable ledger approval but before the journal commit.
        using (var ledger = new TaskEffectLedger(ledgerDir))
        {
            var approve = new JsonObject
            {
                ["op"] = "approve", ["id"] = effectId, ["taskId"] = h.TaskId, ["leaseId"] = Kit.Str(record["leaseId"], "leaseId"),
                ["leaseEpoch"] = record["leaseEpoch"]!.GetValue<int>(), ["permissionId"] = Kit.Str(record["permissionId"], "permissionId"),
                ["kind"] = "upload", ["target"] = record["target"]!.DeepClone(), ["digest"] = Kit.Str(record["digest"], "digest"),
                ["length"] = record["length"]!.GetValue<long>(), ["deadline"] = record["deadline"]!.GetValue<long>(),
            };
            var approved = await ledger.HandleAsync(approve);
            Kit.Need(Kit.Bool(approved["ok"], "direct approve ok"), "direct ledger approval succeeded");
        }
        var recovered = h.Decide(effectId);
        Kit.Eq("approved", Kit.Str(recovered["status"], "status"), "decide recovered existing approval");
        using (var ledger = new TaskEffectLedger(ledgerDir))
        {
            var listed = await ledger.HandleAsync(new JsonObject { ["op"] = "list", ["taskId"] = h.TaskId });
            Kit.Eq(1, listed["count"]!.GetValue<int>(), "single ledger approval (no duplicate)");
        }

        // Simulate a crash after the ledger delivered the bytes but before the journal commit.
        using (var ledger = new TaskEffectLedger(ledgerDir))
        {
            var upload = new JsonObject
            {
                ["op"] = "upload", ["id"] = effectId, ["leaseId"] = Kit.Str(record["leaseId"], "leaseId"),
                ["leaseEpoch"] = record["leaseEpoch"]!.GetValue<int>(), ["permissionId"] = Kit.Str(record["permissionId"], "permissionId"),
                ["target"] = record["target"]!.DeepClone(),
                ["contentBase64"] = Convert.ToBase64String(Encoding.UTF8.GetBytes(h.ArtifactContent)),
            };
            var uploaded = await ledger.HandleAsync(upload);
            Kit.Need(Kit.Bool(uploaded["ok"], "direct upload ok"), "direct ledger upload succeeded");
            Kit.Eq("delivered", Kit.Str(uploaded["effect"]!["state"], "direct state"), "direct upload delivered");
        }
        Kit.Eq(1, receiver.Deliveries(effectId), "direct upload delivered once");
        var synced = h.Call("effect.send", ("effectId", effectId));
        Kit.Eq("delivered", Kit.Str(synced["status"], "status"), "send reports already delivered");
        Kit.Eq(1, receiver.Deliveries(effectId), "recovery did not resend");
    }
}
