// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text.Json.Nodes;
using Chrix.Product.Tasks.Effects;
using static Chrix.TaskEffects.Tests.Kit;

namespace Chrix.TaskEffects.Tests;

internal static class ApprovalTests
{
    public static void Register()
    {
        Program.Add("approve-upload-loopback", ApproveUploadLoopback);
        Program.Add("binding-and-validation", BindingAndValidation);
        Program.Add("crash-copy-unknown-and-restore", CrashCopyUnknownAndRestore);
        Program.Add("revocation-scopes-and-inflight", RevocationScopesAndInFlight);
        Program.Add("disconnect-and-reconcile", DisconnectAndReconcile);
        Program.Add("host-deadline-expiry", HostDeadlineExpiry);
        Program.Add("transport-contract-and-authority", TransportContractAndAuthority);
        Program.Add("cancel-before-consume", CancelBeforeConsume);
        Program.Add("dispose-inflight-becomes-unknown", DisposeInFlightBecomesUnknown);
    }

    static async Task ApproveUploadLoopback()
    {
        using var root = new TestRoot("happy");
        await using var receiver = new LoopbackUploadReceiver("release-storage", "/release");
        byte[] content = Bytes("artifact-" + new string('x', 4096));
        string digest = EffectDigest.Of(content);
        long deadline = NowMs() + 60_000;
        string dir = root.Dir("ledger");
        using (var ledger = new TaskEffectLedger(dir))
        {
            var approved = Ok(await ledger.HandleAsync(Approval("eff-1", "task-1", "lease-1", 7, "perm-1", receiver.Target(), digest, content.Length, deadline)), "approve");
            Eq("pending", State(approved), "approved state");
            Eq(digest, approved["effect"]!["digest"]!.GetValue<string>(), "digest echoed");
            var uploaded = Ok(await ledger.HandleAsync(Upload("eff-1", "lease-1", 7, "perm-1", content, receiver.Target())), "upload");
            Eq("delivered", State(uploaded), "uploaded state");
            string receipt = uploaded["effect"]!["receipt"]!.GetValue<string>();
            Need(receipt.StartsWith("rcpt_", StringComparison.Ordinal), "receipt recorded");
            Need(receiver.Deliveries("eff-1") == 1, "receiver stored the upload once");
            Eq(digest, receiver.Received[0].Digest, "receiver verified digest");
            Eq("release-storage", receiver.Received[0].Target, "receiver saw target");
            Eq("delivered", uploaded["transport"]!["status"]!.GetValue<string>(), "transport status");
            Err(await ledger.HandleAsync(Upload("eff-1", "lease-1", 7, "perm-1", content, receiver.Target())), "consumed", "second upload");
            Eq(1, receiver.Deliveries("eff-1"), "no duplicate delivery");
        }
        using (var reopened = new TaskEffectLedger(dir))
        {
            var got = Ok(await reopened.HandleAsync(Get("eff-1")), "get after reopen");
            Eq("delivered", State(got), "delivered persisted");
            Err(await reopened.HandleAsync(Upload("eff-1", "lease-1", 7, "perm-1", content, receiver.Target())), "consumed", "upload after reopen");
            Ok(await reopened.HandleAsync(Approval("eff-2", "task-1", "lease-1", 7, "perm-1", receiver.Target(), digest, content.Length, NowMs() + 60_000)), "approve 2");
            var second = Ok(await reopened.HandleAsync(Upload("eff-2", "lease-1", 7, "perm-1", content, receiver.Target())), "upload 2");
            Eq("delivered", State(second), "second delivered");
        }
        Eq(1, receiver.Deliveries("eff-1"), "single delivery after reopen");
    }

    static async Task BindingAndValidation()
    {
        using var root = new TestRoot("binding");
        var time = new ManualTime();
        await using var receiver = new LoopbackUploadReceiver("artifacts", "/put");
        byte[] content = Bytes("hello-managed-upload");
        byte[] tampered = (byte[])content.Clone();
        tampered[0] ^= 0x20;
        string digest = EffectDigest.Of(content);
        using var ledger = new TaskEffectLedger(root.Dir("ledger"), time);

        var remote = Target("release-storage", "example.com", 443, "/upload");
        Err(await ledger.HandleAsync(Approval("bad-1", "t", "l", 1, "p", remote, digest, content.Length, time.NowMs + 60_000)), "non-loopback-target", "remote host");
        remote["host"] = "10.0.0.8";
        Err(await ledger.HandleAsync(Approval("bad-2", "t", "l", 1, "p", remote, digest, content.Length, time.NowMs + 60_000)), "non-loopback-target", "rfc1918 host");
        Err(await ledger.HandleAsync(Approval("bad-3", "t", "l", 1, "p", receiver.Target(), "md5:abc", content.Length, time.NowMs + 60_000)), "invalid-request", "bad digest");
        Err(await ledger.HandleAsync(Approval("bad-4", "t", "l", 1, "p", receiver.Target(), digest, content.Length, time.NowMs)), "deadline-elapsed", "elapsed deadline");

        Ok(await ledger.HandleAsync(Approval("eff-bind", "task-1", "lease-1", 4, "perm-1", receiver.Target(), digest, content.Length, time.NowMs + 60_000)), "approve");
        Err(await ledger.HandleAsync(Approval("eff-bind", "task-1", "lease-1", 4, "perm-1", receiver.Target(), digest, content.Length, time.NowMs + 60_000)), "already-exists", "duplicate id");
        Err(await ledger.HandleAsync(Op("nonsense")), "unknown-op", "unknown op");
        Err(await ledger.HandleAsync(Get("missing")), "not-found", "missing effect");

        var otherTarget = receiver.Target();
        otherTarget["path"] = "/elsewhere";
        Err(await ledger.HandleAsync(Upload("eff-bind", "lease-other", 4, "perm-1", content, receiver.Target())), "lease-mismatch", "lease mismatch");
        Err(await ledger.HandleAsync(Upload("eff-bind", "lease-1", 5, "perm-1", content, receiver.Target())), "lease-mismatch", "epoch mismatch");
        Err(await ledger.HandleAsync(Upload("eff-bind", "lease-1", 4, "perm-other", content, receiver.Target())), "permission-mismatch", "permission mismatch");
        Err(await ledger.HandleAsync(Upload("eff-bind", "lease-1", 4, "perm-1", content, otherTarget)), "target-mismatch", "target mismatch");
        Err(await ledger.HandleAsync(Upload("eff-bind", "lease-1", 4, "perm-1", Bytes("hello-managed-upload!"), receiver.Target())), "length-mismatch", "length mismatch");
        Err(await ledger.HandleAsync(Upload("eff-bind", "lease-1", 4, "perm-1", tampered, receiver.Target())), "digest-mismatch", "digest mismatch");
        Eq("pending", State(Ok(await ledger.HandleAsync(Get("eff-bind")))), "still pending after refusals");
        Eq(0, receiver.Deliveries("eff-bind"), "receiver untouched by refusals");

        var uploaded = Ok(await ledger.HandleAsync(Upload("eff-bind", "lease-1", 4, "perm-1", content)), "upload without presented target");
        Eq("delivered", State(uploaded), "delivered");
        Eq(1, receiver.Deliveries("eff-bind"), "delivered once");

        Ok(await ledger.HandleAsync(Approval("eff-2", "task-2", "lease-2", 1, "perm-2", receiver.Target(), digest, content.Length, time.NowMs + 60_000)), "approve 2");
        var listTask = Ok(await ledger.HandleAsync(Op("list", ("taskId", "task-1"))), "list task");
        Eq(1, listTask["count"]!.GetValue<int>(), "task filter count");
        Eq("eff-bind", listTask["effects"]![0]!["id"]!.GetValue<string>(), "task filter id");
        var listPending = Ok(await ledger.HandleAsync(Op("list", ("taskId", "task-2"), ("state", "pending"))), "list pending");
        Eq(1, listPending["count"]!.GetValue<int>(), "state filter count");
        var listAll = Ok(await ledger.HandleAsync(Op("list")), "list all");
        Eq(2, listAll["count"]!.GetValue<int>(), "all effects");
    }

    static async Task CrashCopyUnknownAndRestore()
    {
        using var root = new TestRoot("crash");
        var transport = new GatedTransport();
        byte[] content = Bytes("crash-window-content");
        string digest = EffectDigest.Of(content);
        string dir = root.Dir("ledger");
        string copy = root.Dir("copy");
        using (var ledger = new TaskEffectLedger(dir, transport: transport))
        {
            Ok(await ledger.HandleAsync(Approval("eff-crash", "task-c", "lease-c", 2, "perm-c", Target(), digest, content.Length, NowMs() + 60_000)), "approve");
            var upload = ledger.HandleAsync(Upload("eff-crash", "lease-c", 2, "perm-c", content));
            await transport.Entered.WaitAsync(TimeSpan.FromSeconds(5));
            Need(!upload.IsCompleted, "upload still blocked in transport");
            string journal = LastJournalRecord(dir, "eff-crash");
            Need(journal.Contains("\"state\":\"sending\"", StringComparison.Ordinal), "consume was journaled as sending before transport");
            System.IO.Directory.CreateDirectory(copy);
            CopyShared(Path.Combine(dir, "effects.log"), Path.Combine(copy, "effects.log"));
            transport.ReleaseUnknown("abandoned");
            var settled = Ok(await upload, "settle after release");
            Eq("unknown", State(settled), "original ledger recorded unknown");
        }
        string copiedJournal = ReadShared(Path.Combine(copy, "effects.log"));
        Need(copiedJournal.Contains("\"state\":\"sending\"", StringComparison.Ordinal), "copied journal has sending");
        var noSend = new DelegateTransport((_, _) => throw new InvalidOperationException("must not send"));
        using (var recovered = new TaskEffectLedger(copy, transport: noSend))
        {
            var got = Ok(await recovered.HandleAsync(Get("eff-crash")), "get recovered");
            Eq("unknown", State(got), "sending became unknown on load");
            Eq("host-restarted", got["effect"]!["reason"]!.GetValue<string>(), "restart reason");
            Err(await recovered.HandleAsync(Upload("eff-crash", "lease-c", 2, "perm-c", content)), "unreconciled", "no silent retry");
            Eq(0, noSend.Calls, "no transport after crash recovery");
            var reconciled = Ok(await recovered.HandleAsync(Op("reconcile", ("id", "eff-crash"), ("outcome", "delivered"), ("evidence", "receiver ack log"))), "reconcile");
            Eq("delivered", State(reconciled), "reconciled delivered");
            Err(await recovered.HandleAsync(Upload("eff-crash", "lease-c", 2, "perm-c", content)), "consumed", "still single use");
        }
        using (var again = new TaskEffectLedger(copy))
        {
            Eq("delivered", State(Ok(await again.HandleAsync(Get("eff-crash")))), "reconcile persisted");
        }

        // Pending approvals survive a clean host restart; revoked ones stay revoked.
        string dir2 = root.Dir("ledger2");
        using (var ledger = new TaskEffectLedger(dir2))
        {
            Ok(await ledger.HandleAsync(Approval("eff-keep", "task-k", "lease-k", 1, "perm-k", Target(), digest, content.Length, NowMs() + 60_000)), "approve keep");
            Ok(await ledger.HandleAsync(Approval("eff-stop", "task-k", "lease-k", 1, "perm-k", Target(), digest, content.Length, NowMs() + 60_000)), "approve stop");
            var revoked = Ok(await ledger.HandleAsync(Op("revoke", ("id", "eff-stop"), ("reason", "operator denied"))), "revoke");
            Eq("revoked", State(revoked), "revoked pending");
        }
        using (var ledger = new TaskEffectLedger(dir2))
        {
            Eq("pending", State(Ok(await ledger.HandleAsync(Get("eff-keep")))), "pending kept");
            Eq("revoked", State(Ok(await ledger.HandleAsync(Get("eff-stop")))), "revoked kept");
            Err(await ledger.HandleAsync(Upload("eff-stop", "lease-k", 1, "perm-k", content)), "revoked", "revoked after restart");
        }
    }

    static async Task RevocationScopesAndInFlight()
    {
        using var root = new TestRoot("revoke");
        byte[] content = Bytes("revocation-content");
        string digest = EffectDigest.Of(content);
        JsonObject target = Target();
        string dir = root.Dir("ledger");
        using (var ledger = new TaskEffectLedger(dir))
        {
            foreach (var (id, task, lease, perm) in new[]
            {
                ("eff-1", "task-1", "lease-1", "perm-1"),
                ("eff-2", "task-1", "lease-1", "perm-1"),
                ("eff-3", "task-1", "lease-2", "perm-2"),
                ("eff-4", "task-2", "lease-1", "perm-2"),
                ("eff-6", "task-3", "lease-3", "perm-3"),
            })
                Ok(await ledger.HandleAsync(Approval(id, task, lease, 1, perm, target, digest, content.Length, NowMs() + 60_000)), $"approve {id}");

            var byId = Ok(await ledger.HandleAsync(Op("revoke", ("id", "eff-1"), ("reason", "wrong artifact"))), "revoke id");
            Eq("revoked", State(byId), "revoked state");
            Eq(true, byId["changed"]!.GetValue<bool>(), "changed");
            Eq(false, Ok(await ledger.HandleAsync(Op("revoke", ("id", "eff-1"))), "revoke id again")["changed"]!.GetValue<bool>(), "idempotent revoke");
            Err(await ledger.HandleAsync(Upload("eff-1", "lease-1", 1, "perm-1", content)), "revoked", "upload revoked");

            var leaseRevoke = Ok(await ledger.HandleAsync(Op("revoke", ("leaseId", "lease-1"), ("reason", "lease released"))), "revoke lease");
            Eq(2, leaseRevoke["changed"]!.GetValue<int>(), "lease revoked two pending");
            var leaseIds = leaseRevoke["revoked"]!.AsArray().Select(n => n!.GetValue<string>()).OrderBy(x => x).ToArray();
            Eq("eff-2,eff-4", string.Join(",", leaseIds), "lease scope ids");
            Eq("pending", State(Ok(await ledger.HandleAsync(Get("eff-3")))), "other lease untouched");
            Err(await ledger.HandleAsync(Approval("eff-new", "task-1", "lease-1", 1, "perm-9", target, digest, content.Length, NowMs() + 60_000)), "lease-revoked", "new approval on revoked lease");

            var permRevoke = Ok(await ledger.HandleAsync(Op("revoke", ("permissionId", "perm-2"))), "revoke permission");
            Eq(1, permRevoke["changed"]!.GetValue<int>(), "permission revoked eff-3");
            var taskRevoke = Ok(await ledger.HandleAsync(Op("revoke", ("taskId", "task-3"))), "revoke task");
            Eq(1, taskRevoke["changed"]!.GetValue<int>(), "task revoked eff-6");
            Err(await ledger.HandleAsync(Approval("eff-7", "task-1", "lease-2", 1, "perm-2", target, digest, content.Length, NowMs() + 60_000)), "permission-revoked", "new approval on revoked permission");
        }
        using (var ledger = new TaskEffectLedger(dir))
        {
            Eq("revoked", State(Ok(await ledger.HandleAsync(Get("eff-2")))), "revocation persisted");
            Err(await ledger.HandleAsync(Approval("eff-8", "task-1", "lease-1", 1, "perm-1", target, digest, content.Length, NowMs() + 60_000)), "lease-revoked", "lease tombstone persisted");
            Err(await ledger.HandleAsync(Approval("eff-9", "task-1", "lease-9", 1, "perm-2", target, digest, content.Length, NowMs() + 60_000)), "permission-revoked", "permission tombstone persisted");
        }

        var gated = new GatedTransport();
        using (var ledger = new TaskEffectLedger(root.Dir("inflight"), transport: gated))
        {
            Ok(await ledger.HandleAsync(Approval("eff-run", "task-r", "lease-r", 1, "perm-r", target, digest, content.Length, NowMs() + 60_000)), "approve inflight");
            var upload = ledger.HandleAsync(Upload("eff-run", "lease-r", 1, "perm-r", content));
            await gated.Entered.WaitAsync(TimeSpan.FromSeconds(5));
            var revoked = Ok(await ledger.HandleAsync(Op("revoke", ("id", "eff-run"), ("reason", "operator stopped"))), "revoke inflight");
            Eq("sending", State(revoked), "revoke reports the in-flight state it marked");
            Need(revoked["effect"]!["revokedAt"] is not null, "revokedAt recorded");
            Eq("operator stopped", revoked["effect"]!["revokeReason"]!.GetValue<string>(), "revoke reason");
            await Until(() => gated.Cancelled, 3000, "transport token was cancelled by revoke");
            var settled = Ok(await upload, "inflight settle");
            Eq("notDelivered", State(settled), "cancelled send is notDelivered");
            Need(settled["effect"]!["revokedAt"] is not null, "revokedAt preserved after settle");
            Eq(1, gated.Calls, "transport called once");
            Err(await ledger.HandleAsync(Upload("eff-run", "lease-r", 1, "perm-r", content)), "consumed", "revoked-consumed approval");
        }

        // A transport that finishes after revocation keeps the factual delivery.
        var late = new TaskCompletionSource<EffectSendResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var ignoring = new DelegateTransport(async (_, _) => { entered.TrySetResult(); return await late.Task; });
        using (var ledger = new TaskEffectLedger(root.Dir("late"), transport: ignoring))
        {
            Ok(await ledger.HandleAsync(Approval("eff-late", "task-r", "lease-r", 1, "perm-r", target, digest, content.Length, NowMs() + 60_000)), "approve late");
            var upload = ledger.HandleAsync(Upload("eff-late", "lease-r", 1, "perm-r", content));
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            var revoked = Ok(await ledger.HandleAsync(Op("revoke", ("id", "eff-late"), ("reason", "too late"))), "revoke late");
            Eq("sending", State(revoked), "late send still sending");
            late.SetResult(EffectSendResult.Delivered("rcpt_late", content.Length));
            var settled = Ok(await upload, "late settle");
            Eq("delivered", State(settled), "factual delivery wins over revoke");
            Need(settled["effect"]!["revokedAt"] is not null, "revocation note kept");
            Eq("rcpt_late", settled["effect"]!["receipt"]!.GetValue<string>(), "receipt kept");
        }
    }

    static async Task DisconnectAndReconcile()
    {
        using var root = new TestRoot("reconcile");
        await using var receiver = new LoopbackUploadReceiver("store", "/upload");
        byte[] content = Bytes("reconciliation-payload-" + new string('y', 2048));
        string digest = EffectDigest.Of(content);
        static long Deadline() => NowMs() + 60_000;
        string dir = root.Dir("ledger");
        using (var ledger = new TaskEffectLedger(dir))
        {
            receiver.Behavior = "dropAfterStore";
            Ok(await ledger.HandleAsync(Approval("eff-a", "task-d", "lease-d", 3, "perm-d", receiver.Target(), digest, content.Length, Deadline())), "approve a");
            var a = Ok(await ledger.HandleAsync(Upload("eff-a", "lease-d", 3, "perm-d", content, receiver.Target())), "upload a");
            Eq("unknown", State(a), "no ack -> unknown");
            Eq("unknown", a["transport"]!["status"]!.GetValue<string>(), "transport status unknown");
            Eq(1, receiver.Deliveries("eff-a"), "receiver did store the payload");
            Err(await ledger.HandleAsync(Upload("eff-a", "lease-d", 3, "perm-d", content)), "unreconciled", "unknown never auto-retries");
            Eq(1, receiver.Deliveries("eff-a"), "receiver still once");
            var reconciled = Ok(await ledger.HandleAsync(Op("reconcile", ("id", "eff-a"), ("outcome", "delivered"), ("evidence", "receiver journal 08:12:03"))), "reconcile a");
            Eq("delivered", State(reconciled), "reconciled delivered");
            Eq("receiver journal 08:12:03", reconciled["effect"]!["evidence"]!.GetValue<string>(), "evidence stored");
            Err(await ledger.HandleAsync(Upload("eff-a", "lease-d", 3, "perm-d", content)), "consumed", "delivered stays single use");
            Err(await ledger.HandleAsync(Op("reconcile", ("id", "eff-a"), ("outcome", "delivered"))), "invalid-state", "reconcile terminal");

            receiver.Behavior = "dropBeforeStore";
            Ok(await ledger.HandleAsync(Approval("eff-b", "task-d", "lease-d", 3, "perm-d", receiver.Target(), digest, content.Length, Deadline())), "approve b");
            var b = Ok(await ledger.HandleAsync(Upload("eff-b", "lease-d", 3, "perm-d", content)), "upload b");
            Eq("unknown", State(b), "b unknown");
            Eq(0, receiver.Deliveries("eff-b"), "receiver never stored b");
            var rb = Ok(await ledger.HandleAsync(Op("reconcile", ("id", "eff-b"), ("outcome", "notDelivered"), ("evidence", "receiver journal empty"))), "reconcile b");
            Eq("notDelivered", State(rb), "b notDelivered");
            Err(await ledger.HandleAsync(Upload("eff-b", "lease-d", 3, "perm-d", content)), "consumed", "notDelivered still consumed");

            receiver.Behavior = "reject";
            Ok(await ledger.HandleAsync(Approval("eff-c", "task-d", "lease-d", 3, "perm-d", receiver.Target(), digest, content.Length, Deadline())), "approve c");
            var c = Ok(await ledger.HandleAsync(Upload("eff-c", "lease-d", 3, "perm-d", content)), "upload c");
            Eq("notDelivered", State(c), "rejected is notDelivered");
            Eq("receiver-policy", c["transport"]!["reason"]!.GetValue<string>(), "rejection reason");

            receiver.Behavior = "dropAfterStore";
            Ok(await ledger.HandleAsync(Approval("eff-d", "task-d", "lease-d", 3, "perm-d", receiver.Target(), digest, content.Length, Deadline())), "approve d");
            Eq("unknown", State(Ok(await ledger.HandleAsync(Upload("eff-d", "lease-d", 3, "perm-d", content)))), "d unknown");
            Err(await ledger.HandleAsync(Op("snapshot.begin", ("taskId", "task-d"))), "unresolved-effects", "snapshot blocked by unknown");
            var rd = Ok(await ledger.HandleAsync(Op("reconcile", ("id", "eff-d"), ("outcome", "unresolved"), ("evidence", "no receiver record"))), "reconcile d unresolved");
            Eq("unresolved", State(rd), "d unresolved");
            Err(await ledger.HandleAsync(Upload("eff-d", "lease-d", 3, "perm-d", content)), "consumed", "unresolved never retried");
            var snapshot = Ok(await ledger.HandleAsync(Op("snapshot.begin", ("taskId", "task-d"))), "snapshot after unresolved");
            Ok(await ledger.HandleAsync(Op("snapshot.abort", ("taskId", "task-d"), ("token", snapshot["token"]!.GetValue<string>()))), "abort snapshot");
        }

        var gated = new GatedTransport { CancelResult = EffectSendResult.Unknown("cancelled in flight") };
        using (var ledger = new TaskEffectLedger(root.Dir("inflight"), transport: gated))
        {
            Ok(await ledger.HandleAsync(Approval("eff-e", "task-e", "lease-e", 1, "perm-e", Target(), digest, content.Length, Deadline())), "approve e");
            Ok(await ledger.HandleAsync(Approval("eff-f", "task-e", "lease-e", 1, "perm-e", Target(), digest, content.Length, Deadline())), "approve f");
            var upload = ledger.HandleAsync(Upload("eff-e", "lease-e", 1, "perm-e", content));
            await gated.Entered.WaitAsync(TimeSpan.FromSeconds(5));
            var disconnected = Ok(await ledger.HandleAsync(Op("disconnect", ("leaseId", "lease-e"), ("revokePending", true))), "disconnect");
            Eq(2, disconnected["changed"]!.GetValue<int>(), "disconnect changed in-flight and pending");
            Eq(1, disconnected["unknown"]!.AsArray().Count, "one in-flight became unknown");
            Eq("eff-e", disconnected["unknown"]![0]!.GetValue<string>(), "in-flight became unknown");
            Eq(1, disconnected["revoked"]!.AsArray().Count, "one pending revoked on request");
            Eq("eff-f", disconnected["revoked"]![0]!.GetValue<string>(), "pending revoked on request");
            var settled = Ok(await upload, "upload after disconnect");
            Eq("unknown", State(settled), "stays unknown after cancelled transport");
            Err(await ledger.HandleAsync(Upload("eff-e", "lease-e", 1, "perm-e", content)), "unreconciled", "unknown awaits reconcile");
            var reconciled = Ok(await ledger.HandleAsync(Op("reconcile", ("id", "eff-e"), ("outcome", "delivered"), ("receipt", "rcpt_recovered"), ("evidence", "receiver log"))), "reconcile e");
            Eq("delivered", State(reconciled), "e reconciled delivered");
            Eq("rcpt_recovered", reconciled["effect"]!["receipt"]!.GetValue<string>(), "receipt from reconcile");
            Eq(0, Ok(await ledger.HandleAsync(Op("disconnect", ("leaseId", "lease-absent"))), "disconnect empty")["changed"]!.GetValue<int>(), "nothing to disconnect");
        }

        var blocking = new GatedTransport { CancelResult = EffectSendResult.Unknown("mid-flight") };
        using (var ledger = new TaskEffectLedger(root.Dir("confirm"), transport: blocking))
        {
            Ok(await ledger.HandleAsync(Approval("eff-g", "task-g", "lease-g", 1, "perm-g", Target(), digest, content.Length, Deadline())), "approve g");
            var upload = ledger.HandleAsync(Upload("eff-g", "lease-g", 1, "perm-g", content));
            await blocking.Entered.WaitAsync(TimeSpan.FromSeconds(5));
            var confirmed = Ok(await ledger.HandleAsync(Op("confirm", ("id", "eff-g"), ("outcome", "delivered"), ("receipt", "rcpt_cb"), ("evidence", "receiver callback"))), "confirm while sending");
            Eq("delivered", State(confirmed), "confirmed delivered");
            var settled = Ok(await upload, "upload after confirm");
            Eq("delivered", State(settled), "late transport result does not overwrite confirm");
            Eq("rcpt_cb", settled["effect"]!["receipt"]!.GetValue<string>(), "confirm receipt kept");
            Err(await ledger.HandleAsync(Op("confirm", ("id", "eff-g"), ("outcome", "notDelivered"))), "invalid-state", "confirm terminal");
            Err(await ledger.HandleAsync(Op("confirm", ("id", "eff-g"), ("outcome", "maybe"))), "invalid-request", "bad confirm outcome");
        }
    }

    static async Task HostDeadlineExpiry()
    {
        using var root = new TestRoot("deadline");
        var time = new ManualTime();
        await using (var receiver = new LoopbackUploadReceiver("deadline", "/upload"))
        {
            byte[] content = Bytes("deadline-payload");
            string digest = EffectDigest.Of(content);
            string dir = root.Dir("ledger");
            using (var ledger = new TaskEffectLedger(dir, time))
            {
                Ok(await ledger.HandleAsync(Approval("eff-exp", "task-x", "lease-x", 1, "perm-x", receiver.Target(), digest, content.Length, time.NowMs + 5_000)), "approve exp");
                Ok(await ledger.HandleAsync(Approval("eff-sweep", "task-x", "lease-x", 1, "perm-x", receiver.Target(), digest, content.Length, time.NowMs + 1_000)), "approve sweep");
                time.Advance(1_500);
                var swept = Ok(await ledger.HandleAsync(Op("sweep")), "sweep");
                Eq(1, swept["expired"]!.AsArray().Count, "sweep expired one");
                Eq("eff-sweep", swept["expired"]![0]!.GetValue<string>(), "sweep id");
                Eq("expired", State(Ok(await ledger.HandleAsync(Get("eff-sweep")))), "sweep persisted");
                time.Advance(4_000);
                Err(await ledger.HandleAsync(Upload("eff-exp", "lease-x", 1, "perm-x", content, receiver.Target())), "expired", "upload after host deadline");
                var got = Ok(await ledger.HandleAsync(Get("eff-exp")), "get expired");
                Eq("expired", State(got), "expired state");
                Eq("deadline", got["effect"]!["reason"]!.GetValue<string>(), "expiry reason");
                Eq(0, receiver.Deliveries("eff-exp"), "expired approval never sent");
            }
            using (var ledger = new TaskEffectLedger(dir, time))
            {
                Eq("expired", State(Ok(await ledger.HandleAsync(Get("eff-exp")))), "expiry persisted");
                Err(await ledger.HandleAsync(Upload("eff-exp", "lease-x", 1, "perm-x", content, receiver.Target())), "expired", "expired after reopen");
            }
        }

        // Host deadline also bounds a send that is already in flight (real clock).
        var hanging = new DelegateTransport(async (_, cancel) =>
        {
            try { await Task.Delay(Timeout.Infinite, cancel).ConfigureAwait(false); return EffectSendResult.Delivered("impossible", 0); }
            catch (OperationCanceledException) { return EffectSendResult.Unknown("host deadline cancelled send"); }
        });
        using (var ledger = new TaskEffectLedger(root.Dir("inflight"), transport: hanging))
        {
            byte[] content = Bytes("slow-send");
            string digest = EffectDigest.Of(content);
            Ok(await ledger.HandleAsync(Approval("eff-slow", "task-s", "lease-s", 1, "perm-s", Target(), digest, content.Length, NowMs() + 250)), "approve slow");
            var watch = System.Diagnostics.Stopwatch.StartNew();
            var result = Ok(await ledger.HandleAsync(Upload("eff-slow", "lease-s", 1, "perm-s", content)), "slow upload");
            watch.Stop();
            Eq("unknown", State(result), "deadline-aborted send is unknown");
            Need(watch.ElapsedMilliseconds < 5000, "deadline cancelled the send promptly");
            Need(watch.ElapsedMilliseconds >= 150, "send was not cancelled before its deadline");
            Ok(await ledger.HandleAsync(Op("reconcile", ("id", "eff-slow"), ("outcome", "notDelivered"), ("evidence", "transport report"))), "reconcile slow");
        }
    }

    static async Task TransportContractAndAuthority()
    {
        using var root = new TestRoot("contract");
        byte[] content = Bytes("contract-content");
        string digest = EffectDigest.Of(content);
        JsonObject target = Target("artifacts", "127.0.0.1", 4567, "/put");
        long deadline = NowMs() + 60_000;
        EffectSendRequest? seen = null;
        var transport = new DelegateTransport((request, _) =>
        {
            seen = request;
            return Task.FromResult(EffectSendResult.Delivered(null, request.Length));
        });
        using (var ledger = new TaskEffectLedger(root.Dir("one"), transport: transport))
        {
            Ok(await ledger.HandleAsync(Approval("eff-c1", "task-c", "lease-c", 9, "perm-c", target, digest, content.Length, deadline)), "approve c1");
            var uploaded = Ok(await ledger.HandleAsync(Upload("eff-c1", "lease-c", 9, "perm-c", content)), "upload c1");
            Eq("delivered", State(uploaded), "delivered without receipt");
            Need(seen != null, "transport invoked");
            Eq("eff-c1", seen!.Id, "request id");
            Eq("task-c", seen.TaskId, "request task");
            Eq("lease-c", seen.LeaseId, "request lease");
            Eq(9L, seen.LeaseEpoch, "request epoch");
            Eq("perm-c", seen.PermissionId, "request permission");
            Eq(target.ToJsonString(), seen.Target.ToJson().ToJsonString(), "request target");
            Eq(digest, seen.Digest, "request digest");
            Eq((long)content.Length, seen.Length, "request length");
            Need(seen.Content.Span.SequenceEqual(content), "request content bytes");
            Eq(deadline, seen.Deadline, "request deadline");
            Eq(1, transport.Calls, "one send");
        }
        var throwing = new DelegateTransport((_, _) => throw new InvalidOperationException("boom"));
        using (var ledger = new TaskEffectLedger(root.Dir("two"), transport: throwing))
        {
            Ok(await ledger.HandleAsync(Approval("eff-c2", "task-c", "lease-c", 1, "perm-c", target, digest, content.Length, deadline)), "approve c2");
            var uploaded = Ok(await ledger.HandleAsync(Upload("eff-c2", "lease-c", 1, "perm-c", content)), "upload throwing transport");
            Eq("unknown", State(uploaded), "transport exception is unknown");
            Eq("unknown", uploaded["transport"]!["status"]!.GetValue<string>(), "transport status unknown");
            Need(uploaded["transport"]!["reason"]!.GetValue<string>().StartsWith("transport-error:", StringComparison.Ordinal), "transport error reason");
        }
        var authority = new FakeAuthority();
        var immediate = new DelegateTransport((request, _) => Task.FromResult(EffectSendResult.Delivered("rcpt_auth", request.Length)));
        using (var ledger = new TaskEffectLedger(root.Dir("three"), transport: immediate, authority: authority))
        {
            authority.LeaseOk = false;
            Err(await ledger.HandleAsync(Approval("eff-c3", "task-c", "lease-c", 1, "perm-c", target, digest, content.Length, deadline)), "lease-inactive", "inactive lease");
            authority.LeaseOk = true;
            authority.PermissionOk = false;
            Err(await ledger.HandleAsync(Approval("eff-c3", "task-c", "lease-c", 1, "perm-c", target, digest, content.Length, deadline)), "permission-inactive", "inactive permission");
            authority.PermissionOk = true;
            Ok(await ledger.HandleAsync(Approval("eff-c3", "task-c", "lease-c", 1, "perm-c", target, digest, content.Length, deadline)), "approve c3");
            authority.PermissionOk = false;
            Err(await ledger.HandleAsync(Upload("eff-c3", "lease-c", 1, "perm-c", content)), "permission-inactive", "permission revoked externally");
            Eq("pending", State(Ok(await ledger.HandleAsync(Get("eff-c3")))), "still pending after authority refusal");
            authority.PermissionOk = true;
            var uploaded = Ok(await ledger.HandleAsync(Upload("eff-c3", "lease-c", 1, "perm-c", content)), "approve+upload");
            Eq("delivered", State(uploaded), "delivered after authority restored");
            Need(authority.LeaseChecks > 0 && authority.PermissionChecks > 0, "authority consulted");
        }
    }

    static async Task CancelBeforeConsume()
    {
        using var root = new TestRoot("cancel");
        byte[] content = Bytes("cancel-content");
        string digest = EffectDigest.Of(content);
        var transport = new GatedTransport();
        using var ledger = new TaskEffectLedger(root.Dir("ledger"), transport: transport);
        Ok(await ledger.HandleAsync(Approval("eff-x", "task-x", "lease-x", 1, "perm-x", Target(), digest, content.Length, NowMs() + 60_000)), "approve");
        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();
        Err(await ledger.HandleAsync(Upload("eff-x", "lease-x", 1, "perm-x", content), cancelled.Token), "cancelled", "pre-cancelled upload");
        Eq("pending", State(Ok(await ledger.HandleAsync(Get("eff-x")))), "pending kept after pre-cancel");
        Eq(0, transport.Calls, "no transport on pre-cancel");

        using var race = new CancellationTokenSource();
        var upload = ledger.HandleAsync(Upload("eff-x", "lease-x", 1, "perm-x", content), race.Token);
        await transport.Entered.WaitAsync(TimeSpan.FromSeconds(5));
        race.Cancel();
        await Until(() => transport.Cancelled, 3000, "cancel reaches in-flight transport");
        var settled = Ok(await upload, "cancelled in-flight upload");
        Eq("notDelivered", State(settled), "transport reported notDelivered");
        Err(await ledger.HandleAsync(Upload("eff-x", "lease-x", 1, "perm-x", content)), "consumed", "consumed after cancel");
    }

    static async Task DisposeInFlightBecomesUnknown()
    {
        using var root = new TestRoot("dispose");
        byte[] content = Bytes("dispose-inflight");
        string digest = EffectDigest.Of(content);
        string dir = root.Dir("ledger");
        var gate = new GatedTransport { CancelResult = EffectSendResult.Unknown("cancelled by dispose") };
        var ledger = new TaskEffectLedger(dir, transport: gate);
        Ok(await ledger.HandleAsync(Approval("eff-d", "task-d", "lease-d", 1, "perm-d", Target(), digest, content.Length, NowMs() + 60_000)), "approve");
        var upload = ledger.HandleAsync(Upload("eff-d", "lease-d", 1, "perm-d", content));
        await gate.Entered.WaitAsync(TimeSpan.FromSeconds(5));
        ledger.Dispose();
        var settled = Ok(await upload, "settled after dispose");
        Eq("unknown", State(settled), "disposed ledger reports unknown");
        using var reopened = new TaskEffectLedger(dir);
        var got = Ok(await reopened.HandleAsync(Get("eff-d")), "get after dispose");
        Eq("unknown", State(got), "dispose persisted unknown");
        Eq("host-closed", got["effect"]!["reason"]!.GetValue<string>(), "dispose reason");
        Err(await reopened.HandleAsync(Upload("eff-d", "lease-d", 1, "perm-d", content)), "unreconciled", "no retry after dispose");
    }
}
