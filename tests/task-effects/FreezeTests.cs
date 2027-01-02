// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text.Json.Nodes;
using Chrix.Product.Tasks.Effects;
using static Chrix.TaskEffects.Tests.Kit;

namespace Chrix.TaskEffects.Tests;

internal static class FreezeTests
{
    public static void Register()
    {
        Program.Add("freeze-snapshot-failed-unfreeze", FreezeSnapshotAndUnfreeze);
        Program.Add("freeze-other-tasks-independent", FreezeOtherTasksIndependent);
    }

    static async Task FreezeSnapshotAndUnfreeze()
    {
        using var root = new TestRoot("freeze");
        byte[] content = Bytes("freeze-content");
        string digest = EffectDigest.Of(content);
        JsonObject target = Target();
        var time = new ManualTime();
        var gate = new GatedTransport();
        using var ledger = new TaskEffectLedger(root.Dir("ledger"), time, gate);
        long Deadline() => time.NowMs + 60_000;

        Ok(await ledger.HandleAsync(Approval("eff-1", "task-f", "lease-f", 1, "perm-f", target, digest, content.Length, Deadline())), "approve 1");

        var frozen = Ok(await ledger.HandleAsync(Op("freeze", ("taskId", "task-f"), ("holder", "edit"), ("reason", "prepare snapshot"))), "freeze edit");
        Eq(true, frozen["frozen"]!.GetValue<bool>(), "frozen");
        Eq(1, frozen["holders"]!.AsArray().Count, "one holder");
        Err(await ledger.HandleAsync(Approval("eff-2", "task-f", "lease-f", 1, "perm-f", target, digest, content.Length, Deadline())), "frozen", "approve while frozen");
        Err(await ledger.HandleAsync(Upload("eff-1", "lease-f", 1, "perm-f", content)), "frozen", "upload while frozen");
        Eq("pending", State(Ok(await ledger.HandleAsync(Get("eff-1")))), "pending kept while frozen");
        Eq(0, gate.Calls, "no send while frozen");
        var again = Ok(await ledger.HandleAsync(Op("freeze", ("taskId", "task-f"), ("holder", "edit"))), "freeze idempotent");
        Eq(true, again["alreadyHeld"]!.GetValue<bool>(), "already held");
        Eq(1, again["holders"]!.AsArray().Count, "still one holder");

        Ok(await ledger.HandleAsync(Op("freeze", ("taskId", "task-f"), ("holder", "pause"))), "freeze pause");
        var unfreezeEdit = Ok(await ledger.HandleAsync(Op("unfreeze", ("taskId", "task-f"), ("holder", "edit"))), "unfreeze edit");
        Eq(true, unfreezeEdit["released"]!.GetValue<bool>(), "released edit");
        Eq(true, unfreezeEdit["frozen"]!.GetValue<bool>(), "pause keeps frozen");
        Eq(false, Ok(await ledger.HandleAsync(Op("unfreeze", ("taskId", "task-f"), ("holder", "edit"))), "unfreeze edit again")["released"]!.GetValue<bool>(), "second unfreeze no-op");
        Eq(false, Ok(await ledger.HandleAsync(Op("unfreeze", ("taskId", "task-f"), ("holder", "ghost"))), "unfreeze ghost")["released"]!.GetValue<bool>(), "unknown holder no-op");
        var status = Ok(await ledger.HandleAsync(Op("status", ("taskId", "task-f"))), "status");
        Eq(true, status["frozen"]!.GetValue<bool>(), "status frozen");
        Eq(1, status["counts"]!["pending"]!.GetValue<int>(), "status pending count");
        Eq(0, status["unresolved"]!.AsArray().Count, "status unresolved empty");

        // Non-strict snapshot allows pending approvals but still adds its own holder.
        var snap = Ok(await ledger.HandleAsync(Op("snapshot.begin", ("taskId", "task-f"))), "snapshot with pending");
        string token = snap["token"]!.GetValue<string>();
        Eq(1, snap["pending"]!.GetValue<int>(), "pending reported");
        Eq(2, snap["holders"]!.AsArray().Count, "pause + snapshot holder");
        var commit = Ok(await ledger.HandleAsync(Op("snapshot.commit", ("taskId", "task-f"), ("token", token))), "commit");
        Eq(true, commit["released"]!.GetValue<bool>(), "snapshot holder released");
        Eq(true, commit["frozen"]!.GetValue<bool>(), "pause still held");
        Eq(false, Ok(await ledger.HandleAsync(Op("snapshot.commit", ("taskId", "task-f"), ("token", token))), "commit again")["released"]!.GetValue<bool>(), "second commit no-op");

        var strict = Err(await ledger.HandleAsync(Op("snapshot.begin", ("taskId", "task-f"), ("strict", true))), "unresolved-effects", "strict snapshot pending");
        Eq("pending", strict["unresolved"]![0]!["state"]!.GetValue<string>(), "strict unresolved pending");
        Eq(1, Ok(await ledger.HandleAsync(Op("status", ("taskId", "task-f"))))["holders"]!.AsArray().Count, "refused strict added no holder");
        Ok(await ledger.HandleAsync(Op("unfreeze", ("taskId", "task-f"), ("holder", "pause"))), "unfreeze last");
        Eq(false, Ok(await ledger.HandleAsync(Op("status", ("taskId", "task-f"))))["frozen"]!.GetValue<bool>(), "not frozen");

        // In-flight send blocks snapshot.begin until settled.
        var upload = ledger.HandleAsync(Upload("eff-1", "lease-f", 1, "perm-f", content));
        await gate.Entered.WaitAsync(TimeSpan.FromSeconds(5));
        var blocked = Err(await ledger.HandleAsync(Op("snapshot.begin", ("taskId", "task-f"))), "unresolved-effects", "snapshot during send");
        Eq("sending", blocked["unresolved"]![0]!["state"]!.GetValue<string>(), "unresolved sending");
        Eq(false, blocked["frozen"]!.GetValue<bool>(), "refused snapshot did not freeze");
        gate.ReleaseDelivered("rcpt_f");
        Eq("delivered", State(Ok(await upload, "upload settle")), "delivered");
        var snap2 = Ok(await ledger.HandleAsync(Op("snapshot.begin", ("taskId", "task-f"))), "snapshot after settle");
        string token2 = snap2["token"]!.GetValue<string>();

        // Failed snapshot path: abort releases only the snapshot holder, never an unrelated freeze.
        Ok(await ledger.HandleAsync(Op("freeze", ("taskId", "task-f"), ("holder", "operator"))), "freeze operator");
        var abort = Ok(await ledger.HandleAsync(Op("snapshot.abort", ("taskId", "task-f"), ("token", token2))), "abort");
        Eq(true, abort["released"]!.GetValue<bool>(), "abort released snapshot holder");
        Eq(true, abort["frozen"]!.GetValue<bool>(), "operator holder untouched");
        Eq(1, abort["holders"]!.AsArray().Count, "only operator remains");
        Eq("operator", abort["holders"]![0]!["holder"]!.GetValue<string>(), "remaining holder is operator");
        Eq(false, Ok(await ledger.HandleAsync(Op("snapshot.abort", ("taskId", "task-f"), ("token", token2))), "abort again")["released"]!.GetValue<bool>(), "abort idempotent");
        Ok(await ledger.HandleAsync(Op("unfreeze", ("taskId", "task-f"), ("holder", "operator"))), "unfreeze operator");

        // Unknown outcome also blocks snapshot until reconciled.
        var unknown = new DelegateTransport((request, _) => Task.FromResult(EffectSendResult.Unknown("lost", request.Length)));
        using (var ledger2 = new TaskEffectLedger(root.Dir("unknown"), time, unknown))
        {
            Ok(await ledger2.HandleAsync(Approval("eff-u", "task-u", "lease-u", 1, "perm-u", target, digest, content.Length, Deadline())), "approve u");
            Eq("unknown", State(Ok(await ledger2.HandleAsync(Upload("eff-u", "lease-u", 1, "perm-u", content)))), "unknown recorded");
            var blockedUnknown = Err(await ledger2.HandleAsync(Op("snapshot.begin", ("taskId", "task-u"))), "unresolved-effects", "unknown blocks snapshot");
            Eq("unknown", blockedUnknown["unresolved"]![0]!["state"]!.GetValue<string>(), "unresolved unknown");
            Ok(await ledger2.HandleAsync(Op("reconcile", ("id", "eff-u"), ("outcome", "delivered"), ("evidence", "log"))), "reconcile u");
            var unblocked = Ok(await ledger2.HandleAsync(Op("snapshot.begin", ("taskId", "task-u"))), "snapshot after reconcile");
            Ok(await ledger2.HandleAsync(Op("snapshot.commit", ("taskId", "task-u"), ("token", unblocked["token"]!.GetValue<string>()))), "commit u");
        }
    }

    static async Task FreezeOtherTasksIndependent()
    {
        using var root = new TestRoot("freeze-tasks");
        byte[] content = Bytes("freeze-task-content");
        string digest = EffectDigest.Of(content);
        var time = new ManualTime();
        var immediate = new DelegateTransport((request, _) => Task.FromResult(EffectSendResult.Delivered("rcpt", request.Length)));
        using var ledger = new TaskEffectLedger(root.Dir("ledger"), time, immediate);
        long deadline = time.NowMs + 60_000;
        Ok(await ledger.HandleAsync(Approval("eff-a", "task-a", "lease-a", 1, "perm-a", Target(), digest, content.Length, deadline)), "approve a");
        Ok(await ledger.HandleAsync(Approval("eff-b", "task-b", "lease-b", 1, "perm-b", Target(), digest, content.Length, deadline)), "approve b");
        Ok(await ledger.HandleAsync(Op("freeze", ("taskId", "task-a"), ("holder", "snap"))), "freeze a");
        Err(await ledger.HandleAsync(Upload("eff-a", "lease-a", 1, "perm-a", content)), "frozen", "task-a frozen");
        Eq("delivered", State(Ok(await ledger.HandleAsync(Upload("eff-b", "lease-b", 1, "perm-b", content)))), "task-b unaffected");
        var global = Ok(await ledger.HandleAsync(Op("status")), "global status");
        Eq(1, global["frozenTasks"]!.AsArray().Count, "one frozen task");
        Eq("task-a", global["frozenTasks"]![0]!.GetValue<string>(), "frozen task id");
        Eq(0, global["unresolved"]!.AsArray().Count, "no unresolved");
        // Snapshot barrier on task-b is unaffected by task-a's freeze.
        var snap = Ok(await ledger.HandleAsync(Op("snapshot.begin", ("taskId", "task-b"))), "snapshot b");
        Ok(await ledger.HandleAsync(Op("snapshot.commit", ("taskId", "task-b"), ("token", snap["token"]!.GetValue<string>()))), "commit b");
        // Snapshot abort with a token from another task cannot release task-a's holder.
        string foreign = snap["token"]!.GetValue<string>();
        Eq(false, Ok(await ledger.HandleAsync(Op("snapshot.abort", ("taskId", "task-a"), ("token", foreign))), "foreign abort")["released"]!.GetValue<bool>(), "foreign token ignored");
        Eq(true, Ok(await ledger.HandleAsync(Op("status", ("taskId", "task-a"))))["frozen"]!.GetValue<bool>(), "task-a still frozen");
    }
}
