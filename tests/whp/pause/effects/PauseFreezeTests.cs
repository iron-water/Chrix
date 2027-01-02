// SPDX-License-Identifier: GPL-2.0-or-later
// Pause/freeze contract for product/Tasks/Effects (P2-04 / P3-01), exercised around
// a simulated 60 s partition-time suspension.
//
// The C++ side (tests/whp/pause/whp_pause.cpp) measures the real WHP partition time
// freeze; these tests pin the ledger-level contract that consumes it:
//   * a frozen task refuses new approvals/consumes while existing effects may settle;
//   * after a 60 s pause the host clock has advanced, pending approvals past their
//     deadline expire, and fresh approvals are stamped with the advanced clock;
//   * independent tasks keep making progress while one task is frozen;
//   * refusals and failed snapshots (abort/unknown/restart) never freeze unrelated
//     holders and the task can continue afterwards;
//   * remote-connection aging during a pause is simulated locally only (loopback or
//     in-memory), and an unknown outcome is never retried.
using System.Net;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using Chrix.Product.Tasks.Effects;
using static Chrix.PauseEffects.Tests.Kit;

namespace Chrix.PauseEffects.Tests;

internal static class PauseFreezeTests
{
    public static void Register()
    {
        Program.Add("pause-60s-clock-expiry-and-freeze", Pause60sClockExpiryAndFreeze);
        Program.Add("pause-independent-task-progress", PauseIndependentTaskProgress);
        Program.Add("pause-freeze-refusals-and-failed-snapshot", PauseFreezeRefusalsAndFailedSnapshot);
        Program.Add("pause-host-restart-recovery", PauseHostRestartRecovery);
        Program.Add("pause-60s-remote-link-aging-local", PauseRemoteLinkAgingLocalSimulation);
        Program.Add("pause-loopback-loss-local-simulation", PauseLoopbackLossLocalSimulation);
        Program.Add("pause-loopback-tcp-aging-local", PauseLoopbackTcpAgingLocalSimulation);
    }

    // -------------------------------------------------------------------------------------------
    // 1) Manual clock: a 60 s pause while the task is frozen.
    // -------------------------------------------------------------------------------------------
    static async Task Pause60sClockExpiryAndFreeze()
    {
        using var root = new TestRoot("pause-60s-clock");
        byte[] content = Bytes("pause-60s-payload");
        string digest = EffectDigest.Of(content);
        JsonObject target = Target();
        var time = new ManualTime();
        var transport = new DelegateTransport((request, _) =>
            Task.FromResult(EffectSendResult.Delivered("rcpt_" + request.Id, request.Length)));
        using var ledger = new TaskEffectLedger(root.Dir("ledger"), time, transport);
        long t0 = time.NowMs;
        const long pauseMs = 60_000;

        Ok(await ledger.HandleAsync(Approval("eff-old", "task-p", "lease-p", 1, "perm-p", target, digest, content.Length, t0 + 20_000)), "approve old");
        Ok(await ledger.HandleAsync(Approval("eff-live", "task-p", "lease-p", 1, "perm-p", target, digest, content.Length, t0 + 300_000)), "approve live");

        // Pause: holder = the partition-time suspension window.
        var frozen = Ok(await ledger.HandleAsync(Op("freeze", ("taskId", "task-p"), ("holder", "whp-pause"), ("reason", "suspend partition time 60000ms"))), "freeze");
        Eq(true, frozen["frozen"]!.GetValue<bool>(), "frozen");
        Eq(1, frozen["holders"]!.AsArray().Count, "one holder");

        Err(await ledger.HandleAsync(Upload("eff-old", "lease-p", 1, "perm-p", content)), "frozen", "upload while frozen (deadline still future)");
        Err(await ledger.HandleAsync(Approval("eff-new", "task-p", "lease-p", 1, "perm-p", target, digest, content.Length, time.NowMs + 60_000)), "frozen", "approve while frozen");
        Eq(2, Count(Ok(await ledger.HandleAsync(Op("list", ("taskId", "task-p"))), "list")), "refused approve left no record");

        // 60 s long pause on the host clock; the task stays frozen throughout.
        time.Advance(pauseMs);
        Eq(t0 + pauseMs, time.NowMs, "manual clock advanced exactly 60 s");

        var status = Ok(await ledger.HandleAsync(Op("status", ("taskId", "task-p"))), "status during pause");
        Eq(true, status["frozen"]!.GetValue<bool>(), "still frozen");
        Eq(2, status["counts"]!["pending"]!.GetValue<int>(), "both pending before sweep");
        Eq(0, status["unresolved"]!.AsArray().Count, "no unresolved");

        // Clock reading: issue time is unchanged, deadline is now in the past.
        var before = Ok(await ledger.HandleAsync(Get("eff-old")), "get before sweep");
        Eq(t0, before["effect"]!["issuedAt"]!.GetValue<long>(), "issuedAt stays at t0");
        Eq(t0, before["effect"]!["updatedAt"]!.GetValue<long>(), "updatedAt unchanged while only frozen");
        Eq("pending", State(before), "pending before sweep");

        var swept = Ok(await ledger.HandleAsync(Op("sweep")), "sweep after 60 s pause");
        Eq(1, swept["expired"]!.AsArray().Count, "only eff-old expired");
        Eq("eff-old", swept["expired"]![0]!.GetValue<string>(), "expired id");
        var expired = Ok(await ledger.HandleAsync(Get("eff-old")), "get expired");
        Eq("expired", State(expired), "expired state");
        Eq(t0 + pauseMs, expired["effect"]!["settledAt"]!.GetValue<long>(), "settledAt is t0 + 60000");
        Eq(t0 + pauseMs, expired["effect"]!["updatedAt"]!.GetValue<long>(), "updatedAt is t0 + 60000");

        var expiredErr = Err(await ledger.HandleAsync(Upload("eff-old", "lease-p", 1, "perm-p", content)), "expired", "upload expired");
        Eq("expired", expiredErr["state"]!.GetValue<string>(), "expired error carries state");
        Eq(0, transport.Calls, "no transport call for frozen/expired approvals");

        Err(await ledger.HandleAsync(Upload("eff-live", "lease-p", 1, "perm-p", content)), "frozen", "upload live while frozen");
        Eq(0, transport.Calls, "still no transport call");

        // Resume: unfreeze the task.
        var unfrozen = Ok(await ledger.HandleAsync(Op("unfreeze", ("taskId", "task-p"), ("holder", "whp-pause"))), "unfreeze");
        Eq(true, unfrozen["released"]!.GetValue<bool>(), "released");
        Eq(false, unfrozen["frozen"]!.GetValue<bool>(), "not frozen after resume");

        // A pending approval issued before the pause still settles after it.
        var live = Ok(await ledger.HandleAsync(Upload("eff-live", "lease-p", 1, "perm-p", content)), "upload live after resume");
        Eq("delivered", State(live), "delivered after resume");
        Eq(t0 + pauseMs, live["effect"]!["settledAt"]!.GetValue<long>(), "settledAt at t0 + 60000");
        Eq(1, transport.Calls, "one transport call");

        // A new approval after the pause carries the advanced clock.
        long afterDeadline = time.NowMs + 60_000;
        var approved = Ok(await ledger.HandleAsync(Approval("eff-after", "task-p", "lease-p", 1, "perm-p", target, digest, content.Length, afterDeadline)), "approve after resume");
        Eq(t0 + pauseMs, approved["effect"]!["issuedAt"]!.GetValue<long>(), "issuedAt uses advanced clock");
        Eq(afterDeadline, approved["effect"]!["deadline"]!.GetValue<long>(), "deadline");
        Eq("delivered", State(Ok(await ledger.HandleAsync(Upload("eff-after", "lease-p", 1, "perm-p", content)), "upload after")), "delivered after");
        Eq(2, transport.Calls, "two transport calls");

        // Snapshot barrier is usable again: expired and delivered effects do not block.
        var snap = Ok(await ledger.HandleAsync(Op("snapshot.begin", ("taskId", "task-p"))), "snapshot after pause");
        Eq(0, snap["pending"]!.GetValue<int>(), "no live pending");
        Ok(await ledger.HandleAsync(Op("snapshot.commit", ("taskId", "task-p"), ("token", snap["token"]!.GetValue<string>()))), "commit after pause");
    }

    // -------------------------------------------------------------------------------------------
    // 2) Independent tasks keep making progress while one task is frozen for 60 s.
    // -------------------------------------------------------------------------------------------
    static async Task PauseIndependentTaskProgress()
    {
        using var root = new TestRoot("pause-independent");
        byte[] content = Bytes("independent-progress");
        string digest = EffectDigest.Of(content);
        var time = new ManualTime();
        var transport = new DelegateTransport((request, _) =>
            Task.FromResult(EffectSendResult.Delivered("rcpt", request.Length)));
        using var ledger = new TaskEffectLedger(root.Dir("ledger"), time, transport);
        long t0 = time.NowMs;

        Ok(await ledger.HandleAsync(Approval("eff-a1", "task-A", "lease-a", 1, "perm-a", Target(), digest, content.Length, t0 + 300_000)), "approve A");
        Ok(await ledger.HandleAsync(Op("freeze", ("taskId", "task-A"), ("holder", "whp-pause"))), "freeze A");
        Err(await ledger.HandleAsync(Upload("eff-a1", "lease-a", 1, "perm-a", content)), "frozen", "A frozen");

        // Task B works during A's pause: approve + deliver + snapshot at +10 s.
        time.Advance(10_000);
        Ok(await ledger.HandleAsync(Approval("eff-b1", "task-B", "lease-b", 1, "perm-b", Target(), digest, content.Length, time.NowMs + 20_000)), "approve B at +10 s");
        var b1 = Ok(await ledger.HandleAsync(Upload("eff-b1", "lease-b", 1, "perm-b", content)), "upload B at +10 s");
        Eq("delivered", State(b1), "B delivered");
        Eq(t0 + 10_000, b1["effect"]!["settledAt"]!.GetValue<long>(), "B settled at +10 s");
        var snapB = Ok(await ledger.HandleAsync(Op("snapshot.begin", ("taskId", "task-B"))), "snapshot B at +10 s");
        Eq(true, snapB["frozen"]!.GetValue<bool>(), "B snapshot adds its own holder");
        Ok(await ledger.HandleAsync(Op("snapshot.commit", ("taskId", "task-B"), ("token", snapB["token"]!.GetValue<string>()))), "commit B");
        Eq(false, Ok(await ledger.HandleAsync(Op("status", ("taskId", "task-B"))))["frozen"]!.GetValue<bool>(), "B not frozen after commit");

        // B also approves a second effect at +30 s whose deadline passes during the pause.
        time.Advance(20_000);
        Ok(await ledger.HandleAsync(Approval("eff-b2", "task-B", "lease-b", 1, "perm-b", Target(), digest, content.Length, time.NowMs + 10_000)), "approve B2 at +30 s");
        time.Advance(30_000);
        Eq(t0 + 60_000, time.NowMs, "60 s pause elapsed");

        var swept = Ok(await ledger.HandleAsync(Op("sweep")), "sweep at +60 s");
        Eq(1, swept["expired"]!.AsArray().Count, "one expired");
        Eq("eff-b2", swept["expired"]![0]!.GetValue<string>(), "B2 expired during the pause");

        Err(await ledger.HandleAsync(Upload("eff-a1", "lease-a", 1, "perm-a", content)), "frozen", "A still frozen");
        var statusA = Ok(await ledger.HandleAsync(Op("status", ("taskId", "task-A"))), "status A");
        Eq(true, statusA["frozen"]!.GetValue<bool>(), "A frozen");
        Eq(1, statusA["counts"]!["pending"]!.GetValue<int>(), "A pending kept");
        var statusB = Ok(await ledger.HandleAsync(Op("status", ("taskId", "task-B"))), "status B");
        Eq(false, statusB["frozen"]!.GetValue<bool>(), "B not frozen");
        Eq(1, statusB["counts"]!["delivered"]!.GetValue<int>(), "B delivered count");
        Eq(1, statusB["counts"]!["expired"]!.GetValue<int>(), "B expired count");
        var global = Ok(await ledger.HandleAsync(Op("status")), "global status");
        Eq(1, global["frozenTasks"]!.AsArray().Count, "one frozen task");
        Eq("task-A", global["frozenTasks"]![0]!.GetValue<string>(), "frozen task is A");
        Eq(0, global["unresolved"]!.AsArray().Count, "no unresolved");

        // Resume A: its pending effect settles normally; B was never blocked.
        Ok(await ledger.HandleAsync(Op("unfreeze", ("taskId", "task-A"), ("holder", "whp-pause"))), "unfreeze A");
        var a1 = Ok(await ledger.HandleAsync(Upload("eff-a1", "lease-a", 1, "perm-a", content)), "upload A after resume");
        Eq("delivered", State(a1), "A delivered");
        Eq(t0 + 60_000, a1["effect"]!["settledAt"]!.GetValue<long>(), "A settled at +60 s");
        Eq(2, transport.Calls, "two transports total");
    }

    // -------------------------------------------------------------------------------------------
    // 3) Refusals and failed snapshots: no leaked holder, task continues afterwards.
    // -------------------------------------------------------------------------------------------
    static async Task PauseFreezeRefusalsAndFailedSnapshot()
    {
        using var root = new TestRoot("pause-refusals");
        byte[] content = Bytes("refusal-content");
        string digest = EffectDigest.Of(content);
        var time = new ManualTime();
        var gate = new GatedTransport();
        using var ledger = new TaskEffectLedger(root.Dir("ledger"), time, gate);
        long t0 = time.NowMs;

        // A refused approval while frozen reserves nothing; the same id works after resume.
        Ok(await ledger.HandleAsync(Op("freeze", ("taskId", "task-r"), ("holder", "whp-pause"))), "freeze");
        var refused = Err(await ledger.HandleAsync(Approval("eff-r", "task-r", "lease-r", 1, "perm-r", Target(), digest, content.Length, t0 + 60_000)), "frozen", "approve while frozen");
        Eq("task-r", refused["taskId"]!.GetValue<string>(), "frozen error names the task");
        Eq(0, Count(Ok(await ledger.HandleAsync(Op("list", ("taskId", "task-r"))), "list")), "refusal left no record");
        Ok(await ledger.HandleAsync(Op("unfreeze", ("taskId", "task-r"), ("holder", "whp-pause"))), "unfreeze");
        Ok(await ledger.HandleAsync(Approval("eff-r", "task-r", "lease-r", 1, "perm-r", Target(), digest, content.Length, t0 + 60_000)), "same id accepted after resume");

        // A refused snapshot during an in-flight send adds no holder and freezes nothing.
        var upload = ledger.HandleAsync(Upload("eff-r", "lease-r", 1, "perm-r", content));
        await gate.WaitForCalls(1);
        var refusedSnap = Err(await ledger.HandleAsync(Op("snapshot.begin", ("taskId", "task-r"))), "unresolved-effects", "snapshot during send");
        Eq("sending", refusedSnap["unresolved"]![0]!["state"]!.GetValue<string>(), "unresolved sending");
        Eq(false, refusedSnap["frozen"]!.GetValue<bool>(), "refused snapshot is not a holder");
        Eq(false, Ok(await ledger.HandleAsync(Op("status", ("taskId", "task-r"))))["frozen"]!.GetValue<bool>(), "task not frozen by refused begin");
        gate.ReleaseDelivered("rcpt_r");
        Eq("delivered", State(Ok(await upload, "upload settle")), "delivered after refusal");

        // Failed snapshot: abort releases only its own holder, the operator freeze stays.
        var snap = Ok(await ledger.HandleAsync(Op("snapshot.begin", ("taskId", "task-r"))), "snapshot begin");
        string token = snap["token"]!.GetValue<string>();
        Ok(await ledger.HandleAsync(Op("freeze", ("taskId", "task-r"), ("holder", "operator"), ("reason", "manual review"))), "operator freeze");
        var abort = Ok(await ledger.HandleAsync(Op("snapshot.abort", ("taskId", "task-r"), ("token", token))), "snapshot abort");
        Eq(true, abort["released"]!.GetValue<bool>(), "abort released snapshot holder");
        Eq(true, abort["frozen"]!.GetValue<bool>(), "operator still holds");
        Eq(1, abort["holders"]!.AsArray().Count, "one holder remains");
        Eq("operator", abort["holders"]![0]!["holder"]!.GetValue<string>(), "operator remains");
        Eq(false, Ok(await ledger.HandleAsync(Op("snapshot.abort", ("taskId", "task-r"), ("token", token))), "abort again")["released"]!.GetValue<bool>(), "abort is idempotent");

        // The operator freeze still blocks; releasing it lets the task continue.
        Err(await ledger.HandleAsync(Approval("eff-r2", "task-r", "lease-r", 1, "perm-r", Target(), digest, content.Length, time.NowMs + 60_000)), "frozen", "still frozen by operator");
        Ok(await ledger.HandleAsync(Op("unfreeze", ("taskId", "task-r"), ("holder", "operator"))), "unfreeze operator");
        Ok(await ledger.HandleAsync(Approval("eff-r2", "task-r", "lease-r", 1, "perm-r", Target(), digest, content.Length, time.NowMs + 60_000)), "approve r2 after recovery");
        var freshSnap = Ok(await ledger.HandleAsync(Op("snapshot.begin", ("taskId", "task-r"))), "snapshot after recovery");
        Ok(await ledger.HandleAsync(Op("snapshot.commit", ("taskId", "task-r"), ("token", freshSnap["token"]!.GetValue<string>()))), "commit after recovery");

        // Strict snapshot refuses while a live pending approval exists and adds no holder.
        var strict = Err(await ledger.HandleAsync(Op("snapshot.begin", ("taskId", "task-r"), ("strict", true))), "unresolved-effects", "strict snapshot with pending");
        Eq("pending", strict["unresolved"]![0]!["state"]!.GetValue<string>(), "strict unresolved pending");
        Eq(1, strict["pending"]!.GetValue<int>(), "pending count reported");
        Eq(false, strict["frozen"]!.GetValue<bool>(), "strict refusal added no holder");
        // Deadline boundary: live at now == deadline, no longer live one millisecond later.
        time.Advance(60_000);
        var atBoundary = Err(await ledger.HandleAsync(Op("snapshot.begin", ("taskId", "task-r"), ("strict", true))), "unresolved-effects", "strict at deadline boundary");
        Eq("pending", atBoundary["unresolved"]![0]!["state"]!.GetValue<string>(), "at deadline still live");
        time.Advance(1);
        var afterDeadline = Ok(await ledger.HandleAsync(Op("snapshot.begin", ("taskId", "task-r"), ("strict", true))), "strict after deadline");
        Eq(0, afterDeadline["pending"]!.GetValue<int>(), "past-deadline pending is counted as 0 and no longer blocks");
        Ok(await ledger.HandleAsync(Op("snapshot.commit", ("taskId", "task-r"), ("token", afterDeadline["token"]!.GetValue<string>()))), "commit");
    }

    // -------------------------------------------------------------------------------------------
    // 4) Host restart in the middle of a send: durable "sending" becomes "unknown".
    // -------------------------------------------------------------------------------------------
    static async Task PauseHostRestartRecovery()
    {
        using var root = new TestRoot("pause-restart");
        byte[] content = Bytes("restart-content");
        string digest = EffectDigest.Of(content);
        var time = new ManualTime();
        var gate = new GatedTransport();
        string dir = root.Dir("ledger");
        var ledger1 = new TaskEffectLedger(dir, time, gate);
        long t0 = time.NowMs;
        Ok(await ledger1.HandleAsync(Approval("eff-c", "task-c", "lease-c", 1, "perm-c", Target(), digest, content.Length, t0 + 120_000)), "approve c");
        var upload = ledger1.HandleAsync(Upload("eff-c", "lease-c", 1, "perm-c", content));
        await gate.WaitForCalls(1);
        Eq("sending", State(Ok(await ledger1.HandleAsync(Get("eff-c")), "durable sending")), "sending is journaled before the transport call");

        // Copy the durable journal exactly as a host crash would leave it, then dispose the old host.
        string copy = root.Dir("ledger-copy");
        Directory.CreateDirectory(copy);
        CopyShared(Path.Combine(dir, "effects.log"), Path.Combine(copy, "effects.log"));
        ledger1.Dispose();
        await upload; // completes against the closed ledger, never rewriting the copy

        using var ledger2 = new TaskEffectLedger(copy, time, gate);
        var rec = Ok(await ledger2.HandleAsync(Get("eff-c")), "get after restart");
        Eq("unknown", State(rec), "sending became unknown on reopen");
        Eq("host-restarted", rec["effect"]!["reason"]!.GetValue<string>(), "reason host-restarted");
        Eq(t0, rec["effect"]!["unknownAt"]!.GetValue<long>(), "unknownAt uses the host clock");
        Err(await ledger2.HandleAsync(Upload("eff-c", "lease-c", 1, "perm-c", content)), "unreconciled", "unknown is never retried");
        Eq(1, gate.Calls, "no additional transport call after restart");
        var blocked = Err(await ledger2.HandleAsync(Op("snapshot.begin", ("taskId", "task-c"))), "unresolved-effects", "unknown blocks snapshot");
        Eq("unknown", blocked["unresolved"]![0]!["state"]!.GetValue<string>(), "unresolved unknown");

        // Reconciliation settles it; the next owner continues.
        var reconciled = Ok(await ledger2.HandleAsync(Op("reconcile", ("id", "eff-c"), ("outcome", "notDelivered"), ("evidence", "no receipt after restart"))), "reconcile");
        Eq("notDelivered", State(reconciled), "notDelivered after reconcile");
        Eq(t0, reconciled["effect"]!["reconciledAt"]!.GetValue<long>(), "reconciledAt timestamp");
        var snap = Ok(await ledger2.HandleAsync(Op("snapshot.begin", ("taskId", "task-c"))), "snapshot after reconcile");
        Ok(await ledger2.HandleAsync(Op("snapshot.commit", ("taskId", "task-c"), ("token", snap["token"]!.GetValue<string>()))), "commit after reconcile");
        Ok(await ledger2.HandleAsync(Approval("eff-c2", "task-c", "lease-c", 1, "perm-c", Target(), digest, content.Length, time.NowMs + 60_000)), "approve after restart");
        Eq(false, Ok(await ledger2.HandleAsync(Op("status", ("taskId", "task-c"))))["frozen"]!.GetValue<bool>(), "no lingering freeze after restart");
    }

    // -------------------------------------------------------------------------------------------
    // 5) 60 s pause + simulated remote link aging (in-memory, local only).
    // -------------------------------------------------------------------------------------------
    static async Task PauseRemoteLinkAgingLocalSimulation()
    {
        using var root = new TestRoot("pause-link-aging");
        byte[] content = Bytes("link-aging-content");
        string digest = EffectDigest.Of(content);
        var time = new ManualTime();
        var link = new SimulatedRemoteLink("loopback-mock", time, idleTimeoutMs: 30_000);
        var gate = new GatedTransport();
        using var ledger = new TaskEffectLedger(root.Dir("ledger"), time, gate);
        long t0 = time.NowMs;

        Ok(await ledger.HandleAsync(Approval("eff-link", "task-l", "lease-l", 1, "perm-l", Target(), digest, content.Length, t0 + 120_000)), "approve link");
        var upload = ledger.HandleAsync(Upload("eff-link", "lease-l", 1, "perm-l", content));
        await gate.WaitForCalls(1);
        Eq(t0, link.LastActivityAt, "link activity at t0");

        // Pause the task for 60 s while the send is in flight: the effect may settle,
        // but the remote endpoint is not paused and its idle timer keeps running.
        Ok(await ledger.HandleAsync(Op("freeze", ("taskId", "task-l"), ("holder", "whp-pause"), ("reason", "60000ms partition pause"))), "freeze task");
        time.Advance(60_000);
        Eq(t0 + 60_000, time.NowMs, "60 s pause elapsed");
        Eq(true, link.Aged, "remote link aged past its own 30 s idle timeout");
        Eq(60_000, link.AgeMs, "link age at end of pause");
        link.SimulateRemoteReset();
        string reset = link.DescribeReset();
        Eq("remote-reset: link aged 60000ms > 30000ms", reset, "reset description");
        gate.ReleaseUnknown(reset);
        var settled = Ok(await upload, "in-flight send settles");
        Eq("unknown", State(settled), "remote reset recorded as unknown");
        Eq(t0 + 60_000, settled["effect"]!["unknownAt"]!.GetValue<long>(), "unknownAt uses the host clock");
        Eq(1, gate.Calls, "no automatic retry");

        // Unknown blocks snapshot and refuses a resend until reconciled.
        var blocked = Err(await ledger.HandleAsync(Op("snapshot.begin", ("taskId", "task-l"))), "unresolved-effects", "unknown blocks snapshot");
        Eq("unknown", blocked["unresolved"]![0]!["state"]!.GetValue<string>(), "unresolved unknown");
        Err(await ledger.HandleAsync(Upload("eff-link", "lease-l", 1, "perm-l", content)), "unreconciled", "no resend while unknown");
        Eq(1, gate.Calls, "still a single send");
        var reconciled = Ok(await ledger.HandleAsync(Op("reconcile", ("id", "eff-link"), ("outcome", "notDelivered"), ("evidence", "remote-reset: link aged 60000ms > 30000ms"))), "reconcile notDelivered");
        Eq("notDelivered", State(reconciled), "reconciled outcome");
        Eq(t0 + 60_000, reconciled["effect"]!["reconciledAt"]!.GetValue<long>(), "reconciledAt");

        // Resume: reconnect the mock link (fresh idle timer) and send a new approval.
        Ok(await ledger.HandleAsync(Op("unfreeze", ("taskId", "task-l"), ("holder", "whp-pause"))), "unfreeze");
        link.Reconnect();
        Eq(true, link.Alive, "fresh link is alive");
        Eq(t0 + 60_000, link.LastActivityAt, "fresh link opened at resume time");
        Eq(1, link.Reconnects, "one reconnect");
        var approved2 = Ok(await ledger.HandleAsync(Approval("eff-link2", "task-l", "lease-l", 1, "perm-l", Target(), digest, content.Length, time.NowMs + 60_000)), "approve 2");
        Eq(t0 + 60_000, approved2["effect"]!["issuedAt"]!.GetValue<long>(), "approve2 stamped at resume time");
        var upload2 = ledger.HandleAsync(Upload("eff-link2", "lease-l", 1, "perm-l", content));
        await gate.WaitForCalls(2);
        gate.ReleaseDelivered("rcpt_link2");
        Eq("delivered", State(Ok(await upload2, "upload 2")), "fresh link delivers");
        Eq(2, gate.Calls, "two sends total: the stale one was not retried");
        var snap = Ok(await ledger.HandleAsync(Op("snapshot.begin", ("taskId", "task-l"))), "snapshot after reconcile/settle");
        Ok(await ledger.HandleAsync(Op("snapshot.commit", ("taskId", "task-l"), ("token", snap["token"]!.GetValue<string>()))), "commit");
    }

    // -------------------------------------------------------------------------------------------
    // 6) Real loopback receiver (127.0.0.1 only): drop after store, reject, deliver.
    // -------------------------------------------------------------------------------------------
    static async Task PauseLoopbackLossLocalSimulation()
    {
        using var root = new TestRoot("pause-loopback-loss");
        byte[] content = Bytes("loopback-loss-payload");
        string digest = EffectDigest.Of(content);
        var time = new ManualTime();
        long deadline = time.NowMs + 120_000;

        await using var dropReceiver = new LoopbackUploadReceiver("drop", "/upload") { Behavior = "dropAfterStore" };
        await using var rejectReceiver = new LoopbackUploadReceiver("reject", "/upload") { Behavior = "reject" };
        await using var acceptReceiver = new LoopbackUploadReceiver("accept", "/upload");
        using var ledger = new TaskEffectLedger(root.Dir("ledger"), time); // default LoopbackUploadTransport

        // Anything that is not loopback is refused before a socket can be opened.
        var remoteIp = new JsonObject { ["name"] = "remote", ["host"] = "192.0.2.10", ["port"] = 443, ["path"] = "/upload" };
        Err(await ledger.HandleAsync(Approval("eff-remote", "task-lb", "lease-lb", 1, "perm-lb", remoteIp, digest, content.Length, deadline)), "non-loopback-target", "non-loopback address refused");
        var remoteName = new JsonObject { ["name"] = "remote2", ["host"] = "example.com", ["port"] = 443, ["path"] = "/upload" };
        Err(await ledger.HandleAsync(Approval("eff-remote2", "task-lb", "lease-lb", 1, "perm-lb", remoteName, digest, content.Length, deadline)), "non-loopback-target", "non-loopback hostname refused");
        Eq(0, Count(Ok(await ledger.HandleAsync(Op("list", ("taskId", "task-lb"))), "list")), "no record created for refused targets");

        // Receiver stores the body, then drops the connection without answering:
        // the sender cannot know whether the bytes landed -> unknown, never retried.
        JsonObject dropTarget = dropReceiver.Target();
        Ok(await ledger.HandleAsync(Approval("eff-drop", "task-lb", "lease-lb", 1, "perm-lb", dropTarget, digest, content.Length, deadline)), "approve drop");
        var dropped = Ok(await ledger.HandleAsync(Upload("eff-drop", "lease-lb", 1, "perm-lb", content, dropTarget)), "upload drop");
        Eq("unknown", State(dropped), "dropped response recorded unknown");
        Eq("unknown", dropped["transport"]!["status"]!.GetValue<string>(), "transport status unknown");
        Eq(1, dropReceiver.Deliveries("eff-drop"), "local receiver stored exactly one upload");
        var blocked = Err(await ledger.HandleAsync(Op("snapshot.begin", ("taskId", "task-lb"))), "unresolved-effects", "unknown blocks snapshot");
        Eq("unknown", blocked["unresolved"]![0]!["state"]!.GetValue<string>(), "unresolved unknown");
        Err(await ledger.HandleAsync(Upload("eff-drop", "lease-lb", 1, "perm-lb", content, dropTarget)), "unreconciled", "no automatic retry");
        Eq(1, dropReceiver.Deliveries("eff-drop"), "still exactly one delivery attempt");
        var confirmed = Ok(await ledger.HandleAsync(Op("confirm", ("id", "eff-drop"), ("outcome", "delivered"), ("receipt", "local-receiver-log"), ("evidence", "dropAfterStore local log"))), "confirm delivered");
        Eq("delivered", State(confirmed), "delivered after confirm");
        Eq("local-receiver-log", confirmed["effect"]!["receipt"]!.GetValue<string>(), "receipt recorded");

        // Receiver policy rejection is recorded as notDelivered with its reason.
        JsonObject rejectTarget = rejectReceiver.Target();
        Ok(await ledger.HandleAsync(Approval("eff-rej", "task-lb", "lease-lb", 1, "perm-lb", rejectTarget, digest, content.Length, deadline)), "approve reject");
        var rejected = Ok(await ledger.HandleAsync(Upload("eff-rej", "lease-lb", 1, "perm-lb", content, rejectTarget)), "upload reject");
        Eq("notDelivered", State(rejected), "rejected upload is notDelivered");
        Eq("receiver-policy", rejected["effect"]!["reason"]!.GetValue<string>(), "rejection reason recorded");
        Eq(1, rejectReceiver.Rejects.Count, "receiver saw one rejected upload");

        // Healthy loopback receiver: delivered once, a second consume is refused.
        JsonObject acceptTarget = acceptReceiver.Target();
        Ok(await ledger.HandleAsync(Approval("eff-ok", "task-lb", "lease-lb", 1, "perm-lb", acceptTarget, digest, content.Length, deadline)), "approve ok");
        var delivered = Ok(await ledger.HandleAsync(Upload("eff-ok", "lease-lb", 1, "perm-lb", content, acceptTarget)), "upload ok");
        Eq("delivered", State(delivered), "delivered");
        Eq(1, acceptReceiver.Deliveries("eff-ok"), "one delivery");
        Err(await ledger.HandleAsync(Upload("eff-ok", "lease-lb", 1, "perm-lb", content, acceptTarget)), "consumed", "second consume refused");
        Eq(1, acceptReceiver.Deliveries("eff-ok"), "still one delivery");
        var snap = Ok(await ledger.HandleAsync(Op("snapshot.begin", ("taskId", "task-lb"))), "snapshot after settle");
        Ok(await ledger.HandleAsync(Op("snapshot.commit", ("taskId", "task-lb"), ("token", snap["token"]!.GetValue<string>()))), "commit");
    }

    // -------------------------------------------------------------------------------------------
    // 7) Local loopback TCP peer closes the aged connection during a 60 s pause.
    // -------------------------------------------------------------------------------------------
    static async Task PauseLoopbackTcpAgingLocalSimulation()
    {
        var time = new ManualTime();
        var link = new SimulatedRemoteLink("loopback-tcp", time, idleTimeoutMs: 30_000);
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var client = new TcpClient();
        Task<TcpClient> accept = listener.AcceptTcpClientAsync();
        await client.ConnectAsync(IPAddress.Loopback, port);
        using TcpClient server = await accept.WaitAsync(TimeSpan.FromSeconds(5));
        NetworkStream clientStream = client.GetStream();
        NetworkStream serverStream = server.GetStream();

        // One keep-alive exchange before the pause.
        await clientStream.WriteAsync(new byte[] { 1, 2, 3 });
        byte[] buffer = new byte[3];
        int got = 0;
        while (got < buffer.Length)
        {
            int read = await serverStream.ReadAsync(buffer.AsMemory(got, buffer.Length - got));
            if (read == 0) break;
            got += read;
        }
        Eq(3, got, "loopback connection established with activity");

        // 60 s pause: the local peer's idle timer is independent of the paused task.
        time.Advance(60_000);
        Eq(true, link.Aged, "simulated remote link aged during the pause");
        server.Close(); // local simulation of the remote side dropping the aged connection
        int eof = await clientStream.ReadAsync(new byte[1]).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        Eq(0, eof, "client observes the remote close as EOF after the pause");
        Eq(false, link.Alive, "aged link is not reused");
        link.Reconnect();
        Eq(true, link.Alive, "reconnected link is alive again");
        Eq(1, link.Reconnects, "one reconnect");
        listener.Stop();
    }
}
