// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text.Json.Nodes;
using Chrix.Product.Tasks.Effects;
using static Chrix.TaskEffects.Tests.Kit;

namespace Chrix.TaskEffects.Tests;

internal static class ConcurrencyTests
{
    public static void Register()
    {
        Program.Add("concurrent-approve-and-reopen", ConcurrentApproveAndReopen);
        Program.Add("concurrent-upload-single-winner", ConcurrentUploadSingleWinner);
        Program.Add("concurrent-loopback-uploads", ConcurrentLoopbackUploads);
        Program.Add("concurrent-reconcile-conflict", ConcurrentReconcileConflict);
        Program.Add("concurrent-upload-revoke-race", ConcurrentUploadRevokeRace);
        Program.Add("concurrent-freeze-holders", ConcurrentFreezeHolders);
        Program.Add("persistence-compaction-and-torn-journal", PersistenceCompactionAndTornJournal);
    }

    static async Task ConcurrentApproveAndReopen()
    {
        using var root = new TestRoot("approve-race");
        string dir = root.Dir("ledger");
        byte[] content = Bytes("concurrent-approvals");
        string digest = EffectDigest.Of(content);
        var time = new ManualTime();
        using (var ledger = new TaskEffectLedger(dir, time))
        {
            var results = await Task.WhenAll(Enumerable.Range(0, 64).Select(i => ledger.HandleAsync(
                Approval($"eff-{i:D2}", $"task-{i % 4}", "lease-c", 1, "perm-c", Target(), digest, content.Length, time.NowMs + 60_000))));
            foreach (var result in results) Ok(result, "concurrent approve");
            Eq(64, Ok(await ledger.HandleAsync(Op("list")), "list")["count"]!.GetValue<int>(), "64 effects");
        }
        using (var ledger = new TaskEffectLedger(dir, time))
        {
            Eq(64, Ok(await ledger.HandleAsync(Op("list")))["count"]!.GetValue<int>(), "64 after reopen");
        }
    }

    static async Task ConcurrentUploadSingleWinner()
    {
        using var root = new TestRoot("upload-race");
        var gate = new GatedTransport();
        string dir = root.Dir("ledger");
        byte[] content = Bytes("single-use-content-" + new string('z', 512));
        string digest = EffectDigest.Of(content);
        var time = new ManualTime();
        using var ledger = new TaskEffectLedger(dir, time, gate);
        Ok(await ledger.HandleAsync(Approval("eff-race", "task-r", "lease-r", 5, "perm-r", Target(), digest, content.Length, time.NowMs + 60_000)), "approve");
        var uploads = Enumerable.Range(0, 16).Select(_ => ledger.HandleAsync(Upload("eff-race", "lease-r", 5, "perm-r", content))).ToArray();
        await gate.Entered.WaitAsync(TimeSpan.FromSeconds(5));
        string journal = LastJournalRecord(dir, "eff-race");
        Need(journal.Contains("\"state\":\"sending\"", StringComparison.Ordinal), "consume was durable before the transport was invoked");
        Need(journal.Contains("\"attempts\":1", StringComparison.Ordinal), "single attempt recorded");
        await Task.Delay(100);
        Eq(1, gate.Calls, "only one upload reached the transport");
        gate.ReleaseDelivered("rcpt_single");
        var results = await Task.WhenAll(uploads);
        Eq(1, results.Count(r => r["ok"]!.GetValue<bool>()), "exactly one upload wins");
        foreach (var result in results)
        {
            if (result["ok"]!.GetValue<bool>()) continue;
            string code = result["error"]!.GetValue<string>();
            Need(code is "in-flight" or "consumed", $"loser error was '{code}'");
        }
        var winner = results.First(r => r["ok"]!.GetValue<bool>());
        Eq("delivered", State(winner), "winner delivered");
        Eq(1, gate.Calls, "transport ran once");
        Eq("eff-race", gate.Last!.Id, "transport id");
        Need(gate.Last.Content.Span.SequenceEqual(content), "transport received exact content");
        Eq("delivered", State(Ok(await ledger.HandleAsync(Get("eff-race")))), "final state");
    }

    static async Task ConcurrentLoopbackUploads()
    {
        using var root = new TestRoot("parallel");
        await using var receiver = new LoopbackUploadReceiver("parallel", "/upload");
        var time = new ManualTime();
        using var ledger = new TaskEffectLedger(root.Dir("ledger"), time);
        byte[][] contents = Enumerable.Range(0, 8).Select(i => Bytes($"parallel-{i}-" + new string((char)('a' + i), 2048))).ToArray();
        for (int i = 0; i < contents.Length; i++)
            Ok(await ledger.HandleAsync(Approval($"eff-p{i}", "task-par", "lease-par", 1, "perm-par", receiver.Target(), EffectDigest.Of(contents[i]), contents[i].Length, time.NowMs + 60_000)), $"approve parallel {i}");
        var results = await Task.WhenAll(contents.Select((content, i) =>
            ledger.HandleAsync(Upload($"eff-p{i}", "lease-par", 1, "perm-par", content, receiver.Target()))));
        for (int i = 0; i < results.Length; i++)
        {
            Eq("delivered", State(Ok(results[i], $"parallel upload {i}")), $"parallel {i} delivered");
            Eq(1, receiver.Deliveries($"eff-p{i}"), $"parallel {i} stored once");
        }
        Eq(8, receiver.Received.Count, "receiver saw all eight");
    }

    static async Task ConcurrentReconcileConflict()
    {
        using var root = new TestRoot("reconcile-race");
        byte[] content = Bytes("reconcile-race");
        string digest = EffectDigest.Of(content);
        var unknown = new DelegateTransport((request, _) => Task.FromResult(EffectSendResult.Unknown("lost", request.Length)));
        var time = new ManualTime();
        using var ledger = new TaskEffectLedger(root.Dir("ledger"), time, unknown);
        for (int round = 0; round < 12; round++)
        {
            string id = $"eff-r{round}";
            Ok(await ledger.HandleAsync(Approval(id, "task-q", "lease-q", 1, "perm-q", Target(), digest, content.Length, time.NowMs + 60_000)), "approve round");
            Eq("unknown", State(Ok(await ledger.HandleAsync(Upload(id, "lease-q", 1, "perm-q", content)))), "unknown round");
            var results = await Task.WhenAll(
                ledger.HandleAsync(Op("reconcile", ("id", id), ("outcome", "delivered"), ("evidence", "a"))),
                ledger.HandleAsync(Op("reconcile", ("id", id), ("outcome", "notDelivered"), ("evidence", "b"))));
            Eq(1, results.Count(r => r["ok"]!.GetValue<bool>()), "exactly one reconcile wins a conflict");
            Err(results.First(r => !r["ok"]!.GetValue<bool>()), "invalid-state", "conflicting reconcile");
            string state = State(Ok(await ledger.HandleAsync(Get(id))));
            Need(state is "delivered" or "notDelivered", $"terminal reconciled state was '{state}'");
            Eq(State(results.First(r => r["ok"]!.GetValue<bool>())), state, "stored state matches winning reconcile");
        }
    }

    static async Task ConcurrentUploadRevokeRace()
    {
        using var root = new TestRoot("revoke-race");
        byte[] content = Bytes("race-content");
        string digest = EffectDigest.Of(content);
        JsonObject target = Target();
        var time = new ManualTime();
        var transport = new DelegateTransport(async (request, cancel) =>
        {
            await Task.Yield();
            return cancel.IsCancellationRequested
                ? EffectSendResult.NotDelivered("cancelled", 0)
                : EffectSendResult.Delivered("rcpt_race", request.Length);
        });
        using var ledger = new TaskEffectLedger(root.Dir("ledger"), time, transport);
        for (int round = 0; round < 30; round++)
        {
            string id = $"eff-race-{round}";
            Ok(await ledger.HandleAsync(Approval(id, "task-z", "lease-z", 1, "perm-z", target, digest, content.Length, time.NowMs + 60_000)), "approve race");
            int callsBefore = transport.Calls;
            var results = await Task.WhenAll(
                ledger.HandleAsync(Upload(id, "lease-z", 1, "perm-z", content)),
                ledger.HandleAsync(Op("revoke", ("id", id), ("reason", "race"))));
            var upload = results[0];
            Ok(results[1], "revoke always returns ok");
            int calls = transport.Calls - callsBefore;
            Need(calls <= 1, "at most one transport call");
            string state = State(Ok(await ledger.HandleAsync(Get(id))));
            if (upload["ok"]!.GetValue<bool>())
            {
                Eq(1, calls, "successful upload called transport once");
                Need(state is "delivered" or "notDelivered" or "unknown", $"state after upload race: {state}");
            }
            else
            {
                Err(upload, "revoked", "losing upload must be revoked");
                Eq(0, calls, "revoked upload never called transport");
                Eq("revoked", state, "revoke wins state");
            }
            var retry = await ledger.HandleAsync(Upload(id, "lease-z", 1, "perm-z", content));
            Need(!retry["ok"]!.GetValue<bool>(), "no second use after race");
            string retryCode = retry["error"]!.GetValue<string>();
            Need(retryCode is "revoked" or "consumed", $"retry error '{retryCode}'");
        }
        Eq(30, Ok(await ledger.HandleAsync(Op("list")))["count"]!.GetValue<int>(), "all raced approvals persisted");
    }

    static async Task ConcurrentFreezeHolders()
    {
        using var root = new TestRoot("freeze-race");
        using var ledger = new TaskEffectLedger(root.Dir("ledger"));
        var freeze = Enumerable.Range(0, 32).Select(i => ledger.HandleAsync(Op("freeze", ("taskId", "task-z"), ("holder", $"h{i}")))).ToArray();
        foreach (var result in await Task.WhenAll(freeze)) Ok(result, "freeze");
        var status = Ok(await ledger.HandleAsync(Op("status", ("taskId", "task-z"))), "status frozen");
        Eq(true, status["frozen"]!.GetValue<bool>(), "frozen with 32 holders");
        Eq(32, status["holders"]!.AsArray().Count, "32 holders");
        var snap = Ok(await ledger.HandleAsync(Op("snapshot.begin", ("taskId", "task-z"))), "snapshot under holders");
        Ok(await ledger.HandleAsync(Op("snapshot.abort", ("taskId", "task-z"), ("token", snap["token"]!.GetValue<string>()))), "abort");
        Eq(32, Ok(await ledger.HandleAsync(Op("status", ("taskId", "task-z"))))["holders"]!.AsArray().Count, "snapshot did not disturb holders");
        var unfreeze = Enumerable.Range(0, 32).Select(i => ledger.HandleAsync(Op("unfreeze", ("taskId", "task-z"), ("holder", $"h{i}")))).ToArray();
        foreach (var result in await Task.WhenAll(unfreeze)) Eq(true, Ok(result, "unfreeze")["released"]!.GetValue<bool>(), "each holder released once");
        Eq(false, Ok(await ledger.HandleAsync(Op("status", ("taskId", "task-z"))))["frozen"]!.GetValue<bool>(), "unfrozen at the end");
        var begins = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => ledger.HandleAsync(Op("snapshot.begin", ("taskId", "task-s")))));
        var tokens = begins.Select(r => Ok(r, "snapshot begin")["token"]!.GetValue<string>()).ToArray();
        Eq(8, tokens.Distinct().Count(), "distinct snapshot tokens");
        foreach (string token in tokens)
            Eq(true, Ok(await ledger.HandleAsync(Op("snapshot.abort", ("taskId", "task-s"), ("token", token))))["released"]!.GetValue<bool>(), "token released");
        Eq(false, Ok(await ledger.HandleAsync(Op("status", ("taskId", "task-s"))))["frozen"]!.GetValue<bool>(), "task-s unfrozen");
    }

    static async Task PersistenceCompactionAndTornJournal()
    {
        using var root = new TestRoot("persist");
        await using var receiver = new LoopbackUploadReceiver("persist", "/upload");
        byte[] content = Bytes("persist-content");
        string digest = EffectDigest.Of(content);
        string dir = root.Dir("ledger");
        string journalPath = Path.Combine(dir, "effects.log");
        long Deadline() => NowMs() + 60_000;
        long seq;
        using (var ledger = new TaskEffectLedger(dir))
        {
            try { using var second = new TaskEffectLedger(dir); throw new Exception("second writer accepted"); }
            catch (IOException) { }
            Ok(await ledger.HandleAsync(Approval("eff-done", "task-p", "lease-p", 1, "perm-p", receiver.Target(), digest, content.Length, Deadline())), "approve done");
            Ok(await ledger.HandleAsync(Approval("eff-stop", "task-p", "lease-p", 1, "perm-p", receiver.Target(), digest, content.Length, Deadline())), "approve stop");
            Ok(await ledger.HandleAsync(Approval("eff-open", "task-p", "lease-p", 1, "perm-p", receiver.Target(), digest, content.Length, Deadline())), "approve open");
            Eq("delivered", State(Ok(await ledger.HandleAsync(Upload("eff-done", "lease-p", 1, "perm-p", content, receiver.Target())))), "delivered");
            Ok(await ledger.HandleAsync(Op("revoke", ("id", "eff-stop"))), "revoke stop");
            var compacted = Ok(await ledger.HandleAsync(Op("compact")), "compact");
            seq = compacted["seq"]!.GetValue<long>();
            Need(seq >= 5, "compaction sequence");
            Need(File.Exists(Path.Combine(dir, "snapshot.json")), "snapshot written");
            Eq(0L, new FileInfo(journalPath).Length, "journal truncated after compact");
        }
        File.AppendAllText(journalPath, "999:deadbeef:{\"type\":\"effect\",\"record\":{\"id\":\"bogus\"");
        using (var ledger = new TaskEffectLedger(dir))
        {
            Eq("delivered", State(Ok(await ledger.HandleAsync(Get("eff-done")))), "done after torn tail");
            Eq("revoked", State(Ok(await ledger.HandleAsync(Get("eff-stop")))), "stop after torn tail");
            Eq("pending", State(Ok(await ledger.HandleAsync(Get("eff-open")))), "open after torn tail");
            Err(await ledger.HandleAsync(Get("bogus")), "not-found", "torn record ignored");
            Eq(0L, new FileInfo(journalPath).Length, "torn tail truncated away");
            Eq("delivered", State(Ok(await ledger.HandleAsync(Upload("eff-open", "lease-p", 1, "perm-p", content, receiver.Target())))), "open delivered");
            Ok(await ledger.HandleAsync(Approval("eff-new", "task-p", "lease-p", 1, "perm-p", receiver.Target(), digest, content.Length, Deadline())), "append after recovery");
            var compacted = Ok(await ledger.HandleAsync(Op("compact")), "compact 2");
            Need(compacted["seq"]!.GetValue<long>() > seq, "seq advanced");
            Eq(0L, new FileInfo(journalPath).Length, "journal truncated again");
        }
        File.AppendAllText(journalPath, "10000:0000000000000000:{\"type\":\"effect\"}\n");
        try { using var damaged = new TaskEffectLedger(dir); throw new Exception("corruption silently discarded"); }
        catch (InvalidDataException) { }
        Need(new FileInfo(journalPath).Length > 0, "preserve damaged journal for reconciliation");
        // Restore the known empty post-compaction log for the remainder of this test.
        File.WriteAllBytes(journalPath, []);
        using (var ledger = new TaskEffectLedger(dir))
        {
            Eq("delivered", State(Ok(await ledger.HandleAsync(Get("eff-open")))), "open after repair");
            Eq("pending", State(Ok(await ledger.HandleAsync(Get("eff-new")))), "new after corrupt line");
            Eq(0L, new FileInfo(journalPath).Length, "restored post-compaction log");
            Ok(await ledger.HandleAsync(Approval("eff-after", "task-p", "lease-p", 1, "perm-p", receiver.Target(), digest, content.Length, Deadline())), "approve after corrupt line");
        }
        using (var ledger = new TaskEffectLedger(dir))
        {
            Eq("pending", State(Ok(await ledger.HandleAsync(Get("eff-after")))), "approved record persisted");
        }
    }
}
