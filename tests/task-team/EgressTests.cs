// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text;
using System.Text.Json.Nodes;
using Chrix.Product.Tasks.Effects;

namespace Chrix.Trials.Tests;

internal static class EgressTests
{
    public static void Register()
    {
        Program.Add("egress-default-deny-leaves-ledger-empty", DefaultDenyLeavesLedgerEmpty);
        Program.Add("egress-mock-loopback-delivers-once", MockLoopbackDeliversOnce);
        Program.Add("egress-ledger-refuses-non-loopback-target", LedgerRefusesNonLoopback);
    }

    static async Task DefaultDenyLeavesLedgerEmpty()
    {
        using var tmp = new TempDir("chrix-trials-egress");
        string effects = Path.Combine(tmp.Path, "effects");
        byte[] content = Encoding.UTF8.GetBytes("{\"artifacts\":[]}");
        string digest = EffectDigest.Of(content);
        var request = new EgressRequest("release-storage", "127.0.0.1", 9, "/upload", digest, content.LongLength, content);
        using (var gate = new EgressGate(effects, "task-egress"))
        {
            EgressDecision denied = await gate.RequestAsync(request, EgressGate.PolicyDeny);
            Assert.Equal("denied", denied.Decision, "deny decision");
            Assert.Equal("default-deny", denied.Reason, "deny reason");
            Assert.Equal(0L, denied.BytesSent, "deny bytes sent");
            Assert.True(denied.EffectId is null, "deny does not create an effect id");

            // Unknown policies fall back to deny: there is no implicit allow.
            EgressDecision unknown = await gate.RequestAsync(request, "allow-everything");
            Assert.Equal("denied", unknown.Decision, "unknown policy falls back to deny");
            Assert.Equal("default-deny", unknown.Reason, "unknown policy reason");

            JsonObject status = await gate.StatusAsync();
            Assert.Equal(0, EgressGate.EffectCount(status), "deny leaves the effect ledger empty");

            JsonObject nonLoopback = await gate.ProbeNonLoopbackApproveAsync(digest, content.LongLength);
            Assert.True(!J.Bool(nonLoopback["ok"]!), "non-loopback approval is refused");
            Assert.Equal("non-loopback-target", J.Str(nonLoopback["error"]), "non-loopback error");

            JsonObject noApproval = await gate.ProbeUploadWithoutApprovalAsync(content);
            Assert.True(!J.Bool(noApproval["ok"]!), "upload without approval is refused");
            Assert.Equal("not-found", J.Str(noApproval["error"]), "upload without approval error");
            Assert.Equal(0, EgressGate.EffectCount(await gate.StatusAsync()), "probes never create effects");
        }
        // Reopening the persisted ledger still shows zero effects.
        using var reopened = new EgressGate(effects, "task-egress");
        Assert.Equal(0, EgressGate.EffectCount(await reopened.StatusAsync()), "reopened ledger stays empty");
    }

    static async Task MockLoopbackDeliversOnce()
    {
        using var tmp = new TempDir("chrix-trials-egress-mock");
        string effects = Path.Combine(tmp.Path, "effects");
        byte[] content = Encoding.UTF8.GetBytes("{\"bundle\":\"mock\"}");
        string digest = EffectDigest.Of(content);
        await using var receiver = new LoopbackUploadReceiver("release-storage", "/upload");
        string effectId;
        using (var gate = new EgressGate(effects, "task-mock"))
        {
            var request = new EgressRequest("release-storage", receiver.Host, receiver.Port, receiver.Path, digest, content.LongLength, content);
            EgressDecision delivered = await gate.RequestAsync(request, EgressGate.PolicyMockLoopback);
            Assert.Equal("delivered", delivered.Decision, "mock loopback delivered");
            Assert.Equal("ledger-delivered", delivered.Reason, "mock loopback reason");
            Assert.Equal(content.LongLength, delivered.BytesSent, "mock loopback bytes sent");
            Assert.True(!string.IsNullOrEmpty(delivered.Receipt), "mock loopback receipt");
            Assert.True(delivered.Receipt!.StartsWith("rcpt_", StringComparison.Ordinal), "mock loopback receipt prefix");
            Assert.True(delivered.EffectId is not null, "mock loopback effect id");
            effectId = delivered.EffectId!;
            Assert.Equal(1, receiver.Deliveries(effectId), "receiver got exactly one delivery");
            Assert.Equal(1, EgressGate.EffectCount(await gate.StatusAsync()), "one ledger effect");

            // A non-loopback host under mock-loopback is refused before the ledger is touched.
            var external = new EgressRequest("release-storage", "example.com", 443, "/upload", digest, content.LongLength, content);
            EgressDecision refused = await gate.RequestAsync(external, EgressGate.PolicyMockLoopback);
            Assert.Equal("denied", refused.Decision, "non-loopback mock denied");
            Assert.Equal("non-loopback-target", refused.Reason, "non-loopback mock reason");
            Assert.True(refused.EffectId is null, "non-loopback mock created no effect");
            Assert.Equal(1, EgressGate.EffectCount(await gate.StatusAsync()), "non-loopback mock did not add an effect");
        }

        // The approval is single-use: replaying the same upload id through the ledger is refused.
        using var ledger = new TaskEffectLedger(effects);
        var replay = new JsonObject
        {
            ["op"] = "upload",
            ["id"] = effectId,
            ["leaseId"] = EgressGate.LeaseId,
            ["leaseEpoch"] = EgressGate.LeaseEpoch,
            ["permissionId"] = EgressGate.PermissionId,
            ["contentBase64"] = Convert.ToBase64String(content),
        };
        JsonObject result = await ledger.HandleAsync(replay);
        Assert.True(!J.Bool(result["ok"]!), "replayed upload is refused");
        Assert.Equal("consumed", J.Str(result["error"]), "replayed upload error");
        Assert.Equal(1, receiver.Deliveries(effectId), "receiver still saw exactly one delivery");
        Assert.Equal(1, receiver.Received.Count, "no second byte reached the receiver");
        Assert.Equal(0, receiver.Rejects.Count, "receiver rejected nothing");
    }

    static async Task LedgerRefusesNonLoopback()
    {
        using var tmp = new TempDir("chrix-trials-egress-ledger");
        using var ledger = new TaskEffectLedger(Path.Combine(tmp.Path, "effects"));
        byte[] content = Encoding.UTF8.GetBytes("payload");
        var approve = new JsonObject
        {
            ["op"] = "approve",
            ["taskId"] = "task-ledger",
            ["leaseId"] = "lease-team",
            ["permissionId"] = "perm-publish",
            ["id"] = "eff-external",
            ["digest"] = EffectDigest.Of(content),
            ["length"] = content.LongLength,
            ["deadline"] = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() + 60_000,
            ["target"] = new JsonObject { ["name"] = "external", ["host"] = "203.0.113.10", ["port"] = 443, ["path"] = "/upload" },
        };
        JsonObject refused = await ledger.HandleAsync(approve);
        Assert.True(!J.Bool(refused["ok"]!), "ledger rejects non-loopback approval");
        Assert.Equal("non-loopback-target", J.Str(refused["error"]), "ledger non-loopback error");
        foreach (string host in new[] { "8.8.8.8", "example.com", "10.0.0.1" })
        {
            approve["id"] = "eff-external-" + host.Replace('.', '-');
            approve["target"] = new JsonObject { ["name"] = "external", ["host"] = host, ["port"] = 443, ["path"] = "/upload" };
            JsonObject other = await ledger.HandleAsync(approve);
            Assert.Equal("non-loopback-target", J.Str(other["error"]), "ledger rejects host " + host);
        }
        JsonObject status = await ledger.HandleAsync(new JsonObject { ["op"] = "status" });
        Assert.Equal(0, EgressGate.EffectCount(status), "no effect was created for rejected targets");
    }
}
