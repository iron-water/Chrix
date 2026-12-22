// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text.Json;
using Chrix.Sdk;

namespace Chrix.Sdk.Tests;

/// <summary>
/// Capability degradation cases. Each fake target is started with a reduced capability set from
/// the command line (--capabilities), and the SDK must fail fast with -32003 for gated calls
/// (method gate, parameter-conditional gate and event-kind gate) without sending them.
/// </summary>
internal static class CapabilityTests
{
    public static IEnumerable<TestCase> All()
    {
        TestCase Case(string name, string target, Func<TestContext, Task> body) => new()
        {
            Name = name,
            Group = "capability",
            Targets = [target],
            Body = body,
        };

        yield return Case("none_capabilities_local_gates", "none", NoneCapabilitiesLocalGates);
        yield return Case("events_only_kind_gates", "events", EventsOnlyKindGates);
        yield return Case("snapshots_conditional_gates", "snapshots", SnapshotsConditionalGates);
        yield return Case("arch_arm64_conditional_gates", "reduced", ArchArm64ConditionalGates);
    }

    private static async Task NoneCapabilitiesLocalGates(TestContext ctx)
    {
        await using var client = await ctx.ConnectAsync().ConfigureAwait(false);
        Assert.Equal(0, client.Capabilities.Count, "fake with --capabilities '' must declare no capabilities");
        Assert.False(client.Supports("events"), "Supports(events) must be false");
        Assert.True(client.SupportsEventKind("machine.started"), "lifecycle event kinds need no capability");
        Assert.False(client.SupportsEventKind("kernel.exec"), "kernel.exec needs kernelEvents");

        // Every method gated by x-chrix-requires fails locally with -32003 before any round trip.
        var gated = ctx.Spec.MethodRequires.Where(kv => kv.Value.Length > 0).Select(kv => kv.Key).ToArray();
        Assert.True(gated.Length >= 20, $"expected gated methods from openrpc, got {gated.Length}");
        foreach (var method in gated)
        {
            var error = await Assert.ThrowsAsync<ChrixRpcException>(
                () => client.CallAsync(method, new Dictionary<string, object?>()),
                $"{method} without capabilities").ConfigureAwait(false);
            Assert.Equal(-32003, error.Code, $"{method} must fail locally with -32003");
            Assert.True(error.ErrorData is { } data
                    && data.TryGetProperty("missing", out var missing)
                    && missing.ValueKind == JsonValueKind.Array
                    && missing.GetArrayLength() >= 1,
                $"{method} -32003 must list the missing capabilities in error.data.missing");
        }

        // Conditional gates also fire locally.
        var arch = await Assert.ThrowsAsync<ChrixRpcException>(
            () => client.CallAsync("machine.create", new { name = ctx.NewName("cap"), arch = "arm64" }),
            "machine.create arch=arm64").ConfigureAwait(false);
        Assert.Equal(-32003, arch.Code, "arch=arm64 without arch.arm64");

        var live = await Assert.ThrowsAsync<ChrixRpcException>(
            () => client.CallAsync("machine.create", new { name = ctx.NewName("cap"), live = true }),
            "machine.create live=true").ConfigureAwait(false);
        Assert.Equal(-32003, live.Code, "live=true without liveFork");

        var docker = await Assert.ThrowsAsync<ChrixRpcException>(
            () => client.CallAsync("docker.containers", new { mode = "engine" }),
            "docker.containers mode=engine").ConfigureAwait(false);
        Assert.Equal(-32003, docker.Code, "mode=engine without dockerEngine");

        // The local gate fires before server-side parameter validation: an empty params object
        // would be -32602 if the request reached the server.
        var local = await Assert.ThrowsAsync<ChrixRpcException>(
            () => client.CallAsync("exec.spawn", new Dictionary<string, object?>()),
            "exec.spawn with invalid params and no execAsync").ConfigureAwait(false);
        Assert.Equal(-32003, local.Code, "local gate fires before server-side parameter validation");

        // Unguarded methods still work over the same connection.
        var name = ctx.NewName("none");
        var created = await client.CallAsync("machine.create", new { name }).ConfigureAwait(false);
        Assert.Equal(name, created.GetProperty("name").GetString(), "machine.create has no capability gate");
        var listed = await client.CallAsync("machine.list").ConfigureAwait(false);
        Assert.True(listed.GetProperty("machines").EnumerateArray().Any(m => m.GetProperty("name").GetString() == name),
            "machine.list works without capabilities");

        var started = await client.CallAsync("machine.start", new { name }).ConfigureAwait(false);
        Assert.Equal("running", started.GetProperty("state").GetString(), "machine.start has no capability gate");
        var exec = await client.CallAsync("exec.run", new { name, argv = new[] { "/bin/true" } }).ConfigureAwait(false);
        Assert.Equal(0, exec.GetProperty("exit").GetInt32(), "exec.run has no capability gate");

        var (_, stream) = await client.OpenStreamAsync("download").ConfigureAwait(false);
        Assert.True(stream.CanRead, "stream.open/OpenStreamAsync work without capabilities");
        await stream.DisposeAsync().ConfigureAwait(false);

        await client.CallAsync("machine.stop", new { name }).ConfigureAwait(false);
        await client.CallAsync("machine.delete", new { name }).ConfigureAwait(false);
    }

    private static async Task EventsOnlyKindGates(TestContext ctx)
    {
        await using var client = await ctx.ConnectAsync().ConfigureAwait(false);
        Assert.True(client.Capabilities.SetEquals(new[] { "events" }),
            $"fake --capabilities events must declare only events, got [{string.Join(",", client.Capabilities)}]");

        Assert.True(client.SupportsEventKind("machine.started"), "lifecycle kinds need no extra capability");
        Assert.False(client.SupportsEventKind("kernel.exec"), "kernel.exec needs kernelEvents");
        Assert.False(client.SupportsEventKind("meter.sample"), "meter.sample needs resourceBudgets");

        var subscribe = await Assert.ThrowsAsync<ChrixRpcException>(
            () => client.CallAsync("events.subscribe", new { kinds = new[] { "kernel.exec" } }),
            "events.subscribe with a kernel kind").ConfigureAwait(false);
        Assert.Equal(-32003, subscribe.Code, "kernel.exec without kernelEvents");
        Assert.True(subscribe.ErrorData is { } data && data.GetProperty("missing")[0].GetString() == "kernelEvents",
            "missing must list kernelEvents");

        var query = await Assert.ThrowsAsync<ChrixRpcException>(
            () => client.CallAsync("events.query", new { kinds = new[] { "meter.sample" } }),
            "events.query with a meter kind").ConfigureAwait(false);
        Assert.Equal(-32003, query.Code, "meter.sample without resourceBudgets");

        var configure = await Assert.ThrowsAsync<ChrixRpcException>(
            () => client.CallAsync("events.configure", new { name = ctx.NewName("ev"), enabled = false }),
            "events.configure").ConfigureAwait(false);
        Assert.Equal(-32003, configure.Code, "events.configure requires kernelEvents");

        var metrics = await Assert.ThrowsAsync<ChrixRpcException>(
            () => client.CallAsync("metrics.get", new { name = "x" }),
            "metrics.get").ConfigureAwait(false);
        Assert.Equal(-32003, metrics.Code, "metrics.get requires resourceBudgets");

        var subscription = await client.CallAsync("events.subscribe", new { }).ConfigureAwait(false);
        var subscriptionId = subscription.GetProperty("subscriptionId").GetString()!;
        Assert.Equal(32, subscriptionId.Length, "subscriptionId length");
        var unsubscribed = await client.CallAsync("events.unsubscribe", new { subscriptionId }).ConfigureAwait(false);
        Assert.Equal(0, unsubscribed.EnumerateObject().Count(), "events.unsubscribe returns {}");
    }

    private static async Task SnapshotsConditionalGates(TestContext ctx)
    {
        await using var client = await ctx.ConnectAsync().ConfigureAwait(false);
        Assert.True(client.Capabilities.SetEquals(new[] { "snapshots" }),
            $"fake --capabilities snapshots must declare only snapshots, got [{string.Join(",", client.Capabilities)}]");

        var name = ctx.NewName("snap");
        await client.CallAsync("machine.create", new { name }).ConfigureAwait(false);

        // A cold checkpoint passes the local gate and reaches the fake.
        var cold = await client.CallAsync("snapshot.checkpoint", new { name, tag = "cold-" + ctx.Suffix }).ConfigureAwait(false);
        Assert.Equal("cold", cold.GetProperty("kind").GetString(), "cold checkpoint kind");

        // kind=live needs liveFork → local -32003 even though snapshots is declared.
        var liveCheckpoint = await Assert.ThrowsAsync<ChrixRpcException>(
            () => client.CallAsync("snapshot.checkpoint", new { name, tag = "live-" + ctx.Suffix, kind = "live" }),
            "snapshot.checkpoint kind=live").ConfigureAwait(false);
        Assert.Equal(-32003, liveCheckpoint.Code, "kind=live without liveFork");

        var liveFork = await Assert.ThrowsAsync<ChrixRpcException>(
            () => client.CallAsync("snapshot.fork", new { name, target = ctx.NewName("fork"), tag = "cold-" + ctx.Suffix, kind = "live" }),
            "snapshot.fork kind=live").ConfigureAwait(false);
        Assert.Equal(-32003, liveFork.Code, "fork kind=live without liveFork");

        var configure = await Assert.ThrowsAsync<ChrixRpcException>(
            () => client.CallAsync("machine.configure", new { name, live = true }),
            "machine.configure live=true").ConfigureAwait(false);
        Assert.Equal(-32003, configure.Code, "configure live=true without liveFork");

        var createLive = await Assert.ThrowsAsync<ChrixRpcException>(
            () => client.CallAsync("machine.create", new { name = ctx.NewName("live"), live = true }),
            "machine.create live=true").ConfigureAwait(false);
        Assert.Equal(-32003, createLive.Code, "create live=true without liveFork");

        var engine = await Assert.ThrowsAsync<ChrixRpcException>(
            () => client.CallAsync("docker.containers", new { mode = "engine" }),
            "docker.containers mode=engine").ConfigureAwait(false);
        Assert.Equal(-32003, engine.Code, "mode=engine without dockerEngine");

        var isolated = await Assert.ThrowsAsync<ChrixRpcException>(
            () => client.CallAsync("docker.containers", new { mode = "isolated" }),
            "docker.containers mode=isolated").ConfigureAwait(false);
        Assert.Equal(-32003, isolated.Code, "mode=isolated without dockerIsolated");

        // Ungated methods still work.
        var started = await client.CallAsync("machine.start", new { name }).ConfigureAwait(false);
        Assert.Equal("running", started.GetProperty("state").GetString(), "machine.start has no capability gate");
        var exec = await client.CallAsync("exec.run", new { name, argv = new[] { "/bin/true" } }).ConfigureAwait(false);
        Assert.Equal(0, exec.GetProperty("exit").GetInt32(), "exec.run has no capability gate");

        await client.CallAsync("machine.stop", new { name }).ConfigureAwait(false);
        await client.CallAsync("machine.delete", new { name }).ConfigureAwait(false);
    }

    private static async Task ArchArm64ConditionalGates(TestContext ctx)
    {
        await using var client = await ctx.ConnectAsync().ConfigureAwait(false);
        Assert.True(client.Capabilities.SetEquals(new[] { "arch.arm64" }),
            $"fake --capabilities arch.arm64 must declare only arch.arm64, got [{string.Join(",", client.Capabilities)}]");

        // arch=arm64 passes the local gate because arch.arm64 is declared, and the fake accepts it.
        var armName = ctx.NewName("arm");
        var arm = await client.CallAsync("machine.create", new { name = armName, arch = "arm64" }).ConfigureAwait(false);
        Assert.Equal("arm64", arm.GetProperty("arch").GetString(), "arch=arm64 create passes the gate when arch.arm64 is declared");

        // amd64 has no condition and passes too.
        var amdName = ctx.NewName("amd");
        var amd = await client.CallAsync("machine.create", new { name = amdName }).ConfigureAwait(false);
        Assert.Equal("amd64", amd.GetProperty("arch").GetString(), "amd64 create is unconditional");

        var live = await Assert.ThrowsAsync<ChrixRpcException>(
            () => client.CallAsync("machine.create", new { name = ctx.NewName("live"), live = true }),
            "machine.create live=true").ConfigureAwait(false);
        Assert.Equal(-32003, live.Code, "live=true without liveFork");

        // image.list needs imageCatalog outright, so the conditional arch gate is not even reached.
        var image = await Assert.ThrowsAsync<ChrixRpcException>(
            () => client.CallAsync("image.list", new { arch = "arm64" }),
            "image.list").ConfigureAwait(false);
        Assert.Equal(-32003, image.Code, "image.list without imageCatalog");

        await client.CallAsync("machine.delete", new { name = armName }).ConfigureAwait(false);
        await client.CallAsync("machine.delete", new { name = amdName }).ConfigureAwait(false);
    }
}
