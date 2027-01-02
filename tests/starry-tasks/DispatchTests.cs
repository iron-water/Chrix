// SPDX-License-Identifier: GPL-2.0-or-later
namespace StarryTasks.Tests;

internal static class DispatchTests
{
    public static void Register(List<TestCase> tests) =>
        tests.Add(new TestCase("dispatch-routing-and-whp", DispatchRoutingAndWhp));

    private static Task DispatchRoutingAndWhp(TestContext ctx)
    {
        CheckFixture fx = CheckFixture.Create(ctx.Subdirectory("fixture"));
        var host = new RuntimeCapabilities(CheckFixture.MachineIdentity, TestPlatform.Name, HostAvailable: true, WhpAvailable: false);
        var hostRequest = new DispatchRequest("task-host", Runtimes.Host, fx.Environment, CheckFixture.MachineIdentity);
        DispatchDecision hostDecision = DispatchGate.Decide(hostRequest, host);
        Assert.True(hostDecision.Dispatched && hostDecision.Route == DispatchDecision.RouteHost,
            "explicit Windows/host task routes to the host");

        EnvironmentFingerprint linuxEnvironment = fx.LinuxEnvironment();
        var linuxRequest = new DispatchRequest("task-linux", Runtimes.ChrixLinux, linuxEnvironment, CheckFixture.MachineIdentity);
        DispatchDecision noWhp = DispatchGate.Decide(linuxRequest, host);
        Assert.True(!noWhp.Dispatched && noWhp.Route == DispatchDecision.RouteNone,
            "missing WHP blocks dispatch instead of falling back to host or Chris");
        Assert.Equal(TaskReasons.WhpUnavailable, noWhp.Reason, "missing WHP reason");

        var autoLinux = new DispatchRequest("task-auto", DispatchGate.RequiredAny, linuxEnvironment,
            CheckFixture.MachineIdentity, AllowHostFallback: true);
        DispatchDecision autoNoWhp = DispatchGate.Decide(autoLinux, host);
        Assert.True(!autoNoWhp.Dispatched, "host fallback never turns a bound Linux target into host");
        Assert.Equal(TaskReasons.WhpUnavailable, autoNoWhp.Reason, "auto Linux missing WHP reason");

        var autoHost = new DispatchRequest("task-auto-host", DispatchGate.RequiredAny, fx.Environment,
            CheckFixture.MachineIdentity, AllowHostFallback: false);
        Assert.True(!DispatchGate.Decide(autoHost, host).Dispatched, "host fallback requires explicit caller permission");
        DispatchDecision autoHostAllowed = DispatchGate.Decide(autoHost with { AllowHostFallback = true }, host);
        Assert.True(autoHostAllowed.Dispatched && autoHostAllowed.Route == DispatchDecision.RouteHost,
            "allowed fallback with a host environment routes host");

        RuntimeCapabilities capable = host with { WhpAvailable = true };
        DispatchDecision chrix = DispatchGate.Decide(linuxRequest, capable);
        Assert.True(chrix.Dispatched && chrix.Route == DispatchDecision.RouteChrixLinux,
            "Linux target routes to chrix-linux when WHP is available");
        Assert.NotEqual(hostDecision.TicketId, chrix.TicketId, "different target/routes produce different tickets");

        RuntimeCapabilities wrongMachine = host with { MachineIdentity = "other-machine" };
        DispatchDecision machineDenied = DispatchGate.Decide(hostRequest, wrongMachine);
        Assert.True(!machineDenied.Dispatched, "wrong machine identity is refused before dispatch");
        Assert.Equal(TaskReasons.MachineIdentityMismatch, machineDenied.Reason, "machine identity reason");

        RuntimeCapabilities wrongPlatform = host with { Platform = "linux-x64" };
        DispatchDecision platformDenied = DispatchGate.Decide(hostRequest, wrongPlatform);
        Assert.True(!platformDenied.Dispatched, "platform mismatch is refused before dispatch");
        Assert.Equal(TaskReasons.PlatformMismatch, platformDenied.Reason, "platform reason");

        var hostRequestForLinux = new DispatchRequest("task-mismatch", Runtimes.Host, linuxEnvironment, CheckFixture.MachineIdentity);
        DispatchDecision mismatch = DispatchGate.Decide(hostRequestForLinux, capable);
        Assert.True(!mismatch.Dispatched, "a Linux environment cannot be dispatched as host");
        Assert.Equal(TaskReasons.RuntimeMismatch, mismatch.Reason, "runtime mismatch reason");

        DispatchDecision pinned = chrix;
        DispatchDecision afterCapabilityLoss = DispatchGate.Decide(linuxRequest, host);
        Assert.True(!afterCapabilityLoss.Dispatched && afterCapabilityLoss.Route == DispatchDecision.RouteNone,
            "a timeout/retry after WHP loss cannot claim a host route for the Linux request");
        Assert.True(pinned.Dispatched && pinned.Route == DispatchDecision.RouteChrixLinux &&
            pinned.TicketId == chrix.TicketId, "the already-dispatched ticket keeps its pinned route");
        return Task.CompletedTask;
    }
}
