// SPDX-License-Identifier: GPL-2.0-or-later
namespace StarryTasks;

/// <summary>What the current host can offer for a dispatch decision.</summary>
public sealed record RuntimeCapabilities(
    string MachineIdentity,
    string Platform,
    bool HostAvailable,
    bool WhpAvailable);

public sealed record DispatchRequest(
    string TaskId,
    string RequiredRuntime,
    EnvironmentFingerprint Environment,
    string MachineIdentity,
    bool AllowHostFallback = false);

public sealed record DispatchDecision(
    bool Dispatched,
    string Route,
    string Reason,
    string TicketId,
    string TaskId,
    string RequiredRuntime)
{
    public const string RouteHost = "host";
    public const string RouteChrixLinux = "chrix-linux";
    public const string RouteNone = "none";
}

/// <summary>
/// Pre-dispatch routing gate for native host vs Chrix Linux targets. It never silently falls
/// back to host (or Chris) for an explicitly Linux / bound target and rejects wrong machine
/// identity or missing WHP before any command is dispatched.
/// </summary>
public static class DispatchGate
{
    public const string RequiredAny = "any";

    public static DispatchDecision Decide(DispatchRequest request, RuntimeCapabilities machine)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(machine);
        if (!Canonical.IsSafeToken(request.TaskId)) throw new ArgumentException("Task id is invalid.", nameof(request));
        if (string.IsNullOrWhiteSpace(request.RequiredRuntime)) throw new ArgumentException("RequiredRuntime is required.", nameof(request));
        request.Environment.Validate();
        string runtime = request.RequiredRuntime;
        if (runtime is not (Runtimes.Host or Runtimes.ChrixLinux or RequiredAny))
            return Deny(request, "RuntimeUnsupported", TaskReasons.RuntimeMismatch);

        if (!string.Equals(machine.MachineIdentity, request.MachineIdentity, StringComparison.Ordinal))
            return Deny(request, "MachineIdentityMismatch", TaskReasons.MachineIdentityMismatch);

        string environmentRuntime = request.Environment.Runtime;
        if (runtime == Runtimes.ChrixLinux || runtime == RequiredAny && environmentRuntime == Runtimes.ChrixLinux)
        {
            if (environmentRuntime != Runtimes.ChrixLinux)
                return Deny(request, "RuntimeMismatch", TaskReasons.RuntimeMismatch);
            if (!machine.WhpAvailable)
                return Deny(request, "WhpUnavailable", TaskReasons.WhpUnavailable);
            return Allow(request, DispatchDecision.RouteChrixLinux);
        }

        if (runtime == Runtimes.Host || runtime == RequiredAny)
        {
            if (environmentRuntime != Runtimes.Host)
                return Deny(request, "RuntimeMismatch", TaskReasons.RuntimeMismatch);
            if (!request.AllowHostFallback && runtime == RequiredAny)
                return Deny(request, "HostNotAllowed", "HostNotAllowed");
            if (!machine.HostAvailable)
                return Deny(request, "HostUnavailable", TaskReasons.RuntimeMismatch);
            if (!string.Equals(machine.Platform, request.Environment.Platform, StringComparison.OrdinalIgnoreCase))
                return Deny(request, "PlatformMismatch", TaskReasons.PlatformMismatch);
            return Allow(request, DispatchDecision.RouteHost);
        }

        return Deny(request, "RuntimeUnsupported", TaskReasons.RuntimeMismatch);
    }

    private static DispatchDecision Allow(DispatchRequest request, string route)
    {
        string ticket = ComputeTicket(request, route);
        return new DispatchDecision(true, route, TaskReasons.Allowed, ticket, request.TaskId, request.RequiredRuntime);
    }

    private static DispatchDecision Deny(DispatchRequest request, string reason, string code)
    {
        string ticket = ComputeTicket(request, "none");
        return new DispatchDecision(false, DispatchDecision.RouteNone, reason, ticket, request.TaskId, request.RequiredRuntime);
    }

    private static string ComputeTicket(DispatchRequest request, string route) =>
        Canonical.HashDomain("dispatch-ticket-v1", request.TaskId, request.RequiredRuntime,
            request.Environment.Digest, request.MachineIdentity, request.AllowHostFallback ? "fallback" : "strict", route);
}

public static class Runtimes
{
    public const string Host = "host";
    public const string ChrixLinux = "chrix-linux";
}
