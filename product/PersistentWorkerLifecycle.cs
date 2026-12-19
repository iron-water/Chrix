// SPDX-License-Identifier: GPL-2.0-or-later
using System.Diagnostics;
using System.Text.Json;

namespace Chrix.Product;

/*
 * Persistent worker lifecycle vocabulary shared by the host-side exec session,
 * the warm standby pool, and the broker retirement paths.
 *
 * The vocabulary is deliberately data-only: it never grants capabilities and
 * never bypasses the existing Workspace/Broker authorization checks.  It exists
 * so timeout, crash, revocation and output-boundary retirement can be reported
 * with one stable classification instead of ad-hoc exception strings.
 */
internal enum AgentCommandKind
{
    Ok = 0,
    GuestExit = 1,
    InvalidRequest = 2,
    Timeout = 3,
    OutputLimit = 4,
    Cancelled = 5,
    LeaseRevoked = 6,
    LeaseLost = 7,
    ShellExited = 8,
    Transport = 9,
    Protocol = 10,
    Denied = 11,
    Unknown = 12
}

internal static class AgentCommandKinds
{
    internal static string Describe(AgentCommandKind kind) => kind switch
    {
        AgentCommandKind.Ok => "ok",
        AgentCommandKind.GuestExit => "guest-exit",
        AgentCommandKind.InvalidRequest => "invalid-request",
        AgentCommandKind.Timeout => "timeout",
        AgentCommandKind.OutputLimit => "output-limit",
        AgentCommandKind.Cancelled => "cancelled",
        AgentCommandKind.LeaseRevoked => "lease-revoked",
        AgentCommandKind.LeaseLost => "lease-lost",
        AgentCommandKind.ShellExited => "shell-exited",
        AgentCommandKind.Transport => "transport",
        AgentCommandKind.Protocol => "protocol",
        AgentCommandKind.Denied => "denied",
        _ => "unknown"
    };
}

internal enum WorkerRetirementReason
{
    None = 0,
    Dispose = 1,
    ExplicitClose = 2,
    Timeout = 3,
    OutputLimit = 4,
    Cancelled = 5,
    ShellExited = 6,
    Protocol = 7,
    Transport = 8,
    LeaseRevoked = 9,
    LeaseLost = 10,
    Release = 11,
    BrokerGone = 12,
    WorkerExited = 13,
    StandbyExpired = 14,
    ActivationRefused = 15,
    PoolDisposed = 16,
    SpawnFailed = 17,
    ClaimRejected = 18
}

internal static class WorkerRetirement
{
    internal static string Describe(WorkerRetirementReason reason) => reason switch
    {
        WorkerRetirementReason.None => "none",
        WorkerRetirementReason.Dispose => "dispose",
        WorkerRetirementReason.ExplicitClose => "explicit-close",
        WorkerRetirementReason.Timeout => "timeout",
        WorkerRetirementReason.OutputLimit => "output-limit",
        WorkerRetirementReason.Cancelled => "cancelled",
        WorkerRetirementReason.ShellExited => "shell-exited",
        WorkerRetirementReason.Protocol => "protocol",
        WorkerRetirementReason.Transport => "transport",
        WorkerRetirementReason.LeaseRevoked => "lease-revoked",
        WorkerRetirementReason.LeaseLost => "lease-lost",
        WorkerRetirementReason.Release => "release",
        WorkerRetirementReason.BrokerGone => "broker-gone",
        WorkerRetirementReason.WorkerExited => "worker-exited",
        WorkerRetirementReason.StandbyExpired => "standby-expired",
        WorkerRetirementReason.ActivationRefused => "activation-refused",
        WorkerRetirementReason.PoolDisposed => "pool-disposed",
        WorkerRetirementReason.SpawnFailed => "spawn-failed",
        WorkerRetirementReason.ClaimRejected => "claim-rejected",
        _ => "unknown"
    };
}

internal static class TimingClock
{
    internal static double ElapsedMs(long start, long end) =>
        Math.Round((end - start) * 1000.0 / Stopwatch.Frequency, 3);

    internal static double ElapsedMs(long start) => ElapsedMs(start, Stopwatch.GetTimestamp());
}

// Per-command host-side timing split.  `DispatchMs` is the host<->guest command
// channel round trip (it includes guest execution); `OpenShellMs` is the
// one-time persistent shell startup; `LeaseCheckMs` is authorization lease
// revalidation; `DecodeMs` is host-side reply decoding/frame parsing.
internal sealed record CommandTiming(
    double LeaseCheckMs,
    double OpenShellMs,
    double DispatchMs,
    double DecodeMs,
    double TotalMs,
    bool PersistentShell,
    bool ShellOpened)
{
    internal object ToJson() => new
    {
        leaseCheckMs = LeaseCheckMs,
        openShellMs = OpenShellMs,
        dispatchMs = DispatchMs,
        decodeMs = DecodeMs,
        totalMs = TotalMs,
        persistentShell = PersistentShell,
        shellOpened = ShellOpened
    };
}

internal sealed record CommandResult(
    int Exit,
    string Output,
    double ElapsedMs,
    AgentCommandKind Kind,
    CommandTiming Timing,
    bool Retired,
    string? RetirementReason);

internal sealed record ProgramCommandResult(
    int Exit,
    byte[] Stdout,
    byte[] Stderr,
    double ElapsedMs,
    AgentCommandKind Kind,
    CommandTiming Timing,
    bool Retired,
    string? RetirementReason);

internal sealed record CommandSnapshot(
    AgentCommandKind Kind,
    int? Exit,
    CommandTiming Timing,
    bool Retired,
    string? RetirementReason);

// A persistent worker is only reusable while it is bound to the same
// authorized environment lease (instance identity captured when the session
// was opened).  Any identity change/deletion or explicit revocation marks the
// lease dead; callers fail closed and retire all state derived from it.
internal sealed class PersistentWorkerLease
{
    readonly object gate = new();
    int revoked;
    string? revocationReason;

    internal string Name { get; }
    internal string InstanceId { get; }
    internal bool IsRevoked => Volatile.Read(ref revoked) != 0;
    internal string? RevocationReason { get { lock (gate) return revocationReason; } }

    internal PersistentWorkerLease(string name, string instanceId)
    {
        Name = name;
        InstanceId = instanceId;
    }

    internal bool Revoke(string reason)
    {
        lock (gate)
        {
            if (revoked != 0) return false;
            revocationReason = reason;
            Volatile.Write(ref revoked, 1);
            return true;
        }
    }

    internal void ThrowIfRevoked()
    {
        if (IsRevoked)
            throw new UnauthorizedAccessException("persistent worker lease revoked: " + (RevocationReason ?? "unknown"));
    }

    internal Instance Validate()
    {
        ThrowIfRevoked();
        try
        {
            return Workspace.Get(Name, InstanceId);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or ArgumentException or JsonException)
        {
            Revoke("lease-lost");
            throw;
        }
    }

    internal object ToJson() => new
    {
        name = Name,
        instanceId = InstanceId,
        revoked = IsRevoked,
        revocationReason = RevocationReason
    };
}

internal sealed class PersistentWorkerTimeoutException(string message) : TimeoutException(message);
internal sealed class PersistentWorkerOutputLimitException(string message) : IOException(message);
internal sealed class PersistentWorkerShellExitedException(string message) : IOException(message);
internal sealed class PersistentWorkerProtocolException(string message) : IOException(message);
