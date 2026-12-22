// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text.Json;
using Avalonia.Controls;
using Chrix.Sdk;

namespace Chrix.Ui;

/// <summary>A trusted workspace binding or an identity read from Machine API. Not an authorization token.</summary>
public sealed record ChrixMachineIdentity(string Name, string InstanceId);

/// <summary>The exact normalized wire request about to be sent. Machine is null for create only.</summary>
public sealed record ChrixUiMutation(string Method, JsonElement Parameters, ChrixMachineIdentity? Machine);

/// <summary>Host-projected lock metadata; never include secrets, paths or raw policy documents.</summary>
public sealed record ChrixLockState(string Key, string State, string? Scope = null, string? Bound = null);

public interface IChrixWorkspacePolicy
{
    ValueTask<IReadOnlyList<ChrixLockState>> ReadLocksAsync(ChrixMachineIdentity? machine, CancellationToken cancellationToken);

    /// <summary>
    /// Evaluate the complete effective diff (including defaults/inheritance, not just present fields).
    /// The returned guard must synchronously revalidate the host target and policy revision or throw.
    /// The view calls it immediately before the RPC, on the Avalonia UI thread, after the last await.
    /// A denied/unknown mutation must throw; never substitute another machine or use a no-op guard.
    /// </summary>
    ValueTask<Action> AuthorizeAsync(ChrixUiMutation mutation, CancellationToken cancellationToken);
}

/// <summary>A trusted P6 presentation adapter, not a new Machine API display transport.</summary>
public interface IChrixWaylandPresenter
{
    /// <summary>Acquire a display lease for the exact instance and current run using current host approval.
    /// Called on the Avalonia UI thread; acquire/cancel/cleanup without blocking it.</summary>
    ValueTask<IChrixWaylandAttachment> AttachAsync(ChrixMachineIdentity machine, CancellationToken cancellationToken);
}

public interface IChrixWaylandAttachment : IDisposable
{
    /// <summary>Unparented P6 content. P6 can compose its top-level application tabs/windows here.</summary>
    Control View { get; }

    /// <summary>Whether the current broker still owns this presentation lease.</summary>
    bool IsValid => true;

    /// <summary>False must immediately stop input/focus; true does not itself grant focus/clipboard.</summary>
    void SetActive(bool active);
}

/// <summary>Standalone-only sound seam of the trusted Desktop entry. It is not a Machine API transport,
/// capability or new host service: the Desktop adapter relays it to the already-existing broker private
/// audio control ops. A FuFuCode workspace host is never given one, so sound can never bypass Fumo
/// capabilities and locks. Capture (host microphone into the guest) stays off unless the user explicitly
/// checks the second box; the page then calls ConfigureAsync(instanceId, true, true).</summary>
public interface IChrixAudioPresenter
{
    ValueTask<ChrixAudioStatus> StatusAsync(string instanceId, CancellationToken cancellationToken);
    ValueTask<ChrixAudioStatus> ConfigureAsync(string instanceId, bool enabled, bool capture, CancellationToken cancellationToken);
    ValueTask<IChrixAudioAttachment> AttachAsync(string instanceId, CancellationToken cancellationToken);
}

public interface IChrixAudioAttachment : IAsyncDisposable
{
    string InstanceId { get; }

    /// <summary>Broker run identity this lease belongs to; a later run invalidates the old lease.</summary>
    string RunId { get; }

    /// <summary>Whether the broker still owns this run's sound lease (false after stop or revocation).</summary>
    bool IsValid { get; }

    /// <summary>Whether the attached host has a usable audio endpoint for this lease.</summary>
    bool Available { get; }

    /// <summary>Why the endpoint is unavailable, when the host reported a reason.</summary>
    string? Detail { get; }
}

public sealed record ChrixAudioStatus(bool Attached, bool Connected, bool Available, uint Caps, uint FeatureBits, uint Rate, int Channels);

public sealed class ChrixUiHostOptions
{
    private ChrixUiHostOptions(Func<CancellationToken, Task<MachineClient>> connect, bool workspace,
        IChrixWorkspacePolicy? policy, IChrixWaylandPresenter? wayland, string? daemonMode, IChrixAudioPresenter? audio)
    {
        ArgumentNullException.ThrowIfNull(connect);
        Connect = connect;
        IsWorkspace = workspace;
        Policy = policy;
        Wayland = wayland;
        DaemonMode = daemonMode;
        Audio = audio;
    }

    internal Func<CancellationToken, Task<MachineClient>> Connect { get; }
    internal bool IsWorkspace { get; }
    internal IChrixWorkspacePolicy? Policy { get; }
    internal IChrixWaylandPresenter? Wayland { get; }
    internal string? DaemonMode { get; }
    /// <summary>Standalone Desktop only; always null for a workspace (FuFuCode) host.</summary>
    internal IChrixAudioPresenter? Audio { get; }

    /// <param name="connect">Returns a fresh owned SDK connection to a fixed local daemon on each call.</param>
    public static ChrixUiHostOptions Standalone(Func<CancellationToken, Task<MachineClient>> connect,
        IChrixWaylandPresenter? wayland = null, string? daemonMode = null, IChrixAudioPresenter? audio = null) =>
        new(connect, false, null, wayland, daemonMode, audio);

    /// <param name="connect">Returns a fresh owned SDK connection to the host-selected daemon; must not launch one.</param>
    public static ChrixUiHostOptions Workspace(Func<CancellationToken, Task<MachineClient>> connect,
        IChrixWorkspacePolicy? policy = null, IChrixWaylandPresenter? wayland = null) => new(connect, true, policy, wayland, null, null);
}
