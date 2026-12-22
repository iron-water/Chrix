// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text.Json;

namespace Chrix.Audio;

/// <summary>Grant returned by the broker's private audio-present request. Never guest supplied.
/// <see cref="Capture"/> is an explicit user opt-in; absent means playback only.</summary>
public sealed record AudioGrant(string InstanceId, string RunId, Guid ResourceSession, Guid Lease,
    uint LeaseGeneration, bool Capture = false)
{
    static readonly JsonSerializerOptions Wire = new() { PropertyNameCaseInsensitive = true };
    public string PipeName => AudioPresentationChannel.Name(InstanceId, RunId, Lease);

    public static AudioGrant Parse(string base64)
    {
        var grant = JsonSerializer.Deserialize<AudioGrant>(Convert.FromBase64String(base64), Wire)
            ?? throw new IOException("Missing audio grant.");
        if (!AudioPresentationChannel.IsIdentity(grant.InstanceId) || !AudioPresentationChannel.IsIdentity(grant.RunId) ||
            grant.ResourceSession == Guid.Empty || grant.Lease == Guid.Empty || grant.LeaseGeneration == 0)
            throw new IOException("Invalid audio grant identity.");
        return grant;
    }
}

/// <summary>Host-side audio presenter: binds one broker lease to the local WASAPI endpoints.
/// The lease only announces the playable direction unless the grant carries the explicit
/// capture opt-in. A run without any usable audio endpoint still attaches a lease with
/// Caps=None so the guest relay receives an explicit <see cref="AudioStatus.Unavailable"/>.</summary>
public sealed class AudioHost : IAsyncDisposable
{
    readonly CancellationTokenSource stop = new();
    Task serverTask = Task.CompletedTask;
    int disposed;

    public AudioEndpoint Endpoint { get; }
    public AudioLease Lease { get; }
    public WasapiAudioEngine Engine { get; }
    public AudioProbeResult Probe { get; }

    /// <summary>What this lease actually announced: playback, plus capture only when granted.</summary>
    public AudioDeviceCaps Caps { get; }

    AudioHost(AudioEndpoint endpoint, AudioLease lease, WasapiAudioEngine engine, AudioProbeResult probe, AudioDeviceCaps caps)
    {
        Endpoint = endpoint;
        Lease = lease;
        Engine = engine;
        Probe = probe;
        Caps = caps;
    }

    public static AudioHost Start(AudioGrant grant, AudioProbeResult? probe = null)
    {
        ArgumentNullException.ThrowIfNull(grant);
        var endpoint = new AudioEndpoint(grant.InstanceId, grant.RunId, grant.ResourceSession, grant.LeaseGeneration);
        probe ??= WasapiProbe.Probe();
        // Host microphone capture is never negotiated by default: only an explicit grant.Capture
        // (user opt-in through audio-configure "1:1") widens the lease to the capture endpoint.
        var caps = probe.Caps & (grant.Capture ? AudioDeviceCaps.Playback | AudioDeviceCaps.Capture : AudioDeviceCaps.Playback);
        var lease = endpoint.Attach(caps);
        var engine = new WasapiAudioEngine(lease);
        var host = new AudioHost(endpoint, lease, engine, probe, caps);
        host.serverTask = AudioPresentationServer.ServeAsync(endpoint, grant.ResourceSession, grant.PipeName, host.stop.Token);
        engine.Start();
        return host;
    }

    public AudioSessionStatus Status => Endpoint.GetState();
    public bool Available => Caps != AudioDeviceCaps.None;

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0) return;
        Engine.Dispose();
        Lease.Dispose();
        await stop.CancelAsync().ConfigureAwait(false);
        try { await serverTask.ConfigureAwait(false); }
        finally { stop.Dispose(); Endpoint.Dispose(); }
    }
}
