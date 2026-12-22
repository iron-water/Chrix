// SPDX-License-Identifier: GPL-2.0-or-later
using System.IO.Pipes;
using System.Text.Json;

namespace Chrix.Audio;

/// <summary>Broker answer for the private audio-status request (not a Machine API type).</summary>
public sealed record AudioHostState(bool Attached, bool Connected, bool Available, uint Caps, uint FeatureBits, uint Rate, int Channels);

/// <summary>Trusted local presenter for one machine's sound bridge. It speaks the broker's
/// private control pipe (the same chrix-&lt;instanceId&gt; channel wayland-present uses) and adds
/// no public Machine RPC, capability name, host service or port. Every call is a user action:
/// PresentAsync starts the <see cref="AudioHost"/>, disposing the attachment releases it.</summary>
public sealed class AudioPresentationPresenter
{
    sealed record Request(string Op, string Path, int Timeout = 5);
    sealed record Reply(int Exit, string Base64);
    static readonly JsonSerializerOptions Wire = new() { PropertyNameCaseInsensitive = true };
    readonly Func<AudioProbeResult> probe;

    public AudioPresentationPresenter(Func<AudioProbeResult>? probe = null) => this.probe = probe ?? WasapiProbe.Probe;

    static string BrokerPipe(string instanceId)
    {
        if (!AudioPresentationChannel.IsIdentity(instanceId))
            throw new ArgumentException("A machine instance id is required.", nameof(instanceId));
        return "chrix-" + instanceId;
    }

    static AudioHostState ParseState(string base64)
    {
        using var doc = JsonDocument.Parse(Convert.FromBase64String(base64));
        var r = doc.RootElement;
        return new(r.GetProperty("attached").GetBoolean(), r.GetProperty("connected").GetBoolean(),
            r.GetProperty("available").GetBoolean(), r.GetProperty("caps").GetUInt32(),
            r.GetProperty("features").GetUInt32(), r.GetProperty("rate").GetUInt32(), r.GetProperty("channels").GetInt32());
    }

    public async Task<AudioHostState> StatusAsync(string instanceId, CancellationToken cancellation = default)
    {
        var reply = await ExchangeAsync(BrokerPipe(instanceId), new("audio-status", ""), cancellation).ConfigureAwait(false);
        if (reply.Exit == 95) return new(false, false, false, 0, 0, 0, 0);
        if (reply.Exit != 0 || string.IsNullOrEmpty(reply.Base64))
            throw new InvalidOperationException($"The machine has no audio relay (exit {reply.Exit}).");
        return ParseState(reply.Base64);
    }

    /// <summary>User switch: persist and apply the sound preference. <paramref name="capture"/>
    /// (host microphone into the guest) is a separate explicit opt-in and never implied.</summary>
    public async Task<AudioHostState> ConfigureAsync(string instanceId, bool enabled, bool capture = false,
        CancellationToken cancellation = default)
    {
        string path = (enabled ? "1" : "0") + ":" + (enabled && capture ? "1" : "0");
        var reply = await ExchangeAsync(BrokerPipe(instanceId), new("audio-configure", path), cancellation).ConfigureAwait(false);
        if (reply.Exit != 0) throw new InvalidOperationException($"The audio preference was refused (exit {reply.Exit}).");
        return await StatusAsync(instanceId, cancellation).ConfigureAwait(false);
    }

    /// <summary>Start presenting: ask the broker for a lease and run the host WASAPI side.
    /// The returned attachment owns the lease; disposing it stops the streams and detaches.</summary>
    public async Task<AudioAttachment> PresentAsync(string instanceId, CancellationToken cancellation = default)
    {
        var reply = await ExchangeAsync(BrokerPipe(instanceId), new("audio-present", "attach"), CancellationToken.None).ConfigureAwait(false);
        if (reply.Exit == 16) throw new InvalidOperationException("This worker already has an audio presenter or is pausing.");
        if (reply.Exit != 0 || string.IsNullOrEmpty(reply.Base64))
            throw new UnauthorizedAccessException("This machine has no authorized audio session.");
        var grant = AudioGrant.Parse(reply.Base64);
        if (grant.InstanceId != instanceId) throw new IOException("Invalid audio grant identity.");
        AudioHost? host = null;
        try
        {
            cancellation.ThrowIfCancellationRequested();
            host = AudioHost.Start(grant, probe());
            return new AudioAttachment(this, instanceId, grant.RunId, grant.Lease, host);
        }
        catch
        {
            if (host != null) await host.DisposeAsync().ConfigureAwait(false);
            await ReleaseAsync(instanceId, grant.Lease).ConfigureAwait(false);
            throw;
        }
    }

    internal async Task ReleaseAsync(string instanceId, Guid lease)
    {
        try
        {
            _ = await ExchangeAsync(BrokerPipe(instanceId), new("audio-present", "detach:" + lease.ToString("N")), CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception e) when (e is IOException or InvalidDataException or TimeoutException or OperationCanceledException or UnauthorizedAccessException or JsonException) { }
    }

    static async Task<Reply> ExchangeAsync(string pipeName, Request request, CancellationToken cancellation)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        deadline.CancelAfter(TimeSpan.FromSeconds(4));
        using var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        await pipe.ConnectAsync(3000, deadline.Token).ConfigureAwait(false);
        await AudioPresentationChannel.WriteAsync(pipe, JsonSerializer.SerializeToUtf8Bytes(request), deadline.Token).ConfigureAwait(false);
        byte[] body = await AudioPresentationChannel.ReadAsync(pipe, 262144, deadline.Token).ConfigureAwait(false);
        return JsonSerializer.Deserialize<Reply>(body, Wire) ?? throw new IOException("Missing broker reply.");
    }

    public sealed class AudioAttachment : IAsyncDisposable
    {
        readonly AudioPresentationPresenter owner;
        int disposed;

        internal AudioAttachment(AudioPresentationPresenter owner, string instanceId, string runId, Guid lease, AudioHost host)
        {
            this.owner = owner;
            InstanceId = instanceId;
            RunId = runId;
            Lease = lease;
            Host = host;
        }

        public string InstanceId { get; }
        /// <summary>Broker run identity from the grant; a later run gets a different one.</summary>
        public string RunId { get; }
        public Guid Lease { get; }
        public AudioHost Host { get; }
        public AudioSessionStatus Status => Host.Status;
        public bool Available => Host.Available;

        public async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref disposed, 1) != 0) return;
            await Host.DisposeAsync().ConfigureAwait(false);
            await owner.ReleaseAsync(InstanceId, Lease).ConfigureAwait(false);
        }
    }
}
