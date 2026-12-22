// SPDX-License-Identifier: GPL-2.0-or-later
using Chrix.Audio;
using Chrix.Ui;

namespace Chrix.Desktop;

/// <summary>Standalone Desktop adapter for the sound seam. Only the trusted Desktop entry
/// constructs it, so a FuFuCode workspace host never reaches the broker's private audio
/// control ops without the host's own capabilities and locks. It adds no transport, Machine
/// API method, capability name or service: it relays to the existing
/// <see cref="AudioPresentationPresenter"/> over the broker's private control pipe.</summary>
public sealed class DesktopAudioPresenter(AudioPresentationPresenter? inner = null) : IChrixAudioPresenter
{
    readonly AudioPresentationPresenter presenter = inner ?? new AudioPresentationPresenter();

    public async ValueTask<ChrixAudioStatus> StatusAsync(string instanceId, CancellationToken cancellationToken) =>
        Map(await presenter.StatusAsync(instanceId, cancellationToken).ConfigureAwait(false));

    public async ValueTask<ChrixAudioStatus> ConfigureAsync(string instanceId, bool enabled, bool capture, CancellationToken cancellationToken) =>
        Map(await presenter.ConfigureAsync(instanceId, enabled, capture, cancellationToken).ConfigureAwait(false));

    public async ValueTask<IChrixAudioAttachment> AttachAsync(string instanceId, CancellationToken cancellationToken)
    {
        var attachment = await presenter.PresentAsync(instanceId, cancellationToken).ConfigureAwait(false);
        return new Attachment(attachment);
    }

    static ChrixAudioStatus Map(AudioHostState state) =>
        new(state.Attached, state.Connected, state.Available, state.Caps, state.FeatureBits, state.Rate, state.Channels);

    sealed class Attachment(AudioPresentationPresenter.AudioAttachment inner) : IChrixAudioAttachment
    {
        public string InstanceId => inner.InstanceId;
        public string RunId => inner.RunId;
        // The broker ends the lease when the run stops, is revoked or is replaced.
        public bool IsValid => inner.Host.Lease.Valid;
        public bool Available => inner.Available;
        public string? Detail => inner.Available ? null : inner.Host.Probe.Reason;
        public ValueTask DisposeAsync() => inner.DisposeAsync();
    }
}
